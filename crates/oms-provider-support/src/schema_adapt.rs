//! Provider tool JSON Schema dereferencing and target adaptation (`CS-34`, `CS-37`).
//!
//! Normalizes canonical tool JSON Schemas before emitting provider requests across five
//! targets (`OpenAiStrict`, `Gemini`, `Vertex`, `Ollama`, `Generic`) while enforcing
//! fail-closed resource and security boundaries:
//!
//! - Bounded local `$ref` dereferencing (`max_depth <= 32`) with explicit cycle detection
//!   and node/output byte caps (`CS-37`).
//! - Fail-closed rejection of remote HTTP/HTTPS/file/external `$ref` targets.
//! - `OpenAI` strict-mode normalization (`additionalProperties: false`, all object keys
//!   required, optional properties converted to nullable `anyOf` unions, non-structural
//!   keyword stripping, nested union flattening).
//! - Gemini, Vertex, Ollama, and generic unsupported keyword stripping and dialect
//!   normalization while preserving property names inside `properties` maps verbatim.

mod deref;
mod openai_strict;
mod provider_strip;

#[cfg(test)]
mod tests;

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use self::{
    deref::{SchemaBudget, dereference_root},
    openai_strict::adapt_openai_strict,
    provider_strip::{adapt_gemini_or_vertex, adapt_generic, adapt_ollama},
};

/// Default maximum structural and `$ref` expansion depth.
pub const DEFAULT_MAX_SCHEMA_DEPTH: usize = 32;

/// Hard compile-time ceiling on schema nesting and `$ref` expansion depth (`<= 32`, `CS-37`).
pub const HARD_MAX_SCHEMA_DEPTH: usize = 32;

/// Default maximum number of JSON Schema nodes visited or emitted during adaptation.
pub const DEFAULT_MAX_SCHEMA_NODES: usize = 4_096;

/// Hard compile-time ceiling on visited/emitted JSON Schema nodes (`CS-37`).
pub const HARD_MAX_SCHEMA_NODES: usize = 16_384;

/// Default maximum serialized JSON output size in bytes (512 KiB).
pub const DEFAULT_MAX_SCHEMA_OUTPUT_BYTES: usize = 512 * 1024;

/// Hard compile-time ceiling on serialized JSON output size in bytes (2 MiB, `CS-37`).
pub const HARD_MAX_SCHEMA_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

/// Provider wire dialect targeted by [`adapt_tool_schema`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaTarget {
    /// `OpenAI` / Codex strict structured tool schema (`strict: true`).
    OpenAiStrict,
    /// Google Gemini Generative AI JSON Schema dialect.
    Gemini,
    /// Google Vertex AI JSON Schema dialect.
    Vertex,
    /// Ollama / local `OpenAI`-compatible JSON Schema dialect.
    Ollama,
    /// Generic provider schema with local `$ref` inlining and meta-annotation stripping.
    Generic,
}

impl SchemaTarget {
    /// Canonical lowercase name for diagnostics and telemetry.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiStrict => "open_ai_strict",
            Self::Gemini => "gemini",
            Self::Vertex => "vertex",
            Self::Ollama => "ollama",
            Self::Generic => "generic",
        }
    }
}

impl fmt::Display for SchemaTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Typed fail-closed errors returned by [`dereference_json_schema`] and [`adapt_tool_schema`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SchemaAdaptError {
    /// Root JSON Schema value was not a JSON object.
    #[error("tool schema root must be a JSON object, got {actual_kind}")]
    NonObjectRoot {
        /// JSON value kind observed at root.
        actual_kind: &'static str,
    },

    /// Caller configured a zero or out-of-range limit value.
    #[error(
        "invalid schema adaptation limit `{field}`: requested {requested}, hard max {hard_max}"
    )]
    InvalidLimit {
        /// Name of the invalid limit field.
        field: &'static str,
        /// Caller-supplied limit value.
        requested: usize,
        /// Hard compile-time maximum permitted for the field.
        hard_max: usize,
    },

    /// Nesting or `$ref` expansion exceeded `max_depth` (`<= 32`, `CS-37`).
    #[error("schema nesting or `$ref` expansion exceeded max depth of {max_depth}")]
    MaxDepthExceeded {
        /// Configured depth limit that was exceeded.
        max_depth: usize,
    },

    /// Schema traversal or expansion exceeded `max_nodes` (`CS-37`).
    #[error("schema traversal exceeded node limit of {max_nodes}")]
    NodeLimitExceeded {
        /// Configured node count limit that was exceeded.
        max_nodes: usize,
    },

    /// Serialized output exceeded `max_output_bytes` (`CS-37`).
    #[error("adapted schema output size {actual_bytes} exceeds limit of {max_bytes} bytes")]
    OutputSizeLimitExceeded {
        /// Configured maximum output size in bytes.
        max_bytes: usize,
        /// Observed or projected output size in bytes.
        actual_bytes: usize,
    },

    /// External, remote (`http://`, `https://`, `file://`), or non-fragment `$ref` rejected fail-closed.
    #[error("remote or external `$ref` `{reference}` is forbidden")]
    RemoteRefRejected {
        /// Rejected `$ref` string.
        reference: String,
    },

    /// Local `$ref` pointer was syntactically malformed or pointed to a non-object value.
    #[error("invalid local `$ref` pointer `{reference}`: {reason}")]
    InvalidRefPointer {
        /// Malformed `$ref` string.
        reference: String,
        /// Diagnostic failure detail.
        reason: String,
    },

    /// Local `$ref` pointer did not resolve to any definition in the root schema.
    #[error("unresolved local `$ref` pointer `{reference}`")]
    UnresolvedRef {
        /// Unresolvable `$ref` string.
        reference: String,
    },

    /// Recursive `$ref` cycle detected along the active expansion stack.
    #[error("cyclic `$ref` detected at `{reference}`")]
    RefCycleDetected {
        /// Reference participating in the cycle.
        reference: String,
    },

    /// Schema node cannot be represented validly in `OpenAI` strict mode.
    #[error("schema node at `{path}` is not representable in OpenAI strict mode: {reason}")]
    UnrepresentableStrictNode {
        /// Path within the schema where the unrepresentable node appeared.
        path: String,
        /// Explanation of why strict mode cannot represent the node.
        reason: String,
    },
}

/// Validated resource caps enforced during schema dereferencing and adaptation (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaAdaptLimits {
    /// Maximum nesting and `$ref` expansion depth (`1..=HARD_MAX_SCHEMA_DEPTH`).
    pub max_depth: usize,
    /// Maximum number of JSON nodes visited or materialized (`1..=HARD_MAX_SCHEMA_NODES`).
    pub max_nodes: usize,
    /// Maximum serialized output size in bytes (`1..=HARD_MAX_SCHEMA_OUTPUT_BYTES`).
    pub max_output_bytes: usize,
}

impl Default for SchemaAdaptLimits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_SCHEMA_DEPTH,
            max_nodes: DEFAULT_MAX_SCHEMA_NODES,
            max_output_bytes: DEFAULT_MAX_SCHEMA_OUTPUT_BYTES,
        }
    }
}

impl SchemaAdaptLimits {
    /// Validate and construct [`SchemaAdaptLimits`] bounded by compile-time hard caps (`CS-37`).
    pub fn new(
        max_depth: usize,
        max_nodes: usize,
        max_output_bytes: usize,
    ) -> Result<Self, SchemaAdaptError> {
        let limits = Self {
            max_depth,
            max_nodes,
            max_output_bytes,
        };
        limits.validate()?;
        Ok(limits)
    }

    pub(crate) fn validate(self) -> Result<(), SchemaAdaptError> {
        if self.max_depth == 0 || self.max_depth > HARD_MAX_SCHEMA_DEPTH {
            return Err(SchemaAdaptError::InvalidLimit {
                field: "max_depth",
                requested: self.max_depth,
                hard_max: HARD_MAX_SCHEMA_DEPTH,
            });
        }
        if self.max_nodes == 0 || self.max_nodes > HARD_MAX_SCHEMA_NODES {
            return Err(SchemaAdaptError::InvalidLimit {
                field: "max_nodes",
                requested: self.max_nodes,
                hard_max: HARD_MAX_SCHEMA_NODES,
            });
        }
        if self.max_output_bytes == 0 || self.max_output_bytes > HARD_MAX_SCHEMA_OUTPUT_BYTES {
            return Err(SchemaAdaptError::InvalidLimit {
                field: "max_output_bytes",
                requested: self.max_output_bytes,
                hard_max: HARD_MAX_SCHEMA_OUTPUT_BYTES,
            });
        }
        Ok(())
    }
}

/// Inline all local `$ref` pointers in `schema` using default resource caps, stripping
/// `$defs`/`definitions` and rejecting remote refs, cycles, and depth/node/output overflows
/// fail-closed.
pub fn dereference_json_schema(schema: &Value) -> Result<Value, SchemaAdaptError> {
    dereference_json_schema_with_limits(schema, SchemaAdaptLimits::default())
}

/// Inline all local `$ref` pointers in `schema` under explicit [`SchemaAdaptLimits`].
pub fn dereference_json_schema_with_limits(
    schema: &Value,
    limits: SchemaAdaptLimits,
) -> Result<Value, SchemaAdaptError> {
    limits.validate()?;
    let output = dereference_root(schema, limits)?;
    enforce_final_output_bytes(&output, limits.max_output_bytes)?;
    Ok(output)
}

/// Dereference and adapt a canonical tool JSON Schema for `target` using default resource caps.
pub fn adapt_tool_schema(schema: &Value, target: SchemaTarget) -> Result<Value, SchemaAdaptError> {
    adapt_tool_schema_with_limits(schema, target, SchemaAdaptLimits::default())
}

/// Dereference and adapt a canonical tool JSON Schema for `target` under explicit
/// [`SchemaAdaptLimits`].
pub fn adapt_tool_schema_with_limits(
    schema: &Value,
    target: SchemaTarget,
    limits: SchemaAdaptLimits,
) -> Result<Value, SchemaAdaptError> {
    limits.validate()?;
    let dereferenced = dereference_root(schema, limits)?;
    let mut budget = SchemaBudget::new(limits);
    let adapted = match target {
        SchemaTarget::OpenAiStrict => adapt_openai_strict(&dereferenced, limits, &mut budget)?,
        SchemaTarget::Gemini => adapt_gemini_or_vertex(&dereferenced, limits, &mut budget, false)?,
        SchemaTarget::Vertex => adapt_gemini_or_vertex(&dereferenced, limits, &mut budget, true)?,
        SchemaTarget::Ollama => adapt_ollama(&dereferenced, limits, &mut budget)?,
        SchemaTarget::Generic => adapt_generic(&dereferenced, limits, &mut budget)?,
    };
    enforce_final_output_bytes(&adapted, limits.max_output_bytes)?;
    Ok(adapted)
}

pub(crate) fn value_kind_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn enforce_final_output_bytes(
    value: &Value,
    max_output_bytes: usize,
) -> Result<(), SchemaAdaptError> {
    let serialized =
        serde_json::to_vec(value).map_err(|_| SchemaAdaptError::OutputSizeLimitExceeded {
            max_bytes: max_output_bytes,
            actual_bytes: usize::MAX,
        })?;
    if serialized.len() > max_output_bytes {
        return Err(SchemaAdaptError::OutputSizeLimitExceeded {
            max_bytes: max_output_bytes,
            actual_bytes: serialized.len(),
        });
    }
    Ok(())
}
