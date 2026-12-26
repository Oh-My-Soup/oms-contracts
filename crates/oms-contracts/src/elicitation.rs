//! Interactive MCP form elicitation DTOs (`HostUiPort`-only, `R16`).
//!
//! # Security Boundary (`R16`)
//! Every type in this module is strictly bound to ordinary non-security-sensitive
//! frontend interactions over `HostUiPort` (Slot 6). Elicitation requests and responses
//! MUST NEVER travel over `TrustedTuiApprovalChannel` (`TrustedApprovalChannel`) and MUST
//! NEVER carry capability approvals, policy overrides, or [`crate::AuthorizationBinding`]
//! tokens. Unprivileged frontends may render and answer form elicitations, whereas
//! capability grants remain isolated exclusively on the trusted approval channel.
//!
//! All schemas, fields, choices, and submitted values enforce strict fail-closed depth,
//! cardinality, numeric finiteness, and byte-length bounds (`CS-34`, `CS-37`) on both
//! construction and deserialization.

mod validation;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize, de};

use self::validation::{
    deserialize_bounded_choices, deserialize_bounded_fields, deserialize_bounded_string_vec,
    validate_field_kind, validate_identifier, validate_non_empty_text, validate_response_map,
};
use crate::{
    error::ContractError,
    wit::{
        MAX_ELICITATION_FIELD_TEXT_BYTES, MAX_ELICITATION_FIELDS, MAX_ELICITATION_MESSAGE_BYTES,
        MAX_ELICITATION_SCHEMA_DEPTH,
    },
};

/// Explicit channel discriminant proving an MCP form elicitation travels exclusively over
/// `HostUiPort` and NEVER over `TrustedTuiApprovalChannel` (`R16`).
///
/// The single-variant representation guarantees at both the Rust type level and the
/// deserialization boundary that no elicitation payload can target the trusted approval
/// channel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElicitationChannel {
    /// Ordinary non-security-sensitive interactive UI surface (`HostUiPort`, Slot 6).
    #[default]
    HostUiPort,
}

impl ElicitationChannel {
    /// Canonical wire identifier for the `HostUiPort` surface.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostUiPort => "host_ui_port",
        }
    }
}

/// Supported JSON Schema string formats for an interactive MCP elicitation input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ElicitationStringFormat {
    /// Email address string (`email`).
    Email,
    /// Uniform resource identifier (`uri`).
    Uri,
    /// RFC 3339 full calendar date (`date`).
    Date,
    /// RFC 3339 date-time with timezone offset (`date-time`).
    DateTime,
}

/// A titled choice option within a single-select or multi-select [`ElicitationField`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ElicitationChoice {
    /// Wire value submitted when the user selects this choice.
    pub value: String,
    /// Optional human-readable label displayed in the UI control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawElicitationChoice {
    value: String,
    #[serde(default)]
    title: Option<String>,
}

impl ElicitationChoice {
    /// Construct and validate a bounded [`ElicitationChoice`].
    pub fn new(value: impl Into<String>, title: Option<String>) -> Result<Self, ContractError> {
        let choice = Self {
            value: value.into(),
            title,
        };
        choice.validate()?;
        Ok(choice)
    }

    /// Re-validate choice value and optional display label fail-closed.
    pub fn validate(&self) -> Result<(), ContractError> {
        validate_non_empty_text(
            "elicitation.choice.value",
            &self.value,
            MAX_ELICITATION_FIELD_TEXT_BYTES,
        )?;
        if let Some(title) = &self.title {
            validate_non_empty_text(
                "elicitation.choice.title",
                title,
                MAX_ELICITATION_FIELD_TEXT_BYTES,
            )?;
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for ElicitationChoice {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawElicitationChoice::deserialize(deserializer)?;
        let choice = Self {
            value: raw.value,
            title: raw.title,
        };
        choice.validate().map_err(de::Error::custom)?;
        Ok(choice)
    }
}

/// Typed schema definition of one interactive [`ElicitationField`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ElicitationFieldKind {
    /// Free-text or single-choice string input.
    String {
        /// Minimum allowed string length in characters.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_length: Option<u32>,
        /// Maximum allowed string length in characters.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_length: Option<u32>,
        /// Optional semantic string format hint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        format: Option<ElicitationStringFormat>,
        /// Optional closed list of selectable choices (when non-empty, renders as a select control).
        #[serde(
            default,
            skip_serializing_if = "Vec::is_empty",
            deserialize_with = "deserialize_bounded_choices"
        )]
        choices: Vec<ElicitationChoice>,
        /// Optional default string value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default: Option<String>,
    },
    /// Finite floating-point numeric input.
    Number {
        /// Inclusive lower bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        minimum: Option<f64>,
        /// Inclusive upper bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        maximum: Option<f64>,
        /// Optional default numeric value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default: Option<f64>,
    },
    /// Signed 64-bit integer input.
    Integer {
        /// Inclusive lower bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        minimum: Option<i64>,
        /// Inclusive upper bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        maximum: Option<i64>,
        /// Optional default integer value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default: Option<i64>,
    },
    /// Boolean yes/no choice.
    Boolean {
        /// Optional default boolean value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default: Option<bool>,
    },
    /// Multi-select list of string choices.
    MultiSelect {
        /// Minimum number of items that must be selected.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_items: Option<u32>,
        /// Maximum number of items that may be selected.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_items: Option<u32>,
        /// Non-empty closed list of selectable choices.
        #[serde(deserialize_with = "deserialize_bounded_choices")]
        choices: Vec<ElicitationChoice>,
        /// Optional default selected choice values.
        #[serde(
            default,
            skip_serializing_if = "Vec::is_empty",
            deserialize_with = "deserialize_bounded_string_vec"
        )]
        default: Vec<String>,
    },
    /// Bounded nested field group (depth-limited to [`MAX_ELICITATION_SCHEMA_DEPTH`]).
    Group {
        /// Nested field schema.
        schema: Box<ElicitationSchema>,
    },
}

/// One named field within an [`ElicitationSchema`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ElicitationField {
    /// Stable wire key for this field in the submitted form object.
    pub name: String,
    /// Optional human-readable field heading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Optional explanatory help text shown beside the input control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether the user must provide a value for this field before submitting.
    #[serde(default)]
    pub required: bool,
    /// Typed schema constraint and control kind for this field.
    pub kind: ElicitationFieldKind,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawElicitationField {
    name: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    required: bool,
    kind: ElicitationFieldKind,
}

impl ElicitationField {
    /// Construct and validate an [`ElicitationField`].
    pub fn new(
        name: impl Into<String>,
        kind: ElicitationFieldKind,
        required: bool,
    ) -> Result<Self, ContractError> {
        let field = Self {
            name: name.into(),
            title: None,
            description: None,
            required,
            kind,
        };
        field.validate()?;
        Ok(field)
    }

    /// Attach a validated display title to this field.
    pub fn with_title(mut self, title: impl Into<String>) -> Result<Self, ContractError> {
        let text = title.into();
        validate_non_empty_text(
            "elicitation.field.title",
            &text,
            MAX_ELICITATION_FIELD_TEXT_BYTES,
        )?;
        self.title = Some(text);
        Ok(self)
    }

    /// Attach a validated help description to this field.
    pub fn with_description(
        mut self,
        description: impl Into<String>,
    ) -> Result<Self, ContractError> {
        let text = description.into();
        validate_non_empty_text(
            "elicitation.field.description",
            &text,
            MAX_ELICITATION_FIELD_TEXT_BYTES,
        )?;
        self.description = Some(text);
        Ok(self)
    }

    /// Re-validate this field (including nested group depth/field caps) fail-closed.
    pub fn validate(&self) -> Result<(), ContractError> {
        let mut total_fields: usize = 0;
        self.validate_at_depth(1, &mut total_fields)
    }

    fn validate_at_depth(
        &self,
        depth: usize,
        total_fields: &mut usize,
    ) -> Result<(), ContractError> {
        if depth > MAX_ELICITATION_SCHEMA_DEPTH {
            return Err(ContractError::SchemaLimitExceeded {
                field: "elicitation.schema.depth",
                max: MAX_ELICITATION_SCHEMA_DEPTH,
                actual: depth,
            });
        }
        validate_identifier("elicitation.field.name", &self.name)?;
        if let Some(title) = &self.title {
            validate_non_empty_text(
                "elicitation.field.title",
                title,
                MAX_ELICITATION_FIELD_TEXT_BYTES,
            )?;
        }
        if let Some(description) = &self.description {
            validate_non_empty_text(
                "elicitation.field.description",
                description,
                MAX_ELICITATION_FIELD_TEXT_BYTES,
            )?;
        }
        *total_fields = total_fields
            .checked_add(1)
            .ok_or(ContractError::SchemaLimitExceeded {
                field: "elicitation.schema.fields",
                max: MAX_ELICITATION_FIELDS,
                actual: usize::MAX,
            })?;
        if *total_fields > MAX_ELICITATION_FIELDS {
            return Err(ContractError::SchemaLimitExceeded {
                field: "elicitation.schema.fields",
                max: MAX_ELICITATION_FIELDS,
                actual: *total_fields,
            });
        }
        validate_field_kind(&self.kind, depth, total_fields)
    }
}

impl<'de> Deserialize<'de> for ElicitationField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawElicitationField::deserialize(deserializer)?;
        let field = Self {
            name: raw.name,
            title: raw.title,
            description: raw.description,
            required: raw.required,
            kind: raw.kind,
        };
        field.validate().map_err(de::Error::custom)?;
        Ok(field)
    }
}

/// Bounded interactive form schema requested by an MCP server over `HostUiPort` (`R16`).
///
/// Enforces:
/// - Unique field names per schema level.
/// - At most [`MAX_ELICITATION_FIELDS`] total fields across the entire schema tree.
/// - At most [`MAX_ELICITATION_SCHEMA_DEPTH`] nesting depth for [`ElicitationFieldKind::Group`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ElicitationSchema {
    /// Ordered form fields presented to the user.
    pub fields: Vec<ElicitationField>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawElicitationSchema {
    #[serde(deserialize_with = "deserialize_bounded_fields")]
    fields: Vec<ElicitationField>,
}

impl ElicitationSchema {
    /// Construct and validate a bounded [`ElicitationSchema`].
    pub fn new(fields: Vec<ElicitationField>) -> Result<Self, ContractError> {
        let schema = Self { fields };
        schema.validate()?;
        Ok(schema)
    }

    /// Re-validate depth, field count, uniqueness, and per-field invariants fail-closed.
    pub fn validate(&self) -> Result<(), ContractError> {
        let mut total_fields: usize = 0;
        self.validate_at_depth(1, &mut total_fields)
    }

    /// Look up a top-level field by wire name.
    pub fn field(&self, name: &str) -> Option<&ElicitationField> {
        self.fields.iter().find(|entry| entry.name == name)
    }

    /// Return the total number of fields across this schema and any nested groups.
    pub fn total_field_count(&self) -> usize {
        self.fields.iter().fold(0usize, |acc, field| {
            let nested = match &field.kind {
                ElicitationFieldKind::Group { schema } => schema.total_field_count(),
                _ => 0,
            };
            acc.saturating_add(1).saturating_add(nested)
        })
    }

    /// Return the observed nesting depth of this schema (`1` for a flat field list).
    pub fn depth(&self) -> usize {
        let deepest_child = self
            .fields
            .iter()
            .map(|field| match &field.kind {
                ElicitationFieldKind::Group { schema } => schema.depth(),
                _ => 0,
            })
            .max()
            .unwrap_or(0);
        1usize.saturating_add(deepest_child)
    }

    fn validate_at_depth(
        &self,
        depth: usize,
        total_fields: &mut usize,
    ) -> Result<(), ContractError> {
        if depth > MAX_ELICITATION_SCHEMA_DEPTH {
            return Err(ContractError::SchemaLimitExceeded {
                field: "elicitation.schema.depth",
                max: MAX_ELICITATION_SCHEMA_DEPTH,
                actual: depth,
            });
        }
        if self.fields.len() > MAX_ELICITATION_FIELDS {
            return Err(ContractError::SchemaLimitExceeded {
                field: "elicitation.schema.fields",
                max: MAX_ELICITATION_FIELDS,
                actual: self.fields.len(),
            });
        }
        let mut seen_names = BTreeSet::new();
        for field in &self.fields {
            if !seen_names.insert(field.name.as_str()) {
                return Err(ContractError::InvalidParameter {
                    field: "elicitation.schema.fields",
                    reason: format!("duplicate elicitation field name `{}`", field.name),
                });
            }
            field.validate_at_depth(depth, total_fields)?;
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for ElicitationSchema {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawElicitationSchema::deserialize(deserializer)?;
        let schema = Self { fields: raw.fields };
        schema.validate().map_err(de::Error::custom)?;
        Ok(schema)
    }
}

/// Interactive MCP form elicitation request delivered exclusively over `HostUiPort` (`R16`).
///
/// **NEVER** delivered over `TrustedTuiApprovalChannel` (`TrustedApprovalChannel`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ElicitationRequestDto {
    /// Stable request correlation identifier.
    pub request_id: String,
    /// Display identifier of the MCP server requesting user input.
    pub server_name: String,
    /// Server-supplied prompt message explaining what is requested and why.
    pub message: String,
    /// Bounded schema defining the form fields to render.
    pub requested_schema: ElicitationSchema,
    /// Explicit channel binding proving `HostUiPort`-only delivery (`R16`).
    #[serde(default)]
    pub channel: ElicitationChannel,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawElicitationRequestDto {
    request_id: String,
    server_name: String,
    message: String,
    requested_schema: ElicitationSchema,
    #[serde(default)]
    channel: ElicitationChannel,
}

impl ElicitationRequestDto {
    /// Construct and validate a `HostUiPort`-only [`ElicitationRequestDto`].
    pub fn new(
        request_id: impl Into<String>,
        server_name: impl Into<String>,
        message: impl Into<String>,
        requested_schema: ElicitationSchema,
    ) -> Result<Self, ContractError> {
        let request = Self {
            request_id: request_id.into(),
            server_name: server_name.into(),
            message: message.into(),
            requested_schema,
            channel: ElicitationChannel::HostUiPort,
        };
        request.validate()?;
        Ok(request)
    }

    /// Re-validate all request bounds and nested schema constraints fail-closed.
    pub fn validate(&self) -> Result<(), ContractError> {
        validate_identifier("elicitation.request_id", &self.request_id)?;
        validate_identifier("elicitation.server_name", &self.server_name)?;
        validate_non_empty_text(
            "elicitation.message",
            &self.message,
            MAX_ELICITATION_MESSAGE_BYTES,
        )?;
        self.requested_schema.validate()
    }
}

impl<'de> Deserialize<'de> for ElicitationRequestDto {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawElicitationRequestDto::deserialize(deserializer)?;
        let request = Self {
            request_id: raw.request_id,
            server_name: raw.server_name,
            message: raw.message,
            requested_schema: raw.requested_schema,
            channel: raw.channel,
        };
        request.validate().map_err(de::Error::custom)?;
        Ok(request)
    }
}

/// Terminal user action closing an interactive MCP form elicitation (`HostUiPort`-only, `R16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElicitationActionDto {
    /// User accepted and submitted form content.
    Accept,
    /// User explicitly declined to provide the requested information.
    Decline,
    /// User dismissed or cancelled the form without answering.
    Cancel,
}

/// Typed value submitted for one [`ElicitationField`] inside an accepted [`ElicitationResponseDto`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ElicitationFieldValue {
    /// Submitted string value.
    String(String),
    /// Submitted finite floating-point number.
    Number(f64),
    /// Submitted signed integer.
    Integer(i64),
    /// Submitted boolean choice.
    Boolean(bool),
    /// Submitted list of selected choice values.
    MultiSelect(Vec<String>),
    /// Submitted nested group values.
    Group(BTreeMap<String, Self>),
}

/// Frontend reply to an [`ElicitationRequestDto`] returned exclusively over `HostUiPort` (`R16`).
///
/// Enforces fail-closed invariants:
/// - [`ElicitationActionDto::Accept`] MUST include `content: Some(...)`.
/// - [`ElicitationActionDto::Decline`] and [`ElicitationActionDto::Cancel`] MUST have
///   `content: None`.
/// - Submitted values respect bounded depth, field counts, finiteness, and byte lengths.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ElicitationResponseDto {
    /// Correlation identifier matching [`ElicitationRequestDto::request_id`].
    pub request_id: String,
    /// User disposition for the elicitation dialog.
    pub action: ElicitationActionDto,
    /// Submitted field values (present if and only if `action == ElicitationActionDto::Accept`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<BTreeMap<String, ElicitationFieldValue>>,
    /// Explicit channel binding proving `HostUiPort`-only delivery (`R16`).
    #[serde(default)]
    pub channel: ElicitationChannel,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawElicitationResponseDto {
    request_id: String,
    action: ElicitationActionDto,
    #[serde(default)]
    content: Option<BTreeMap<String, ElicitationFieldValue>>,
    #[serde(default)]
    channel: ElicitationChannel,
}

impl ElicitationResponseDto {
    /// Construct and validate an accepted [`ElicitationResponseDto`] with form content.
    pub fn accept(
        request_id: impl Into<String>,
        content: BTreeMap<String, ElicitationFieldValue>,
    ) -> Result<Self, ContractError> {
        let response = Self {
            request_id: request_id.into(),
            action: ElicitationActionDto::Accept,
            content: Some(content),
            channel: ElicitationChannel::HostUiPort,
        };
        response.validate()?;
        Ok(response)
    }

    /// Construct and validate a declined [`ElicitationResponseDto`].
    pub fn decline(request_id: impl Into<String>) -> Result<Self, ContractError> {
        let response = Self {
            request_id: request_id.into(),
            action: ElicitationActionDto::Decline,
            content: None,
            channel: ElicitationChannel::HostUiPort,
        };
        response.validate()?;
        Ok(response)
    }

    /// Construct and validate a cancelled [`ElicitationResponseDto`].
    pub fn cancel(request_id: impl Into<String>) -> Result<Self, ContractError> {
        let response = Self {
            request_id: request_id.into(),
            action: ElicitationActionDto::Cancel,
            content: None,
            channel: ElicitationChannel::HostUiPort,
        };
        response.validate()?;
        Ok(response)
    }

    /// Re-validate action/content coupling and value bounds fail-closed.
    pub fn validate(&self) -> Result<(), ContractError> {
        validate_identifier("elicitation.response.request_id", &self.request_id)?;
        match (self.action, &self.content) {
            (ElicitationActionDto::Accept, Some(values)) => {
                let mut total_entries: usize = 0;
                validate_response_map(values, 1, &mut total_entries)
            }
            (ElicitationActionDto::Accept, None) => Err(ContractError::InvalidParameter {
                field: "elicitation.response.content",
                reason: "accepted elicitation response must include a content map".to_owned(),
            }),
            (ElicitationActionDto::Decline | ElicitationActionDto::Cancel, Some(_)) => {
                Err(ContractError::InvalidParameter {
                    field: "elicitation.response.content",
                    reason: "declined or cancelled elicitation response must not include content"
                        .to_owned(),
                })
            }
            (ElicitationActionDto::Decline | ElicitationActionDto::Cancel, None) => Ok(()),
        }
    }
}

impl<'de> Deserialize<'de> for ElicitationResponseDto {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawElicitationResponseDto::deserialize(deserializer)?;
        let response = Self {
            request_id: raw.request_id,
            action: raw.action,
            content: raw.content,
            channel: raw.channel,
        };
        response.validate().map_err(de::Error::custom)?;
        Ok(response)
    }
}
