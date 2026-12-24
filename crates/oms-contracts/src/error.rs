//! Pure domain error types for `oms-contracts`.

use thiserror::Error;

/// Errors produced when validating or constructing `oms-contracts` domain types.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ContractError {
    /// Checked non-wrapping identifier counter overflowed `u64::MAX`.
    #[error("checked identifier overflow for {0}; identities are never wrapped or reused")]
    IdOverflow(&'static str),

    /// Identifier value is zero where a non-zero identity is required.
    #[error("identifier {0} must be non-zero")]
    ZeroIdentifier(&'static str),

    /// Cryptographic digest string is malformed (must be 64 lowercase hex characters for SHA-256).
    #[error("invalid SHA-256 digest: {0}")]
    InvalidDigest(String),

    /// Relative resource path failed lexical containment validation.
    #[error("invalid relative resource path: {0}")]
    InvalidRelativePath(String),

    /// Opaque handle or identifier string is empty or exceeds WIT-compatible length bounds.
    #[error("invalid identifier `{field}`: {reason}")]
    InvalidIdentifier { field: &'static str, reason: String },

    /// Model or request parameter failed domain validation.
    #[error("invalid parameter `{field}`: {reason}")]
    InvalidParameter { field: &'static str, reason: String },

    /// Module manifest validation failed.
    #[error("invalid module manifest: {0}")]
    InvalidManifest(String),

    /// Prompt injection delivery state invariant violated (RFC-0001 §2.2 / §4.4).
    #[error("invalid delivery state invariant: {0}")]
    InvalidDeliveryState(String),

    /// Bounded collection limit exceeded (WIT-compatible design guardrail).
    #[error("schema limit exceeded for `{field}`: max {max}, got {actual}")]
    SchemaLimitExceeded {
        field: &'static str,
        max: usize,
        actual: usize,
    },

    /// A module, peer or stored record uses a version that this release cannot handle.
    #[error("incompatible {subject} version {found}: this release supports {supported}")]
    IncompatibleVersion {
        subject: &'static str,
        found: String,
        supported: String,
    },

    /// TOML deserialization or serialization failed.
    #[error("TOML manifest error: {0}")]
    TomlError(String),
}
