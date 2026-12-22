//! Stable typed identities, cryptographic digests, and lexically validated resource paths
//! (RFC-0001 §2.2, §3.1, §4.4, §5.2).
//!
//! All numeric identifiers use checked, non-wrapping arithmetic and are strictly
//! non-interchangeable types. Resource paths avoid raw OS `PathBuf`s and enforce
//! lexical containment without `..`, absolute roots, backslashes, or NUL bytes.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ContractError;

macro_rules! define_checked_u64_id {
    ($(#[$meta:meta])* $name:ident, $label:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(u64);

        impl $name {
            /// Construct a typed identifier from a `u64` value.
            pub const fn new(value: u64) -> Self {
                Self(value)
            }

            /// First non-zero identifier (`1`).
            pub const fn initial() -> Self {
                Self(1)
            }

            /// Return the underlying raw `u64`.
            pub const fn as_u64(self) -> u64 {
                self.0
            }

            /// Allocate the next identifier using checked non-wrapping arithmetic.
            ///
            /// Per RFC-0001 §2.2 & §3.1, identities never wrap or get reused.
            pub fn checked_next(self) -> Result<Self, ContractError> {
                self.0
                    .checked_add(1)
                    .map(Self)
                    .ok_or(ContractError::IdOverflow($label))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}:{}", $label, self.0)
            }
        }
    };
}

// All 14 stable typed numeric identifiers from RFC-0001 §2.2.
define_checked_u64_id!(
    /// Unique identifier for an engine instance / writer identity.
    EngineId,
    "engine"
);
define_checked_u64_id!(
    /// Unique identifier for a persisted conversation session.
    SessionId,
    "session"
);
define_checked_u64_id!(
    /// Unique identifier for a conversation branch within a session.
    BranchId,
    "branch"
);
define_checked_u64_id!(
    /// Unique identifier for a single user-initiated execution run.
    RunId,
    "run"
);
define_checked_u64_id!(
    /// Unique identifier for an agent turn within a run.
    TurnId,
    "turn"
);
define_checked_u64_id!(
    /// Unique identifier for an attempt of a turn or retryable step.
    AttemptId,
    "attempt"
);
define_checked_u64_id!(
    /// Unique identifier for a tool execution batch within a turn.
    BatchId,
    "batch"
);
define_checked_u64_id!(
    /// OMS-internal unique tool call identifier (journal primary key; distinct from provider call ID).
    LogicalCallId,
    "logical_call"
);
define_checked_u64_id!(
    /// Unique identifier for a linearized external effect in the Execution Journal.
    EffectId,
    "effect"
);
define_checked_u64_id!(
    /// Monotonic fencing epoch for session write leases (checked at broker pre-I/O & storage commit).
    LeaseEpoch,
    "lease_epoch"
);
define_checked_u64_id!(
    /// Monotonic epoch incremented on policy changes; invalidates stale approvals.
    PolicyEpoch,
    "policy_epoch"
);
define_checked_u64_id!(
    /// Monotonic epoch incremented on capability grant/revocation changes.
    CapabilityEpoch,
    "capability_epoch"
);
define_checked_u64_id!(
    /// Unique identifier for a spawned module process or instance.
    ModuleInstanceId,
    "module_instance"
);
define_checked_u64_id!(
    /// Monotonic epoch per RPC connection; rejects stale post-restart frames.
    ConnectionEpoch,
    "connection_epoch"
);

/// Maximum byte length of bounded string identifiers for WIT compatibility.
pub const MAX_BOUNDED_ID_LEN: usize = 256;

macro_rules! define_bounded_string_id {
    ($(#[$meta:meta])* $name:ident, $field:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Create a validated non-empty, bounded string identifier.
            pub fn new(value: impl Into<String>) -> Result<Self, ContractError> {
                let id = value.into();
                if id.is_empty() {
                    return Err(ContractError::InvalidIdentifier {
                        field: $field,
                        reason: "must not be empty".to_owned(),
                    });
                }
                if id.len() > MAX_BOUNDED_ID_LEN {
                    return Err(ContractError::InvalidIdentifier {
                        field: $field,
                        reason: format!("length {} exceeds max {}", id.len(), MAX_BOUNDED_ID_LEN),
                    });
                }
                if id.bytes().any(|byte| byte == 0) {
                    return Err(ContractError::InvalidIdentifier {
                        field: $field,
                        reason: "must not contain NUL bytes".to_owned(),
                    });
                }
                Ok(Self(id))
            }

            /// Borrow the underlying string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let raw = String::deserialize(deserializer)?;
                Self::new(raw).map_err(serde::de::Error::custom)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

define_bounded_string_id!(
    /// Cryptographic trust root identifier of a module store (distinct from local store aliases).
    StoreTrustRootId,
    "store_trust_root_id"
);
define_bounded_string_id!(
    /// Cryptographically delegated publisher identity within a store.
    PublisherId,
    "publisher_id"
);
define_bounded_string_id!(
    /// Canonical module identifier (e.g. `"oms-tool-files"`).
    ModuleId,
    "module_id"
);
define_bounded_string_id!(
    /// Target triple (e.g. `"x86_64-unknown-linux-gnu"` or `"wasm32-wasip2"`).
    TargetTriple,
    "target_triple"
);
define_bounded_string_id!(
    /// Opaque host-brokered resource handle (e.g. an authorized root directory handle, NOT a raw OS path).
    ResourceHandleId,
    "resource_handle_id"
);
define_bounded_string_id!(
    /// Opaque host-brokered secret handle (never raw secret bytes).
    SecretHandleId,
    "secret_handle_id"
);
define_bounded_string_id!(
    /// Content-addressed or storage-scoped immutable blob reference.
    BlobRef,
    "blob_ref"
);
define_bounded_string_id!(
    /// Provider-assigned native tool call correlation ID (distinct from `LogicalCallId`).
    ProviderCallId,
    "provider_call_id"
);
define_bounded_string_id!(
    /// Provider-assigned native item ID (e.g. `OpenAI` Responses item ID).
    ProviderItemId,
    "provider_item_id"
);
define_bounded_string_id!(
    /// Remote provider conversation ID (distinct from local `SessionId`).
    ConversationId,
    "conversation_id"
);
define_bounded_string_id!(
    /// Provider account affinity tag (RFC-0001 §4.4 subagent cache isolation).
    ProviderAccountAffinity,
    "provider_account_affinity"
);
define_bounded_string_id!(
    /// Prompt cache routing key (distinct from credentials and authorization domain).
    PromptCacheRoutingKey,
    "prompt_cache_routing_key"
);
define_bounded_string_id!(
    /// Prompt prefix fingerprint for cache sharing compatibility checks.
    PromptPrefixFingerprint,
    "prompt_prefix_fingerprint"
);
define_bounded_string_id!(
    /// Authorization domain identifier (processes are never reused across incompatible domains).
    AuthorizationDomain,
    "authorization_domain"
);
define_bounded_string_id!(
    /// Deterministic idempotency key (e.g. `(exchange_id, module_id)` for retention outbox).
    IdempotencyKey,
    "idempotency_key"
);

/// Validate and normalize a 64-character lowercase SHA-256 hex digest.
fn validate_sha256_hex(hex: &str) -> Result<String, ContractError> {
    if hex.len() != 64 {
        return Err(ContractError::InvalidDigest(format!(
            "expected 64 hex chars, got {}",
            hex.len()
        )));
    }
    if !hex
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ContractError::InvalidDigest(
            "digest must contain only lowercase hexadecimal characters [0-9a-f]".to_owned(),
        ));
    }
    Ok(hex.to_owned())
}

fn sha256_hex_of(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "writing into a String cannot fail"
        )]
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Cryptographic SHA-256 digest of an immutable module artifact.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ArtifactDigest(String);

impl ArtifactDigest {
    /// Construct from a validated 64-character lowercase hex SHA-256 string.
    pub fn from_hex(hex: impl AsRef<str>) -> Result<Self, ContractError> {
        validate_sha256_hex(hex.as_ref()).map(Self)
    }

    /// Compute the SHA-256 `ArtifactDigest` of raw bytes.
    pub fn sha256_of(bytes: &[u8]) -> Self {
        Self(sha256_hex_of(bytes))
    }

    /// Return the 64-character lowercase hex digest string.
    pub fn as_hex(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for ArtifactDigest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_hex(&raw).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for ArtifactDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.0)
    }
}

/// Cryptographic SHA-256 digest of immutable content (rendered prompt, finalized op, plan, blob).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ContentDigest(String);

impl ContentDigest {
    /// Construct from a validated 64-character lowercase hex SHA-256 string.
    pub fn from_hex(hex: impl AsRef<str>) -> Result<Self, ContractError> {
        validate_sha256_hex(hex.as_ref()).map(Self)
    }

    /// Compute the SHA-256 `ContentDigest` of raw bytes.
    pub fn sha256_of(bytes: &[u8]) -> Self {
        Self(sha256_hex_of(bytes))
    }

    /// Return the 64-character lowercase hex digest string.
    pub fn as_hex(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for ContentDigest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_hex(&raw).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.0)
    }
}

/// Lexically validated, strictly relative, slash-separated resource path scoped to a
/// [`ResourceHandleId`].
///
/// Rejects:
/// - Leading `/` (absolute paths)
/// - Backslashes `\`
/// - NUL bytes `\0`
/// - Parent traversal segments (`..`)
/// - Current-directory segments (`.`)
/// - Empty path segments (`a//b` or trailing `/`)
/// - Windows drive prefixes (`C:...`)
/// - On Windows: segments with `:`, which names a data stream of a file (`a.txt:b`), and segments
///   that end in a dot or a space, which Windows drops
///
/// Two paths that differ in case are different values, also where they lead to the same file. A
/// grant for `src` therefore does not cover `SRC`.
///
/// An empty path `""` is represented by `RelativeResourcePath::root()` and refers
/// to the root of the bound [`ResourceHandleId`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct RelativeResourcePath(String);

impl RelativeResourcePath {
    /// Maximum allowed length in bytes for a relative resource path.
    pub const MAX_LEN: usize = 4096;

    /// The empty relative path referring to the root of the bound resource handle.
    pub fn root() -> Self {
        Self(String::new())
    }

    /// Validate and construct a relative resource path.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, ContractError> {
        let path = raw.as_ref();
        if path.is_empty() {
            return Ok(Self(String::new()));
        }
        if path.len() > Self::MAX_LEN {
            return Err(ContractError::InvalidRelativePath(format!(
                "path length {} exceeds max {}",
                path.len(),
                Self::MAX_LEN
            )));
        }
        if path.bytes().any(|byte| byte == 0) {
            return Err(ContractError::InvalidRelativePath(
                "path must not contain NUL bytes".to_owned(),
            ));
        }
        if path.starts_with('/') {
            return Err(ContractError::InvalidRelativePath(
                "absolute paths starting with `/` are forbidden".to_owned(),
            ));
        }
        if path.contains('\\') {
            return Err(ContractError::InvalidRelativePath(
                "backslashes `\\` are forbidden; use `/` separators".to_owned(),
            ));
        }
        if matches!(path.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic()) {
            return Err(ContractError::InvalidRelativePath(
                "drive-qualified paths are forbidden".to_owned(),
            ));
        }
        for segment in path.split('/') {
            if segment.is_empty() {
                return Err(ContractError::InvalidRelativePath(
                    "empty path segments (`//` or trailing `/`) are forbidden".to_owned(),
                ));
            }
            if segment == "." || segment == ".." {
                return Err(ContractError::InvalidRelativePath(format!(
                    "traversal or dot segment `{segment}` is forbidden"
                )));
            }
            if cfg!(windows) && (segment.contains(':') || segment.ends_with(['.', ' '])) {
                return Err(ContractError::InvalidRelativePath(format!(
                    "segment `{segment}` is another name of a file on Windows"
                )));
            }
        }
        Ok(Self(path.to_owned()))
    }

    /// Borrow the validated relative path string (empty string means handle root).
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if this path points to the handle root (`""`).
    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterate over validated path segments.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|segment| !segment.is_empty())
    }
}

impl<'de> Deserialize<'de> for RelativeResourcePath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for RelativeResourcePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            f.write_str(".")
        } else {
            f.write_str(&self.0)
        }
    }
}

/// Unified durable effect lifecycle states (RFC-0001 §2.2, B1, B3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectLifecycleState {
    /// Untrusted proposal received from provider or caller.
    Proposed,
    /// Schema validated, immutable middleware applied, handles resolved (zero unauthorized IO).
    Prepared,
    /// Policy + trusted approval bound to finalized op, resolved handles, and epochs.
    Authorized,
    /// Durable journal write (`MayHaveDispatched`) committed prior to external IO.
    DispatchCommitted,
    /// Broker revalidated auth + `lease_epoch` and began external IO.
    Dispatched,
    /// Terminal success result durably recorded.
    Completed,
    /// Deterministic failure durably recorded.
    Failed,
    /// Policy, user, or broker pre-IO denial (authoritative non-execution).
    Denied,
    /// Aborted with authoritative proof of non-execution.
    Cancelled,
    /// Crash/disconnect/timeout or unverified cancel without proof of non-execution.
    OutcomeUnknown,
    /// Atomically adopted into the Canonical Transcript (at-most-once terminal adoption).
    Recorded,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_name_of_a_file_is_refused_on_windows() {
        for path in [
            "a.txt:hidden",
            "a.txt::$DATA",
            "dir::$INDEX_ALLOCATION/a.txt",
            "dir./a.txt",
            "a.txt ",
        ] {
            assert_eq!(
                RelativeResourcePath::parse(path).is_err(),
                cfg!(windows),
                "{path}"
            );
        }
        assert!(RelativeResourcePath::parse(".hidden/a.b.txt").is_ok());
    }
}
