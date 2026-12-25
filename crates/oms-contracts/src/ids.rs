//! Stable typed identities, cryptographic digests, and lexically validated resource paths
//! (RFC-0001 §2.2, §3.1, §4.4, §5.2).
//!
//! All numeric identifiers use checked, non-wrapping arithmetic and are strictly
//! non-interchangeable types. Resource paths avoid raw OS `PathBuf`s and enforce
//! lexical containment without `..`, absolute roots, backslashes, or NUL bytes.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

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

/// Validated bounded identifier for a [`crate::SessionNote`].
///
/// Enforces non-empty UTF-8 text of at most [`MAX_BOUNDED_ID_LEN`] bytes with no leading or
/// trailing whitespace and no ASCII control or NUL bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct SessionNoteId(String);

impl SessionNoteId {
    /// Validate and construct a bounded [`SessionNoteId`].
    pub fn new(value: impl Into<String>) -> Result<Self, ContractError> {
        let id = value.into();
        if id.is_empty() {
            return Err(ContractError::InvalidIdentifier {
                field: "session_note_id",
                reason: "must not be empty".to_owned(),
            });
        }
        if id.len() > MAX_BOUNDED_ID_LEN {
            return Err(ContractError::InvalidIdentifier {
                field: "session_note_id",
                reason: format!("length {} exceeds max {MAX_BOUNDED_ID_LEN}", id.len()),
            });
        }
        if id.trim() != id {
            return Err(ContractError::InvalidIdentifier {
                field: "session_note_id",
                reason: "must not have leading or trailing whitespace".to_owned(),
            });
        }
        if id.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
            return Err(ContractError::InvalidIdentifier {
                field: "session_note_id",
                reason: "must not contain NUL or ASCII control characters".to_owned(),
            });
        }
        Ok(Self(id))
    }

    /// Borrow the underlying identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SessionNoteId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for SessionNoteId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for SessionNoteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A content-addressed `blob:sha256:<hex>` payload did not match the digest encoded in its
/// [`BlobRef`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("digest mismatch for {blob_ref}: expected {expected}, got {}", actual.as_hex())]
pub struct BlobDigestMismatch {
    /// Content-addressed [`BlobRef`] whose expected digest was checked.
    pub blob_ref: BlobRef,
    /// Expected suffix following [`BlobRef::SHA256_PREFIX`] (kept raw so malformed suffixes
    /// surface accurately on fail-closed rejection).
    pub expected: String,
    /// Computed SHA-256 digest of the observed payload bytes.
    pub actual: ContentDigest,
}

/// Failure verifying raw payload bytes against a content-addressed [`BlobRef`] (`CS-34`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BlobVerificationError {
    /// Reference does not carry the `blob:sha256:` prefix, so no SHA-256 check could be made.
    #[error("blob reference {blob_ref} is not SHA-256 content-addressed")]
    NotContentAddressed {
        /// The non-SHA-256 [`BlobRef`] that could not be verified.
        blob_ref: BlobRef,
    },
    /// Reference carries `blob:sha256:`, but the suffix is malformed or does not match `bytes`.
    #[error(transparent)]
    Mismatch(#[from] BlobDigestMismatch),
}

impl BlobRef {
    /// Canonical prefix for SHA-256 content-addressed blob references (`"blob:sha256:"`).
    pub const SHA256_PREFIX: &str = "blob:sha256:";

    /// Build the canonical content-addressed `blob:sha256:<hex>` reference for `digest`.
    pub fn from_sha256_digest(digest: &ContentDigest) -> Self {
        Self(format!("{}{}", Self::SHA256_PREFIX, digest.as_hex()))
    }

    /// Parse and validate the [`ContentDigest`] carried by a `blob:sha256:<hex>` reference.
    ///
    /// Returns:
    /// - `Ok(None)` when this reference does not carry the `blob:sha256:` prefix;
    /// - `Ok(Some(digest))` when it carries a valid 64-character lowercase SHA-256 digest;
    /// - `Err(ContractError::InvalidDigest(_))` when it starts with `blob:sha256:` but has a
    ///   malformed digest suffix (fail-closed, `CS-34`).
    pub fn sha256_digest(&self) -> Result<Option<ContentDigest>, ContractError> {
        let Some(hex) = self.0.strip_prefix(Self::SHA256_PREFIX) else {
            return Ok(None);
        };
        ContentDigest::from_hex(hex).map(Some)
    }

    /// Verify `bytes` against this content-addressed `blob:sha256:<hex>` reference (`CS-34`).
    ///
    /// Fails closed with [`BlobVerificationError::NotContentAddressed`] when this reference does
    /// not carry the `blob:sha256:` prefix, and with [`BlobVerificationError::Mismatch`] when the
    /// suffix is malformed or does not match `ContentDigest::sha256_of(bytes)`. Callers that
    /// intentionally accept non-content-addressed references should inspect [`Self::sha256_digest`]
    /// directly.
    pub fn verify_sha256_bytes(&self, bytes: &[u8]) -> Result<(), BlobVerificationError> {
        let Some(expected) = self.0.strip_prefix(Self::SHA256_PREFIX) else {
            return Err(BlobVerificationError::NotContentAddressed {
                blob_ref: self.clone(),
            });
        };
        let actual = ContentDigest::sha256_of(bytes);
        if actual.as_hex() != expected {
            return Err(BlobVerificationError::Mismatch(BlobDigestMismatch {
                blob_ref: self.clone(),
                expected: expected.to_owned(),
                actual,
            }));
        }
        Ok(())
    }
}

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

    #[test]
    fn blob_ref_sha256_helpers_roundtrip_and_fail_closed_on_tampered_or_malformed_digests() {
        let digest = ContentDigest::sha256_of(b"immutable-payload");
        let blob_ref = BlobRef::from_sha256_digest(&digest);
        assert_eq!(
            blob_ref.as_str(),
            format!("{}{}", BlobRef::SHA256_PREFIX, digest.as_hex())
        );
        assert_eq!(blob_ref.sha256_digest(), Ok(Some(digest.clone())));
        assert_eq!(blob_ref.verify_sha256_bytes(b"immutable-payload"), Ok(()));

        let tampered = blob_ref.verify_sha256_bytes(b"tampered").unwrap_err();
        assert_eq!(
            tampered,
            BlobVerificationError::Mismatch(BlobDigestMismatch {
                blob_ref: blob_ref.clone(),
                expected: digest.as_hex().to_owned(),
                actual: ContentDigest::sha256_of(b"tampered"),
            })
        );

        for non_sha256 in ["blob:opaque", "blob:sha512:00", "blob:mode:plan"] {
            let unverified = BlobRef::new(non_sha256).unwrap();
            assert_eq!(unverified.sha256_digest(), Ok(None));
            assert_eq!(
                unverified.verify_sha256_bytes(b"anything"),
                Err(BlobVerificationError::NotContentAddressed {
                    blob_ref: unverified,
                })
            );
        }

        let malformed = BlobRef::new("blob:sha256:not-a-valid-hex").unwrap();
        assert!(matches!(
            malformed.sha256_digest(),
            Err(ContractError::InvalidDigest(_))
        ));
        assert!(matches!(
            malformed.verify_sha256_bytes(b"anything"),
            Err(BlobVerificationError::Mismatch(mismatch))
                if mismatch.expected == "not-a-valid-hex"
        ));
    }
}
