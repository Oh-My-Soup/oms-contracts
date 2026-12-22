//! Security, scheduling, approval, and capability authority DTOs
//! (RFC-0001 §4.3, §5.2, R6, R13, R16, R19, B3, B5).
//!
//! Strictly separates:
//! - [`SchedulingClass`] (concurrency scheduling & conflict footprint)
//! - [`ApprovalSeverity`] (user-facing UX ordering only — NOT security authority)
//! - [`CapabilitySpec`] / [`CapabilityGrant`] (actual resource-scoped security authority)

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    ids::{
        ArtifactDigest, BranchId, CapabilityEpoch, ContentDigest, LeaseEpoch, LogicalCallId,
        PolicyEpoch, ProviderAccountAffinity, RelativeResourcePath, ResourceHandleId,
        SecretHandleId, SessionId,
    },
    manifest::ModuleIdentity,
};

/// Execution concurrency scheduling class (RFC-0001 §3.2, §4.3, R6).
///
/// Separate from [`ApprovalSeverity`] and [`CapabilitySpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchedulingClass {
    /// Concurrent read-only operation.
    Read,
    /// Mutating operation serialized against conflicting footprints.
    Write,
    /// External process/exec operation (non-serializable concurrency policy).
    Exec,
}

/// Optional resource conflict footprint declared alongside [`SchedulingClass`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictFootprint {
    /// Opaque resource handles read by this operation.
    #[serde(default)]
    pub read_resources: Vec<ResourceHandleId>,
    /// Opaque resource handles written by this operation.
    #[serde(default)]
    pub write_resources: Vec<ResourceHandleId>,
    /// Logical exclusive lock keys (e.g., workspace build lock).
    #[serde(default)]
    pub exclusive_lock_keys: Vec<String>,
}

/// User-facing UX ordering for approval prompts ONLY (RFC-0001 §4.3, R6).
///
/// Never used as a substitute for resource-scoped [`CapabilitySpec`] authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalSeverity {
    Low,
    Medium,
    High,
    Critical,
}

/// Explicit speculation policy class (RFC-0001 §4.3, R13).
///
/// Default is [`SpeculationClass::None`] (no speculation).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpeculationClass {
    /// Default: no speculative execution permitted.
    #[default]
    None,
    /// Pure parsing or local compute with zero external I/O.
    Pure,
    /// Authorized immutable snapshot read.
    SnapshotRead,
    /// Disposable isolated workspace with no host mutation.
    Isolated,
    /// Irreversible external effect; requires independent launch authorization.
    Effectful,
}

/// Context-bound scope for capability grants and prompt visibility (RFC-0001 §5.2, B5).
///
/// Enforces context-bound non-inheritance: a grant approved in `UserGlobal` or
/// Project A MUST NOT implicitly authorize an untrusted project-selected context
/// in Project B without explicit user approval for that context.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExecutionContextScope {
    UserGlobal,
    Profile {
        profile_id: String,
    },
    Project {
        project_fingerprint: ContentDigest,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    Session {
        session_id: SessionId,
        branch_id: BranchId,
    },
}

impl ExecutionContextScope {
    /// Canonical deterministic key of this scope in the memory databases.
    ///
    /// Blob authorization in session storage uses the same key with the prefix `scope:`.
    /// A project is identified by its fingerprint alone; the `label` is display metadata.
    ///
    /// The strings are stored, so they must not change. The grant database of `oms-store` has
    /// its own `execution_context_key`, which writes a session as `session:<id>:<branch>`.
    /// That format is also stored. Do not replace one with the other.
    pub fn scope_key(&self) -> String {
        match self {
            Self::UserGlobal => "user_global".to_owned(),
            Self::Profile { profile_id } => format!("profile:{profile_id}"),
            Self::Project {
                project_fingerprint,
                ..
            } => format!("project:{}", project_fingerprint.as_hex()),
            Self::Session {
                session_id,
                branch_id,
            } => format!(
                "session:{}:branch:{}",
                session_id.as_u64(),
                branch_id.as_u64()
            ),
        }
    }
}

/// Fine-grained constraints for brokered filesystem reads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsConstraints {
    /// Maximum single-read byte count permitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_read_bytes: Option<u64>,
    /// Whether directory listing (`fs_list`) is permitted under this root handle.
    #[serde(default)]
    pub allow_list_dir: bool,
    /// Whether nested subdirectories below `subpath` are accessible.
    #[serde(default)]
    pub allow_subdirectories: bool,
    /// Optional extension allow-list (empty means all extensions allowed).
    #[serde(default)]
    pub allowed_extensions: Vec<String>,
}

/// Network transport protocol for [`CapabilitySpec::NetworkConnect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProtocol {
    Https,
    Http,
    Wss,
    Tcp,
}

/// HTTP redirect reauthorization policy (RFC-0001 §4.3, B5).
///
/// Credentials MUST NEVER be forwarded blindly across HTTP redirects.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum RedirectPolicy {
    /// Refuse all redirects (fail closed).
    #[default]
    DenyAll,
    /// Follow redirects only to the exact same scheme + host + port origin.
    SameOriginOnly,
    /// Follow redirects only to explicitly authorized origins (still re-checking credentials).
    AllowListedOrigins { origins: Vec<String> },
}

/// Resource-scoped security capability specification (RFC-0001 §4.3, B3).
///
/// Uses opaque [`ResourceHandleId`] and [`SecretHandleId`] handles (never raw OS
/// filesystem paths or raw secret bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cap", rename_all = "snake_case")]
pub enum CapabilitySpec {
    FsRead {
        root_handle: ResourceHandleId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subpath: Option<RelativeResourcePath>,
        #[serde(default)]
        constraints: FsConstraints,
    },
    FsWrite {
        root_handle: ResourceHandleId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subpath: Option<RelativeResourcePath>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_write_bytes: Option<u64>,
    },
    ProcessSpawn {
        allowed_program_handles: Vec<ResourceHandleId>,
        allow_network: bool,
    },
    NetworkConnect {
        origin: String,
        protocol: NetworkProtocol,
        #[serde(default)]
        redirect_policy: RedirectPolicy,
    },
    SecretUse {
        secret_handle: SecretHandleId,
        destination_origin: String,
        operation: String,
    },
    SessionRead {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_scope: Option<SessionId>,
    },
    SessionAppend {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_scope: Option<SessionId>,
    },
    ArtifactRead {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        artifact_scope: Option<String>,
    },
    /// Explicit delegatable capability subset (subject to kernel non-amplification `G_child ⊆ G_parent`).
    Delegate {
        delegatable: Vec<CapabilitySpec>,
        max_depth: u8,
    },
}

/// Locally trusted, context-bound capability grant stored in the Host Grant Store
/// (RFC-0001 §5.2, B5).
///
/// Never derived from an untrusted repo's `oms.lock`!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityGrant {
    pub grant_id: String,
    pub identity: ModuleIdentity,
    pub context_scope: ExecutionContextScope,
    pub capabilities: Vec<CapabilitySpec>,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    #[serde(default = "default_true")]
    pub revocable: bool,
}

const fn default_true() -> bool {
    true
}

/// TOCTOU-free authorization binding tuple (RFC-0001 §4.3, B3, R13).
///
/// Any material change to finalized operation digest, resolved handles, invocation,
/// `lease_epoch`, `policy_epoch`, or `capability_epoch` invalidates prior approval
/// and causes broker pre-I/O revalidation to reject (`DispatchCommitted -> Denied`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationBinding {
    pub module_digest: ArtifactDigest,
    pub tool_id: String,
    pub finalized_op_digest: ContentDigest,
    pub resolved_resource_ids: Vec<ResourceHandleId>,
    pub logical_call_id: LogicalCallId,
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

/// Request delivered exclusively over the `TrustedApprovalChannel` (RFC-0001 §4.3, §4.4, R16).
///
/// Ordinary frontend plugins cannot self-approve this request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub approval_id: String,
    pub severity: ApprovalSeverity,
    pub summary: String,
    pub requested_capabilities: Vec<CapabilitySpec>,
    pub binding: AuthorizationBinding,
    pub speculation_class: SpeculationClass,
}

/// Decision returned over the `TrustedApprovalChannel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ApprovalDecision {
    /// Approved strictly for the single bound invocation & epochs.
    ApprovedOnce {
        binding: AuthorizationBinding,
        decided_at_unix_ms: u64,
    },
    /// Approved for the explicit context scope (still subject to policy/capability epochs).
    ApprovedForScope {
        binding: AuthorizationBinding,
        scope: ExecutionContextScope,
        decided_at_unix_ms: u64,
    },
    /// Denied by policy or operator (`hard_denial = true` precedes restricted-folder prompts).
    Denied {
        reason: String,
        hard_denial: bool,
        decided_at_unix_ms: u64,
    },
}

/// Outbound HTTP request submitted to the Host HTTP/Credential Broker (RFC-0001 §4.3, R19, B5).
///
/// Carries an opaque [`SecretHandleId`] rather than raw credentials. The broker injects
/// credentials at the transport boundary and enforces [`RedirectPolicy`] on every hop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpBrokerRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_handle: Option<SecretHandleId>,
    /// Name of header into which the broker injects the credential (e.g. `"authorization"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_header: Option<String>,
    /// Optional prefix (e.g. `"Bearer "`) prepended by the broker when injecting the secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_prefix: Option<String>,
    /// Provider instance and account the credential is used for. A secret entry that is bound to
    /// a scope refuses a request without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_scope: Option<CredentialScope>,
    pub redirect_policy: RedirectPolicy,
    pub timeout_ms: u64,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

/// Provider instance and account that a brokered request acts for (RFC-0001 §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialScope {
    /// Module id of the provider instance, e.g. `oms/provider-openai`.
    pub provider_instance: String,
    pub account: ProviderAccountAffinity,
}

/// Response returned by the Host HTTP/Credential Broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpBrokerResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub final_url: String,
    pub redirect_count: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_keys_match_the_stored_strings() {
        let fingerprint = "0123456789abcdef".repeat(4);
        for (scope, key) in [
            (ExecutionContextScope::UserGlobal, "user_global".to_owned()),
            (
                ExecutionContextScope::Profile {
                    profile_id: "work".to_owned(),
                },
                "profile:work".to_owned(),
            ),
            (
                ExecutionContextScope::Project {
                    project_fingerprint: ContentDigest::from_hex(&fingerprint).unwrap(),
                    label: Some("/home/user/project".to_owned()),
                },
                format!("project:{fingerprint}"),
            ),
            (
                ExecutionContextScope::Session {
                    session_id: SessionId::new(12),
                    branch_id: BranchId::new(3),
                },
                "session:12:branch:3".to_owned(),
            ),
        ] {
            assert_eq!(scope.scope_key(), key);
        }
    }
}
