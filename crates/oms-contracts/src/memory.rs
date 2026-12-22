//! Memory system & trajectory observer DTOs (RFC-0001 §2.2, §4.4 Slot 2, R12, B1).
//!
//! Memory modules submit typed [`PromptContribution`]s to the runtime-owned
//! `PromptPlanner`; they NEVER own prompt assembly directly. Rendered contributions
//! produce durable [`InjectionReceipt`]s frozen prior to `MayHaveDispatched`.

use serde::{Deserialize, Serialize};

use crate::{
    authority::ExecutionContextScope,
    error::ContractError,
    ids::{
        ArtifactDigest, BlobRef, BranchId, ContentDigest, IdempotencyKey, ModuleId, SessionId,
        TurnId,
    },
    manifest::{ModuleIdentity, TrustClass},
};

/// Frozen prompt regions managed deterministically by the runtime-owned `PromptPlanner`
/// (RFC-0001 §4.4 Slot 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptRegion {
    SystemInstructions,
    ToolDefs,
    SessionStartMemory,
    HistoricalExchanges,
    TurnLocalRecall,
    VolatileTail,
    CompactionEpoch,
}

/// Typed prompt contribution submitted by memory modules, rules, or middleware.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptContribution {
    pub module_identity: ModuleIdentity,
    pub contribution_id: String,
    pub placement: PromptRegion,
    pub trust_class: TrustClass,
    pub priority: i32,
    pub scope: ExecutionContextScope,
    pub content_ref: BlobRef,
    pub estimated_cost: u64,
    pub provenance: String,
}

/// Lifecycle state of a frozen rendered prompt contribution (RFC-0001 §2.2 rule 6, §4.4, R12, B1).
///
/// Transitions:
/// `Frozen -> Submitted -> { Acknowledged -> CanonicallyAdopted | NotDelivered | DeliveryUnknown }`.
///
/// Only `Acknowledged` and `CanonicallyAdopted` may populate `delivered_at_unix_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    /// Rendered & hashed prior to dispatch; preserved independently of delivery outcome.
    Frozen,
    /// Bound to a `MayHaveDispatched` provider request (`delivered_at` MUST remain `None`).
    Submitted,
    /// Provider response confirmed delivery (`delivered_at` populated).
    Acknowledged,
    /// Committed atomically with the completed canonical exchange (`delivered_at` populated).
    CanonicallyAdopted,
    /// Proven post-commit non-execution (e.g. `DispatchCommitted -> Denied/Cancelled`; `delivered_at` MUST remain `None`).
    NotDelivered,
    /// Crash/disconnect/timeout prior to acknowledgment without proof of non-execution (`delivered_at` MUST remain `None`).
    DeliveryUnknown,
}

/// Durable prompt injection receipt persisted in the journal prior to `MayHaveDispatched`
/// (RFC-0001 §4.4 Slot 2, B1, R12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InjectionReceipt {
    pub injection_id: String,
    pub module_digest: ArtifactDigest,
    pub config_digest: ContentDigest,
    pub renderer_version: semver::Version,
    pub placement: PromptRegion,
    pub ordering_key: String,
    pub rendered_content_ref: BlobRef,
    pub rendered_content_digest: ContentDigest,
    pub visibility_scope: ExecutionContextScope,
    pub delivery_state: DeliveryState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_at_unix_ms: Option<u64>,
}

impl InjectionReceipt {
    /// Enforce RFC-0001 §2.2 rule 6 / R12 invariants between `delivery_state` and `delivered_at_unix_ms`.
    pub fn validate_delivery_invariants(&self) -> Result<(), ContractError> {
        match self.delivery_state {
            DeliveryState::Frozen
            | DeliveryState::Submitted
            | DeliveryState::NotDelivered
            | DeliveryState::DeliveryUnknown => {
                if self.delivered_at_unix_ms.is_some() {
                    return Err(ContractError::InvalidDeliveryState(format!(
                        "delivered_at_unix_ms MUST be None when delivery_state is {:?}",
                        self.delivery_state
                    )));
                }
            }
            DeliveryState::Acknowledged | DeliveryState::CanonicallyAdopted => {
                if self.delivered_at_unix_ms.is_none() {
                    return Err(ContractError::InvalidDeliveryState(format!(
                        "delivered_at_unix_ms MUST be Some(...) when delivery_state is {:?}",
                        self.delivery_state
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Outbox status of a mandatory retention record (RFC-0001 §4.4 Slot 2, B1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionStatus {
    /// Enqueued atomically alongside Canonical Transcript adoption.
    RetentionRequested,
    /// Async memory backend confirmed durable retention.
    BackendAcknowledged,
    /// Cryptographically erased / deleted per user deletion override.
    Deleted,
}

/// Atomic retention outbox record keyed by deterministic `(exchange_id, module_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionRecord {
    pub idempotency_key: IdempotencyKey,
    pub exchange_entry_id: u64,
    pub module_id: ModuleId,
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub status: RetentionStatus,
    pub payload_ref: BlobRef,
    pub created_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged_at_unix_ms: Option<u64>,
}

/// Redacted trajectory observation event strictly separated from retrieval memory
/// (RFC-0001 §4.4 Slot 2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrajectoryEvent {
    pub event_id: u64,
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<TurnId>,
    pub category: String,
    pub redacted_payload_json: serde_json::Value,
    pub timestamp_unix_ms: u64,
}
