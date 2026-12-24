//! Turn, canonical transcript, and provider projection DTOs
//! (RFC-0001 §2.1, §2.2, §4.4 Slot 1, R9–R11, B4).
//!
//! Strictly separates:
//! - `LogicalCallId` (OMS internal checked ID, journal primary key)
//! - `ProviderCallId` (native provider correlation ID)
//! - `ProviderItemId` (native provider item ID, e.g., `OpenAI` Responses)
//! - `ExecutionOwner` (`Host` vs `Provider`)
//! - Durable `ReplayAttachment` vs ephemeral `Continuation` vs `ProjectionConstraints`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{
    ids::{
        AttemptId, AuthorizationDomain, BlobRef, BranchId, ConnectionEpoch, ContentDigest,
        ConversationId, EffectLifecycleState, LogicalCallId, ModuleId, PromptCacheRoutingKey,
        PromptPrefixFingerprint, ProviderAccountAffinity, ProviderCallId, ProviderItemId, RunId,
        SessionId, TurnId,
    },
    memory::InjectionReceipt,
    model::{ModelRequestOptions, ProviderRequestEnvelope},
    tool::{ToolDescriptor, ToolOutput},
};

/// Entity responsible for executing a tool call (RFC-0001 §4.4 Slot 1, R10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionOwner {
    /// Host runtime must execute and publish exactly one canonical terminal outcome.
    Host,
    /// Provider executes natively server-side (must NOT force synthetic host tool results).
    Provider,
}

/// Canonical transcript message role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageRole {
    System,
    Developer,
    User,
    Assistant,
    Tool,
}

/// Typed tool call specification separating internal and native correlation IDs (RFC-0001 B4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCallSpec {
    pub logical_call_id: LogicalCallId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_call_id: Option<ProviderCallId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_item_id: Option<ProviderItemId>,
    pub execution_owner: ExecutionOwner,
    pub tool_name: String,
    pub arguments_json: serde_json::Value,
}

/// Terminal outcome for a host-owned tool call (RFC-0001 §2.2, §3.2, B1, B2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ToolOutcome {
    /// Tool executed and produced a durable structured result.
    Completed { output: ToolOutput },
    /// Deterministic execution or validation failure.
    Failed {
        error_code: String,
        message: String,
        retryable: bool,
    },
    /// Policy, user, or broker pre-IO denial (authoritative non-execution).
    Denied { reason: String, hard_denial: bool },
    /// Aborted; `non_execution_proven = false` MUST NOT be treated as proven non-execution.
    Cancelled {
        reason: String,
        non_execution_proven: bool,
    },
    /// Crash/disconnect/timeout or unverified cancel after `MayHaveDispatched`; never blindly replayed.
    OutcomeUnknown {
        reason: String,
        last_observed_state: EffectLifecycleState,
    },
}

/// Canonical tool result block paired 1:1 with a [`ToolCallSpec`] in canonical call order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolResultBlock {
    pub logical_call_id: LogicalCallId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_call_id: Option<ProviderCallId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_item_id: Option<ProviderItemId>,
    pub tool_name: String,
    pub outcome: ToolOutcome,
}

/// Typed semantic content block inside canonical messages and tool outputs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentBlock {
    Text {
        text: String,
    },
    Reasoning {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
    },
    ImageRef {
        blob_ref: BlobRef,
        media_type: String,
    },
    ToolCall(ToolCallSpec),
    ToolResult(ToolResultBlock),
    ArtifactRef {
        blob_ref: BlobRef,
        media_type: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    Redacted {
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        digest: Option<ContentDigest>,
    },
}

/// Completed semantic entry in the append-only Canonical Transcript arena (`parent < entry`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanonicalMessage {
    pub entry_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_entry_id: Option<u64>,
    pub turn_id: TurnId,
    pub role: MessageRole,
    pub content: Vec<ContentBlock>,
    pub created_at_unix_ms: u64,
    #[serde(default)]
    pub injection_receipts: Vec<InjectionReceipt>,
}

/// Replay semantics for a durable provider [`ReplayAttachment`] (RFC-0001 §4.4 Slot 1, R9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayMode {
    /// Appends provider-native delta entries after `base_projection_digest`.
    AppendDelta,
    /// Replaces a prefix of provider projection entries.
    ReplacePrefix,
    /// Cryptographically signed provider block (must be preserved verbatim without reformatting).
    SignedBlock,
    /// Provider-native compaction summary / checkpoint state.
    NativeCompaction,
    /// Provider-native correlation metadata (e.g., item/call ID mapping).
    CorrelationMetadata,
}

/// Compatibility key scoping when a [`ReplayAttachment`] may be reused (RFC-0001 §4.4 Slot 1).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ReplayCompatibilityKey {
    pub provider_impl: String,
    pub api_family: String,
    pub endpoint: String,
    pub account_scope: ProviderAccountAffinity,
    pub model_compat_class: String,
    pub encoding_rev: String,
}

/// Durable provider-scoped replay state replacing opaque provider blobs (RFC-0001 §4.4 Slot 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayAttachment {
    pub owner: ModuleId,
    pub format_version: semver::Version,
    pub scope: String,
    pub covered_entries: Vec<u64>,
    pub base_projection_digest: ContentDigest,
    pub compatibility_key: ReplayCompatibilityKey,
    pub payload_ref: BlobRef,
    pub replay_mode: ReplayMode,
}

/// Ephemeral, non-durable provider continuation handle (RFC-0001 §4.4 Slot 1, Scenario 12).
///
/// Losing or invalidating a `Continuation` MUST cleanly fall back to canonical
/// full-history replay without duplicating native input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Continuation {
    pub connection_epoch: ConnectionEpoch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_conversation_id: Option<ConversationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_response_id: Option<String>,
    #[serde(default)]
    pub acknowledged_input: Vec<u64>,
    pub projection_digest: ContentDigest,
    /// Injection IDs of the prompt contributions that the continued response chain contains,
    /// without system instructions, which each request repeats. `None` in a continuation from an
    /// older version: what the server has is unknown, so the full history is sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_injection_ids: Option<BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
}

/// Inclusive entry span `[start_entry, end_entry]` in the canonical transcript arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SpanRange {
    pub start_entry: u64,
    pub end_entry: u64,
}

/// Provider-supplied constraints governing projection, caching, and compaction
/// without hardcoding provider rules inside `oms-kernel` (RFC-0001 §4.4 Slot 1).
///
/// Spans and groups name canonical entries by `CanonicalMessage::entry_id`, and spans include both
/// ends. For compaction an entry is in one of three classes:
///
/// 1. In `protected_spans`: it stays as it is.
/// 2. In `permitted_rewrite_regions`: it may be shortened or summarized.
/// 3. In neither: it is kept word for word, or dropped as a whole when the middle of the history
///    is summarized.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionConstraints {
    /// Entries that must stay as they are.
    #[serde(default)]
    pub protected_spans: Vec<SpanRange>,
    /// Entries that must be kept or dropped together, for example a tool call and its results.
    #[serde(default)]
    pub atomic_exchange_groups: Vec<Vec<u64>>,
    #[serde(default)]
    pub cacheable_block_positions: Vec<u32>,
    #[serde(default)]
    pub warm_prefix_boundaries: Vec<u32>,
    /// Entries that may be shortened or summarized.
    #[serde(default)]
    pub permitted_rewrite_regions: Vec<SpanRange>,
    #[serde(default)]
    pub native_replay_requirements: Vec<String>,
    #[serde(default)]
    pub estimated_input_cost: u64,
}

/// Live steering continuation outcome (RFC-0001 §4.4 Slot 1, R11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveSteeringOutcome {
    Attach,
    Create,
    Discard,
    Uncertain,
}

/// Frozen, immutable provider request plan persisted prior to `MayHaveDispatched`
/// (RFC-0001 §2.2, §4.4 Slot 1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderRequestPlan {
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub run_id: RunId,
    pub turn_id: TurnId,
    pub attempt_id: AttemptId,
    pub model: String,
    pub messages: Vec<CanonicalMessage>,
    #[serde(default)]
    pub tools: Vec<ToolDescriptor>,
    #[serde(default)]
    pub rendered_contributions: Vec<InjectionReceipt>,
    #[serde(default)]
    pub replay_attachments: Vec<ReplayAttachment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<Continuation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection_constraints: Option<ProjectionConstraints>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_routing_key: Option<PromptCacheRoutingKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_fingerprint: Option<PromptPrefixFingerprint>,
    pub authorization_domain: AuthorizationDomain,
    pub plan_digest: ContentDigest,
}

impl ProviderRequestPlan {
    /// Pair this frozen request plan with additive [`ModelRequestOptions`] without
    /// altering existing [`ProviderRequestPlan`] struct-literal call sites.
    pub const fn with_options(self, options: ModelRequestOptions) -> ProviderRequestEnvelope {
        ProviderRequestEnvelope::new(self, options)
    }
}

/// Token usage accounting reported by a provider turn.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub reasoning_tokens: u64,
}

/// Terminal finish reason for a provider response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderFinishReason {
    Stop,
    ToolCalls,
    Length,
    ContentFilter,
    Refusal,
    Cancelled,
    Error,
}

/// Incremental streaming event emitted by a `Provider` during `stream_turn`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ProviderEvent {
    /// Provider confirmed receipt of the request (transitions `Submitted -> Acknowledged`).
    RequestAcknowledged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        acknowledged_at_unix_ms: u64,
    },
    TextDelta {
        delta: String,
    },
    ReasoningDelta {
        delta: String,
    },
    ToolCallProposed(ToolCallSpec),
    ToolCallArgumentsDelta {
        logical_call_id: LogicalCallId,
        delta_json: String,
    },
    UsageUpdate(TokenUsage),
    ReplayAttachmentProduced(ReplayAttachment),
    ContinuationUpdated(Continuation),
    /// Provider refusal diagnostic (never enters canonical user-visible replay as ordinary turns).
    RefusalDiagnostic {
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider_code: Option<String>,
    },
    Completed(ProviderTurnResult),
}

/// Terminal result of a completed provider turn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderTurnResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_id: Option<String>,
    pub assistant_content: Vec<ContentBlock>,
    #[serde(default)]
    pub tool_calls: Vec<ToolCallSpec>,
    pub finish_reason: ProviderFinishReason,
    #[serde(default)]
    pub usage: TokenUsage,
    #[serde(default)]
    pub replay_attachments: Vec<ReplayAttachment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<Continuation>,
}
