//! Frontend (Slot 6), Middleware (Slot 5), and Storage (Slot 4) DTOs
//! (RFC-0001 §2.1, §4.4 Slots 4–6, R14–R16).
//!
//! **Security Note (`R16`)**: Ordinary frontend `HostUiRequest` / `HostUiResponse`
//! channels NEVER carry capability approval decisions. Approvals travel exclusively
//! over a distinct `TrustedApprovalChannel` so unprivileged frontends cannot self-approve.
//! Public `EngineEvent`s contain NO secret-bearing fields or raw credentials.

use serde::{Deserialize, Serialize};

use crate::{
    authority::ExecutionContextScope,
    ids::{
        BlobRef, BranchId, ContentDigest, EffectId, EffectLifecycleState, EngineId, LeaseEpoch,
        LogicalCallId, RunId, SessionId, TurnId,
    },
    memory::PromptContribution,
    tool::ToolProgressUpdate,
    turn::{ProviderFinishReason, ToolResultBlock},
};

/// Inbound command submitted by a frontend (CLI, TUI, ACP, Web) to the Session Coordinator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum EngineCommand {
    StartSession {
        context_scope: ExecutionContextScope,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
    },
    ResumeSession {
        session_id: SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch_id: Option<BranchId>,
    },
    SubmitUserMessage {
        session_id: SessionId,
        text: String,
        #[serde(default)]
        attachments: Vec<BlobRef>,
    },
    SteerTurn {
        session_id: SessionId,
        run_id: RunId,
        text: String,
    },
    CancelTurn {
        session_id: SessionId,
        run_id: RunId,
        reason: String,
    },
    RespondHostUi {
        response: HostUiResponse,
    },
    Shutdown,
}

/// Outbound public event emitted by the runtime to frontends.
///
/// By construction (RFC-0001 §3.2 `authority`), public events NEVER contain raw secret
/// bytes or unauthorized secret handles.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EngineEvent {
    SessionReady {
        session_id: SessionId,
        branch_id: BranchId,
        lease_epoch: LeaseEpoch,
    },
    TurnStarted {
        session_id: SessionId,
        run_id: RunId,
        turn_id: TurnId,
    },
    AssistantTextDelta {
        session_id: SessionId,
        turn_id: TurnId,
        delta: String,
    },
    /// Canonical streaming reasoning/thinking delta bound to the coordinator's active turn (`M7`).
    AssistantReasoningDelta {
        session_id: SessionId,
        run_id: RunId,
        turn_id: TurnId,
        delta: String,
    },
    ToolCallStatus {
        session_id: SessionId,
        turn_id: TurnId,
        logical_call_id: LogicalCallId,
        tool_name: String,
        state: EffectLifecycleState,
    },
    ToolProgress(ToolProgressUpdate),
    ToolCallFinished {
        session_id: SessionId,
        turn_id: TurnId,
        result: ToolResultBlock,
    },
    TurnCompleted {
        session_id: SessionId,
        run_id: RunId,
        turn_id: TurnId,
        finish_reason: ProviderFinishReason,
    },
    /// Explicit terminal turn-failure event clearing active-turn UI state (`H7`).
    TurnFailed {
        session_id: SessionId,
        run_id: RunId,
        turn_id: TurnId,
        code: String,
        message: String,
    },
    HostUiRequested(HostUiRequest),
    Warning {
        code: String,
        message: String,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Non-security-sensitive host UI interaction request (RFC-0001 §4.4 Slot 6).
///
/// Intentionally excludes capability approvals (`ApprovalRequest` uses `TrustedApprovalChannel`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostUiRequest {
    SelectOption {
        request_id: String,
        prompt: String,
        options: Vec<String>,
    },
    PromptInput {
        request_id: String,
        prompt: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        placeholder: Option<String>,
    },
    Notify {
        request_id: String,
        title: String,
        body: String,
    },
}

/// Frontend reply to a [`HostUiRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostUiResponse {
    OptionSelected { request_id: String, index: usize },
    InputProvided { request_id: String, value: String },
    Acknowledged { request_id: String },
    Dismissed { request_id: String },
}

/// Immutable proposal returned by a Slot 5 `Middleware` (RFC-0001 §4.4 Slot 5, R15, Scenario 5).
///
/// Any rewrite proposal is revalidated against schema and re-evaluated by
/// `oms-kernel::authority`, automatically invalidating any prior approval!
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "proposal", rename_all = "snake_case")]
#[expect(
    clippy::large_enum_variant,
    reason = "boxing the public `ContributePrompt` payload would break other crates"
)]
pub enum MiddlewareProposal {
    AllowUnchanged,
    RewriteToolArguments {
        new_arguments_json: serde_json::Value,
        reason: String,
    },
    ContributePrompt(PromptContribution),
    DenyEffect {
        reason: String,
        hard_denial: bool,
    },
}

/// Fenced transactional CAS guard required for every storage mutation (RFC-0001 §4.4 Slot 4, R14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageFence {
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub writer_id: EngineId,
    pub expected_rev: u64,
    pub expected_lease_epoch: LeaseEpoch,
}

/// Persisted session header metadata in `oms.storage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionHeader {
    pub session_id: SessionId,
    pub active_branch_id: BranchId,
    pub revision: u64,
    pub lease_holder: EngineId,
    pub lease_epoch: LeaseEpoch,
    pub context_scope: ExecutionContextScope,
    pub schema_version: semver::Version,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
}

/// Durable Execution Journal entry (History #1 in RFC-0001 §2.1).
///
/// Strictly separated from the Canonical Transcript; incomplete crash entries
/// are reconciled on startup before resuming turns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub journal_seq: u64,
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub turn_id: TurnId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect_id: Option<EffectId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_call_id: Option<LogicalCallId>,
    pub state: EffectLifecycleState,
    pub payload_digest: ContentDigest,
    pub payload_json: serde_json::Value,
    pub recorded_at_unix_ms: u64,
}
