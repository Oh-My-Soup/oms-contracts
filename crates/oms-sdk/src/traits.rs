//! Async Rust traits for all 6 OMS v2 modular slots plus host security brokers
//! (RFC-0001 §4.1, §4.3, §4.4).

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, BlobRef, BranchId, CanonicalMessage, CapabilityEpoch,
    ContentDigest, ExecutionContextScope, HttpBrokerRequest, HttpBrokerResponse, JournalEntry,
    LeaseEpoch, LogicalCallId, MiddlewareProposal, ModuleIdentity, PolicyEpoch,
    ProjectionConstraints, PromptContribution, ProviderEvent, ProviderRequestPlan,
    ProviderTurnResult, RelativeResourcePath, ResourceHandleId, RetentionRecord, SessionHeader,
    SessionId, StorageFence, ToolDescriptor, ToolInvocation, ToolOutput, ToolProgressUpdate,
    TrajectoryEvent,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use crate::error::SdkError;

// ============================================================================
// Brokered Filesystem Callback DTOs (Opaque Handle + Validated Relative Path)
// ============================================================================

/// Brokered filesystem read request routed through [`HostCapProxy`].
///
/// Uses an opaque [`ResourceHandleId`] + lexically validated [`RelativeResourcePath`]
/// rather than raw OS paths, plus fencing epochs revalidated by the broker before I/O.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsReadRequest {
    pub root_handle: ResourceHandleId,
    pub relative_path: RelativeResourcePath,
    pub offset: u64,
    pub max_bytes: u32,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

/// Brokered filesystem read response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsReadResponse {
    pub content: Vec<u8>,
    pub eof: bool,
    pub total_size: u64,
}

/// Brokered filesystem directory listing request routed through [`HostCapProxy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsListRequest {
    pub root_handle: ResourceHandleId,
    pub relative_path: RelativeResourcePath,
    pub max_entries: u32,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

/// Single entry returned by [`HostCapProxy::fs_list`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsDirEntry {
    pub name: String,
    pub is_dir: bool,
    pub byte_size: u64,
}

/// Brokered filesystem directory listing response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsListResponse {
    pub entries: Vec<HostFsDirEntry>,
    pub truncated: bool,
}

// ============================================================================
// Tool Execution Context Helpers (Cooperative Cancel + Flow-Controlled Progress)
// ============================================================================

#[derive(Debug, Clone)]
enum CancelSignalInner {
    Never,
    Watch(watch::Receiver<bool>),
}

/// Cooperative cancellation signal passed to [`Tool::execute`].
#[derive(Debug, Clone)]
pub struct CancelSignal {
    inner: CancelSignalInner,
}

impl CancelSignal {
    /// Create a `(sender, signal)` pair for in-process or RPC tool execution.
    pub fn channel() -> (watch::Sender<bool>, Self) {
        let (tx, rx) = watch::channel(false);
        (
            tx,
            Self {
                inner: CancelSignalInner::Watch(rx),
            },
        )
    }

    /// Create a signal that is never cancelled (convenience for tests and non-cancellable paths).
    pub fn never() -> Self {
        Self {
            inner: CancelSignalInner::Never,
        }
    }

    /// Returns `true` if cancellation has been triggered.
    pub fn is_cancelled(&self) -> bool {
        match &self.inner {
            CancelSignalInner::Never => false,
            CancelSignalInner::Watch(rx) => *rx.borrow(),
        }
    }

    /// Wait asynchronously until cancellation is triggered.
    ///
    /// Resolves only once cancellation has actually been signalled (`is_cancelled() == true`).
    /// For [`CancelSignal::never`] — or if a [`CancelSignal::channel`] sender is dropped
    /// without ever transitioning the flag to `true` — this future remains pending forever.
    pub async fn cancelled(&mut self) {
        match &mut self.inner {
            CancelSignalInner::Never => std::future::pending::<()>().await,
            CancelSignalInner::Watch(rx) => {
                if *rx.borrow() {
                    return;
                }
                while rx.changed().await.is_ok() {
                    if *rx.borrow() {
                        return;
                    }
                }
                // Re-check final value in case sender set `true` and dropped immediately;
                // if still `false`, remain pending rather than spuriously cancelling.
                if *rx.borrow() {
                    return;
                }
                std::future::pending::<()>().await;
            }
        }
    }
}

/// Async progress reporting sink passed inside [`ToolExecutionContext`].
#[async_trait]
pub trait ProgressSink: Send + Sync {
    async fn report(&self, update: ToolProgressUpdate, chunk: Vec<u8>) -> Result<(), SdkError>;
}

/// No-op progress sink for in-process calls that do not stream progress.
pub struct NoopProgressSink;

#[async_trait]
impl ProgressSink for NoopProgressSink {
    async fn report(&self, _update: ToolProgressUpdate, _chunk: Vec<u8>) -> Result<(), SdkError> {
        Ok(())
    }
}

/// Ergonomic progress reporter exposed on [`ToolExecutionContext`].
#[derive(Clone)]
pub struct ProgressReporter {
    logical_call_id: LogicalCallId,
    sink: Arc<dyn ProgressSink>,
}

impl ProgressReporter {
    pub fn new(logical_call_id: LogicalCallId, sink: Arc<dyn ProgressSink>) -> Self {
        Self {
            logical_call_id,
            sink,
        }
    }

    pub fn noop(logical_call_id: LogicalCallId) -> Self {
        Self {
            logical_call_id,
            sink: Arc::new(NoopProgressSink),
        }
    }

    /// Emit a text/metrics progress update (subject to RPC byte flow control when remote).
    pub async fn emit(
        &self,
        message: impl Into<String>,
        bytes_processed: Option<u64>,
        total_bytes: Option<u64>,
    ) -> Result<(), SdkError> {
        self.emit_with_chunk(message, bytes_processed, total_bytes, Vec::new())
            .await
    }

    /// Emit a progress update carrying optional binary payload bytes.
    pub async fn emit_with_chunk(
        &self,
        message: impl Into<String>,
        bytes_processed: Option<u64>,
        total_bytes: Option<u64>,
        chunk: Vec<u8>,
    ) -> Result<(), SdkError> {
        let update = ToolProgressUpdate {
            logical_call_id: self.logical_call_id,
            message: message.into(),
            bytes_processed,
            total_bytes,
        };
        self.sink.report(update, chunk).await
    }
}

/// Runtime context supplied to [`Tool::execute`] for both in-process and RPC tools.
pub struct ToolExecutionContext {
    /// Brokered host capability proxy (executes via `HostCall` when running out-of-process!).
    pub host_caps: Arc<dyn HostCapProxy>,
    /// Flow-controlled streaming progress emitter.
    pub progress: ProgressReporter,
    /// Cooperative cancellation signal.
    pub cancel: CancelSignal,
}

// ============================================================================
// Slot 1–6 & Host Security Broker Traits
// ============================================================================

/// Slot 1 (`oms.provider`): Model provider streaming & replay projection constraints.
#[async_trait]
pub trait Provider: Send + Sync {
    /// Stable provider identifier (e.g. `"oms-provider-openai"`).
    fn provider_id(&self) -> &str;

    /// Declare provider-specific projection/cache/compaction constraints without
    /// hardcoding provider rules inside `oms-kernel`.
    async fn projection_constraints(
        &self,
        plan: &ProviderRequestPlan,
    ) -> Result<ProjectionConstraints, SdkError>;

    /// Execute a streaming provider turn over a frozen [`ProviderRequestPlan`].
    async fn stream_turn(
        &self,
        plan: ProviderRequestPlan,
        event_tx: mpsc::Sender<ProviderEvent>,
    ) -> Result<ProviderTurnResult, SdkError>;
}

/// Slot 2 (`oms.memory`): Retrieval memory & retention backend.
///
/// Memory systems submit typed [`PromptContribution`]s to the runtime-owned
/// `PromptPlanner`; they NEVER mutate or assemble system prompts directly.
#[async_trait]
pub trait MemorySystem: Send + Sync {
    /// Cryptographic module identity of this memory backend.
    fn module_identity(&self) -> &ModuleIdentity;

    /// Retrieve typed prompt contributions for runtime `PromptPlanner` assembly.
    async fn retrieve_contributions(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
        query: &str,
        scope: &ExecutionContextScope,
    ) -> Result<Vec<PromptContribution>, SdkError>;

    /// Process an idempotent retention outbox record (`RetentionRequested -> BackendAcknowledged`).
    async fn retain_exchange(&self, record: RetentionRecord) -> Result<(), SdkError>;

    /// Delete/erase retained payloads for a user-requested deletion scope (overrides cache).
    async fn delete_scope(&self, scope: &ExecutionContextScope) -> Result<(), SdkError>;
}

/// Slot 2 companion: Trajectory observer strictly separated from retrieval memory.
#[async_trait]
pub trait TrajectoryObserver: Send + Sync {
    fn observer_id(&self) -> &str;
    async fn observe(&self, event: TrajectoryEvent) -> Result<(), SdkError>;
}

/// Slot 3 (`oms.tool`): Structured, capability-mediated tool implementation.
#[async_trait]
pub trait Tool: Send + Sync {
    /// Static tool descriptor including schema, `SchedulingClass`, `ApprovalSeverity`,
    /// `SpeculationClass`, `MountMode`, and resource-scoped `required_capabilities`.
    fn descriptor(&self) -> ToolDescriptor;

    /// Execute an authorized tool invocation using only `ctx.host_caps` for host resources.
    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError>;
}

/// Slot 4 (`oms.storage`): Privileged fenced transactional session, journal, and blob store.
#[async_trait]
pub trait SessionStore: Send + Sync {
    /// Load session metadata header, if it exists.
    async fn load_header(&self, session_id: SessionId) -> Result<Option<SessionHeader>, SdkError>;

    /// Create or update a session header under a fencing check.
    async fn upsert_header(&self, header: SessionHeader) -> Result<(), SdkError>;

    /// Load ordered canonical transcript entries for a branch (History #2).
    async fn load_transcript(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Result<Vec<CanonicalMessage>, SdkError>;

    /// Load durable execution journal entries for crash reconciliation (History #1).
    async fn load_journal(&self, session_id: SessionId) -> Result<Vec<JournalEntry>, SdkError>;

    /// Append an execution journal entry (e.g. `MayHaveDispatched`) guarded by [`StorageFence`].
    /// Returns the new session revision on success.
    async fn append_journal_entry(
        &self,
        fence: &StorageFence,
        entry: JournalEntry,
    ) -> Result<u64, SdkError>;

    /// Atomically commit Canonical Transcript adoption + final Journal entry + Retention outbox
    /// in a single fenced transaction (RFC-0001 §2.2, §4.4 Slot 2 & 4, B1).
    /// Returns the new session revision on success.
    async fn commit_exchange_atomic(
        &self,
        fence: &StorageFence,
        message: CanonicalMessage,
        journal_entry: JournalEntry,
        retention_outbox: Vec<RetentionRecord>,
    ) -> Result<u64, SdkError>;

    /// Persist immutable content blob after verifying SHA-256 `digest`.
    async fn store_blob(&self, digest: &ContentDigest, bytes: &[u8]) -> Result<BlobRef, SdkError>;

    /// Load immutable blob bytes (caller must enforce authorization; digest is not authorization).
    async fn load_blob(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError>;
}

/// Slot 5 (`oms.middleware`): Immutable proposal gate for hooks, rules, advisors, and modes.
#[async_trait]
pub trait Middleware: Send + Sync {
    fn middleware_id(&self) -> &str;

    /// Inspect a prepared tool invocation and return an immutable [`MiddlewareProposal`].
    ///
    /// Per RFC-0001 B5 / Scenario 5, any `RewriteToolArguments` proposal is revalidated
    /// and automatically invalidates any prior approval!
    async fn before_tool_authorize(
        &self,
        invocation: &ToolInvocation,
    ) -> Result<MiddlewareProposal, SdkError>;

    /// Optionally submit typed [`PromptContribution`]s to the runtime `PromptPlanner`.
    async fn contribute_prompt(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
        scope: &ExecutionContextScope,
    ) -> Result<Vec<PromptContribution>, SdkError>;
}

/// Host capability broker proxy exposed to tools (in-process OR over RPC `HostCall`).
///
/// Every call enforces dispatch-time handle, capability, and `lease_epoch`/`policy_epoch`/
/// `capability_epoch` revalidation prior to OS I/O (RFC-0001 §4.3, B3, Scenarios 7 & 10).
#[async_trait]
pub trait HostCapProxy: Send + Sync {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError>;
    async fn fs_list(&self, req: HostFsListRequest) -> Result<HostFsListResponse, SdkError>;
}

/// Host capability proxy that denies every call with the same reason, for code that must run
/// without host authority.
#[derive(Debug, Clone, Copy)]
pub struct DenyAllHostCapProxy {
    reason: &'static str,
}

impl DenyAllHostCapProxy {
    /// Create a proxy whose calls fail with [`SdkError::CapabilityDenied`] and this `reason`.
    pub const fn new(reason: &'static str) -> Self {
        Self { reason }
    }
}

#[async_trait]
impl HostCapProxy for DenyAllHostCapProxy {
    async fn fs_read(&self, _req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        Err(SdkError::CapabilityDenied(self.reason.to_owned()))
    }

    async fn fs_list(&self, _req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        Err(SdkError::CapabilityDenied(self.reason.to_owned()))
    }
}

/// Streaming HTTP response returned by [`HttpCredentialBroker::execute_http_stream`].
///
/// Response status and headers are returned immediately once the upstream server responds,
/// while body chunks arrive incrementally over [`Self::chunks`].
#[derive(Debug)]
pub struct HttpBrokerStreamResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub final_url: String,
    pub redirect_count: u8,
    pub chunks: mpsc::Receiver<Result<Vec<u8>, SdkError>>,
}

/// Host HTTP & Credential Broker boundary (RFC-0001 §4.3, R19, B5).
///
/// Injects credentials from opaque [`oms_contracts::SecretHandleId`] at the transport
/// boundary and enforces [`oms_contracts::RedirectPolicy`] reauthorization on every hop.
#[async_trait]
pub trait HttpCredentialBroker: Send + Sync {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError>;

    /// Execute an authorized HTTP request and stream response body chunks incrementally.
    ///
    /// Default implementation delegates to [`Self::execute_http`] for backwards compatibility
    /// with buffered mock/RPC brokers; streaming-capable brokers override this to yield
    /// chunks as they arrive over the wire.
    async fn execute_http_stream(
        &self,
        req: HttpBrokerRequest,
    ) -> Result<HttpBrokerStreamResponse, SdkError> {
        let resp = self.execute_http(req).await?;
        let (tx, rx) = mpsc::channel(1);
        if !resp.body.is_empty() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the receiver is still held by this function, so the send cannot fail"
            )]
            let _ = tx.send(Ok(resp.body)).await;
        }
        Ok(HttpBrokerStreamResponse {
            status: resp.status,
            headers: resp.headers,
            final_url: resp.final_url,
            redirect_count: resp.redirect_count,
            chunks: rx,
        })
    }
}

/// Trusted user approval UI channel strictly separated from ordinary Slot 6 frontends
/// (RFC-0001 §4.3, §4.4 Slot 6, R16).
#[async_trait]
pub trait TrustedApprovalChannel: Send + Sync {
    async fn request_approval(&self, req: ApprovalRequest) -> Result<ApprovalDecision, SdkError>;
}
