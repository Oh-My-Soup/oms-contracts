//! Async Rust traits for all 6 OMS v2 modular slots plus host security brokers
//! (RFC-0001 §4.1, §4.3, §4.4).

mod host_fs;

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, BlobRef, BranchId, CanonicalMessage, CapabilitySpec,
    ConflictFootprint, ContentDigest, ExecutionContextScope, HttpBrokerRequest, HttpBrokerResponse,
    JournalEntry, LogicalCallId, MiddlewareProposal, ModuleIdentity, ProjectionConstraints,
    PromptContribution, ProviderEvent, ProviderRequestEnvelope, ProviderRequestPlan,
    ProviderTurnResult, RetentionRecord, SessionHeader, SessionId, StorageFence, ToolDescriptor,
    ToolInvocation, ToolOutput, ToolProgressUpdate, TrajectoryEvent,
};
use tokio::sync::{mpsc, watch};

pub use self::host_fs::{
    HostFsDirEntry, HostFsEntryKind, HostFsGlobEntry, HostFsGlobRequest, HostFsGlobResponse,
    HostFsGrepMatch, HostFsGrepRequest, HostFsGrepResponse, HostFsListRequest, HostFsListResponse,
    HostFsReadRequest, HostFsReadResponse, HostFsRemoveRequest, HostFsRenameRequest,
    HostFsStatRequest, HostFsStatResponse, HostFsWriteRequest, HostFsWriteResponse,
};
use crate::error::SdkError;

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
                // Also checks the last value of a sender that is gone.
                let abandoned = rx.wait_for(|cancelled| *cancelled).await.is_err();
                if abandoned {
                    std::future::pending::<()>().await;
                }
            }
        }
    }
}

/// Tells a running call when all earlier calls of its batch have ended (RFC-0001 §4.3).
///
/// A call that may start beside earlier ones can wait here before it does something that depends
/// on them. Earlier calls never wait for later ones, so this cannot deadlock.
#[derive(Debug, Clone)]
pub struct EarlierSettled {
    state: EarlierState,
}

#[derive(Debug, Clone)]
enum EarlierState {
    None,
    Hidden,
    Watch {
        /// Position in the batch of the first call that has not ended.
        first_open: watch::Receiver<usize>,
        position: usize,
    },
}

impl Default for EarlierSettled {
    /// A call without earlier calls.
    fn default() -> Self {
        Self {
            state: EarlierState::None,
        }
    }
}

impl EarlierSettled {
    /// For the call at `position` of a batch. `first_open` holds the position of the first call
    /// that has not ended.
    pub fn new(first_open: watch::Receiver<usize>, position: usize) -> Self {
        Self {
            state: EarlierState::Watch {
                first_open,
                position,
            },
        }
    }

    /// For a tool in another process, which is not told about other calls.
    pub fn hidden() -> Self {
        Self {
            state: EarlierState::Hidden,
        }
    }

    /// Whether all earlier calls have ended. `None` if this process does not know.
    pub fn is_settled(&self) -> Option<bool> {
        match &self.state {
            EarlierState::None => Some(true),
            EarlierState::Hidden => None,
            EarlierState::Watch {
                first_open,
                position,
            } => Some(*first_open.borrow() >= *position),
        }
    }

    /// Wait until all earlier calls have ended.
    ///
    /// # Errors
    ///
    /// Fails if this process does not know about earlier calls, or if the batch was abandoned.
    pub async fn wait(&self) -> Result<(), SdkError> {
        match &self.state {
            EarlierState::None => Ok(()),
            EarlierState::Hidden => Err(SdkError::Internal(
                "a tool in its own process is not told about earlier calls".to_owned(),
            )),
            EarlierState::Watch {
                first_open,
                position,
            } => first_open
                .clone()
                .wait_for(|open| open >= position)
                .await
                .map(|_| ())
                .map_err(|_| {
                    SdkError::Cancelled("the batch of this call was abandoned".to_owned())
                }),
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
    /// Tells when all earlier calls of the batch have ended.
    pub earlier_settled: EarlierSettled,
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
    ///
    /// Upstream HTTP rejections (e.g. `429`, `5xx`, or context-window overflow `400`) should be
    /// returned as [`SdkError::ProviderRejected`] so the runtime can apply structured pre-delta
    /// retry, fallback, `Retry-After` handling, and overflow compaction without scraping error
    /// text.
    async fn stream_turn(
        &self,
        plan: ProviderRequestPlan,
        event_tx: mpsc::Sender<ProviderEvent>,
    ) -> Result<ProviderTurnResult, SdkError>;

    /// Execute a streaming provider turn over a frozen [`ProviderRequestEnvelope`] pairing a
    /// [`ProviderRequestPlan`] with additive [`oms_contracts::ModelRequestOptions`].
    ///
    /// Taking [`ProviderRequestEnvelope`] ensures the runtime can bind both the plan and request
    /// options into the sealed `plan_digest` and durable journal entry before dispatch.
    ///
    /// Implementations (including this default) must validate the envelope fail-closed and reject
    /// any unsupported [`oms_contracts::SamplingParams`] field with [`SdkError::InvalidArgument`]
    /// naming the rejected field(s) so requested decoding bounds are never silently dropped
    /// (`CS-34`). Advisory hints (`service_tier`, `cache_retention`) and routing metadata
    /// (`model_role`) may be safely ignored by providers that do not expose them.
    async fn stream_turn_with_options(
        &self,
        envelope: ProviderRequestEnvelope,
        event_tx: mpsc::Sender<ProviderEvent>,
    ) -> Result<ProviderTurnResult, SdkError> {
        envelope.validate()?;
        if let Some(sampling) = &envelope.options.sampling {
            if !sampling.is_empty() {
                let mut unsupported = Vec::new();
                if sampling.temperature().is_some() {
                    unsupported.push("sampling.temperature");
                }
                if sampling.top_p().is_some() {
                    unsupported.push("sampling.top_p");
                }
                if sampling.top_k().is_some() {
                    unsupported.push("sampling.top_k");
                }
                if sampling.max_output_tokens().is_some() {
                    unsupported.push("sampling.max_output_tokens");
                }
                if !sampling.stop_sequences().is_empty() {
                    unsupported.push("sampling.stop_sequences");
                }
                return Err(SdkError::InvalidArgument(format!(
                    "provider `{}` does not support sampling option(s): {}",
                    self.provider_id(),
                    unsupported.join(", ")
                )));
            }
        }
        self.stream_turn(envelope.plan, event_tx).await
    }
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
    ///
    /// `payload` is the canonical exchange that `record.payload_ref` names, already loaded by the
    /// runtime. `scope` is the scope of the session that produced it, so that a later
    /// [`Self::delete_scope`] can find the retained data.
    async fn retain_exchange(
        &self,
        record: RetentionRecord,
        payload: &[u8],
        scope: &ExecutionContextScope,
    ) -> Result<(), SdkError>;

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

    /// The capabilities that a call with these `arguments` needs.
    ///
    /// The runtime calls it before admission and approval, so it must do no I/O and must return
    /// an error for arguments that it cannot map to capabilities. The default is the full list
    /// of the descriptor.
    fn invocation_capabilities(
        &self,
        _arguments: &serde_json::Value,
    ) -> Result<Vec<CapabilitySpec>, SdkError> {
        Ok(self.descriptor().required_capabilities)
    }

    /// The resources that a call with these `arguments` reads, writes and locks.
    ///
    /// The runtime runs two calls of one batch in order if they lock the same key or if one writes
    /// what the other uses. It must do no I/O. The default is the footprint of the descriptor,
    /// which is also what the runtime uses for a tool in another process.
    fn invocation_footprint(&self, _arguments: &serde_json::Value) -> Option<ConflictFootprint> {
        self.descriptor().conflict_footprint
    }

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

    /// Atomically write a regular file beneath an authorized write-enabled root handle.
    ///
    /// Default implementation denies writes fail-closed so read-only capability proxies
    /// never accidentally permit mutations.
    async fn fs_write(&self, _req: HostFsWriteRequest) -> Result<HostFsWriteResponse, SdkError> {
        Err(SdkError::CapabilityDenied(
            "fs_write is not supported by this read-only HostCapProxy".into(),
        ))
    }

    /// Remove a regular file beneath an authorized write-enabled root handle.
    async fn fs_remove(&self, _req: HostFsRemoveRequest) -> Result<(), SdkError> {
        Err(SdkError::CapabilityDenied(
            "fs_remove is not supported by this read-only HostCapProxy".into(),
        ))
    }

    /// Atomically rename/move a regular file beneath an authorized write-enabled root handle.
    async fn fs_rename(&self, _req: HostFsRenameRequest) -> Result<(), SdkError> {
        Err(SdkError::CapabilityDenied(
            "fs_rename is not supported by this read-only HostCapProxy".into(),
        ))
    }

    /// Retrieve metadata (`stat`) for a path beneath an authorized root handle.
    ///
    /// Default implementation fails closed with [`SdkError::CapabilityDenied`].
    async fn fs_stat(&self, _req: HostFsStatRequest) -> Result<HostFsStatResponse, SdkError> {
        Err(SdkError::CapabilityDenied(
            "fs_stat is not supported by this HostCapProxy".into(),
        ))
    }

    /// Search for paths matching a glob pattern beneath an authorized root handle.
    ///
    /// Default implementation fails closed with [`SdkError::CapabilityDenied`].
    async fn fs_glob(&self, _req: HostFsGlobRequest) -> Result<HostFsGlobResponse, SdkError> {
        Err(SdkError::CapabilityDenied(
            "fs_glob is not supported by this HostCapProxy".into(),
        ))
    }

    /// Search regular file contents beneath an authorized root handle.
    ///
    /// Default implementation fails closed with [`SdkError::CapabilityDenied`].
    async fn fs_grep(&self, _req: HostFsGrepRequest) -> Result<HostFsGrepResponse, SdkError> {
        Err(SdkError::CapabilityDenied(
            "fs_grep is not supported by this HostCapProxy".into(),
        ))
    }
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

    async fn fs_write(&self, _req: HostFsWriteRequest) -> Result<HostFsWriteResponse, SdkError> {
        Err(SdkError::CapabilityDenied(self.reason.to_owned()))
    }

    async fn fs_remove(&self, _req: HostFsRemoveRequest) -> Result<(), SdkError> {
        Err(SdkError::CapabilityDenied(self.reason.to_owned()))
    }

    async fn fs_rename(&self, _req: HostFsRenameRequest) -> Result<(), SdkError> {
        Err(SdkError::CapabilityDenied(self.reason.to_owned()))
    }

    async fn fs_stat(&self, _req: HostFsStatRequest) -> Result<HostFsStatResponse, SdkError> {
        Err(SdkError::CapabilityDenied(self.reason.to_owned()))
    }

    async fn fs_glob(&self, _req: HostFsGlobRequest) -> Result<HostFsGlobResponse, SdkError> {
        Err(SdkError::CapabilityDenied(self.reason.to_owned()))
    }

    async fn fs_grep(&self, _req: HostFsGrepRequest) -> Result<HostFsGrepResponse, SdkError> {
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

    /// Execute an authorized HTTP request pinned to pre-validated socket addresses so the
    /// transport connects strictly to those addresses without performing an unguarded OS DNS
    /// lookup (preventing DNS-rebinding SSRF, `CS-34`).
    ///
    /// When `pinned_addrs` is empty, delegates to [`Self::execute_http`]. Otherwise the default
    /// implementation fails closed with [`SdkError::CapabilityDenied`] so brokers that cannot
    /// enforce socket-address pinning never silently fall back to unpinned OS DNS resolution.
    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[std::net::SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        if pinned_addrs.is_empty() {
            return self.execute_http(req).await;
        }
        Err(SdkError::CapabilityDenied(
            "execute_http_pinned is not supported by this HttpCredentialBroker".into(),
        ))
    }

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

#[cfg(test)]
mod tests {
    use oms_contracts::{
        AttemptId, AuthorizationDomain, CacheRetention, CapabilityEpoch, LeaseEpoch,
        ModelRequestOptions, PolicyEpoch, ProviderFinishReason, RelativeResourcePath,
        ResourceHandleId, RunId, SamplingParams, ServiceTier, TokenUsage, TurnId,
    };

    use super::*;

    struct MinimalReadOnlyProxy;

    #[async_trait]
    impl HostCapProxy for MinimalReadOnlyProxy {
        async fn fs_read(&self, _req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
            Ok(HostFsReadResponse {
                content: Vec::new(),
                eof: true,
                total_size: 0,
            })
        }

        async fn fs_list(&self, _req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
            Ok(HostFsListResponse {
                entries: Vec::new(),
                truncated: false,
            })
        }
    }

    struct StubProvider;

    #[async_trait]
    impl Provider for StubProvider {
        fn provider_id(&self) -> &'static str {
            "stub"
        }

        async fn projection_constraints(
            &self,
            _plan: &ProviderRequestPlan,
        ) -> Result<ProjectionConstraints, SdkError> {
            Ok(ProjectionConstraints::default())
        }

        async fn stream_turn(
            &self,
            _plan: ProviderRequestPlan,
            _event_tx: mpsc::Sender<ProviderEvent>,
        ) -> Result<ProviderTurnResult, SdkError> {
            Ok(ProviderTurnResult {
                response_id: Some("resp-1".to_owned()),
                assistant_content: Vec::new(),
                tool_calls: Vec::new(),
                finish_reason: ProviderFinishReason::Stop,
                usage: TokenUsage::default(),
                replay_attachments: Vec::new(),
                continuation: None,
            })
        }
    }

    #[tokio::test]
    async fn default_host_cap_proxy_methods_fail_closed() {
        let root = ResourceHandleId::new("workspace").unwrap();
        let path = RelativeResourcePath::parse("src/lib.rs").unwrap();
        let proxy = MinimalReadOnlyProxy;
        let deny_all = DenyAllHostCapProxy::new("confined");

        let stat_req = HostFsStatRequest {
            root_handle: root.clone(),
            relative_path: path.clone(),
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        };
        let glob_req = HostFsGlobRequest {
            root_handle: root.clone(),
            relative_path: RelativeResourcePath::root(),
            pattern: "**/*.rs".to_owned(),
            max_results: 32,
            include_hidden: false,
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        };
        let grep_req = HostFsGrepRequest {
            root_handle: root,
            relative_path: path,
            pattern: "HostCapProxy".to_owned(),
            regex: false,
            case_insensitive: false,
            path_glob: Some("*.rs".to_owned()),
            max_matches: 16,
            max_file_bytes: Some(1024 * 1024),
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        };

        assert!(matches!(
            proxy.fs_stat(stat_req.clone()).await,
            Err(SdkError::CapabilityDenied(_))
        ));
        assert!(matches!(
            proxy.fs_glob(glob_req.clone()).await,
            Err(SdkError::CapabilityDenied(_))
        ));
        assert!(matches!(
            proxy.fs_grep(grep_req.clone()).await,
            Err(SdkError::CapabilityDenied(_))
        ));

        assert_eq!(
            deny_all.fs_stat(stat_req).await,
            Err(SdkError::CapabilityDenied("confined".to_owned()))
        );
        assert_eq!(
            deny_all.fs_glob(glob_req).await,
            Err(SdkError::CapabilityDenied("confined".to_owned()))
        );
        assert_eq!(
            deny_all.fs_grep(grep_req).await,
            Err(SdkError::CapabilityDenied("confined".to_owned()))
        );
    }

    #[tokio::test]
    async fn provider_stream_turn_with_options_delegates_default_and_rejects_unsupported_options() {
        let provider = StubProvider;
        let plan = ProviderRequestPlan {
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            run_id: RunId::initial(),
            turn_id: TurnId::initial(),
            attempt_id: AttemptId::initial(),
            model: "test-model".to_owned(),
            messages: Vec::new(),
            tools: Vec::new(),
            rendered_contributions: Vec::new(),
            replay_attachments: Vec::new(),
            continuation: None,
            projection_constraints: None,
            cache_routing_key: None,
            prefix_fingerprint: None,
            authorization_domain: AuthorizationDomain::new("domain").unwrap(),
            plan_digest: ContentDigest::sha256_of(b"plan"),
        };
        let default_envelope = plan.clone().with_options(ModelRequestOptions::new());
        let (tx, _rx) = mpsc::channel(4);
        let result = provider
            .stream_turn_with_options(default_envelope, tx)
            .await
            .unwrap();
        assert_eq!(result.response_id.as_deref(), Some("resp-1"));

        // Advisory hints (`service_tier`, `cache_retention`) and `model_role` metadata may be
        // safely ignored by the default implementation.
        let hints_only = ModelRequestOptions::new()
            .with_service_tier(ServiceTier::Fast)
            .with_cache_retention(CacheRetention::Ephemeral)
            .with_model_role(oms_contracts::ModelRole::Smol);
        let (tx_hints, _rx_hints) = mpsc::channel(4);
        let hints_result = provider
            .stream_turn_with_options(plan.clone().with_options(hints_only), tx_hints)
            .await
            .unwrap();
        assert_eq!(hints_result.response_id.as_deref(), Some("resp-1"));

        // Unsupported sampling parameters must fail closed and name the rejected field(s).
        let with_sampling = ModelRequestOptions::new()
            .with_sampling(
                SamplingParams::new()
                    .with_temperature(0.5)
                    .unwrap()
                    .with_max_output_tokens(256)
                    .unwrap(),
            )
            .unwrap();
        let envelope = plan.with_options(with_sampling);
        let (tx2, _rx2) = mpsc::channel(4);
        let err = provider
            .stream_turn_with_options(envelope, tx2)
            .await
            .unwrap_err();
        match err {
            SdkError::InvalidArgument(msg) => {
                assert!(msg.contains("sampling.temperature"), "got: {msg}");
                assert!(msg.contains("sampling.max_output_tokens"), "got: {msg}");
            }
            other => panic!("expected InvalidArgument naming sampling fields, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn default_http_broker_execute_http_pinned_delegates_when_empty_and_fails_closed_when_pinned()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use oms_contracts::RedirectPolicy;

        struct StubBroker {
            calls: AtomicUsize,
        }

        #[async_trait]
        impl HttpCredentialBroker for StubBroker {
            async fn execute_http(
                &self,
                req: HttpBrokerRequest,
            ) -> Result<HttpBrokerResponse, SdkError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(HttpBrokerResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: b"ok".to_vec(),
                    final_url: req.url,
                    redirect_count: 0,
                })
            }
        }

        let broker = StubBroker {
            calls: AtomicUsize::new(0),
        };
        let req = HttpBrokerRequest {
            method: "GET".to_owned(),
            url: "https://api.example.com/search".to_owned(),
            headers: BTreeMap::new(),
            body: Vec::new(),
            secret_handle: None,
            credential_header: None,
            credential_prefix: None,
            credential_scope: None,
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms: 5_000,
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        };

        let pinned: std::net::SocketAddr = "93.184.216.34:443".parse().unwrap();
        assert!(matches!(
            broker.execute_http_pinned(req.clone(), &[pinned]).await,
            Err(SdkError::CapabilityDenied(_))
        ));
        assert_eq!(broker.calls.load(Ordering::SeqCst), 0);

        let reply = broker.execute_http_pinned(req, &[]).await.unwrap();
        assert_eq!(reply.status, 200);
        assert_eq!(broker.calls.load(Ordering::SeqCst), 1);
    }
}
