//! Ready-to-use Protobuf RPC server (`RpcToolServer`) and host client (`RpcToolClient`)
//! for out-of-process Slot 3 tools (RFC-0001 §4.2, §4.4 Slot 3, Phase 1C).
//!
//! Supports full-duplex multiplexing, flow-controlled streaming progress, priority
//! cancellation, and mid-invocation `HostCall` callbacks (`fs_read` / `fs_list`)
//! backed by [`HostCapProxy`].

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use oms_contracts::{
    AuthorizationBinding, CapabilitySpec, ConnectionEpoch, ContractSlot, LogicalCallId,
    RPC_PROTOCOL_VERSION, RPC_PROTOCOL_WIRE_VERSION, RelativeResourcePath, ResourceHandleId,
    ToolDescriptor, ToolInvocation, ToolOutput, ToolProgressUpdate, TrustClass,
};
use oms_wire::{
    CancelOutcome, InboundInvocation, InboundInvocationContext, IncomingHostCall,
    InvocationCancelHandle, InvocationEvent, InvocationHandle, RpcEndpoint, WireDeadlines,
    WireError, WireLimits, open_tool_invoke, open_tool_list,
    proto::{
        self, HandshakeInfo, WireFaultCode, WireHostOpKind, WireNonExecutionProof, data, finish,
        host_call, host_reply, open,
    },
    tool_descriptor_from_wire, tool_descriptor_to_wire, tool_invocation_from_wire,
    tool_output_from_wire, tool_output_to_wire, trust_class_to_wire,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{
    error::SdkError,
    traits::{
        CancelSignal, HostCapProxy, HostFsDirEntry, HostFsListRequest, HostFsListResponse,
        HostFsReadRequest, HostFsReadResponse, ProgressReporter, ProgressSink, Tool,
        ToolExecutionContext,
    },
};

/// Construct a validated [`HandshakeInfo`] populated from module metadata and [`WireLimits`].
pub fn default_handshake_info(
    module_id: impl Into<String>,
    module_version: impl Into<String>,
    trust_class: TrustClass,
    supported_slots: &[ContractSlot],
    limits: &WireLimits,
) -> HandshakeInfo {
    HandshakeInfo {
        wire_protocol_version: RPC_PROTOCOL_WIRE_VERSION,
        rpc_protocol_semver: RPC_PROTOCOL_VERSION.to_owned(),
        module_id: module_id.into(),
        module_version: module_version.into(),
        trust_class: trust_class_to_wire(trust_class) as i32,
        supported_slots: supported_slots
            .iter()
            .map(|slot| slot.slot_name().to_owned())
            .collect(),
        max_frame_bytes: limits.max_frame_bytes,
        initial_window_bytes: limits.initial_stream_window_bytes,
        max_concurrent_invocations: u32::try_from(limits.max_concurrent_invocations)
            .unwrap_or(u32::MAX),
        max_concurrent_callbacks: u32::try_from(limits.max_concurrent_callbacks)
            .unwrap_or(u32::MAX),
        max_callback_depth: limits.max_callback_depth,
    }
}

// ============================================================================
// Plugin Side: RpcToolServer + RpcHostCapProxy + RpcProgressSink
// ============================================================================

struct RpcHostCapProxy {
    inv_ctx: InboundInvocationContext,
}

#[async_trait]
impl HostCapProxy for RpcHostCapProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        let wire_req = proto::HostFsReadRequest {
            root_handle: req.root_handle.as_str().to_owned(),
            relative_path: req.relative_path.as_str().to_owned(),
            offset: req.offset,
            max_bytes: req.max_bytes,
            lease_epoch: req.lease_epoch.as_u64(),
            policy_epoch: req.policy_epoch.as_u64(),
            capability_epoch: req.capability_epoch.as_u64(),
        };

        let reply = self
            .inv_ctx
            .host_call(
                WireHostOpKind::FsRead,
                1,
                host_call::Payload::FsRead(wire_req),
            )
            .await?;

        match reply.result {
            Some(host_reply::Result::FsRead(resp)) => Ok(HostFsReadResponse {
                content: resp.content,
                eof: resp.eof,
                total_size: resp.total_size,
            }),
            Some(host_reply::Result::Error(err)) => {
                let code =
                    WireFaultCode::try_from(err.code).unwrap_or(WireFaultCode::InternalError);
                Err(SdkError::from_wire_fault(code, err.message))
            }
            _ => Err(SdkError::Wire(WireError::ProtocolViolation(
                "unexpected HostReply variant for fs_read".into(),
            ))),
        }
    }

    async fn fs_list(&self, req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        let wire_req = proto::HostFsListRequest {
            root_handle: req.root_handle.as_str().to_owned(),
            relative_path: req.relative_path.as_str().to_owned(),
            max_entries: req.max_entries,
            lease_epoch: req.lease_epoch.as_u64(),
            policy_epoch: req.policy_epoch.as_u64(),
            capability_epoch: req.capability_epoch.as_u64(),
        };

        let reply = self
            .inv_ctx
            .host_call(
                WireHostOpKind::FsList,
                1,
                host_call::Payload::FsList(wire_req),
            )
            .await?;

        match reply.result {
            Some(host_reply::Result::FsList(resp)) => Ok(HostFsListResponse {
                entries: resp
                    .entries
                    .into_iter()
                    .map(|entry| HostFsDirEntry {
                        name: entry.name,
                        is_dir: entry.is_dir,
                        byte_size: entry.byte_size,
                    })
                    .collect(),
                truncated: resp.truncated,
            }),
            Some(host_reply::Result::Error(err)) => {
                let code =
                    WireFaultCode::try_from(err.code).unwrap_or(WireFaultCode::InternalError);
                Err(SdkError::from_wire_fault(code, err.message))
            }
            _ => Err(SdkError::Wire(WireError::ProtocolViolation(
                "unexpected HostReply variant for fs_list".into(),
            ))),
        }
    }
}

struct RpcProgressSink {
    inv_ctx: InboundInvocationContext,
}

#[async_trait]
impl ProgressSink for RpcProgressSink {
    async fn report(&self, update: ToolProgressUpdate, chunk: Vec<u8>) -> Result<(), SdkError> {
        let wire_progress = proto::ToolProgress {
            logical_call_id: update.logical_call_id.as_u64(),
            message: update.message,
            bytes_processed: update.bytes_processed.unwrap_or(0),
            total_bytes: update.total_bytes.unwrap_or(0),
            chunk,
        };
        self.inv_ctx
            .send_data(proto::Data {
                payload: Some(data::Payload::ToolProgress(wire_progress)),
            })
            .await?;
        Ok(())
    }
}

/// Out-of-process Protobuf RPC server hosting one or more Slot 3 [`Tool`] implementations.
///
/// Runs over stdio (`serve_stdio`) or any duplex `AsyncRead + AsyncWrite` (`serve`).
/// Tools executed by `RpcToolServer` automatically receive a [`HostCapProxy`] that
/// transparently issues mid-invocation `HostCall` callbacks (`fs_read` / `fs_list`)
/// over the same duplex connection with zero deadlock.
///
/// A tool that panics fails its own call with `InternalError`. Other calls are not affected.
pub struct RpcToolServer {
    handshake_info: HandshakeInfo,
    tools: HashMap<String, Arc<dyn Tool>>,
    limits: WireLimits,
    deadlines: WireDeadlines,
}

impl RpcToolServer {
    /// Create a new `RpcToolServer` advertising `handshake_info`.
    pub fn new(handshake_info: HandshakeInfo) -> Self {
        Self {
            handshake_info,
            tools: HashMap::new(),
            limits: WireLimits::default(),
            deadlines: WireDeadlines::default(),
        }
    }

    /// Register a [`Tool`] implementation (indexed by `tool.descriptor().tool_id`).
    pub fn with_tool(mut self, tool: Arc<dyn Tool>) -> Self {
        let id = tool.descriptor().tool_id;
        self.tools.insert(id, tool);
        self
    }

    /// Override default [`WireLimits`].
    pub fn with_limits(mut self, limits: WireLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Override default R17 [`WireDeadlines`].
    pub fn with_deadlines(mut self, deadlines: WireDeadlines) -> Self {
        self.deadlines = deadlines;
        self
    }

    /// Serve tool invocations over process stdin/stdout (standard Phase 1C transport).
    pub async fn serve_stdio(self, connection_epoch: ConnectionEpoch) -> Result<(), SdkError> {
        self.serve(tokio::io::stdin(), tokio::io::stdout(), connection_epoch)
            .await
    }

    /// Serve tool invocations over any full-duplex `AsyncRead + AsyncWrite` transport.
    pub async fn serve<R, W>(
        self,
        reader: R,
        writer: W,
        connection_epoch: ConnectionEpoch,
    ) -> Result<(), SdkError>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let endpoint = RpcEndpoint::accept_plugin(
            reader,
            writer,
            connection_epoch,
            self.handshake_info,
            self.limits,
            self.deadlines,
        )
        .await?;

        let Some(mut incoming_rx) = endpoint.take_incoming_invocations() else {
            return Err(SdkError::Internal(
                "failed to claim incoming invocation receiver".into(),
            ));
        };

        let tools = Arc::new(self.tools);
        let mut active_tasks = Vec::new();

        while let Some(inv) = incoming_rx.recv().await {
            let tools_ref = Arc::clone(&tools);
            let handle = tokio::spawn(async move {
                handle_inbound_invocation(inv, tools_ref).await;
            });
            active_tasks.push(handle);
            // Prune completed task handles to prevent unbounded Vec growth on long-lived plugins.
            active_tasks.retain(|task| !task.is_finished());
        }

        for task in active_tasks {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a panicked handler already answered its call, because dropping the invocation sends a fault"
            )]
            let _ = task.await;
        }
        Ok(())
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "sending an outcome fails only when the connection is closed or torn down, so no host is left to tell"
)]
async fn handle_inbound_invocation(
    inv: InboundInvocation,
    tools: Arc<HashMap<String, Arc<dyn Tool>>>,
) {
    // Check pre-dispatch cancellation BEFORE executing any tool logic (authoritative non-execution).
    if inv.is_cancelled() {
        let _ = inv.send_cancel_ack(
            WireNonExecutionProof::PreDispatchRejected,
            "cancelled prior to tool dispatch",
        );
        let _ = inv.fail(WireFaultCode::Cancelled, "cancelled prior to dispatch");
        return;
    }

    match inv.open().payload.clone() {
        Some(open::Payload::ToolList(_)) => {
            let mut wire_tools = Vec::with_capacity(tools.len());
            let mut sorted_tools: Vec<(&String, &Arc<dyn Tool>)> = tools.iter().collect();
            sorted_tools.sort_by_key(|(tool_id, _)| *tool_id);
            for (_, tool) in sorted_tools {
                let desc = tool.descriptor();
                match tool_descriptor_to_wire(&desc) {
                    Ok(w) => wire_tools.push(w),
                    Err(error) => {
                        let _ = inv.fail(WireFaultCode::InternalError, error.to_string());
                        return;
                    }
                }
            }
            let _ = inv
                .finish(proto::Finish {
                    payload: Some(finish::Payload::ToolList(proto::ToolListResponse {
                        tools: wire_tools,
                    })),
                })
                .await;
        }

        Some(open::Payload::ToolInvoke(wire_invoke)) => {
            let domain_inv = match tool_invocation_from_wire(&wire_invoke) {
                Ok(invocation) => invocation,
                Err(error) => {
                    let _ = inv.fail(WireFaultCode::InvalidArgument, error.to_string());
                    return;
                }
            };

            let Some(tool) = tools.get(&domain_inv.tool_id).cloned() else {
                let _ = inv.fail(
                    WireFaultCode::NotFound,
                    format!("unknown tool_id `{}`", domain_inv.tool_id),
                );
                return;
            };

            let inv_ctx = inv.context_handle();
            let (cancel_tx, cancel_signal) = CancelSignal::channel();

            let ctx = ToolExecutionContext {
                host_caps: Arc::new(RpcHostCapProxy {
                    inv_ctx: inv_ctx.clone(),
                }),
                progress: ProgressReporter::new(
                    domain_inv.logical_call_id,
                    Arc::new(RpcProgressSink { inv_ctx }),
                ),
                cancel: cancel_signal,
            };

            let logical_call_id = domain_inv.logical_call_id;

            tokio::select! {
                exec_res = tool.execute(domain_inv, ctx) => {
                    match exec_res {
                        Ok(output) => {
                            match tool_output_to_wire(logical_call_id, &output) {
                                Ok(wire_res) => {
                                    let _ = inv
                                        .finish(proto::Finish {
                                            payload: Some(finish::Payload::ToolResult(wire_res)),
                                        })
                                        .await;
                                }
                                Err(error) => {
                                    let _ = inv.fail(WireFaultCode::InternalError, error.to_string());
                                }
                            }
                        }
                        Err(err) => {
                            let _ = inv.fail(err.to_wire_fault_code(), err.to_string());
                        }
                    }
                }
                () = inv.cancelled() => {
                    cancel_tx.send_replace(true);
                    let _ = inv.send_cancel_ack(
                        WireNonExecutionProof::None,
                        "cancelled mid-execution; non-execution not proven",
                    );
                    let _ = inv.fail(WireFaultCode::Cancelled, "invocation cancelled by host");
                }
            }
        }

        _ => {
            let method = inv.open().method.clone();
            let _ = inv.fail(
                WireFaultCode::InvalidArgument,
                format!("unsupported Open method `{method}`"),
            );
        }
    }
}

// ============================================================================
// Host Side: RpcToolClient + ToolInvocationStream
// ============================================================================

/// Streaming event produced by [`ToolInvocationStream::next_event`].
#[derive(Debug)]
pub enum ToolStreamEvent {
    Progress {
        update: ToolProgressUpdate,
        chunk: Vec<u8>,
    },
    Terminal(Result<ToolOutput, SdkError>),
}

/// Host-owned authorization context recorded for an in-flight RPC invocation.
///
/// Stored strictly on the host side keyed by wire `request_id` so untrusted plugins
/// can NEVER forge fencing epochs or bypass `granted_capabilities` via wire `HostCall` fields.
#[derive(Debug, Clone)]
struct ActiveInvocationAuth {
    binding: Option<AuthorizationBinding>,
    granted_capabilities: Vec<CapabilitySpec>,
}

/// RAII guard guaranteeing that an invocation's host-side authorization entry is
/// removed from `active_invocations` on completion, cancellation, or drop.
struct ActiveInvocationGuard {
    active_invocations: Arc<Mutex<HashMap<u64, ActiveInvocationAuth>>>,
    request_id: u64,
}

impl ActiveInvocationGuard {
    fn remove_now(&self) {
        let mut guard = self
            .active_invocations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&self.request_id);
    }
}

impl Drop for ActiveInvocationGuard {
    fn drop(&mut self) {
        self.remove_now();
    }
}

/// Host-side streaming handle for an in-flight RPC tool invocation.
pub struct ToolInvocationStream {
    handle: InvocationHandle,
    auth_guard: ActiveInvocationGuard,
}

impl ToolInvocationStream {
    /// Request ID on the underlying multiplexed `RpcEndpoint`.
    pub fn request_id(&self) -> u64 {
        self.handle.request_id()
    }

    /// Obtain a cloneable cancellation handle usable concurrently while streaming.
    pub fn cancel_handle(&self) -> InvocationCancelHandle {
        self.handle.cancel_handle()
    }

    /// Request priority cancellation bounded by `cancel_deadline`.
    pub async fn cancel(&self, reason: impl Into<String>) -> Result<CancelOutcome, WireError> {
        // Immediately revoke host-side callback authorization when cancellation starts.
        self.auth_guard.remove_now();
        self.handle.cancel(reason).await
    }

    /// Receive the next ordered progress event or the single terminal [`ToolOutput`] outcome.
    pub async fn next_event(&mut self) -> Option<ToolStreamEvent> {
        loop {
            let Some(ev) = self.handle.next_event().await else {
                self.auth_guard.remove_now();
                return None;
            };
            match ev {
                InvocationEvent::Data(data) => {
                    if let Some(data::Payload::ToolProgress(tp)) = data.payload {
                        return Some(ToolStreamEvent::Progress {
                            update: ToolProgressUpdate {
                                logical_call_id: LogicalCallId::new(tp.logical_call_id),
                                message: tp.message,
                                bytes_processed: (tp.bytes_processed > 0)
                                    .then_some(tp.bytes_processed),
                                total_bytes: (tp.total_bytes > 0).then_some(tp.total_bytes),
                            },
                            chunk: tp.chunk,
                        });
                    }
                }
                InvocationEvent::Terminal(res) => {
                    self.auth_guard.remove_now();
                    let mapped = match res {
                        Ok(fin) => match fin.payload {
                            Some(finish::Payload::ToolResult(wire_res)) => {
                                tool_output_from_wire(&wire_res).map_err(SdkError::Wire)
                            }
                            _ => Err(SdkError::Wire(WireError::ProtocolViolation(
                                "expected ToolResult in Finish payload".into(),
                            ))),
                        },
                        Err(WireError::RemoteFault { code, message }) => {
                            Err(SdkError::from_wire_fault(code, message))
                        }
                        Err(error) => Err(SdkError::Wire(error)),
                    };
                    return Some(ToolStreamEvent::Terminal(mapped));
                }
            }
        }
    }

    /// Drain all progress updates (replenishing flow control) and return the single terminal [`ToolOutput`].
    pub async fn wait_output(mut self) -> Result<ToolOutput, SdkError> {
        while let Some(ev) = self.next_event().await {
            if let ToolStreamEvent::Terminal(res) = ev {
                return res;
            }
        }
        Err(SdkError::Wire(WireError::ConnectionClosed(
            "tool stream ended without terminal outcome".into(),
        )))
    }
}

/// Host-side RPC client connecting to an out-of-process tool subprocess over stdio/pipes
/// (or any `AsyncRead + AsyncWrite`), dispatching mid-invocation `HostCall`s through a
/// [`HostCapProxy`].
pub struct RpcToolClient {
    endpoint: Arc<RpcEndpoint>,
    active_invocations: Arc<Mutex<HashMap<u64, ActiveInvocationAuth>>>,
    callback_dispatcher: Option<tokio::task::JoinHandle<()>>,
}

impl RpcToolClient {
    /// Connect to a tool plugin over any full-duplex `AsyncRead + AsyncWrite` pair.
    pub async fn connect<R, W>(
        reader: R,
        writer: W,
        connection_epoch: ConnectionEpoch,
        host_info: HandshakeInfo,
        host_caps: Arc<dyn HostCapProxy>,
        limits: WireLimits,
        deadlines: WireDeadlines,
    ) -> Result<Self, SdkError>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let endpoint = Arc::new(
            RpcEndpoint::connect_host(
                reader,
                writer,
                connection_epoch,
                host_info,
                limits,
                deadlines.clone(),
            )
            .await?,
        );

        let active_invocations: Arc<Mutex<HashMap<u64, ActiveInvocationAuth>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let callback_dispatcher = endpoint.take_incoming_callbacks().map(|mut rx| {
            let callback_deadline = deadlines.callback_deadline;
            let active_ref = Arc::clone(&active_invocations);
            tokio::spawn(async move {
                while let Some(cb) = rx.recv().await {
                    let proxy = Arc::clone(&host_caps);
                    let active_for_cb = Arc::clone(&active_ref);
                    // Spawn each HostCall concurrently so callbacks never block one another or the demux!
                    tokio::spawn(async move {
                        dispatch_host_call(cb, proxy, active_for_cb, callback_deadline).await;
                    });
                }
            })
        });

        Ok(Self {
            endpoint,
            active_invocations,
            callback_dispatcher,
        })
    }

    /// Convenience constructor attaching to a spawned `tokio::process::Child`'s piped stdout/stdin.
    pub async fn from_child(
        child: &mut tokio::process::Child,
        connection_epoch: ConnectionEpoch,
        host_info: HandshakeInfo,
        host_caps: Arc<dyn HostCapProxy>,
        limits: WireLimits,
        deadlines: WireDeadlines,
    ) -> Result<Self, SdkError> {
        let stdout = child.stdout.take().ok_or_else(|| {
            SdkError::InvalidArgument("child process must be spawned with piped stdout".into())
        })?;
        let stdin = child.stdin.take().ok_or_else(|| {
            SdkError::InvalidArgument("child process must be spawned with piped stdin".into())
        })?;
        Self::connect(
            stdout,
            stdin,
            connection_epoch,
            host_info,
            host_caps,
            limits,
            deadlines,
        )
        .await
    }

    /// Handshake metadata advertised by the connected plugin.
    pub fn peer_info(&self) -> &HandshakeInfo {
        self.endpoint.peer_info()
    }

    /// Access the underlying multiplexed [`RpcEndpoint`] (e.g. for metrics or deadlines).
    pub fn endpoint(&self) -> &Arc<RpcEndpoint> {
        &self.endpoint
    }

    /// Request the plugin's tool descriptors (`"tool.list"`).
    pub async fn list_tools(&self) -> Result<Vec<ToolDescriptor>, SdkError> {
        let open = open_tool_list(self.endpoint.limits().initial_stream_window_bytes);
        let handle = self.endpoint.open_invocation(open)?;
        let fin = handle.wait_finish().await?;
        match fin.payload {
            Some(finish::Payload::ToolList(list)) => list
                .tools
                .iter()
                .map(tool_descriptor_from_wire)
                .collect::<Result<Vec<_>, _>>()
                .map_err(SdkError::Wire),
            _ => Err(SdkError::Wire(WireError::ProtocolViolation(
                "expected ToolListResponse in Finish payload".into(),
            ))),
        }
    }

    /// Invoke a tool and await its final [`ToolOutput`] (draining any streaming progress).
    pub async fn invoke_tool(&self, invocation: ToolInvocation) -> Result<ToolOutput, SdkError> {
        let stream = self.invoke_tool_streaming(invocation).await?;
        stream.wait_output().await
    }

    /// Invoke a tool and return a streaming handle yielding ordered progress updates and
    /// the single terminal [`ToolOutput`] outcome (plus priority `cancel()` support).
    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "public API that callers in other crates await"
    )]
    pub async fn invoke_tool_streaming(
        &self,
        invocation: ToolInvocation,
    ) -> Result<ToolInvocationStream, SdkError> {
        let auth = ActiveInvocationAuth {
            binding: invocation.binding.clone(),
            granted_capabilities: invocation.granted_capabilities.clone(),
        };
        let open = open_tool_invoke(
            &invocation,
            self.endpoint.limits().initial_stream_window_bytes,
        )?;

        // Hold `active_invocations` across `open_invocation` (synchronous O(1), no `.await`)
        // so an immediate plugin `HostCall` can never race ahead of host authorization setup.
        let handle = {
            let mut active = self
                .active_invocations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let handle = self.endpoint.open_invocation(open)?;
            active.insert(handle.request_id(), auth);
            handle
        };

        let auth_guard = ActiveInvocationGuard {
            active_invocations: Arc::clone(&self.active_invocations),
            request_id: handle.request_id(),
        };
        Ok(ToolInvocationStream { handle, auth_guard })
    }

    /// Cleanly shut down the RPC client connection.
    pub fn shutdown(&self) {
        self.active_invocations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.endpoint.shutdown();
    }
}

impl Drop for RpcToolClient {
    fn drop(&mut self) {
        self.active_invocations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.endpoint.shutdown();
        if let Some(handle) = self.callback_dispatcher.take() {
            handle.abort();
        }
    }
}

const SCRUBBED_STALE_EPOCH_MESSAGE: &str = "stale authorization epoch";

fn sanitize_host_call_error(err: &SdkError) -> (WireFaultCode, String) {
    if matches!(err, SdkError::StaleEpoch(_)) {
        return (
            WireFaultCode::CapabilityDenied,
            SCRUBBED_STALE_EPOCH_MESSAGE.to_owned(),
        );
    }
    let msg = err.to_string();
    if !matches!(err, SdkError::NotFound(_) | SdkError::InvalidArgument(_)) {
        let lower = msg.to_ascii_lowercase();
        if lower.contains("epoch fence")
            || lower.contains("epoch mismatch")
            || lower.contains("lease_epoch")
            || lower.contains("policy_epoch")
            || lower.contains("capability_epoch")
            || lower.contains("stale epoch")
            || lower.contains("stale_epoch")
        {
            return (
                WireFaultCode::CapabilityDenied,
                SCRUBBED_STALE_EPOCH_MESSAGE.to_owned(),
            );
        }
    }
    (err.to_wire_fault_code(), msg)
}

fn relative_path_within_prefix<'a>(
    subpath: Option<&RelativeResourcePath>,
    req_path: &'a RelativeResourcePath,
) -> Option<&'a str> {
    match subpath {
        None => Some(req_path.as_str()),
        Some(prefix) if prefix.is_root() => Some(req_path.as_str()),
        Some(prefix) => {
            let req = req_path.as_str();
            let pref = prefix.as_str();
            if req == pref {
                Some("")
            } else {
                req.strip_prefix(pref)
                    .and_then(|rest| rest.strip_prefix('/'))
            }
        }
    }
}

fn matches_allowed_extension(path: &RelativeResourcePath, allowed_extensions: &[String]) -> bool {
    if allowed_extensions.is_empty() {
        return true;
    }
    let file_name = path.as_str().rsplit('/').next().unwrap_or("");
    let Some(ext) = std::path::Path::new(file_name)
        .extension()
        .and_then(|extension| extension.to_str())
    else {
        return false;
    };
    if ext.is_empty() {
        return false;
    }
    allowed_extensions.iter().any(|allowed| {
        let normalized = allowed.strip_prefix('.').unwrap_or(allowed.as_str());
        !normalized.is_empty() && ext.eq_ignore_ascii_case(normalized)
    })
}

fn authorize_fs_read(
    granted_capabilities: &[CapabilitySpec],
    req_root: &ResourceHandleId,
    req_path: &RelativeResourcePath,
    req_max_bytes: u32,
) -> Option<u32> {
    for cap in granted_capabilities {
        let CapabilitySpec::FsRead {
            root_handle,
            subpath,
            constraints,
        } = cap
        else {
            continue;
        };

        if root_handle != req_root {
            continue;
        }

        let Some(rel_below) = relative_path_within_prefix(subpath.as_ref(), req_path) else {
            continue;
        };

        if !constraints.allow_subdirectories && rel_below.contains('/') {
            continue;
        }

        if !matches_allowed_extension(req_path, &constraints.allowed_extensions) {
            continue;
        }

        if let Some(limit) = constraints.max_read_bytes {
            // Reject over-budget reads AND zero-byte requests (which downstream proxies
            // may treat as unlimited) before ever touching `HostCapProxy`.
            if req_max_bytes == 0 || u64::from(req_max_bytes) > limit {
                continue;
            }
        }

        return Some(req_max_bytes);
    }
    None
}

fn authorize_fs_list(
    granted_capabilities: &[CapabilitySpec],
    req_root: &ResourceHandleId,
    req_path: &RelativeResourcePath,
) -> bool {
    for cap in granted_capabilities {
        let CapabilitySpec::FsRead {
            root_handle,
            subpath,
            constraints,
        } = cap
        else {
            continue;
        };

        if root_handle != req_root {
            continue;
        }

        if !constraints.allow_list_dir {
            continue;
        }

        let Some(rel_below) = relative_path_within_prefix(subpath.as_ref(), req_path) else {
            continue;
        };

        if !constraints.allow_subdirectories && !rel_below.is_empty() {
            continue;
        }

        return true;
    }
    false
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "a reply fails only when the connection is closed or torn down, so no plugin is left to answer"
)]
async fn dispatch_host_call(
    cb: IncomingHostCall,
    host_caps: Arc<dyn HostCapProxy>,
    active_invocations: Arc<Mutex<HashMap<u64, ActiveInvocationAuth>>>,
    callback_deadline: std::time::Duration,
) {
    // 1. Fail closed on orphan, post-completion, or cancelled parent invocations.
    let auth = if cb.is_parent_active() {
        let guard = active_invocations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(&cb.parent_request_id()).cloned()
    } else {
        None
    };
    let Some(auth) = auth else {
        let _ = cb.reply_error(
            WireFaultCode::CapabilityDenied,
            "unknown or completed parent invocation",
        );
        return;
    };

    // 2. Authoritative Host Binding Override:
    //    Require a host-owned AuthorizationBinding and NEVER trust untrusted wire epochs.
    let Some(ref binding) = auth.binding else {
        let _ = cb.reply_error(
            WireFaultCode::CapabilityDenied,
            "missing host authorization binding",
        );
        return;
    };

    match cb.call().payload.clone() {
        Some(host_call::Payload::FsRead(wire_req)) => {
            let root_handle = match ResourceHandleId::new(wire_req.root_handle) {
                Ok(handle) => handle,
                Err(error) => {
                    let _ = cb.reply_error(WireFaultCode::CapabilityDenied, error.to_string());
                    return;
                }
            };
            let relative_path = match RelativeResourcePath::parse(&wire_req.relative_path) {
                Ok(path) => path,
                Err(error) => {
                    let _ = cb.reply_error(WireFaultCode::CapabilityDenied, error.to_string());
                    return;
                }
            };

            // 3. Explicit granted_capabilities containment check BEFORE calling host_caps.
            let Some(authorized_max_bytes) = authorize_fs_read(
                &auth.granted_capabilities,
                &root_handle,
                &relative_path,
                wire_req.max_bytes,
            ) else {
                let _ = cb.reply_error(
                    WireFaultCode::CapabilityDenied,
                    "capability denied by host grant",
                );
                return;
            };

            let req = HostFsReadRequest {
                root_handle,
                relative_path,
                offset: wire_req.offset,
                max_bytes: authorized_max_bytes,
                lease_epoch: binding.lease_epoch,
                policy_epoch: binding.policy_epoch,
                capability_epoch: binding.capability_epoch,
            };

            match tokio::time::timeout(callback_deadline, host_caps.fs_read(req)).await {
                Ok(Ok(resp)) => {
                    let _ = cb.reply(host_reply::Result::FsRead(proto::HostFsReadResponse {
                        content: resp.content,
                        eof: resp.eof,
                        total_size: resp.total_size,
                    }));
                }
                Ok(Err(err)) => {
                    // 4. Scrub stale-epoch / epoch-fence errors to eliminate live-epoch oracle.
                    let (code, message) = sanitize_host_call_error(&err);
                    let _ = cb.reply_error(code, message);
                }
                Err(_) => {
                    let _ = cb.reply_error(
                        WireFaultCode::DeadlineExceeded,
                        "host fs_read callback exceeded callback_deadline",
                    );
                }
            }
        }

        Some(host_call::Payload::FsList(wire_req)) => {
            let root_handle = match ResourceHandleId::new(wire_req.root_handle) {
                Ok(handle) => handle,
                Err(error) => {
                    let _ = cb.reply_error(WireFaultCode::CapabilityDenied, error.to_string());
                    return;
                }
            };
            let relative_path = match RelativeResourcePath::parse(&wire_req.relative_path) {
                Ok(path) => path,
                Err(error) => {
                    let _ = cb.reply_error(WireFaultCode::CapabilityDenied, error.to_string());
                    return;
                }
            };

            // 3. Explicit granted_capabilities containment check BEFORE calling host_caps.
            if !authorize_fs_list(&auth.granted_capabilities, &root_handle, &relative_path) {
                let _ = cb.reply_error(
                    WireFaultCode::CapabilityDenied,
                    "capability denied by host grant",
                );
                return;
            }

            let req = HostFsListRequest {
                root_handle,
                relative_path,
                max_entries: wire_req.max_entries,
                lease_epoch: binding.lease_epoch,
                policy_epoch: binding.policy_epoch,
                capability_epoch: binding.capability_epoch,
            };

            match tokio::time::timeout(callback_deadline, host_caps.fs_list(req)).await {
                Ok(Ok(resp)) => {
                    let _ = cb.reply(host_reply::Result::FsList(proto::HostFsListResponse {
                        entries: resp
                            .entries
                            .into_iter()
                            .map(|entry| proto::HostFsDirEntry {
                                name: entry.name,
                                is_dir: entry.is_dir,
                                byte_size: entry.byte_size,
                            })
                            .collect(),
                        truncated: resp.truncated,
                    }));
                }
                Ok(Err(err)) => {
                    // 4. Scrub stale-epoch / epoch-fence errors to eliminate live-epoch oracle.
                    let (code, message) = sanitize_host_call_error(&err);
                    let _ = cb.reply_error(code, message);
                }
                Err(_) => {
                    let _ = cb.reply_error(
                        WireFaultCode::DeadlineExceeded,
                        "host fs_list callback exceeded callback_deadline",
                    );
                }
            }
        }

        None => {
            let _ = cb.reply_error(WireFaultCode::ProtocolViolation, "HostCall missing payload");
        }
    }
}
