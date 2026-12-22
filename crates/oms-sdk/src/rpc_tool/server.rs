//! Plugin side: serves tools over RPC and gives them brokered host capabilities.

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{ConnectionEpoch, ToolProgressUpdate};
use oms_wire::{
    InboundInvocation, InboundInvocationContext, RpcEndpoint, WireDeadlines, WireError, WireLimits,
    proto::{
        self, HandshakeInfo, WireFaultCode, WireHostOpKind, WireNonExecutionProof, data, finish,
        host_call, host_reply, open,
    },
    tool_descriptor_to_wire, tool_invocation_from_wire, tool_output_to_wire,
};
use tokio::io::{AsyncRead, AsyncWrite};

use super::CallFault;
use crate::{
    error::SdkError,
    traits::{
        CancelSignal, EarlierSettled, HostCapProxy, HostFsDirEntry, HostFsListRequest,
        HostFsListResponse, HostFsReadRequest, HostFsReadResponse, ProgressReporter, ProgressSink,
        Tool, ToolExecutionContext,
    },
};

struct RpcHostCapProxy {
    inv_ctx: InboundInvocationContext,
}

impl RpcHostCapProxy {
    /// Make a host call and wait for its result.
    async fn call(
        &self,
        op_kind: WireHostOpKind,
        payload: host_call::Payload,
    ) -> Result<host_reply::Result, SdkError> {
        let reply = self.inv_ctx.host_call(op_kind, 1, payload).await?;
        match reply.result {
            Some(host_reply::Result::Error(error)) => {
                let code =
                    WireFaultCode::try_from(error.code).unwrap_or(WireFaultCode::InternalError);
                Err(SdkError::from_wire_fault(code, error.message))
            }
            Some(result) => Ok(result),
            None => Err(SdkError::Wire(WireError::ProtocolViolation(
                "HostReply missing result".into(),
            ))),
        }
    }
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

        let payload = host_call::Payload::FsRead(wire_req);
        match self.call(WireHostOpKind::FsRead, payload).await? {
            host_reply::Result::FsRead(resp) => Ok(HostFsReadResponse {
                content: resp.content,
                eof: resp.eof,
                total_size: resp.total_size,
            }),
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

        let payload = host_call::Payload::FsList(wire_req);
        match self.call(WireHostOpKind::FsList, payload).await? {
            host_reply::Result::FsList(resp) => Ok(HostFsListResponse {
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
/// A tool that panics, or whose result cannot be sent, fails its own call with `OutcomeUnknown`.
/// Other calls are not affected.
pub struct RpcToolServer {
    handshake_info: HandshakeInfo,
    tools: BTreeMap<String, Arc<dyn Tool>>,
    limits: WireLimits,
    deadlines: WireDeadlines,
}

impl RpcToolServer {
    /// Create a new `RpcToolServer` advertising `handshake_info`.
    pub fn new(handshake_info: HandshakeInfo) -> Self {
        Self {
            handshake_info,
            tools: BTreeMap::new(),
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
    ///
    /// `ConnectionEpoch::initial()` accepts the epoch that the host announces. Any other value,
    /// for example from the `--connection-epoch` argument, must match it.
    pub async fn serve_stdio(self, connection_epoch: ConnectionEpoch) -> Result<(), SdkError> {
        self.serve(tokio::io::stdin(), tokio::io::stdout(), connection_epoch)
            .await
    }

    /// Serve tool invocations over any full-duplex `AsyncRead + AsyncWrite` transport. The epoch
    /// works as in [`Self::serve_stdio`].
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
            active_tasks.push(tokio::spawn(handle_inbound_invocation(inv, tools_ref)));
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

async fn handle_inbound_invocation(
    inv: InboundInvocation,
    tools: Arc<BTreeMap<String, Arc<dyn Tool>>>,
) {
    // Check pre-dispatch cancellation BEFORE executing any tool logic (authoritative non-execution).
    let result = if inv.is_cancelled() {
        acknowledge_cancel(
            &inv,
            WireNonExecutionProof::PreDispatchRejected,
            "cancelled prior to tool dispatch",
        );
        Err(CallFault::new(
            WireFaultCode::Cancelled,
            "cancelled prior to dispatch",
        ))
    } else {
        match &inv.open().payload {
            Some(open::Payload::ToolList(_)) => list_tools(&tools),
            Some(open::Payload::ToolInvoke(call)) => invoke_tool(&inv, call, &tools).await,
            _ => Err(CallFault::new(
                WireFaultCode::InvalidArgument,
                format!("unsupported Open method `{}`", inv.open().method),
            )),
        }
    };
    #[expect(
        clippy::let_underscore_must_use,
        reason = "sending an outcome fails only when the connection is closed or torn down, so no host is left to tell"
    )]
    let _ = match result {
        Ok(payload) => {
            let finish = proto::Finish {
                payload: Some(payload),
            };
            inv.finish(finish).await
        }
        Err(fault) => inv.fail(fault.code, fault.message),
    };
}

fn acknowledge_cancel(inv: &InboundInvocation, proof: WireNonExecutionProof, detail: &str) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "sending an answer fails only when the connection is closed or torn down, so no host is left to tell"
    )]
    let _ = inv.send_cancel_ack(proof, detail);
}

fn list_tools(tools: &BTreeMap<String, Arc<dyn Tool>>) -> Result<finish::Payload, CallFault> {
    let tools = tools
        .values()
        .map(|tool| tool_descriptor_to_wire(&tool.descriptor()))
        .collect::<Result<_, _>>()
        .map_err(|error| CallFault::new(WireFaultCode::InternalError, error.to_string()))?;
    Ok(finish::Payload::ToolList(proto::ToolListResponse { tools }))
}

/// Run a tool until it returns or the host cancels the call.
async fn invoke_tool(
    inv: &InboundInvocation,
    call: &proto::ToolInvoke,
    tools: &BTreeMap<String, Arc<dyn Tool>>,
) -> Result<finish::Payload, CallFault> {
    let invocation = tool_invocation_from_wire(call)
        .map_err(|error| CallFault::new(WireFaultCode::InvalidArgument, error.to_string()))?;
    let tool = tools.get(&invocation.tool_id).ok_or_else(|| {
        CallFault::new(
            WireFaultCode::NotFound,
            format!("unknown tool_id `{}`", invocation.tool_id),
        )
    })?;

    let logical_call_id = invocation.logical_call_id;
    let inv_ctx = inv.context_handle();
    let (cancel_tx, cancel) = CancelSignal::channel();
    let ctx = ToolExecutionContext {
        host_caps: Arc::new(RpcHostCapProxy {
            inv_ctx: inv_ctx.clone(),
        }),
        progress: ProgressReporter::new(logical_call_id, Arc::new(RpcProgressSink { inv_ctx })),
        cancel,
        earlier_settled: EarlierSettled::hidden(),
    };

    let output = tokio::select! {
        result = tool.execute(invocation, ctx) => {
            result.map_err(|error| CallFault::new(error.to_wire_fault_code(), error.to_string()))?
        }
        () = inv.cancelled() => {
            // The tool itself is stopped by now. Tasks that it has spawned may hold the signal.
            cancel_tx.send_replace(true);
            acknowledge_cancel(
                inv,
                WireNonExecutionProof::None,
                "cancelled mid-execution; non-execution not proven",
            );
            return Err(CallFault::new(
                WireFaultCode::Cancelled,
                "invocation cancelled by host",
            ));
        }
    };
    tool_output_to_wire(logical_call_id, &output)
        .map(finish::Payload::ToolResult)
        .map_err(|error| CallFault::new(WireFaultCode::OutcomeUnknown, error.to_string()))
}
