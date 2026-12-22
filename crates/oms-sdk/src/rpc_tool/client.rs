//! Host side: calls the tools of a plugin over RPC.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use oms_contracts::{
    ConnectionEpoch, ContractSlot, LogicalCallId, ToolDescriptor, ToolInvocation, ToolOutput,
    ToolProgressUpdate, TrustClass,
};
use oms_wire::{
    CancelOutcome, InvocationCancelHandle, InvocationEvent, InvocationHandle, RpcEndpoint,
    WireDeadlines, WireError, WireLimits, open_tool_invoke, open_tool_list,
    proto::{HandshakeInfo, data, finish},
    tool_list_from_wire, tool_output_from_wire, trust_class_to_wire,
};
use tokio::io::{AsyncRead, AsyncWrite};

use super::host_calls::{ActiveInvocationAuth, ActiveInvocationGuard, dispatch_host_call};
use crate::{error::SdkError, traits::HostCapProxy};

/// Streaming event produced by [`ToolInvocationStream::next_event`].
#[derive(Debug)]
pub enum ToolStreamEvent {
    Progress {
        update: ToolProgressUpdate,
        chunk: Vec<u8>,
    },
    Terminal(Result<ToolOutput, SdkError>),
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
                    let connection_lost = self.handle.connection_lost();
                    let mapped = match res {
                        Ok(fin) => match fin.payload {
                            Some(finish::Payload::ToolResult(wire_res)) => {
                                tool_output_from_wire(&wire_res).map_err(SdkError::Wire)
                            }
                            _ => Err(SdkError::Wire(WireError::ProtocolViolation(
                                "expected ToolResult in Finish payload".into(),
                            ))),
                        },
                        Err(error) if connection_lost => Err(SdkError::ConnectionLost(error)),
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
        Err(SdkError::ConnectionLost(WireError::ConnectionClosed(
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
    ///
    /// Refuses a plugin whose protocol versions are not compatible or that does not support the
    /// tool slot.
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
                deadlines,
            )
            .await?,
        );

        let tool_slot = ContractSlot::Tool.slot_name();
        let slots = &endpoint.peer_info().supported_slots;
        if !slots.iter().any(|slot| slot == tool_slot) {
            return Err(SdkError::Wire(WireError::ProtocolViolation(format!(
                "the module does not support the slot {tool_slot}, it supports [{}]",
                slots.join(", ")
            ))));
        }

        let active_invocations: Arc<Mutex<HashMap<u64, ActiveInvocationAuth>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let callback_dispatcher = endpoint.take_incoming_callbacks().map(|mut rx| {
            let active_ref = Arc::clone(&active_invocations);
            tokio::spawn(async move {
                while let Some(cb) = rx.recv().await {
                    let proxy = Arc::clone(&host_caps);
                    let active_for_cb = Arc::clone(&active_ref);
                    // Spawn each HostCall concurrently so callbacks never block one another or the demux!
                    tokio::spawn(async move {
                        dispatch_host_call(cb, proxy, active_for_cb).await;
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

    /// Check that the plugin identifies itself as the module that was started.
    pub fn verify_identity(
        &self,
        module_id: &str,
        module_version: &str,
        trust_class: TrustClass,
    ) -> Result<(), SdkError> {
        let peer = self.peer_info();
        let mismatch = |field: &str, found: &str, expected: &str| {
            Err(SdkError::Wire(WireError::ProtocolViolation(format!(
                "the module reports {field} `{found}`, expected `{expected}`"
            ))))
        };
        if peer.module_id != module_id {
            return mismatch("module_id", &peer.module_id, module_id);
        }
        if peer.module_version != module_version {
            return mismatch("module_version", &peer.module_version, module_version);
        }
        let expected = trust_class_to_wire(trust_class);
        if peer.trust_class != expected as i32 {
            return mismatch(
                "trust_class",
                &peer.trust_class.to_string(),
                &(expected as i32).to_string(),
            );
        }
        Ok(())
    }

    /// Access the underlying multiplexed [`RpcEndpoint`] (e.g. for metrics or deadlines).
    pub fn endpoint(&self) -> &Arc<RpcEndpoint> {
        &self.endpoint
    }

    /// Request the plugin's tool descriptors (`"tool.list"`).
    pub async fn list_tools(&self) -> Result<Vec<ToolDescriptor>, SdkError> {
        let open = open_tool_list(self.endpoint.limits().initial_stream_window_bytes);
        let mut handle = self.endpoint.open_invocation(open)?;
        let result = loop {
            match handle.next_event().await {
                Some(InvocationEvent::Data(_)) => {}
                Some(InvocationEvent::Terminal(result)) => break result,
                None => {
                    break Err(WireError::ConnectionClosed(
                        "tool.list ended without terminal outcome".into(),
                    ));
                }
            }
        };
        let fin = match result {
            Ok(fin) => fin,
            Err(error) if handle.connection_lost() => return Err(SdkError::ConnectionLost(error)),
            Err(error) => return Err(SdkError::Wire(error)),
        };
        match fin.payload {
            Some(finish::Payload::ToolList(list)) => {
                tool_list_from_wire(&list).map_err(SdkError::Wire)
            }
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
