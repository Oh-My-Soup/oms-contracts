//! Host-side handles to an outbound invocation stream.

use std::sync::Arc;

use tokio::sync::{mpsc, oneshot, watch};

use super::{
    RpcEndpoint,
    deadlines::spawn_invocation_watchdog,
    state::{EndpointInner, OutboundStreamState, StreamEnd, resolve_cancel_result},
};
use crate::{
    error::WireError,
    limits::EndpointRole,
    proto::{self, WireNonExecutionProof, envelope::Body},
};

/// Result yielded by [`InvocationHandle::next_event`].
#[derive(Debug)]
pub enum InvocationEvent {
    /// Ordered streaming `Data` payload (flow-control credit automatically replenished).
    Data(proto::Data),
    /// Single terminal outcome for the stream (graceful `Finish`, remote `Fault`, or local teardown).
    Terminal(Result<proto::Finish, WireError>),
}

/// Outcome of [`InvocationHandle::cancel`] / [`InvocationCancelHandle::cancel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelOutcome {
    /// Peer replied with `CancelAck`. Note: `non_execution_proof == None` does NOT
    /// prove non-execution and MUST be treated as `OutcomeUnknown` by the runtime (RFC-0001 B1).
    Acknowledged {
        non_execution_proof: WireNonExecutionProof,
        detail: String,
    },
    /// Stream reached a terminal outcome before or while waiting for `CancelAck`.
    StreamAlreadyTerminated,
}

impl RpcEndpoint {
    /// Open a new outbound RPC invocation stream (Host -> Plugin).
    ///
    /// An error means that the `Open` frame was not queued, so the plugin has not seen the call.
    /// A call that does not fit in a frame or in the limits fails without any effect on the
    /// connection.
    pub fn open_invocation(&self, mut open: proto::Open) -> Result<InvocationHandle, WireError> {
        let inner = &self.inner;
        if inner.role != EndpointRole::Host {
            return Err(WireError::ProtocolViolation(
                "only Host role may open tool invocations".into(),
            ));
        }

        let (data_tx, data_rx) = mpsc::unbounded_channel();
        let (terminal_tx, terminal_rx) = oneshot::channel();
        let (cancel_result_tx, _) = watch::channel(None);
        let (stop_tx, stop_rx) = watch::channel(false);

        let (request_id, open_env) = {
            let mut guard = inner.lock_state();
            let st = &mut *guard;
            st.check_open()?;
            // An abandoned stream still occupies a slot of the peer, and an unread outcome still
            // occupies memory here.
            let used_slots = st.outbound_streams.len()
                + st.abandoned_outbound_streams.len()
                + st.unread_outcomes.len();
            if used_slots >= inner.limits.max_concurrent_invocations {
                return Err(WireError::ConcurrencyLimitExceeded {
                    kind: "outbound_invocations",
                    max: inner.limits.max_concurrent_invocations,
                });
            }
            let request_id = st.allocate_request_id()?;
            let window = inner.reserve_window(st, open.initial_window_bytes)?;
            open.initial_window_bytes = window.bytes;
            open.min_data_charge_bytes = window.min_data_charge;
            let open_env = inner.envelope(request_id, 0, Body::Open(open));
            if let Err(error) = inner.check_outbound(&open_env) {
                st.reserved_window_bytes -= window.bytes as usize;
                return Err(error);
            }
            st.outbound_streams.insert(
                request_id,
                OutboundStreamState {
                    next_expected_seq: 0,
                    recv_window_remaining: window.bytes as usize,
                    min_data_charge: window.min_data_charge as usize,
                    unsent_credit: 0,
                    window_update_queued: false,
                    data_tx,
                    terminal_tx,
                    cancel_result_tx: Arc::new(cancel_result_tx),
                    stop_tx,
                },
            );
            (request_id, open_env)
        };

        // A failed enqueue has torn the endpoint down, which removed the stream.
        inner.enqueue_control_nonblocking(open_env)?;
        spawn_invocation_watchdog(inner, request_id, stop_rx);

        Ok(InvocationHandle {
            inner: Arc::clone(inner),
            request_id,
            data_rx,
            terminal_rx: Some(terminal_rx),
            connection_lost: false,
        })
    }
}

/// Cloneable cancellation handle for an in-flight outbound invocation.
#[derive(Clone)]
pub struct InvocationCancelHandle {
    inner: Arc<EndpointInner>,
    request_id: u64,
}

impl InvocationCancelHandle {
    /// Request cancellation over the priority control channel and wait for the answer.
    ///
    /// Idempotent across cloned handles (`M21`): the first caller emits a single `Cancel` frame
    /// and all concurrent or subsequent waiters share the same cancellation result channel so
    /// every waiter observes the actual `CancelAck` (or terminal outcome/error).
    ///
    /// The authority of the call is revoked at once. If the peer does not end the stream within
    /// `cancel_deadline`, with or without a `CancelAck`, the connection is torn down (R17) and
    /// all open streams receive exactly one local terminal outcome.
    pub async fn cancel(&self, reason: impl Into<String>) -> Result<CancelOutcome, WireError> {
        let (first_caller, mut result_rx) = {
            let st = self.inner.lock_state();
            st.check_open()?;
            let Some(stream) = st.outbound_streams.get(&self.request_id) else {
                return Ok(CancelOutcome::StreamAlreadyTerminated);
            };
            (stream.cancel(), stream.cancel_result_tx.subscribe())
        };

        if first_caller {
            self.inner.send_cancel(self.request_id, reason)?;
        }

        loop {
            if let Some(outcome) = result_rx.borrow_and_update().clone() {
                return outcome;
            }
            if result_rx.changed().await.is_err() {
                if let Some(outcome) = result_rx.borrow().clone() {
                    return outcome;
                }
                return match self.inner.close_reason() {
                    Some(err) => Err(err),
                    None => Ok(CancelOutcome::StreamAlreadyTerminated),
                };
            }
        }
    }
}

impl EndpointInner {
    fn send_cancel(&self, request_id: u64, reason: impl Into<String>) -> Result<(), WireError> {
        let cancel = Body::Cancel(proto::Cancel {
            reason: self.bounded_text(reason),
        });
        self.enqueue_control_nonblocking(self.envelope(request_id, 0, cancel))
    }
}

/// Host-side handle to an open multiplexed RPC invocation stream.
///
/// Guarantees ordered delivery of `Data` frames followed by **exactly one** `Terminal` event.
/// Dropping it before the terminal event cancels the call.
pub struct InvocationHandle {
    inner: Arc<EndpointInner>,
    request_id: u64,
    data_rx: mpsc::UnboundedReceiver<(proto::Data, usize)>,
    /// `None` after the terminal event.
    terminal_rx: Option<oneshot::Receiver<StreamEnd>>,
    connection_lost: bool,
}

impl InvocationHandle {
    /// Request ID owned by this invocation.
    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    /// Obtain a cloneable handle that can trigger cancellation concurrently with streaming.
    pub fn cancel_handle(&self) -> InvocationCancelHandle {
        InvocationCancelHandle {
            inner: Arc::clone(&self.inner),
            request_id: self.request_id,
        }
    }

    /// Request cancellation over the priority control channel (bounded by `cancel_deadline`).
    pub async fn cancel(&self, reason: impl Into<String>) -> Result<CancelOutcome, WireError> {
        self.cancel_handle().cancel(reason).await
    }

    /// Whether the terminal event came from the teardown of the connection and not from the peer.
    /// The call may then have taken effect. `false` before the terminal event.
    pub fn connection_lost(&self) -> bool {
        self.connection_lost
    }

    /// Receive the next ordered event (`Data` or the single `Terminal` outcome).
    ///
    /// Automatically replenishes `WindowUpdate` flow-control credits as `Data` frames
    /// are consumed. Returns `None` on all calls after `InvocationEvent::Terminal`.
    pub async fn next_event(&mut self) -> Option<InvocationEvent> {
        // The channel closes when the stream ends, so queued frames come before the outcome.
        if let Some((data, charge)) = self.data_rx.recv().await {
            self.inner.release_received_bytes(self.request_id, charge);
            return Some(InvocationEvent::Data(data));
        }

        let end = self.terminal_rx.as_mut()?.await;
        self.terminal_rx = None;
        self.inner
            .lock_state()
            .unread_outcomes
            .remove(&self.request_id);
        let result = match end {
            Ok(StreamEnd::Peer(result)) => result,
            Ok(StreamEnd::ConnectionLost(reason)) => {
                self.connection_lost = true;
                Err(reason)
            }
            Err(_) => {
                self.connection_lost = true;
                Err(self.inner.close_reason_or("stream dropped"))
            }
        };
        Some(InvocationEvent::Terminal(result))
    }

    /// Consume all progress `Data` events (replenishing flow control) and return the single terminal `Finish`.
    pub async fn wait_finish(mut self) -> Result<proto::Finish, WireError> {
        while let Some(ev) = self.next_event().await {
            if let InvocationEvent::Terminal(res) = ev {
                return res;
            }
        }
        Err(WireError::ConnectionClosed(
            "invocation ended without terminal outcome".into(),
        ))
    }
}

impl Drop for InvocationHandle {
    fn drop(&mut self) {
        // Prevent any further frames from being accepted into `data_rx` before
        // tearing down the local stream entry and releasing unread byte accounting.
        self.data_rx.close();

        let send_cancel = {
            let mut guard = self.inner.lock_state();
            let st = &mut *guard;
            st.unread_outcomes.remove(&self.request_id);
            if let Some(stream) = st.outbound_streams.remove(&self.request_id) {
                // Also starts the cancel deadline of the watchdog.
                let first_cancel = stream.cancel();
                st.reserved_window_bytes = st
                    .reserved_window_bytes
                    .saturating_sub(stream.recv_window_remaining);
                resolve_cancel_result(
                    &stream.cancel_result_tx,
                    Ok(CancelOutcome::StreamAlreadyTerminated),
                );
                // Keep the stream until the peer emits its single terminal Finish/Fault, so that
                // in-flight Data/HostCall/CancelAck/Finish/Fault frames for this dropped stream
                // never tear down the multiplexed connection.
                st.abandoned_outbound_streams
                    .insert(self.request_id, stream.abandon());
                first_cancel
            } else {
                false
            }
        };

        // Release any unread buffered byte accounting cleanly.
        while let Ok((_, charge)) = self.data_rx.try_recv() {
            self.inner.release_received_bytes(self.request_id, charge);
        }

        if send_cancel {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a failed enqueue means the endpoint is closed or was just torn down, which ends the call too"
            )]
            let _ = self.inner.send_cancel(
                self.request_id,
                "invocation handle dropped before completion",
            );
        }
    }
}
