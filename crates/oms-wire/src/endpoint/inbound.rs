//! Plugin-side handles to an invocation that the host opened.

use std::sync::Arc;

use tokio::sync::{Notify, oneshot};

use super::state::EndpointInner;
use crate::{
    error::WireError,
    limits::EndpointRole,
    proto::{self, WireFaultCode, WireHostOpKind, WireNonExecutionProof, envelope::Body},
};

/// Plugin-side handle to an incoming `Open` invocation.
///
/// Supports flow-controlled streaming progress (`send_data`), cooperative cancellation
/// (`cancelled` / `send_cancel_ack`), mid-invocation host callbacks (`host_call`), and
/// ordered single-terminal completion (`finish` / `fail`).
///
/// Dropping it without `finish` or `fail`, for example because the handler panicked, ends
/// the stream with a non-fatal `OutcomeUnknown` `Fault`.
pub struct InboundInvocation {
    context: InboundInvocationContext,
    open: proto::Open,
    data_drained_notify: Arc<Notify>,
}

impl InboundInvocation {
    pub(super) fn new(
        inner: &Arc<EndpointInner>,
        request_id: u64,
        open: proto::Open,
        cancel_notify: Arc<Notify>,
        window_notify: Arc<Notify>,
        data_drained_notify: Arc<Notify>,
    ) -> Self {
        Self {
            context: InboundInvocationContext {
                inner: Arc::clone(inner),
                request_id,
                min_data_charge: open.min_data_charge_bytes as usize,
                cancel_notify,
                window_notify,
            },
            open,
            data_drained_notify,
        }
    }

    /// Request ID assigned by the Host.
    pub fn request_id(&self) -> u64 {
        self.context.request_id
    }

    /// Borrow the `Open` payload.
    pub fn open(&self) -> &proto::Open {
        &self.open
    }

    /// Returns `true` if the Host has sent `Cancel` or the connection closed.
    pub fn is_cancelled(&self) -> bool {
        self.context.is_cancelled()
    }

    /// Clone a lightweight handle usable from background progress/callback helpers inside a tool.
    pub fn context_handle(&self) -> InboundInvocationContext {
        self.context.clone()
    }

    /// Wait until cancellation or connection teardown occurs.
    pub async fn cancelled(&self) {
        self.context.cancelled().await;
    }

    /// Send a flow-controlled `Data` frame on the low-priority `data_tx` channel.
    pub async fn send_data(&self, data: proto::Data) -> Result<(), WireError> {
        self.context.send_data(data).await
    }

    /// Issue a mid-invocation `HostCall` callback over the same duplex connection (Scenario 9).
    pub async fn host_call(
        &self,
        op_kind: WireHostOpKind,
        callback_depth: u32,
        payload: proto::host_call::Payload,
    ) -> Result<proto::HostReply, WireError> {
        self.context
            .host_call(op_kind, callback_depth, payload)
            .await
    }

    /// Send `CancelAck` over the reserved priority control channel. Only valid after a `Cancel`.
    pub fn send_cancel_ack(
        &self,
        non_execution_proof: WireNonExecutionProof,
        detail: impl Into<String>,
    ) -> Result<(), WireError> {
        let inner = &self.context.inner;
        let ack = Body::CancelAck(proto::CancelAck {
            non_execution_proof: non_execution_proof as i32,
            detail: inner.bounded_text(detail),
        });
        inner.enqueue_control_nonblocking(inner.envelope(self.request_id(), 0, ack))
    }

    /// Wait until all previously enqueued `Data` frames for this stream have been picked up
    /// by the writer, then send the single ordered `Finish` terminal frame on `control_tx`.
    ///
    /// A result that cannot be sent, for example because it does not fit in a frame, ends this
    /// stream with an `OutcomeUnknown` `Fault` and is returned as an error. The connection stays open.
    pub async fn finish(self, finish: proto::Finish) -> Result<(), WireError> {
        let inner = Arc::clone(&self.context.inner);
        let env = inner.envelope(self.request_id(), 0, Body::Finish(finish));
        if let Err(error) = inner.check_outbound(&env) {
            self.fail(WireFaultCode::OutcomeUnknown, error.to_string())?;
            return Err(error);
        }

        // Ensure every prior `Data` frame for THIS stream has already been emitted to the
        // wire before emitting `Finish` on the higher-priority `control_tx` channel!
        tokio::time::timeout(inner.deadlines.write_deadline, self.data_drained())
            .await
            .map_err(|_| {
                inner.teardown(&WireError::WriteDeadlineExceeded, false);
                WireError::WriteDeadlineExceeded
            })??;

        self.end_stream(env)
    }

    async fn data_drained(&self) -> Result<(), WireError> {
        let inner = &self.context.inner;
        let mut shutdown_rx = inner.shutdown_tx.subscribe();
        loop {
            // Register the waiter BEFORE checking `pending_data_in_queue` under the lock so a
            // concurrent `notify_waiters()` from the writer task can never be lost.
            let notified = self.data_drained_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let pending = {
                let st = inner.lock_state();
                st.check_open()?;
                st.inbound_streams
                    .get(&self.request_id())
                    .map_or(0, |stream| stream.pending_data_in_queue)
            };
            if pending == 0 {
                return Ok(());
            }
            tokio::select! {
                () = &mut notified => {}
                _ = shutdown_rx.changed() => return Err(inner.close_reason_or("closed")),
            }
        }
    }

    /// Terminate this stream with a single non-fatal stream-scoped `Fault` frame. `Data` frames
    /// that are still queued are not sent.
    ///
    /// `OutcomeUnknown` becomes `InternalError` for a peer with wire protocol version 1.
    pub fn fail(self, code: WireFaultCode, message: impl Into<String>) -> Result<(), WireError> {
        let fault = self.fault_envelope(code, message);
        self.end_stream(fault)
    }

    fn fault_envelope(&self, code: WireFaultCode, message: impl Into<String>) -> proto::Envelope {
        let inner = &self.context.inner;
        inner.envelope(
            self.request_id(),
            0,
            Body::Fault(proto::Fault {
                code: inner.known_fault_code(code) as i32,
                message: inner.bounded_text(message),
                fatal: false,
            }),
        )
    }

    /// Remove the stream and queue its terminal frame.
    fn end_stream(&self, terminal: proto::Envelope) -> Result<(), WireError> {
        let inner = &self.context.inner;
        let queued = {
            let mut st = inner.lock_state();
            st.check_open()?;
            if st.inbound_streams.remove(&self.request_id()).is_none() {
                return Err(WireError::ProtocolViolation(
                    "inbound stream already terminated".into(),
                ));
            }
            inner.control_tx.try_send(terminal)
        };
        // Helper tasks that still hold a context handle must not wait for window credit or
        // cancellation on a stream that is gone: their write deadline would tear down the whole
        // connection.
        self.context.cancel_notify.notify_waiters();
        inner.finish_control_enqueue(&queued)
    }
}

impl Drop for InboundInvocation {
    fn drop(&mut self) {
        // `finish`, `fail` and teardown all remove the stream, so a stream that is still here
        // is open and has had no terminal frame.
        let still_open = self
            .context
            .inner
            .lock_state()
            .inbound_streams
            .contains_key(&self.request_id());
        if !still_open {
            return;
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a failed enqueue means the endpoint is closed or was just torn down, which ends the stream too"
        )]
        let _ = self.end_stream(self.fault_envelope(
            WireFaultCode::OutcomeUnknown,
            "the call handler stopped before it sent a result; it may have panicked",
        ));
    }
}

/// Cloneable plugin-side context bound to an active [`InboundInvocation`] for emitting
/// flow-controlled `Data` frames and mid-invocation `HostCall`s.
#[derive(Clone)]
pub struct InboundInvocationContext {
    inner: Arc<EndpointInner>,
    request_id: u64,
    min_data_charge: usize,
    cancel_notify: Arc<Notify>,
    window_notify: Arc<Notify>,
}

impl InboundInvocationContext {
    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner
            .lock_state()
            .inbound_streams
            .get(&self.request_id)
            .is_none_or(|stream| stream.cancelled)
    }

    pub async fn cancelled(&self) {
        let mut shutdown_rx = self.inner.shutdown_tx.subscribe();
        loop {
            // Register the waiter BEFORE checking `is_cancelled()` under the lock so a
            // concurrent `notify_waiters()` on cancellation or teardown can never be lost.
            let notified = self.cancel_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            tokio::select! {
                () = &mut notified => {}
                _ = shutdown_rx.changed() => return,
            }
        }
    }

    /// Send a flow-controlled `Data` frame respecting peer `WindowUpdate` credits.
    ///
    /// Dropping the returned future before it completes sends nothing. A frame that is larger
    /// than the window or the frame limit returns an error and leaves the stream open.
    pub async fn send_data(&self, data: proto::Data) -> Result<(), WireError> {
        self.inner
            .send_data(
                self.request_id,
                data,
                self.min_data_charge,
                &self.window_notify,
                &self.cancel_notify,
            )
            .await
    }

    /// Issue a mid-invocation `HostCall` callback over the priority control channel (Scenario 9).
    pub async fn host_call(
        &self,
        op_kind: WireHostOpKind,
        callback_depth: u32,
        payload: proto::host_call::Payload,
    ) -> Result<proto::HostReply, WireError> {
        let inner = &self.inner;
        if inner.role != EndpointRole::Plugin {
            return Err(WireError::ProtocolViolation(
                "only Plugin role may issue HostCall callbacks".into(),
            ));
        }
        if callback_depth == 0 || callback_depth > inner.limits.max_callback_depth {
            return Err(WireError::CallbackDepthExceeded {
                depth: callback_depth,
                max_depth: inner.limits.max_callback_depth,
            });
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        let (cb_req_id, queued) = {
            let mut st = inner.lock_state();
            st.check_open()?;
            if !st.inbound_streams.contains_key(&self.request_id) {
                return Err(WireError::ConnectionClosed(
                    "parent invocation is no longer active".into(),
                ));
            }
            if st.outbound_callbacks.len() >= inner.limits.max_concurrent_callbacks {
                return Err(WireError::ConcurrencyLimitExceeded {
                    kind: "outbound_callbacks",
                    max: inner.limits.max_concurrent_callbacks,
                });
            }
            let id = st.allocate_request_id()?;
            let env = inner.envelope(
                id,
                self.request_id,
                Body::HostCall(proto::HostCall {
                    op_kind: op_kind as i32,
                    callback_depth,
                    payload: Some(payload),
                }),
            );
            inner.check_outbound(&env)?;
            let queued = inner.control_tx.try_send(env);
            if queued.is_ok() {
                st.outbound_callbacks.insert(id, reply_tx);
            }
            (id, queued)
        };

        // A failed enqueue tears the endpoint down (or reports the existing close reason).
        inner.finish_control_enqueue(&queued)?;

        match tokio::time::timeout(inner.deadlines.callback_deadline, reply_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(inner.close_reason_or("callback channel closed")),
            Err(_) => {
                let err = WireError::CallbackDeadlineExceeded {
                    request_id: cb_req_id,
                };
                inner.fault_and_teardown(cb_req_id, &err);
                Err(err)
            }
        }
    }
}
