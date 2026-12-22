//! The dedicated reader task: decodes frames and dispatches them without ever waiting for an
//! invocation or callback handler.

use std::sync::Arc;

use tokio::{
    io::AsyncRead,
    sync::{Notify, mpsc, oneshot, watch},
};

use super::{
    deadlines::spawn_callback_watchdog,
    host_call::IncomingHostCall,
    inbound::InboundInvocation,
    invocation::CancelOutcome,
    state::{EndpointInner, InboundStreamState, StreamEnd, resolve_cancel_result},
};
use crate::{
    error::WireError,
    framing::read_frame,
    limits::EndpointRole,
    proto::{self, Envelope, WireFaultCode, WireNonExecutionProof, envelope::Body, host_reply},
};

/// First wire protocol version whose stream `Fault` always carries the next sequence number.
const EXACT_FAULT_SEQUENCE_WIRE_VERSION: u32 = 2;

/// Queues to the application. They cannot overflow, because each entry holds one of the
/// invocation or callback slots that are counted before it is queued.
pub(super) struct IncomingQueues {
    pub(super) invocations: mpsc::Sender<InboundInvocation>,
    pub(super) callbacks: mpsc::Sender<IncomingHostCall>,
}

pub(super) async fn run_reader_task<R>(
    inner: Arc<EndpointInner>,
    mut reader: R,
    queues: IncomingQueues,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    R: AsyncRead + Unpin + Send + 'static,
{
    loop {
        let frame = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            res = read_frame(&mut reader, inner.max_frame_bytes) => res,
        };

        match frame {
            Ok(Some((env, _frame_bytes))) => {
                let request_id = env.request_id;
                if let Err(err) = dispatch_frame(&inner, env, &queues) {
                    inner.fault_and_teardown(request_id, &err);
                    break;
                }
            }
            Ok(None) => {
                inner.teardown(
                    &WireError::ConnectionClosed("peer closed stream (EOF)".into()),
                    false,
                );
                break;
            }
            Err(err) => {
                inner.fault_and_teardown(0, &err);
                break;
            }
        }
    }
}

/// Strictly synchronous, nonblocking frame demultiplexer (NEVER `.await`s!).
///
/// An error means that the peer broke the protocol, and the caller tears the connection down.
fn dispatch_frame(
    inner: &Arc<EndpointInner>,
    env: Envelope,
    queues: &IncomingQueues,
) -> Result<(), WireError> {
    let Envelope {
        connection_epoch,
        request_id,
        parent_request_id,
        stream_id,
        sequence,
        body,
    } = env;

    // Enforce connection_epoch on EVERY frame!
    if connection_epoch != inner.connection_epoch.as_u64() {
        return Err(WireError::EpochMismatch {
            expected: inner.connection_epoch.as_u64(),
            got: connection_epoch,
        });
    }
    if stream_id != request_id {
        return Err(WireError::ProtocolViolation(format!(
            "stream_id {stream_id} does not match request_id {request_id}"
        )));
    }

    match body.ok_or(WireError::MissingBody)? {
        Body::Hello(_) => Err(WireError::ProtocolViolation(
            "unexpected duplicate Hello after handshake".into(),
        )),
        Body::Open(open) => accept_open(inner, request_id, sequence, open, &queues.invocations),
        Body::Data(data) => {
            check_owned(inner, request_id, "Data")?;
            inner.receive_data(request_id, sequence, data)
        }
        Body::WindowUpdate(update) => {
            inner.receive_window_update(request_id, update.credit_bytes);
            Ok(())
        }
        Body::Finish(finish) => {
            check_owned(inner, request_id, "Finish")?;
            end_outbound_stream(inner, request_id, sequence, "Finish", Ok(finish))
        }
        Body::Cancel(_) => {
            let mut st = inner.lock_state();
            if let Some(stream) = st.inbound_streams.get_mut(&request_id) {
                stream.cancelled = true;
                stream.cancel_notify.notify_waiters();
            }
            Ok(())
        }
        Body::CancelAck(ack) => receive_cancel_ack(inner, request_id, ack),
        Body::HostCall(call) => accept_host_call(
            inner,
            request_id,
            parent_request_id,
            call,
            &queues.callbacks,
        ),
        Body::HostReply(reply) => receive_host_reply(inner, request_id, reply),
        Body::Fault(fault) => {
            let err = WireError::RemoteFault {
                code: WireFaultCode::try_from(fault.code).unwrap_or(WireFaultCode::InternalError),
                message: fault.message,
            };
            if fault.fatal || request_id == 0 {
                inner.teardown(&err, false);
                return Ok(());
            }
            // Stream-scoped non-fatal Fault: terminate that single stream once.
            end_outbound_stream(inner, request_id, sequence, "Fault", Err(err))
        }
    }
}

fn check_owned(
    inner: &EndpointInner,
    request_id: u64,
    frame: &'static str,
) -> Result<(), WireError> {
    if inner.role.owns_request_id(request_id) {
        Ok(())
    } else {
        Err(WireError::UnauthorizedRequestId {
            request_id,
            reason: format!("{frame} references a request_id not owned by this endpoint"),
        })
    }
}

fn accept_open(
    inner: &Arc<EndpointInner>,
    request_id: u64,
    sequence: u64,
    open: proto::Open,
    invocations: &mpsc::Sender<InboundInvocation>,
) -> Result<(), WireError> {
    if inner.role != EndpointRole::Plugin {
        return Err(WireError::UnauthorizedRequestId {
            request_id,
            reason: "Host does not accept inbound Open invocations".into(),
        });
    }
    if !inner.role.peer_owns_request_id(request_id) {
        return Err(WireError::UnauthorizedRequestId {
            request_id,
            reason: "Open request_id does not belong to Host parity partition".into(),
        });
    }
    if sequence != 0 {
        return Err(WireError::ProtocolViolation(
            "Open frame must have sequence = 0".into(),
        ));
    }

    let initial_window = if open.initial_window_bytes == 0 {
        inner.limits.initial_stream_window_bytes as usize
    } else {
        open.initial_window_bytes as usize
    };
    let cancel_notify = Arc::new(Notify::new());
    let window_notify = Arc::new(Notify::new());
    let data_drained_notify = Arc::new(Notify::new());

    {
        let mut st = inner.lock_state();
        if st.closed.is_some() {
            return Ok(());
        }
        if st.inbound_streams.contains_key(&request_id) {
            return Err(WireError::ProtocolViolation(format!(
                "duplicate Open for request {request_id}"
            )));
        }
        if st.inbound_streams.len() >= inner.limits.max_concurrent_invocations {
            return Err(WireError::ConcurrencyLimitExceeded {
                kind: "inbound_invocations",
                max: inner.limits.max_concurrent_invocations,
            });
        }
        st.inbound_streams.insert(
            request_id,
            InboundStreamState {
                send_window_available: initial_window,
                send_window_capacity: initial_window,
                pending_data_in_queue: 0,
                window_notify: Arc::clone(&window_notify),
                data_drained_notify: Arc::clone(&data_drained_notify),
                cancel_notify: Arc::clone(&cancel_notify),
                cancelled: false,
            },
        );
    }

    let invocation = InboundInvocation::new(
        inner,
        request_id,
        open,
        cancel_notify,
        window_notify,
        data_drained_notify,
    );

    // Nonblocking dispatch — NEVER await!
    if let Err(rejected) = invocations.try_send(invocation) {
        inner.fault_and_teardown(
            request_id,
            &WireError::Overload("incoming invocation queue full or closed".into()),
        );
        // Dropped only after teardown removed the stream, so that the drop does not
        // send a second terminal frame for it.
        drop(rejected);
    }
    Ok(())
}

/// End an outbound stream with the terminal frame of the peer.
fn end_outbound_stream(
    inner: &EndpointInner,
    request_id: u64,
    sequence: u64,
    frame: &'static str,
    result: Result<proto::Finish, WireError>,
) -> Result<(), WireError> {
    // Before version 2 the peer counted queued `Data` that its writer then skipped after a Fault,
    // so the number can be too high.
    let gap_allowed = result.is_err() && inner.wire_version < EXACT_FAULT_SEQUENCE_WIRE_VERSION;
    let check_sequence = |expected: u64| {
        if sequence == expected || (gap_allowed && sequence > expected) {
            Ok(())
        } else {
            Err(WireError::ProtocolViolation(format!(
                "out-of-order {frame} sequence on request {request_id}: expected {expected}, got {sequence}"
            )))
        }
    };

    let stream = {
        let mut guard = inner.lock_state();
        let st = &mut *guard;
        if st.closed.is_some() {
            return Ok(());
        }
        // Remove the stream so a second Finish/Fault can NEVER be accepted!
        if let Some(stream) = st.outbound_streams.remove(&request_id) {
            if let Err(err) = check_sequence(stream.next_expected_seq) {
                // Teardown ends this stream like all others.
                st.outbound_streams.insert(request_id, stream);
                return Err(err);
            }
            // Bytes that the caller has not read yet stay reserved until it does.
            st.reserved_window_bytes = st
                .reserved_window_bytes
                .saturating_sub(stream.recv_window_remaining);
            st.unread_outcomes.insert(request_id);
            stream
        } else if let Some(abandoned) = st.abandoned_outbound_streams.remove(&request_id) {
            // The caller has dropped its handle, so there is nobody to tell.
            return check_sequence(abandoned.next_expected_seq);
        } else {
            return Err(WireError::ProtocolViolation(format!(
                "{frame} received for unknown or already-terminated request {request_id}"
            )));
        }
    };
    stream.end(StreamEnd::Peer(result));
    Ok(())
}

fn receive_cancel_ack(
    inner: &EndpointInner,
    request_id: u64,
    ack: proto::CancelAck,
) -> Result<(), WireError> {
    let st = inner.lock_state();
    let Some(stream) = st.outbound_streams.get(&request_id) else {
        // The stream has ended or its handle was dropped, so nobody waits for the answer.
        return Ok(());
    };
    if !stream.is_cancelled() {
        return Err(WireError::ProtocolViolation(format!(
            "CancelAck received for request {request_id}, which was not cancelled"
        )));
    }
    let non_execution_proof = WireNonExecutionProof::try_from(ack.non_execution_proof)
        .unwrap_or(WireNonExecutionProof::None);
    resolve_cancel_result(
        &stream.cancel_result_tx,
        Ok(CancelOutcome::Acknowledged {
            non_execution_proof,
            detail: ack.detail,
        }),
    );
    Ok(())
}

fn accept_host_call(
    inner: &Arc<EndpointInner>,
    request_id: u64,
    parent_request_id: u64,
    call: proto::HostCall,
    callbacks: &mpsc::Sender<IncomingHostCall>,
) -> Result<(), WireError> {
    if inner.role != EndpointRole::Host {
        return Err(WireError::UnauthorizedRequestId {
            request_id,
            reason: "Plugin does not accept inbound HostCall frames".into(),
        });
    }
    if !inner.role.peer_owns_request_id(request_id) {
        return Err(WireError::UnauthorizedRequestId {
            request_id,
            reason: "HostCall request_id must belong to Plugin parity partition".into(),
        });
    }
    if call.callback_depth == 0 || call.callback_depth > inner.limits.max_callback_depth {
        return Err(WireError::CallbackDepthExceeded {
            depth: call.callback_depth,
            max_depth: inner.limits.max_callback_depth,
        });
    }

    let (replied_tx, replied_rx) = oneshot::channel();
    let parent_abandoned = {
        let mut st = inner.lock_state();
        if st.closed.is_some() {
            return Ok(());
        }
        if st.inbound_callbacks.contains_key(&request_id) {
            return Err(WireError::ProtocolViolation(format!(
                "duplicate HostCall request_id {request_id}"
            )));
        }
        if st.outbound_streams.contains_key(&parent_request_id) {
            if st.inbound_callbacks.len() >= inner.limits.max_concurrent_callbacks {
                return Err(WireError::ConcurrencyLimitExceeded {
                    kind: "inbound_callbacks",
                    max: inner.limits.max_concurrent_callbacks,
                });
            }
            st.inbound_callbacks.insert(request_id, replied_tx);
            false
        } else if st
            .abandoned_outbound_streams
            .contains_key(&parent_request_id)
        {
            true
        } else {
            return Err(WireError::UnauthorizedRequestId {
                request_id,
                reason: format!(
                    "HostCall parent_request_id {parent_request_id} is not an active invocation"
                ),
            });
        }
    };

    if parent_abandoned {
        // Parent stream handle was dropped locally before this in-flight HostCall arrived:
        // fail closed immediately without touching HostCapProxy or tearing down sibling streams.
        let denied = Body::HostReply(proto::HostReply {
            result: Some(host_reply::Result::Error(proto::HostCallError {
                code: WireFaultCode::CapabilityDenied as i32,
                message: "parent invocation cancelled".into(),
            })),
        });
        return inner.enqueue_control_nonblocking(inner.envelope(
            request_id,
            parent_request_id,
            denied,
        ));
    }

    spawn_callback_watchdog(inner, request_id, replied_rx);

    // Nonblocking dispatch — NEVER await callback execution in reader!
    let incoming = IncomingHostCall::new(inner, request_id, parent_request_id, call);
    if let Err(rejected) = callbacks.try_send(incoming) {
        inner.fault_and_teardown(
            request_id,
            &WireError::Overload("incoming HostCall queue full or closed".into()),
        );
        // After teardown, so that the drop does not answer the call as well.
        drop(rejected);
    }
    Ok(())
}

fn receive_host_reply(
    inner: &EndpointInner,
    request_id: u64,
    reply: proto::HostReply,
) -> Result<(), WireError> {
    check_owned(inner, request_id, "HostReply")?;
    let reply_tx = {
        let mut st = inner.lock_state();
        if st.closed.is_some() {
            return Ok(());
        }
        st.outbound_callbacks.remove(&request_id)
    };
    let reply_tx = reply_tx.ok_or_else(|| {
        WireError::ProtocolViolation(format!(
            "HostReply received for unknown callback request {request_id}"
        ))
    })?;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the send fails only when the callback caller stopped waiting"
    )]
    let _ = reply_tx.send(Ok(reply));
    Ok(())
}
