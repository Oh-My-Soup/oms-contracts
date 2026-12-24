//! The dedicated writer task. It is the only place that knows the order of the frames on the
//! wire, so it assigns sequence numbers and checks once more whether a queued frame may leave.

use std::{
    collections::HashMap,
    sync::{Arc, PoisonError},
    time::Duration,
};

use tokio::{
    io::AsyncWrite,
    sync::{mpsc, watch},
};

use super::state::EndpointInner;
use crate::{
    error::WireError,
    framing::write_frame,
    proto::{self, Envelope, WireFaultCode, envelope::Body, host_reply},
};

/// Longest time that teardown waits for the last `Fault` frame to leave.
const FINAL_FAULT_DEADLINE: Duration = Duration::from_millis(100);

/// Drain both queues, `control_rx` with strict priority, until the endpoint is torn down.
pub(super) async fn run_writer_task<W>(
    inner: Arc<EndpointInner>,
    mut writer: W,
    mut control_rx: mpsc::Receiver<Envelope>,
    mut data_rx: mpsc::Receiver<Envelope>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut sequences = HashMap::new();
    loop {
        let queued = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                flush_final_fault(&inner, &mut writer).await;
                break;
            }
            frame = control_rx.recv() => frame,
            frame = data_rx.recv() => frame,
        };
        let Some(queued) = queued else {
            break;
        };

        let Some(frame) = prepare_frame(&inner, queued, &mut sequences) else {
            continue;
        };
        let write_res = tokio::time::timeout(
            inner.deadlines.write_deadline,
            write_frame(&mut writer, &frame, inner.max_frame_bytes),
        )
        .await;

        if matches!(frame.body, Some(Body::Data(_))) {
            let mut st = inner.lock_state();
            if let Some(stream) = st.inbound_streams.get_mut(&frame.request_id) {
                stream.pending_data_in_queue = stream.pending_data_in_queue.saturating_sub(1);
                if stream.pending_data_in_queue == 0 {
                    stream.data_drained_notify.notify_waiters();
                }
            }
        }

        match write_res {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                inner.teardown(&err, false);
                break;
            }
            Err(_) => {
                // R17 stalled peer: write blocked past write_deadline -> immediate local teardown!
                inner.teardown(&WireError::WriteDeadlineExceeded, false);
                break;
            }
        }
    }
}

/// Best-effort bounded flush of a single terminal Fault if available.
async fn flush_final_fault<W>(inner: &EndpointInner, writer: &mut W)
where
    W: AsyncWrite + Unpin,
{
    let fault = inner
        .final_fault
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(fault) = fault {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort fault flush; the endpoint is already torn down"
        )]
        let _ = tokio::time::timeout(
            inner.deadlines.write_deadline.min(FINAL_FAULT_DEADLINE),
            write_frame(writer, &fault, inner.max_frame_bytes),
        )
        .await;
    }
}

/// Bring a queued frame up to date with the current state, or drop it.
///
/// `sequences` holds the next sequence number of each stream that has sent `Data`.
fn prepare_frame(
    inner: &EndpointInner,
    mut frame: Envelope,
    sequences: &mut HashMap<u64, u64>,
) -> Option<Envelope> {
    let request_id = frame.request_id;
    match &mut frame.body {
        Some(Body::Data(_)) => {
            // Stream was already terminated via priority `fail()` on `control_rx`;
            // never transmit trailing queued `Data` frames after stream termination.
            if !inner.lock_state().inbound_streams.contains_key(&request_id) {
                return None;
            }
            let next = sequences.entry(request_id).or_insert(0);
            frame.sequence = *next;
            *next = next.saturating_add(1);
        }
        Some(Body::Finish(_) | Body::Fault(proto::Fault { fatal: false, .. })) => {
            frame.sequence = sequences.remove(&request_id).unwrap_or(0);
        }
        Some(Body::WindowUpdate(update)) => {
            update.credit_bytes = inner.take_unsent_credit(request_id)?;
        }
        // Never transmit a queued `HostCall` after its parent inbound stream has already ended:
        // the host would reject an unknown `parent_request_id` and tear down the connection.
        Some(Body::HostCall(_)) => {
            let mut st = inner.lock_state();
            if !st.inbound_streams.contains_key(&frame.parent_request_id) {
                let reply_tx = st.outbound_callbacks.remove(&request_id);
                drop(st);
                if let Some(reply_tx) = reply_tx {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the send fails only when the callback caller stopped waiting"
                    )]
                    let _ = reply_tx.send(Err(WireError::ConnectionClosed(
                        "parent invocation is no longer active".into(),
                    )));
                }
                return None;
            }
        }
        // `Cancel` revokes the authority of the call at once. A reply that was still queued then
        // must not hand over the content any more (RFC-0001 §4.2).
        Some(Body::HostReply(reply)) => {
            let denied = !matches!(reply.result, Some(host_reply::Result::Error(_)))
                && !inner.is_authorized_parent(frame.parent_request_id);
            if denied {
                reply.result = Some(host_reply::Result::Error(proto::HostCallError {
                    code: WireFaultCode::CapabilityDenied as i32,
                    message: "parent invocation cancelled".into(),
                }));
            }
        }
        _ => {}
    }
    Some(frame)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
    };

    use oms_contracts::ConnectionEpoch;
    use tokio::sync::{Notify, mpsc, oneshot, watch};

    use super::{
        super::state::{EndpointInner, EndpointState, InboundStreamState},
        prepare_frame,
    };
    use crate::{
        error::WireError,
        limits::{EndpointRole, WireDeadlines, WireLimits},
        proto::{self, HandshakeInfo, WireHostOpKind, envelope::Body, host_call},
    };

    fn plugin_inner() -> (
        EndpointInner,
        mpsc::Receiver<proto::Envelope>,
        mpsc::Receiver<proto::Envelope>,
        watch::Receiver<bool>,
    ) {
        let limits = WireLimits::default();
        let (control_tx, control_rx) = mpsc::channel(16);
        let (data_tx, data_rx) = mpsc::channel(16);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let inner = EndpointInner {
            role: EndpointRole::Plugin,
            connection_epoch: ConnectionEpoch::new(1),
            max_frame_bytes: limits.max_frame_bytes,
            wire_version: 2,
            limits,
            deadlines: WireDeadlines::default(),
            peer_info: HandshakeInfo::default(),
            state: Mutex::new(EndpointState::new(EndpointRole::Plugin)),
            control_tx,
            data_tx,
            shutdown_tx,
            final_fault: Mutex::new(None),
        };
        (inner, control_rx, data_rx, shutdown_rx)
    }

    fn host_call_frame(
        inner: &EndpointInner,
        request_id: u64,
        parent_request_id: u64,
    ) -> proto::Envelope {
        inner.envelope(
            request_id,
            parent_request_id,
            Body::HostCall(proto::HostCall {
                op_kind: WireHostOpKind::FsList as i32,
                callback_depth: 1,
                payload: Some(host_call::Payload::FsList(proto::HostFsListRequest {
                    root_handle: "workspace".into(),
                    relative_path: String::new(),
                    max_entries: 16,
                    lease_epoch: 1,
                    policy_epoch: 1,
                    capability_epoch: 1,
                })),
            }),
        )
    }

    #[test]
    fn prepare_frame_drops_host_call_after_parent_stream_ends() {
        let (inner, _control_rx, _data_rx, _shutdown_rx) = plugin_inner();
        let parent_id = 1;
        let callback_id = 2;
        let (reply_tx, mut reply_rx) = oneshot::channel();
        {
            let mut st = inner.lock_state();
            st.inbound_streams.insert(
                parent_id,
                InboundStreamState {
                    send_window_available: 1024,
                    send_window_capacity: 1024,
                    pending_data_in_queue: 0,
                    window_notify: Arc::new(Notify::new()),
                    data_drained_notify: Arc::new(Notify::new()),
                    cancel_notify: Arc::new(Notify::new()),
                    cancelled: false,
                },
            );
            st.outbound_callbacks.insert(callback_id, reply_tx);
        }

        let mut sequences = HashMap::new();
        let frame = host_call_frame(&inner, callback_id, parent_id);

        // While the parent stream is active, the HostCall is permitted to leave.
        assert!(prepare_frame(&inner, frame.clone(), &mut sequences).is_some());

        // Simulate `end_stream()` removing the parent stream before the queued HostCall leaves.
        inner.lock_state().inbound_streams.remove(&parent_id);

        assert_eq!(prepare_frame(&inner, frame, &mut sequences), None);
        assert!(
            !inner
                .lock_state()
                .outbound_callbacks
                .contains_key(&callback_id),
            "dropped orphan HostCall must remove its outbound_callbacks entry"
        );
        assert!(matches!(
            reply_rx.try_recv(),
            Ok(Err(WireError::ConnectionClosed(_)))
        ));
    }
}
