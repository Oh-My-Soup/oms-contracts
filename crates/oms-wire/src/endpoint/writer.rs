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
