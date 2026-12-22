//! Watchdogs that enforce the invocation, cancellation and callback deadlines without any help
//! from the peer (RFC-0001 §4.2, R17).
//!
//! The write deadline is enforced where the frames are written.

use std::sync::Arc;

use tokio::sync::{oneshot, watch};

use super::state::EndpointInner;
use crate::error::WireError;

/// Tear the connection down if the stream `request_id` stays open for too long.
///
/// A running call gets `invocation_deadline`. Once it is cancelled or its handle is dropped, the
/// peer has `cancel_deadline` to send the terminal frame, whether it acknowledged the
/// cancellation or not. `stop_rx` closes when the stream ends.
pub(super) fn spawn_invocation_watchdog(
    inner: &Arc<EndpointInner>,
    request_id: u64,
    mut stop_rx: watch::Receiver<bool>,
) {
    let inner = Arc::clone(inner);
    let mut shutdown_rx = inner.shutdown_tx.subscribe();
    tokio::spawn(async move {
        tokio::select! {
            stopped = stop_rx.changed() => {
                if stopped.is_err() {
                    return;
                }
            }
            _ = shutdown_rx.changed() => return,
            () = tokio::time::sleep(inner.deadlines.invocation_deadline) => {
                let still_running = inner
                    .lock_state()
                    .outbound_streams
                    .get(&request_id)
                    .is_some_and(|stream| !stream.is_cancelled());
                if still_running {
                    inner.fault_and_teardown(
                        request_id,
                        &WireError::InvocationDeadlineExceeded { request_id },
                    );
                    return;
                }
            }
        }

        tokio::select! {
            // The value never changes again, so this resolves only when the stream ends.
            () = wait_until_dropped(stop_rx) => {}
            _ = shutdown_rx.changed() => {}
            () = tokio::time::sleep(inner.deadlines.cancel_deadline) => {
                let still_open = {
                    let st = inner.lock_state();
                    st.outbound_streams.contains_key(&request_id)
                        || st.abandoned_outbound_streams.contains_key(&request_id)
                };
                if still_open {
                    inner.fault_and_teardown(
                        request_id,
                        &WireError::CancelDeadlineExceeded { request_id },
                    );
                }
            }
        }
    });
}

async fn wait_until_dropped(mut stop_rx: watch::Receiver<bool>) {
    while stop_rx.changed().await.is_ok() {}
}

/// Tear the connection down if the `HostCall` `request_id` gets no reply within
/// `callback_deadline`. `replied_rx` closes when the reply is queued.
pub(super) fn spawn_callback_watchdog(
    inner: &Arc<EndpointInner>,
    request_id: u64,
    replied_rx: oneshot::Receiver<()>,
) {
    let inner = Arc::clone(inner);
    let mut shutdown_rx = inner.shutdown_tx.subscribe();
    tokio::spawn(async move {
        tokio::select! {
            _ = replied_rx => {}
            _ = shutdown_rx.changed() => {}
            () = tokio::time::sleep(inner.deadlines.callback_deadline) => {
                let still_open = inner
                    .lock_state()
                    .inbound_callbacks
                    .contains_key(&request_id);
                if still_open {
                    inner.fault_and_teardown(
                        request_id,
                        &WireError::CallbackDeadlineExceeded { request_id },
                    );
                }
            }
        }
    });
}
