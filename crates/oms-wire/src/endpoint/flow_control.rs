//! Byte credits for `Data` frames (RFC-0001 §4.2, B5).
//!
//! The host grants each stream a window in `Open` and returns credit with `WindowUpdate` as the
//! caller consumes frames. The windows of all streams together never exceed
//! `max_outstanding_bytes`, and each frame costs at least `min_data_charge`, so a window never
//! covers more frames than `stream_rx_queue_capacity`. The credits are therefore the only limit
//! on received data: a peer that stays within them is never refused.
//!
//! A peer with wire protocol version 1 does not know the minimum charge. Its frames cost their
//! encoded size, which is at least two bytes, so it gets a small window instead.

use tokio::sync::Notify;

use super::state::{EndpointInner, EndpointState};
use crate::{
    error::WireError,
    framing::data_charge_bytes,
    proto::{self, envelope::Body},
};

/// First wire protocol version whose peers apply `Open::min_data_charge_bytes`.
const MIN_CHARGE_WIRE_VERSION: u32 = 2;

/// Largest window of a peer that does not apply a minimum charge. The peer chooses its version, so
/// this also bounds the frames that it can make the host queue.
const UNCHARGED_WINDOW_BYTES: u32 = 16 * 1024;

/// Credits that a new stream gets.
pub(super) struct ReceiveWindow {
    pub(super) bytes: u32,
    pub(super) min_data_charge: u32,
}

/// What the host expects of the `Data` frames of one outbound stream.
pub(super) struct ReceiveState {
    pub(super) next_sequence: u64,
    pub(super) window_remaining: usize,
    /// Smallest charge of one `Data` frame that the peer was told in `Open`.
    min_data_charge: usize,
}

impl ReceiveState {
    pub(super) fn new(window: &ReceiveWindow) -> Self {
        Self {
            next_sequence: 0,
            window_remaining: window.bytes as usize,
            min_data_charge: window.min_data_charge as usize,
        }
    }

    /// Take the charge of a `Data` frame of `size` bytes from the window, or name the rule that the
    /// frame breaks. The outstanding bytes of the connection are only for the error.
    fn accept(
        &mut self,
        request_id: u64,
        sequence: u64,
        size: usize,
        (outstanding, max_outstanding): (usize, usize),
    ) -> Result<usize, WireError> {
        let expected = self.next_sequence;
        let next_sequence = expected
            .checked_add(1)
            .filter(|_| sequence == expected)
            .ok_or_else(|| {
                WireError::ProtocolViolation(format!(
                    "out-of-order Data sequence on request {request_id}: expected {expected}, got {sequence}"
                ))
            })?;
        let charge = size.max(self.min_data_charge);
        let window_remaining = self.window_remaining;
        self.window_remaining =
            window_remaining
                .checked_sub(charge)
                .ok_or(WireError::FlowControlViolation {
                    request_id,
                    charged: charge,
                    window_remaining,
                    outstanding,
                    max_outstanding,
                })?;
        self.next_sequence = next_sequence;
        Ok(charge)
    }
}

impl EndpointState {
    /// Fail if an inbound stream has ended, was cancelled, or can never have `charge` credits.
    /// Otherwise return whether it has them now.
    fn has_send_credit(&self, request_id: u64, charge: usize) -> Result<bool, WireError> {
        self.check_open()?;
        let stream = self
            .inbound_streams
            .get(&request_id)
            .ok_or_else(|| WireError::ConnectionClosed("inbound stream ended".into()))?;
        if stream.cancelled {
            return Err(WireError::ConnectionClosed("invocation cancelled".into()));
        }
        if charge > stream.send_window_capacity {
            return Err(WireError::Overload(format!(
                "a progress update needs {charge} bytes of credit, but the host grants at most {} per call",
                stream.send_window_capacity
            )));
        }
        Ok(stream.send_window_available >= charge)
    }
}

impl EndpointInner {
    /// Reserve the receive window of a new stream. `requested` 0 asks for the default window.
    pub(super) fn reserve_window(
        &self,
        st: &mut EndpointState,
        requested: u32,
    ) -> Result<ReceiveWindow, WireError> {
        let has_min_charge = self.wire_version >= MIN_CHARGE_WIRE_VERSION;
        let version_limit = if has_min_charge {
            u32::MAX
        } else {
            UNCHARGED_WINDOW_BYTES
        };
        let limit = self
            .limits
            .initial_stream_window_bytes
            .min(u32::try_from(self.limits.max_outstanding_bytes).unwrap_or(u32::MAX))
            .min(version_limit);
        let bytes = if requested == 0 {
            limit
        } else {
            requested.min(limit)
        };
        let reserved = st.reserved_window_bytes.saturating_add(bytes as usize);
        if reserved > self.limits.max_outstanding_bytes {
            return Err(WireError::Overload(format!(
                "the open calls already reserve {} of {} bytes for progress data",
                st.reserved_window_bytes, self.limits.max_outstanding_bytes
            )));
        }
        st.reserved_window_bytes = reserved;

        let queue_capacity =
            u32::try_from(self.limits.stream_rx_queue_capacity.max(1)).unwrap_or(u32::MAX);
        let min_data_charge = if has_min_charge {
            bytes.div_ceil(queue_capacity)
        } else {
            0
        };
        Ok(ReceiveWindow {
            bytes,
            min_data_charge,
        })
    }

    /// Accept a `Data` frame of an outbound stream, or name the rule that it breaks.
    pub(super) fn receive_data(
        &self,
        request_id: u64,
        sequence: u64,
        data: proto::Data,
    ) -> Result<(), WireError> {
        let size = data_charge_bytes(&data);
        let mut guard = self.lock_state();
        let st = &mut *guard;
        if st.closed.is_some() {
            return Ok(());
        }
        let outstanding = (
            st.total_outstanding_bytes,
            self.limits.max_outstanding_bytes,
        );

        if let Some(stream) = st.outbound_streams.get_mut(&request_id) {
            let charge = stream
                .receive
                .accept(request_id, sequence, size, outstanding)?;
            if stream.data_tx.send((data, charge)).is_ok() {
                st.total_outstanding_bytes = st.total_outstanding_bytes.saturating_add(charge);
                st.peak_outstanding_bytes =
                    st.peak_outstanding_bytes.max(st.total_outstanding_bytes);
            } else {
                // The handle is being dropped, so nobody will read the frame and release it.
                st.release_window(charge);
            }
            Ok(())
        } else if let Some(abandoned) = st.abandoned_outbound_streams.get_mut(&request_id) {
            // Nobody reads the data of a dropped handle, so it is only checked.
            abandoned
                .receive
                .accept(request_id, sequence, size, outstanding)?;
            Ok(())
        } else {
            Err(WireError::ProtocolViolation(format!(
                "Data received for unknown or already-terminated request {request_id}"
            )))
        }
    }

    /// Account for a `Data` frame that the caller has consumed, and return its credit.
    ///
    /// At most one `WindowUpdate` per stream is queued. The writer takes the credit that has
    /// accumulated when it sends the frame, so a caller that consumes quickly cannot fill the
    /// control queue.
    pub(super) fn release_received_bytes(&self, request_id: u64, charge: usize) {
        let queue_update = {
            let mut guard = self.lock_state();
            let st = &mut *guard;
            st.total_outstanding_bytes = st.total_outstanding_bytes.saturating_sub(charge);
            if let Some(stream) = st.outbound_streams.get_mut(&request_id) {
                stream.receive.window_remaining =
                    stream.receive.window_remaining.saturating_add(charge);
                stream.unsent_credit = stream.unsent_credit.saturating_add(charge);
                !std::mem::replace(&mut stream.window_update_queued, true)
            } else {
                st.release_window(charge);
                false
            }
        };

        if queue_update {
            let env = self.envelope(
                request_id,
                0,
                Body::WindowUpdate(proto::WindowUpdate {
                    credit_bytes: u32::try_from(charge).unwrap_or(u32::MAX),
                }),
            );
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a failed enqueue means the endpoint is closed or was just torn down, which every stream observes"
            )]
            let _ = self.enqueue_control_nonblocking(env);
        }
    }

    /// Take the credit for the queued `WindowUpdate` of a stream. `None` if the stream has ended.
    pub(super) fn take_unsent_credit(&self, request_id: u64) -> Option<u32> {
        let mut st = self.lock_state();
        let stream = st.outbound_streams.get_mut(&request_id)?;
        stream.window_update_queued = false;
        // A window fits in a `u32`, and the credit is never larger than the window.
        u32::try_from(std::mem::take(&mut stream.unsent_credit)).ok()
    }

    /// Add credit that the peer returned to an inbound stream.
    pub(super) fn receive_window_update(&self, request_id: u64, credit: u32) {
        let mut st = self.lock_state();
        if let Some(stream) = st.inbound_streams.get_mut(&request_id) {
            stream.send_window_available =
                stream.send_window_available.saturating_add(credit as usize);
            stream.send_window_capacity = stream
                .send_window_capacity
                .max(stream.send_window_available);
            stream.window_notify.notify_waiters();
        }
    }

    /// Send a flow-controlled `Data` frame respecting peer `WindowUpdate` credits.
    ///
    /// Cancellation-safe: dropping the returned future at any `.await` point (e.g.
    /// inside `tokio::select!`) never mutates `send_window_available` or
    /// `pending_data_in_queue`, so subsequent `finish()` calls cannot stall or drift.
    pub(super) async fn send_data(
        &self,
        request_id: u64,
        data: proto::Data,
        min_data_charge: usize,
        window_notify: &Notify,
        cancel_notify: &Notify,
    ) -> Result<(), WireError> {
        let charge = data_charge_bytes(&data).max(min_data_charge);
        let env = self.envelope(request_id, 0, Body::Data(data));
        self.check_outbound(&env)?;
        let mut shutdown_rx = self.shutdown_tx.subscribe();

        let send = async {
            loop {
                // Phase 1: Wait for peer flow-control credits WITHOUT holding a `data_tx`
                // permit and WITHOUT mutating stream state.
                loop {
                    // Register both waiters BEFORE checking credit/cancel state under the lock so
                    // a concurrent `WindowUpdate`, `Cancel`, or teardown `notify_waiters()` can
                    // never be lost.
                    let window_notified = window_notify.notified();
                    let cancel_notified = cancel_notify.notified();
                    tokio::pin!(window_notified);
                    tokio::pin!(cancel_notified);
                    window_notified.as_mut().enable();
                    cancel_notified.as_mut().enable();
                    if self.lock_state().has_send_credit(request_id, charge)? {
                        break;
                    }
                    tokio::select! {
                        () = &mut window_notified => {}
                        () = &mut cancel_notified => {}
                        _ = shutdown_rx.changed() => return Err(self.close_reason_or("closed")),
                    }
                }

                // Phase 2: Reserve outbound `data_tx` channel capacity BEFORE mutating
                // `send_window_available` or `pending_data_in_queue`.
                let cancel_notified = cancel_notify.notified();
                tokio::pin!(cancel_notified);
                cancel_notified.as_mut().enable();
                self.lock_state().has_send_credit(request_id, charge)?;
                let permit = tokio::select! {
                    biased;
                    () = &mut cancel_notified => {
                        self.lock_state().has_send_credit(request_id, charge)?;
                        return Err(WireError::ConnectionClosed("invocation cancelled".into()));
                    }
                    _ = shutdown_rx.changed() => return Err(self.close_reason_or("closed")),
                    permit = self.data_tx.reserve() => {
                        permit.map_err(|_| self.close_reason_or("writer closed"))?
                    }
                };

                // Phase 3: Atomically re-verify credits & liveness, commit stream counters,
                // and enqueue synchronously via `permit.send(env)` (zero `.await` points
                // after state mutation).
                let mut st = self.lock_state();
                if !st.has_send_credit(request_id, charge)? {
                    // Another concurrent sender on the same stream consumed credits while we
                    // awaited `data_tx.reserve()`; release the permit and wait for credits again.
                    continue;
                }
                if let Some(stream) = st.inbound_streams.get_mut(&request_id) {
                    // `has_send_credit` has just found enough of it.
                    stream.send_window_available =
                        stream.send_window_available.saturating_sub(charge);
                    stream.pending_data_in_queue = stream.pending_data_in_queue.saturating_add(1);
                }
                permit.send(env);
                return Ok(());
            }
        };

        tokio::time::timeout(self.deadlines.write_deadline, send)
            .await
            .map_err(|_| {
                self.teardown(&WireError::WriteDeadlineExceeded, false);
                WireError::WriteDeadlineExceeded
            })?
    }
}
