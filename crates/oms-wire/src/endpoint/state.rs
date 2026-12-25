//! Connection state behind the endpoint mutex, and the local teardown that ends it.

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use oms_contracts::ConnectionEpoch;
use prost::Message;
use tokio::sync::{Notify, mpsc, oneshot, watch};

use super::{flow_control::ReceiveState, invocation::CancelOutcome};
use crate::{
    error::WireError,
    limits::{EndpointRole, WireDeadlines, WireLimits},
    proto::{self, Envelope, HandshakeInfo, WireFaultCode, envelope::Body},
    validation::validate_envelope,
};

/// Room that a text or a brokered reply must leave for the rest of its frame.
pub(super) const FRAME_OVERHEAD_BYTES: usize = 128;

/// Largest encoded size of `Envelope::sequence`, which the writer sets after the size check.
const MAX_SEQUENCE_BYTES: usize = 11;

/// First wire protocol version whose peers know `WireFaultCode::OutcomeUnknown`.
const OUTCOME_UNKNOWN_WIRE_VERSION: u32 = 2;

pub(super) type CancelResultSlot = Option<Result<CancelOutcome, WireError>>;

pub(super) fn resolve_cancel_result(
    tx: &watch::Sender<CancelResultSlot>,
    result: Result<CancelOutcome, WireError>,
) {
    tx.send_if_modified(|slot| {
        if slot.is_none() {
            *slot = Some(result);
            true
        } else {
            false
        }
    });
}

/// How an outbound stream ended.
pub(super) enum StreamEnd {
    /// The peer sent the terminal frame of this stream.
    Peer(Result<proto::Finish, WireError>),
    /// The connection was torn down while the stream was open.
    ConnectionLost(WireError),
}

pub(super) struct OutboundStreamState {
    pub(super) receive: ReceiveState,
    /// Consumed bytes that no `WindowUpdate` has returned to the peer yet.
    pub(super) unsent_credit: usize,
    pub(super) window_update_queued: bool,
    /// The credit window limits how much waits in this channel.
    pub(super) data_tx: mpsc::UnboundedSender<(proto::Data, usize)>,
    pub(super) terminal_tx: oneshot::Sender<StreamEnd>,
    pub(super) cancel_result_tx: Arc<watch::Sender<CancelResultSlot>>,
    /// Becomes `true` when the call is cancelled or its handle is dropped. The deadline watchdog
    /// runs until this sender is dropped together with the stream.
    pub(super) stop_tx: watch::Sender<bool>,
}

impl OutboundStreamState {
    pub(super) fn is_cancelled(&self) -> bool {
        *self.stop_tx.borrow()
    }

    /// Mark the stream as cancelled. Returns `true` for the first caller.
    pub(super) fn cancel(&self) -> bool {
        !self.stop_tx.send_replace(true)
    }

    /// Deliver the terminal outcome. Data that is already queued is delivered before it.
    pub(super) fn end(self, end: StreamEnd) {
        let cancel_result = match &end {
            StreamEnd::Peer(_) => Ok(CancelOutcome::StreamAlreadyTerminated),
            StreamEnd::ConnectionLost(reason) => Err(reason.clone()),
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the send fails only when the invocation handle was dropped"
        )]
        let _ = self.terminal_tx.send(end);
        resolve_cancel_result(&self.cancel_result_tx, cancel_result);
    }

    /// Keep only what is needed to check the frames that the peer still sends for this stream.
    pub(super) fn abandon(self) -> AbandonedStreamState {
        AbandonedStreamState {
            receive: self.receive,
            _stop_tx: self.stop_tx,
        }
    }
}

/// A stream whose handle was dropped before the peer sent its terminal frame.
pub(super) struct AbandonedStreamState {
    pub(super) receive: ReceiveState,
    _stop_tx: watch::Sender<bool>,
}

pub(super) struct InboundStreamState {
    pub(super) send_window_available: usize,
    /// Largest window that the peer has granted so far. A frame that needs more never fits.
    pub(super) send_window_capacity: usize,
    pub(super) pending_data_in_queue: usize,
    pub(super) window_notify: Arc<Notify>,
    pub(super) data_drained_notify: Arc<Notify>,
    pub(super) cancel_notify: Arc<Notify>,
    pub(super) cancelled: bool,
}

pub(super) struct EndpointState {
    pub(super) closed: Option<WireError>,
    next_request_id: u64,
    pub(super) total_outstanding_bytes: usize,
    pub(super) peak_outstanding_bytes: usize,
    /// Windows of the open streams plus unread bytes of the ended ones.
    pub(super) reserved_window_bytes: usize,
    pub(super) outbound_streams: HashMap<u64, OutboundStreamState>,
    pub(super) abandoned_outbound_streams: HashMap<u64, AbandonedStreamState>,
    /// Ended streams whose terminal outcome the caller has not read yet.
    pub(super) unread_outcomes: HashSet<u64>,
    pub(super) inbound_streams: HashMap<u64, InboundStreamState>,
    pub(super) outbound_callbacks:
        HashMap<u64, oneshot::Sender<Result<proto::HostReply, WireError>>>,
    /// Dropping the sender of a callback ends its deadline watchdog.
    pub(super) inbound_callbacks: HashMap<u64, oneshot::Sender<()>>,
}

impl EndpointState {
    pub(super) fn new(role: EndpointRole) -> Self {
        Self {
            closed: None,
            next_request_id: role.initial_request_id(),
            total_outstanding_bytes: 0,
            peak_outstanding_bytes: 0,
            reserved_window_bytes: 0,
            outbound_streams: HashMap::new(),
            abandoned_outbound_streams: HashMap::new(),
            unread_outcomes: HashSet::new(),
            inbound_streams: HashMap::new(),
            outbound_callbacks: HashMap::new(),
            inbound_callbacks: HashMap::new(),
        }
    }

    /// Fail with the close reason if the endpoint is torn down.
    pub(super) fn check_open(&self) -> Result<(), WireError> {
        self.closed
            .as_ref()
            .map_or(Ok(()), |reason| Err(reason.clone()))
    }

    /// Outbound streams that count against the limit. An abandoned stream still occupies a slot of
    /// the peer, and an unread outcome still occupies memory here.
    pub(super) fn used_outbound_slots(&self) -> usize {
        self.outbound_streams
            .len()
            .saturating_add(self.abandoned_outbound_streams.len())
            .saturating_add(self.unread_outcomes.len())
    }

    /// Give back `bytes` of the windows that [`Self::reserved_window_bytes`] counts.
    pub(super) fn release_window(&mut self, bytes: usize) {
        self.reserved_window_bytes = self.reserved_window_bytes.saturating_sub(bytes);
    }

    pub(super) fn allocate_request_id(&mut self) -> Result<u64, WireError> {
        let id = self.next_request_id;
        self.next_request_id = id
            .checked_add(2)
            .ok_or_else(|| WireError::ProtocolViolation("request_id counter overflow".into()))?;
        Ok(id)
    }
}

pub(super) struct EndpointInner {
    pub(super) role: EndpointRole,
    pub(super) connection_epoch: ConnectionEpoch,
    /// Smaller of both `max_frame_bytes`.
    pub(super) max_frame_bytes: u32,
    pub(super) wire_version: u32,
    pub(super) limits: WireLimits,
    pub(super) deadlines: WireDeadlines,
    pub(super) peer_info: HandshakeInfo,
    pub(super) state: Mutex<EndpointState>,
    pub(super) control_tx: mpsc::Sender<Envelope>,
    pub(super) data_tx: mpsc::Sender<Envelope>,
    pub(super) shutdown_tx: watch::Sender<bool>,
    pub(super) final_fault: Mutex<Option<Envelope>>,
}

impl EndpointInner {
    pub(super) fn lock_state(&self) -> MutexGuard<'_, EndpointState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn close_reason(&self) -> Option<WireError> {
        self.lock_state().closed.clone()
    }

    /// The close reason, or `ConnectionClosed(fallback)` if the endpoint is not torn down.
    pub(super) fn close_reason_or(&self, fallback: &str) -> WireError {
        self.close_reason()
            .unwrap_or_else(|| WireError::ConnectionClosed(fallback.into()))
    }

    /// Resolves with the close reason once the endpoint is torn down.
    pub(super) fn closed(self: &Arc<Self>) -> impl Future<Output = WireError> + Send + 'static {
        let inner = Arc::clone(self);
        // Subscribed before the first check, so a teardown in between is not missed.
        let mut shutdown_rx = inner.shutdown_tx.subscribe();
        async move {
            loop {
                if let Some(reason) = inner.close_reason() {
                    return reason;
                }
                if shutdown_rx.changed().await.is_err() {
                    return inner.close_reason_or("endpoint dropped");
                }
            }
        }
    }

    /// Whether the invocation `request_id` may still use the authority of the host.
    pub(super) fn is_authorized_parent(&self, request_id: u64) -> bool {
        self.lock_state()
            .outbound_streams
            .get(&request_id)
            .is_some_and(|stream| !stream.is_cancelled())
    }

    /// `code`, or `InternalError` in place of a code that the peer does not know. The peer would
    /// refuse a frame with an unknown code and end the connection.
    pub(super) fn known_fault_code(&self, code: WireFaultCode) -> WireFaultCode {
        if code == WireFaultCode::OutcomeUnknown && self.wire_version < OUTCOME_UNKNOWN_WIRE_VERSION
        {
            WireFaultCode::InternalError
        } else {
            code
        }
    }

    pub(super) fn envelope(&self, request_id: u64, parent_request_id: u64, body: Body) -> Envelope {
        Envelope {
            connection_epoch: self.connection_epoch.as_u64(),
            request_id,
            parent_request_id,
            stream_id: request_id,
            sequence: 0,
            body: Some(body),
        }
    }

    /// Check a frame before it is queued, so that a frame that cannot be sent fails only its own
    /// call. The writer has no caller to report to and would have to close the connection.
    pub(super) fn check_outbound(&self, env: &Envelope) -> Result<(), WireError> {
        validate_envelope(env)?;
        let needed = env.encoded_len().saturating_add(MAX_SEQUENCE_BYTES);
        let needed = u32::try_from(needed).unwrap_or(u32::MAX);
        if needed > self.max_frame_bytes {
            return Err(WireError::FrameTooLarge {
                frame_bytes: needed,
                max_frame_bytes: self.max_frame_bytes,
            });
        }
        Ok(())
    }

    /// Bytes of payload that fit in one frame.
    pub(super) fn max_payload_bytes(&self) -> usize {
        (self.max_frame_bytes as usize).saturating_sub(FRAME_OVERHEAD_BYTES)
    }

    /// Shorten a message so that it fits in a frame.
    pub(super) fn bounded_text(&self, text: impl Into<String>) -> String {
        let mut text = text.into();
        text.truncate(text.floor_char_boundary(self.max_payload_bytes()));
        text
    }

    /// Queue a control frame. The queue has room for everything that a peer within its limits can
    /// cause, so a full queue means that the peer stopped reading.
    pub(super) fn enqueue_control_nonblocking(&self, env: Envelope) -> Result<(), WireError> {
        self.finish_control_enqueue(&self.control_tx.try_send(env))
    }

    /// Translate the outcome of a synchronous `control_tx.try_send` called under `lock_state()`,
    /// performing teardown outside the state mutex on backpressure.
    pub(super) fn finish_control_enqueue(
        &self,
        result: &Result<(), mpsc::error::TrySendError<Envelope>>,
    ) -> Result<(), WireError> {
        match result {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.fault_and_teardown(0, &WireError::ControlQueueBackpressure);
                Err(WireError::ControlQueueBackpressure)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(self.close_reason_or("writer closed")),
        }
    }

    /// Record a best-effort fatal `Fault` frame for the writer to attempt flushing,
    /// then immediately tear down local state without waiting for peer cooperation.
    pub(super) fn fault_and_teardown(&self, request_id: u64, err: &WireError) {
        let fault = self.envelope(
            request_id,
            0,
            Body::Fault(proto::Fault {
                code: self.known_fault_code(err.to_fault_code()) as i32,
                message: self.bounded_text(err.to_string()),
                fatal: true,
            }),
        );
        self.final_fault
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(fault);
        self.teardown(err, true);
    }

    /// Idempotent local teardown (RFC-0001 R17).
    ///
    /// Drains every open outbound stream and outbound callback and synthesizes
    /// **exactly one** local terminal outcome for each without waiting for the peer.
    pub(super) fn teardown(&self, reason: &WireError, allow_best_effort_fault_flush: bool) {
        let (outbound_streams, outbound_callbacks, inbound_streams) = {
            let mut st = self.lock_state();
            if st.closed.is_some() {
                return; // Idempotent: never emit a second terminal outcome.
            }
            st.closed = Some(reason.clone());
            st.total_outstanding_bytes = 0;
            st.reserved_window_bytes = 0;
            st.abandoned_outbound_streams.clear();
            st.unread_outcomes.clear();
            st.inbound_callbacks.clear();
            (
                std::mem::take(&mut st.outbound_streams),
                std::mem::take(&mut st.outbound_callbacks),
                std::mem::take(&mut st.inbound_streams),
            )
        };

        if !allow_best_effort_fault_flush {
            *self
                .final_fault
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = None;
        }

        // Wake reader, writer, and any deadline watchdogs immediately.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the send fails only when every listener has exited, so there is nobody to wake"
        )]
        let _ = self.shutdown_tx.send(true);

        // Deliver EXACTLY ONE local terminal outcome to every open outbound stream.
        for stream in outbound_streams.into_values() {
            stream.end(StreamEnd::ConnectionLost(reason.clone()));
        }

        // Deliver EXACTLY ONE local terminal outcome to every open outbound callback.
        for reply_tx in outbound_callbacks.into_values() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the send fails only when the callback caller stopped waiting"
            )]
            let _ = reply_tx.send(Err(reason.clone()));
        }

        // Wake every active inbound handler immediately.
        for stream in inbound_streams.into_values() {
            stream.cancel_notify.notify_waiters();
            stream.window_notify.notify_waiters();
            stream.data_drained_notify.notify_waiters();
        }
    }
}
