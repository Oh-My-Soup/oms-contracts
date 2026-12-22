//! Deadlock-free, flow-controlled, deadline-bounded multiplexed RPC endpoint
//! (RFC-0001 §4.2, R17, B5, Scenarios 8 & 9).
//!
//! # Concurrency Architecture
//! - **Dedicated Reader Task**: reads length-prefixed Protobuf frames and dispatches
//!   into bounded queues via `try_send`. NEVER awaits an invocation or callback handler!
//! - **Dedicated Writer Task**: drains a **priority-aware** pair of bounded channels
//!   (`control_rx` has strict priority over `data_rx`) so `Cancel`, `CancelAck`,
//!   `WindowUpdate`, `Finish`, `HostCall`, `HostReply`, and `Fault` can never be
//!   starved behind flooded `Data` frames. Every write is bounded by `write_deadline`.
//! - **No Lock Across `.await`**: All mutable connection state lives inside a
//!   `std::sync::Mutex<EndpointState>` locked only for O(1) state transitions.
//! - **Idempotent Local Teardown (R17)**: Any protocol fault, flow-control violation,
//!   epoch mismatch, or deadline expiration (`write_deadline`, `invocation_deadline`,
//!   `callback_deadline`, `cancel_deadline`) triggers immediate local teardown and
//!   synthesizes **exactly one** local terminal outcome for every open stream without
//!   requiring peer cooperation or `Fault` delivery.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use oms_contracts::{ConnectionEpoch, RPC_PROTOCOL_WIRE_VERSION};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, mpsc, oneshot, watch},
};

use crate::{
    error::WireError,
    framing::{data_charge_bytes, read_frame, write_frame},
    limits::{EndpointRole, WireDeadlines, WireLimits},
    proto::{
        self, Envelope, HandshakeInfo, WireFaultCode, WireHostOpKind, WireNonExecutionProof,
        envelope::Body,
    },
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

type CancelResultSlot = Option<Result<CancelOutcome, WireError>>;

fn resolve_cancel_result(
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

struct OutboundStreamState {
    next_expected_seq: u64,
    recv_window_remaining: usize,
    data_tx: Option<mpsc::Sender<(proto::Data, usize)>>,
    terminal_tx: Option<oneshot::Sender<Result<proto::Finish, WireError>>>,
    cancel_result_tx: Arc<watch::Sender<CancelResultSlot>>,
    done_notify: Arc<Notify>,
    cancelled: bool,
}

struct InboundStreamState {
    next_send_seq: u64,
    send_window_available: usize,
    pending_data_in_queue: usize,
    window_notify: Arc<Notify>,
    data_drained_notify: Arc<Notify>,
    cancel_notify: Arc<Notify>,
    cancelled: bool,
}

struct OutboundCallbackState {
    #[expect(
        dead_code,
        reason = "records which invocation issued the callback; no code reads it"
    )]
    parent_request_id: u64,
    reply_tx: Option<oneshot::Sender<Result<proto::HostReply, WireError>>>,
}

struct InboundCallbackState {
    #[expect(
        dead_code,
        reason = "records which invocation the callback belongs to; no code reads it"
    )]
    parent_request_id: u64,
}

struct AbandonedStreamState {
    next_expected_seq: u64,
    recv_window_remaining: usize,
}

struct EndpointState {
    closed: Option<WireError>,
    next_request_id: u64,
    total_outstanding_bytes: usize,
    peak_outstanding_bytes: usize,
    outbound_streams: HashMap<u64, OutboundStreamState>,
    abandoned_outbound_streams: HashMap<u64, AbandonedStreamState>,
    inbound_streams: HashMap<u64, InboundStreamState>,
    outbound_callbacks: HashMap<u64, OutboundCallbackState>,
    inbound_callbacks: HashMap<u64, InboundCallbackState>,
}

struct EndpointInner {
    role: EndpointRole,
    connection_epoch: ConnectionEpoch,
    effective_max_frame_bytes: u32,
    limits: WireLimits,
    deadlines: WireDeadlines,
    peer_info: HandshakeInfo,
    state: Mutex<EndpointState>,
    control_tx: mpsc::Sender<Envelope>,
    data_tx: mpsc::Sender<Envelope>,
    shutdown_tx: watch::Sender<bool>,
    final_fault: Mutex<Option<Envelope>>,
}

impl EndpointInner {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, EndpointState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn allocate_request_id(st: &mut EndpointState) -> Result<u64, WireError> {
        let id = st.next_request_id;
        st.next_request_id = id
            .checked_add(2)
            .ok_or_else(|| WireError::ProtocolViolation("request_id counter overflow".into()))?;
        Ok(id)
    }

    fn enqueue_control_nonblocking(&self, env: Envelope) -> Result<(), WireError> {
        match self.control_tx.try_send(env) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.teardown(&WireError::ControlQueueBackpressure, false);
                Err(WireError::ControlQueueBackpressure)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                let reason = self
                    .lock_state()
                    .closed
                    .clone()
                    .unwrap_or_else(|| WireError::ConnectionClosed("writer closed".into()));
                Err(reason)
            }
        }
    }

    /// Record a best-effort fatal `Fault` frame for the writer to attempt flushing,
    /// then immediately tear down local state without waiting for peer cooperation.
    fn fault_and_teardown(&self, request_id: u64, err: &WireError) {
        let code = err.to_fault_code();
        let fault_env = Envelope {
            connection_epoch: self.connection_epoch.as_u64(),
            request_id,
            parent_request_id: 0,
            stream_id: request_id,
            sequence: 0,
            body: Some(Body::Fault(proto::Fault {
                code: code as i32,
                message: err.to_string(),
                fatal: true,
            })),
        };
        {
            let mut slot = self
                .final_fault
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if slot.is_none() {
                *slot = Some(fault_env);
            }
        }
        self.teardown(err, true);
    }

    /// Idempotent local teardown (RFC-0001 R17).
    ///
    /// Drains every open outbound stream and outbound callback and synthesizes
    /// **exactly one** local terminal outcome for each without waiting for the peer.
    fn teardown(&self, reason: &WireError, allow_best_effort_fault_flush: bool) {
        let (outbound_streams, outbound_callbacks, inbound_notifies) = {
            let mut st = self.lock_state();
            if st.closed.is_some() {
                return; // Idempotent: never emit a second terminal outcome.
            }
            st.closed = Some(reason.clone());
            st.total_outstanding_bytes = 0;

            let streams: Vec<_> = st.outbound_streams.drain().collect();
            st.abandoned_outbound_streams.clear();
            let callbacks: Vec<_> = st.outbound_callbacks.drain().collect();
            let notifies: Vec<_> = st
                .inbound_streams
                .drain()
                .map(|(_, stream)| {
                    (
                        stream.cancel_notify,
                        stream.window_notify,
                        stream.data_drained_notify,
                    )
                })
                .collect();
            st.inbound_callbacks.clear();
            (streams, callbacks, notifies)
        };

        if !allow_best_effort_fault_flush {
            let mut slot = self
                .final_fault
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *slot = None;
        }

        // Wake reader, writer, and any deadline watchdogs immediately.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the send fails only when every listener has exited, so there is nobody to wake"
        )]
        let _ = self.shutdown_tx.send(true);

        // Deliver EXACTLY ONE local terminal outcome to every open outbound stream.
        for (_, mut stream) in outbound_streams {
            drop(stream.data_tx.take());
            if let Some(tx) = stream.terminal_tx.take() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the send fails only when the invocation handle was dropped"
                )]
                let _ = tx.send(Err(reason.clone()));
            }
            resolve_cancel_result(&stream.cancel_result_tx, Err(reason.clone()));
            stream.done_notify.notify_waiters();
        }

        // Deliver EXACTLY ONE local terminal outcome to every open outbound callback.
        for (_, mut cb) in outbound_callbacks {
            if let Some(tx) = cb.reply_tx.take() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the send fails only when the callback caller stopped waiting"
                )]
                let _ = tx.send(Err(reason.clone()));
            }
        }

        // Wake every active inbound handler immediately.
        for (cancel_n, window_n, drained_n) in inbound_notifies {
            cancel_n.notify_waiters();
            window_n.notify_waiters();
            drained_n.notify_waiters();
        }
    }

    fn release_received_bytes(&self, request_id: u64, charge: usize, send_window_update: bool) {
        let should_send = {
            let mut st = self.lock_state();
            st.total_outstanding_bytes = st.total_outstanding_bytes.saturating_sub(charge);
            if st.closed.is_some() {
                false
            } else if let Some(stream) = st.outbound_streams.get_mut(&request_id) {
                stream.recv_window_remaining = stream.recv_window_remaining.saturating_add(charge);
                send_window_update && charge > 0
            } else {
                false
            }
        };

        if should_send {
            let credit = u32::try_from(charge).unwrap_or(u32::MAX);
            let env = Envelope {
                connection_epoch: self.connection_epoch.as_u64(),
                request_id,
                parent_request_id: 0,
                stream_id: request_id,
                sequence: 0,
                body: Some(Body::WindowUpdate(proto::WindowUpdate {
                    credit_bytes: credit,
                })),
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a failed enqueue means the endpoint is closed or was just torn down, which every stream observes"
            )]
            let _ = self.enqueue_control_nonblocking(env);
        }
    }
}

/// Deadlock-free multiplexed RPC endpoint supporting concurrent invocations,
/// mid-invocation `HostCall` callbacks, byte-based flow control, and R17 deadlines.
pub struct RpcEndpoint {
    inner: Arc<EndpointInner>,
    incoming_invocations_rx: Mutex<Option<mpsc::Receiver<InboundInvocation>>>,
    incoming_callbacks_rx: Mutex<Option<mpsc::Receiver<IncomingHostCall>>>,
    reader_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    writer_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl RpcEndpoint {
    /// Connect as the **Host** endpoint (`EndpointRole::Host`, owns odd `request_id`s).
    pub async fn connect_host<R, W>(
        reader: R,
        writer: W,
        connection_epoch: ConnectionEpoch,
        local_info: HandshakeInfo,
        limits: WireLimits,
        deadlines: WireDeadlines,
    ) -> Result<Self, WireError>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self::start(
            EndpointRole::Host,
            reader,
            writer,
            connection_epoch,
            local_info,
            limits,
            deadlines,
        )
        .await
    }

    /// Accept a connection as the **Plugin** endpoint (`EndpointRole::Plugin`, owns even `request_id`s).
    pub async fn accept_plugin<R, W>(
        reader: R,
        writer: W,
        connection_epoch: ConnectionEpoch,
        local_info: HandshakeInfo,
        limits: WireLimits,
        deadlines: WireDeadlines,
    ) -> Result<Self, WireError>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self::start(
            EndpointRole::Plugin,
            reader,
            writer,
            connection_epoch,
            local_info,
            limits,
            deadlines,
        )
        .await
    }

    async fn start<R, W>(
        role: EndpointRole,
        mut reader: R,
        mut writer: W,
        connection_epoch: ConnectionEpoch,
        local_info: HandshakeInfo,
        limits: WireLimits,
        deadlines: WireDeadlines,
    ) -> Result<Self, WireError>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        if limits.max_frame_bytes < 256 {
            return Err(WireError::ProtocolViolation(
                "limits.max_frame_bytes must be >= 256".into(),
            ));
        }
        if limits.max_callback_depth == 0 {
            return Err(WireError::ProtocolViolation(
                "limits.max_callback_depth must be >= 1".into(),
            ));
        }

        let hello_env = Envelope {
            connection_epoch: connection_epoch.as_u64(),
            request_id: 0,
            parent_request_id: 0,
            stream_id: 0,
            sequence: 0,
            body: Some(Body::Hello(proto::Hello {
                info: Some(local_info),
            })),
        };

        // Run Hello write and Hello read concurrently under handshake_deadline so
        // small pipe buffers can never deadlock during handshake.
        let handshake_fut = async {
            let (write_res, read_res) = tokio::join!(
                write_frame(&mut writer, &hello_env, limits.max_frame_bytes),
                read_frame(&mut reader, limits.max_frame_bytes),
            );
            write_res?;
            let Some((peer_env, _)) = read_res? else {
                return Err(WireError::UnexpectedEof);
            };
            Ok::<Envelope, WireError>(peer_env)
        };

        let peer_env = tokio::time::timeout(deadlines.handshake_deadline, handshake_fut)
            .await
            .map_err(|_| WireError::HandshakeDeadlineExceeded)??;

        if peer_env.connection_epoch != connection_epoch.as_u64() {
            return Err(WireError::EpochMismatch {
                expected: connection_epoch.as_u64(),
                got: peer_env.connection_epoch,
            });
        }
        if peer_env.request_id != 0 {
            return Err(WireError::ProtocolViolation(
                "Hello frame must use request_id = 0".into(),
            ));
        }
        let Some(Body::Hello(proto::Hello {
            info: Some(peer_info),
        })) = peer_env.body
        else {
            return Err(WireError::ProtocolViolation(
                "first frame must be Hello with HandshakeInfo".into(),
            ));
        };

        if peer_info.wire_protocol_version != RPC_PROTOCOL_WIRE_VERSION {
            return Err(WireError::ProtocolViolation(format!(
                "unsupported wire_protocol_version: expected {}, got {}",
                RPC_PROTOCOL_WIRE_VERSION, peer_info.wire_protocol_version
            )));
        }
        if peer_info.max_frame_bytes < 256 {
            return Err(WireError::ProtocolViolation(
                "peer advertised max_frame_bytes < 256".into(),
            ));
        }

        let effective_max_frame_bytes = limits.max_frame_bytes.min(peer_info.max_frame_bytes);

        let (control_tx, control_rx) = mpsc::channel(limits.control_queue_capacity.max(1));
        let (data_tx, data_rx) = mpsc::channel(limits.data_queue_capacity.max(1));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let (incoming_inv_tx, incoming_inv_rx) =
            mpsc::channel(limits.max_concurrent_invocations.max(1));
        let (incoming_cb_tx, incoming_cb_rx) =
            mpsc::channel(limits.max_concurrent_callbacks.max(1));

        let inner = Arc::new(EndpointInner {
            role,
            connection_epoch,
            effective_max_frame_bytes,
            limits,
            deadlines,
            peer_info,
            state: Mutex::new(EndpointState {
                closed: None,
                next_request_id: role.initial_request_id(),
                total_outstanding_bytes: 0,
                peak_outstanding_bytes: 0,
                outbound_streams: HashMap::new(),
                abandoned_outbound_streams: HashMap::new(),
                inbound_streams: HashMap::new(),
                outbound_callbacks: HashMap::new(),
                inbound_callbacks: HashMap::new(),
            }),
            control_tx,
            data_tx,
            shutdown_tx,
            final_fault: Mutex::new(None),
        });

        let writer_handle = tokio::spawn(run_writer_task(
            Arc::clone(&inner),
            writer,
            control_rx,
            data_rx,
            shutdown_rx.clone(),
        ));

        let reader_handle = tokio::spawn(run_reader_task(
            Arc::clone(&inner),
            reader,
            incoming_inv_tx,
            incoming_cb_tx,
            shutdown_rx,
        ));

        Ok(Self {
            inner,
            incoming_invocations_rx: Mutex::new(Some(incoming_inv_rx)),
            incoming_callbacks_rx: Mutex::new(Some(incoming_cb_rx)),
            reader_task: Mutex::new(Some(reader_handle)),
            writer_task: Mutex::new(Some(writer_handle)),
        })
    }

    /// Take the bounded receiver for incoming peer `Open` invocations (plugin side).
    pub fn take_incoming_invocations(&self) -> Option<mpsc::Receiver<InboundInvocation>> {
        self.incoming_invocations_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Take the bounded receiver for incoming peer `HostCall` callbacks (host side).
    pub fn take_incoming_callbacks(&self) -> Option<mpsc::Receiver<IncomingHostCall>> {
        self.incoming_callbacks_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Connection epoch enforced on every frame.
    pub fn connection_epoch(&self) -> ConnectionEpoch {
        self.inner.connection_epoch
    }

    /// Handshake metadata advertised by the remote peer.
    pub fn peer_info(&self) -> &HandshakeInfo {
        &self.inner.peer_info
    }

    /// Active wire limits.
    pub fn limits(&self) -> &WireLimits {
        &self.inner.limits
    }

    /// Active R17 bounded deadlines.
    pub fn deadlines(&self) -> &WireDeadlines {
        &self.inner.deadlines
    }

    /// Current unread `Data` bytes buffered across all open streams.
    pub fn outstanding_bytes(&self) -> usize {
        self.inner.lock_state().total_outstanding_bytes
    }

    /// High-water mark of buffered unread `Data` bytes observed on this connection.
    pub fn peak_outstanding_bytes(&self) -> usize {
        self.inner.lock_state().peak_outstanding_bytes
    }

    /// Whether local teardown has occurred.
    pub fn is_closed(&self) -> bool {
        self.inner.lock_state().closed.is_some()
    }

    /// Reason the connection closed or tore down, if closed.
    pub fn close_reason(&self) -> Option<WireError> {
        self.inner.lock_state().closed.clone()
    }

    /// Initiate a clean local shutdown (synthesizing terminal outcomes for any open streams).
    pub fn shutdown(&self) {
        self.inner
            .teardown(&WireError::ConnectionClosed("local shutdown".into()), false);
    }

    /// Open a new outbound RPC invocation stream (Host -> Plugin).
    pub fn open_invocation(&self, mut open: proto::Open) -> Result<InvocationHandle, WireError> {
        if self.inner.role != EndpointRole::Host {
            return Err(WireError::ProtocolViolation(
                "only Host role may open tool invocations".into(),
            ));
        }

        let effective_window = if open.initial_window_bytes == 0 {
            self.inner.limits.initial_stream_window_bytes
        } else {
            open.initial_window_bytes
                .min(self.inner.limits.initial_stream_window_bytes)
        }
        .min(u32::try_from(self.inner.limits.max_outstanding_bytes).unwrap_or(u32::MAX));
        open.initial_window_bytes = effective_window;

        let (data_tx, data_rx) = mpsc::channel(self.inner.limits.stream_rx_queue_capacity.max(1));
        let (terminal_tx, terminal_rx) = oneshot::channel();
        let (cancel_result_tx, _) = watch::channel(None);
        let cancel_result_tx = Arc::new(cancel_result_tx);
        let done_notify = Arc::new(Notify::new());

        let request_id = {
            let mut st = self.inner.lock_state();
            if let Some(ref reason) = st.closed {
                return Err(reason.clone());
            }
            if st.outbound_streams.len() >= self.inner.limits.max_concurrent_invocations {
                return Err(WireError::ConcurrencyLimitExceeded {
                    kind: "outbound_invocations",
                    max: self.inner.limits.max_concurrent_invocations,
                });
            }
            let req_id = EndpointInner::allocate_request_id(&mut st)?;
            st.outbound_streams.insert(
                req_id,
                OutboundStreamState {
                    next_expected_seq: 0,
                    recv_window_remaining: effective_window as usize,
                    data_tx: Some(data_tx),
                    terminal_tx: Some(terminal_tx),
                    cancel_result_tx,
                    done_notify: Arc::clone(&done_notify),
                    cancelled: false,
                },
            );
            req_id
        };

        let open_env = Envelope {
            connection_epoch: self.inner.connection_epoch.as_u64(),
            request_id,
            parent_request_id: 0,
            stream_id: request_id,
            sequence: 0,
            body: Some(Body::Open(open)),
        };

        if let Err(err) = self.inner.enqueue_control_nonblocking(open_env) {
            // Remove stream if enqueue failed prior to teardown.
            let mut st = self.inner.lock_state();
            st.outbound_streams.remove(&request_id);
            return Err(err);
        }

        // Spawn bounded R17 invocation deadline watchdog.
        let watchdog_inner = Arc::clone(&self.inner);
        let mut watchdog_shutdown = self.inner.shutdown_tx.subscribe();
        let deadline = self.inner.deadlines.invocation_deadline;
        tokio::spawn(async move {
            tokio::select! {
                () = done_notify.notified() => {}
                _ = watchdog_shutdown.changed() => {}
                () = tokio::time::sleep(deadline) => {
                    let still_open = {
                        let st = watchdog_inner.lock_state();
                        st.closed.is_none() && st.outbound_streams.contains_key(&request_id)
                    };
                    if still_open {
                        watchdog_inner.fault_and_teardown(
                            request_id,
                            &WireError::InvocationDeadlineExceeded { request_id },
                        );
                    }
                }
            }
        });

        Ok(InvocationHandle {
            inner: Arc::clone(&self.inner),
            request_id,
            data_rx,
            terminal_rx: Some(terminal_rx),
            pending_terminal: None,
            terminated: false,
        })
    }
}

impl Drop for RpcEndpoint {
    fn drop(&mut self) {
        self.inner.teardown(
            &WireError::ConnectionClosed("endpoint dropped".into()),
            false,
        );
        if let Some(handle) = self
            .reader_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            handle.abort();
        }
        if let Some(handle) = self
            .writer_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            handle.abort();
        }
    }
}

/// Cloneable cancellation handle for an in-flight outbound invocation.
#[derive(Clone)]
pub struct InvocationCancelHandle {
    inner: Arc<EndpointInner>,
    request_id: u64,
}

impl InvocationCancelHandle {
    /// Request cancellation over the priority control channel and wait up to `cancel_deadline`.
    ///
    /// Idempotent across cloned handles (`M21`): the first caller emits a single `Cancel` frame
    /// and all concurrent or subsequent waiters share the same cancellation result channel so
    /// every waiter observes the actual `CancelAck` (or terminal outcome/error).
    ///
    /// If the peer ignores `Cancel` beyond `cancel_deadline`, triggers immediate local teardown
    /// (R17) so all open streams receive exactly one local terminal outcome.
    pub async fn cancel(&self, reason: impl Into<String>) -> Result<CancelOutcome, WireError> {
        let (should_send_cancel, mut result_rx) = {
            let mut st = self.inner.lock_state();
            if let Some(ref closed) = st.closed {
                return Err(closed.clone());
            }
            let Some(stream) = st.outbound_streams.get_mut(&self.request_id) else {
                return Ok(CancelOutcome::StreamAlreadyTerminated);
            };
            let first_caller = !stream.cancelled;
            stream.cancelled = true;
            let rx = stream.cancel_result_tx.subscribe();
            (first_caller, rx)
        };

        if should_send_cancel {
            let cancel_env = Envelope {
                connection_epoch: self.inner.connection_epoch.as_u64(),
                request_id: self.request_id,
                parent_request_id: 0,
                stream_id: self.request_id,
                sequence: 0,
                body: Some(Body::Cancel(proto::Cancel {
                    reason: reason.into(),
                })),
            };
            self.inner.enqueue_control_nonblocking(cancel_env)?;
        }

        let wait_fut = async {
            loop {
                if let Some(outcome) = result_rx.borrow_and_update().clone() {
                    return outcome;
                }
                if result_rx.changed().await.is_err() {
                    if let Some(outcome) = result_rx.borrow().clone() {
                        return outcome;
                    }
                    let closed = self.inner.lock_state().closed.clone();
                    return match closed {
                        Some(err) => Err(err),
                        None => Ok(CancelOutcome::StreamAlreadyTerminated),
                    };
                }
            }
        };

        if let Ok(outcome) =
            tokio::time::timeout(self.inner.deadlines.cancel_deadline, wait_fut).await
        {
            outcome
        } else {
            let err = WireError::CancelDeadlineExceeded {
                request_id: self.request_id,
            };
            self.inner.fault_and_teardown(self.request_id, &err);
            Err(err)
        }
    }
}

/// Host-side handle to an open multiplexed RPC invocation stream.
///
/// Guarantees ordered delivery of `Data` frames followed by **exactly one** `Terminal` event.
pub struct InvocationHandle {
    inner: Arc<EndpointInner>,
    request_id: u64,
    data_rx: mpsc::Receiver<(proto::Data, usize)>,
    terminal_rx: Option<oneshot::Receiver<Result<proto::Finish, WireError>>>,
    pending_terminal: Option<Result<proto::Finish, WireError>>,
    terminated: bool,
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

    /// Receive the next ordered event (`Data` or the single `Terminal` outcome).
    ///
    /// Automatically replenishes `WindowUpdate` flow-control credits as `Data` frames
    /// are consumed. Returns `None` on all calls after `InvocationEvent::Terminal`.
    pub async fn next_event(&mut self) -> Option<InvocationEvent> {
        if self.terminated {
            return None;
        }

        // If terminal outcome was already received, drain any buffered graceful Data frames first.
        if let Some(term) = self.pending_terminal.take() {
            if term.is_ok() {
                if let Ok((data, charge)) = self.data_rx.try_recv() {
                    self.pending_terminal = Some(term);
                    self.inner
                        .release_received_bytes(self.request_id, charge, false);
                    return Some(InvocationEvent::Data(data));
                }
            }
            self.terminated = true;
            return Some(InvocationEvent::Terminal(term));
        }

        // Fast-path: deliver already-queued Data frames before waiting on terminal_rx.
        if let Ok((data, charge)) = self.data_rx.try_recv() {
            self.inner
                .release_received_bytes(self.request_id, charge, true);
            return Some(InvocationEvent::Data(data));
        }

        let Some(ref mut term_rx) = self.terminal_rx else {
            self.terminated = true;
            return None;
        };

        tokio::select! {
            biased;
            maybe_data = self.data_rx.recv() => {
                if let Some((data, charge)) = maybe_data {
                    self.inner.release_received_bytes(self.request_id, charge, true);
                    Some(InvocationEvent::Data(data))
                } else {
                    // Data channel closed (Finish or teardown dropped sender); await terminal outcome.
                    let term_rx = self.terminal_rx.take()?;
                    let result = match term_rx.await {
                        Ok(res) => res,
                        Err(_) => Err(self
                            .inner
                            .lock_state()
                            .closed
                            .clone()
                            .unwrap_or_else(|| WireError::ConnectionClosed("stream dropped".into()))),
                    };
                    self.terminated = true;
                    Some(InvocationEvent::Terminal(result))
                }
            }
            term_res = term_rx => {
                let _ = self.terminal_rx.take();
                let result = match term_res {
                    Ok(res) => res,
                    Err(_) => Err(self
                        .inner
                        .lock_state()
                        .closed
                        .clone()
                        .unwrap_or_else(|| WireError::ConnectionClosed("stream dropped".into()))),
                };
                if result.is_ok() {
                    if let Ok((data, charge)) = self.data_rx.try_recv() {
                        self.pending_terminal = Some(result);
                        self.inner.release_received_bytes(self.request_id, charge, false);
                        return Some(InvocationEvent::Data(data));
                    }
                }
                self.terminated = true;
                Some(InvocationEvent::Terminal(result))
            }
        }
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

        let (send_cancel, removed_stream) = {
            let mut st = self.inner.lock_state();
            if st.closed.is_some() {
                (false, None)
            } else if let Some(stream) = st.outbound_streams.remove(&self.request_id) {
                let should_cancel = !stream.cancelled;

                // Retain bounded abandoned-stream state until the peer emits its single
                // terminal Finish/Fault so in-flight Data/HostCall/CancelAck/Finish/Fault
                // frames for this dropped stream never tear down the multiplexed connection.
                let max_abandoned = self
                    .inner
                    .limits
                    .max_concurrent_invocations
                    .saturating_mul(8)
                    .max(64);
                if st.abandoned_outbound_streams.len() >= max_abandoned {
                    if let Some(&oldest_id) = st.abandoned_outbound_streams.keys().min() {
                        st.abandoned_outbound_streams.remove(&oldest_id);
                    }
                }
                st.abandoned_outbound_streams.insert(
                    self.request_id,
                    AbandonedStreamState {
                        next_expected_seq: stream.next_expected_seq,
                        recv_window_remaining: stream.recv_window_remaining,
                    },
                );
                (should_cancel, Some(stream))
            } else {
                (false, None)
            }
        };

        if let Some(mut stream) = removed_stream {
            drop(stream.data_tx.take());
            drop(stream.terminal_tx.take());
            resolve_cancel_result(
                &stream.cancel_result_tx,
                Ok(CancelOutcome::StreamAlreadyTerminated),
            );
            // Wake and disarm the per-stream R17 invocation deadline watchdog so
            // dropping an unfinished handle never tears down healthy sibling streams.
            stream.done_notify.notify_waiters();
        }

        // Release any unread buffered byte accounting cleanly.
        while let Ok((_, charge)) = self.data_rx.try_recv() {
            self.inner
                .release_received_bytes(self.request_id, charge, false);
        }

        if send_cancel {
            let cancel_env = Envelope {
                connection_epoch: self.inner.connection_epoch.as_u64(),
                request_id: self.request_id,
                parent_request_id: 0,
                stream_id: self.request_id,
                sequence: 0,
                body: Some(Body::Cancel(proto::Cancel {
                    reason: "invocation handle dropped before completion".into(),
                })),
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cancel while dropping the handle; the stream is already removed locally"
            )]
            let _ = self.inner.control_tx.try_send(cancel_env);
        }
    }
}

/// Plugin-side handle to an incoming `Open` invocation.
///
/// Supports flow-controlled streaming progress (`send_data`), cooperative cancellation
/// (`cancelled` / `send_cancel_ack`), mid-invocation host callbacks (`host_call`), and
/// ordered single-terminal completion (`finish` / `fail`).
///
/// Dropping it without `finish` or `fail`, for example because the handler panicked, ends
/// the stream with a non-fatal `InternalError` `Fault`.
pub struct InboundInvocation {
    inner: Arc<EndpointInner>,
    request_id: u64,
    open: proto::Open,
    cancel_notify: Arc<Notify>,
    window_notify: Arc<Notify>,
    data_drained_notify: Arc<Notify>,
}

impl InboundInvocation {
    /// Request ID assigned by the Host.
    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    /// Borrow the `Open` payload.
    pub fn open(&self) -> &proto::Open {
        &self.open
    }

    /// Returns `true` if the Host has sent `Cancel` or the connection closed.
    pub fn is_cancelled(&self) -> bool {
        let st = self.inner.lock_state();
        if st.closed.is_some() {
            return true;
        }
        st.inbound_streams
            .get(&self.request_id)
            .is_none_or(|stream| stream.cancelled)
    }

    /// Clone a lightweight handle usable from background progress/callback helpers inside a tool.
    pub fn context_handle(&self) -> InboundInvocationContext {
        InboundInvocationContext {
            inner: Arc::clone(&self.inner),
            request_id: self.request_id,
            cancel_notify: Arc::clone(&self.cancel_notify),
            window_notify: Arc::clone(&self.window_notify),
        }
    }

    /// Wait until cancellation or connection teardown occurs.
    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let mut shutdown_rx = self.inner.shutdown_tx.subscribe();
        loop {
            let notified = self.cancel_notify.notified();
            if self.is_cancelled() {
                return;
            }
            tokio::select! {
                () = notified => {
                    if self.is_cancelled() {
                        return;
                    }
                }
                _ = shutdown_rx.changed() => return,
            }
        }
    }

    /// Send a flow-controlled `Data` frame on the low-priority `data_tx` channel.
    pub async fn send_data(&self, data: proto::Data) -> Result<(), WireError> {
        self.context_handle().send_data(data).await
    }

    /// Issue a mid-invocation `HostCall` callback over the same duplex connection (Scenario 9).
    pub async fn host_call(
        &self,
        op_kind: WireHostOpKind,
        callback_depth: u32,
        payload: proto::host_call::Payload,
    ) -> Result<proto::HostReply, WireError> {
        self.context_handle()
            .host_call(op_kind, callback_depth, payload)
            .await
    }

    /// Send `CancelAck` over the reserved priority control channel.
    pub fn send_cancel_ack(
        &self,
        non_execution_proof: WireNonExecutionProof,
        detail: impl Into<String>,
    ) -> Result<(), WireError> {
        let env = Envelope {
            connection_epoch: self.inner.connection_epoch.as_u64(),
            request_id: self.request_id,
            parent_request_id: 0,
            stream_id: self.request_id,
            sequence: 0,
            body: Some(Body::CancelAck(proto::CancelAck {
                non_execution_proof: non_execution_proof as i32,
                detail: detail.into(),
            })),
        };
        self.inner.enqueue_control_nonblocking(env)
    }

    /// Wait until all previously enqueued `Data` frames for this stream have been picked up
    /// by the writer, then send the single ordered `Finish` terminal frame on `control_tx`.
    pub async fn finish(self, finish: proto::Finish) -> Result<(), WireError> {
        // Ensure every prior `Data` frame for THIS stream has already been emitted to the
        // wire before emitting `Finish` on the higher-priority `control_tx` channel!
        let mut shutdown_rx = self.inner.shutdown_tx.subscribe();
        let drain_fut = async {
            loop {
                let notified = self.data_drained_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let pending = {
                    let st = self.inner.lock_state();
                    if let Some(ref reason) = st.closed {
                        return Err(reason.clone());
                    }
                    st.inbound_streams
                        .get(&self.request_id)
                        .map_or(0, |stream| stream.pending_data_in_queue)
                };
                if pending == 0 {
                    return Ok(());
                }
                tokio::select! {
                    () = &mut notified => {}
                    _ = shutdown_rx.changed() => {
                        let reason = self
                            .inner
                            .lock_state()
                            .closed
                            .clone()
                            .unwrap_or_else(|| WireError::ConnectionClosed("closed".into()));
                        return Err(reason);
                    }
                }
            }
        };

        tokio::time::timeout(self.inner.deadlines.write_deadline, drain_fut)
            .await
            .map_err(|_| {
                self.inner
                    .teardown(&WireError::WriteDeadlineExceeded, false);
                WireError::WriteDeadlineExceeded
            })??;

        let seq = {
            let mut st = self.inner.lock_state();
            if let Some(ref reason) = st.closed {
                return Err(reason.clone());
            }
            let Some(stream) = st.inbound_streams.remove(&self.request_id) else {
                return Err(WireError::ProtocolViolation(
                    "inbound stream already terminated".into(),
                ));
            };
            stream.next_send_seq
        };

        let env = Envelope {
            connection_epoch: self.inner.connection_epoch.as_u64(),
            request_id: self.request_id,
            parent_request_id: 0,
            stream_id: self.request_id,
            sequence: seq,
            body: Some(Body::Finish(finish)),
        };
        self.inner.enqueue_control_nonblocking(env)
    }

    /// Terminate this stream with a single non-fatal stream-scoped `Fault` frame.
    pub fn fail(self, code: WireFaultCode, message: impl Into<String>) -> Result<(), WireError> {
        let seq = {
            let mut st = self.inner.lock_state();
            if let Some(ref reason) = st.closed {
                return Err(reason.clone());
            }
            let Some(stream) = st.inbound_streams.remove(&self.request_id) else {
                return Err(WireError::ProtocolViolation(
                    "inbound stream already terminated".into(),
                ));
            };
            stream.next_send_seq
        };

        let env = Envelope {
            connection_epoch: self.inner.connection_epoch.as_u64(),
            request_id: self.request_id,
            parent_request_id: 0,
            stream_id: self.request_id,
            sequence: seq,
            body: Some(Body::Fault(proto::Fault {
                code: code as i32,
                message: message.into(),
                fatal: false,
            })),
        };
        self.inner.enqueue_control_nonblocking(env)
    }
}

impl Drop for InboundInvocation {
    fn drop(&mut self) {
        // `finish`, `fail` and teardown all remove the stream, so a stream that is still here
        // is open and has had no terminal frame.
        let removed = self
            .inner
            .lock_state()
            .inbound_streams
            .remove(&self.request_id);
        let Some(stream) = removed else {
            return;
        };
        // Helper tasks that still hold a context handle must not wait for window credit on a
        // stream that is gone: their write deadline would tear down the whole connection.
        stream.cancel_notify.notify_waiters();

        let env = Envelope {
            connection_epoch: self.inner.connection_epoch.as_u64(),
            request_id: self.request_id,
            parent_request_id: 0,
            stream_id: self.request_id,
            sequence: stream.next_send_seq,
            body: Some(Body::Fault(proto::Fault {
                code: WireFaultCode::InternalError as i32,
                message: "the call handler stopped before it sent a result; it may have panicked"
                    .into(),
                fatal: false,
            })),
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a failed enqueue means the endpoint is closed or was just torn down, which ends the stream too"
        )]
        let _ = self.inner.enqueue_control_nonblocking(env);
    }
}

/// Cloneable plugin-side context bound to an active [`InboundInvocation`] for emitting
/// flow-controlled `Data` frames and mid-invocation `HostCall`s.
#[derive(Clone)]
pub struct InboundInvocationContext {
    inner: Arc<EndpointInner>,
    request_id: u64,
    cancel_notify: Arc<Notify>,
    window_notify: Arc<Notify>,
}

impl InboundInvocationContext {
    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    pub fn is_cancelled(&self) -> bool {
        let st = self.inner.lock_state();
        if st.closed.is_some() {
            return true;
        }
        st.inbound_streams
            .get(&self.request_id)
            .is_none_or(|stream| stream.cancelled)
    }

    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let mut shutdown_rx = self.inner.shutdown_tx.subscribe();
        loop {
            let notified = self.cancel_notify.notified();
            if self.is_cancelled() {
                return;
            }
            tokio::select! {
                () = notified => {
                    if self.is_cancelled() {
                        return;
                    }
                }
                _ = shutdown_rx.changed() => return,
            }
        }
    }

    /// Send a flow-controlled `Data` frame respecting peer `WindowUpdate` credits.
    ///
    /// Cancellation-safe: dropping the returned future at any `.await` point (e.g.
    /// inside `tokio::select!`) never mutates `send_window_available`, `next_send_seq`,
    /// or `pending_data_in_queue`, so subsequent `finish()` calls cannot stall or drift.
    pub async fn send_data(&self, data: proto::Data) -> Result<(), WireError> {
        let charge = data_charge_bytes(&data);
        let mut shutdown_rx = self.inner.shutdown_tx.subscribe();

        tokio::time::timeout(self.inner.deadlines.write_deadline, async {
            loop {
                // Phase 1: Wait for peer flow-control credits WITHOUT holding a `data_tx`
                // permit and WITHOUT mutating stream state.
                loop {
                    let win_notified = self.window_notify.notified();
                    let cancel_notified = self.cancel_notify.notified();
                    tokio::pin!(win_notified);
                    tokio::pin!(cancel_notified);
                    win_notified.as_mut().enable();
                    cancel_notified.as_mut().enable();
                    {
                        let st = self.inner.lock_state();
                        if let Some(ref reason) = st.closed {
                            return Err(reason.clone());
                        }
                        let Some(stream) = st.inbound_streams.get(&self.request_id) else {
                            return Err(WireError::ConnectionClosed("inbound stream ended".into()));
                        };
                        if stream.cancelled {
                            return Err(WireError::ConnectionClosed("invocation cancelled".into()));
                        }
                        if stream.send_window_available >= charge {
                            break;
                        }
                    }

                    tokio::select! {
                        () = &mut win_notified => {}
                        () = &mut cancel_notified => {
                            return Err(WireError::ConnectionClosed("invocation cancelled".into()));
                        }
                        _ = shutdown_rx.changed() => {
                            let reason = self
                                .inner
                                .lock_state()
                                .closed
                                .clone()
                                .unwrap_or_else(|| WireError::ConnectionClosed("closed".into()));
                            return Err(reason);
                        }
                    }
                }

                // Phase 2: Reserve outbound `data_tx` channel capacity BEFORE mutating
                // `send_window_available`, `next_send_seq`, or `pending_data_in_queue`.
                let cancel_notified = self.cancel_notify.notified();
                tokio::pin!(cancel_notified);
                cancel_notified.as_mut().enable();
                {
                    let st = self.inner.lock_state();
                    if let Some(ref reason) = st.closed {
                        return Err(reason.clone());
                    }
                    let Some(stream) = st.inbound_streams.get(&self.request_id) else {
                        return Err(WireError::ConnectionClosed("inbound stream ended".into()));
                    };
                    if stream.cancelled {
                        return Err(WireError::ConnectionClosed("invocation cancelled".into()));
                    }
                }

                let permit = tokio::select! {
                    biased;
                    () = &mut cancel_notified => {
                        return Err(WireError::ConnectionClosed("invocation cancelled".into()));
                    }
                    _ = shutdown_rx.changed() => {
                        let reason = self
                            .inner
                            .lock_state()
                            .closed
                            .clone()
                            .unwrap_or_else(|| WireError::ConnectionClosed("closed".into()));
                        return Err(reason);
                    }
                    res = self.inner.data_tx.reserve() => {
                        res.map_err(|_| {
                            self.inner
                                .lock_state()
                                .closed
                                .clone()
                                .unwrap_or_else(|| WireError::ConnectionClosed("writer closed".into()))
                        })?
                    }
                };

                // Phase 3: Atomically re-verify credits & liveness, commit stream counters,
                // and enqueue synchronously via `permit.send(env)` (zero `.await` points
                // after state mutation; FIFO queue order matches exact `seq` order).
                let mut st = self.inner.lock_state();
                if let Some(ref reason) = st.closed {
                    return Err(reason.clone());
                }
                let Some(stream) = st.inbound_streams.get_mut(&self.request_id) else {
                    return Err(WireError::ConnectionClosed("inbound stream ended".into()));
                };
                if stream.cancelled {
                    return Err(WireError::ConnectionClosed("invocation cancelled".into()));
                }
                if stream.send_window_available < charge {
                    // Another concurrent sender on the same stream consumed credits while we
                    // awaited `data_tx.reserve()`; release the permit and wait for credits again.
                    drop(st);
                    drop(permit);
                    continue;
                }
                let seq = stream.next_send_seq;
                let next_seq = seq.checked_add(1).ok_or_else(|| {
                    WireError::ProtocolViolation("sequence counter overflow".into())
                })?;
                stream.send_window_available -= charge;
                stream.next_send_seq = next_seq;
                stream.pending_data_in_queue += 1;

                let env = Envelope {
                    connection_epoch: self.inner.connection_epoch.as_u64(),
                    request_id: self.request_id,
                    parent_request_id: 0,
                    stream_id: self.request_id,
                    sequence: seq,
                    body: Some(Body::Data(data)),
                };
                permit.send(env);
                return Ok(());
            }
        })
        .await
        .map_err(|_| {
            self.inner.teardown(&WireError::WriteDeadlineExceeded, false);
            WireError::WriteDeadlineExceeded
        })?
    }

    /// Issue a mid-invocation `HostCall` callback over the priority control channel (Scenario 9).
    pub async fn host_call(
        &self,
        op_kind: WireHostOpKind,
        callback_depth: u32,
        payload: proto::host_call::Payload,
    ) -> Result<proto::HostReply, WireError> {
        if self.inner.role != EndpointRole::Plugin {
            return Err(WireError::ProtocolViolation(
                "only Plugin role may issue HostCall callbacks".into(),
            ));
        }
        if callback_depth == 0 || callback_depth > self.inner.limits.max_callback_depth {
            return Err(WireError::CallbackDepthExceeded {
                depth: callback_depth,
                max_depth: self.inner.limits.max_callback_depth,
            });
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        let cb_req_id = {
            let mut st = self.inner.lock_state();
            if let Some(ref reason) = st.closed {
                return Err(reason.clone());
            }
            if !st.inbound_streams.contains_key(&self.request_id) {
                return Err(WireError::ConnectionClosed(
                    "parent invocation is no longer active".into(),
                ));
            }
            if st.outbound_callbacks.len() >= self.inner.limits.max_concurrent_callbacks {
                return Err(WireError::ConcurrencyLimitExceeded {
                    kind: "outbound_callbacks",
                    max: self.inner.limits.max_concurrent_callbacks,
                });
            }
            let id = EndpointInner::allocate_request_id(&mut st)?;
            st.outbound_callbacks.insert(
                id,
                OutboundCallbackState {
                    parent_request_id: self.request_id,
                    reply_tx: Some(reply_tx),
                },
            );
            id
        };

        let env = Envelope {
            connection_epoch: self.inner.connection_epoch.as_u64(),
            request_id: cb_req_id,
            parent_request_id: self.request_id,
            stream_id: cb_req_id,
            sequence: 0,
            body: Some(Body::HostCall(proto::HostCall {
                op_kind: op_kind as i32,
                callback_depth,
                payload: Some(payload),
            })),
        };

        if let Err(err) = self.inner.enqueue_control_nonblocking(env) {
            let mut st = self.inner.lock_state();
            st.outbound_callbacks.remove(&cb_req_id);
            return Err(err);
        }

        match tokio::time::timeout(self.inner.deadlines.callback_deadline, reply_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => {
                Err(self.inner.lock_state().closed.clone().unwrap_or_else(|| {
                    WireError::ConnectionClosed("callback channel closed".into())
                }))
            }
            Err(_) => {
                let err = WireError::CallbackDeadlineExceeded {
                    request_id: cb_req_id,
                };
                self.inner.fault_and_teardown(cb_req_id, &err);
                Err(err)
            }
        }
    }
}

/// Host-side handle to an incoming mid-invocation `HostCall` callback from a Plugin.
pub struct IncomingHostCall {
    inner: Arc<EndpointInner>,
    request_id: u64,
    parent_request_id: u64,
    call: proto::HostCall,
    replied: bool,
}

impl IncomingHostCall {
    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    pub fn parent_request_id(&self) -> u64 {
        self.parent_request_id
    }

    pub fn call(&self) -> &proto::HostCall {
        &self.call
    }

    /// Returns `true` iff the endpoint is still open and this callback's parent
    /// outbound stream is still active (not completed, dropped, or cancelled).
    pub fn is_parent_active(&self) -> bool {
        let st = self.inner.lock_state();
        st.closed.is_none()
            && st
                .outbound_streams
                .get(&self.parent_request_id)
                .is_some_and(|stream| !stream.cancelled)
    }

    /// Reply to this `HostCall` over the reserved priority control channel.
    pub fn reply(mut self, result: proto::host_reply::Result) -> Result<(), WireError> {
        self.replied = true;
        {
            let mut st = self.inner.lock_state();
            st.inbound_callbacks.remove(&self.request_id);
            if let Some(ref reason) = st.closed {
                return Err(reason.clone());
            }
        }

        let env = Envelope {
            connection_epoch: self.inner.connection_epoch.as_u64(),
            request_id: self.request_id,
            parent_request_id: self.parent_request_id,
            stream_id: self.request_id,
            sequence: 0,
            body: Some(Body::HostReply(proto::HostReply {
                result: Some(result),
            })),
        };
        self.inner.enqueue_control_nonblocking(env)
    }

    /// Convenience helper to reply with a typed `HostCallError`.
    pub fn reply_error(
        self,
        code: WireFaultCode,
        message: impl Into<String>,
    ) -> Result<(), WireError> {
        self.reply(proto::host_reply::Result::Error(proto::HostCallError {
            code: code as i32,
            message: message.into(),
        }))
    }
}

impl Drop for IncomingHostCall {
    fn drop(&mut self) {
        if !self.replied {
            let mut st = self.inner.lock_state();
            st.inbound_callbacks.remove(&self.request_id);
        }
    }
}

// ============================================================================
// Dedicated Priority-Aware Writer Task
// ============================================================================

async fn run_writer_task<W>(
    inner: Arc<EndpointInner>,
    mut writer: W,
    mut control_rx: mpsc::Receiver<Envelope>,
    mut data_rx: mpsc::Receiver<Envelope>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    W: AsyncWrite + Unpin + Send + 'static,
{
    loop {
        let (frame, is_data_frame) = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                // Best-effort bounded flush of a single terminal Fault if available.
                let fault_opt = {
                    let mut slot = inner.final_fault.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    slot.take()
                };
                if let Some(fault_env) = fault_opt {
                    let bounded = inner.deadlines.write_deadline.min(Duration::from_millis(100));
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort fault flush; the endpoint is already torn down"
                    )]
                    let _ = tokio::time::timeout(
                        bounded,
                        write_frame(&mut writer, &fault_env, inner.effective_max_frame_bytes),
                    )
                    .await;
                }
                break;
            }
            maybe_ctrl = control_rx.recv() => {
                match maybe_ctrl {
                    Some(env) => (env, false),
                    None => break,
                }
            }
            maybe_data = data_rx.recv() => {
                match maybe_data {
                    Some(env) => (env, true),
                    None => break,
                }
            }
        };

        let req_id = frame.request_id;
        if is_data_frame {
            let still_active = {
                let st = inner.lock_state();
                st.inbound_streams.contains_key(&req_id)
            };
            if !still_active {
                // Stream was already terminated via priority `fail()` on `control_rx`;
                // never transmit trailing queued `Data` frames after stream termination.
                continue;
            }
        }
        let write_res = tokio::time::timeout(
            inner.deadlines.write_deadline,
            write_frame(&mut writer, &frame, inner.effective_max_frame_bytes),
        )
        .await;

        if is_data_frame {
            let mut st = inner.lock_state();
            if let Some(stream) = st.inbound_streams.get_mut(&req_id) {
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

// ============================================================================
// Dedicated Nonblocking Reader & Demultiplexer Task
// ============================================================================

async fn run_reader_task<R>(
    inner: Arc<EndpointInner>,
    mut reader: R,
    incoming_inv_tx: mpsc::Sender<InboundInvocation>,
    incoming_cb_tx: mpsc::Sender<IncomingHostCall>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    R: AsyncRead + Unpin + Send + 'static,
{
    loop {
        let frame_res = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            res = read_frame(&mut reader, inner.effective_max_frame_bytes) => res,
        };

        let (env, _frame_bytes) = match frame_res {
            Ok(Some(pair)) => pair,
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
        };

        // Enforce connection_epoch on EVERY frame!
        if env.connection_epoch != inner.connection_epoch.as_u64() {
            inner.fault_and_teardown(
                env.request_id,
                &WireError::EpochMismatch {
                    expected: inner.connection_epoch.as_u64(),
                    got: env.connection_epoch,
                },
            );
            break;
        }

        let Some(body) = env.body else {
            inner.fault_and_teardown(env.request_id, &WireError::MissingBody);
            break;
        };

        let keep_running = dispatch_frame(
            &inner,
            env.request_id,
            env.parent_request_id,
            env.sequence,
            body,
            &incoming_inv_tx,
            &incoming_cb_tx,
        );
        if !keep_running {
            break;
        }
    }
}

/// Strictly synchronous, nonblocking frame demultiplexer (NEVER `.await`s!).
fn dispatch_frame(
    inner: &Arc<EndpointInner>,
    request_id: u64,
    parent_request_id: u64,
    sequence: u64,
    body: Body,
    incoming_inv_tx: &mpsc::Sender<InboundInvocation>,
    incoming_cb_tx: &mpsc::Sender<IncomingHostCall>,
) -> bool {
    match body {
        Body::Hello(_) => {
            inner.fault_and_teardown(
                request_id,
                &WireError::ProtocolViolation("unexpected duplicate Hello after handshake".into()),
            );
            false
        }

        Body::Open(open) => {
            if inner.role != EndpointRole::Plugin {
                inner.fault_and_teardown(
                    request_id,
                    &WireError::UnauthorizedRequestId {
                        request_id,
                        reason: "Host does not accept inbound Open invocations".into(),
                    },
                );
                return false;
            }
            if !inner.role.peer_owns_request_id(request_id) {
                inner.fault_and_teardown(
                    request_id,
                    &WireError::UnauthorizedRequestId {
                        request_id,
                        reason: "Open request_id does not belong to Host parity partition".into(),
                    },
                );
                return false;
            }
            if sequence != 0 {
                inner.fault_and_teardown(
                    request_id,
                    &WireError::ProtocolViolation("Open frame must have sequence = 0".into()),
                );
                return false;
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
                    return false;
                }
                if st.inbound_streams.contains_key(&request_id) {
                    drop(st);
                    inner.fault_and_teardown(
                        request_id,
                        &WireError::ProtocolViolation(format!(
                            "duplicate Open for request {request_id}"
                        )),
                    );
                    return false;
                }
                if st.inbound_streams.len() >= inner.limits.max_concurrent_invocations {
                    drop(st);
                    inner.fault_and_teardown(
                        request_id,
                        &WireError::ConcurrencyLimitExceeded {
                            kind: "inbound_invocations",
                            max: inner.limits.max_concurrent_invocations,
                        },
                    );
                    return false;
                }
                st.inbound_streams.insert(
                    request_id,
                    InboundStreamState {
                        next_send_seq: 0,
                        send_window_available: initial_window,
                        pending_data_in_queue: 0,
                        window_notify: Arc::clone(&window_notify),
                        data_drained_notify: Arc::clone(&data_drained_notify),
                        cancel_notify: Arc::clone(&cancel_notify),
                        cancelled: false,
                    },
                );
            }

            let inv = InboundInvocation {
                inner: Arc::clone(inner),
                request_id,
                open,
                cancel_notify,
                window_notify,
                data_drained_notify,
            };

            // Nonblocking dispatch — NEVER await!
            match incoming_inv_tx.try_send(inv) {
                Ok(()) => true,
                Err(rejected) => {
                    inner.fault_and_teardown(
                        request_id,
                        &WireError::Overload("incoming invocation queue full or closed".into()),
                    );
                    // Dropped only after teardown removed the stream, so that the drop does not
                    // send a second terminal frame for it.
                    drop(rejected);
                    false
                }
            }
        }

        Body::Data(data) => {
            if !inner.role.owns_request_id(request_id) {
                inner.fault_and_teardown(
                    request_id,
                    &WireError::UnauthorizedRequestId {
                        request_id,
                        reason: "Data frame references request_id not owned by this endpoint"
                            .into(),
                    },
                );
                return false;
            }
            let charge = data_charge_bytes(&data);
            let tx_clone = {
                let mut st = inner.lock_state();
                if st.closed.is_some() {
                    return false;
                }
                let max_outstanding = inner.limits.max_outstanding_bytes;
                let current_outstanding = st.total_outstanding_bytes;

                let Some(stream) = st.outbound_streams.get_mut(&request_id) else {
                    if let Some(abandoned) = st.abandoned_outbound_streams.get_mut(&request_id) {
                        if sequence != abandoned.next_expected_seq {
                            let expected = abandoned.next_expected_seq;
                            drop(st);
                            inner.fault_and_teardown(
                                request_id,
                                &WireError::ProtocolViolation(format!(
                                    "out-of-order Data sequence on abandoned request {request_id}: expected {expected}, got {sequence}"
                                )),
                            );
                            return false;
                        }
                        if charge > abandoned.recv_window_remaining {
                            let window_remaining = abandoned.recv_window_remaining;
                            drop(st);
                            inner.fault_and_teardown(
                                request_id,
                                &WireError::FlowControlViolation {
                                    request_id,
                                    charged: charge,
                                    window_remaining,
                                    outstanding: current_outstanding,
                                    max_outstanding,
                                },
                            );
                            return false;
                        }
                        abandoned.next_expected_seq = sequence + 1;
                        abandoned.recv_window_remaining -= charge;
                        // Discard in-flight Data for dropped handle cleanly without buffering.
                        return true;
                    }
                    drop(st);
                    inner.fault_and_teardown(
                        request_id,
                        &WireError::ProtocolViolation(format!(
                            "Data received for unknown or already-terminated request {request_id}"
                        )),
                    );
                    return false;
                };

                if sequence != stream.next_expected_seq {
                    let expected = stream.next_expected_seq;
                    drop(st);
                    inner.fault_and_teardown(
                        request_id,
                        &WireError::ProtocolViolation(format!(
                            "out-of-order Data sequence on request {request_id}: expected {expected}, got {sequence}"
                        )),
                    );
                    return false;
                }

                // Deterministic byte-based flow-control & global outstanding memory check (Scenario 8)!
                if charge > stream.recv_window_remaining
                    || current_outstanding.saturating_add(charge) > max_outstanding
                {
                    let window_remaining = stream.recv_window_remaining;
                    drop(st);
                    inner.fault_and_teardown(
                        request_id,
                        &WireError::FlowControlViolation {
                            request_id,
                            charged: charge,
                            window_remaining,
                            outstanding: current_outstanding,
                            max_outstanding,
                        },
                    );
                    return false;
                }

                stream.next_expected_seq = sequence + 1;
                stream.recv_window_remaining -= charge;
                let tx = stream.data_tx.clone();
                st.total_outstanding_bytes = current_outstanding + charge;
                if st.total_outstanding_bytes > st.peak_outstanding_bytes {
                    st.peak_outstanding_bytes = st.total_outstanding_bytes;
                }
                tx
            };

            if let Some(tx) = tx_clone {
                match tx.try_send((data, charge)) {
                    Ok(()) => true,
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        inner.fault_and_teardown(
                            request_id,
                            &WireError::Overload(format!(
                                "per-stream receive queue overflow on request {request_id}"
                            )),
                        );
                        false
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        // Consumer dropped handle early; release accounting cleanly.
                        inner.release_received_bytes(request_id, charge, false);
                        true
                    }
                }
            } else {
                true
            }
        }

        Body::WindowUpdate(wu) => {
            let mut st = inner.lock_state();
            if let Some(stream) = st.inbound_streams.get_mut(&request_id) {
                stream.send_window_available = stream
                    .send_window_available
                    .saturating_add(wu.credit_bytes as usize);
                stream.window_notify.notify_waiters();
            }
            true
        }

        Body::Finish(finish) => {
            if !inner.role.owns_request_id(request_id) {
                inner.fault_and_teardown(
                    request_id,
                    &WireError::UnauthorizedRequestId {
                        request_id,
                        reason: "Finish references request_id not owned by this endpoint".into(),
                    },
                );
                return false;
            }
            let stream_opt = {
                let mut st = inner.lock_state();
                if st.closed.is_some() {
                    return false;
                }
                let Some(stream) = st.outbound_streams.get(&request_id) else {
                    if let Some(abandoned) = st.abandoned_outbound_streams.get(&request_id) {
                        if sequence != abandoned.next_expected_seq {
                            let expected = abandoned.next_expected_seq;
                            drop(st);
                            inner.fault_and_teardown(
                                request_id,
                                &WireError::ProtocolViolation(format!(
                                    "out-of-order Finish sequence on abandoned request {request_id}: expected {expected}, got {sequence}"
                                )),
                            );
                            return false;
                        }
                        // Peer completed the abandoned stream cleanly; remove tracking so any
                        // duplicate terminal frame is still rejected as ProtocolViolation.
                        st.abandoned_outbound_streams.remove(&request_id);
                        return true;
                    }
                    drop(st);
                    inner.fault_and_teardown(
                        request_id,
                        &WireError::ProtocolViolation(format!(
                            "Finish received for unknown or already-terminated request {request_id}"
                        )),
                    );
                    return false;
                };
                if sequence != stream.next_expected_seq {
                    let expected = stream.next_expected_seq;
                    drop(st);
                    inner.fault_and_teardown(
                        request_id,
                        &WireError::ProtocolViolation(format!(
                            "out-of-order Finish sequence on request {request_id}: expected {expected}, got {sequence}"
                        )),
                    );
                    return false;
                }
                // Remove stream so a second Finish/Fault can NEVER be accepted!
                st.outbound_streams.remove(&request_id)
            };

            if let Some(mut stream) = stream_opt {
                drop(stream.data_tx.take());
                if let Some(tx) = stream.terminal_tx.take() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the send fails only when the invocation handle was dropped"
                    )]
                    let _ = tx.send(Ok(finish));
                }
                resolve_cancel_result(
                    &stream.cancel_result_tx,
                    Ok(CancelOutcome::StreamAlreadyTerminated),
                );
                stream.done_notify.notify_waiters();
            }
            true
        }

        Body::Cancel(_) => {
            let notify_opt = {
                let mut st = inner.lock_state();
                if let Some(stream) = st.inbound_streams.get_mut(&request_id) {
                    stream.cancelled = true;
                    Some(Arc::clone(&stream.cancel_notify))
                } else {
                    None
                }
            };
            if let Some(notify) = notify_opt {
                notify.notify_waiters();
            }
            true
        }

        Body::CancelAck(ack) => {
            let tx_opt = {
                let st = inner.lock_state();
                st.outbound_streams
                    .get(&request_id)
                    .map(|stream| Arc::clone(&stream.cancel_result_tx))
            };
            if let Some(tx) = tx_opt {
                let proof = WireNonExecutionProof::try_from(ack.non_execution_proof)
                    .unwrap_or(WireNonExecutionProof::None);
                resolve_cancel_result(
                    &tx,
                    Ok(CancelOutcome::Acknowledged {
                        non_execution_proof: proof,
                        detail: ack.detail,
                    }),
                );
            }
            true
        }

        Body::HostCall(hc) => {
            if inner.role != EndpointRole::Host {
                inner.fault_and_teardown(
                    request_id,
                    &WireError::UnauthorizedRequestId {
                        request_id,
                        reason: "Plugin does not accept inbound HostCall frames".into(),
                    },
                );
                return false;
            }
            if !inner.role.peer_owns_request_id(request_id) {
                inner.fault_and_teardown(
                    request_id,
                    &WireError::UnauthorizedRequestId {
                        request_id,
                        reason: "HostCall request_id must belong to Plugin parity partition".into(),
                    },
                );
                return false;
            }
            if hc.callback_depth == 0 || hc.callback_depth > inner.limits.max_callback_depth {
                inner.fault_and_teardown(
                    request_id,
                    &WireError::CallbackDepthExceeded {
                        depth: hc.callback_depth,
                        max_depth: inner.limits.max_callback_depth,
                    },
                );
                return false;
            }

            let abandoned_parent = {
                let mut st = inner.lock_state();
                if st.closed.is_some() {
                    return false;
                }
                if st.inbound_callbacks.contains_key(&request_id) {
                    drop(st);
                    inner.fault_and_teardown(
                        request_id,
                        &WireError::ProtocolViolation(format!(
                            "duplicate HostCall request_id {request_id}"
                        )),
                    );
                    return false;
                }
                if st.outbound_streams.contains_key(&parent_request_id) {
                    if st.inbound_callbacks.len() >= inner.limits.max_concurrent_callbacks {
                        drop(st);
                        inner.fault_and_teardown(
                            request_id,
                            &WireError::ConcurrencyLimitExceeded {
                                kind: "inbound_callbacks",
                                max: inner.limits.max_concurrent_callbacks,
                            },
                        );
                        return false;
                    }
                    st.inbound_callbacks
                        .insert(request_id, InboundCallbackState { parent_request_id });
                    false
                } else if st
                    .abandoned_outbound_streams
                    .contains_key(&parent_request_id)
                {
                    true
                } else {
                    drop(st);
                    inner.fault_and_teardown(
                        request_id,
                        &WireError::UnauthorizedRequestId {
                            request_id,
                            reason: format!(
                                "HostCall parent_request_id {parent_request_id} is not an active invocation"
                            ),
                        },
                    );
                    return false;
                }
            };

            if abandoned_parent {
                // Parent stream handle was dropped locally before this in-flight HostCall arrived:
                // fail closed immediately without touching HostCapProxy or tearing down sibling streams.
                let reply_env = Envelope {
                    connection_epoch: inner.connection_epoch.as_u64(),
                    request_id,
                    parent_request_id,
                    stream_id: request_id,
                    sequence: 0,
                    body: Some(Body::HostReply(proto::HostReply {
                        result: Some(proto::host_reply::Result::Error(proto::HostCallError {
                            code: WireFaultCode::CapabilityDenied as i32,
                            message: "parent invocation cancelled".into(),
                        })),
                    })),
                };
                return inner.enqueue_control_nonblocking(reply_env).is_ok();
            }

            let incoming = IncomingHostCall {
                inner: Arc::clone(inner),
                request_id,
                parent_request_id,
                call: hc,
                replied: false,
            };

            // Nonblocking dispatch — NEVER await callback execution in reader!
            if let Ok(()) = incoming_cb_tx.try_send(incoming) {
                true
            } else {
                inner.fault_and_teardown(
                    request_id,
                    &WireError::Overload("incoming HostCall queue full or closed".into()),
                );
                false
            }
        }

        Body::HostReply(reply) => {
            if !inner.role.owns_request_id(request_id) {
                inner.fault_and_teardown(
                    request_id,
                    &WireError::UnauthorizedRequestId {
                        request_id,
                        reason: "HostReply references request_id not owned by this endpoint".into(),
                    },
                );
                return false;
            }
            let cb_opt = {
                let mut st = inner.lock_state();
                st.outbound_callbacks.remove(&request_id)
            };
            if let Some(mut cb) = cb_opt {
                if let Some(tx) = cb.reply_tx.take() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the send fails only when the callback caller stopped waiting"
                    )]
                    let _ = tx.send(Ok(reply));
                }
            } else {
                inner.fault_and_teardown(
                    request_id,
                    &WireError::ProtocolViolation(format!(
                        "HostReply received for unknown callback request {request_id}"
                    )),
                );
                return false;
            }
            true
        }

        Body::Fault(fault) => {
            let code = WireFaultCode::try_from(fault.code).unwrap_or(WireFaultCode::InternalError);
            let err = WireError::RemoteFault {
                code,
                message: fault.message,
            };
            if fault.fatal || request_id == 0 {
                inner.teardown(&err, false);
                return false;
            }

            // Stream-scoped non-fatal Fault: terminate that single stream once.
            let (stream_opt, was_abandoned) = {
                let mut st = inner.lock_state();
                match st.outbound_streams.remove(&request_id) {
                    Some(stream) => (Some(stream), false),
                    None => (
                        None,
                        st.abandoned_outbound_streams.remove(&request_id).is_some(),
                    ),
                }
            };
            if let Some(mut stream) = stream_opt {
                drop(stream.data_tx.take());
                if let Some(tx) = stream.terminal_tx.take() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the send fails only when the invocation handle was dropped"
                    )]
                    let _ = tx.send(Err(err));
                }
                resolve_cancel_result(
                    &stream.cancel_result_tx,
                    Ok(CancelOutcome::StreamAlreadyTerminated),
                );
                stream.done_notify.notify_waiters();
            } else if was_abandoned {
                // Peer acknowledged cancellation / failed the already-dropped stream cleanly.
                return true;
            } else {
                inner.fault_and_teardown(
                    request_id,
                    &WireError::ProtocolViolation(format!(
                        "stream Fault received for unknown or already-terminated request {request_id}"
                    )),
                );
                return false;
            }
            true
        }
    }
}
