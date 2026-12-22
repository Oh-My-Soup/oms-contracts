//! Deadlock-free, flow-controlled, deadline-bounded multiplexed RPC endpoint
//! (RFC-0001 §4.2, R17, B5, Scenarios 8 & 9).
//!
//! # Concurrency Architecture
//! - **Dedicated Reader Task** (`reader`): reads length-prefixed Protobuf frames and dispatches
//!   into bounded queues via `try_send`. NEVER awaits an invocation or callback handler!
//! - **Dedicated Writer Task** (`writer`): drains a **priority-aware** pair of bounded channels
//!   (`control_rx` has strict priority over `data_rx`) so `Cancel`, `CancelAck`,
//!   `WindowUpdate`, `Finish`, `HostCall`, `HostReply`, and `Fault` can never be
//!   starved behind flooded `Data` frames. Every write is bounded by `write_deadline`.
//! - **Flow control** (`flow_control`): byte credits bound the received `Data` of all streams
//!   together, and queue sizes follow from the credits, so a peer within its credits is never
//!   refused.
//! - **No Lock Across `.await`** (`state`): All mutable connection state lives inside a
//!   `std::sync::Mutex<EndpointState>` locked only for O(1) state transitions.
//! - **Idempotent Local Teardown (R17)**: Any protocol fault, flow-control violation,
//!   epoch mismatch, or deadline expiration (`deadlines`) triggers immediate local teardown and
//!   synthesizes **exactly one** local terminal outcome for every open stream without
//!   requiring peer cooperation or `Fault` delivery.
//!
//! A frame that cannot be sent, for example because it is too large, is found before it is
//! queued and fails only the call that it belongs to.

mod deadlines;
mod flow_control;
mod handshake;
mod host_call;
mod inbound;
mod invocation;
mod reader;
mod state;
mod writer;

use std::{
    future::Future,
    sync::{Arc, Mutex, PoisonError},
};

use oms_contracts::ConnectionEpoch;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, watch},
    task::JoinHandle,
};

pub use self::{
    handshake::negotiate_wire_version,
    host_call::IncomingHostCall,
    inbound::{InboundInvocation, InboundInvocationContext},
    invocation::{CancelOutcome, InvocationCancelHandle, InvocationEvent, InvocationHandle},
};
use self::{
    handshake::{Negotiated, exchange_hello},
    reader::{IncomingQueues, run_reader_task},
    state::{EndpointInner, EndpointState},
    writer::run_writer_task,
};
use crate::{
    error::WireError,
    limits::{EndpointRole, WireDeadlines, WireLimits},
    proto::HandshakeInfo,
};

/// Deadlock-free multiplexed RPC endpoint supporting concurrent invocations,
/// mid-invocation `HostCall` callbacks, byte-based flow control, and R17 deadlines.
pub struct RpcEndpoint {
    inner: Arc<EndpointInner>,
    incoming_invocations_rx: Mutex<Option<mpsc::Receiver<InboundInvocation>>>,
    incoming_callbacks_rx: Mutex<Option<mpsc::Receiver<IncomingHostCall>>>,
    reader_task: JoinHandle<()>,
    writer_task: JoinHandle<()>,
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
    ///
    /// With `ConnectionEpoch::initial()` the endpoint adopts the epoch of the host's `Hello`.
    /// Any other value must match it.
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
        let Negotiated {
            connection_epoch,
            peer_info,
            wire_version,
            max_frame_bytes,
            limits,
        } = exchange_hello(
            role,
            &mut reader,
            &mut writer,
            connection_epoch,
            local_info,
            limits,
            deadlines.handshake_deadline,
        )
        .await?;

        // Each invocation has at most one `Open` or terminal frame, one `Cancel` or `CancelAck`,
        // and one `WindowUpdate` in the queue, and each callback one `HostCall` or `HostReply`.
        let control_capacity = limits
            .max_concurrent_invocations
            .saturating_mul(3)
            .saturating_add(limits.max_concurrent_callbacks)
            .max(limits.control_queue_capacity)
            .max(1);
        let (control_tx, control_rx) = mpsc::channel(control_capacity);
        let (data_tx, data_rx) = mpsc::channel(limits.data_queue_capacity.max(1));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (invocations_tx, invocations_rx) =
            mpsc::channel(limits.max_concurrent_invocations.max(1));
        let (callbacks_tx, callbacks_rx) = mpsc::channel(limits.max_concurrent_callbacks.max(1));

        let inner = Arc::new(EndpointInner {
            role,
            connection_epoch,
            max_frame_bytes,
            wire_version,
            limits,
            deadlines,
            peer_info,
            state: Mutex::new(EndpointState::new(role)),
            control_tx,
            data_tx,
            shutdown_tx,
            final_fault: Mutex::new(None),
        });

        let writer_task = tokio::spawn(run_writer_task(
            Arc::clone(&inner),
            writer,
            control_rx,
            data_rx,
            shutdown_rx.clone(),
        ));
        let reader_task = tokio::spawn(run_reader_task(
            Arc::clone(&inner),
            reader,
            IncomingQueues {
                invocations: invocations_tx,
                callbacks: callbacks_tx,
            },
            shutdown_rx,
        ));

        Ok(Self {
            inner,
            incoming_invocations_rx: Mutex::new(Some(invocations_rx)),
            incoming_callbacks_rx: Mutex::new(Some(callbacks_rx)),
            reader_task,
            writer_task,
        })
    }

    /// Take the bounded receiver for incoming peer `Open` invocations (plugin side).
    pub fn take_incoming_invocations(&self) -> Option<mpsc::Receiver<InboundInvocation>> {
        self.incoming_invocations_rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Take the bounded receiver for incoming peer `HostCall` callbacks (host side).
    pub fn take_incoming_callbacks(&self) -> Option<mpsc::Receiver<IncomingHostCall>> {
        self.incoming_callbacks_rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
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

    /// Wire protocol version that both sides use on this connection.
    pub fn wire_version(&self) -> u32 {
        self.inner.wire_version
    }

    /// Active wire limits. The concurrency limits are the lower ones of both sides.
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
        self.inner.close_reason()
    }

    /// Resolves with the close reason once the endpoint is torn down, at once if it already is.
    ///
    /// Cancel safe. The future does not borrow the endpoint, so a supervisor task can own it and
    /// stop the peer process.
    pub fn closed(&self) -> impl Future<Output = WireError> + Send + 'static {
        self.inner.closed()
    }

    /// Initiate a clean local shutdown (synthesizing terminal outcomes for any open streams).
    pub fn shutdown(&self) {
        self.inner
            .teardown(&WireError::ConnectionClosed("local shutdown".into()), false);
    }
}

impl Drop for RpcEndpoint {
    fn drop(&mut self) {
        self.inner.teardown(
            &WireError::ConnectionClosed("endpoint dropped".into()),
            false,
        );
        self.reader_task.abort();
        self.writer_task.abort();
    }
}
