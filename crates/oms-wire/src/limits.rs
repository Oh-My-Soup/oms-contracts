//! Resource limits, flow-control budgets, R17 bounded deadlines, and endpoint roles.

use std::time::Duration;

/// Bounded memory, framing, concurrency, and queue limits enforced by `RpcEndpoint`
/// (RFC-0001 §4.2, R17, B5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireLimits {
    /// Hard upper bound on any single Protobuf frame length (checked BEFORE allocation).
    pub max_frame_bytes: u32,
    /// Initial per-stream byte flow-control window offered to peer on `Open`.
    pub initial_stream_window_bytes: u32,
    /// Total buffered unread `Data` bytes allowed across ALL open streams on a connection.
    /// Each call reserves its window from it, so it should be at least
    /// `initial_stream_window_bytes` times `max_concurrent_invocations`. A call that finds too
    /// little left fails with `WireError::Overload` before it is sent.
    pub max_outstanding_bytes: usize,
    /// Maximum concurrent active invocations (`Open` streams) per connection. The lower value
    /// of both sides applies.
    pub max_concurrent_invocations: usize,
    /// Maximum concurrent in-flight `HostCall` callbacks per connection. The lower value of both
    /// sides applies.
    pub max_concurrent_callbacks: usize,
    /// Maximum allowed callback recursion depth (`>= 1`).
    pub max_callback_depth: u32,
    /// Reserved outbound queue capacity for control frames (`Cancel`, `CancelAck`,
    /// `WindowUpdate`, `Finish`, `HostReply`, `HostCall`, `Open`, `Fault`). Raised to what the
    /// concurrency limits need if it is lower.
    pub control_queue_capacity: usize,
    /// Separate bounded outbound queue capacity for lower-priority `Data` frames.
    pub data_queue_capacity: usize,
    /// Most `Data` frames of one stream that can wait for the consumer. The host turns it into
    /// a minimum charge per frame, so the credits run out before the queue is full.
    pub stream_rx_queue_capacity: usize,
}

impl Default for WireLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: 1024 * 1024,            // 1 MiB
            initial_stream_window_bytes: 256 * 1024, // 256 KiB
            max_outstanding_bytes: 8 * 1024 * 1024,  // 8 MiB, the windows of 32 calls
            max_concurrent_invocations: 32,
            max_concurrent_callbacks: 16,
            max_callback_depth: 4,
            control_queue_capacity: 128,
            data_queue_capacity: 64,
            stream_rx_queue_capacity: 64,
        }
    }
}

/// Bounded deadlines handling silent/stalled peers without peer cooperation (RFC-0001 §4.2, R17).
///
/// Any deadline expiration triggers immediate local teardown and synthesizes
/// **exactly one** local terminal outcome for every open stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireDeadlines {
    /// Maximum duration to complete initial `Hello` handshake.
    pub handshake_deadline: Duration,
    /// Maximum duration for any single frame write to complete before declaring peer stalled.
    pub write_deadline: Duration,
    /// Maximum end-to-end duration for an invocation (`Open` -> `Finish`).
    pub invocation_deadline: Duration,
    /// Maximum duration for a `HostCall` -> `HostReply` roundtrip. Both sides enforce it.
    pub callback_deadline: Duration,
    /// Maximum duration until the stream ends after `Cancel` was sent, with or without a
    /// `CancelAck` in between.
    pub cancel_deadline: Duration,
}

impl Default for WireDeadlines {
    fn default() -> Self {
        Self {
            handshake_deadline: Duration::from_secs(5),
            write_deadline: Duration::from_secs(5),
            invocation_deadline: Duration::from_secs(60),
            callback_deadline: Duration::from_secs(15),
            cancel_deadline: Duration::from_secs(5),
        }
    }
}

/// Endpoint role partitioning `request_id` ownership so host and plugin never collide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndpointRole {
    /// Host runtime: owns odd `request_id`s (`1, 3, 5, ...`) for `Open` invocations;
    /// accepts even `request_id`s (`2, 4, 6, ...`) for `HostCall` callbacks.
    Host,
    /// Plugin process: owns even `request_id`s (`2, 4, 6, ...`) for `HostCall` callbacks;
    /// accepts odd `request_id`s (`1, 3, 5, ...`) for `Open` invocations.
    Plugin,
}

impl EndpointRole {
    /// First `request_id` allocated by this role.
    pub const fn initial_request_id(self) -> u64 {
        match self {
            Self::Host => 1,
            Self::Plugin => 2,
        }
    }

    /// Returns `true` iff `request_id` is non-zero and belongs to this role's partition.
    pub const fn owns_request_id(self, request_id: u64) -> bool {
        if request_id == 0 {
            return false;
        }
        match self {
            Self::Host => request_id % 2 == 1,
            Self::Plugin => request_id.is_multiple_of(2),
        }
    }

    /// Returns `true` iff `request_id` is non-zero and belongs to the remote peer's partition.
    pub const fn peer_owns_request_id(self, request_id: u64) -> bool {
        request_id != 0 && !self.owns_request_id(request_id)
    }
}
