//! Typed error definitions for `oms-wire`.

use thiserror::Error;

use crate::proto::WireFaultCode;

/// Errors produced by Protobuf framing, security enum validation, flow control,
/// and the multiplexed `RpcEndpoint`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WireError {
    /// Security-sensitive Protobuf enum decoded as `0` (`UNSPECIFIED`) or an unknown integer value.
    #[error("fail-closed unknown or unspecified security enum in `{field}`: raw value {value}")]
    UnknownSecurityEnum { field: &'static str, value: i32 },

    /// Wire frame length prefix exceeded `max_frame_bytes` (rejected BEFORE buffer allocation).
    #[error(
        "frame length {frame_bytes} exceeds max_frame_bytes {max_frame_bytes} (rejected before allocation)"
    )]
    FrameTooLarge {
        frame_bytes: u32,
        max_frame_bytes: u32,
    },

    /// Zero-length wire frame is invalid.
    #[error("empty zero-length wire frame")]
    EmptyFrame,

    /// Envelope decoded without a populated `body` oneof.
    #[error("envelope is missing required `body` field")]
    MissingBody,

    /// Stream ended mid-frame.
    #[error("unexpected EOF while reading framed message")]
    UnexpectedEof,

    /// Protobuf wire decoding failure.
    #[error("protobuf decode error: {0}")]
    Decode(String),

    /// Transport I/O failure.
    #[error("transport I/O error: {0}")]
    Io(String),

    /// Received frame carried a mismatched or stale `connection_epoch`.
    #[error("connection_epoch mismatch: expected {expected}, got {got}")]
    EpochMismatch { expected: u64, got: u64 },

    /// Peer used a `request_id` outside its endpoint parity ownership or unknown parent.
    #[error("unauthorized request_id {request_id}: {reason}")]
    UnauthorizedRequestId { request_id: u64, reason: String },

    /// Peer violated byte-based flow-control window or `max_outstanding_bytes`.
    #[error(
        "flow-control violation on request {request_id}: charged {charged} bytes, remaining window {window_remaining}, outstanding {outstanding}/{max_outstanding}"
    )]
    FlowControlViolation {
        request_id: u64,
        charged: usize,
        window_remaining: usize,
        outstanding: usize,
        max_outstanding: usize,
    },

    /// Exceeded `max_concurrent_invocations` or `max_concurrent_callbacks`.
    #[error("concurrency limit exceeded for {kind}: max {max}")]
    ConcurrencyLimitExceeded { kind: &'static str, max: usize },

    /// Callback recursion depth exceeded `max_callback_depth` or was zero.
    #[error("callback depth {depth} invalid (allowed 1..={max_depth})")]
    CallbackDepthExceeded { depth: u32, max_depth: u32 },

    /// Reserved outbound control queue experienced backpressure (stalled peer).
    #[error("outbound control queue backpressure (peer not draining)")]
    ControlQueueBackpressure,

    /// Bounded queue or memory limit exceeded.
    #[error("overload: {0}")]
    Overload(String),

    /// Protocol state-machine violation (out-of-order sequence, duplicate terminal frame, bad handshake).
    #[error("protocol violation: {0}")]
    ProtocolViolation(String),

    /// Bounded handshake deadline exceeded (R17).
    #[error("handshake deadline exceeded")]
    HandshakeDeadlineExceeded,

    /// Bounded frame write deadline exceeded — peer stopped reading (R17).
    #[error("write deadline exceeded (stalled peer)")]
    WriteDeadlineExceeded,

    /// Bounded invocation deadline exceeded — peer stopped responding (R17).
    #[error("invocation deadline exceeded for request {request_id}")]
    InvocationDeadlineExceeded { request_id: u64 },

    /// Bounded callback deadline exceeded (R17).
    #[error("callback deadline exceeded for request {request_id}")]
    CallbackDeadlineExceeded { request_id: u64 },

    /// Bounded cancellation deadline exceeded — peer failed to honor cancel (R17).
    #[error("cancel deadline exceeded for request {request_id}")]
    CancelDeadlineExceeded { request_id: u64 },

    /// Remote peer emitted a typed `Fault` frame.
    #[error("remote fault ({code:?}): {message}")]
    RemoteFault {
        code: WireFaultCode,
        message: String,
    },

    /// Endpoint was closed cleanly or peer disconnected.
    #[error("connection closed: {0}")]
    ConnectionClosed(String),

    /// Domain DTO conversion / JSON payload error.
    #[error("payload conversion error: {0}")]
    PayloadConversion(String),
}

impl WireError {
    /// Map a local [`WireError`] to the corresponding [`WireFaultCode`] for best-effort wire reporting.
    pub fn to_fault_code(&self) -> WireFaultCode {
        match self {
            Self::UnknownSecurityEnum { .. } => WireFaultCode::UnknownSecurityEnum,
            Self::FrameTooLarge { .. } => WireFaultCode::FrameTooLarge,
            Self::EpochMismatch { .. } => WireFaultCode::EpochMismatch,
            Self::UnauthorizedRequestId { .. } => WireFaultCode::UnauthorizedRequestId,
            Self::FlowControlViolation { .. } => WireFaultCode::FlowControlViolation,
            Self::ConcurrencyLimitExceeded { .. } => WireFaultCode::ConcurrencyLimitExceeded,
            Self::CallbackDepthExceeded { .. } => WireFaultCode::CallbackDepthExceeded,
            Self::ControlQueueBackpressure | Self::Overload(_) => WireFaultCode::Overload,
            Self::HandshakeDeadlineExceeded
            | Self::WriteDeadlineExceeded
            | Self::InvocationDeadlineExceeded { .. }
            | Self::CallbackDeadlineExceeded { .. }
            | Self::CancelDeadlineExceeded { .. } => WireFaultCode::DeadlineExceeded,
            Self::RemoteFault { code, .. } => *code,
            Self::EmptyFrame
            | Self::MissingBody
            | Self::Decode(_)
            | Self::ProtocolViolation(_)
            | Self::PayloadConversion(_) => WireFaultCode::ProtocolViolation,
            Self::UnexpectedEof | Self::Io(_) | Self::ConnectionClosed(_) => {
                WireFaultCode::InternalError
            }
        }
    }
}
