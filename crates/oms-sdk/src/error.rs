//! Error definitions for `oms-sdk`.

use oms_contracts::ContractError;
use oms_wire::{WireError, proto::WireFaultCode};
use thiserror::Error;

/// Unified error type returned by `oms-sdk` slot traits and RPC adapters.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SdkError {
    /// Request denied by host capability broker, policy, or OS confinement.
    #[error("capability denied: {0}")]
    CapabilityDenied(String),

    /// Fencing epoch (`lease_epoch`, `policy_epoch`, or `capability_epoch`) was stale.
    #[error("stale epoch rejected: {0}")]
    StaleEpoch(String),

    /// Requested tool, resource, session, or blob was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Caller supplied malformed or invalid arguments.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Operation was cancelled before completion.
    #[error("cancelled: {0}")]
    Cancelled(String),

    /// Operation exceeded its execution timeout or deadline (`M19`).
    #[error("timed out: {0}")]
    TimedOut(String),

    /// Storage optimistic concurrency CAS mismatch (`observed_rev != expected_rev`).
    #[error("storage fence conflict: {0}")]
    FenceConflict(String),

    /// Underlying Protobuf RPC wire error.
    #[error("wire error: {0}")]
    Wire(#[from] WireError),

    /// The connection to the module or server was torn down after the call was sent, so the
    /// outcome of the call is unknown: it may have taken effect.
    #[error("connection was lost during the call, its outcome is unknown: {0}")]
    ConnectionLost(WireError),

    /// A memory backend refused an exchange, because the user deleted the memory of its scope after
    /// the exchange was made. It must not be offered again.
    #[error("memory was deleted: {0}")]
    MemoryDeleted(String),

    /// Domain contract validation error.
    #[error("contract error: {0}")]
    Contract(#[from] ContractError),

    /// Internal execution or module error.
    #[error("internal error: {0}")]
    Internal(String),
}

impl SdkError {
    /// [`Self::ConnectionLost`] for a transport that has no wire endpoint, such as HTTP.
    pub fn connection_lost(reason: impl Into<String>) -> Self {
        Self::ConnectionLost(WireError::ConnectionClosed(reason.into()))
    }

    /// Map an [`SdkError`] into a wire [`WireFaultCode`] for `HostReply` or stream `Fault`.
    pub fn to_wire_fault_code(&self) -> WireFaultCode {
        match self {
            Self::CapabilityDenied(_) | Self::StaleEpoch(_) | Self::MemoryDeleted(_) => {
                WireFaultCode::CapabilityDenied
            }
            Self::NotFound(_) => WireFaultCode::NotFound,
            Self::InvalidArgument(_) | Self::Contract(_) => WireFaultCode::InvalidArgument,
            Self::Cancelled(_) => WireFaultCode::Cancelled,
            Self::TimedOut(_) => WireFaultCode::DeadlineExceeded,
            Self::Wire(error) => error.to_fault_code(),
            Self::ConnectionLost(_) => WireFaultCode::OutcomeUnknown,
            Self::FenceConflict(_) | Self::Internal(_) => WireFaultCode::InternalError,
        }
    }

    /// Reconstruct an [`SdkError`] from a remote `HostCallError` or stream `Fault` code + message.
    pub fn from_wire_fault(code: WireFaultCode, message: String) -> Self {
        match code {
            WireFaultCode::CapabilityDenied => Self::CapabilityDenied(message),
            WireFaultCode::NotFound => Self::NotFound(message),
            WireFaultCode::InvalidArgument => Self::InvalidArgument(message),
            WireFaultCode::Cancelled => Self::Cancelled(message),
            WireFaultCode::DeadlineExceeded => Self::TimedOut(message),
            other => Self::Wire(WireError::RemoteFault {
                code: other,
                message,
            }),
        }
    }
}
