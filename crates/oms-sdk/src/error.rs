//! Error definitions for `oms-sdk`.

use std::time::Duration;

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

    /// Operation exceeded its execution timeout or deadline.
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

    /// Provider rejected an HTTP request with structured status, retryability, optional retry
    /// delay, and context-overflow classification so runtimes do not scrape error strings
    /// (`CS-85`).
    #[error("provider rejected request (HTTP {status}): {message}")]
    ProviderRejected {
        /// Upstream HTTP status code (e.g. `400`, `401`, `429`, `503`).
        status: u16,
        /// Whether the provider classified this rejection as retryable (for example via
        /// `classify_http_response`).
        retryable: bool,
        /// Optional server-supplied retry delay (`Retry-After` / `retry-after-ms`).
        retry_after: Option<Duration>,
        /// Whether the provider classified this rejection as a context-window overflow.
        context_overflow: bool,
        /// Sanitized human-readable diagnostic message.
        message: String,
    },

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
            Self::ProviderRejected { status, .. } => match *status {
                400 | 422 => WireFaultCode::InvalidArgument,
                401 | 403 => WireFaultCode::CapabilityDenied,
                404 => WireFaultCode::NotFound,
                408 | 504 => WireFaultCode::DeadlineExceeded,
                _ => WireFaultCode::InternalError,
            },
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_rejected_maps_http_status_to_wire_fault_code() {
        let rate_limited = SdkError::ProviderRejected {
            status: 429,
            retryable: true,
            retry_after: Some(Duration::from_secs(12)),
            context_overflow: false,
            message: "rate limited".to_owned(),
        };
        assert_eq!(
            rate_limited.to_string(),
            "provider rejected request (HTTP 429): rate limited"
        );
        assert_eq!(
            rate_limited.to_wire_fault_code(),
            WireFaultCode::InternalError
        );

        let bad_auth = SdkError::ProviderRejected {
            status: 401,
            retryable: false,
            retry_after: None,
            context_overflow: false,
            message: "invalid key".to_owned(),
        };
        assert_eq!(
            bad_auth.to_wire_fault_code(),
            WireFaultCode::CapabilityDenied
        );

        let bad_request = SdkError::ProviderRejected {
            status: 400,
            retryable: false,
            retry_after: None,
            context_overflow: true,
            message: "context length exceeded".to_owned(),
        };
        assert_eq!(
            bad_request.to_wire_fault_code(),
            WireFaultCode::InvalidArgument
        );

        let gateway_timeout = SdkError::ProviderRejected {
            status: 504,
            retryable: true,
            retry_after: None,
            context_overflow: false,
            message: "gateway timeout".to_owned(),
        };
        assert_eq!(
            gateway_timeout.to_wire_fault_code(),
            WireFaultCode::DeadlineExceeded
        );
    }
}
