//! Host HTTP & Credential Broker trait and source-enforced bounded pinned streaming primitives
//! (RFC-0001 §4.3, R19, B5, `CS-34`, `CS-37`).

mod stream;

use std::{collections::BTreeMap, net::SocketAddr};

use async_trait::async_trait;
use oms_contracts::{HttpBrokerRequest, HttpBrokerResponse};
use thiserror::Error;
use tokio::sync::mpsc;

pub use self::stream::{
    PinnedHttpBodyStream, PinnedHttpBodyWriter, PinnedHttpResponseStream, PinnedHttpStreamChunk,
    PinnedHttpStreamFrame,
};
use crate::error::SdkError;

/// Streaming HTTP response returned by [`HttpCredentialBroker::execute_http_stream`].
///
/// Response status and headers are returned immediately once the upstream server responds,
/// while body chunks arrive incrementally over [`Self::chunks`].
#[derive(Debug)]
pub struct HttpBrokerStreamResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub final_url: String,
    pub redirect_count: u8,
    pub chunks: mpsc::Receiver<Result<Vec<u8>, SdkError>>,
}

/// Response status, headers, final URL, and redirect count of a pinned streaming HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedHttpResponseHead {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub final_url: String,
    pub redirect_count: u8,
}

impl PinnedHttpResponseHead {
    /// Resolve the expected HTTP wire body byte length from response status, `Content-Length`
    /// headers, and request framing (`without_body`, e.g. `true` for responses to `HEAD`
    /// requests).
    ///
    /// Inspects every `Content-Length` header case-insensitively, splits comma-joined values
    /// (produced when duplicate headers are coalesced), and trims strictly HTTP OWS (`' '` and
    /// `'\t'`). Behavior is fail-closed per RFC 9110 §8.6/§9.3.2/§15.3.6/§15.4.5 and RFC 9112
    /// §6.3:
    /// - `1xx` (`100..=199`) and `204 No Content`: forbid the `Content-Length` field entirely,
    ///   including a value of `0`, and always carry 0 wire body bytes.
    /// - `205 Reset Content`: carries 0 wire body bytes. An absent or valid zero
    ///   `Content-Length` is accepted; non-zero, malformed, conflicting, or `u128`-overflowing
    ///   values fail closed with [`SdkError::ConnectionLost`].
    /// - `304 Not Modified` or `without_body == true` (such as `HEAD`): carry 0 wire body bytes
    ///   while legitimately carrying representation `Content-Length` metadata (even above
    ///   `max_response_bytes`). Validates syntax (malformed, conflicting, or `u128`-overflowing
    ///   values fail closed with [`SdkError::ConnectionLost`]) and returns `Ok(Some(0))`.
    /// - All other responses (`without_body == false`):
    ///   - Any valid decimal value exceeding `max_response_bytes` (or overflowing `u128`) returns
    ///     [`PinnedHttpStreamError::ResponseTooLarge`] (taking precedence over malformed or
    ///     conflicting values).
    ///   - Any empty, signed (`+`/`-`), non-ASCII-digit, non-OWS-padded, or conflicting duplicate
    ///     value fails closed with [`SdkError::ConnectionLost`] (preserving RFC-0001 §2.2
    ///     post-dispatch outcome-unknown semantics).
    ///   - Returns `Ok(None)` when absent, or `Ok(Some(declared))` when one or more identical
    ///     valid decimal values are present within `max_response_bytes`.
    pub fn expected_body_length(
        &self,
        max_response_bytes: usize,
        without_body: bool,
    ) -> Result<Option<u128>, PinnedHttpStreamError> {
        let content_length_forbidden = matches!(self.status, 100..=199 | 204);
        let status_forbids_body = matches!(self.status, 100..=199 | 204 | 205 | 304);
        let bodyless = status_forbids_body || without_body;
        let max_u128 = usize_to_u128(max_response_bytes);
        let mut seen_length: Option<u128> = None;
        let mut conflicting_lengths: Option<(u128, u128)> = None;
        let mut malformed = false;
        let mut overflowed_u128 = false;

        for (name, value) in &self.headers {
            if !name.eq_ignore_ascii_case("content-length") {
                continue;
            }
            if content_length_forbidden {
                return Err(PinnedHttpStreamError::Sdk(SdkError::connection_lost(
                    format!(
                        "Content-Length header forbidden on HTTP {} response",
                        self.status
                    ),
                )));
            }
            for raw_part in value.split(',') {
                let trimmed = raw_part.trim_matches([' ', '\t']);
                if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
                    malformed = true;
                    continue;
                }
                if let Ok(declared) = trimmed.parse::<u128>() {
                    if !bodyless && max_u128.is_none_or(|limit| declared > limit) {
                        return Err(PinnedHttpStreamError::response_too_large(
                            max_response_bytes,
                            Some(declared),
                        ));
                    }
                    if let Some(previous) = seen_length {
                        if previous != declared && conflicting_lengths.is_none() {
                            conflicting_lengths = Some((previous, declared));
                        }
                    } else {
                        seen_length = Some(declared);
                    }
                } else {
                    if !bodyless {
                        return Err(PinnedHttpStreamError::response_too_large(
                            max_response_bytes,
                            None,
                        ));
                    }
                    overflowed_u128 = true;
                }
            }
        }

        if malformed {
            return Err(PinnedHttpStreamError::Sdk(SdkError::connection_lost(
                "malformed Content-Length header on pinned HTTP response",
            )));
        }
        if overflowed_u128 {
            return Err(PinnedHttpStreamError::Sdk(SdkError::connection_lost(
                "overflowing Content-Length header on bodyless pinned HTTP response",
            )));
        }
        if let Some((first, second)) = conflicting_lengths {
            return Err(PinnedHttpStreamError::Sdk(SdkError::connection_lost(
                format!(
                    "conflicting Content-Length headers ({first} vs {second}) on pinned HTTP response"
                ),
            )));
        }
        if self.status == 205 {
            if let Some(declared) = seen_length.filter(|length| *length > 0) {
                return Err(PinnedHttpStreamError::Sdk(SdkError::connection_lost(
                    format!(
                        "non-zero Content-Length header ({declared} bytes) forbidden on HTTP 205 response"
                    ),
                )));
            }
        }
        if bodyless {
            return Ok(Some(0));
        }
        Ok(seen_length)
    }

    /// Reject responses whose declared `Content-Length` header is malformed, conflicting,
    /// forbidden for the response status, or exceeds `max_response_bytes` on body-bearing
    /// responses.
    ///
    /// See [`Self::expected_body_length`] for the exact status-aware parsing and fail-closed error
    /// rules.
    pub fn check_content_length(
        &self,
        max_response_bytes: usize,
    ) -> Result<(), PinnedHttpStreamError> {
        self.expected_body_length(max_response_bytes, false)
            .map(|_| ())
    }
}

/// Failure surfaced while enforcing bounds or reading chunks from a [`PinnedHttpResponseStream`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PinnedHttpStreamError {
    /// Upstream response exceeded the enforced `max_response_bytes` ceiling (either via a
    /// declared `Content-Length` header or incrementally while reading chunks).
    #[error("pinned HTTP response exceeded limit of {limit_bytes} bytes")]
    ResponseTooLarge {
        /// Effective maximum response body size in bytes that was enforced.
        limit_bytes: usize,
        /// Declared or cumulative observed byte count that breached `limit_bytes`, when representable.
        observed_bytes: Option<u128>,
    },

    /// Read deadline expired before the pinned HTTP response stream completed.
    #[error("pinned HTTP response stream timed out: {0}")]
    TimedOut(String),

    /// Broker or transport failure surfaced while reading the response stream.
    #[error(transparent)]
    Sdk(#[from] SdkError),
}

impl PinnedHttpStreamError {
    /// Construct a [`Self::ResponseTooLarge`] error for a byte-ceiling breach.
    pub const fn response_too_large(limit_bytes: usize, observed_bytes: Option<u128>) -> Self {
        Self::ResponseTooLarge {
            limit_bytes,
            observed_bytes,
        }
    }

    /// Convert into an [`SdkError`], preserving RFC-0001 §2.2 outcome-unknown semantics by
    /// classifying oversized post-dispatch responses as [`SdkError::ConnectionLost`].
    pub fn into_sdk_error(self) -> SdkError {
        match self {
            Self::ResponseTooLarge { limit_bytes, .. } => SdkError::connection_lost(format!(
                "HTTP streaming response exceeded limit of {limit_bytes} bytes"
            )),
            Self::TimedOut(reason) => SdkError::TimedOut(reason),
            Self::Sdk(err) => err,
        }
    }
}

impl From<PinnedHttpStreamError> for SdkError {
    fn from(error: PinnedHttpStreamError) -> Self {
        error.into_sdk_error()
    }
}

/// Host HTTP & Credential Broker boundary (RFC-0001 §4.3, R19, B5).
///
/// Injects credentials from opaque [`oms_contracts::SecretHandleId`] at the transport
/// boundary and enforces [`oms_contracts::RedirectPolicy`] reauthorization on every hop.
#[async_trait]
pub trait HttpCredentialBroker: Send + Sync {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError>;

    /// Execute an authorized HTTP request pinned to pre-validated socket addresses so the
    /// transport connects strictly to those addresses without performing an unguarded OS DNS
    /// lookup (preventing DNS-rebinding SSRF, `CS-34`).
    ///
    /// The default implementation always fails closed with [`SdkError::CapabilityDenied`], also for
    /// an empty address list, so brokers that cannot enforce socket-address pinning never silently
    /// fall back to unpinned OS DNS resolution.
    async fn execute_http_pinned(
        &self,
        _req: HttpBrokerRequest,
        _pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        Err(SdkError::CapabilityDenied(
            "execute_http_pinned is not supported by this HttpCredentialBroker".into(),
        ))
    }

    /// Whether this broker enforces socket-address pinning and source-bounded response streaming
    /// in [`Self::execute_http_pinned_stream`] without buffering unbounded upstream bodies.
    ///
    /// Default is `false` so callers that require source-enforced bounded streaming can fail
    /// closed during client construction rather than discovering lack of support only on the
    /// first request.
    fn supports_pinned_http_stream(&self) -> bool {
        false
    }

    /// Execute an authorized HTTP request pinned strictly to `pinned_addrs` and stream response
    /// body chunks incrementally while enforcing `max_response_bytes` at the transport source.
    ///
    /// Implementations MUST:
    /// - Connect strictly to `pinned_addrs` without performing unguarded OS DNS lookups (`CS-34`).
    /// - Enforce `effective_limit = broker_max_response_bytes.min(max_response_bytes)` while
    ///   reading from upstream (callers can never raise the broker's own ceiling, and `0` allows
    ///   only empty 0-byte responses — never unlimited).
    /// - Abort upstream reads immediately if `Content-Length` exceeds `effective_limit` on a
    ///   body-bearing response, if cumulative body bytes exceed `effective_limit` or the expected
    ///   wire body length, or if the consumer drops the returned [`PinnedHttpResponseStream`].
    /// - Use [`PinnedHttpResponseStream::channel_without_body`] /
    ///   [`PinnedHttpResponseStream::new_without_body`] when the request method expects no
    ///   response wire body (such as `HEAD`, RFC 9110 §9.3.2) so valid representation
    ///   `Content-Length` metadata is preserved while enforcing 0 wire body bytes.
    /// - Confirm clean upstream completion explicitly via [`PinnedHttpBodyWriter::finish`] (or
    ///   [`PinnedHttpStreamFrame::End`]) so producer cancellation, panic, or abort fails closed
    ///   with [`SdkError::ConnectionLost`] rather than returning a truncated response.
    ///
    /// The default implementation always fails closed with [`SdkError::CapabilityDenied`], never
    /// falling back to unpinned [`Self::execute_http_stream`] or buffered
    /// [`Self::execute_http_pinned`].
    async fn execute_http_pinned_stream(
        &self,
        _req: HttpBrokerRequest,
        _pinned_addrs: &[SocketAddr],
        _max_response_bytes: usize,
    ) -> Result<PinnedHttpResponseStream, SdkError> {
        Err(SdkError::CapabilityDenied(
            "execute_http_pinned_stream is not supported by this HttpCredentialBroker".into(),
        ))
    }

    /// Execute an authorized HTTP request and stream response body chunks incrementally.
    ///
    /// Default implementation delegates to [`Self::execute_http`] for backwards compatibility
    /// with buffered mock/RPC brokers; streaming-capable brokers override this to yield
    /// chunks as they arrive over the wire.
    async fn execute_http_stream(
        &self,
        req: HttpBrokerRequest,
    ) -> Result<HttpBrokerStreamResponse, SdkError> {
        let resp = self.execute_http(req).await?;
        let (tx, rx) = mpsc::channel(1);
        if !resp.body.is_empty() && tx.send(Ok(resp.body)).await.is_err() {
            return Err(SdkError::Internal(
                "stream response receiver dropped before initial chunk delivery".into(),
            ));
        }
        Ok(HttpBrokerStreamResponse {
            status: resp.status,
            headers: resp.headers,
            final_url: resp.final_url,
            redirect_count: resp.redirect_count,
            chunks: rx,
        })
    }
}

fn usize_to_u128(value: usize) -> Option<u128> {
    u128::try_from(value).ok()
}
