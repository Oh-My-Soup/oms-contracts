//! Host HTTP & Credential Broker trait and source-enforced bounded pinned streaming primitives
//! (RFC-0001 §4.3, R19, B5, `CS-34`, `CS-37`).

use std::{collections::BTreeMap, mem, net::SocketAddr, time::Duration};

use async_trait::async_trait;
use oms_contracts::{HttpBrokerRequest, HttpBrokerResponse};
use thiserror::Error;
use tokio::{
    sync::mpsc,
    time::{Instant, timeout_at},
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
    /// Reject responses whose declared `Content-Length` header is malformed, conflicting, or
    /// exceeds `max_response_bytes`.
    ///
    /// Inspects every `Content-Length` header case-insensitively, splits comma-joined values
    /// (produced when duplicate headers are coalesced), and trims strictly HTTP OWS (`' '` and
    /// `'\t'`). Behavior is fail-closed:
    /// - Any valid decimal value exceeding `max_response_bytes` (or overflowing `u128`) returns
    ///   [`PinnedHttpStreamError::ResponseTooLarge`].
    /// - Any empty, signed (`+`/`-`), non-ASCII-digit, or non-OWS-padded value returns
    ///   [`PinnedHttpStreamError::Sdk`] wrapping [`SdkError::ConnectionLost`] (preserving
    ///   RFC-0001 §2.2 post-dispatch outcome-unknown semantics).
    /// - Conflicting duplicate `Content-Length` values within the byte ceiling (RFC 9112 §6.3)
    ///   fail closed with [`SdkError::ConnectionLost`], while identical duplicate values are
    ///   accepted.
    pub fn check_content_length(
        &self,
        max_response_bytes: usize,
    ) -> Result<(), PinnedHttpStreamError> {
        let max_u128 = usize_to_u128(max_response_bytes);
        let mut seen_length: Option<u128> = None;
        let mut conflicting_lengths: Option<(u128, u128)> = None;
        let mut malformed = false;

        for (name, value) in &self.headers {
            if !name.eq_ignore_ascii_case("content-length") {
                continue;
            }
            for raw_part in value.split(',') {
                let trimmed = raw_part.trim_matches([' ', '\t']);
                if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
                    malformed = true;
                    continue;
                }
                match trimmed.parse::<u128>() {
                    Ok(declared) => {
                        if max_u128.is_none_or(|limit| declared > limit) {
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
                    }
                    Err(_) => {
                        return Err(PinnedHttpStreamError::response_too_large(
                            max_response_bytes,
                            None,
                        ));
                    }
                }
            }
        }

        if malformed {
            return Err(PinnedHttpStreamError::Sdk(SdkError::connection_lost(
                "malformed Content-Length header on pinned HTTP response",
            )));
        }
        if let Some((first, second)) = conflicting_lengths {
            return Err(PinnedHttpStreamError::Sdk(SdkError::connection_lost(
                format!(
                    "conflicting Content-Length headers ({first} vs {second}) on pinned HTTP response"
                ),
            )));
        }
        Ok(())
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

/// Single chunk item transported over a [`PinnedHttpBodyStream`] channel.
pub type PinnedHttpStreamChunk = Result<Vec<u8>, PinnedHttpStreamError>;

/// Source-side bounded writer paired with a [`PinnedHttpResponseStream`].
///
/// Enforces `max_response_bytes` BEFORE copying or queueing each chunk into the bounded channel
/// and stops immediately once the byte ceiling is exceeded or the consumer drops the stream.
#[derive(Debug)]
pub struct PinnedHttpBodyWriter {
    tx: mpsc::Sender<PinnedHttpStreamChunk>,
    max_response_bytes: usize,
    bytes_sent: usize,
    terminated: bool,
}

impl PinnedHttpBodyWriter {
    /// Effective response body byte ceiling enforced by this writer.
    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// Cumulative response body bytes forwarded so far.
    pub const fn bytes_sent(&self) -> usize {
        self.bytes_sent
    }

    /// Returns `true` if the consumer has dropped the stream or the writer has terminated.
    pub fn is_closed(&self) -> bool {
        self.terminated || self.tx.is_closed()
    }

    /// Resolves immediately once this writer terminates or the consumer drops the stream.
    pub async fn closed(&self) {
        if self.terminated {
            return;
        }
        self.tx.closed().await;
    }

    /// Enforce `max_response_bytes` before copying `chunk` and forward it to the consumer.
    ///
    /// Returns:
    /// - `Ok(true)` if the chunk was accepted (or empty within budget).
    /// - `Ok(false)` if the consumer has already dropped the stream or the writer terminated.
    /// - `Err(PinnedHttpStreamError::ResponseTooLarge { .. })` if `chunk` would push cumulative
    ///   bytes above `max_response_bytes`; in this case `chunk` is NOT copied, the error is
    ///   forwarded to the consumer, and the producer MUST abort reading from upstream at once.
    pub async fn send_chunk(&mut self, chunk: &[u8]) -> Result<bool, PinnedHttpStreamError> {
        if self.terminated || self.tx.is_closed() {
            self.terminated = true;
            return Ok(false);
        }
        let next_len = self.bytes_sent.checked_add(chunk.len());
        let Some(total) = next_len.filter(|total| *total <= self.max_response_bytes) else {
            let err = PinnedHttpStreamError::response_too_large(
                self.max_response_bytes,
                add_usize_u128(self.bytes_sent, chunk.len()),
            );
            self.terminated = true;
            if self.tx.send(Err(err.clone())).await.is_err() {
                // Consumer already dropped the stream; nothing left to deliver.
            }
            return Err(err);
        };
        if chunk.is_empty() {
            return Ok(true);
        }
        let Ok(permit) = self.tx.reserve().await else {
            self.terminated = true;
            return Ok(false);
        };
        permit.send(Ok(chunk.to_vec()));
        self.bytes_sent = total;
        Ok(true)
    }

    /// Deliver a terminal stream error to the consumer and close the writer.
    pub async fn send_error(mut self, error: PinnedHttpStreamError) {
        if !self.terminated && !self.tx.is_closed() {
            self.terminated = true;
            if self.tx.send(Err(error)).await.is_err() {
                // Consumer already dropped the stream; nothing left to deliver.
            }
        }
    }
}

#[derive(Debug)]
enum BodyStreamSource {
    Channel(mpsc::Receiver<PinnedHttpStreamChunk>),
    Failed(PinnedHttpStreamError),
    Closed,
}

/// Consumer-side incremental, byte-bounded response body stream.
///
/// Enforces `max_response_bytes` on every chunk as defense in depth even if a broker fails to
/// enforce the ceiling at the source. Dropping this stream (or calling [`Self::close`]) drops
/// the underlying receiver immediately so the producer aborts upstream reads at once.
#[derive(Debug)]
pub struct PinnedHttpBodyStream {
    source: BodyStreamSource,
    max_response_bytes: usize,
    bytes_read: usize,
}

impl PinnedHttpBodyStream {
    /// Wrap a raw chunk receiver with a consumer-enforced `max_response_bytes` ceiling.
    pub const fn new(
        max_response_bytes: usize,
        chunks: mpsc::Receiver<PinnedHttpStreamChunk>,
    ) -> Self {
        Self {
            source: BodyStreamSource::Channel(chunks),
            max_response_bytes,
            bytes_read: 0,
        }
    }

    /// Construct a pre-failed body stream that yields `error` immediately without reading chunks.
    pub const fn failed(max_response_bytes: usize, error: PinnedHttpStreamError) -> Self {
        Self {
            source: BodyStreamSource::Failed(error),
            max_response_bytes,
            bytes_read: 0,
        }
    }

    /// Effective response body byte ceiling enforced by this stream.
    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// Cumulative response body bytes yielded so far.
    pub const fn bytes_read(&self) -> usize {
        self.bytes_read
    }

    /// Close the body stream immediately, dropping any underlying channel receiver so the
    /// producer wakes from `closed()` and aborts upstream reads at once.
    pub fn close(&mut self) {
        self.source = BodyStreamSource::Closed;
    }

    /// Tighten the enforced response body byte ceiling to `min(current, max_response_bytes)`.
    ///
    /// Callers can only tighten this bound; they can never raise a stricter ceiling set by the
    /// broker. If the stream has already yielded more bytes than the tightened ceiling, the
    /// underlying channel receiver is dropped immediately so the producer aborts upstream reads
    /// at once and subsequent reads deterministically return
    /// [`PinnedHttpStreamError::ResponseTooLarge`].
    pub fn tighten_limit(&mut self, max_response_bytes: usize) {
        self.max_response_bytes = self.max_response_bytes.min(max_response_bytes);
        if self.bytes_read > self.max_response_bytes {
            let observed = usize_to_u128(self.bytes_read);
            let limit_bytes = self.max_response_bytes;
            match &mut self.source {
                BodyStreamSource::Channel(_) | BodyStreamSource::Closed => {
                    self.source = BodyStreamSource::Failed(
                        PinnedHttpStreamError::response_too_large(limit_bytes, observed),
                    );
                }
                BodyStreamSource::Failed(PinnedHttpStreamError::ResponseTooLarge {
                    limit_bytes: existing_limit,
                    ..
                }) => {
                    *existing_limit = (*existing_limit).min(limit_bytes);
                }
                BodyStreamSource::Failed(_) => {}
            }
        }
    }

    /// Receive the next chunk while enforcing `max_response_bytes`.
    ///
    /// Drops the underlying channel immediately upon any byte-ceiling breach, stream error, or
    /// end-of-stream.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, PinnedHttpStreamError> {
        let next = match &mut self.source {
            BodyStreamSource::Closed => return Ok(None),
            BodyStreamSource::Failed(_) => {
                let prev = mem::replace(&mut self.source, BodyStreamSource::Closed);
                return match prev {
                    BodyStreamSource::Failed(err) => Err(err),
                    BodyStreamSource::Channel(_) | BodyStreamSource::Closed => Ok(None),
                };
            }
            BodyStreamSource::Channel(rx) => rx.recv().await,
        };

        match next {
            Some(Ok(chunk)) => {
                let next_len = self.bytes_read.checked_add(chunk.len());
                let Some(total) = next_len.filter(|total| *total <= self.max_response_bytes) else {
                    let observed = add_usize_u128(self.bytes_read, chunk.len());
                    self.close();
                    return Err(PinnedHttpStreamError::response_too_large(
                        self.max_response_bytes,
                        observed,
                    ));
                };
                self.bytes_read = total;
                Ok(Some(chunk))
            }
            Some(Err(err)) => {
                self.close();
                Err(err)
            }
            None => {
                self.close();
                Ok(None)
            }
        }
    }

    /// Collect all remaining chunks into a bounded `Vec<u8>` under a single absolute `timeout`.
    ///
    /// Enforces `effective_limit = min(self.max_response_bytes(), max_response_bytes)` on every
    /// chunk BEFORE extending the output buffer and drops the stream immediately on any error or
    /// timeout.
    pub async fn collect_bounded(
        mut self,
        max_response_bytes: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, PinnedHttpStreamError> {
        self.tighten_limit(max_response_bytes);
        let effective_limit = self.max_response_bytes;
        if let BodyStreamSource::Failed(_) = &self.source {
            return match self.next_chunk().await {
                Err(err) => Err(err),
                Ok(_) => Ok(Vec::new()),
            };
        }
        if self.bytes_read > effective_limit {
            let observed = usize_to_u128(self.bytes_read);
            self.close();
            return Err(PinnedHttpStreamError::response_too_large(
                effective_limit,
                observed,
            ));
        }

        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        let mut body = Vec::new();

        loop {
            if Instant::now() >= deadline {
                self.close();
                return Err(PinnedHttpStreamError::TimedOut(format!(
                    "pinned HTTP response body timed out after {}ms",
                    timeout.as_millis()
                )));
            }
            let next = timeout_at(deadline, self.next_chunk()).await;
            match next {
                Ok(Ok(Some(chunk))) => {
                    let next_len = body.len().checked_add(chunk.len());
                    if next_len.is_none_or(|total| total > effective_limit) {
                        let observed = add_usize_u128(body.len(), chunk.len());
                        self.close();
                        return Err(PinnedHttpStreamError::response_too_large(
                            effective_limit,
                            observed,
                        ));
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(Ok(None)) => break,
                Ok(Err(err)) => {
                    self.close();
                    return Err(err);
                }
                Err(_) => {
                    self.close();
                    return Err(PinnedHttpStreamError::TimedOut(format!(
                        "pinned HTTP response body timed out after {}ms",
                        timeout.as_millis()
                    )));
                }
            }
        }

        // Defense-in-depth post-buffer ceiling check.
        if body.len() > effective_limit {
            return Err(PinnedHttpStreamError::response_too_large(
                effective_limit,
                usize_to_u128(body.len()),
            ));
        }

        Ok(body)
    }
}

/// Pinned streaming HTTP response returned by
/// [`HttpCredentialBroker::execute_http_pinned_stream`].
///
/// Separates response metadata ([`PinnedHttpResponseHead`]) from the byte-bounded incremental
/// body ([`PinnedHttpBodyStream`]) so callers can inspect status codes, redirect counts, and
/// headers before reading any body chunks from the upstream transport.
#[derive(Debug)]
pub struct PinnedHttpResponseStream {
    head: PinnedHttpResponseHead,
    body: PinnedHttpBodyStream,
}

impl PinnedHttpResponseStream {
    /// Construct a pinned streaming response from response metadata, an enforced byte ceiling,
    /// and a raw chunk receiver.
    pub const fn new(
        head: PinnedHttpResponseHead,
        max_response_bytes: usize,
        chunks: mpsc::Receiver<PinnedHttpStreamChunk>,
    ) -> Self {
        Self {
            head,
            body: PinnedHttpBodyStream::new(max_response_bytes, chunks),
        }
    }

    /// Create a paired source-enforced [`PinnedHttpBodyWriter`] and [`PinnedHttpResponseStream`]
    /// backed by a bounded channel of at least capacity `1`.
    pub fn channel(
        head: PinnedHttpResponseHead,
        max_response_bytes: usize,
        queue_capacity: usize,
    ) -> (PinnedHttpBodyWriter, Self) {
        let (tx, rx) = mpsc::channel(queue_capacity.max(1));
        let writer = PinnedHttpBodyWriter {
            tx,
            max_response_bytes,
            bytes_sent: 0,
            terminated: false,
        };
        (writer, Self::new(head, max_response_bytes, rx))
    }

    /// Construct a pinned streaming response whose head is available for inspection while body
    /// reading fails immediately with `error` without pulling upstream chunks.
    pub const fn rejected(
        head: PinnedHttpResponseHead,
        max_response_bytes: usize,
        error: PinnedHttpStreamError,
    ) -> Self {
        Self {
            head,
            body: PinnedHttpBodyStream::failed(max_response_bytes, error),
        }
    }

    /// Response status, headers, final URL, and redirect count.
    pub const fn head(&self) -> &PinnedHttpResponseHead {
        &self.head
    }

    /// Immutable reference to the byte-bounded body stream.
    pub const fn body(&self) -> &PinnedHttpBodyStream {
        &self.body
    }

    /// Mutable reference to the byte-bounded body stream.
    pub fn body_mut(&mut self) -> &mut PinnedHttpBodyStream {
        &mut self.body
    }

    /// Effective response body byte ceiling enforced by this stream.
    pub const fn max_response_bytes(&self) -> usize {
        self.body.max_response_bytes()
    }

    /// Split into owned response metadata and incremental body stream.
    pub fn into_parts(self) -> (PinnedHttpResponseHead, PinnedHttpBodyStream) {
        (self.head, self.body)
    }

    /// Close the body stream immediately so the producer aborts upstream reads at once.
    pub fn close(&mut self) {
        self.body.close();
    }

    /// Enforce `Content-Length` and collect the response body incrementally into an
    /// [`HttpBrokerResponse`] under `min(self.max_response_bytes(), max_response_bytes)` and a
    /// single absolute `timeout`.
    ///
    /// Drops the underlying body channel immediately before pulling chunks if `Content-Length`
    /// already exceeds the effective limit, or mid-stream upon any byte-ceiling breach, stream
    /// error, or deadline expiration.
    pub async fn collect_bounded(
        mut self,
        max_response_bytes: usize,
        timeout: Duration,
    ) -> Result<HttpBrokerResponse, PinnedHttpStreamError> {
        self.body.tighten_limit(max_response_bytes);
        let effective_limit = self.body.max_response_bytes();
        if let Err(err) = self.head.check_content_length(effective_limit) {
            self.close();
            return Err(err);
        }
        let head = self.head;
        let body = self.body.collect_bounded(effective_limit, timeout).await?;
        Ok(HttpBrokerResponse {
            status: head.status,
            headers: head.headers,
            body,
            final_url: head.final_url,
            redirect_count: head.redirect_count,
        })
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
    /// - Abort upstream reads immediately if `Content-Length` exceeds `effective_limit`, if
    ///   cumulative body bytes exceed `effective_limit`, or if the consumer drops the returned
    ///   [`PinnedHttpResponseStream`].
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

fn add_usize_u128(lhs: usize, rhs: usize) -> Option<u128> {
    usize_to_u128(lhs).and_then(|left| usize_to_u128(rhs).and_then(|right| left.checked_add(right)))
}
