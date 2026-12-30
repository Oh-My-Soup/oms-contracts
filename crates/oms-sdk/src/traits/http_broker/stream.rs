//! Source- and consumer-enforced bounded pinned HTTP streaming primitives.

use std::{mem, time::Duration};

use oms_contracts::HttpBrokerResponse;
use tokio::{
    sync::mpsc,
    time::{Instant, timeout_at},
};

use super::{PinnedHttpResponseHead, PinnedHttpStreamError, usize_to_u128};
use crate::error::SdkError;

/// Single success frame transported over a [`PinnedHttpBodyStream`] channel.
///
/// Explicitly separates incremental body chunks ([`Self::Chunk`]) from confirmed end-of-stream
/// ([`Self::End`]) so producer cancellation, panic, or drop before [`Self::End`] is never mistaken
/// for a successful EOF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinnedHttpStreamFrame {
    /// Incremental response body bytes.
    Chunk(Vec<u8>),
    /// Explicit terminal end-of-stream marker confirming upstream response completion.
    End,
}

/// Single item transported over a [`PinnedHttpBodyStream`] channel.
pub type PinnedHttpStreamChunk = Result<PinnedHttpStreamFrame, PinnedHttpStreamError>;

/// Source-side bounded writer paired with a [`PinnedHttpResponseStream`].
///
/// Enforces `max_response_bytes` (and any fixed expected wire body length from `Content-Length` or
/// bodyless HTTP framing) BEFORE copying or queueing each chunk into the bounded channel, stops
/// immediately once a ceiling is exceeded or the consumer drops the stream, and requires an
/// explicit [`Self::finish`] call to confirm clean upstream completion.
#[derive(Debug)]
pub struct PinnedHttpBodyWriter {
    tx: mpsc::Sender<PinnedHttpStreamChunk>,
    max_response_bytes: usize,
    expected_content_length: Option<u128>,
    bytes_sent: usize,
    terminated: bool,
}

impl PinnedHttpBodyWriter {
    /// Effective response body byte ceiling enforced by this writer.
    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// Expected wire response body byte count enforced by this writer, when fixed by
    /// `Content-Length` or bodyless HTTP framing (`0` for `1xx`, `204`, `205`, `304`, or `HEAD`).
    pub const fn expected_content_length(&self) -> Option<u128> {
        self.expected_content_length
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

    /// Enforce `max_response_bytes` (and any fixed expected body length) before copying `chunk`
    /// and forward it to the consumer.
    ///
    /// Returns:
    /// - `Ok(true)` if the chunk was accepted (or empty within budget).
    /// - `Ok(false)` if the consumer has already dropped the stream or the writer terminated.
    /// - `Err(PinnedHttpStreamError::ResponseTooLarge { .. })` if `chunk` would push cumulative
    ///   bytes above `max_response_bytes`; in this case `chunk` is NOT copied, the error is
    ///   forwarded to the consumer, and the producer MUST abort reading from upstream at once.
    /// - `Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))` if `chunk` would push
    ///   cumulative bytes above the expected body length within `max_response_bytes`; in this case
    ///   `chunk` is NOT copied, the error is forwarded to the consumer, and the producer MUST abort
    ///   reading from upstream at once.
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
        if let Some(expected) = self.expected_content_length {
            let observed = usize_to_u128(total);
            if observed.is_none_or(|count| count > expected) {
                let err = body_length_overflow_error(expected, observed);
                self.terminated = true;
                if self.tx.send(Err(err.clone())).await.is_err() {
                    // Consumer already dropped the stream; nothing left to deliver.
                }
                return Err(err);
            }
        }
        if chunk.is_empty() {
            return Ok(true);
        }
        let Ok(permit) = self.tx.reserve().await else {
            self.terminated = true;
            return Ok(false);
        };
        permit.send(Ok(PinnedHttpStreamFrame::Chunk(chunk.to_vec())));
        self.bytes_sent = total;
        Ok(true)
    }

    /// Confirm successful upstream completion by delivering an explicit
    /// [`PinnedHttpStreamFrame::End`] frame and closing the writer.
    ///
    /// Dropping a [`PinnedHttpBodyWriter`] without calling [`Self::finish`] (for example due to
    /// producer cancellation, panic, or abort) is treated by [`PinnedHttpBodyStream`] as a
    /// premature termination and fails closed with [`SdkError::ConnectionLost`].
    ///
    /// Returns:
    /// - `Ok(true)` if the terminal `End` frame was delivered to the consumer.
    /// - `Ok(false)` if the consumer had already dropped the stream or the writer had already
    ///   terminated.
    /// - `Err(PinnedHttpStreamError::Sdk(SdkError::ConnectionLost(_)))` if an expected wire body
    ///   length was fixed for this response and [`Self::bytes_sent`] does not match it; the error
    ///   is forwarded to the consumer instead of `End`.
    pub async fn finish(mut self) -> Result<bool, PinnedHttpStreamError> {
        if self.terminated || self.tx.is_closed() {
            self.terminated = true;
            return Ok(false);
        }
        if let Some(expected) = self.expected_content_length {
            let observed = usize_to_u128(self.bytes_sent);
            if observed != Some(expected) {
                let err = body_length_mismatch_error(expected, observed);
                self.terminated = true;
                if self.tx.send(Err(err.clone())).await.is_err() {
                    // Consumer already dropped the stream; nothing left to deliver.
                }
                return Err(err);
            }
        }
        let Ok(permit) = self.tx.reserve().await else {
            self.terminated = true;
            return Ok(false);
        };
        permit.send(Ok(PinnedHttpStreamFrame::End));
        self.terminated = true;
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
    Completed,
    Closed,
}

/// Consumer-side incremental, byte-bounded response body stream.
///
/// Enforces `max_response_bytes`, any expected wire body length exact match (rejecting both
/// streaming overflow and terminal underflow), and explicit [`PinnedHttpStreamFrame::End`]
/// framing as defense in depth even if a broker fails to enforce them at the source. Channel
/// closure before [`PinnedHttpStreamFrame::End`] fails closed with [`SdkError::ConnectionLost`].
/// Dropping this stream (or calling [`Self::close`]) drops the underlying receiver immediately so
/// the producer aborts upstream reads at once.
#[derive(Debug)]
pub struct PinnedHttpBodyStream {
    source: BodyStreamSource,
    max_response_bytes: usize,
    expected_content_length: Option<u128>,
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
            expected_content_length: None,
            bytes_read: 0,
        }
    }

    /// Construct a pre-failed body stream that yields `error` immediately without reading chunks.
    pub const fn failed(max_response_bytes: usize, error: PinnedHttpStreamError) -> Self {
        Self {
            source: BodyStreamSource::Failed(error),
            max_response_bytes,
            expected_content_length: None,
            bytes_read: 0,
        }
    }

    /// Enforce an exact expected wire response body byte count on this body stream.
    ///
    /// If `expected_bytes` already exceeds [`Self::max_response_bytes`], any underlying channel
    /// receiver is dropped immediately and subsequent reads return
    /// [`PinnedHttpStreamError::ResponseTooLarge`]. If more bytes than `expected_bytes` have
    /// already been read (or the stream is already completed with `bytes_read != expected_bytes`),
    /// any underlying receiver is dropped immediately and subsequent reads return
    /// [`PinnedHttpStreamError::Sdk`] wrapping [`SdkError::ConnectionLost`].
    pub fn with_expected_content_length(mut self, expected_bytes: u128) -> Self {
        self.expected_content_length = Some(expected_bytes);
        match &self.source {
            BodyStreamSource::Channel(_) => {
                if usize_to_u128(self.max_response_bytes).is_none_or(|limit| expected_bytes > limit)
                {
                    self.source =
                        BodyStreamSource::Failed(PinnedHttpStreamError::response_too_large(
                            self.max_response_bytes,
                            Some(expected_bytes),
                        ));
                } else if usize_to_u128(self.bytes_read).is_none_or(|read| read > expected_bytes) {
                    self.source = BodyStreamSource::Failed(body_length_overflow_error(
                        expected_bytes,
                        usize_to_u128(self.bytes_read),
                    ));
                }
            }
            BodyStreamSource::Completed => {
                if usize_to_u128(self.max_response_bytes).is_none_or(|limit| expected_bytes > limit)
                {
                    self.source =
                        BodyStreamSource::Failed(PinnedHttpStreamError::response_too_large(
                            self.max_response_bytes,
                            Some(expected_bytes),
                        ));
                } else if usize_to_u128(self.bytes_read) != Some(expected_bytes) {
                    self.source = BodyStreamSource::Failed(body_length_mismatch_error(
                        expected_bytes,
                        usize_to_u128(self.bytes_read),
                    ));
                }
            }
            BodyStreamSource::Failed(_) | BodyStreamSource::Closed => {}
        }
        self
    }

    /// Effective response body byte ceiling enforced by this stream.
    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// Expected wire response body byte count enforced by this stream, when fixed by
    /// `Content-Length` or bodyless HTTP framing (`0` for `1xx`, `204`, `205`, `304`, or `HEAD`).
    pub const fn expected_content_length(&self) -> Option<u128> {
        self.expected_content_length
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
    /// broker. If the stream has already yielded more bytes than the tightened ceiling, or its
    /// expected wire body length exceeds the tightened ceiling, the underlying channel receiver is
    /// dropped immediately so the producer aborts upstream reads at once and subsequent reads
    /// deterministically return [`PinnedHttpStreamError::ResponseTooLarge`].
    pub fn tighten_limit(&mut self, max_response_bytes: usize) {
        self.max_response_bytes = self.max_response_bytes.min(max_response_bytes);
        if let BodyStreamSource::Failed(PinnedHttpStreamError::ResponseTooLarge {
            limit_bytes: existing_limit,
            ..
        }) = &mut self.source
        {
            *existing_limit = (*existing_limit).min(self.max_response_bytes);
            return;
        }
        if self.bytes_read > self.max_response_bytes {
            let observed = usize_to_u128(self.bytes_read);
            let limit_bytes = self.max_response_bytes;
            if matches!(
                self.source,
                BodyStreamSource::Channel(_)
                    | BodyStreamSource::Completed
                    | BodyStreamSource::Closed
            ) {
                self.source = BodyStreamSource::Failed(PinnedHttpStreamError::response_too_large(
                    limit_bytes,
                    observed,
                ));
            }
            return;
        }
        if let Some(expected) = self.expected_content_length {
            if matches!(self.source, BodyStreamSource::Channel(_))
                && usize_to_u128(self.max_response_bytes).is_none_or(|limit| expected > limit)
            {
                self.source = BodyStreamSource::Failed(PinnedHttpStreamError::response_too_large(
                    self.max_response_bytes,
                    Some(expected),
                ));
            }
        }
    }

    /// Receive the next chunk while enforcing `max_response_bytes`, expected wire body length, and
    /// explicit [`PinnedHttpStreamFrame::End`] termination.
    ///
    /// Drops the underlying channel immediately upon any byte-ceiling breach, body-length
    /// mismatch, stream error, premature sender drop (mapped to [`SdkError::ConnectionLost`]),
    /// or confirmed end-of-stream.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, PinnedHttpStreamError> {
        let next = match &mut self.source {
            BodyStreamSource::Completed | BodyStreamSource::Closed => return Ok(None),
            BodyStreamSource::Failed(_) => {
                let prev = mem::replace(&mut self.source, BodyStreamSource::Closed);
                return match prev {
                    BodyStreamSource::Failed(err) => Err(err),
                    BodyStreamSource::Channel(_)
                    | BodyStreamSource::Completed
                    | BodyStreamSource::Closed => Ok(None),
                };
            }
            BodyStreamSource::Channel(rx) => rx.recv().await,
        };

        match next {
            Some(Ok(PinnedHttpStreamFrame::Chunk(chunk))) => {
                let next_len = self.bytes_read.checked_add(chunk.len());
                let Some(total) = next_len.filter(|total| *total <= self.max_response_bytes) else {
                    let observed = add_usize_u128(self.bytes_read, chunk.len());
                    self.close();
                    return Err(PinnedHttpStreamError::response_too_large(
                        self.max_response_bytes,
                        observed,
                    ));
                };
                if let Some(expected) = self.expected_content_length {
                    let observed = usize_to_u128(total);
                    if observed.is_none_or(|count| count > expected) {
                        self.close();
                        return Err(body_length_overflow_error(expected, observed));
                    }
                }
                self.bytes_read = total;
                Ok(Some(chunk))
            }
            Some(Ok(PinnedHttpStreamFrame::End)) => {
                if let Some(expected) = self.expected_content_length {
                    let observed = usize_to_u128(self.bytes_read);
                    if observed != Some(expected) {
                        self.close();
                        return Err(body_length_mismatch_error(expected, observed));
                    }
                }
                self.source = BodyStreamSource::Completed;
                Ok(None)
            }
            Some(Err(err)) => {
                self.close();
                Err(err)
            }
            None => {
                let err = premature_close_error(self.bytes_read, self.expected_content_length);
                self.close();
                Err(err)
            }
        }
    }

    /// Collect all remaining chunks into a bounded `Vec<u8>` under a single absolute `timeout`.
    ///
    /// Enforces `effective_limit = min(self.max_response_bytes(), max_response_bytes)` on every
    /// chunk BEFORE extending the output buffer, requires explicit [`PinnedHttpStreamFrame::End`]
    /// completion (validating any fixed expected wire body length), and drops the stream
    /// immediately on any error or timeout.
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
        match &self.source {
            BodyStreamSource::Completed => return Ok(Vec::new()),
            BodyStreamSource::Closed => {
                return Err(PinnedHttpStreamError::Sdk(SdkError::connection_lost(
                    "pinned HTTP response stream was closed before completion",
                )));
            }
            BodyStreamSource::Channel(_) | BodyStreamSource::Failed(_) => {}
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
/// [`super::HttpCredentialBroker::execute_http_pinned_stream`].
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
    fn from_head(
        head: PinnedHttpResponseHead,
        max_response_bytes: usize,
        chunks: mpsc::Receiver<PinnedHttpStreamChunk>,
        without_body: bool,
    ) -> Self {
        let body = match head.expected_body_length(max_response_bytes, without_body) {
            Ok(Some(expected)) => PinnedHttpBodyStream::new(max_response_bytes, chunks)
                .with_expected_content_length(expected),
            Ok(None) => PinnedHttpBodyStream::new(max_response_bytes, chunks),
            Err(err) => {
                drop(chunks);
                PinnedHttpBodyStream::failed(max_response_bytes, err)
            }
        };
        Self { head, body }
    }

    fn channel_from_head(
        head: PinnedHttpResponseHead,
        max_response_bytes: usize,
        queue_capacity: usize,
        without_body: bool,
    ) -> (PinnedHttpBodyWriter, Self) {
        let (tx, rx) = mpsc::channel(queue_capacity.max(1));
        let stream = Self::from_head(head, max_response_bytes, rx, without_body);
        let expected_content_length = stream.body.expected_content_length();
        let terminated = matches!(
            stream.body.source,
            BodyStreamSource::Failed(_) | BodyStreamSource::Completed | BodyStreamSource::Closed
        );
        let writer = PinnedHttpBodyWriter {
            tx,
            max_response_bytes,
            expected_content_length,
            bytes_sent: 0,
            terminated,
        };
        (writer, stream)
    }

    /// Construct a pinned streaming response from response metadata, an enforced byte ceiling,
    /// and a raw chunk receiver.
    ///
    /// Validates `Content-Length` and status framing (`1xx`/`204`/`205`/`304`) immediately via
    /// [`PinnedHttpResponseHead::expected_body_length`]: if malformed, conflicting, forbidden, or
    /// exceeding `max_response_bytes`, the receiver is dropped immediately and body reads fail
    /// closed without pulling chunks; if a fixed wire body length applies, exact length matching
    /// is enforced during streaming and on [`PinnedHttpStreamFrame::End`].
    ///
    /// For responses to bodyless requests (such as `HEAD`), use [`Self::new_without_body`].
    pub fn new(
        head: PinnedHttpResponseHead,
        max_response_bytes: usize,
        chunks: mpsc::Receiver<PinnedHttpStreamChunk>,
    ) -> Self {
        Self::from_head(head, max_response_bytes, chunks, false)
    }

    /// Construct a pinned streaming response for a request whose response carries no wire message
    /// body (such as `HEAD`, RFC 9110 §9.3.2).
    ///
    /// Validates `Content-Length` header syntax fail-closed (preserving valid representation
    /// `Content-Length` metadata in `head.headers`, even when greater than `max_response_bytes`),
    /// enforces 0 wire body bytes, and requires an explicit [`PinnedHttpStreamFrame::End`] frame.
    pub fn new_without_body(
        head: PinnedHttpResponseHead,
        max_response_bytes: usize,
        chunks: mpsc::Receiver<PinnedHttpStreamChunk>,
    ) -> Self {
        Self::from_head(head, max_response_bytes, chunks, true)
    }

    /// Create a paired source-enforced [`PinnedHttpBodyWriter`] and [`PinnedHttpResponseStream`]
    /// backed by a bounded channel of at least capacity `1`.
    ///
    /// For responses to bodyless requests (such as `HEAD`), use [`Self::channel_without_body`].
    pub fn channel(
        head: PinnedHttpResponseHead,
        max_response_bytes: usize,
        queue_capacity: usize,
    ) -> (PinnedHttpBodyWriter, Self) {
        Self::channel_from_head(head, max_response_bytes, queue_capacity, false)
    }

    /// Create a paired source-enforced [`PinnedHttpBodyWriter`] and [`PinnedHttpResponseStream`]
    /// for a request whose response carries no wire message body (such as `HEAD`, RFC 9110 §9.3.2).
    ///
    /// Preserves valid `Content-Length` metadata in `head.headers` (even when greater than
    /// `max_response_bytes`), enforces 0 wire body bytes on both writer and consumer, and requires
    /// an explicit [`PinnedHttpBodyWriter::finish`] call.
    pub fn channel_without_body(
        head: PinnedHttpResponseHead,
        max_response_bytes: usize,
        queue_capacity: usize,
    ) -> (PinnedHttpBodyWriter, Self) {
        Self::channel_from_head(head, max_response_bytes, queue_capacity, true)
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

    /// Collect the response body incrementally into an [`HttpBrokerResponse`] under
    /// `min(self.max_response_bytes(), max_response_bytes)` and a single absolute `timeout`.
    ///
    /// Drops the underlying body channel immediately before pulling chunks if the expected wire
    /// body length already exceeds the effective limit, or mid-stream upon any byte-ceiling
    /// breach, framing/length mismatch, stream error, or deadline expiration.
    pub async fn collect_bounded(
        self,
        max_response_bytes: usize,
        timeout: Duration,
    ) -> Result<HttpBrokerResponse, PinnedHttpStreamError> {
        let head = self.head;
        let body = self
            .body
            .collect_bounded(max_response_bytes, timeout)
            .await?;
        Ok(HttpBrokerResponse {
            status: head.status,
            headers: head.headers,
            body,
            final_url: head.final_url,
            redirect_count: head.redirect_count,
        })
    }
}

fn add_usize_u128(lhs: usize, rhs: usize) -> Option<u128> {
    usize_to_u128(lhs).and_then(|left| usize_to_u128(rhs).and_then(|right| left.checked_add(right)))
}

fn body_length_overflow_error(expected: u128, observed: Option<u128>) -> PinnedHttpStreamError {
    let message = match observed {
        Some(actual) => format!(
            "pinned HTTP response body exceeded expected body length ({actual} > {expected} bytes)"
        ),
        None => {
            format!("pinned HTTP response body exceeded expected body length (>{expected} bytes)")
        }
    };
    PinnedHttpStreamError::Sdk(SdkError::connection_lost(message))
}

fn body_length_mismatch_error(expected: u128, observed: Option<u128>) -> PinnedHttpStreamError {
    let message = match observed {
        Some(actual) if actual < expected => format!(
            "pinned HTTP response body truncated before expected body length ({actual} < {expected} bytes)"
        ),
        Some(actual) if actual > expected => format!(
            "pinned HTTP response body exceeded expected body length ({actual} > {expected} bytes)"
        ),
        Some(actual) => format!(
            "pinned HTTP response body length mismatch against expected body length ({actual} != {expected} bytes)"
        ),
        None => format!(
            "pinned HTTP response body length mismatch against expected body length ({expected} bytes)"
        ),
    };
    PinnedHttpStreamError::Sdk(SdkError::connection_lost(message))
}

fn premature_close_error(bytes_read: usize, expected: Option<u128>) -> PinnedHttpStreamError {
    let message = match expected {
        Some(declared) => format!(
            "pinned HTTP response stream closed prematurely before End frame after {bytes_read} of {declared} expected body bytes"
        ),
        None => format!(
            "pinned HTTP response stream closed prematurely before End frame after {bytes_read} bytes"
        ),
    };
    PinnedHttpStreamError::Sdk(SdkError::connection_lost(message))
}
