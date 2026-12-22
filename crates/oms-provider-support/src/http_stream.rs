//! Body of an HTTP response that arrives in chunks.

use std::mem;

use oms_sdk::{HttpBrokerStreamResponse, SdkError};
use thiserror::Error;

use crate::sse::{MAX_SSE_BODY_BYTES, SseDecoder, SseFrame, SseUtf8Error, is_sse_response};

/// Number of bytes after leading white space that show whether a body is an SSE stream. This is
/// the length of `event:`.
const SSE_PREFIX_BYTES: usize = 6;

/// Reader for the body of a streamed response, limited to [`MAX_SSE_BODY_BYTES`].
///
/// Dropping it stops the transfer.
#[derive(Debug)]
pub struct ResponseBody {
    response: HttpBrokerStreamResponse,
    /// Bytes that [`Self::is_sse`] looked at and that no caller has read yet.
    unread: Vec<u8>,
    received: usize,
}

impl ResponseBody {
    pub const fn new(response: HttpBrokerStreamResponse) -> Self {
        Self {
            response,
            unread: Vec::new(),
            received: 0,
        }
    }

    /// HTTP status of the response.
    pub const fn status(&self) -> u16 {
        self.response.status
    }

    /// Wait for the next bytes of the body. Returns `None` at its end.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, SdkError> {
        if !self.unread.is_empty() {
            return Ok(Some(mem::take(&mut self.unread)));
        }
        let Some(chunk) = self.response.chunks.recv().await.transpose()? else {
            return Ok(None);
        };
        self.received = self.received.saturating_add(chunk.len());
        if self.received > MAX_SSE_BODY_BYTES {
            return Err(SdkError::Internal(format!(
                "provider response exceeds the maximum of {MAX_SSE_BODY_BYTES} bytes"
            )));
        }
        Ok(Some(chunk))
    }

    /// Whether the body is an SSE stream, by the rules of [`is_sse_response`].
    ///
    /// Waits for the first bytes only when the headers do not decide. They stay readable.
    pub async fn is_sse(&mut self) -> Result<bool, SdkError> {
        let headers = &self.response.headers;
        let decided_by_headers = is_sse_response(headers, b"{}") || !is_sse_response(headers, b":");
        let mut start = Vec::new();
        while !decided_by_headers
            && start.trim_ascii_start().len() < SSE_PREFIX_BYTES
            && !is_sse_response(&self.response.headers, &start)
        {
            let Some(chunk) = self.next_chunk().await? else {
                break;
            };
            start.extend_from_slice(&chunk);
        }
        let is_sse = is_sse_response(&self.response.headers, &start);
        if !start.is_empty() {
            self.unread = start;
        }
        Ok(is_sse)
    }

    /// Read the rest of the body as SSE frames.
    pub fn into_frames(self) -> ResponseFrames {
        ResponseFrames {
            body: Some(self),
            decoder: SseDecoder::new(),
        }
    }

    /// Read the rest of the body, for responses that are not streams.
    pub async fn read_to_end(mut self) -> Result<Vec<u8>, SdkError> {
        let mut body = Vec::new();
        while let Some(chunk) = self.next_chunk().await? {
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// Read the rest of the body of an error response. A failed transfer ends it early, because
    /// the status and the part that arrived matter more.
    pub async fn read_error_body(mut self) -> Vec<u8> {
        let mut body = Vec::new();
        while let Ok(Some(chunk)) = self.next_chunk().await {
            body.extend_from_slice(&chunk);
        }
        body
    }
}

/// Reason why the next frame of a response could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ResponseFrameError {
    #[error(transparent)]
    Transport(#[from] SdkError),
    #[error(transparent)]
    Utf8(#[from] SseUtf8Error),
}

/// SSE frames of a response, each returned as soon as it is complete. From
/// [`ResponseBody::into_frames`].
#[derive(Debug)]
pub struct ResponseFrames {
    /// `None` after the end of the body.
    body: Option<ResponseBody>,
    decoder: SseDecoder,
}

impl ResponseFrames {
    /// Wait for the next frame. Returns `None` at the end of the body.
    pub async fn next_frame(&mut self) -> Result<Option<SseFrame<'static>>, ResponseFrameError> {
        while let Some(body) = &mut self.body {
            if let Some(frame) = self.decoder.next_frame()? {
                return Ok(Some(frame));
            }
            if let Some(chunk) = body.next_chunk().await? {
                self.decoder.push(&chunk);
            } else {
                self.body = None;
                return Ok(self.decoder.finish()?);
            }
        }
        Ok(None)
    }

    /// Number of comment lines (keep-alives) seen so far.
    pub const fn comments_seen(&self) -> usize {
        self.decoder.comments_seen()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tokio::sync::mpsc;

    use super::*;

    fn body(content_type: Option<&str>, chunks: Vec<Result<Vec<u8>, SdkError>>) -> ResponseBody {
        let (sender, receiver) = mpsc::channel(chunks.len().max(1));
        for chunk in chunks {
            sender.try_send(chunk).unwrap();
        }
        ResponseBody::new(HttpBrokerStreamResponse {
            status: 200,
            headers: content_type
                .map(|value| ("content-type".to_owned(), value.to_owned()))
                .into_iter()
                .collect::<BTreeMap<_, _>>(),
            final_url: "https://example.com".to_owned(),
            redirect_count: 0,
            chunks: receiver,
        })
    }

    #[tokio::test]
    async fn the_kind_of_body_does_not_depend_on_the_chunk_size() {
        for (content_type, text, expected) in [
            (None, "\n event: a\ndata: 1\n\n", true),
            (None, "data: 1\n\n", true),
            (None, ": ping\n\n", true),
            (None, " {\"id\": 1}", false),
            (None, "da", false),
            (None, "", false),
            (Some("text/event-stream"), "x", true),
            (Some("application/json"), "data: 1", false),
        ] {
            for size in 1..=text.len().max(1) {
                let chunks = text.as_bytes().chunks(size);
                let mut response = body(
                    content_type,
                    chunks.map(|chunk| Ok(chunk.to_vec())).collect(),
                );
                assert_eq!(response.is_sse().await, Ok(expected), "{text:?} by {size}");
                assert_eq!(response.read_to_end().await, Ok(text.as_bytes().to_vec()));
            }
        }
    }

    #[tokio::test]
    async fn headers_decide_without_waiting_for_the_body() {
        let (sender, receiver) = mpsc::channel(1);
        let mut response = body(Some("text/event-stream"), Vec::new());
        response.response.chunks = receiver;
        assert_eq!(response.is_sse().await, Ok(true));
        sender.try_send(Ok(b"data: 1".to_vec())).unwrap();
        assert_eq!(response.next_chunk().await, Ok(Some(b"data: 1".to_vec())));
    }

    #[tokio::test]
    async fn frames_arrive_before_the_end_of_the_body() {
        let (sender, receiver) = mpsc::channel(1);
        let mut response = body(Some("text/event-stream"), Vec::new());
        response.response.chunks = receiver;
        let mut frames = response.into_frames();

        sender
            .try_send(Ok(b": ping\n\ndata: 1\n\ndata: 2".to_vec()))
            .unwrap();
        assert_eq!(frames.next_frame().await.unwrap().unwrap().data, "1");
        assert_eq!(frames.comments_seen(), 1);
        drop(sender);
        assert_eq!(frames.next_frame().await.unwrap().unwrap().data, "2");
        assert_eq!(frames.next_frame().await, Ok(None));
        assert_eq!(frames.next_frame().await, Ok(None));
    }

    #[tokio::test]
    async fn frames_report_a_broken_transfer_and_invalid_text() {
        let error = SdkError::Internal("connection reset".to_owned());
        let mut frames = body(
            None,
            vec![Ok(b"data: 1\n\nda".to_vec()), Err(error.clone())],
        )
        .into_frames();
        assert!(frames.next_frame().await.unwrap().is_some());
        assert_eq!(
            frames.next_frame().await,
            Err(ResponseFrameError::Transport(error))
        );

        let mut frames = body(None, vec![Ok(b"data: \xff\n\n".to_vec())]).into_frames();
        assert!(matches!(
            frames.next_frame().await,
            Err(ResponseFrameError::Utf8(_))
        ));
    }

    #[tokio::test]
    async fn a_broken_or_oversized_body_is_an_error() {
        let error = SdkError::Internal("connection reset".to_owned());
        let broken = body(None, vec![Ok(b"a".to_vec()), Err(error.clone())]);
        assert_eq!(broken.read_to_end().await, Err(error.clone()));
        let broken = body(None, vec![Ok(b"a".to_vec()), Err(error)]);
        assert_eq!(broken.read_error_body().await, b"a");

        let half = vec![b'x'; MAX_SSE_BODY_BYTES / 2 + 1];
        let oversized = body(None, vec![Ok(half.clone()), Ok(half)]);
        assert!(oversized.read_to_end().await.is_err());
    }
}
