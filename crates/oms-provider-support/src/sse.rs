//! Server-Sent Events (SSE) framing.
//!
//! [`read_sse_body`] splits a complete body without copying it and enforces size limits.
//! [`SseDecoder`] takes a stream in chunks. Both accept LF, CRLF and CR line endings, skip
//! comments, ignore the `id` and `retry` fields, and return a last frame that has no blank line
//! after it. A frame without `data` is dropped.

use std::{borrow::Cow, collections::BTreeMap};

mod body;
mod decoder;

pub use body::{MAX_SSE_BODY_BYTES, MAX_SSE_LINE_BYTES, SseBodyError, SseFrames, read_sse_body};
pub use decoder::{SseDecoder, SseUtf8Error};

/// One SSE frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseFrame<'a> {
    /// Value of the last `event:` field, trimmed.
    pub event: Option<Cow<'a, str>>,
    /// The `data:` lines, joined with `\n`.
    pub data: Cow<'a, str>,
}

/// Determine whether an HTTP response should be parsed as Server-Sent Events (SSE)
/// versus non-streaming JSON.
///
/// The body decides when the `content-type` header is missing or is neither of the two. It does
/// not have to be valid UTF-8.
pub fn is_sse_response(headers: &BTreeMap<String, String>, body: &[u8]) -> bool {
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-type") {
            let lower = value.to_ascii_lowercase();
            if lower.contains("text/event-stream") {
                return true;
            }
            if lower.contains("application/json") {
                return false;
            }
        }
    }
    let rest = body.trim_ascii_start();
    rest.starts_with(b"event:") || rest.starts_with(b"data:") || rest.starts_with(b":")
}

/// Meaning of one line of an SSE stream.
enum SseLine<'a> {
    /// The end of a frame.
    Blank,
    Comment,
    Event(&'a str),
    Data(&'a str),
    Other,
}

fn classify_line(line: &str) -> SseLine<'_> {
    if line.is_empty() {
        SseLine::Blank
    } else if line.starts_with(':') {
        SseLine::Comment
    } else if let Some(name) = line.strip_prefix("event:") {
        SseLine::Event(name.trim())
    } else if let Some(data) = line.strip_prefix("data:") {
        SseLine::Data(data.strip_prefix(' ').unwrap_or(data))
    } else {
        SseLine::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(content_type: &str) -> BTreeMap<String, String> {
        BTreeMap::from([("Content-Type".to_owned(), content_type.to_owned())])
    }

    #[test]
    fn the_content_type_decides_before_the_body() {
        assert!(is_sse_response(
            &headers("Text/Event-Stream; charset=utf-8"),
            b"{}"
        ));
        assert!(!is_sse_response(&headers("application/json"), b"data: {}"));
        assert!(is_sse_response(&headers("text/plain"), b"data: {}"));
    }

    #[test]
    fn the_body_decides_without_a_content_type() {
        let none = BTreeMap::new();
        for body in [
            b"data: {}\n\n\xff".as_slice(),
            b"\r\n event: ping\n\n\xff",
            b": keepalive\n\n\xff",
        ] {
            assert!(is_sse_response(&none, body), "{body:?}");
        }
        for body in [
            b" {\"id\":\"resp_1\"}\xff".as_slice(),
            b" [{\"text\":\"\xff\"}]",
            b"",
        ] {
            assert!(!is_sse_response(&none, body), "{body:?}");
        }
    }
}
