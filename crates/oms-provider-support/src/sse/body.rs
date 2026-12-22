//! Frames of an SSE body that is complete in memory.

use std::{
    borrow::Cow,
    iter::FlatMap,
    str::{Lines, Split, Utf8Error},
};

use thiserror::Error;

use super::{SseFrame, SseLine, classify_line};

/// Hard upper bound on a single SSE/JSON response body (32 MiB) to prevent memory exhaustion.
pub const MAX_SSE_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Hard upper bound on a single SSE line or accumulated SSE frame payload (4 MiB).
pub const MAX_SSE_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Reason for rejecting an SSE body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SseBodyError {
    #[error("SSE body length {length} exceeds maximum allowed {max} bytes", max = MAX_SSE_BODY_BYTES)]
    BodyTooLong { length: usize },
    #[error("SSE body is not valid UTF-8: {0}")]
    InvalidUtf8(Utf8Error),
    #[error("SSE line length {length} exceeds maximum allowed {max} bytes", max = MAX_SSE_LINE_BYTES)]
    LineTooLong { length: usize },
    #[error(
        "SSE frame data length {length} exceeds maximum allowed {max} bytes",
        max = MAX_SSE_LINE_BYTES
    )]
    FrameTooLong { length: usize },
}

impl SseBodyError {
    /// Error text with the name of the API before the size limit errors, for example
    /// `Anthropic SSE line length ...`.
    pub fn describe(&self, api_name: &str) -> String {
        match self {
            Self::InvalidUtf8(_) => self.to_string(),
            Self::BodyTooLong { .. } | Self::LineTooLong { .. } | Self::FrameTooLong { .. } => {
                format!("{api_name} {self}")
            }
        }
    }
}

type BodyLines<'a> = FlatMap<Lines<'a>, Split<'a, char>, fn(&'a str) -> Split<'a, char>>;

/// Check the size and encoding of `body` and split it into frames.
pub fn read_sse_body(body: &[u8]) -> Result<SseFrames<'_>, SseBodyError> {
    if body.len() > MAX_SSE_BODY_BYTES {
        return Err(SseBodyError::BodyTooLong { length: body.len() });
    }
    let text = std::str::from_utf8(body).map_err(SseBodyError::InvalidUtf8)?;
    Ok(SseFrames::new(text))
}

/// Iterator over the frames of an SSE body, from [`read_sse_body`].
///
/// A line or frame above [`MAX_SSE_LINE_BYTES`] gives an error after the frames before it. Stop
/// at the first error.
#[derive(Debug, Clone)]
pub struct SseFrames<'a> {
    lines: BodyLines<'a>,
    event: Option<&'a str>,
    data: Option<Cow<'a, str>>,
}

impl<'a> SseFrames<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            lines: text
                .lines()
                .flat_map(split_at_carriage_returns as fn(&'a str) -> Split<'a, char>),
            event: None,
            data: None,
        }
    }

    fn take_frame(&mut self) -> Option<SseFrame<'a>> {
        let event = self.event.take();
        self.data.take().map(|data| SseFrame {
            event: event.map(Cow::Borrowed),
            data,
        })
    }

    fn read_line(&mut self, line: &'a str) -> Result<Option<SseFrame<'a>>, SseBodyError> {
        if line.len() > MAX_SSE_LINE_BYTES {
            return Err(SseBodyError::LineTooLong { length: line.len() });
        }
        match classify_line(line) {
            SseLine::Blank => return Ok(self.take_frame()),
            SseLine::Event(name) => self.event = Some(name),
            SseLine::Data(data) => self.push_data(data)?,
            SseLine::Comment | SseLine::Other => {}
        }
        Ok(None)
    }

    fn push_data(&mut self, line: &'a str) -> Result<(), SseBodyError> {
        let Some(data) = &mut self.data else {
            self.data = Some(Cow::Borrowed(line));
            return Ok(());
        };
        let length = data.len().saturating_add(1).saturating_add(line.len());
        if length > MAX_SSE_LINE_BYTES {
            return Err(SseBodyError::FrameTooLong { length });
        }
        let data = data.to_mut();
        data.push('\n');
        data.push_str(line);
        Ok(())
    }
}

impl<'a> Iterator for SseFrames<'a> {
    type Item = Result<SseFrame<'a>, SseBodyError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let Some(line) = self.lines.next() else {
                return self.take_frame().map(Ok);
            };
            if let Some(item) = self.read_line(line).transpose() {
                return Some(item);
            }
        }
    }
}

fn split_at_carriage_returns(line: &str) -> Split<'_, char> {
    line.split('\r')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frames(body: &str) -> Vec<(Option<String>, String)> {
        read_sse_body(body.as_bytes())
            .unwrap()
            .map(|frame| {
                let frame = frame.unwrap();
                (frame.event.map(Cow::into_owned), frame.data.into_owned())
            })
            .collect()
    }

    #[test]
    fn every_line_ending_splits_frames() {
        let body = concat!(
            ": keepalive\n",
            "event: first\r\n",
            "data: 1\r\n\r\n",
            "event: second\r",
            "data: 2\r\r",
            "id: 7\n",
            "data:3\n",
            "data:  4\n\n",
            "event: without data\n\n",
            "data: last",
        );
        assert_eq!(
            frames(body),
            [
                (Some("first".to_owned()), "1".to_owned()),
                (Some("second".to_owned()), "2".to_owned()),
                (None, "3\n 4".to_owned()),
                (None, "last".to_owned()),
            ]
        );
    }

    #[test]
    fn a_frame_with_one_data_line_is_borrowed() {
        let frame = read_sse_body(b"data: 1\n\n").unwrap().next().unwrap();
        assert!(matches!(frame.unwrap().data, Cow::Borrowed("1")));
    }

    #[test]
    fn size_limits_apply_after_the_earlier_frames() {
        let half = "x".repeat(MAX_SSE_LINE_BYTES / 2);
        let body = format!("data: 1\n\ndata: {half}\ndata: {half}\n\n");
        let mut frames = read_sse_body(body.as_bytes()).unwrap();
        assert!(frames.next().unwrap().is_ok());
        let error = frames.next().unwrap().unwrap_err();
        assert_eq!(
            error,
            SseBodyError::FrameTooLong {
                length: MAX_SSE_LINE_BYTES + 1
            }
        );
        assert_eq!(
            error.describe("Anthropic"),
            "Anthropic SSE frame data length 4194305 exceeds maximum allowed 4194304 bytes"
        );

        let line = "x".repeat(MAX_SSE_LINE_BYTES + 1);
        assert_eq!(
            read_sse_body(line.as_bytes()).unwrap().next(),
            Some(Err(SseBodyError::LineTooLong {
                length: MAX_SSE_LINE_BYTES + 1
            }))
        );
    }

    #[test]
    fn a_large_or_invalid_body_is_rejected() {
        let error = read_sse_body(&vec![b':'; MAX_SSE_BODY_BYTES + 1]).unwrap_err();
        assert_eq!(
            error.to_string(),
            "SSE body length 33554433 exceeds maximum allowed 33554432 bytes"
        );
        assert_eq!(
            read_sse_body(b"data: \xff").unwrap_err().describe("Name"),
            "SSE body is not valid UTF-8: invalid utf-8 sequence of 1 bytes from index 6"
        );
    }
}
