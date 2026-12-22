//! Frames of an SSE stream that arrives in chunks.

use std::{borrow::Cow, error::Error, fmt, str::Utf8Error};

use super::{SseFrame, SseLine, classify_line};

/// A line of an SSE stream that is not valid UTF-8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SseUtf8Error {
    /// Position of the first invalid byte in the whole stream.
    pub offset: usize,
    /// The error, with positions relative to the start of the line.
    pub line_error: Utf8Error,
    /// The stream ended in this line.
    pub in_last_line: bool,
    /// Length of the incomplete character at the end of the stream, or 0.
    pub truncated_bytes: usize,
}

impl fmt::Display for SseUtf8Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.truncated_bytes > 0 {
            write!(
                f,
                "SSE stream ended with {} truncated UTF-8 trailing byte(s)",
                self.truncated_bytes
            )
        } else {
            write!(
                f,
                "SSE stream contains invalid UTF-8 byte sequence at offset {}",
                self.offset
            )
        }
    }
}

impl Error for SseUtf8Error {}

/// Incremental SSE decoder that keeps raw bytes until a line is complete, so a multi-byte UTF-8
/// character can be split across chunks.
///
/// Call [`Self::push`] with each chunk and then [`Self::next_frame`] until it returns `None`. At
/// the end of the stream, call [`Self::finish`]. Stop at the first error.
///
/// The decoder has no size limits. The caller bounds the stream.
#[derive(Debug, Default)]
pub struct SseDecoder {
    buffer: Vec<u8>,
    /// Start of the first line in `buffer` that was not read yet.
    line_start: usize,
    /// Position in `buffer` up to which there is no complete line ending after `line_start`.
    scanned: usize,
    /// Number of stream bytes that are no longer in `buffer`.
    discarded: usize,
    frame: PendingFrame,
}

impl SseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of comment lines (keep-alives) seen so far.
    pub const fn comments_seen(&self) -> usize {
        self.frame.comments_seen
    }

    /// Add the next bytes of the stream.
    pub fn push(&mut self, chunk: &[u8]) {
        if self.line_start > 0 {
            self.buffer.drain(..self.line_start);
            self.discarded = self.discarded.saturating_add(self.line_start);
            self.scanned -= self.line_start;
            self.line_start = 0;
        }
        self.buffer.extend_from_slice(chunk);
    }

    /// Return the next complete frame, or `None` when more bytes are needed.
    pub fn next_frame(&mut self) -> Result<Option<SseFrame<'static>>, SseUtf8Error> {
        while let Some((line_end, next_line)) = self.find_line_ending() {
            let line_start = self.line_start;
            self.line_start = next_line;
            self.scanned = next_line;

            let bytes = self.buffer.get(line_start..line_end).unwrap_or_default();
            let line = std::str::from_utf8(bytes).map_err(|line_error| SseUtf8Error {
                offset: self
                    .discarded
                    .saturating_add(line_start)
                    .saturating_add(line_error.valid_up_to()),
                line_error,
                in_last_line: false,
                truncated_bytes: 0,
            })?;
            if let Some(frame) = self.frame.read_line(line) {
                return Ok(Some(frame));
            }
        }
        Ok(None)
    }

    /// Read a last line without a line ending, and return a last frame without a blank line after
    /// it.
    pub fn finish(&mut self) -> Result<Option<SseFrame<'static>>, SseUtf8Error> {
        let line_start = self.line_start;
        self.line_start = self.buffer.len();
        self.scanned = self.buffer.len();

        let tail = self.buffer.get(line_start..).unwrap_or_default();
        if !tail.is_empty() {
            let (bytes, has_ending) = match tail.strip_suffix(b"\r") {
                Some(bytes) => (bytes, true),
                None => (tail, false),
            };
            let line = std::str::from_utf8(bytes).map_err(|line_error| {
                let is_truncated = !has_ending && line_error.error_len().is_none();
                SseUtf8Error {
                    offset: self
                        .discarded
                        .saturating_add(line_start)
                        .saturating_add(line_error.valid_up_to()),
                    line_error,
                    in_last_line: true,
                    truncated_bytes: if is_truncated {
                        bytes.len() - line_error.valid_up_to()
                    } else {
                        0
                    },
                }
            })?;
            if let Some(frame) = self.frame.read_line(line) {
                return Ok(Some(frame));
            }
        }
        Ok(self.frame.take())
    }

    /// End of the current line and start of the next one.
    fn find_line_ending(&mut self) -> Option<(usize, usize)> {
        let rest = self.buffer.get(self.scanned..)?;
        let Some(offset) = rest.iter().position(|byte| matches!(byte, b'\n' | b'\r')) else {
            self.scanned = self.buffer.len();
            return None;
        };
        let line_end = self.scanned + offset;
        self.scanned = line_end;
        match self.buffer.get(line_end..)? {
            // The next chunk can start with the `\n` of a CRLF.
            [b'\r'] => None,
            [b'\r', b'\n', ..] => Some((line_end, line_end + 2)),
            _ => Some((line_end, line_end + 1)),
        }
    }
}

/// Fields of the frame that is being read.
#[derive(Debug, Default)]
struct PendingFrame {
    event: Option<String>,
    data: Option<String>,
    comments_seen: usize,
}

impl PendingFrame {
    fn read_line(&mut self, line: &str) -> Option<SseFrame<'static>> {
        match classify_line(line) {
            SseLine::Blank => return self.take(),
            SseLine::Comment => self.comments_seen = self.comments_seen.saturating_add(1),
            SseLine::Event(name) => self.event = Some(name.to_owned()),
            SseLine::Data(line) => {
                if let Some(data) = &mut self.data {
                    data.push('\n');
                    data.push_str(line);
                } else {
                    self.data = Some(line.to_owned());
                }
            }
            SseLine::Other => {}
        }
        None
    }

    fn take(&mut self) -> Option<SseFrame<'static>> {
        let event = self.event.take();
        self.data.take().map(|data| SseFrame {
            event: event.map(Cow::Owned),
            data: Cow::Owned(data),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{super::read_sse_body, *};

    fn decode(chunks: &[&[u8]]) -> Result<Vec<SseFrame<'static>>, SseUtf8Error> {
        let mut decoder = SseDecoder::new();
        let mut frames = Vec::new();
        for chunk in chunks {
            decoder.push(chunk);
            while let Some(frame) = decoder.next_frame()? {
                frames.push(frame);
            }
        }
        frames.extend(decoder.finish()?);
        Ok(frames)
    }

    #[test]
    fn frames_do_not_depend_on_the_chunk_size() {
        for body in [
            "event: a\ndata: 東京テスト🦀 café\n\ndata: 2\ndata: 3\n\n",
            "event: a\r\ndata: 1\r\n\r\n: ping\r\ndata: 世界\r\n\r\n",
            ": ping\r\rdata: 1\r\revent: b\rdata: 2\r\r",
            "event: dropped\n\ndata: 🚀 without an end",
            "data: 1\r",
        ] {
            let expected: Vec<_> = read_sse_body(body.as_bytes())
                .unwrap()
                .map(Result::unwrap)
                .collect();
            for size in 1..=body.len() {
                let chunks: Vec<&[u8]> = body.as_bytes().chunks(size).collect();
                assert_eq!(decode(&chunks).unwrap(), expected, "{body:?} by {size}");
            }
        }
    }

    #[test]
    fn a_frame_is_returned_as_soon_as_its_blank_line_ends() {
        let mut decoder = SseDecoder::new();
        decoder.push(b": ping\ndata: 1\n");
        assert_eq!(decoder.next_frame(), Ok(None));
        decoder.push(b"\ndata: 2");
        assert_eq!(decoder.next_frame().unwrap().unwrap().data, "1");
        assert_eq!(decoder.next_frame(), Ok(None));
        assert_eq!(decoder.comments_seen(), 1);
    }

    #[test]
    fn invalid_utf8_is_reported_with_its_position() {
        let error = decode(&[b"data: 1\n\nda", b"ta: \xff\n\n"]).unwrap_err();
        assert_eq!(error.offset, 15);
        assert!(!error.in_last_line);
        assert_eq!(
            error.to_string(),
            "SSE stream contains invalid UTF-8 byte sequence at offset 15"
        );
        assert_eq!(
            error.line_error.to_string(),
            "invalid utf-8 sequence of 1 bytes from index 6"
        );
    }

    #[test]
    fn a_character_cut_off_by_the_end_of_the_stream_is_reported() {
        let error = decode(&[b"data: \xf0\x9f\xa6"]).unwrap_err();
        assert!(error.in_last_line);
        assert_eq!(
            error.to_string(),
            "SSE stream ended with 3 truncated UTF-8 trailing byte(s)"
        );
    }
}
