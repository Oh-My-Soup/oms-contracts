//! Bounded Markdown fence trackers for user-facing code blocks and leaked ```` ```thinking ````
//! sections (`CS-37`).

/// Maximum bytes held back while disambiguating a line-start fence inside ```` ```thinking ````.
const MAX_FENCE_CANDIDATE_BYTES: usize = 64;

/// Maximum contiguous backtick/tilde run length tracked as a Markdown fence opener.
pub(super) const MAX_FENCE_RUN_LEN: usize = 32;

/// Result of advancing [`VisibleFenceTracker`] by one byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum VisibleFenceAdvance {
    /// Stay inside the fenced code block.
    Continue,
    /// The `\n` that terminates a valid closing fence line was just consumed.
    Closed,
    /// A backtick appeared on the opening line of a backtick fence (forbidden by `CommonMark` §4.5),
    /// so the opening run of `ticks` backticks is actually an inline code span delimiter.
    InlineBacktickFallback { ticks: usize },
}

/// Zero-buffer line-level closing-fence tracker for user-facing Markdown fenced code blocks
/// (```` ``` ```` and `~~~`) and nested code fences inside ```` ```thinking ````.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct VisibleFenceTracker {
    fence_char: u8,
    fence_len: usize,
    phase: LinePhase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinePhase {
    /// Still scanning the opening fence's info string until its terminating `\n`.
    OpeningLine,
    /// At line start; `0..=3` leading ASCII spaces observed so far.
    LeadingSpaces(u8),
    /// Reading a contiguous run of `fence_char` at line start.
    FenceRun(usize),
    /// Reading trailing horizontal whitespace (`' '`, `'\t'`, `'\r'`) after a fence run of `len`.
    TrailingWs(usize),
    /// Line can no longer be a closing fence; wait for `\n`.
    Body,
}

impl VisibleFenceTracker {
    /// Create a tracker for an already-opened code fence.
    ///
    /// Pass `on_opening_line = true` when the opening backticks/tildes were just consumed and
    /// their trailing info string has not yet ended with `\n`.
    pub(super) const fn new(fence_char: u8, fence_len: usize, on_opening_line: bool) -> Self {
        Self {
            fence_char,
            fence_len,
            phase: if on_opening_line {
                LinePhase::OpeningLine
            } else {
                LinePhase::LeadingSpaces(0)
            },
        }
    }

    /// Advance by one byte, reporting whether the fence stays open, closes on a valid closing
    /// fence line, or must fall back to an inline code span due to a backtick in a backtick
    /// fence's opening info string (`CommonMark` §4.5).
    pub(super) fn advance_byte(&mut self, byte: u8) -> VisibleFenceAdvance {
        match self.phase {
            LinePhase::OpeningLine => {
                if byte == b'\n' {
                    self.phase = LinePhase::LeadingSpaces(0);
                    VisibleFenceAdvance::Continue
                } else if self.fence_char == b'`' && byte == b'`' {
                    VisibleFenceAdvance::InlineBacktickFallback {
                        ticks: self.fence_len,
                    }
                } else {
                    VisibleFenceAdvance::Continue
                }
            }
            LinePhase::Body => {
                if byte == b'\n' {
                    self.phase = LinePhase::LeadingSpaces(0);
                }
                VisibleFenceAdvance::Continue
            }
            LinePhase::LeadingSpaces(spaces) => {
                if byte == b' ' && spaces < 3 {
                    self.phase = LinePhase::LeadingSpaces(spaces.saturating_add(1));
                } else if byte == self.fence_char {
                    self.phase = LinePhase::FenceRun(1);
                } else if byte == b'\n' {
                    self.phase = LinePhase::LeadingSpaces(0);
                } else {
                    self.phase = LinePhase::Body;
                }
                VisibleFenceAdvance::Continue
            }
            LinePhase::FenceRun(run) => {
                if byte == self.fence_char {
                    self.phase = LinePhase::FenceRun(run.saturating_add(1));
                    VisibleFenceAdvance::Continue
                } else if matches!(byte, b' ' | b'\t' | b'\r') {
                    self.phase = LinePhase::TrailingWs(run);
                    VisibleFenceAdvance::Continue
                } else if byte == b'\n' {
                    self.phase = LinePhase::LeadingSpaces(0);
                    if run >= self.fence_len {
                        VisibleFenceAdvance::Closed
                    } else {
                        VisibleFenceAdvance::Continue
                    }
                } else {
                    self.phase = LinePhase::Body;
                    VisibleFenceAdvance::Continue
                }
            }
            LinePhase::TrailingWs(run) => {
                if matches!(byte, b' ' | b'\t' | b'\r') {
                    VisibleFenceAdvance::Continue
                } else if byte == b'\n' {
                    self.phase = LinePhase::LeadingSpaces(0);
                    if run >= self.fence_len {
                        VisibleFenceAdvance::Closed
                    } else {
                        VisibleFenceAdvance::Continue
                    }
                } else {
                    self.phase = LinePhase::Body;
                    VisibleFenceAdvance::Continue
                }
            }
        }
    }
}

/// Outcome of one step inside [`FencedThinkingState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FencedStep {
    /// Emitted or consumed progress; keep running the healer loop.
    Continue,
    /// Need more bytes before deciding a bounded line-start fence candidate.
    Hold,
    /// Closing fence consumed; remaining bytes in `buf` belong to visible prose.
    Closed,
}

/// Nested-fence-aware bounded state machine for a leaked ```` ```thinking ```` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FencedThinkingState {
    at_line_start: bool,
    inner: Option<VisibleFenceTracker>,
}

impl FencedThinkingState {
    pub(super) const fn new() -> Self {
        Self {
            at_line_start: true,
            inner: None,
        }
    }

    /// Consume as much of `buf` as provably classified, appending reasoning to `thinking_out`.
    pub(super) fn step(
        &mut self,
        buf: &mut String,
        final_eof: bool,
        thinking_out: &mut String,
    ) -> FencedStep {
        if buf.is_empty() {
            return if final_eof {
                FencedStep::Closed
            } else {
                FencedStep::Hold
            };
        }

        if let Some(mut tracker) = self.inner {
            // Inside a nested language-tagged fence, every byte is thinking content. Emit eagerly
            // while watching for the nested closing fence line.
            let bytes = buf.as_bytes();
            let mut closed_at = None;
            for (idx, &byte) in bytes.iter().enumerate() {
                if matches!(tracker.advance_byte(byte), VisibleFenceAdvance::Closed) {
                    closed_at = Some(idx.saturating_add(1));
                    break;
                }
            }
            if let Some(end) = closed_at {
                if let Some(piece) = buf.get(..end) {
                    thinking_out.push_str(piece);
                }
                buf.drain(..end);
                self.inner = None;
                self.at_line_start = true;
                return FencedStep::Continue;
            }
            self.inner = Some(tracker);
            thinking_out.push_str(buf);
            buf.clear();
            return if final_eof {
                FencedStep::Closed
            } else {
                FencedStep::Hold
            };
        }

        if !self.at_line_start {
            if let Some(nl) = buf.find('\n') {
                let end = nl.saturating_add(1);
                if let Some(piece) = buf.get(..end) {
                    thinking_out.push_str(piece);
                }
                buf.drain(..end);
                self.at_line_start = true;
                return FencedStep::Continue;
            }
            thinking_out.push_str(buf);
            buf.clear();
            return if final_eof {
                FencedStep::Closed
            } else {
                FencedStep::Hold
            };
        }

        // At top-level line start: inspect up to 3 leading spaces followed by potential fence.
        let bytes = buf.as_bytes();
        let spaces = bytes
            .iter()
            .take(3)
            .take_while(|byte| **byte == b' ')
            .count();
        let Some(&lead) = bytes.get(spaces) else {
            // Only 1..=3 leading spaces so far.
            if final_eof {
                thinking_out.push_str(buf);
                buf.clear();
                return FencedStep::Closed;
            }
            return FencedStep::Hold;
        };

        if lead == b'~' {
            return self.handle_tilde_candidate(buf, spaces, final_eof, thinking_out);
        }
        if lead != b'`' {
            self.at_line_start = false;
            return FencedStep::Continue;
        }

        let after_spaces = bytes.get(spaces..).unwrap_or_default();
        let ticks = after_spaces
            .iter()
            .take(MAX_FENCE_RUN_LEN)
            .take_while(|byte| **byte == b'`')
            .count();
        let ticks_end = spaces.saturating_add(ticks);

        if ticks_end == buf.len() && ticks < MAX_FENCE_RUN_LEN && !final_eof {
            return FencedStep::Hold;
        }
        if ticks < 3 {
            if let Some(prefix) = buf.get(..ticks_end) {
                thinking_out.push_str(prefix);
            }
            buf.drain(..ticks_end);
            self.at_line_start = false;
            return FencedStep::Continue;
        }

        // We have >= 3 backticks at top-level line start. Inspect info string within the same
        // bounded candidate window regardless of whether `\n` has already arrived.
        let rest = buf.get(ticks_end..).unwrap_or_default();
        if let Some(nl_rel) = rest.find('\n') {
            let close_end = ticks_end.saturating_add(nl_rel);
            if close_end <= MAX_FENCE_CANDIDATE_BYTES {
                let raw_info = rest.get(..nl_rel).unwrap_or_default();
                let line_info = raw_info.strip_suffix('\r').unwrap_or(raw_info);
                if is_horizontal_ws(line_info) {
                    // Bare close fence line: consume fence + whitespace, leaving `\n` for visible
                    // text.
                    buf.drain(..close_end);
                    return FencedStep::Closed;
                }
                if is_language_token(line_info) {
                    // Language-tagged inner code fence opener inside thinking.
                    let line_end = close_end.saturating_add(1);
                    if let Some(line) = buf.get(..line_end) {
                        thinking_out.push_str(line);
                    }
                    buf.drain(..line_end);
                    self.inner = Some(VisibleFenceTracker::new(b'`', ticks, false));
                    self.at_line_start = true;
                    return FencedStep::Continue;
                }
            }
            // Oversized candidate or prose after ``` on the same line: inline close followed by
            // visible reply.
            buf.drain(..ticks_end);
            return FencedStep::Closed;
        }

        // No newline yet.
        let trimmed_cr = rest.strip_suffix('\r').unwrap_or(rest);
        if final_eof {
            if buf.len() <= MAX_FENCE_CANDIDATE_BYTES && is_horizontal_ws(trimmed_cr) {
                buf.clear();
            } else {
                buf.drain(..ticks_end);
            }
            return FencedStep::Closed;
        }

        if buf.len() <= MAX_FENCE_CANDIDATE_BYTES
            && (is_horizontal_ws(trimmed_cr) || is_language_token(trimmed_cr))
        {
            return FencedStep::Hold;
        }

        // Oversized candidate or non-language-token tail (e.g. ```Visible reply): close thinking
        // immediately.
        buf.drain(..ticks_end);
        FencedStep::Closed
    }

    fn handle_tilde_candidate(
        &mut self,
        buf: &mut String,
        spaces: usize,
        final_eof: bool,
        thinking_out: &mut String,
    ) -> FencedStep {
        let after_spaces = buf.as_bytes().get(spaces..).unwrap_or_default();
        let tildes = after_spaces
            .iter()
            .take(MAX_FENCE_RUN_LEN)
            .take_while(|byte| **byte == b'~')
            .count();
        let tildes_end = spaces.saturating_add(tildes);

        if tildes_end == buf.len() && tildes < MAX_FENCE_RUN_LEN && !final_eof {
            return FencedStep::Hold;
        }
        if tildes >= 3 {
            if let Some(prefix) = buf.get(..tildes_end) {
                thinking_out.push_str(prefix);
            }
            buf.drain(..tildes_end);
            self.inner = Some(VisibleFenceTracker::new(b'~', tildes, true));
            self.at_line_start = false;
            return FencedStep::Continue;
        }
        if let Some(prefix) = buf.get(..tildes_end) {
            thinking_out.push_str(prefix);
        }
        buf.drain(..tildes_end);
        self.at_line_start = false;
        FencedStep::Continue
    }
}

/// Parse a `CommonMark` line-start code fence run (`0..=3` ASCII spaces followed by at least three
/// backticks or tildes), returning `(fence_char, run_len, trailing_slice_without_cr)`.
fn parse_fence_run(line: &str) -> Option<(u8, usize, &str)> {
    let trimmed_cr = line.strip_suffix('\r').unwrap_or(line);
    let bytes = trimmed_cr.as_bytes();
    let spaces = bytes
        .iter()
        .take(4)
        .take_while(|byte| **byte == b' ')
        .count();
    if spaces > 3 {
        return None;
    }
    let &fence_char = bytes.get(spaces)?;
    if fence_char != b'`' && fence_char != b'~' {
        return None;
    }
    let run = bytes
        .get(spaces..)?
        .iter()
        .take_while(|byte| **byte == fence_char)
        .count();
    if run < 3 {
        return None;
    }
    let rest = trimmed_cr
        .get(spaces.saturating_add(run)..)
        .unwrap_or_default();
    Some((fence_char, run, rest))
}

/// Compute sorted, non-overlapping byte ranges of `CommonMark` fenced code blocks in `text`.
///
/// Each closed range spans from the start of the opening fence line through the end of the closing
/// fence line (excluding any trailing `\r\n` or `\n` line terminator). An unclosed line-start
/// fenced code block extends to `text.len()`.
pub(super) fn compute_fence_ranges(text: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut open_fence: Option<(u8, usize, usize)> = None;
    let mut line_start = 0;
    while line_start <= text.len() {
        let rest = text.get(line_start..).unwrap_or_default();
        let newline = rest.find('\n');
        let line_end = match newline {
            Some(rel) => line_start.saturating_add(rel),
            None => text.len(),
        };
        let line = text.get(line_start..line_end).unwrap_or_default();
        if let Some((fence_char, run, after_fence)) = parse_fence_run(line) {
            if let Some((open_char, open_len, fence_start)) = open_fence {
                if fence_char == open_char && run >= open_len && is_horizontal_ws(after_fence) {
                    let fence_end = if newline.is_some() && line.ends_with('\r') {
                        line_end.saturating_sub(1)
                    } else {
                        line_end
                    };
                    ranges.push((fence_start, fence_end));
                    open_fence = None;
                }
            } else if fence_char == b'~' || !after_fence.contains('`') {
                open_fence = Some((fence_char, run, line_start));
            }
        }
        let Some(rel) = newline else {
            break;
        };
        line_start = line_start.saturating_add(rel).saturating_add(1);
    }
    if let Some((_, _, fence_start)) = open_fence {
        ranges.push((fence_start, text.len()));
    }
    ranges
}

/// True when `info` contains only ASCII horizontal spaces/tabs (including empty string).
fn is_horizontal_ws(info: &str) -> bool {
    info.bytes().all(|byte| matches!(byte, b' ' | b'\t'))
}

/// True when `info` is a single language-tag token (e.g. `rs`, `python`, `c++`, `tool_code`).
fn is_language_token(info: &str) -> bool {
    !info.is_empty()
        && info
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'#' | b'-'))
}
