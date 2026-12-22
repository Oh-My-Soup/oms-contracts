//! Separation of inline `<think>...</think>` reasoning from visible text.

use std::sync::Arc;

/// Optional callback invoked with live thinking/reasoning deltas.
pub type ThinkingCallback = Arc<dyn Fn(&str) + Send + Sync>;

const THINK_OPEN_TAG: &str = "<think>";
const THINK_CLOSE_TAG: &str = "</think>";
const MAX_LEADING_WS_HOLDBACK: usize = 16;

/// Output of a single [`ThinkTagStreamSplitter::push`] or [`ThinkTagStreamSplitter::finish`] step.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThinkSplitChunk {
    /// Reasoning/thinking characters extracted from inside `<think>...</think>`.
    pub thinking_delta: String,
    /// User-visible prose characters strictly free of leading `<think>...</think>` markup.
    pub text_delta: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SplitterState {
    /// Inspecting leading bytes of the text to detect optional whitespace + `<think>`.
    DetectStart,
    /// Streaming inside `<think>...</think>`, holding back only proper prefixes of `</think>`.
    InThink,
    /// Skipping immediate `\r`/`\n` newlines right after `</think>` before visible prose.
    SkipPostThinkNewlines,
    /// Streaming user-visible prose with zero holdback.
    Visible,
}

/// Bounded-holdback streaming state machine separating leading `<think>...</think>` reasoning
/// blocks from user-visible `TextDelta` across arbitrary chunk boundaries (including 1-byte
/// and multi-byte UTF-8 splits across SSE deltas).
#[derive(Debug, Clone)]
pub struct ThinkTagStreamSplitter {
    state: SplitterState,
    buf: String,
    saw_think_block: bool,
}

impl Default for ThinkTagStreamSplitter {
    fn default() -> Self {
        Self::new()
    }
}

impl ThinkTagStreamSplitter {
    /// Maximum bytes ever held back in `DetectStart` (`16 + 6 = 22`) or `InThink` (`7`).
    pub const MAX_HOLDBACK_BYTES: usize = MAX_LEADING_WS_HOLDBACK + THINK_OPEN_TAG.len() - 1;

    pub fn new() -> Self {
        Self {
            state: SplitterState::DetectStart,
            buf: String::new(),
            saw_think_block: false,
        }
    }

    /// Maximum number of bytes that can ever remain buffered between `push` calls.
    pub const fn max_holdback_bytes() -> usize {
        Self::MAX_HOLDBACK_BYTES
    }

    /// Current number of bytes buffered in the lookahead holdback buffer.
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` if a `<think>` block was detected on this stream.
    pub const fn saw_think_block(&self) -> bool {
        self.saw_think_block
    }

    /// Feed the next text fragment and emit all provably classified thinking and user-visible
    /// text characters immediately.
    pub fn push(&mut self, chunk: &str) -> ThinkSplitChunk {
        let mut out = ThinkSplitChunk::default();
        if chunk.is_empty() {
            return out;
        }

        let mut pending = chunk;
        while !pending.is_empty() {
            match self.state {
                SplitterState::DetectStart => {
                    self.buf.push_str(pending);
                    pending = "";

                    let trimmed = self.buf.trim_start_matches([' ', '\t', '\r', '\n']);
                    let ws_len = self.buf.len() - trimmed.len();

                    if trimmed.is_empty() {
                        if ws_len > MAX_LEADING_WS_HOLDBACK {
                            out.text_delta.push_str(&self.buf);
                            self.buf.clear();
                            self.state = SplitterState::Visible;
                        }
                        break;
                    }

                    if let Some(after_open) = trimmed.strip_prefix(THINK_OPEN_TAG) {
                        let remainder = after_open.to_owned();
                        self.buf.clear();
                        self.saw_think_block = true;
                        self.state = SplitterState::InThink;
                        if !remainder.is_empty() {
                            self.process_in_think(&remainder, &mut out);
                        }
                        break;
                    }

                    if THINK_OPEN_TAG.starts_with(trimmed) {
                        if ws_len > MAX_LEADING_WS_HOLDBACK {
                            // Flush excess leading whitespace while holding the potential
                            // `<think` prefix.
                            let prefix = self.buf.split_off(ws_len);
                            out.text_delta.push_str(&self.buf);
                            self.buf = prefix;
                        }
                        break;
                    }

                    // Definitely does NOT begin with `<think>`. Flush everything as visible text.
                    out.text_delta.push_str(&self.buf);
                    self.buf.clear();
                    self.state = SplitterState::Visible;
                }

                SplitterState::InThink => {
                    let slice = pending;
                    pending = "";
                    self.process_in_think(slice, &mut out);
                }

                SplitterState::SkipPostThinkNewlines => {
                    let stripped = pending.trim_start_matches(['\r', '\n']);
                    if stripped.is_empty() {
                        pending = "";
                    } else {
                        self.state = SplitterState::Visible;
                        pending = stripped;
                    }
                }

                SplitterState::Visible => {
                    out.text_delta.push_str(pending);
                    pending = "";
                }
            }
        }

        debug_assert!(
            self.buf.len() <= Self::MAX_HOLDBACK_BYTES,
            "ThinkTagStreamSplitter holdback {} exceeded bound {}",
            self.buf.len(),
            Self::MAX_HOLDBACK_BYTES
        );
        out
    }

    fn process_in_think(&mut self, incoming: &str, out: &mut ThinkSplitChunk) {
        self.buf.push_str(incoming);
        if let Some((thinking, after_close)) = self.buf.split_once(THINK_CLOSE_TAG) {
            out.thinking_delta.push_str(thinking);
            self.state = SplitterState::SkipPostThinkNewlines;
            let stripped = after_close.trim_start_matches(['\r', '\n']);
            if !stripped.is_empty() {
                self.state = SplitterState::Visible;
                out.text_delta.push_str(stripped);
            }
            self.buf.clear();
            return;
        }

        // Compute longest suffix of `self.buf` that is a proper prefix of `</think>`.
        let holdback = longest_close_tag_prefix_suffix(&self.buf);
        let emit_end = self.buf.len() - holdback;
        if emit_end > 0 {
            let tail = self.buf.split_off(emit_end);
            out.thinking_delta.push_str(&self.buf);
            self.buf = tail;
        }
    }

    /// Flush any remaining held-back bytes at stream EOF.
    pub fn finish(&mut self) -> ThinkSplitChunk {
        let mut out = ThinkSplitChunk::default();
        match self.state {
            SplitterState::DetectStart => {
                if !self.buf.is_empty() {
                    out.text_delta.push_str(&self.buf);
                    self.buf.clear();
                }
            }
            SplitterState::InThink => {
                if !self.buf.is_empty() {
                    out.thinking_delta.push_str(&self.buf);
                    self.buf.clear();
                }
            }
            SplitterState::SkipPostThinkNewlines | SplitterState::Visible => {}
        }
        self.state = SplitterState::Visible;
        out
    }
}

fn longest_close_tag_prefix_suffix(text: &str) -> usize {
    let close_bytes = THINK_CLOSE_TAG.as_bytes();
    let max_len = text.len().min(close_bytes.len() - 1);
    for suffix_len in (1..=max_len).rev() {
        let split_at = text.len() - suffix_len;
        if text.is_char_boundary(split_at)
            && text.as_bytes().get(split_at..) == close_bytes.get(..suffix_len)
        {
            return suffix_len;
        }
    }
    0
}

/// Strip a leading `<think>...</think>` block (if present) from historical assistant text.
pub fn strip_leading_think_tags(text: &str) -> String {
    let mut splitter = ThinkTagStreamSplitter::new();
    let mut visible = splitter.push(text).text_delta;
    visible.push_str(&splitter.finish().text_delta);
    visible
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Thinking and visible text of `text` when it arrives in pieces of `size` characters.
    fn split(text: &str, size: usize) -> (String, String) {
        let mut splitter = ThinkTagStreamSplitter::new();
        let mut thinking = String::new();
        let mut visible = String::new();
        let scalars: Vec<char> = text.chars().collect();
        for piece in scalars.chunks(size) {
            let part = splitter.push(&piece.iter().collect::<String>());
            assert!(splitter.buffered_len() <= ThinkTagStreamSplitter::max_holdback_bytes());
            thinking.push_str(&part.thinking_delta);
            visible.push_str(&part.text_delta);
        }
        let end = splitter.finish();
        thinking.push_str(&end.thinking_delta);
        visible.push_str(&end.text_delta);
        (thinking, visible)
    }

    #[test]
    fn tags_are_found_at_every_split() {
        let many_spaces = " ".repeat(MAX_LEADING_WS_HOLDBACK + 1);
        let late_tag = format!("{many_spaces}<think>a</think>");
        for (text, thinking, visible) in [
            (
                "  \n<think> Deep thought </think>\n\nVisible prose mentioning `<think>` inline.",
                " Deep thought ",
                "Visible prose mentioning `<think>` inline.",
            ),
            (
                "<think>東京テスト✨</thi</think>\nこんにちは🦀",
                "東京テスト✨</thi",
                "こんにちは🦀",
            ),
            ("<think>never closed</thi", "never closed</thi", ""),
            ("<think></think>\r\n", "", ""),
            ("  <thin", "", "  <thin"),
            ("no tag <think>a</think>", "", "no tag <think>a</think>"),
        ] {
            for size in 1..=15 {
                assert_eq!(
                    split(text, size),
                    (thinking.to_owned(), visible.to_owned()),
                    "{text:?} by {size}"
                );
            }
        }
        // Too much leading whitespace ends the search for a tag.
        assert_eq!(split(&late_tag, 1), (String::new(), late_tag.clone()));
    }

    #[test]
    fn only_a_leading_block_is_stripped_from_history() {
        assert_eq!(
            strip_leading_think_tags("<think>a</think>\nb <think>c</think>"),
            "b <think>c</think>"
        );
        assert_eq!(strip_leading_think_tags("plain"), "plain");
    }
}
