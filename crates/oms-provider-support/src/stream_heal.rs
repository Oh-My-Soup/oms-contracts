//! Streaming markup healing and leaked-thinking / Harmony / `DSML` filtering (`CS-35`, `CS-37`).
//!
//! [`StreamMarkupHealer`] is a pure-Rust, bounded-holdback streaming state machine that:
//!
//! - Detects and strips leaked internal markup tokens (`<|channel|>analysis<|message|>`,
//!   `<|end|>`, `<|start|>assistant`, `<｜DSML｜...>` / `<|DSML|...>` tags, `DeepSeek` chat-template
//!   tokens, stray `</think>` / `</thinking>` / `</scratchpad>` / `<channel|>` wrappers) even when
//!   split arbitrarily across 1-byte or multi-byte UTF-8 chunk boundaries.
//! - Routes leaked reasoning sections (`<think>`, `<thinking>`, `<scratchpad>`,
//!   ```` ```thinking ````, `<|channel>thought`, Harmony `analysis`) cleanly into thinking deltas
//!   and optional [`ThinkingCallback`]s rather than visible assistant text.
//! - Treats thinking tags as markup only at the start of a message, before any visible text. Later
//!   tags belong to the answer and stay unchanged.
//! - Preserves valid user-facing Markdown fenced code blocks (```` ``` ```` and `~~~`) and inline
//!   code spans verbatim so legitimate discussions of markup tags are never corrupted.
//! - Maintains a strictly bounded holdback buffer (`<= MAX_HOLDBACK_BYTES`, `CS-37`) with exact
//!   [`StreamMarkupHealer::flush`] semantics at stream EOF.

mod dsml;
mod engine;
mod fenced;
mod harmony;

#[cfg(test)]
mod tests;

use std::fmt;

use self::{
    dsml::DsmlEnvelopeKind,
    engine::{
        GEMMA_THOUGHT_CLOSE, HARMONY_BODY_CLOSERS, SCRATCHPAD_CLOSE, THINK_CLOSE, THINKING_CLOSE,
    },
    fenced::{FencedThinkingState, VisibleFenceTracker},
};
pub use self::{
    dsml::{strip_dsml_argument_leak, strip_dsml_tool_markup},
    harmony::{
        HarmonyLeakDetection, HarmonySignal, HarmonySignalClass, HarmonySurface,
        detect_harmony_leak, escape_harmony_control_tokens, escape_harmony_control_tokens_in_json,
    },
};
use crate::think_tags::ThinkingCallback;

/// Bounded slice step when ingesting a single large `&str` in [`StreamMarkupHealer::push`] so
/// internal scratch buffers never grow proportionally to an oversized caller chunk (`CS-37`).
const STREAM_INGEST_STEP_BYTES: usize = 4_096;

/// Policy controlling how leaked `DeepSeek` `DSML` and template markup is handled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum DsmlHealMode {
    /// Leave `DSML` and `DeepSeek` template tags untouched.
    Disabled,
    /// Strip individual leaked `DSML` / template tags while preserving surrounding prose.
    TagsOnly,
    /// Strip both leaked `DSML` / template tags and full `<｜DSML｜tool_calls>` /
    /// `<｜DSML｜function_calls>` envelope bodies (default).
    #[default]
    TagsAndEnvelopes,
}

/// Configuration for [`StreamMarkupHealer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamHealConfig {
    /// Route leaked reasoning blocks (`<think>`, `<thinking>`, `<scratchpad>`,
    /// ```` ```thinking ````, `<|channel>thought`) at the start of a message and Harmony
    /// `analysis` messages into thinking output.
    pub heal_thinking_blocks: bool,
    /// Strip leaked Harmony control tokens and headers (`<|start|>assistant`, `<|end|>`, etc.).
    pub strip_harmony_tokens: bool,
    /// Strip stray closing reasoning tags (`</think>`, `</thinking>`, `</scratchpad>`,
    /// `<channel|>`) at the start of a message when no matching reasoning block is open.
    pub strip_stray_thinking_closers: bool,
    /// Policy for leaked `DeepSeek` `DSML` and chat-template tokens.
    pub dsml_mode: DsmlHealMode,
}

impl Default for StreamHealConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamHealConfig {
    /// Default configuration enabling thinking-block healing, Harmony token stripping, stray
    /// closer stripping, and full `DSML` envelope stripping.
    pub const fn new() -> Self {
        Self {
            heal_thinking_blocks: true,
            strip_harmony_tokens: true,
            strip_stray_thinking_closers: true,
            dsml_mode: DsmlHealMode::TagsAndEnvelopes,
        }
    }

    /// Enable or disable routing leaked reasoning blocks into thinking output.
    pub const fn with_heal_thinking_blocks(mut self, enabled: bool) -> Self {
        self.heal_thinking_blocks = enabled;
        self
    }

    /// Enable or disable stripping leaked Harmony control/channel tokens.
    pub const fn with_strip_harmony_tokens(mut self, enabled: bool) -> Self {
        self.strip_harmony_tokens = enabled;
        self
    }

    /// Enable or disable stripping stray closing reasoning tags outside open thinking blocks.
    pub const fn with_strip_stray_thinking_closers(mut self, enabled: bool) -> Self {
        self.strip_stray_thinking_closers = enabled;
        self
    }

    /// Configure the [`DsmlHealMode`].
    pub const fn with_dsml_mode(mut self, mode: DsmlHealMode) -> Self {
        self.dsml_mode = mode;
        self
    }
}

/// Output emitted by one [`StreamMarkupHealer::push`], [`StreamMarkupHealer::push_bytes`], or
/// [`StreamMarkupHealer::flush`] step.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamHealChunk {
    /// Reasoning text routed out of leaked thinking/analysis blocks.
    pub thinking_delta: String,
    /// Clean user-visible assistant prose and Markdown code free of leaked internal markup.
    pub text_delta: String,
    /// Number of leaked internal markup tokens or envelopes stripped during this step.
    pub stripped_tokens: usize,
    /// `true` if a stray reasoning close tag (e.g. bare `</think>`) appeared outside an open
    /// reasoning block during this step.
    pub saw_stray_thinking_close: bool,
}

impl StreamHealChunk {
    fn merge(&mut self, other: &Self) {
        self.thinking_delta.push_str(&other.thinking_delta);
        self.text_delta.push_str(&other.text_delta);
        self.stripped_tokens = self.stripped_tokens.saturating_add(other.stripped_tokens);
        self.saw_stray_thinking_close |= other.saw_stray_thinking_close;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThinkingTagKind {
    Think,
    Thinking,
    Scratchpad,
    GemmaThought,
    HarmonyAnalysis,
}

impl ThinkingTagKind {
    const fn closers(self) -> &'static [&'static str] {
        match self {
            Self::Think => &[THINK_CLOSE],
            Self::Thinking => &[THINKING_CLOSE],
            Self::Scratchpad => &[SCRATCHPAD_CLOSE],
            Self::GemmaThought => &[GEMMA_THOUGHT_CLOSE],
            Self::HarmonyAnalysis => HARMONY_BODY_CLOSERS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HarmonyHeaderOrigin {
    Start,
    Channel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HealerState {
    VisibleProse,
    VisibleInlineCode {
        ticks: usize,
        saw_newline_ws: bool,
    },
    VisibleFencedCode {
        tracker: VisibleFenceTracker,
    },
    InThinkingTag(ThinkingTagKind),
    InFencedThinking(FencedThinkingState),
    HarmonyHeader {
        origin: HarmonyHeaderOrigin,
    },
    HarmonyToolBody,
    InDsmlEnvelope {
        close_kind: DsmlEnvelopeKind,
        saw_newline_ws: bool,
    },
}

/// Pure-Rust bounded-holdback streaming state machine healing leaked reasoning blocks, Harmony
/// control tokens, and `DeepSeek` `DSML` / template markup out of visible assistant text.
#[derive(Clone)]
pub struct StreamMarkupHealer {
    config: StreamHealConfig,
    state: HealerState,
    buf: String,
    line_indent: Option<usize>,
    escaped: bool,
    /// Whether this message already has visible text, so that thinking tags no longer count.
    saw_visible_text: bool,
    stripped_token_count: usize,
    utf8_pending: [u8; 4],
    utf8_pending_len: usize,
    thinking_callback: Option<ThinkingCallback>,
}

impl fmt::Debug for StreamMarkupHealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamMarkupHealer")
            .field("config", &self.config)
            .field("state", &self.state)
            .field("buffered_len", &self.buffered_len())
            .field("stripped_token_count", &self.stripped_token_count)
            .field("has_thinking_callback", &self.thinking_callback.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for StreamMarkupHealer {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamMarkupHealer {
    /// Compile-time strict upper bound on bytes retained in the holdback buffer between calls
    /// (`CS-37`). Covers the longest possible partial `DSML` tag (`< 192` bytes) plus at most 3
    /// pending multi-byte UTF-8 continuation bytes.
    pub const MAX_HOLDBACK_BYTES: usize = 256;

    /// Construct a healer with [`StreamHealConfig::default`].
    pub fn new() -> Self {
        Self::with_config(StreamHealConfig::default())
    }

    /// Construct a healer with explicit [`StreamHealConfig`].
    pub fn with_config(config: StreamHealConfig) -> Self {
        Self {
            config,
            state: HealerState::VisibleProse,
            buf: String::new(),
            line_indent: Some(0),
            escaped: false,
            saw_visible_text: false,
            stripped_token_count: 0,
            utf8_pending: [0; 4],
            utf8_pending_len: 0,
            thinking_callback: None,
        }
    }

    /// Attach a [`ThinkingCallback`] invoked whenever healed reasoning deltas are emitted.
    pub fn with_thinking_callback(mut self, callback: ThinkingCallback) -> Self {
        self.thinking_callback = Some(callback);
        self
    }

    /// Maximum bytes that can ever remain buffered between calls.
    pub const fn max_holdback_bytes() -> usize {
        Self::MAX_HOLDBACK_BYTES
    }

    /// Current bytes held back in the lookahead buffer (including any incomplete UTF-8 prefix).
    pub fn buffered_len(&self) -> usize {
        self.buf.len().saturating_add(self.utf8_pending_len)
    }

    /// Returns `true` while currently routing stream deltas into a reasoning/thinking section.
    pub const fn in_thinking(&self) -> bool {
        matches!(
            self.state,
            HealerState::InThinkingTag(_) | HealerState::InFencedThinking(_)
        )
    }

    /// Cumulative number of leaked internal tokens or envelopes stripped across the stream.
    pub const fn stripped_token_count(&self) -> usize {
        self.stripped_token_count
    }

    /// Reset all stream state and buffers for reuse (retaining config and callback).
    pub fn reset(&mut self) {
        self.state = HealerState::VisibleProse;
        self.buf.clear();
        self.line_indent = Some(0);
        self.escaped = false;
        self.saw_visible_text = false;
        self.stripped_token_count = 0;
        self.utf8_pending = [0; 4];
        self.utf8_pending_len = 0;
    }

    /// Feed a UTF-8 text chunk and emit all provably classified thinking and visible text deltas.
    pub fn push(&mut self, chunk: &str) -> StreamHealChunk {
        let mut out = StreamHealChunk::default();
        if self.utf8_pending_len > 0 {
            self.flush_incomplete_utf8(&mut out);
        }
        let part = self.push_str_internal(chunk);
        out.merge(&part);
        self.dispatch_thinking_callback(&out.thinking_delta);
        debug_assert!(
            self.buffered_len() <= Self::MAX_HOLDBACK_BYTES,
            "StreamMarkupHealer holdback {} exceeded bound {}",
            self.buffered_len(),
            Self::MAX_HOLDBACK_BYTES
        );
        out
    }

    /// Feed raw bytes (including arbitrary 1-byte chunks splitting multi-byte UTF-8 sequences such
    /// as `｜` U+FF5C), assembling valid UTF-8 incrementally without panicking (`CS-35`).
    pub fn push_bytes(&mut self, bytes: &[u8]) -> StreamHealChunk {
        let mut out = StreamHealChunk::default();
        if bytes.is_empty() {
            return out;
        }
        let mut cursor = bytes;

        if self.utf8_pending_len > 0 {
            while !cursor.is_empty() && self.utf8_pending_len < 4 {
                let Some((&first, rest)) = cursor.split_first() else {
                    break;
                };
                if let Some(slot) = self.utf8_pending.get_mut(self.utf8_pending_len) {
                    *slot = first;
                }
                self.utf8_pending_len = self.utf8_pending_len.saturating_add(1);
                cursor = rest;

                if self.drain_utf8_pending(&mut out) {
                    break;
                }
            }
        }

        while !cursor.is_empty() {
            match std::str::from_utf8(cursor) {
                Ok(valid) => {
                    let part = self.push_str_internal(valid);
                    out.merge(&part);
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        if let Some(valid_bytes) = cursor.get(..valid_up_to) {
                            if let Ok(valid_str) = std::str::from_utf8(valid_bytes) {
                                let part = self.push_str_internal(valid_str);
                                out.merge(&part);
                            }
                        }
                    }
                    let remaining = cursor.get(valid_up_to..).unwrap_or_default();
                    if let Some(err_len) = err.error_len() {
                        self.buf.push('\u{FFFD}');
                        self.consume(false, &mut out);
                        cursor = remaining.get(err_len..).unwrap_or_default();
                    } else {
                        self.utf8_pending_len = 0;
                        for &byte in remaining.iter().take(3) {
                            if let Some(slot) = self.utf8_pending.get_mut(self.utf8_pending_len) {
                                *slot = byte;
                                self.utf8_pending_len = self.utf8_pending_len.saturating_add(1);
                            }
                        }
                        break;
                    }
                }
            }
        }

        self.dispatch_thinking_callback(&out.thinking_delta);
        debug_assert!(
            self.buffered_len() <= Self::MAX_HOLDBACK_BYTES,
            "StreamMarkupHealer holdback {} exceeded bound {}",
            self.buffered_len(),
            Self::MAX_HOLDBACK_BYTES
        );
        out
    }

    /// Flush all held-back bytes cleanly at stream EOF.
    ///
    /// Partial non-matching tags flush as visible text; unterminated thinking sections flush as
    /// thinking deltas; unterminated `DSML` envelopes discard cleanly without leaking markup.
    pub fn flush(&mut self) -> StreamHealChunk {
        let mut out = StreamHealChunk::default();
        if self.utf8_pending_len > 0 {
            self.flush_incomplete_utf8(&mut out);
        }
        self.consume(true, &mut out);
        self.dispatch_thinking_callback(&out.thinking_delta);
        out
    }

    fn push_str_internal(&mut self, chunk: &str) -> StreamHealChunk {
        let mut out = StreamHealChunk::default();
        if chunk.is_empty() {
            return out;
        }
        let mut offset = 0;
        while offset < chunk.len() {
            let Some(remaining) = chunk.get(offset..) else {
                break;
            };
            let take = if remaining.len() <= STREAM_INGEST_STEP_BYTES {
                remaining.len()
            } else {
                let mut cut = STREAM_INGEST_STEP_BYTES.min(remaining.len());
                while cut > 0 && !remaining.is_char_boundary(cut) {
                    cut = cut.saturating_sub(1);
                }
                if cut > 0 {
                    cut
                } else {
                    remaining.chars().next().map_or(0, char::len_utf8)
                }
            };
            if take == 0 {
                break;
            }
            let Some(piece) = remaining.get(..take) else {
                break;
            };
            self.buf.push_str(piece);
            self.consume(false, &mut out);
            offset = offset.saturating_add(take);
        }
        out
    }

    fn flush_incomplete_utf8(&mut self, out: &mut StreamHealChunk) {
        let _ = self.drain_utf8_pending(out);
        if self.utf8_pending_len > 0 {
            self.utf8_pending_len = 0;
            self.buf.push('\u{FFFD}');
            self.consume(false, out);
        }
    }

    /// Resolve any completed valid UTF-8 prefix or invalid byte sequence inside `utf8_pending`.
    /// Returns `true` once `utf8_pending` is completely drained (`utf8_pending_len == 0`).
    fn drain_utf8_pending(&mut self, out: &mut StreamHealChunk) -> bool {
        while self.utf8_pending_len > 0 {
            let slice = self
                .utf8_pending
                .get(..self.utf8_pending_len)
                .unwrap_or_default();
            match std::str::from_utf8(slice) {
                Ok(valid) => {
                    let owned = valid.to_owned();
                    self.utf8_pending_len = 0;
                    self.buf.push_str(&owned);
                    self.consume(false, out);
                    return true;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        if let Some(valid_bytes) = slice.get(..valid_up_to) {
                            if let Ok(valid_str) = std::str::from_utf8(valid_bytes) {
                                let owned = valid_str.to_owned();
                                self.buf.push_str(&owned);
                                self.consume(false, out);
                            }
                        }
                    }
                    let Some(err_len) = err.error_len() else {
                        if valid_up_to > 0 {
                            self.shift_utf8_pending(valid_up_to);
                        }
                        return false;
                    };
                    let bad_end = valid_up_to.saturating_add(err_len);
                    self.shift_utf8_pending(bad_end);
                    self.buf.push('\u{FFFD}');
                    self.consume(false, out);
                }
            }
        }
        true
    }

    fn shift_utf8_pending(&mut self, drop_bytes: usize) {
        let mut next = [0u8; 4];
        let mut next_len = 0;
        if let Some(tail) = self.utf8_pending.get(drop_bytes..self.utf8_pending_len) {
            for &byte in tail {
                if let Some(slot) = next.get_mut(next_len) {
                    *slot = byte;
                    next_len = next_len.saturating_add(1);
                }
            }
        }
        self.utf8_pending = next;
        self.utf8_pending_len = next_len;
    }

    fn dispatch_thinking_callback(&self, thinking_delta: &str) {
        if !thinking_delta.is_empty() {
            if let Some(callback) = &self.thinking_callback {
                callback(thinking_delta);
            }
        }
    }
}

/// One-shot convenience helper that heals a complete string (equivalent to `push(text)` followed
/// by `flush()`).
pub fn heal_stream_text(text: &str) -> StreamHealChunk {
    let mut healer = StreamMarkupHealer::new();
    let mut out = healer.push(text);
    let tail = healer.flush();
    out.merge(&tail);
    out
}
