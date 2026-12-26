//! Core state-machine transitions and token scanners for [`StreamMarkupHealer`].

use super::{
    DsmlHealMode, HarmonyHeaderOrigin, HealerState, StreamHealChunk, StreamHealConfig,
    StreamMarkupHealer, ThinkingTagKind,
    dsml::{
        DeepSeekTokenMatch, DsmlEnvelopeKind, DsmlTagKind, DsmlTagMatch,
        classify_deepseek_template_token, classify_dsml_tag_at_start,
    },
    fenced::{
        FencedStep, FencedThinkingState, MAX_FENCE_RUN_LEN, VisibleFenceAdvance,
        VisibleFenceTracker,
    },
    harmony::{
        HARMONY_CALL, HARMONY_CHANNEL, HARMONY_CONSTRAIN, HARMONY_END, HARMONY_MESSAGE,
        HARMONY_RETURN, HARMONY_START, HarmonyChannel, MAX_HARMONY_HEADER_BYTES,
        parse_harmony_header,
    },
};

const THINK_OPEN: &str = "<think>";
pub(super) const THINK_CLOSE: &str = "</think>";
const THINKING_OPEN: &str = "<thinking>";
pub(super) const THINKING_CLOSE: &str = "</thinking>";
const SCRATCHPAD_OPEN: &str = "<scratchpad>";
pub(super) const SCRATCHPAD_CLOSE: &str = "</scratchpad>";
const GEMMA_THOUGHT_OPEN_LF: &str = "<|channel>thought\n";
const GEMMA_THOUGHT_OPEN_CRLF: &str = "<|channel>thought\r\n";
pub(super) const GEMMA_THOUGHT_CLOSE: &str = "<channel|>";
const FENCED_THINKING_OPEN_LF: &str = "```thinking\n";
const FENCED_THINKING_OPEN_CRLF: &str = "```thinking\r\n";
const HARMONY_ASSISTANT_ROLE: &str = "assistant";

pub(super) const HARMONY_BODY_CLOSERS: &[&str] = &[
    HARMONY_END,
    HARMONY_RETURN,
    HARMONY_CALL,
    HARMONY_START,
    HARMONY_CHANNEL,
];

const HARMONY_HEADER_ABORT_TOKENS: &[&str] =
    &[HARMONY_START, HARMONY_END, HARMONY_CALL, HARMONY_RETURN];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FixedVisibleToken {
    ThinkingOpen(ThinkingTagKind),
    StrayThinkingClose,
    HarmonyHeader(HarmonyHeaderOrigin),
    HarmonyStandalone,
}

impl FixedVisibleToken {
    const fn is_enabled(self, config: StreamHealConfig) -> bool {
        match self {
            Self::ThinkingOpen(_) => config.heal_thinking_blocks,
            Self::StrayThinkingClose => config.strip_stray_thinking_closers,
            Self::HarmonyHeader(_) => config.strip_harmony_tokens || config.heal_thinking_blocks,
            Self::HarmonyStandalone => config.strip_harmony_tokens,
        }
    }

    /// Models leak reasoning before their answer. Later in the message the same tag is text that
    /// the user asked for, such as a prompt template.
    const fn is_only_markup_at_message_start(self) -> bool {
        matches!(self, Self::ThinkingOpen(_) | Self::StrayThinkingClose)
    }
}

const FIXED_VISIBLE_TOKENS: &[(&str, FixedVisibleToken)] = &[
    (
        THINK_OPEN,
        FixedVisibleToken::ThinkingOpen(ThinkingTagKind::Think),
    ),
    (THINK_CLOSE, FixedVisibleToken::StrayThinkingClose),
    (
        THINKING_OPEN,
        FixedVisibleToken::ThinkingOpen(ThinkingTagKind::Thinking),
    ),
    (THINKING_CLOSE, FixedVisibleToken::StrayThinkingClose),
    (
        SCRATCHPAD_OPEN,
        FixedVisibleToken::ThinkingOpen(ThinkingTagKind::Scratchpad),
    ),
    (SCRATCHPAD_CLOSE, FixedVisibleToken::StrayThinkingClose),
    (
        GEMMA_THOUGHT_OPEN_CRLF,
        FixedVisibleToken::ThinkingOpen(ThinkingTagKind::GemmaThought),
    ),
    (
        GEMMA_THOUGHT_OPEN_LF,
        FixedVisibleToken::ThinkingOpen(ThinkingTagKind::GemmaThought),
    ),
    (GEMMA_THOUGHT_CLOSE, FixedVisibleToken::StrayThinkingClose),
    (
        HARMONY_START,
        FixedVisibleToken::HarmonyHeader(HarmonyHeaderOrigin::Start),
    ),
    (
        HARMONY_CHANNEL,
        FixedVisibleToken::HarmonyHeader(HarmonyHeaderOrigin::Channel),
    ),
    (HARMONY_END, FixedVisibleToken::HarmonyStandalone),
    (HARMONY_MESSAGE, FixedVisibleToken::HarmonyStandalone),
    (HARMONY_CALL, FixedVisibleToken::HarmonyStandalone),
    (HARMONY_RETURN, FixedVisibleToken::HarmonyStandalone),
    (HARMONY_CONSTRAIN, FixedVisibleToken::HarmonyStandalone),
];

impl StreamMarkupHealer {
    fn record_stripped(&mut self, out: &mut StreamHealChunk) {
        self.stripped_token_count = self.stripped_token_count.saturating_add(1);
        out.stripped_tokens = out.stripped_tokens.saturating_add(1);
    }

    fn emit_visible(&mut self, text: &str, out: &mut StreamHealChunk) {
        if text.is_empty() {
            return;
        }
        out.text_delta.push_str(text);
        self.line_indent = advance_line_indent(text, self.line_indent);
        self.escaped = trailing_odd_backslashes(text, self.escaped);
        self.saw_visible_text = self.saw_visible_text || !text.trim().is_empty();
    }

    fn emit_thinking(&mut self, text: &str, out: &mut StreamHealChunk) {
        if text.is_empty() {
            return;
        }
        out.thinking_delta.push_str(text);
        self.line_indent = advance_line_indent(text, self.line_indent);
    }

    fn emit_harmony_origin(&mut self, origin: HarmonyHeaderOrigin, out: &mut StreamHealChunk) {
        match origin {
            HarmonyHeaderOrigin::Start => self.emit_visible(HARMONY_START, out),
            HarmonyHeaderOrigin::Channel => self.emit_visible(HARMONY_CHANNEL, out),
        }
    }

    const fn is_active_token(&self, token: FixedVisibleToken) -> bool {
        token.is_enabled(self.config)
            && !(self.saw_visible_text && token.is_only_markup_at_message_start())
    }

    pub(super) fn consume(&mut self, final_eof: bool, out: &mut StreamHealChunk) {
        loop {
            match self.state.clone() {
                HealerState::VisibleProse => {
                    if !self.step_visible_prose(final_eof, out) {
                        break;
                    }
                }
                HealerState::VisibleInlineCode {
                    ticks,
                    saw_newline_ws,
                } => {
                    if !self.step_visible_inline_code(ticks, saw_newline_ws, final_eof, out) {
                        break;
                    }
                }
                HealerState::VisibleFencedCode { tracker } => {
                    if !self.step_visible_fenced_code(tracker, final_eof, out) {
                        break;
                    }
                }
                HealerState::InThinkingTag(kind) => {
                    if !self.step_thinking_tag(kind, final_eof, out) {
                        break;
                    }
                }
                HealerState::InFencedThinking(mut fenced_state) => {
                    let step = fenced_state.step(&mut self.buf, final_eof, &mut out.thinking_delta);
                    match step {
                        FencedStep::Continue => {
                            self.state = HealerState::InFencedThinking(fenced_state);
                        }
                        FencedStep::Hold => {
                            self.state = HealerState::InFencedThinking(fenced_state);
                            break;
                        }
                        FencedStep::Closed => {
                            self.state = HealerState::VisibleProse;
                            self.line_indent = Some(0);
                            self.escaped = false;
                            if self.buf.is_empty() {
                                break;
                            }
                        }
                    }
                }
                HealerState::HarmonyHeader { origin } => {
                    if !self.step_harmony_header(origin, final_eof, out) {
                        break;
                    }
                }
                HealerState::HarmonyToolBody => {
                    if !self.step_harmony_tool_body(final_eof) {
                        break;
                    }
                }
                HealerState::InDsmlEnvelope {
                    close_kind,
                    saw_newline_ws,
                } => {
                    if !self.step_dsml_envelope(close_kind, saw_newline_ws, final_eof, out) {
                        break;
                    }
                }
            }
        }
    }

    fn step_visible_prose(&mut self, final_eof: bool, out: &mut StreamHealChunk) -> bool {
        if self.buf.is_empty() {
            return false;
        }
        let boundary = find_visible_boundary(&self.buf, self.line_indent, self.escaped);
        let Some(idx) = boundary else {
            let chunk = std::mem::take(&mut self.buf);
            self.emit_visible(&chunk, out);
            return false;
        };

        if idx > 0 {
            let prefix = self.buf.get(..idx).unwrap_or_default().to_owned();
            self.buf.drain(..idx);
            self.emit_visible(&prefix, out);
        }

        let Some(&lead) = self.buf.as_bytes().first() else {
            return false;
        };
        if lead == b'`' {
            return self.handle_visible_backtick(final_eof, out);
        }
        if lead == b'~' {
            return self.handle_visible_tilde(final_eof, out);
        }
        self.handle_visible_angle(final_eof, out)
    }

    fn handle_visible_backtick(&mut self, final_eof: bool, out: &mut StreamHealChunk) -> bool {
        let run = self
            .buf
            .bytes()
            .take(MAX_FENCE_RUN_LEN)
            .take_while(|byte| *byte == b'`')
            .count();
        if run == self.buf.len() && run < MAX_FENCE_RUN_LEN && !final_eof {
            return false;
        }

        let at_fence_indent = self.line_indent.is_some_and(|indent| indent <= 3);
        if self.config.heal_thinking_blocks && !self.saw_visible_text && run == 3 && at_fence_indent
        {
            if self.buf.starts_with(FENCED_THINKING_OPEN_CRLF) {
                self.buf.drain(..FENCED_THINKING_OPEN_CRLF.len());
                self.state = HealerState::InFencedThinking(FencedThinkingState::new());
                self.line_indent = Some(0);
                self.escaped = false;
                return true;
            }
            if self.buf.starts_with(FENCED_THINKING_OPEN_LF) {
                self.buf.drain(..FENCED_THINKING_OPEN_LF.len());
                self.state = HealerState::InFencedThinking(FencedThinkingState::new());
                self.line_indent = Some(0);
                self.escaped = false;
                return true;
            }
            if !final_eof
                && (FENCED_THINKING_OPEN_LF.starts_with(&self.buf)
                    || FENCED_THINKING_OPEN_CRLF.starts_with(&self.buf))
            {
                return false;
            }
        }

        let ticks_text = self.buf.get(..run).unwrap_or_default().to_owned();
        self.buf.drain(..run);
        self.emit_visible(&ticks_text, out);
        if run >= 3 && at_fence_indent {
            self.state = HealerState::VisibleFencedCode {
                tracker: VisibleFenceTracker::new(b'`', run, true),
            };
        } else {
            self.state = HealerState::VisibleInlineCode {
                ticks: run,
                saw_newline_ws: false,
            };
        }
        !self.buf.is_empty()
    }

    fn handle_visible_tilde(&mut self, final_eof: bool, out: &mut StreamHealChunk) -> bool {
        let run = self
            .buf
            .bytes()
            .take(MAX_FENCE_RUN_LEN)
            .take_while(|byte| *byte == b'~')
            .count();
        if run == self.buf.len() && run < MAX_FENCE_RUN_LEN && !final_eof {
            return false;
        }
        let tilde_text = self.buf.get(..run).unwrap_or_default().to_owned();
        self.buf.drain(..run);
        let at_fence_indent = self.line_indent.is_some_and(|indent| indent <= 3);
        self.emit_visible(&tilde_text, out);
        if run >= 3 && at_fence_indent {
            self.state = HealerState::VisibleFencedCode {
                tracker: VisibleFenceTracker::new(b'~', run, true),
            };
        }
        !self.buf.is_empty()
    }

    fn handle_visible_angle(&mut self, final_eof: bool, out: &mut StreamHealChunk) -> bool {
        if let Some((token_len, kind)) = self.match_fixed_visible_token() {
            self.buf.drain(..token_len);
            match kind {
                FixedVisibleToken::ThinkingOpen(tag_kind) => {
                    self.state = HealerState::InThinkingTag(tag_kind);
                    self.line_indent = Some(0);
                    self.escaped = false;
                    return true;
                }
                FixedVisibleToken::StrayThinkingClose => {
                    self.record_stripped(out);
                    out.saw_stray_thinking_close = true;
                    self.line_indent = Some(0);
                    self.escaped = false;
                    return !self.buf.is_empty();
                }
                FixedVisibleToken::HarmonyHeader(origin) => {
                    self.state = HealerState::HarmonyHeader { origin };
                    return true;
                }
                FixedVisibleToken::HarmonyStandalone => {
                    self.record_stripped(out);
                    return !self.buf.is_empty();
                }
            }
        }

        let mut incomplete_dynamic = false;
        if self.config.dsml_mode != DsmlHealMode::Disabled {
            match classify_dsml_tag_at_start(&self.buf, final_eof) {
                DsmlTagMatch::Complete { byte_len, kind } => {
                    self.buf.drain(..byte_len);
                    self.record_stripped(out);
                    if let DsmlTagKind::EnvelopeOpen(env_kind) = kind {
                        if self.config.dsml_mode == DsmlHealMode::TagsAndEnvelopes {
                            self.state = HealerState::InDsmlEnvelope {
                                close_kind: env_kind,
                                saw_newline_ws: false,
                            };
                        }
                    }
                    return !self.buf.is_empty();
                }
                DsmlTagMatch::Incomplete => {
                    incomplete_dynamic = true;
                }
                DsmlTagMatch::NoMatch => {}
            }

            match classify_deepseek_template_token(&self.buf, final_eof) {
                DeepSeekTokenMatch::Complete(byte_len) => {
                    self.buf.drain(..byte_len);
                    self.record_stripped(out);
                    return !self.buf.is_empty();
                }
                DeepSeekTokenMatch::Incomplete => {
                    incomplete_dynamic = true;
                }
                DeepSeekTokenMatch::NoMatch => {}
            }
        }

        if !final_eof && (incomplete_dynamic || self.is_enabled_fixed_prefix(&self.buf)) {
            return false;
        }

        self.buf.drain(..1);
        self.emit_visible("<", out);
        !self.buf.is_empty()
    }

    fn match_fixed_visible_token(&self) -> Option<(usize, FixedVisibleToken)> {
        for &(token, kind) in FIXED_VISIBLE_TOKENS {
            if self.is_active_token(kind) && self.buf.starts_with(token) {
                return Some((token.len(), kind));
            }
        }
        None
    }

    fn is_enabled_fixed_prefix(&self, candidate: &str) -> bool {
        if candidate.is_empty() {
            return false;
        }
        for &(token, kind) in FIXED_VISIBLE_TOKENS {
            if candidate.len() >= token.len() || !token.starts_with(candidate) {
                continue;
            }
            if self.is_active_token(kind) {
                return true;
            }
        }
        false
    }

    fn step_visible_inline_code(
        &mut self,
        ticks: usize,
        mut saw_newline_ws: bool,
        final_eof: bool,
        out: &mut StreamHealChunk,
    ) -> bool {
        if self.buf.is_empty() {
            return false;
        }
        let bytes = self.buf.as_bytes();
        let mut idx = 0;
        while idx < bytes.len() {
            let Some(&byte) = bytes.get(idx) else {
                break;
            };
            if byte == b'`' {
                if idx > 0 {
                    let prefix = self.buf.get(..idx).unwrap_or_default().to_owned();
                    self.buf.drain(..idx);
                    self.emit_visible(&prefix, out);
                    self.state = HealerState::VisibleInlineCode {
                        ticks,
                        saw_newline_ws: false,
                    };
                    return true;
                }
                let run = self
                    .buf
                    .bytes()
                    .take(MAX_FENCE_RUN_LEN)
                    .take_while(|ch| *ch == b'`')
                    .count();
                if run == self.buf.len() && run < MAX_FENCE_RUN_LEN && !final_eof {
                    self.state = HealerState::VisibleInlineCode {
                        ticks,
                        saw_newline_ws: false,
                    };
                    return false;
                }
                let run_text = self.buf.get(..run).unwrap_or_default().to_owned();
                self.buf.drain(..run);
                self.emit_visible(&run_text, out);
                self.state = if run == ticks {
                    HealerState::VisibleProse
                } else {
                    HealerState::VisibleInlineCode {
                        ticks,
                        saw_newline_ws: false,
                    }
                };
                return !self.buf.is_empty();
            }
            if byte == b'\n' {
                if saw_newline_ws {
                    let end = idx.saturating_add(1);
                    let prefix = self.buf.get(..end).unwrap_or_default().to_owned();
                    self.buf.drain(..end);
                    self.emit_visible(&prefix, out);
                    self.state = HealerState::VisibleProse;
                    return !self.buf.is_empty();
                }
                saw_newline_ws = true;
            } else if !matches!(byte, b' ' | b'\t' | b'\r') {
                saw_newline_ws = false;
            }
            idx = idx.saturating_add(1);
        }

        let rest = std::mem::take(&mut self.buf);
        self.emit_visible(&rest, out);
        self.state = if final_eof {
            HealerState::VisibleProse
        } else {
            HealerState::VisibleInlineCode {
                ticks,
                saw_newline_ws,
            }
        };
        false
    }

    fn step_visible_fenced_code(
        &mut self,
        mut tracker: VisibleFenceTracker,
        final_eof: bool,
        out: &mut StreamHealChunk,
    ) -> bool {
        if self.buf.is_empty() {
            return false;
        }
        let bytes = self.buf.as_bytes();
        let mut closed_at = None;
        let mut inline_fallback = None;
        for (idx, &byte) in bytes.iter().enumerate() {
            match tracker.advance_byte(byte) {
                VisibleFenceAdvance::Continue => {}
                VisibleFenceAdvance::Closed => {
                    closed_at = Some(idx.saturating_add(1));
                    break;
                }
                VisibleFenceAdvance::InlineBacktickFallback { ticks } => {
                    inline_fallback = Some((idx, ticks));
                    break;
                }
            }
        }
        if let Some((idx, ticks)) = inline_fallback {
            if idx > 0 {
                let prefix = self.buf.get(..idx).unwrap_or_default().to_owned();
                self.buf.drain(..idx);
                self.emit_visible(&prefix, out);
            }
            self.state = HealerState::VisibleInlineCode {
                ticks,
                saw_newline_ws: false,
            };
            return true;
        }
        if let Some(end) = closed_at {
            let prefix = self.buf.get(..end).unwrap_or_default().to_owned();
            self.buf.drain(..end);
            self.emit_visible(&prefix, out);
            self.state = HealerState::VisibleProse;
            return !self.buf.is_empty();
        }
        let chunk = std::mem::take(&mut self.buf);
        self.emit_visible(&chunk, out);
        self.state = if final_eof {
            HealerState::VisibleProse
        } else {
            HealerState::VisibleFencedCode { tracker }
        };
        false
    }

    fn step_thinking_tag(
        &mut self,
        kind: ThinkingTagKind,
        final_eof: bool,
        out: &mut StreamHealChunk,
    ) -> bool {
        let closers = kind.closers();
        if let Some((pos, closer)) = find_earliest_token(&self.buf, closers) {
            let body = self.buf.get(..pos).unwrap_or_default().to_owned();
            let consumed = pos.saturating_add(closer.len());
            self.buf.drain(..consumed);
            self.emit_thinking(&body, out);
            self.line_indent = Some(0);
            self.escaped = false;
            self.state = if kind == ThinkingTagKind::HarmonyAnalysis {
                if closer == HARMONY_START {
                    HealerState::HarmonyHeader {
                        origin: HarmonyHeaderOrigin::Start,
                    }
                } else if closer == HARMONY_CHANNEL {
                    HealerState::HarmonyHeader {
                        origin: HarmonyHeaderOrigin::Channel,
                    }
                } else {
                    HealerState::VisibleProse
                }
            } else {
                HealerState::VisibleProse
            };
            return !self.buf.is_empty() || matches!(self.state, HealerState::HarmonyHeader { .. });
        }

        if final_eof {
            let tail = std::mem::take(&mut self.buf);
            self.emit_thinking(&tail, out);
            self.state = HealerState::VisibleProse;
            return false;
        }

        let hold = longest_prefix_suffix(&self.buf, closers);
        let emit_end = self.buf.len().saturating_sub(hold);
        if emit_end > 0 {
            let piece = self.buf.get(..emit_end).unwrap_or_default().to_owned();
            self.buf.drain(..emit_end);
            self.emit_thinking(&piece, out);
        }
        false
    }

    fn step_harmony_header(
        &mut self,
        origin: HarmonyHeaderOrigin,
        final_eof: bool,
        out: &mut StreamHealChunk,
    ) -> bool {
        let abort_pos = find_harmony_header_abort(&self.buf);
        if let Some(msg_pos) = self.buf.find(HARMONY_MESSAGE) {
            if msg_pos <= MAX_HARMONY_HEADER_BYTES && abort_pos.is_none_or(|abort| msg_pos < abort)
            {
                let raw_header = self.buf.get(..msg_pos).unwrap_or_default().to_owned();
                let header =
                    parse_harmony_header(&raw_header, origin == HarmonyHeaderOrigin::Channel);
                let consumed = msg_pos.saturating_add(HARMONY_MESSAGE.len());

                if header.is_tool_message() && self.config.strip_harmony_tokens {
                    self.buf.drain(..consumed);
                    self.record_stripped(out);
                    self.line_indent = Some(0);
                    self.escaped = false;
                    self.state = HealerState::HarmonyToolBody;
                } else if header.channel == Some(HarmonyChannel::Analysis)
                    && self.config.heal_thinking_blocks
                {
                    self.buf.drain(..consumed);
                    if self.config.strip_harmony_tokens {
                        self.record_stripped(out);
                    }
                    self.line_indent = Some(0);
                    self.escaped = false;
                    self.state = HealerState::InThinkingTag(ThinkingTagKind::HarmonyAnalysis);
                } else if self.config.strip_harmony_tokens {
                    self.buf.drain(..consumed);
                    self.record_stripped(out);
                    self.line_indent = Some(0);
                    self.escaped = false;
                    self.state = HealerState::VisibleProse;
                } else {
                    self.emit_harmony_origin(origin, out);
                    self.state = HealerState::VisibleProse;
                }
                return !self.buf.is_empty();
            }
        }

        if !final_eof
            && abort_pos.is_none()
            && has_harmony_message_prefix_within_header_limit(&self.buf)
        {
            return false;
        }

        match origin {
            HarmonyHeaderOrigin::Start => {
                if self.config.strip_harmony_tokens {
                    if self.buf.starts_with(HARMONY_ASSISTANT_ROLE) {
                        self.buf.drain(..HARMONY_ASSISTANT_ROLE.len());
                    }
                    self.record_stripped(out);
                    self.line_indent = Some(0);
                    self.escaped = false;
                } else {
                    self.emit_harmony_origin(origin, out);
                }
            }
            HarmonyHeaderOrigin::Channel => {
                let trimmed = self.buf.trim();
                if final_eof
                    && self.config.strip_harmony_tokens
                    && (trimmed.is_empty()
                        || !matches!(HarmonyChannel::parse(trimmed), HarmonyChannel::Other))
                {
                    self.buf.clear();
                    self.record_stripped(out);
                    self.state = HealerState::VisibleProse;
                    return false;
                }
                if self.config.strip_harmony_tokens {
                    self.record_stripped(out);
                } else {
                    self.emit_harmony_origin(origin, out);
                }
            }
        }
        self.state = HealerState::VisibleProse;
        !self.buf.is_empty()
    }

    fn step_harmony_tool_body(&mut self, final_eof: bool) -> bool {
        if let Some((pos, closer)) = find_earliest_token(&self.buf, HARMONY_BODY_CLOSERS) {
            let consumed = pos.saturating_add(closer.len());
            self.buf.drain(..consumed);
            self.state = if closer == HARMONY_START {
                HealerState::HarmonyHeader {
                    origin: HarmonyHeaderOrigin::Start,
                }
            } else if closer == HARMONY_CHANNEL {
                HealerState::HarmonyHeader {
                    origin: HarmonyHeaderOrigin::Channel,
                }
            } else {
                HealerState::VisibleProse
            };
            self.line_indent = Some(0);
            self.escaped = false;
            return !self.buf.is_empty() || matches!(self.state, HealerState::HarmonyHeader { .. });
        }
        if final_eof {
            self.buf.clear();
            self.state = HealerState::VisibleProse;
            return false;
        }
        let hold = longest_prefix_suffix(&self.buf, HARMONY_BODY_CLOSERS);
        let drop_end = self.buf.len().saturating_sub(hold);
        if drop_end > 0 {
            self.buf.drain(..drop_end);
        }
        false
    }

    fn step_dsml_envelope(
        &mut self,
        close_kind: DsmlEnvelopeKind,
        mut saw_newline_ws: bool,
        final_eof: bool,
        out: &mut StreamHealChunk,
    ) -> bool {
        while !self.buf.is_empty() {
            let bytes = self.buf.as_bytes();
            let mut idx = 0;
            let mut found_angle = false;
            let mut blank_line_end = None;

            while let Some(&byte) = bytes.get(idx) {
                if byte == b'<' {
                    found_angle = true;
                    break;
                }
                if byte == b'\n' {
                    if saw_newline_ws {
                        blank_line_end = Some(idx.saturating_add(1));
                        break;
                    }
                    saw_newline_ws = true;
                } else if !matches!(byte, b' ' | b'\t' | b'\r') {
                    saw_newline_ws = false;
                }
                idx = idx.saturating_add(1);
            }

            if let Some(end) = blank_line_end {
                // Unclosed DSML envelope ends at the first blank line so trailing prose survives
                // (matching `strip_dsml_tool_markup`, `CS-33`).
                self.buf.drain(..end);
                self.emit_visible("\n\n", out);
                self.state = HealerState::VisibleProse;
                return !self.buf.is_empty();
            }

            if idx > 0 {
                self.buf.drain(..idx);
            }

            if !found_angle {
                break;
            }

            match classify_dsml_tag_at_start(&self.buf, final_eof) {
                DsmlTagMatch::Complete { byte_len, kind } => {
                    self.buf.drain(..byte_len);
                    if kind == DsmlTagKind::EnvelopeClose(close_kind) {
                        self.state = HealerState::VisibleProse;
                        self.line_indent = Some(0);
                        self.escaped = false;
                        return !self.buf.is_empty();
                    }
                    saw_newline_ws = false;
                }
                DsmlTagMatch::Incomplete => {
                    self.state = HealerState::InDsmlEnvelope {
                        close_kind,
                        saw_newline_ws,
                    };
                    return false;
                }
                DsmlTagMatch::NoMatch => {
                    self.buf.drain(..1);
                    saw_newline_ws = false;
                }
            }
        }
        self.state = if final_eof {
            HealerState::VisibleProse
        } else {
            HealerState::InDsmlEnvelope {
                close_kind,
                saw_newline_ws,
            }
        };
        false
    }
}

fn find_visible_boundary(
    buf: &str,
    mut line_indent: Option<usize>,
    mut escaped: bool,
) -> Option<usize> {
    let bytes = buf.as_bytes();
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'<' && !escaped {
            return Some(idx);
        }
        if byte == b'`' && !escaped {
            return Some(idx);
        }
        if byte == b'~' && line_indent.is_some_and(|indent| indent <= 3) {
            return Some(idx);
        }

        if byte == b'\\' {
            escaped = !escaped;
        } else {
            escaped = false;
        }

        if byte == b'\n' {
            line_indent = Some(0);
        } else if let Some(indent) = line_indent {
            if byte == b' ' {
                line_indent = Some(indent.saturating_add(1));
            } else if byte == b'\t' {
                line_indent = Some(indent.saturating_add(4));
            } else {
                line_indent = None;
            }
        }
    }
    None
}

fn find_harmony_header_abort(buf: &str) -> Option<usize> {
    let nl_pos = buf.find('\n');
    let tok_pos = find_earliest_token(buf, HARMONY_HEADER_ABORT_TOKENS).map(|(pos, _)| pos);
    match (nl_pos, tok_pos) {
        (Some(nl), Some(tok)) => Some(nl.min(tok)),
        (Some(pos), None) | (None, Some(pos)) => Some(pos),
        (None, None) => None,
    }
}

fn has_harmony_message_prefix_within_header_limit(buf: &str) -> bool {
    if buf.len() <= MAX_HARMONY_HEADER_BYTES {
        return true;
    }
    if buf.len() >= MAX_HARMONY_HEADER_BYTES.saturating_add(HARMONY_MESSAGE.len()) {
        return false;
    }
    let min_start = buf
        .len()
        .saturating_sub(HARMONY_MESSAGE.len().saturating_sub(1));
    let max_start = MAX_HARMONY_HEADER_BYTES.min(buf.len().saturating_sub(1));
    for start in min_start..=max_start {
        if let Some(tail) = buf.get(start..) {
            if HARMONY_MESSAGE.starts_with(tail) {
                return true;
            }
        }
    }
    false
}

fn find_earliest_token<'a>(buf: &str, tokens: &[&'a str]) -> Option<(usize, &'a str)> {
    let mut best: Option<(usize, &'a str)> = None;
    for &token in tokens {
        if let Some(pos) = buf.find(token) {
            if best.is_none_or(|(best_pos, _)| pos < best_pos) {
                best = Some((pos, token));
            }
        }
    }
    best
}

fn longest_prefix_suffix(buf: &str, tokens: &[&str]) -> usize {
    let mut max_hold = 0;
    for &token in tokens {
        let max_len = buf.len().min(token.len().saturating_sub(1));
        for suffix_len in (1..=max_len).rev() {
            if suffix_len <= max_hold {
                break;
            }
            let split_at = buf.len().saturating_sub(suffix_len);
            if buf.is_char_boundary(split_at)
                && buf.as_bytes().get(split_at..) == token.as_bytes().get(..suffix_len)
            {
                max_hold = suffix_len;
                break;
            }
        }
    }
    max_hold
}

fn advance_line_indent(text: &str, prior: Option<usize>) -> Option<usize> {
    let (mut indent, slice) = match text.rfind('\n') {
        Some(nl) => (
            Some(0),
            text.get(nl.saturating_add(1)..).unwrap_or_default(),
        ),
        None => (prior, text),
    };
    for byte in slice.bytes() {
        let Some(current) = indent else {
            break;
        };
        if byte == b' ' {
            indent = Some(current.saturating_add(1));
        } else if byte == b'\t' {
            indent = Some(current.saturating_add(4));
        } else {
            indent = None;
        }
    }
    indent
}

fn trailing_odd_backslashes(text: &str, prior: bool) -> bool {
    let trailing = text.bytes().rev().take_while(|byte| *byte == b'\\').count();
    if trailing == text.len() {
        (trailing % 2 == 1) ^ prior
    } else {
        trailing % 2 == 1
    }
}
