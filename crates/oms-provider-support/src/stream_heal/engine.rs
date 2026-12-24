//! Core state-machine transitions and token scanners for [`StreamMarkupHealer`].

use super::{
    DsmlHealMode, HarmonyHeaderPrefix, HealerState, StreamHealChunk, StreamHealConfig,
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
        HARMONY_RETURN, HARMONY_START, MAX_HARMONY_HEADER_BYTES, parse_harmony_channel_header,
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

const FIXED_VISIBLE_TOKENS: &[&str] = &[
    THINK_OPEN,
    THINK_CLOSE,
    THINKING_OPEN,
    THINKING_CLOSE,
    SCRATCHPAD_OPEN,
    SCRATCHPAD_CLOSE,
    GEMMA_THOUGHT_OPEN_LF,
    GEMMA_THOUGHT_OPEN_CRLF,
    GEMMA_THOUGHT_CLOSE,
    HARMONY_START,
    HARMONY_END,
    HARMONY_CHANNEL,
    HARMONY_MESSAGE,
    HARMONY_CALL,
    HARMONY_RETURN,
    HARMONY_CONSTRAIN,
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
    }

    fn emit_thinking(&mut self, text: &str, out: &mut StreamHealChunk) {
        if text.is_empty() {
            return;
        }
        out.thinking_delta.push_str(text);
        self.line_indent = advance_line_indent(text, self.line_indent);
    }

    fn emit_harmony_prefix(&mut self, prefix: HarmonyHeaderPrefix, out: &mut StreamHealChunk) {
        match prefix {
            HarmonyHeaderPrefix::ChannelOnly => {
                self.emit_visible(HARMONY_CHANNEL, out);
            }
            HarmonyHeaderPrefix::StartChannel => {
                self.emit_visible(HARMONY_START, out);
                self.emit_visible(HARMONY_CHANNEL, out);
            }
            HarmonyHeaderPrefix::StartAssistantChannel => {
                self.emit_visible(HARMONY_START, out);
                self.emit_visible(HARMONY_ASSISTANT_ROLE, out);
                self.emit_visible(HARMONY_CHANNEL, out);
            }
        }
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
                HealerState::HarmonyAfterStart => {
                    if !self.step_harmony_after_start(final_eof, out) {
                        break;
                    }
                }
                HealerState::HarmonyAfterAssistant => {
                    if !self.step_harmony_after_assistant(final_eof, out) {
                        break;
                    }
                }
                HealerState::HarmonyChannelHeader { prefix } => {
                    if !self.step_harmony_channel_header(prefix, final_eof, out) {
                        break;
                    }
                }
                HealerState::HarmonyToolBody => {
                    if !self.step_harmony_tool_body(final_eof) {
                        break;
                    }
                }
                HealerState::InDsmlEnvelope { close_kind } => {
                    if !self.step_dsml_envelope(close_kind, final_eof) {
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
        if self.config.heal_thinking_blocks && run == 3 && at_fence_indent {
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
        if self.config.heal_thinking_blocks {
            if let Some((tag_len, kind)) = match_thinking_opener(&self.buf) {
                self.buf.drain(..tag_len);
                self.state = HealerState::InThinkingTag(kind);
                self.line_indent = Some(0);
                self.escaped = false;
                return true;
            }
        }

        if self.config.strip_stray_thinking_closers {
            if let Some(tag_len) = match_stray_thinking_closer(&self.buf) {
                self.buf.drain(..tag_len);
                self.record_stripped(out);
                out.saw_stray_thinking_close = true;
                self.line_indent = Some(0);
                self.escaped = false;
                return !self.buf.is_empty();
            }
        }

        if self.config.strip_harmony_tokens || self.config.heal_thinking_blocks {
            if self.buf.starts_with(HARMONY_START) {
                self.buf.drain(..HARMONY_START.len());
                self.state = HealerState::HarmonyAfterStart;
                return true;
            }
            if self.buf.starts_with(HARMONY_CHANNEL) {
                self.buf.drain(..HARMONY_CHANNEL.len());
                self.state = HealerState::HarmonyChannelHeader {
                    prefix: HarmonyHeaderPrefix::ChannelOnly,
                };
                return true;
            }
        }
        if self.config.strip_harmony_tokens {
            if let Some(token_len) = match_standalone_harmony_token(&self.buf) {
                self.buf.drain(..token_len);
                self.record_stripped(out);
                return !self.buf.is_empty();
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

    fn is_enabled_fixed_prefix(&self, candidate: &str) -> bool {
        if candidate.is_empty() {
            return false;
        }
        for &token in FIXED_VISIBLE_TOKENS {
            if candidate.len() >= token.len() || !token.starts_with(candidate) {
                continue;
            }
            if is_token_enabled(token, self.config) {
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
                    HealerState::HarmonyAfterStart
                } else if closer == HARMONY_CHANNEL {
                    HealerState::HarmonyChannelHeader {
                        prefix: HarmonyHeaderPrefix::ChannelOnly,
                    }
                } else {
                    HealerState::VisibleProse
                }
            } else {
                HealerState::VisibleProse
            };
            return !self.buf.is_empty()
                || matches!(
                    self.state,
                    HealerState::HarmonyAfterStart | HealerState::HarmonyChannelHeader { .. }
                );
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

    fn step_harmony_after_start(&mut self, final_eof: bool, out: &mut StreamHealChunk) -> bool {
        if self.buf.starts_with(HARMONY_ASSISTANT_ROLE) {
            self.buf.drain(..HARMONY_ASSISTANT_ROLE.len());
            self.state = HealerState::HarmonyAfterAssistant;
            return true;
        }
        if self.buf.starts_with(HARMONY_CHANNEL) {
            self.buf.drain(..HARMONY_CHANNEL.len());
            self.state = HealerState::HarmonyChannelHeader {
                prefix: HarmonyHeaderPrefix::StartChannel,
            };
            return true;
        }
        if self.config.strip_harmony_tokens && self.buf.starts_with(HARMONY_MESSAGE) {
            self.buf.drain(..HARMONY_MESSAGE.len());
            self.record_stripped(out);
            self.state = HealerState::VisibleProse;
            self.line_indent = Some(0);
            self.escaped = false;
            return !self.buf.is_empty();
        }
        if !final_eof
            && (HARMONY_ASSISTANT_ROLE.starts_with(&self.buf)
                || HARMONY_CHANNEL.starts_with(&self.buf)
                || (self.config.strip_harmony_tokens && HARMONY_MESSAGE.starts_with(&self.buf)))
        {
            return false;
        }

        if self.config.strip_harmony_tokens {
            self.record_stripped(out);
        } else {
            self.emit_visible(HARMONY_START, out);
        }
        self.state = HealerState::VisibleProse;
        !self.buf.is_empty()
    }

    fn step_harmony_after_assistant(&mut self, final_eof: bool, out: &mut StreamHealChunk) -> bool {
        if self.buf.starts_with(HARMONY_CHANNEL) {
            self.buf.drain(..HARMONY_CHANNEL.len());
            self.state = HealerState::HarmonyChannelHeader {
                prefix: HarmonyHeaderPrefix::StartAssistantChannel,
            };
            return true;
        }
        if self.config.strip_harmony_tokens && self.buf.starts_with(HARMONY_MESSAGE) {
            self.buf.drain(..HARMONY_MESSAGE.len());
            self.record_stripped(out);
            self.state = HealerState::VisibleProse;
            self.line_indent = Some(0);
            self.escaped = false;
            return !self.buf.is_empty();
        }
        if !final_eof
            && (HARMONY_CHANNEL.starts_with(&self.buf)
                || (self.config.strip_harmony_tokens && HARMONY_MESSAGE.starts_with(&self.buf)))
        {
            return false;
        }

        if self.config.strip_harmony_tokens {
            self.record_stripped(out);
            self.line_indent = Some(0);
            self.escaped = false;
        } else {
            self.emit_visible(HARMONY_START, out);
            self.emit_visible(HARMONY_ASSISTANT_ROLE, out);
        }
        self.state = HealerState::VisibleProse;
        !self.buf.is_empty()
    }

    fn step_harmony_channel_header(
        &mut self,
        prefix: HarmonyHeaderPrefix,
        final_eof: bool,
        out: &mut StreamHealChunk,
    ) -> bool {
        if let Some(msg_pos) = self.buf.find(HARMONY_MESSAGE) {
            if msg_pos <= MAX_HARMONY_HEADER_BYTES
                && !self.buf.get(..msg_pos).unwrap_or_default().contains('\n')
            {
                let raw_header = self.buf.get(..msg_pos).unwrap_or_default().to_owned();
                let header = parse_harmony_channel_header(&raw_header);
                let consumed = msg_pos.saturating_add(HARMONY_MESSAGE.len());

                if header.channel == "analysis" && self.config.heal_thinking_blocks {
                    self.buf.drain(..consumed);
                    if self.config.strip_harmony_tokens {
                        self.record_stripped(out);
                    }
                    self.line_indent = Some(0);
                    self.escaped = false;
                    self.state = HealerState::InThinkingTag(ThinkingTagKind::HarmonyAnalysis);
                } else if header.has_tool_recipient && self.config.strip_harmony_tokens {
                    self.buf.drain(..consumed);
                    self.record_stripped(out);
                    self.line_indent = Some(0);
                    self.escaped = false;
                    self.state = HealerState::HarmonyToolBody;
                } else if self.config.strip_harmony_tokens {
                    self.buf.drain(..consumed);
                    self.record_stripped(out);
                    self.line_indent = Some(0);
                    self.escaped = false;
                    self.state = HealerState::VisibleProse;
                } else {
                    self.emit_harmony_prefix(prefix, out);
                    self.state = HealerState::VisibleProse;
                }
                return !self.buf.is_empty();
            }
        }

        if !final_eof
            && !self.buf.contains('\n')
            && has_harmony_message_prefix_within_header_limit(&self.buf)
        {
            return false;
        }

        let trimmed = self.buf.trim();
        if final_eof
            && self.config.strip_harmony_tokens
            && matches!(trimmed, "" | "analysis" | "final" | "commentary")
        {
            self.buf.clear();
            self.record_stripped(out);
            self.state = HealerState::VisibleProse;
            return false;
        }

        if self.config.strip_harmony_tokens {
            self.record_stripped(out);
        } else {
            self.emit_harmony_prefix(prefix, out);
        }
        self.state = HealerState::VisibleProse;
        !self.buf.is_empty()
    }

    fn step_harmony_tool_body(&mut self, final_eof: bool) -> bool {
        if let Some((pos, closer)) = find_earliest_token(&self.buf, HARMONY_BODY_CLOSERS) {
            let consumed = pos.saturating_add(closer.len());
            self.buf.drain(..consumed);
            self.state = if closer == HARMONY_START {
                HealerState::HarmonyAfterStart
            } else if closer == HARMONY_CHANNEL {
                HealerState::HarmonyChannelHeader {
                    prefix: HarmonyHeaderPrefix::ChannelOnly,
                }
            } else {
                HealerState::VisibleProse
            };
            self.line_indent = Some(0);
            self.escaped = false;
            return !self.buf.is_empty()
                || matches!(
                    self.state,
                    HealerState::HarmonyAfterStart | HealerState::HarmonyChannelHeader { .. }
                );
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

    fn step_dsml_envelope(&mut self, close_kind: DsmlEnvelopeKind, final_eof: bool) -> bool {
        while !self.buf.is_empty() {
            let Some(lt_pos) = self.buf.find('<') else {
                self.buf.clear();
                break;
            };
            if lt_pos > 0 {
                self.buf.drain(..lt_pos);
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
                }
                DsmlTagMatch::Incomplete => return false,
                DsmlTagMatch::NoMatch => {
                    self.buf.drain(..1);
                }
            }
        }
        if final_eof {
            self.state = HealerState::VisibleProse;
        }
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
        if byte == b'<' {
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

fn match_thinking_opener(buf: &str) -> Option<(usize, ThinkingTagKind)> {
    if buf.starts_with(THINK_OPEN) {
        return Some((THINK_OPEN.len(), ThinkingTagKind::Think));
    }
    if buf.starts_with(THINKING_OPEN) {
        return Some((THINKING_OPEN.len(), ThinkingTagKind::Thinking));
    }
    if buf.starts_with(SCRATCHPAD_OPEN) {
        return Some((SCRATCHPAD_OPEN.len(), ThinkingTagKind::Scratchpad));
    }
    if buf.starts_with(GEMMA_THOUGHT_OPEN_CRLF) {
        return Some((GEMMA_THOUGHT_OPEN_CRLF.len(), ThinkingTagKind::GemmaThought));
    }
    if buf.starts_with(GEMMA_THOUGHT_OPEN_LF) {
        return Some((GEMMA_THOUGHT_OPEN_LF.len(), ThinkingTagKind::GemmaThought));
    }
    None
}

fn match_stray_thinking_closer(buf: &str) -> Option<usize> {
    for &closer in &[
        THINK_CLOSE,
        THINKING_CLOSE,
        SCRATCHPAD_CLOSE,
        GEMMA_THOUGHT_CLOSE,
    ] {
        if buf.starts_with(closer) {
            return Some(closer.len());
        }
    }
    None
}

fn match_standalone_harmony_token(buf: &str) -> Option<usize> {
    for &token in &[
        HARMONY_END,
        HARMONY_MESSAGE,
        HARMONY_CALL,
        HARMONY_RETURN,
        HARMONY_CONSTRAIN,
    ] {
        if buf.starts_with(token) {
            return Some(token.len());
        }
    }
    None
}

fn is_token_enabled(token: &str, config: StreamHealConfig) -> bool {
    match token {
        THINK_OPEN
        | THINKING_OPEN
        | SCRATCHPAD_OPEN
        | GEMMA_THOUGHT_OPEN_LF
        | GEMMA_THOUGHT_OPEN_CRLF => config.heal_thinking_blocks,
        THINK_CLOSE | THINKING_CLOSE | SCRATCHPAD_CLOSE | GEMMA_THOUGHT_CLOSE => {
            config.strip_stray_thinking_closers
        }
        HARMONY_START | HARMONY_CHANNEL => {
            config.strip_harmony_tokens || config.heal_thinking_blocks
        }
        HARMONY_END | HARMONY_MESSAGE | HARMONY_CALL | HARMONY_RETURN | HARMONY_CONSTRAIN => {
            config.strip_harmony_tokens
        }
        _ => false,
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
