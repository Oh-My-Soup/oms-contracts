//! Streaming `DeepSeek` `DSML` (`<｜DSML｜...>`, `<|DSML|...>`) and `DeepSeek` chat-template token
//! classifier plus standalone leak-stripping helpers (pure Rust, zero regex, `CS-35`, `CS-37`).

use std::collections::BTreeMap;

use super::fenced::compute_fence_ranges;

/// Maximum byte length of a single `<｜DSML｜...>` / `<|DSML|...>` tag held back while streaming.
const MAX_DSML_TAG_BYTES: usize = 192;

/// Maximum byte length of a `DeepSeek` V3 chat-template token (`<｜tool▁outputs▁begin｜>`).
const MAX_DEEPSEEK_TOKEN_BYTES: usize = 40;

const MAX_INNER_SPACES: usize = 4;
const FULLWIDTH_BAR: &str = "｜";
const FULLWIDTH_BAR_CHAR: char = '｜';
const SENTENCEPIECE_SPACE: char = '▁';
const DEEPSEEK_EOT_LITERAL: &str = "<|EOT|>";

/// Canonical `DeepSeek` V3 template token names (with `▁` normalized to `_`).
const DEEPSEEK_TEMPLATE_KEYS: &[&str] = &[
    "tool_calls_begin",
    "tool_calls_end",
    "tool_call_begin",
    "tool_call_end",
    "tool_sep",
    "tool_outputs_begin",
    "tool_outputs_end",
    "tool_output_begin",
    "tool_output_end",
    "begin_of_sentence",
    "end_of_sentence",
    "User",
    "Assistant",
    "search_begin",
    "search_end",
    "fim_hole",
    "fim_begin",
    "fim_end",
];

const DEEPSEEK_EXACT_LITERALS: &[&str] = &["<｜▁pad▁｜>", DEEPSEEK_EOT_LITERAL];

/// Envelope kind opened/closed by top-level DSML wrapper tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DsmlEnvelopeKind {
    /// `<｜DSML｜tool_calls>...</｜DSML｜tool_calls>`
    ToolCalls,
    /// `<｜DSML｜function_calls>...</｜DSML｜function_calls>`
    FunctionCalls,
}

/// Classification of a complete `<｜DSML｜...>` / `<|DSML|...>` tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DsmlTagKind {
    EnvelopeOpen(DsmlEnvelopeKind),
    EnvelopeClose(DsmlEnvelopeKind),
    Other,
}

/// Streaming match result at byte 0 of `buf` for a DSML tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DsmlTagMatch {
    /// Complete tag spanning `0..byte_len`.
    Complete { byte_len: usize, kind: DsmlTagKind },
    /// Valid proper prefix of a DSML tag (only emitted when `!final_eof` and `< MAX_DSML_TAG_BYTES`).
    Incomplete,
    /// Byte 0 cannot start a valid DSML tag.
    NoMatch,
}

/// Streaming match result at byte 0 of `buf` for a `DeepSeek` V3 chat-template token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DeepSeekTokenMatch {
    /// Complete template token spanning `0..byte_len`.
    Complete(usize),
    /// Valid proper prefix (only emitted when `!final_eof` and `< MAX_DEEPSEEK_TOKEN_BYTES`).
    Incomplete,
    /// Byte 0 cannot start a `DeepSeek` template token.
    NoMatch,
}

/// Classify whether `buf` starts with a DSML tag (`<[/][｜|]{1,2}DSML[｜|]{1,2}name...>`).
pub(super) fn classify_dsml_tag_at_start(buf: &str, final_eof: bool) -> DsmlTagMatch {
    match parse_dsml_tag_at_start(buf, final_eof) {
        ParsedDsmlTag::Complete {
            byte_len,
            name,
            is_closing,
            is_self_closing,
        } => {
            let kind = if is_self_closing {
                DsmlTagKind::Other
            } else {
                classify_tag_name(name, is_closing)
            };
            DsmlTagMatch::Complete { byte_len, kind }
        }
        ParsedDsmlTag::Incomplete => DsmlTagMatch::Incomplete,
        ParsedDsmlTag::NoMatch => DsmlTagMatch::NoMatch,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedDsmlTag<'a> {
    Complete {
        byte_len: usize,
        name: &'a str,
        is_closing: bool,
        is_self_closing: bool,
    },
    Incomplete,
    NoMatch,
}

fn parse_dsml_tag_at_start(buf: &str, final_eof: bool) -> ParsedDsmlTag<'_> {
    if !buf.starts_with('<') {
        return ParsedDsmlTag::NoMatch;
    }
    let mut pos: usize = 1;

    // Optional leading whitespace (bounded so normal `a <   b` never stalls).
    pos = skip_bounded_spaces(buf, pos);
    if pos == buf.len() {
        return incomplete_parsed_if_streaming(buf.len(), final_eof);
    }

    // Optional closing slash `/`.
    let is_closing = buf.as_bytes().get(pos) == Some(&b'/');
    if is_closing {
        pos = pos.saturating_add(1);
        pos = skip_bounded_spaces(buf, pos);
        if pos == buf.len() {
            return incomplete_parsed_if_streaming(buf.len(), final_eof);
        }
    }

    // 1..=2 opening pipes (`|` or `｜`).
    let (after_open_pipes, open_pipes) = consume_pipes(buf, pos);
    if open_pipes == 0 {
        return ParsedDsmlTag::NoMatch;
    }
    pos = after_open_pipes;
    pos = skip_bounded_spaces(buf, pos);
    if pos == buf.len() {
        return incomplete_parsed_if_streaming(buf.len(), final_eof);
    }

    // Literal `DSML`.
    let after_pipes = buf.get(pos..).unwrap_or_default();
    if let Some(after_dsml) = after_pipes.strip_prefix("DSML") {
        pos = buf.len().saturating_sub(after_dsml.len());
    } else if "DSML".starts_with(after_pipes) {
        return incomplete_parsed_if_streaming(buf.len(), final_eof);
    } else {
        return ParsedDsmlTag::NoMatch;
    }

    pos = skip_bounded_spaces(buf, pos);
    if pos == buf.len() {
        return incomplete_parsed_if_streaming(buf.len(), final_eof);
    }

    // 1..=2 closing pipes (`|` or `｜`).
    let (after_close_pipes, close_pipes) = consume_pipes(buf, pos);
    if close_pipes == 0 {
        return ParsedDsmlTag::NoMatch;
    }
    pos = after_close_pipes;
    pos = skip_bounded_spaces(buf, pos);
    if pos == buf.len() {
        return incomplete_parsed_if_streaming(buf.len(), final_eof);
    }

    // Tag name: at least one ASCII letter/underscore/digit starting with an ASCII letter.
    let name_start = pos;
    let bytes = buf.as_bytes();
    if !bytes.get(pos).is_some_and(u8::is_ascii_alphabetic) {
        return ParsedDsmlTag::NoMatch;
    }
    while bytes
        .get(pos)
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        pos = pos.saturating_add(1);
    }
    let tag_name = buf.get(name_start..pos).unwrap_or_default();

    // Scan optional attributes until `>` within MAX_DSML_TAG_BYTES (no nested `<` or newlines).
    let limit = buf.len().min(MAX_DSML_TAG_BYTES);
    let mut scan = pos;
    while scan < limit {
        match bytes.get(scan) {
            Some(b'>') => {
                let byte_len = scan.saturating_add(1);
                let attr_tail = buf.get(pos..scan).unwrap_or_default().trim_end();
                let is_self_closing = !is_closing && attr_tail.ends_with('/');
                return ParsedDsmlTag::Complete {
                    byte_len,
                    name: tag_name,
                    is_closing,
                    is_self_closing,
                };
            }
            Some(b'<' | b'\n' | b'\r') => return ParsedDsmlTag::NoMatch,
            Some(_) => scan = scan.saturating_add(1),
            None => break,
        }
    }

    incomplete_parsed_if_streaming(buf.len(), final_eof)
}

/// Classify whether `buf` starts with a `DeepSeek` V3 chat-template token
/// (`<｜tool▁calls▁begin｜>`, `<｜Assistant｜>`, `<|EOT|>`, etc., including `_` re-spellings
/// carrying at least one fullwidth `｜`).
pub(super) fn classify_deepseek_template_token(buf: &str, final_eof: bool) -> DeepSeekTokenMatch {
    match parse_deepseek_template_token(buf, final_eof) {
        ParsedDeepSeekToken::Complete { byte_len, .. } => DeepSeekTokenMatch::Complete(byte_len),
        ParsedDeepSeekToken::Incomplete => DeepSeekTokenMatch::Incomplete,
        ParsedDeepSeekToken::NoMatch => DeepSeekTokenMatch::NoMatch,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedDeepSeekToken {
    Complete {
        byte_len: usize,
        key: Option<&'static str>,
    },
    Incomplete,
    NoMatch,
}

fn parse_deepseek_template_token(buf: &str, final_eof: bool) -> ParsedDeepSeekToken {
    if !buf.starts_with('<') {
        return ParsedDeepSeekToken::NoMatch;
    }

    for &literal in DEEPSEEK_EXACT_LITERALS {
        if buf.starts_with(literal) {
            return ParsedDeepSeekToken::Complete {
                byte_len: literal.len(),
                key: None,
            };
        }
        if !final_eof && literal.starts_with(buf) {
            return ParsedDeepSeekToken::Incomplete;
        }
    }

    let mut pos: usize = 1;
    let rest_after_lt = buf.get(pos..).unwrap_or_default();
    if rest_after_lt.is_empty() {
        return if final_eof {
            ParsedDeepSeekToken::NoMatch
        } else {
            ParsedDeepSeekToken::Incomplete
        };
    }

    let has_leading_bar = if rest_after_lt.starts_with(FULLWIDTH_BAR) {
        pos = pos.saturating_add(FULLWIDTH_BAR.len());
        true
    } else {
        false
    };

    // Parse identifier characters (`[A-Za-z]`, `▁`, `_`) normalized to `_`.
    let mut key = String::new();
    let mut chars = buf.get(pos..).unwrap_or_default().char_indices();
    let mut consumed_name = 0;
    let mut ended_by_bar_or_gt = false;
    for (rel, ch) in chars.by_ref() {
        if ch.is_ascii_alphabetic() {
            key.push(ch);
            consumed_name = rel.saturating_add(ch.len_utf8());
        } else if ch == SENTENCEPIECE_SPACE || ch == '_' {
            key.push('_');
            consumed_name = rel.saturating_add(ch.len_utf8());
        } else {
            consumed_name = rel;
            ended_by_bar_or_gt = true;
            break;
        }
        if pos.saturating_add(consumed_name) >= MAX_DEEPSEEK_TOKEN_BYTES {
            return ParsedDeepSeekToken::NoMatch;
        }
    }
    pos = pos.saturating_add(consumed_name);

    if !ended_by_bar_or_gt {
        // Reached end of `buf` while still reading name characters.
        if !final_eof
            && buf.len() < MAX_DEEPSEEK_TOKEN_BYTES
            && DEEPSEEK_TEMPLATE_KEYS
                .iter()
                .any(|known| known.starts_with(&key))
        {
            return ParsedDeepSeekToken::Incomplete;
        }
        return ParsedDeepSeekToken::NoMatch;
    }

    let rest_after_name = buf.get(pos..).unwrap_or_default();
    let has_trailing_bar = if rest_after_name.starts_with(FULLWIDTH_BAR) {
        pos = pos.saturating_add(FULLWIDTH_BAR.len());
        true
    } else {
        false
    };

    if !has_leading_bar && !has_trailing_bar {
        return ParsedDeepSeekToken::NoMatch;
    }
    let Some(&canonical_key) = DEEPSEEK_TEMPLATE_KEYS
        .iter()
        .find(|&&known| known == key.as_str())
    else {
        return ParsedDeepSeekToken::NoMatch;
    };

    let tail = buf.get(pos..).unwrap_or_default();
    if tail.is_empty() {
        return if !final_eof && buf.len() < MAX_DEEPSEEK_TOKEN_BYTES {
            ParsedDeepSeekToken::Incomplete
        } else {
            ParsedDeepSeekToken::NoMatch
        };
    }
    if tail.starts_with('>') {
        return ParsedDeepSeekToken::Complete {
            byte_len: pos.saturating_add(1),
            key: Some(canonical_key),
        };
    }
    ParsedDeepSeekToken::NoMatch
}

/// Strip leaked `DeepSeek` `DSML` or chat-template tool-call markup from `text`, preserving
/// Markdown fenced code blocks and inline code spans verbatim.
///
/// Returns `None` when `text` contains no unquoted leaked markup.
pub fn strip_dsml_tool_markup(text: &str) -> Option<String> {
    if !text.contains("DSML")
        && !text.contains(FULLWIDTH_BAR_CHAR)
        && !text.contains(DEEPSEEK_EOT_LITERAL)
    {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut changed = false;
    let code_spans = find_quoted_code_spans(text);

    for (code_start, code_end) in code_spans {
        if let Some(prose) = text.get(cursor..code_start) {
            let stripped = strip_unquoted_dsml_segment(prose, cursor == 0, false);
            if stripped != prose {
                changed = true;
            }
            out.push_str(&stripped);
        }
        if let Some(code) = text.get(code_start..code_end) {
            out.push_str(code);
        }
        cursor = code_end;
    }
    if let Some(tail) = text.get(cursor..) {
        let stripped = strip_unquoted_dsml_segment(tail, cursor == 0, true);
        if stripped != tail {
            changed = true;
        }
        out.push_str(&stripped);
    }

    changed.then_some(out)
}

/// Cut leaked `DSML` markup off the tail of a string tool-call argument value.
///
/// `DeepSeek` sometimes terminates a JSON string argument with `</｜DSML｜parameter>` or
/// `</｜DSML｜ parameter>`. Only a tail that is nothing but complete tags and whitespace is cut.
/// A value with other text or a quote character after its first tag is about `DSML` itself, such
/// as file content, and is left untouched (`None`).
pub fn strip_dsml_argument_leak(value: &str) -> Option<&str> {
    if !value.contains("DSML") {
        return None;
    }
    let mut pos = 0;
    while pos < value.len() {
        let rest = value.get(pos..)?;
        let rel = rest.find('<')?;
        let tag_start = pos.saturating_add(rel);
        let at_tag = value.get(tag_start..)?;
        if starts_with_dsml_tag_prefix(at_tag) {
            if at_tag.contains(['"', '\'', '`']) || !is_only_markup(at_tag) {
                return None;
            }
            return value.get(..tag_start);
        }
        pos = tag_start.saturating_add(1);
    }
    None
}

fn is_only_markup(text: &str) -> bool {
    let mut rest = text.trim_start();
    while !rest.is_empty() {
        let Some(after_tag) = strip_markup_tag(rest) else {
            return false;
        };
        rest = after_tag.trim_start();
    }
    true
}

fn strip_markup_tag(text: &str) -> Option<&str> {
    if let DsmlTagMatch::Complete { byte_len, .. } = classify_dsml_tag_at_start(text, true) {
        return text.get(byte_len..);
    }
    if let DeepSeekTokenMatch::Complete(byte_len) = classify_deepseek_template_token(text, true) {
        return text.get(byte_len..);
    }
    None
}

fn starts_with_dsml_tag_prefix(text: &str) -> bool {
    if !text.starts_with('<') {
        return false;
    }
    let mut pos = skip_bounded_spaces(text, 1);
    if text.as_bytes().get(pos) == Some(&b'/') {
        pos = skip_bounded_spaces(text, pos.saturating_add(1));
    }
    let (after_open, open_pipes) = consume_pipes(text, pos);
    if open_pipes == 0 {
        return false;
    }
    pos = skip_bounded_spaces(text, after_open);
    let Some(after_dsml) = text.get(pos..).and_then(|rest| rest.strip_prefix("DSML")) else {
        return false;
    };
    pos = text.len().saturating_sub(after_dsml.len());
    pos = skip_bounded_spaces(text, pos);
    let (_, close_pipes) = consume_pipes(text, pos);
    close_pipes > 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BlockKey {
    Dsml(String),
    DeepSeek(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SegmentTokenKind {
    BlockOpen(BlockKey),
    BlockClose(BlockKey),
    Standalone,
    SelfClosingDsml,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SegmentToken {
    start: usize,
    end: usize,
    kind: SegmentTokenKind,
    strips_leading_tool_name: bool,
}

fn deepseek_block_open(key: &str) -> Option<&'static str> {
    match key {
        "tool_calls_begin" => Some("tool_calls"),
        "tool_call_begin" => Some("tool_call"),
        "tool_outputs_begin" => Some("tool_outputs"),
        "tool_output_begin" => Some("tool_output"),
        "search_begin" => Some("search"),
        "fim_begin" => Some("fim"),
        _ => None,
    }
}

fn deepseek_block_close(key: &str) -> Option<&'static str> {
    match key {
        "tool_calls_end" => Some("tool_calls"),
        "tool_call_end" => Some("tool_call"),
        "tool_outputs_end" => Some("tool_outputs"),
        "tool_output_end" => Some("tool_output"),
        "search_end" => Some("search"),
        "fim_end" => Some("fim"),
        _ => None,
    }
}

fn scan_unquoted_segment_tokens(segment: &str) -> Vec<SegmentToken> {
    let mut tokens = Vec::new();
    let mut pos = 0;
    while pos < segment.len() {
        let Some(rest) = segment.get(pos..) else {
            break;
        };
        let Some(rel) = rest.find('<') else {
            break;
        };
        let start = pos.saturating_add(rel);
        let at_start = segment.get(start..).unwrap_or_default();
        if let ParsedDsmlTag::Complete {
            byte_len,
            name,
            is_closing,
            is_self_closing,
        } = parse_dsml_tag_at_start(at_start, true)
        {
            let (kind, strips_leading_tool_name) = if is_closing {
                (
                    SegmentTokenKind::BlockClose(BlockKey::Dsml(name.to_owned())),
                    false,
                )
            } else if is_self_closing {
                (SegmentTokenKind::SelfClosingDsml, true)
            } else {
                (
                    SegmentTokenKind::BlockOpen(BlockKey::Dsml(name.to_owned())),
                    true,
                )
            };
            let end = start.saturating_add(byte_len);
            tokens.push(SegmentToken {
                start,
                end,
                kind,
                strips_leading_tool_name,
            });
            pos = end;
            continue;
        }
        if let ParsedDeepSeekToken::Complete { byte_len, key } =
            parse_deepseek_template_token(at_start, true)
        {
            let (kind, strips_leading_tool_name) = match key {
                Some(key_name) => {
                    if let Some(block) = deepseek_block_open(key_name) {
                        let tool_block = matches!(
                            block,
                            "tool_calls" | "tool_call" | "tool_outputs" | "tool_output"
                        );
                        (
                            SegmentTokenKind::BlockOpen(BlockKey::DeepSeek(block)),
                            tool_block,
                        )
                    } else if let Some(block) = deepseek_block_close(key_name) {
                        (
                            SegmentTokenKind::BlockClose(BlockKey::DeepSeek(block)),
                            false,
                        )
                    } else {
                        (SegmentTokenKind::Standalone, false)
                    }
                }
                None => (SegmentTokenKind::Standalone, false),
            };
            let end = start.saturating_add(byte_len);
            tokens.push(SegmentToken {
                start,
                end,
                kind,
                strips_leading_tool_name,
            });
            pos = end;
            continue;
        }
        pos = start.saturating_add(1);
    }
    tokens
}

fn strip_unquoted_dsml_segment(
    segment: &str,
    is_first_segment: bool,
    is_tail_segment: bool,
) -> String {
    let tokens = scan_unquoted_segment_tokens(segment);
    if tokens.is_empty() {
        return segment.to_owned();
    }

    let mut matched_close: Vec<Option<usize>> = vec![None; tokens.len()];
    let mut open_stack: Vec<(usize, &BlockKey)> = Vec::new();
    for (idx, token) in tokens.iter().enumerate() {
        match &token.kind {
            SegmentTokenKind::BlockOpen(key) => {
                open_stack.push((idx, key));
            }
            SegmentTokenKind::BlockClose(key) => {
                if let Some(stack_pos) = open_stack
                    .iter()
                    .rposition(|(_, open_key)| *open_key == key)
                {
                    if let Some(&(open_idx, _)) = open_stack.get(stack_pos) {
                        if let Some(slot) = matched_close.get_mut(open_idx) {
                            *slot = Some(idx);
                        }
                    }
                    open_stack.truncate(stack_pos);
                }
            }
            SegmentTokenKind::Standalone | SegmentTokenKind::SelfClosingDsml => {}
        }
    }

    let mut spans: Vec<(usize, usize, bool)> = Vec::new();
    let mut prev_end: usize = 0;
    let mut idx = 0;
    while let Some(token) = tokens.get(idx) {
        let mut cut_start = token.start;
        if token.strips_leading_tool_name {
            if let Some(before) = segment.get(prev_end..cut_start) {
                if let Some(rel_start) = trailing_tool_name_line_start(before) {
                    cut_start = prev_end.saturating_add(rel_start);
                }
            }
        }

        match &token.kind {
            SegmentTokenKind::BlockOpen(_) => {
                if let Some(Some(close_idx)) = matched_close.get(idx).copied() {
                    let cut_end = tokens.get(close_idx).map_or(token.end, |close| close.end);
                    spans.push((cut_start, cut_end, true));
                    prev_end = cut_end;
                    idx = close_idx.saturating_add(1);
                } else {
                    let mut cut_end = segment
                        .get(token.end..)
                        .and_then(find_blank_line)
                        .map_or(segment.len(), |rel| token.end.saturating_add(rel));
                    idx = idx.saturating_add(1);
                    while let Some(next_tok) = tokens.get(idx) {
                        if next_tok.start >= cut_end {
                            break;
                        }
                        if let Some(Some(close_idx)) = matched_close.get(idx).copied() {
                            let inner_end = tokens
                                .get(close_idx)
                                .map_or(next_tok.end, |close| close.end);
                            if inner_end > cut_end {
                                cut_end = inner_end;
                            }
                            idx = close_idx.saturating_add(1);
                        } else {
                            if next_tok.end > cut_end {
                                cut_end = next_tok.end;
                            }
                            idx = idx.saturating_add(1);
                        }
                    }
                    spans.push((cut_start, cut_end, true));
                    prev_end = cut_end;
                }
            }
            SegmentTokenKind::BlockClose(_)
            | SegmentTokenKind::Standalone
            | SegmentTokenKind::SelfClosingDsml => {
                spans.push((cut_start, token.end, false));
                prev_end = token.end;
                idx = idx.saturating_add(1);
            }
        }
    }

    let mut out = String::with_capacity(segment.len());
    let mut cursor = 0;
    let mut collapse_after_block = false;
    for &(cut_start, cut_end, is_block) in &spans {
        if let Some(kept) = segment.get(cursor..cut_start) {
            append_kept_slice(&mut out, kept, collapse_after_block, is_first_segment);
        }
        cursor = cut_end;
        collapse_after_block = is_block;
    }
    if let Some(tail) = segment.get(cursor..) {
        append_kept_slice(&mut out, tail, collapse_after_block, is_first_segment);
    }
    if is_tail_segment
        && spans
            .last()
            .is_some_and(|&(_, cut_end, is_block)| is_block && cut_end == segment.len())
    {
        let trimmed_len = out.trim_end_matches([' ', '\t', '\r', '\n']).len();
        out.truncate(trimmed_len);
    }
    out
}

fn append_kept_slice(
    out: &mut String,
    kept: &str,
    collapse_after_block: bool,
    is_first_segment: bool,
) {
    if !collapse_after_block || kept.is_empty() {
        out.push_str(kept);
        return;
    }
    if out.is_empty() {
        if is_first_segment {
            out.push_str(kept.trim_start_matches(['\r', '\n']));
        } else {
            out.push_str(kept);
        }
        return;
    }
    let trailing_nls = out
        .bytes()
        .rev()
        .take_while(|byte| matches!(*byte, b'\n' | b'\r'))
        .filter(|byte| *byte == b'\n')
        .count();
    if trailing_nls == 0 {
        out.push_str(kept);
        return;
    }
    if trailing_nls >= 2 {
        out.push_str(kept.trim_start_matches(['\r', '\n']));
        return;
    }
    if let Some(after_crlf) = kept.strip_prefix("\r\n") {
        out.push_str("\r\n");
        out.push_str(after_crlf.trim_start_matches(['\r', '\n']));
    } else if let Some(after_lf) = kept.strip_prefix('\n') {
        out.push('\n');
        out.push_str(after_lf.trim_start_matches(['\r', '\n']));
    } else {
        out.push_str(kept);
    }
}

fn trailing_tool_name_line_start(before: &str) -> Option<usize> {
    let trimmed_ws_tail = before.trim_end_matches([' ', '\t']);
    let without_nl = trimmed_ws_tail
        .strip_suffix("\r\n")
        .or_else(|| trimmed_ws_tail.strip_suffix('\n'))?;
    let line_start = without_nl.rfind('\n').map_or(0, |nl| nl.saturating_add(1));
    let candidate = without_nl.get(line_start..)?.trim();
    let first = candidate.as_bytes().first()?;
    if !(first.is_ascii_alphabetic() || *first == b'_') {
        return None;
    }
    if candidate
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    {
        Some(line_start)
    } else {
        None
    }
}

fn find_blank_line(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        let rel = bytes.get(pos..)?.iter().position(|byte| *byte == b'\n')?;
        let nl = pos.saturating_add(rel);
        let mut scan = nl.saturating_add(1);
        while matches!(bytes.get(scan), Some(b' ' | b'\t' | b'\r')) {
            scan = scan.saturating_add(1);
        }
        if bytes.get(scan) == Some(&b'\n') {
            return Some(nl);
        }
        pos = nl.saturating_add(1);
    }
    None
}

pub(super) fn find_quoted_code_spans(text: &str) -> Vec<(usize, usize)> {
    let fence_ranges = compute_fence_ranges(text);
    let mut spans = Vec::with_capacity(fence_ranges.len());
    let mut cursor = 0;

    for (fence_start, fence_end) in fence_ranges {
        if let Some(region) = text.get(cursor..fence_start) {
            collect_inline_code_spans_in_region(region, cursor, &mut spans);
        }
        spans.push((fence_start, fence_end));
        cursor = fence_end;
    }

    if let Some(tail) = text.get(cursor..) {
        collect_inline_code_spans_in_region(tail, cursor, &mut spans);
    }

    spans
}

fn collect_inline_code_spans_in_region(
    region: &str,
    base_offset: usize,
    spans: &mut Vec<(usize, usize)>,
) {
    if !region.contains('`') {
        return;
    }

    let mut paragraph_bounds: Option<(usize, usize)> = None;
    let mut line_start = 0;
    while line_start <= region.len() {
        let rest = region.get(line_start..).unwrap_or_default();
        let newline = rest.find('\n');
        let line_end = match newline {
            Some(rel) => line_start.saturating_add(rel),
            None => region.len(),
        };
        let line = region.get(line_start..line_end).unwrap_or_default();
        let is_blank = line
            .bytes()
            .all(|byte| matches!(byte, b' ' | b'\t' | b'\r'));

        if is_blank {
            if let Some((para_start, para_end)) = paragraph_bounds.take() {
                if let Some(paragraph) = region.get(para_start..para_end) {
                    collect_inline_code_spans_in_paragraph(
                        paragraph,
                        base_offset.saturating_add(para_start),
                        spans,
                    );
                }
            }
        } else {
            paragraph_bounds = Some(match paragraph_bounds {
                Some((para_start, _)) => (para_start, line_end),
                None => (line_start, line_end),
            });
        }

        let Some(rel) = newline else {
            break;
        };
        line_start = line_start.saturating_add(rel).saturating_add(1);
    }

    if let Some((para_start, para_end)) = paragraph_bounds {
        if let Some(paragraph) = region.get(para_start..para_end) {
            collect_inline_code_spans_in_paragraph(
                paragraph,
                base_offset.saturating_add(para_start),
                spans,
            );
        }
    }
}

fn collect_inline_code_spans_in_paragraph(
    paragraph: &str,
    base_offset: usize,
    spans: &mut Vec<(usize, usize)>,
) {
    if !paragraph.contains('`') {
        return;
    }

    let bytes = paragraph.as_bytes();
    let mut runs_by_len: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut scan = 0;
    while scan < bytes.len() {
        if bytes.get(scan) == Some(&b'`') {
            let run_start = scan;
            while bytes.get(scan) == Some(&b'`') {
                scan = scan.saturating_add(1);
            }
            let run_len = scan.saturating_sub(run_start);
            runs_by_len.entry(run_len).or_default().push(run_start);
        } else {
            scan = scan.saturating_add(1);
        }
    }

    let mut pos = 0;
    let mut escaped = false;
    while pos < bytes.len() {
        match bytes.get(pos) {
            Some(b'\\') => {
                escaped = !escaped;
                pos = pos.saturating_add(1);
            }
            Some(b'`') if escaped => {
                escaped = false;
                pos = pos.saturating_add(1);
            }
            Some(b'`') => {
                let open_start = pos;
                while bytes.get(pos) == Some(&b'`') {
                    pos = pos.saturating_add(1);
                }
                let open_len = pos.saturating_sub(open_start);
                if let Some(positions) = runs_by_len.get(&open_len) {
                    let next_idx = positions.partition_point(|&start| start < pos);
                    if let Some(&close_start) = positions.get(next_idx) {
                        let close_end = close_start.saturating_add(open_len);
                        spans.push((
                            base_offset.saturating_add(open_start),
                            base_offset.saturating_add(close_end),
                        ));
                        pos = close_end;
                    }
                }
            }
            Some(_) => {
                escaped = false;
                pos = pos.saturating_add(1);
            }
            None => break,
        }
    }
}

fn skip_bounded_spaces(buf: &str, start: usize) -> usize {
    let bytes = buf.as_bytes();
    let mut pos = start;
    let mut count = 0;
    while count < MAX_INNER_SPACES && matches!(bytes.get(pos), Some(b' ' | b'\t')) {
        pos = pos.saturating_add(1);
        count = count.saturating_add(1);
    }
    pos
}

fn consume_pipes(buf: &str, start: usize) -> (usize, usize) {
    let mut pos = start;
    let mut count: usize = 0;
    while count < 2 {
        let rest = buf.get(pos..).unwrap_or_default();
        if rest.starts_with('|') {
            pos = pos.saturating_add(1);
            count = count.saturating_add(1);
        } else if rest.starts_with(FULLWIDTH_BAR) {
            pos = pos.saturating_add(FULLWIDTH_BAR.len());
            count = count.saturating_add(1);
        } else {
            break;
        }
    }
    (pos, count)
}

fn classify_tag_name(name: &str, is_closing: bool) -> DsmlTagKind {
    match (name, is_closing) {
        ("tool_calls", false) => DsmlTagKind::EnvelopeOpen(DsmlEnvelopeKind::ToolCalls),
        ("tool_calls", true) => DsmlTagKind::EnvelopeClose(DsmlEnvelopeKind::ToolCalls),
        ("function_calls", false) => DsmlTagKind::EnvelopeOpen(DsmlEnvelopeKind::FunctionCalls),
        ("function_calls", true) => DsmlTagKind::EnvelopeClose(DsmlEnvelopeKind::FunctionCalls),
        _ => DsmlTagKind::Other,
    }
}

const fn incomplete_parsed_if_streaming(buf_len: usize, final_eof: bool) -> ParsedDsmlTag<'static> {
    if !final_eof && buf_len < MAX_DSML_TAG_BYTES {
        ParsedDsmlTag::Incomplete
    } else {
        ParsedDsmlTag::NoMatch
    }
}
