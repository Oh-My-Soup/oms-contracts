//! Streaming `DeepSeek` `DSML` (`<｜DSML｜...>`, `<|DSML|...>`) and `DeepSeek` chat-template token
//! classifier plus standalone leak-stripping helpers (pure Rust, zero regex, `CS-35`, `CS-37`).

/// Maximum byte length of a single `<｜DSML｜...>` / `<|DSML|...>` tag held back while streaming.
pub(super) const MAX_DSML_TAG_BYTES: usize = 192;

/// Maximum byte length of a `DeepSeek` V3 chat-template token (`<｜tool▁outputs▁begin｜>`).
pub(super) const MAX_DEEPSEEK_TOKEN_BYTES: usize = 40;

const MAX_INNER_SPACES: usize = 4;
const FULLWIDTH_BAR: &str = "｜";
const FULLWIDTH_BAR_CHAR: char = '｜';
const SENTENCEPIECE_SPACE: char = '▁';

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

const DEEPSEEK_EXACT_LITERALS: &[&str] = &["<｜▁pad▁｜>", "<|EOT|>"];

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
    if !buf.starts_with('<') {
        return DsmlTagMatch::NoMatch;
    }
    let mut pos: usize = 1;

    // Optional leading whitespace (bounded so normal `a <   b` never stalls).
    pos = skip_bounded_spaces(buf, pos);
    if pos == buf.len() {
        return incomplete_if_streaming(buf.len(), final_eof);
    }

    // Optional closing slash `/`.
    let is_closing = buf.as_bytes().get(pos) == Some(&b'/');
    if is_closing {
        pos = pos.saturating_add(1);
        pos = skip_bounded_spaces(buf, pos);
        if pos == buf.len() {
            return incomplete_if_streaming(buf.len(), final_eof);
        }
    }

    // 1..=2 opening pipes (`|` or `｜`).
    let (after_open_pipes, open_pipes) = consume_pipes(buf, pos);
    if open_pipes == 0 {
        return DsmlTagMatch::NoMatch;
    }
    pos = after_open_pipes;
    pos = skip_bounded_spaces(buf, pos);
    if pos == buf.len() {
        return incomplete_if_streaming(buf.len(), final_eof);
    }

    // Literal `DSML`.
    let after_pipes = buf.get(pos..).unwrap_or_default();
    if let Some(after_dsml) = after_pipes.strip_prefix("DSML") {
        pos = buf.len().saturating_sub(after_dsml.len());
    } else if "DSML".starts_with(after_pipes) {
        return incomplete_if_streaming(buf.len(), final_eof);
    } else {
        return DsmlTagMatch::NoMatch;
    }

    pos = skip_bounded_spaces(buf, pos);
    if pos == buf.len() {
        return incomplete_if_streaming(buf.len(), final_eof);
    }

    // 1..=2 closing pipes (`|` or `｜`).
    let (after_close_pipes, close_pipes) = consume_pipes(buf, pos);
    if close_pipes == 0 {
        return DsmlTagMatch::NoMatch;
    }
    pos = after_close_pipes;
    pos = skip_bounded_spaces(buf, pos);
    if pos == buf.len() {
        return incomplete_if_streaming(buf.len(), final_eof);
    }

    // Tag name: at least one ASCII letter/underscore/digit starting with an ASCII letter.
    let name_start = pos;
    let bytes = buf.as_bytes();
    if !bytes.get(pos).is_some_and(u8::is_ascii_alphabetic) {
        return DsmlTagMatch::NoMatch;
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
                let kind = classify_tag_name(tag_name, is_closing);
                return DsmlTagMatch::Complete { byte_len, kind };
            }
            Some(b'<' | b'\n' | b'\r') => return DsmlTagMatch::NoMatch,
            Some(_) => scan = scan.saturating_add(1),
            None => break,
        }
    }

    if !final_eof && buf.len() < MAX_DSML_TAG_BYTES {
        DsmlTagMatch::Incomplete
    } else {
        DsmlTagMatch::NoMatch
    }
}

/// Classify whether `buf` starts with a `DeepSeek` V3 chat-template token
/// (`<｜tool▁calls▁begin｜>`, `<｜Assistant｜>`, `<|EOT|>`, etc., including `_` re-spellings
/// carrying at least one fullwidth `｜`).
pub(super) fn classify_deepseek_template_token(buf: &str, final_eof: bool) -> DeepSeekTokenMatch {
    if !buf.starts_with('<') {
        return DeepSeekTokenMatch::NoMatch;
    }

    for &literal in DEEPSEEK_EXACT_LITERALS {
        if buf.starts_with(literal) {
            return DeepSeekTokenMatch::Complete(literal.len());
        }
        if !final_eof && literal.starts_with(buf) {
            return DeepSeekTokenMatch::Incomplete;
        }
    }

    let mut pos: usize = 1;
    let rest_after_lt = buf.get(pos..).unwrap_or_default();
    if rest_after_lt.is_empty() {
        return if final_eof {
            DeepSeekTokenMatch::NoMatch
        } else {
            DeepSeekTokenMatch::Incomplete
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
            return DeepSeekTokenMatch::NoMatch;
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
            return DeepSeekTokenMatch::Incomplete;
        }
        return DeepSeekTokenMatch::NoMatch;
    }

    let rest_after_name = buf.get(pos..).unwrap_or_default();
    let has_trailing_bar = if rest_after_name.starts_with(FULLWIDTH_BAR) {
        pos = pos.saturating_add(FULLWIDTH_BAR.len());
        true
    } else {
        false
    };

    if !has_leading_bar && !has_trailing_bar {
        return DeepSeekTokenMatch::NoMatch;
    }
    if !DEEPSEEK_TEMPLATE_KEYS.contains(&key.as_str()) {
        return DeepSeekTokenMatch::NoMatch;
    }

    let tail = buf.get(pos..).unwrap_or_default();
    if tail.is_empty() {
        return if !final_eof && buf.len() < MAX_DEEPSEEK_TOKEN_BYTES {
            DeepSeekTokenMatch::Incomplete
        } else {
            DeepSeekTokenMatch::NoMatch
        };
    }
    if tail.starts_with('>') {
        return DeepSeekTokenMatch::Complete(pos.saturating_add(1));
    }
    DeepSeekTokenMatch::NoMatch
}

/// Strip leaked `DeepSeek` `DSML` or chat-template tool-call markup from `text`, preserving
/// Markdown fenced code blocks and inline code spans verbatim.
///
/// Returns `None` when `text` contains no unquoted leaked markup.
pub fn strip_dsml_tool_markup(text: &str) -> Option<String> {
    if !text.contains("DSML") && !text.contains(FULLWIDTH_BAR_CHAR) {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut changed = false;

    for (code_start, code_end) in find_quoted_code_spans(text) {
        if let Some(prose) = text.get(cursor..code_start) {
            let stripped = strip_unquoted_dsml_segment(prose);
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
        let stripped = strip_unquoted_dsml_segment(tail);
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
/// `</｜DSML｜ parameter>` followed by no quote characters. Values that intentionally quote
/// `DSML` markup carry a quote character after the tag and are left untouched (`None`).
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
            let tail = value.get(tag_start..)?;
            if tail.contains(['"', '\'', '`']) {
                return None;
            }
            return value.get(..tag_start);
        }
        pos = tag_start.saturating_add(1);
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

fn strip_unquoted_dsml_segment(segment: &str) -> String {
    let mut tags: Vec<(usize, usize, bool)> = Vec::new();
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
        if let DsmlTagMatch::Complete { byte_len, .. } = classify_dsml_tag_at_start(at_start, true)
        {
            let closing = at_start
                .get(1..)
                .is_some_and(|after| after.trim_start().starts_with('/'));
            tags.push((start, start.saturating_add(byte_len), closing));
            pos = start.saturating_add(byte_len);
            continue;
        }
        if let DeepSeekTokenMatch::Complete(byte_len) =
            classify_deepseek_template_token(at_start, true)
        {
            let raw = at_start.get(..byte_len).unwrap_or_default();
            let closing = raw.contains("end");
            tags.push((start, start.saturating_add(byte_len), closing));
            pos = start.saturating_add(byte_len);
            continue;
        }
        pos = start.saturating_add(1);
    }

    let (Some(&(first_start, _, _)), Some(&(_, last_end, last_closing))) =
        (tags.first(), tags.last())
    else {
        return segment.to_owned();
    };

    let mut cut_start = first_start;
    if let Some(before_first) = segment.get(..first_start) {
        if let Some(stripped_start) = trailing_tool_name_line_start(before_first) {
            cut_start = stripped_start;
        }
    }

    let mut cut_end = last_end;
    if !last_closing {
        if let Some(after_last) = segment.get(last_end..) {
            if let Some(blank_pos) = find_blank_line(after_last) {
                cut_end = last_end.saturating_add(blank_pos);
            } else {
                cut_end = segment.len();
            }
        }
    }

    let before = segment.get(..cut_start).unwrap_or_default().trim_end();
    let after = segment.get(cut_end..).unwrap_or_default().trim_start();
    if !before.is_empty() && !after.is_empty() {
        format!("{before}\n\n{after}")
    } else {
        format!("{before}{after}")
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

fn find_quoted_code_spans(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let bytes = text.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        let rest = text.get(pos..).unwrap_or_default();
        if rest.starts_with("```") || rest.starts_with("~~~") {
            let marker = if rest.starts_with("```") {
                "```"
            } else {
                "~~~"
            };
            let after_open = pos.saturating_add(3);
            let close = text
                .get(after_open..)
                .and_then(|tail| tail.find(marker))
                .map_or(text.len(), |rel| {
                    after_open.saturating_add(rel).saturating_add(3)
                });
            spans.push((pos, close));
            pos = close;
            continue;
        }
        if bytes.get(pos) == Some(&b'`') {
            let after_tick = pos.saturating_add(1);
            if let Some(tail) = text.get(after_tick..) {
                if let Some(rel) = tail.find(['`', '\n']) {
                    if tail.as_bytes().get(rel) == Some(&b'`') {
                        let end = after_tick.saturating_add(rel).saturating_add(1);
                        spans.push((pos, end));
                        pos = end;
                        continue;
                    }
                }
            }
        }
        pos = pos.saturating_add(1);
    }
    spans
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

const fn incomplete_if_streaming(buf_len: usize, final_eof: bool) -> DsmlTagMatch {
    if !final_eof && buf_len < MAX_DSML_TAG_BYTES {
        DsmlTagMatch::Incomplete
    } else {
        DsmlTagMatch::NoMatch
    }
}
