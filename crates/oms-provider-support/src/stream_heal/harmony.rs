//! Harmony protocol control-token definitions, header parsing, escaping, and signal-fusion leak
//! detection (pure Rust, zero regex, `CS-35`, `CS-37`).

use serde::{Deserialize, Serialize};

/// Canonical Harmony control tokens.
pub(super) const HARMONY_START: &str = "<|start|>";
pub(super) const HARMONY_END: &str = "<|end|>";
pub(super) const HARMONY_CHANNEL: &str = "<|channel|>";
pub(super) const HARMONY_MESSAGE: &str = "<|message|>";
pub(super) const HARMONY_CALL: &str = "<|call|>";
pub(super) const HARMONY_RETURN: &str = "<|return|>";
pub(super) const HARMONY_CONSTRAIN: &str = "<|constrain|>";

/// Maximum bytes held back while parsing a Harmony header between `<|channel|>` and `<|message|>`.
pub(super) const MAX_HARMONY_HEADER_BYTES: usize = 128;

const ALL_HARMONY_CONTROL_TOKENS: &[(&str, &str)] = &[
    (HARMONY_START, "start"),
    (HARMONY_END, "end"),
    (HARMONY_MESSAGE, "message"),
    (HARMONY_CHANNEL, "channel"),
    (HARMONY_CONSTRAIN, "constrain"),
    (HARMONY_RETURN, "return"),
    (HARMONY_CALL, "call"),
];

const HARMONY_LEAK_TOKENS: &[&str] = &[
    HARMONY_START,
    HARMONY_END,
    HARMONY_CHANNEL,
    HARMONY_MESSAGE,
    HARMONY_CALL,
    HARMONY_RETURN,
];

/// Surface scanned by [`detect_harmony_leak`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarmonySurface {
    /// Visible assistant text content.
    AssistantText,
    /// Native assistant thinking/reasoning content.
    AssistantThinking,
    /// Tool-call argument payload (strictly requires [`HarmonySignalClass::TrailingPastParse`]).
    ToolArg,
}

/// Signal class fused by [`detect_harmony_leak`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarmonySignalClass {
    /// Raw reserved Harmony control token (`<|start|>`, `<|end|>`, `<|channel|>`, etc.).
    HarmonyControl,
    /// Tool recipient marker (`to=functions.<name>`).
    Marker,
    /// Channel/role word immediately preceding `to=functions.`.
    ChannelWord,
    /// Known Harmony glitch token adjacent to the marker.
    GlitchToken,
    /// Non-Latin script burst inside predominantly ASCII context near the marker.
    ScriptMismatch,
    /// Body-channel cascade (`to=functions.<name> code ... to=functions.`).
    BodyCascade,
    /// Fake execution result framing (`code_output\nCell <n>:`).
    FakeResult,
    /// Marker starts at or past the structurally-valid tool-argument parse boundary.
    TrailingPastParse,
}

/// One detected Harmony leak signal span within scanned text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarmonySignal {
    /// Contributing signal classes in canonical order.
    pub classes: Vec<HarmonySignalClass>,
    /// Inclusive UTF-8 start byte offset.
    pub start: usize,
    /// Exclusive UTF-8 end byte offset.
    pub end: usize,
    /// Matched token or marker text.
    pub text: String,
}

/// Structured result of [`detect_harmony_leak`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarmonyLeakDetection {
    /// Surface on which leakage was detected.
    pub surface: HarmonySurface,
    /// Signals sorted by byte offset.
    pub signals: Vec<HarmonySignal>,
}

/// Parsed fields of a Harmony header (`<|channel|><channel> [to=<recipient>]<|message|>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct HarmonyHeader<'a> {
    pub(super) channel: &'a str,
    pub(super) has_tool_recipient: bool,
}

/// Parse the text between `<|channel|>` and `<|message|>`.
pub(super) fn parse_harmony_channel_header(raw_header: &str) -> HarmonyHeader<'_> {
    let trimmed = raw_header.trim_start();
    let channel_end = trimmed
        .find(|ch: char| ch == '<' || ch.is_whitespace())
        .unwrap_or(trimmed.len());
    let channel = trimmed.get(..channel_end).unwrap_or_default();

    let mut has_tool_recipient = false;
    for token in raw_header.split_whitespace() {
        if let Some(recipient) = token.strip_prefix("to=") {
            let clean = recipient.split('<').next().unwrap_or_default();
            if !clean.is_empty() && clean != "assistant" {
                has_tool_recipient = true;
                break;
            }
        }
    }

    HarmonyHeader {
        channel,
        has_tool_recipient,
    }
}

/// Escape reserved Harmony control tokens (`<|start|>`, `<|end|>`, `<|message|>`, `<|channel|>`,
/// `<|constrain|>`, `<|return|>`, `<|call|>`) to inert `<\|token\|>` form for transport.
pub fn escape_harmony_control_tokens(text: &str) -> String {
    escape_harmony_with_replacement(text, "<\\|", "\\|>")
}

/// Escape reserved Harmony control tokens inside a JSON string document using doubled backslashes
/// (`<\\|token\\|>`) so decoded JSON strings carry inert `<\|token\|>` spellings.
pub fn escape_harmony_control_tokens_in_json(text: &str) -> String {
    escape_harmony_with_replacement(text, "<\\\\|", "\\\\|>")
}

fn escape_harmony_with_replacement(text: &str, open: &str, close: &str) -> String {
    if !text.contains("<|") {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while cursor < text.len() {
        let Some(rest) = text.get(cursor..) else {
            break;
        };
        if let Some((token, name)) = ALL_HARMONY_CONTROL_TOKENS
            .iter()
            .find(|(token, _)| rest.starts_with(*token))
        {
            out.push_str(open);
            out.push_str(name);
            out.push_str(close);
            cursor = cursor.saturating_add(token.len());
            continue;
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        out.push(ch);
        cursor = cursor.saturating_add(ch.len_utf8());
    }
    out
}

/// Detect Harmony protocol leakage in `text` outside Markdown fenced code blocks.
///
/// Trip rule:
/// - Any raw Harmony control token (`<|start|>`, `<|end|>`, `<|channel|>`, `<|message|>`,
///   `<|call|>`, `<|return|>`) outside a code fence sets [`HarmonySignalClass::HarmonyControl`].
/// - `to=functions.<name>` requires at least one co-signal (`ChannelWord`, `GlitchToken`,
///   `ScriptMismatch`, `BodyCascade`, `FakeResult`, or `TrailingPastParse`).
/// - [`HarmonySurface::ToolArg`] additionally requires [`HarmonySignalClass::TrailingPastParse`]
///   (supplied via `parsed_end`) so legitimate file edits mentioning markers never false-trip.
pub fn detect_harmony_leak(
    text: &str,
    surface: HarmonySurface,
    parsed_end: Option<usize>,
) -> Option<HarmonyLeakDetection> {
    let fences = compute_fence_ranges(text);
    let mut signals = Vec::new();

    // 1. Scan raw Harmony control tokens.
    let mut scan = 0;
    while scan < text.len() {
        let Some(rest) = text.get(scan..) else {
            break;
        };
        let Some(rel) = rest.find("<|") else {
            break;
        };
        let pos = scan.saturating_add(rel);
        let at_pos = text.get(pos..).unwrap_or_default();
        if let Some(&token) = HARMONY_LEAK_TOKENS
            .iter()
            .find(|token| at_pos.starts_with(**token))
        {
            if !is_inside_ranges(&fences, pos) {
                let mut classes = vec![HarmonySignalClass::HarmonyControl];
                if parsed_end.is_some_and(|boundary| pos >= boundary) {
                    classes.push(HarmonySignalClass::TrailingPastParse);
                }
                signals.push(HarmonySignal {
                    classes,
                    start: pos,
                    end: pos.saturating_add(token.len()),
                    text: token.to_owned(),
                });
            }
            scan = pos.saturating_add(token.len());
        } else {
            scan = pos.saturating_add(2);
        }
    }

    // 2. Scan `to=functions.<ident>` markers paired with co-signals.
    let mut marker_scan = 0;
    while marker_scan < text.len() {
        let Some(rest) = text.get(marker_scan..) else {
            break;
        };
        let Some(rel) = rest.find("to=functions.") else {
            break;
        };
        let start = marker_scan.saturating_add(rel);
        let valid_word_boundary = start == 0
            || text
                .get(..start)
                .and_then(|before| before.chars().next_back())
                .is_none_or(|ch| !(ch.is_ascii_alphanumeric() || ch == '_'));
        let after_prefix = start.saturating_add("to=functions.".len());
        let ident_len = match_identifier_len(text.get(after_prefix..).unwrap_or_default());
        if valid_word_boundary && ident_len > 0 {
            let end = after_prefix.saturating_add(ident_len);
            if !is_inside_ranges(&fences, start) {
                let mut classes = vec![HarmonySignalClass::Marker];
                let near =
                    slice_utf8_window(text, start.saturating_sub(16), end.saturating_add(16));
                let forward = slice_utf8_window(text, start, start.saturating_add(240));

                if has_channel_word_before_marker(text, start) {
                    classes.push(HarmonySignalClass::ChannelWord);
                }
                if has_glitch_token(near) {
                    classes.push(HarmonySignalClass::GlitchToken);
                }
                if has_script_mismatch_near(text, start, end) {
                    classes.push(HarmonySignalClass::ScriptMismatch);
                }
                if has_body_cascade(forward) {
                    classes.push(HarmonySignalClass::BodyCascade);
                }
                if has_fake_result_framing(forward) {
                    classes.push(HarmonySignalClass::FakeResult);
                }
                if parsed_end.is_some_and(|boundary| start >= boundary) {
                    classes.push(HarmonySignalClass::TrailingPastParse);
                }

                if classes.len() > 1 {
                    signals.push(HarmonySignal {
                        classes,
                        start,
                        end,
                        text: text.get(start..end).unwrap_or_default().to_owned(),
                    });
                }
            }
            marker_scan = end;
        } else {
            marker_scan = start.saturating_add(1);
        }
    }

    if signals.is_empty() {
        return None;
    }
    if surface == HarmonySurface::ToolArg
        && !signals
            .iter()
            .any(|sig| sig.classes.contains(&HarmonySignalClass::TrailingPastParse))
    {
        return None;
    }

    signals.sort_by_key(|sig| (sig.start, sig.end));
    Some(HarmonyLeakDetection { surface, signals })
}

fn match_identifier_len(rest: &str) -> usize {
    let bytes = rest.as_bytes();
    let Some(&first) = bytes.first() else {
        return 0;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return 0;
    }
    bytes
        .iter()
        .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_')
        .count()
}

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

fn compute_fence_ranges(text: &str) -> Vec<(usize, usize)> {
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
                if fence_char == open_char
                    && run >= open_len
                    && after_fence.bytes().all(|byte| matches!(byte, b' ' | b'\t'))
                {
                    ranges.push((fence_start, line_end));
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

fn is_inside_ranges(ranges: &[(usize, usize)], pos: usize) -> bool {
    for &(start, end) in ranges {
        if pos >= start && pos < end {
            return true;
        }
        if start > pos {
            break;
        }
    }
    false
}

fn slice_utf8_window(text: &str, raw_start: usize, raw_end: usize) -> &str {
    let mut start = raw_start.min(text.len());
    while start < text.len() && !text.is_char_boundary(start) {
        start = start.saturating_add(1);
    }
    let mut end = raw_end.min(text.len());
    while end > start && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(start..end).unwrap_or_default()
}

fn has_channel_word_before_marker(text: &str, marker_start: usize) -> bool {
    const CHANNEL_WORDS: &[&str] = &[
        "analysis",
        "commentary",
        "assistant",
        "user",
        "system",
        "developer",
        "tool",
    ];
    let before_all = text.get(..marker_start).unwrap_or_default();
    let before = slice_utf8_window(text, marker_start.saturating_sub(64), marker_start);
    if before.is_empty() || !before.chars().next_back().is_some_and(char::is_whitespace) {
        return false;
    }
    let trimmed = before.trim_end();
    let trimmed_end_in_text =
        marker_start.saturating_sub(before.len().saturating_sub(trimmed.len()));
    CHANNEL_WORDS.iter().any(|word| {
        trimmed.strip_suffix(word).is_some()
            && trimmed_end_in_text
                .checked_sub(word.len())
                .and_then(|word_start| before_all.get(..word_start))
                .and_then(|prefix| prefix.chars().next_back())
                .is_none_or(|ch| !(ch.is_ascii_alphanumeric() || ch == '_'))
    })
}

fn has_glitch_token(near: &str) -> bool {
    const GLITCHES: &[&str] = &["changedFiles", "RTLU", "Jsii_commentary", "Jsii"];
    for token in near.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_')) {
        if GLITCHES.contains(&token) {
            return true;
        }
        // Check escaped literal without embedding the raw trigger word in source.
        if token.len() == 8
            && token.as_bytes().first() == Some(&0x4A)
            && token.get(1..) == Some("apgolly")
        {
            return true;
        }
    }
    false
}

fn has_script_mismatch_near(text: &str, start: usize, end: usize) -> bool {
    let near = slice_utf8_window(text, start.saturating_sub(32), end.saturating_add(32));
    if !has_non_latin_script_run(near) {
        return false;
    }
    let surrounding = slice_utf8_window(text, start.saturating_sub(200), end.saturating_add(200));
    let total_chars = surrounding.chars().count();
    if total_chars == 0 {
        return false;
    }
    let ascii_chars = surrounding.chars().filter(char::is_ascii).count();
    ascii_chars.saturating_mul(100) >= total_chars.saturating_mul(85)
}

fn has_non_latin_script_run(text: &str) -> bool {
    let mut run: usize = 0;
    for ch in text.chars() {
        if is_mismatch_script_char(ch) {
            run = run.saturating_add(1);
            if run >= 2 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn is_mismatch_script_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}'
            | '\u{F900}'..='\u{FAFF}'
            | '\u{0400}'..='\u{04FF}'
            | '\u{0E00}'..='\u{0E7F}'
            | '\u{10A0}'..='\u{10FF}'
            | '\u{0530}'..='\u{058F}'
            | '\u{0C80}'..='\u{0CFF}'
            | '\u{0C00}'..='\u{0C7F}'
            | '\u{0900}'..='\u{097F}'
            | '\u{0600}'..='\u{06FF}'
            | '\u{0D00}'..='\u{0D7F}'
    )
}

fn has_body_cascade(forward: &str) -> bool {
    let Some(rest) = forward.strip_prefix("to=functions.") else {
        return false;
    };
    let ident_len = match_identifier_len(rest);
    if ident_len == 0 {
        return false;
    }
    let after_ident = rest.get(ident_len..).unwrap_or_default();
    if !after_ident.chars().next().is_some_and(char::is_whitespace) {
        return false;
    }
    let after_ws = after_ident.trim_start();
    let Some(after_code) = after_ws.strip_prefix("code") else {
        return false;
    };
    if after_code
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        return false;
    }
    after_code.contains("to=functions.")
}

fn has_fake_result_framing(forward: &str) -> bool {
    let window = slice_utf8_window(forward, 0, 120);
    let Some(pos) = window.find("code_output") else {
        return false;
    };
    let after = window
        .get(pos.saturating_add("code_output".len())..)
        .unwrap_or_default();
    let trimmed_spaces = after.trim_start_matches([' ', '\t', '\r']);
    let Some(after_nl) = trimmed_spaces.strip_prefix('\n') else {
        return false;
    };
    let Some(after_cell) = after_nl.strip_prefix("Cell") else {
        return false;
    };
    if !after_cell
        .chars()
        .next()
        .is_some_and(|ch| matches!(ch, ' ' | '\t'))
    {
        return false;
    }
    let digits = after_cell.trim_start_matches([' ', '\t']);
    let digit_count = digits.bytes().take_while(u8::is_ascii_digit).count();
    digit_count > 0 && digits.as_bytes().get(digit_count) == Some(&b':')
}
