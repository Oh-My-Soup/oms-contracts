use std::sync::{Arc, Mutex};

use super::*;

fn heal_by_chars(input: &str, step_chars: usize) -> StreamHealChunk {
    let mut healer = StreamMarkupHealer::new();
    let mut combined = StreamHealChunk::default();
    let chars: Vec<char> = input.chars().collect();
    for piece in chars.chunks(step_chars) {
        let text: String = piece.iter().collect();
        let part = healer.push(&text);
        assert!(
            healer.buffered_len() <= StreamMarkupHealer::max_holdback_bytes(),
            "holdback {} exceeded cap {} for input {:?}",
            healer.buffered_len(),
            StreamMarkupHealer::max_holdback_bytes(),
            input
        );
        combined.merge(&part);
    }
    let tail = healer.flush();
    combined.merge(&tail);
    assert_eq!(healer.buffered_len(), 0);
    combined
}

fn heal_by_raw_bytes(input: &str, step_bytes: usize) -> StreamHealChunk {
    let mut healer = StreamMarkupHealer::new();
    let mut combined = StreamHealChunk::default();
    for piece in input.as_bytes().chunks(step_bytes) {
        let part = healer.push_bytes(piece);
        assert!(
            healer.buffered_len() <= StreamMarkupHealer::max_holdback_bytes(),
            "byte holdback {} exceeded cap {}",
            healer.buffered_len(),
            StreamMarkupHealer::max_holdback_bytes()
        );
        combined.merge(&part);
    }
    let tail = healer.flush();
    combined.merge(&tail);
    assert_eq!(healer.buffered_len(), 0);
    combined
}

#[test]
fn harmony_analysis_and_control_tokens_strip_and_route_identically_across_one_byte_chunks() {
    let sample = "<|start|>assistant<|channel|>analysis<|message|>Check edge cases 🦀 carefully.<|end|><|start|>assistant<|channel|>final<|message|>Here is the clean answer! <|start|>assistantMore text.<|end|>";
    let whole = heal_stream_text(sample);
    assert_eq!(whole.thinking_delta, "Check edge cases 🦀 carefully.");
    assert_eq!(whole.text_delta, "Here is the clean answer! More text.");
    assert!(whole.stripped_tokens >= 4);

    for step in [1, 2, 3, 5, 7, 13] {
        assert_eq!(heal_by_chars(sample, step), whole, "char step {step}");
        assert_eq!(heal_by_raw_bytes(sample, step), whole, "byte step {step}");
    }
}

#[test]
fn bare_harmony_channel_analysis_routes_to_thinking_callback() {
    let captured = Arc::new(Mutex::new(String::new()));
    let sink = Arc::clone(&captured);
    let mut healer = StreamMarkupHealer::new().with_thinking_callback(Arc::new(move |delta| {
        sink.lock().unwrap().push_str(delta);
    }));

    let input = "Intro <|channel|>analysis<|message|>Internal step 1\nStep 2<|end|>Outro";
    let mut visible = String::new();
    for byte in input.as_bytes() {
        let chunk = healer.push_bytes(&[*byte]);
        visible.push_str(&chunk.text_delta);
    }
    let tail = healer.flush();
    visible.push_str(&tail.text_delta);

    assert_eq!(visible, "Intro Outro");
    assert_eq!(captured.lock().unwrap().as_str(), "Internal step 1\nStep 2");
}

#[test]
fn dsml_envelopes_and_orphan_tags_strip_identically_across_one_byte_utf8_splits() {
    let full_envelope = concat!(
        "Before ",
        "<｜DSML｜tool_calls>\n",
        " <｜DSML｜invoke name=\"bash\">\n",
        " <｜DSML｜parameter name=\"command\" string=\"true\">ls -la</｜DSML｜parameter>\n",
        " </｜DSML｜invoke>\n",
        "</｜DSML｜tool_calls>",
        " Middle ",
        "<|DSML|function_calls><|DSML|invoke name=\"read\"><|DSML|parameter name=\"path\">src/lib.rs</|DSML|parameter></|DSML|invoke></|DSML|function_calls>",
        " Stray</｜DSML｜ parameter> and <｜Assistant｜>end."
    );
    let whole = heal_stream_text(full_envelope);
    assert_eq!(whole.thinking_delta, "");
    assert_eq!(whole.text_delta, "Before  Middle  Stray and end.");
    assert!(whole.stripped_tokens >= 4);

    // One-byte splits divide the 3-byte UTF-8 fullwidth bar `｜` (\xEF\xBD\x9C) across calls.
    for step in [1, 2, 3, 4, 7] {
        assert_eq!(
            heal_by_raw_bytes(full_envelope, step),
            whole,
            "raw byte step {step}"
        );
        assert_eq!(
            heal_by_chars(full_envelope, step),
            whole,
            "char step {step}"
        );
    }
}

#[test]
fn stray_thinking_closers_and_matched_wrappers_route_cleanly() {
    let sample = "Prefilled thoughts</think>Visible 1 <thinking>Deep\nreasoning</thinking>Visible 2</thinking> <scratchpad>Scratch</scratchpad>Visible 3 <|channel>thought\nGemma thought<channel|>Visible 4";
    let whole = heal_stream_text(sample);
    assert_eq!(whole.thinking_delta, "Deep\nreasoningScratchGemma thought");
    assert_eq!(
        whole.text_delta,
        "Prefilled thoughtsVisible 1 Visible 2 Visible 3 Visible 4"
    );
    assert!(whole.saw_stray_thinking_close);

    for step in [1, 2, 5, 11] {
        assert_eq!(heal_by_raw_bytes(sample, step), whole, "step {step}");
    }
}

#[test]
fn fenced_thinking_preserves_nested_code_blocks_while_visible_code_preserves_markup_literals() {
    let sample = concat!(
        "```thinking\n",
        "Plan:\n",
        "```rs\n",
        "fn main() {}\n",
        "```\n",
        "Then decide.\n",
        "```Visible reply with inline `<think>a</think>`, `<|end|>`, `<|start|>assistant`, and `<｜DSML｜invoke name=\"x\">`.\n\n",
        "```rust\n",
        "let harmony = \"<|channel|>analysis<|message|>hello<|end|>\";\n",
        "let dsml = \"<｜DSML｜tool_calls></｜DSML｜tool_calls>\";\n",
        "let think = \"</think>\";\n",
        "```\n",
        "After code <think>second thought</think>done."
    );
    let whole = heal_stream_text(sample);
    assert_eq!(
        whole.thinking_delta,
        "Plan:\n```rs\nfn main() {}\n```\nThen decide.\nsecond thought"
    );
    assert_eq!(
        whole.text_delta,
        concat!(
            "Visible reply with inline `<think>a</think>`, `<|end|>`, `<|start|>assistant`, and `<｜DSML｜invoke name=\"x\">`.\n\n",
            "```rust\n",
            "let harmony = \"<|channel|>analysis<|message|>hello<|end|>\";\n",
            "let dsml = \"<｜DSML｜tool_calls></｜DSML｜tool_calls>\";\n",
            "let think = \"</think>\";\n",
            "```\n",
            "After code done."
        )
    );

    for step in [1, 2, 3, 9, 17] {
        assert_eq!(heal_by_raw_bytes(sample, step), whole, "byte step {step}");
    }
}

#[test]
fn eof_flush_preserves_partial_tags_and_closes_unterminated_thinking_equivalently() {
    for (input, expected_thinking, expected_text) in [
        ("Hello <thi", "", "Hello <thi"),
        (
            "Compare a < b && Vec<String>",
            "",
            "Compare a < b && Vec<String>",
        ),
        ("Tail with <|ch", "", "Tail with <|ch"),
        ("Tail with <｜DS", "", "Tail with <｜DS"),
        (
            "<think>unterminated reasoning ✨",
            "unterminated reasoning ✨",
            "",
        ),
        (
            "<|channel|>analysis<|message|>unfinished analysis",
            "unfinished analysis",
            "",
        ),
        (
            "Escaped \\`not code\\` <think>ok</think>end",
            "ok",
            "Escaped \\`not code\\` end",
        ),
        ("Prefix <|start|>apple", "", "Prefix apple"),
        ("Prefix <|start|>assistant", "", "Prefix "),
    ] {
        let whole = heal_stream_text(input);
        assert_eq!(
            whole.thinking_delta, expected_thinking,
            "whole thinking {input:?}"
        );
        assert_eq!(whole.text_delta, expected_text, "whole text {input:?}");
        assert_eq!(heal_by_raw_bytes(input, 1), whole, "1-byte {input:?}");
        assert_eq!(heal_by_chars(input, 1), whole, "1-char {input:?}");
    }
}

#[test]
fn harmony_escape_and_leak_detection_helpers_enforce_surface_and_fence_rules() {
    let escaped = escape_harmony_control_tokens("a <|start|> b <|end|> c <|constrain|> d");
    assert_eq!(
        escaped,
        "a <\\|start\\|> b <\\|end\\|> c <\\|constrain\\|> d"
    );
    assert_eq!(escape_harmony_control_tokens("plain text"), "plain text");

    let json_escaped = escape_harmony_control_tokens_in_json(r#"{"x":"<|channel|>analysis"}"#);
    let parsed: serde_json::Value = serde_json::from_str(&json_escaped).unwrap();
    assert_eq!(parsed["x"], "<\\|channel\\|>analysis");

    assert_eq!(
        detect_harmony_leak(
            "Mentioning to=functions.edit in docs.",
            HarmonySurface::AssistantText,
            None
        ),
        None
    );
    assert_eq!(
        detect_harmony_leak(
            "```txt\nanalysis to=functions.edit code 大发官网\n```",
            HarmonySurface::AssistantText,
            None
        ),
        None
    );

    let contaminated = "header\nanalysis to=functions.edit code 大发官网";
    let text_hit = detect_harmony_leak(contaminated, HarmonySurface::AssistantText, None).unwrap();
    assert!(
        text_hit.signals[0]
            .classes
            .contains(&HarmonySignalClass::Marker)
    );
    assert!(
        text_hit.signals[0]
            .classes
            .contains(&HarmonySignalClass::ChannelWord)
    );

    assert_eq!(
        detect_harmony_leak(contaminated, HarmonySurface::ToolArg, None),
        None
    );
    assert_eq!(
        detect_harmony_leak(
            contaminated,
            HarmonySurface::ToolArg,
            Some(contaminated.len())
        ),
        None
    );
    let trailing_hit = detect_harmony_leak(
        contaminated,
        HarmonySurface::ToolArg,
        Some(contaminated.find("analysis").unwrap()),
    )
    .unwrap();
    assert!(
        trailing_hit.signals[0]
            .classes
            .contains(&HarmonySignalClass::TrailingPastParse)
    );
}

#[test]
fn dsml_standalone_strippers_clean_unquoted_leaks_and_argument_tails_while_keeping_code() {
    let mixed = "Keep `<｜DSML｜tool_calls>` inline.\n\nbash\n<｜DSML｜parameter name=\"cmd\">ls</｜DSML｜parameter>\n\nFinal summary.";
    let cleaned = strip_dsml_tool_markup(mixed).unwrap();
    assert!(cleaned.contains("`<｜DSML｜tool_calls>`"));
    assert!(!cleaned.contains("parameter"));
    assert!(cleaned.contains("Final summary."));
    assert_eq!(strip_dsml_tool_markup("clean text"), None);

    assert_eq!(
        strip_dsml_argument_leak("ls -la</｜DSML｜ parameter>"),
        Some("ls -la")
    );
    assert_eq!(
        strip_dsml_argument_leak("grep '<｜DSML｜invoke>' file.txt"),
        None
    );
}

#[test]
fn direct_harmony_analysis_to_final_and_tool_commentary_leaks_heal_identically_per_byte() {
    let sample = concat!(
        "<|channel|>analysis<|message|>Plan step A",
        "<|channel|>final<|message|>Answer part 1. ",
        "<|start|>assistant<|channel|>commentary to=functions.edit<|constrain|>json<|message|>{\"path\":\"a.rs\"}<|call|>",
        "Answer part 2."
    );
    let whole = heal_stream_text(sample);
    assert_eq!(whole.thinking_delta, "Plan step A");
    assert_eq!(whole.text_delta, "Answer part 1. Answer part 2.");
    assert_eq!(heal_by_raw_bytes(sample, 1), whole);
    assert_eq!(heal_by_chars(sample, 2), whole);
}

#[test]
fn truncated_harmony_header_and_oversized_dsml_prefix_never_swallow_prose_or_exceed_holdback() {
    let truncated_header = "Before <|channel|>not_a_real_header\nPreserved line.";
    let whole_header = heal_stream_text(truncated_header);
    assert_eq!(
        whole_header.text_delta,
        "Before not_a_real_header\nPreserved line."
    );
    assert_eq!(heal_by_raw_bytes(truncated_header, 1), whole_header);

    let oversized_dsml = format!("Start <｜DSML｜{}> End", "a".repeat(220));
    let whole_dsml = heal_stream_text(&oversized_dsml);
    assert_eq!(whole_dsml.text_delta, oversized_dsml);
    assert_eq!(heal_by_raw_bytes(&oversized_dsml, 1), whole_dsml);
}

#[test]
fn tilde_fences_and_unclosed_inline_backticks_preserve_markdown_and_resume_healing() {
    let sample = concat!(
        "~~~rust\n",
        "let token = \"<|start|>assistant<|end|>\";\n",
        "~~~\n",
        "Unclosed `backtick on paragraph one.\n\n",
        "Paragraph two <think>recovered thought</think>clean prose."
    );
    let whole = heal_stream_text(sample);
    assert_eq!(whole.thinking_delta, "recovered thought");
    assert_eq!(
        whole.text_delta,
        concat!(
            "~~~rust\n",
            "let token = \"<|start|>assistant<|end|>\";\n",
            "~~~\n",
            "Unclosed `backtick on paragraph one.\n\n",
            "Paragraph two clean prose."
        )
    );
    assert_eq!(heal_by_raw_bytes(sample, 1), whole);
}

#[test]
fn invalid_and_truncated_utf8_bytes_degrade_safely_without_panicking() {
    for (bytes, expected_text, expected_stripped) in [
        (
            b"ok\xFF<|end|>hi\xE3\x81".as_slice(),
            "ok\u{FFFD}hi\u{FFFD}",
            1,
        ),
        (b"\xE3\x81a".as_slice(), "\u{FFFD}a", 0),
        (b"\xE3\x81\xFFx<|end|>!".as_slice(), "\u{FFFD}\u{FFFD}x!", 1),
    ] {
        let mut healer = StreamMarkupHealer::new();
        let mut combined = StreamHealChunk::default();
        for single in bytes.chunks(1) {
            let part = healer.push_bytes(single);
            assert!(healer.buffered_len() <= StreamMarkupHealer::max_holdback_bytes());
            combined.merge(&part);
        }
        let tail = healer.flush();
        combined.merge(&tail);
        assert_eq!(combined.text_delta, expected_text, "bytes {bytes:?}");
        assert_eq!(
            combined.stripped_tokens, expected_stripped,
            "bytes {bytes:?}"
        );
    }
}

#[test]
fn dsml_heal_modes_and_reset_toggle_envelope_stripping_cleanly() {
    let envelope = "A<｜DSML｜tool_calls>inner</｜DSML｜tool_calls>B";

    let mut tags_only = StreamMarkupHealer::with_config(
        StreamHealConfig::new().with_dsml_mode(DsmlHealMode::TagsOnly),
    );
    let mut out = tags_only.push(envelope);
    let tail = tags_only.flush();
    out.merge(&tail);
    assert_eq!(out.text_delta, "AinnerB");

    let mut disabled = StreamMarkupHealer::with_config(
        StreamHealConfig::new().with_dsml_mode(DsmlHealMode::Disabled),
    );
    let mut out_disabled = disabled.push(envelope);
    let tail_disabled = disabled.flush();
    out_disabled.merge(&tail_disabled);
    assert_eq!(out_disabled.text_delta, envelope);

    let mut reusable = StreamMarkupHealer::new();
    let first = reusable.push("<think>unterminated");
    assert_eq!(first.thinking_delta, "unterminated");
    assert!(reusable.in_thinking());
    reusable.reset();
    assert!(!reusable.in_thinking());
    assert_eq!(reusable.stripped_token_count(), 0);
    let second = reusable.push("fresh visible text");
    assert_eq!(second.text_delta, "fresh visible text");
}
