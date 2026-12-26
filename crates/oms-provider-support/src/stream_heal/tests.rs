//! Unit tests for streaming thinking/Harmony/DSML markup healing and standalone strippers.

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
    let sample = "</think><thinking>Deep\nreasoning</thinking> <scratchpad>Scratch</scratchpad>\n<|channel>thought\nGemma thought<channel|>Visible";
    let whole = heal_stream_text(sample);
    assert_eq!(whole.thinking_delta, "Deep\nreasoningScratchGemma thought");
    assert_eq!(whole.text_delta, " \nVisible");
    assert!(whole.saw_stray_thinking_close);

    for step in [1, 2, 5, 11] {
        assert_eq!(heal_by_raw_bytes(sample, step), whole, "step {step}");
    }
}

#[test]
fn thinking_tags_after_visible_text_belong_to_the_answer() {
    for sample in [
        "Wrap it in <thinking> tags, then answer.",
        "Use <think>your plan</think> or <scratchpad>notes</scratchpad>.",
        "Close the block with </thinking> before the answer.",
        "Template:\n```thinking\nplan\n```\nEnd.",
    ] {
        let whole = heal_stream_text(sample);
        assert_eq!(whole.thinking_delta, "", "{sample:?}");
        assert_eq!(whole.text_delta, sample, "{sample:?}");
        assert_eq!(heal_by_raw_bytes(sample, 1), whole, "{sample:?}");
    }

    let leaked = heal_stream_text("\n<think>plan</think>Write <think> first.");
    assert_eq!(leaked.thinking_delta, "plan");
    assert_eq!(leaked.text_delta, "\nWrite <think> first.");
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
        "Plan:\n```rs\nfn main() {}\n```\nThen decide.\n"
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
            "After code <think>second thought</think>done."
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
            "Escaped \\`not code\\` <|end|>end",
            "",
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
    assert_eq!(
        detect_harmony_leak(
            "Messages open with `<|start|>` and close with ``<|end|>``, for example `analysis to=functions.edit`.",
            HarmonySurface::AssistantText,
            None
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
    assert_eq!(
        strip_dsml_argument_leak("ls</｜DSML｜parameter>\n</｜DSML｜invoke> <｜tool▁call▁end｜>\n"),
        Some("ls")
    );
    for file_content in [
        "A call starts with <|DSML|invoke> and has parameters.\nLast line.",
        "The prefix <|DSML| marks a tag.",
        "<|DSML|invoke>\nbody\n</|DSML|invoke>\n",
    ] {
        assert_eq!(
            strip_dsml_argument_leak(file_content),
            None,
            "{file_content:?}"
        );
    }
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
        "Paragraph two <|channel|>analysis<|message|>recovered thought<|end|>clean prose."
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

fn heal_with_config_by_raw_bytes(
    config: StreamHealConfig,
    input: &str,
    step_bytes: usize,
) -> StreamHealChunk {
    let mut healer = StreamMarkupHealer::with_config(config);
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

fn heal_with_config_whole(config: StreamHealConfig, input: &str) -> StreamHealChunk {
    let mut healer = StreamMarkupHealer::with_config(config);
    let mut out = healer.push(input);
    let tail = healer.flush();
    out.merge(&tail);
    out
}

#[test]
fn harmony_channel_header_at_max_length_heals_equivalently_across_byte_chunks() {
    for pad_spaces in [110, 112, 120] {
        let sample = format!(
            "<|channel|>analysis{}<|message|>secret<|end|>visible",
            " ".repeat(pad_spaces)
        );
        let whole = heal_stream_text(&sample);
        assert_eq!(whole.thinking_delta, "secret", "pad {pad_spaces}");
        assert_eq!(whole.text_delta, "visible", "pad {pad_spaces}");
        for step in [1, 2, 3, 7] {
            assert_eq!(
                heal_by_raw_bytes(&sample, step),
                whole,
                "pad {pad_spaces} step {step}"
            );
            assert_eq!(
                heal_by_chars(&sample, step),
                whole,
                "pad {pad_spaces} char step {step}"
            );
        }
    }

    // 129-byte header exceeds MAX_HARMONY_HEADER_BYTES and must abort identically across chunks.
    let oversized = format!(
        "<|channel|>analysis{}<|message|>secret<|end|>visible",
        " ".repeat(121)
    );
    let whole_over = heal_stream_text(&oversized);
    assert_eq!(whole_over.thinking_delta, "");
    assert_eq!(
        whole_over.text_delta,
        format!("analysis{}secretvisible", " ".repeat(121))
    );
    for step in [1, 2, 5] {
        assert_eq!(
            heal_by_raw_bytes(&oversized, step),
            whole_over,
            "oversized step {step}"
        );
    }
}

#[test]
fn fenced_thinking_oversized_trailing_spaces_and_language_tags_match_across_chunks() {
    let cases = [
        format!("```thinking\nplan\n```{} \nvisible", " ".repeat(60)),
        format!("```thinking\nplan\n```{}\nvisible", " ".repeat(62)),
        format!("```thinking\nplan\n```{}\nvisible", " ".repeat(80)),
        format!("```thinking\nplan\n```{}\r\nvisible", " ".repeat(60)),
        format!("```thinking\nplan\n```{}\r\nvisible", " ".repeat(61)),
        format!(
            "```thinking\nplan\n```{}\ncode\n```\nstill thinking\n```\nvisible",
            "a".repeat(61)
        ),
        format!(
            "```thinking\nplan\n```{}\ncode\n```\nstill thinking\n```\nvisible",
            "a".repeat(62)
        ),
        format!(
            "```thinking\nplan\n```{}\ncode\n```\nstill thinking\n```\nvisible",
            "a".repeat(80)
        ),
        "```thinking\nplan\n```\u{00A0}\nvisible".to_owned(),
    ];

    for sample in &cases {
        let whole = heal_stream_text(sample);
        for step in [1, 2, 3, 7] {
            assert_eq!(
                heal_by_raw_bytes(sample, step),
                whole,
                "byte step {step} for {sample:?}"
            );
            assert_eq!(
                heal_by_chars(sample, step),
                whole,
                "char step {step} for {sample:?}"
            );
        }
    }

    // 61 trailing spaces fits within the 64-byte candidate window and closes cleanly.
    let within_cap = heal_stream_text(&cases[0]);
    assert_eq!(within_cap.thinking_delta, "plan\n");
    assert_eq!(within_cap.text_delta, "\nvisible");

    // 61-byte inner language tag fits within the 64-byte candidate window and stays inside thinking.
    let inner_within_cap = heal_stream_text(&cases[5]);
    assert!(inner_within_cap.thinking_delta.contains("still thinking\n"));
    assert_eq!(inner_within_cap.text_delta, "\nvisible");
}

#[test]
fn disabling_harmony_stripping_preserves_non_analysis_tokens_and_malformed_headers() {
    let config = StreamHealConfig::new().with_strip_harmony_tokens(false);

    for sample in [
        "<|start|>assistant<|channel|>final<|message|>Hello",
        "<|start|><|message|>Hello",
        "<|start|>assistant<|message|>Hello",
        "<|start|>assistant<|channel|>broken\nHello",
        "<|start|>assistant<|channel|>commentary to=functions.edit<|message|>{\"a\":1}<|call|>Hello",
        "<|channel|>final<|message|>Hello<|end|>",
    ] {
        let whole = heal_with_config_whole(config, sample);
        assert_eq!(whole.thinking_delta, "", "sample {sample:?}");
        assert_eq!(whole.text_delta, sample, "sample {sample:?}");
        assert_eq!(whole.stripped_tokens, 0, "sample {sample:?}");
        assert_eq!(
            heal_with_config_by_raw_bytes(config, sample, 1),
            whole,
            "1-byte {sample:?}"
        );
    }

    let analysis_then_final = "<|start|>assistant<|channel|>analysis<|message|>secret<|end|><|start|>assistant<|channel|>final<|message|>Hello";
    let whole_af = heal_with_config_whole(config, analysis_then_final);
    assert_eq!(whole_af.thinking_delta, "secret");
    assert_eq!(
        whole_af.text_delta,
        "<|start|>assistant<|channel|>final<|message|>Hello"
    );
    assert_eq!(whole_af.stripped_tokens, 0);
    assert_eq!(
        heal_with_config_by_raw_bytes(config, analysis_then_final, 1),
        whole_af
    );

    let direct_transition =
        "<|channel|>analysis<|message|>secret<|start|>assistant<|channel|>final<|message|>Hello";
    let whole_dt = heal_with_config_whole(config, direct_transition);
    assert_eq!(whole_dt.thinking_delta, "secret");
    assert_eq!(
        whole_dt.text_delta,
        "<|start|>assistant<|channel|>final<|message|>Hello"
    );
    assert_eq!(whole_dt.stripped_tokens, 0);
    assert_eq!(
        heal_with_config_by_raw_bytes(config, direct_transition, 1),
        whole_dt
    );
}

#[test]
fn dsml_stripper_preserves_intervening_prose_standalone_tokens_and_strips_eot() {
    let separated = "Before <｜DSML｜tool_calls>junk1</｜DSML｜tool_calls> preserved middle prose <｜DSML｜parameter name=\"a\">val</｜DSML｜parameter> after";
    let cleaned = strip_dsml_tool_markup(separated).unwrap();
    assert!(cleaned.contains("Before"));
    assert!(cleaned.contains("preserved middle prose"));
    assert!(cleaned.contains("after"));
    assert!(!cleaned.contains("junk1"));
    assert!(!cleaned.contains("parameter"));

    assert_eq!(
        strip_dsml_tool_markup("Hello <｜Assistant｜>answer").as_deref(),
        Some("Hello answer")
    );
    assert_eq!(
        strip_dsml_tool_markup("Hi <｜User｜>one <｜begin▁of▁sentence｜>two <｜▁pad▁｜>three")
            .as_deref(),
        Some("Hi one two three")
    );
    assert_eq!(
        strip_dsml_tool_markup("Finished reply.<|EOT|> Trailing note.").as_deref(),
        Some("Finished reply. Trailing note.")
    );
    assert_eq!(strip_dsml_tool_markup("Plain text without markers"), None);

    let unclosed_then_prose = concat!(
        "Intro\n\n",
        "<｜DSML｜invoke name=\"bash\">truncated\n\n",
        "Legitimate middle paragraph.\n\n",
        "<｜DSML｜parameter name=\"cmd\">ls</｜DSML｜parameter>\n\n",
        "Outro"
    );
    let cleaned_unclosed = strip_dsml_tool_markup(unclosed_then_prose).unwrap();
    assert!(cleaned_unclosed.contains("Intro"));
    assert!(cleaned_unclosed.contains("Legitimate middle paragraph."));
    assert!(cleaned_unclosed.contains("Outro"));
    assert!(!cleaned_unclosed.contains("truncated"));
    assert!(!cleaned_unclosed.contains("parameter"));
}

#[test]
fn harmony_leak_detector_handles_tool_arg_control_tokens_multiple_markers_and_nested_fences() {
    let trailing_control = r#"{"path":"a.rs"}<|end|><|start|>assistant"#;
    let parsed_end = r#"{"path":"a.rs"}"#.len();
    let tool_hit =
        detect_harmony_leak(trailing_control, HarmonySurface::ToolArg, Some(parsed_end)).unwrap();
    assert_eq!(tool_hit.signals.len(), 2);
    for signal in &tool_hit.signals {
        assert!(signal.classes.contains(&HarmonySignalClass::HarmonyControl));
        assert!(
            signal
                .classes
                .contains(&HarmonySignalClass::TrailingPastParse)
        );
    }
    assert_eq!(
        detect_harmony_leak(trailing_control, HarmonySurface::ToolArg, None),
        None
    );
    assert_eq!(
        detect_harmony_leak(
            r#"{"doc":"mentions <|end|> inside valid JSON"}"#,
            HarmonySurface::ToolArg,
            Some(43)
        ),
        None
    );

    let second_marker_has_channel = "prefix to=functions.a analysis to=functions.b";
    let hit_second = detect_harmony_leak(
        second_marker_has_channel,
        HarmonySurface::AssistantText,
        None,
    )
    .unwrap();
    assert_eq!(hit_second.signals.len(), 1);
    assert_eq!(hit_second.signals[0].text, "to=functions.b");
    assert!(
        hit_second.signals[0]
            .classes
            .contains(&HarmonySignalClass::ChannelWord)
    );

    let first_only_has_channel = "analysis to=functions.a unrelated to=functions.b";
    let hit_first_only =
        detect_harmony_leak(first_only_has_channel, HarmonySurface::AssistantText, None).unwrap();
    assert_eq!(hit_first_only.signals.len(), 1);
    assert_eq!(hit_first_only.signals[0].text, "to=functions.a");

    assert_eq!(
        detect_harmony_leak(
            "```markdown\n~~~\n<|end|>\n~~~\n```",
            HarmonySurface::AssistantText,
            None
        ),
        None
    );
    assert_eq!(
        detect_harmony_leak(
            "````markdown\n```\n<|end|>\n```\n````",
            HarmonySurface::AssistantText,
            None
        ),
        None
    );
    assert_eq!(
        detect_harmony_leak(
            "```\n```not_closing\n<|end|>\n```",
            HarmonySurface::AssistantText,
            None
        ),
        None
    );

    // Single-line ```...``` has backticks in the info string and does not open a fenced block.
    let after_inline_ticks = "```inline```\n<|start|>assistant";
    let inline_hit =
        detect_harmony_leak(after_inline_ticks, HarmonySurface::AssistantText, None).unwrap();
    assert_eq!(inline_hit.signals[0].text, "<|start|>");
}

#[test]
fn single_line_triple_backtick_inline_code_at_line_start_resumes_healing() {
    let same_line = "```<think>literal</think>``` <|channel|>analysis<|message|>real<|end|>visible";
    let whole_same = heal_stream_text(same_line);
    assert_eq!(whole_same.thinking_delta, "real");
    assert_eq!(
        whole_same.text_delta,
        "```<think>literal</think>``` visible"
    );
    for step in [1, 2, 3, 5] {
        assert_eq!(
            heal_by_raw_bytes(same_line, step),
            whole_same,
            "step {step}"
        );
    }

    let next_line = concat!(
        "```<think>literal</think>```\n",
        "<|channel|>analysis<|message|>thought<|end|>",
        "ok<｜Assistant｜>!"
    );
    let whole_next = heal_stream_text(next_line);
    assert_eq!(whole_next.thinking_delta, "thought");
    assert_eq!(whole_next.text_delta, "```<think>literal</think>```\nok!");
    for step in [1, 2, 3, 7] {
        assert_eq!(
            heal_by_raw_bytes(next_line, step),
            whole_next,
            "step {step}"
        );
    }

    let four_ticks =
        "````a `b` <think>lit</think>````\n<|channel|>analysis<|message|>healed<|end|>done";
    let whole_four = heal_stream_text(four_ticks);
    assert_eq!(whole_four.thinking_delta, "healed");
    assert_eq!(
        whole_four.text_delta,
        "````a `b` <think>lit</think>````\ndone"
    );
    assert_eq!(heal_by_raw_bytes(four_ticks, 1), whole_four);
}

#[test]
fn dsml_stripper_preserves_multi_backtick_inline_code_spans_and_nested_backticks() {
    for quoted in [
        "Use ``<｜DSML｜invoke>`` in docs",
        "Use ``a <｜DSML｜invoke> b`` in docs",
        "Use ``a `tick` <｜DSML｜invoke> b`` in docs",
        "Use ``a ```triple``` <｜DSML｜invoke> b`` in docs",
        "Use `<｜DSML｜invoke\nname=\"x\">` across a soft break",
        "Keep \\\\`<｜DSML｜invoke>` after escaped backslash",
    ] {
        assert_eq!(
            strip_dsml_tool_markup(quoted),
            None,
            "expected quoted inline span preserved verbatim: {quoted:?}"
        );
    }

    assert_eq!(
        strip_dsml_tool_markup("Use ``<｜DSML｜invoke>`` in docs <｜Assistant｜>leaked").as_deref(),
        Some("Use ``<｜DSML｜invoke>`` in docs leaked")
    );
    assert_eq!(
        strip_dsml_tool_markup("```<｜DSML｜invoke>``` <｜Assistant｜>leaked").as_deref(),
        Some("```<｜DSML｜invoke>``` leaked")
    );
    assert_eq!(
        strip_dsml_tool_markup("````a `b` <｜DSML｜invoke>````\n<｜Assistant｜>leaked").as_deref(),
        Some("````a `b` <｜DSML｜invoke>````\nleaked")
    );
    assert_eq!(
        strip_dsml_tool_markup("Unclosed `tick\n\n<｜Assistant｜>leaked `tail`").as_deref(),
        Some("Unclosed `tick\n\nleaked `tail`")
    );
    assert_eq!(
        strip_dsml_tool_markup("Escaped \\`<｜Assistant｜>leaked\\`").as_deref(),
        Some("Escaped \\`leaked\\`")
    );
    assert_eq!(
        strip_dsml_tool_markup("Keep `<｜DSML｜invoke>\\` <｜Assistant｜>leaked").as_deref(),
        Some("Keep `<｜DSML｜invoke>\\` leaked")
    );
}

#[test]
fn dsml_stripper_preserves_nested_and_indented_commonmark_fenced_code_blocks() {
    let nested_backtick_fence = concat!(
        "````markdown\n",
        "```\n",
        "<｜DSML｜tool_calls>example</｜DSML｜tool_calls>\n",
        "```\n",
        "````"
    );
    assert_eq!(strip_dsml_tool_markup(nested_backtick_fence), None);

    let nested_tilde_fence = concat!(
        "~~~~markdown\n",
        "~~~\n",
        "<｜DSML｜tool_calls>example</｜DSML｜tool_calls>\n",
        "~~~\n",
        "~~~~"
    );
    assert_eq!(strip_dsml_tool_markup(nested_tilde_fence), None);

    let mixed_fence_chars = concat!(
        "```markdown\n",
        "~~~\n",
        "<｜DSML｜tool_calls>example</｜DSML｜tool_calls>\n",
        "~~~\n",
        "```"
    );
    assert_eq!(strip_dsml_tool_markup(mixed_fence_chars), None);

    let non_closing_info_line = concat!(
        "```\n",
        "```not_closing\n",
        "<｜DSML｜tool_calls>example</｜DSML｜tool_calls>\n",
        "```"
    );
    assert_eq!(strip_dsml_tool_markup(non_closing_info_line), None);

    let over_indented_close_candidate = concat!(
        "```\n",
        "    ```\n",
        "<｜DSML｜tool_calls>example</｜DSML｜tool_calls>\n",
        "```"
    );
    assert_eq!(strip_dsml_tool_markup(over_indented_close_candidate), None);

    let indented_crlf_with_trailing_leak = concat!(
        "   ````markdown\r\n",
        "```\r\n",
        "````not_closing\r\n",
        "<｜DSML｜tool_calls>example</｜DSML｜tool_calls>\r\n",
        "  ````` \t\r\n",
        "<｜Assistant｜>leaked"
    );
    assert_eq!(
        strip_dsml_tool_markup(indented_crlf_with_trailing_leak).as_deref(),
        Some(concat!(
            "   ````markdown\r\n",
            "```\r\n",
            "````not_closing\r\n",
            "<｜DSML｜tool_calls>example</｜DSML｜tool_calls>\r\n",
            "  ````` \t\r\n",
            "leaked"
        ))
    );

    let unclosed_inline_before_fence = concat!(
        "Unclosed `tick\n",
        "```rust\n",
        "let quote = \"`\";\n",
        "```\n",
        "<｜Assistant｜>leaked"
    );
    assert_eq!(
        strip_dsml_tool_markup(unclosed_inline_before_fence).as_deref(),
        Some(concat!(
            "Unclosed `tick\n",
            "```rust\n",
            "let quote = \"`\";\n",
            "```\n",
            "leaked"
        ))
    );
}

#[test]
fn dsml_stripper_strips_leaks_after_midline_tildes_and_unclosed_midline_backticks() {
    for (input, expected) in [
        (
            "Separator ~~~ here <｜Assistant｜>leaked",
            "Separator ~~~ here leaked",
        ),
        (
            "Separator ``` here <｜Assistant｜>leaked",
            "Separator ``` here leaked",
        ),
        (
            "Separator ~~~ here\n<｜Assistant｜>leaked",
            "Separator ~~~ here\nleaked",
        ),
        (
            "Separator ``` here\n<｜Assistant｜>leaked",
            "Separator ``` here\nleaked",
        ),
        (
            "    ~~~ indented four spaces\n<｜Assistant｜>leaked",
            "    ~~~ indented four spaces\nleaked",
        ),
        (
            "    ``` indented four spaces\n<｜Assistant｜>leaked",
            "    ``` indented four spaces\nleaked",
        ),
        (
            "Prefix ``unclosed <｜Assistant｜>leaked",
            "Prefix ``unclosed leaked",
        ),
        (
            "Prefix ```<｜DSML｜invoke>``` and <｜Assistant｜>leaked",
            "Prefix ```<｜DSML｜invoke>``` and leaked",
        ),
    ] {
        assert_eq!(
            strip_dsml_tool_markup(input).as_deref(),
            Some(expected),
            "input {input:?}"
        );
    }
}

#[test]
fn harmony_recipient_after_role_and_leaked_tool_results_strip_identically_per_byte() {
    let tool_call = "<|start|>assistant to=functions.get_weather<|channel|>commentary <|constrain|>json<|message|>{\"location\":\"SF\"}<|call|>Done.";
    let whole_call = heal_stream_text(tool_call);
    assert_eq!(whole_call.thinking_delta, "");
    assert_eq!(whole_call.text_delta, "Done.");
    for step in [1, 2, 5, 11] {
        assert_eq!(
            heal_by_raw_bytes(tool_call, step),
            whole_call,
            "call byte step {step}"
        );
        assert_eq!(
            heal_by_chars(tool_call, step),
            whole_call,
            "call char step {step}"
        );
    }

    let tool_result = "<|start|>functions.get_weather to=assistant<|channel|>commentary<|message|>{\"sunny\":true}<|end|>Done.";
    let whole_result = heal_stream_text(tool_result);
    assert_eq!(whole_result.thinking_delta, "");
    assert_eq!(whole_result.text_delta, "Done.");
    for step in [1, 2, 5, 11] {
        assert_eq!(
            heal_by_raw_bytes(tool_result, step),
            whole_result,
            "result byte step {step}"
        );
        assert_eq!(
            heal_by_chars(tool_result, step),
            whole_result,
            "result char step {step}"
        );
    }
}

#[test]
fn unclosed_dsml_envelope_terminates_at_blank_line_and_preserves_following_prose() {
    let input = "The parser sees <｜DSML｜tool_calls> first.\n\nThen it reads the calls.\n\nFinal answer: 42.";
    let expected = "The parser sees \n\nThen it reads the calls.\n\nFinal answer: 42.";
    let whole = heal_stream_text(input);
    assert_eq!(whole.thinking_delta, "");
    assert_eq!(whole.text_delta, expected);
    assert_eq!(strip_dsml_tool_markup(input).as_deref(), Some(expected));

    for step in [1, 2, 3, 7] {
        assert_eq!(heal_by_raw_bytes(input, step), whole, "byte step {step}");
        assert_eq!(heal_by_chars(input, step), whole, "char step {step}");
    }
}

#[test]
fn escaped_angle_bracket_preserves_literal_control_token_in_visible_text() {
    let input = "Write \\<|end|> to close the message. The rest of the answer.";
    let whole = heal_stream_text(input);
    assert_eq!(whole.thinking_delta, "");
    assert_eq!(whole.text_delta, input);
    assert_eq!(whole.stripped_tokens, 0);

    for step in [1, 2, 5] {
        assert_eq!(heal_by_raw_bytes(input, step), whole, "byte step {step}");
        assert_eq!(heal_by_chars(input, step), whole, "char step {step}");
    }
}
