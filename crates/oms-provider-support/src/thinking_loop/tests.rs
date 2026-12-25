//! Unit tests for streaming exact-cycle, near-duplicate, and progress-lexicon loop detection.

use std::fmt::Write;

use super::*;

fn feed_in_char_steps(
    detector: &mut ThinkingLoopDetector,
    text: &str,
    step_chars: usize,
) -> Option<ThinkingLoopDetection> {
    let chars: Vec<char> = text.chars().collect();
    for piece in chars.chunks(step_chars) {
        let chunk: String = piece.iter().collect();
        if let Some(hit) = detector.push(&chunk) {
            return Some(hit);
        }
    }
    detector.flush()
}

#[test]
fn exact_suffix_cycle_is_detected_for_short_and_long_runaways() {
    let kiro_cycle = "% shipped. 100% delivered. 100% verified. 100% validated. 100% approved. 100% accepted. 100% merged. 100% deployed. 100% live. 100% operational. 100% successful. 100% excellent. 100% perfect. 100% final. 100% absolute. 100% total. 100% whole. 100% full. 100% entire. 100% complete. 100% done. 100% finished. 100";
    let runaway = format!("Healthy lead sentence. {}", kiro_cycle.repeat(6));
    let mut detector = ThinkingLoopDetector::with_defaults();
    let hit = feed_in_char_steps(&mut detector, &runaway, 17).unwrap();
    assert_eq!(
        detector.detection_kind(),
        Some(ThinkingLoopKind::ExactCycle)
    );
    assert_eq!(hit.repeated_excerpt_len, kiro_cycle.len());
    assert!(hit.repeat_count >= 3);
    assert!(hit.total_reasoning_bytes > 0);
    assert!(runaway.is_char_boundary(detector.loop_start_byte()));
    assert!(
        runaway
            .get(..detector.loop_start_byte())
            .unwrap()
            .trim_end()
            .starts_with("Healthy lead sentence.")
    );

    let short_loop = format!("Checking... {}", "wait let me verify again ".repeat(12));
    let mut short_detector = ThinkingLoopDetector::with_defaults();
    let short_hit = feed_in_char_steps(&mut short_detector, &short_loop, 7).unwrap();
    assert_eq!(
        short_detector.detection_kind(),
        Some(ThinkingLoopKind::ExactCycle)
    );
    assert!(short_hit.repeat_count >= 4);
}

#[test]
fn multibyte_utf8_cycles_never_panic_and_align_loop_start_boundaries() {
    let japanese_unit = "確認しています🦀もう一度テストします✨";
    let stream = format!("最初の思考。{}", japanese_unit.repeat(10));
    for step in [1, 2, 3, 5, 11, 29] {
        let mut detector = ThinkingLoopDetector::with_defaults();
        let hit = feed_in_char_steps(&mut detector, &stream, step).unwrap();
        assert_eq!(
            detector.detection_kind(),
            Some(ThinkingLoopKind::ExactCycle)
        );
        assert!(stream.is_char_boundary(detector.loop_start_byte()));
        assert!(hit.repeated_excerpt_len >= japanese_unit.len());
        assert!(hit.repeat_count >= 4);
    }
}

#[test]
fn near_duplicate_paragraphs_with_changing_titles_trigger_on_eof_flush() {
    let variants = [
        "I am now verifying the test module to guarantee there are no compile errors and the code is completely safe.",
        "I am now verifying the test module once more to ensure there are no compile errors and the code stays completely safe.",
        "I am now re-verifying the test module to confirm there are no compile errors and the code remains completely safe.",
    ];
    let mut paragraphs = String::new();
    for idx in 0..7 {
        if idx > 0 {
            paragraphs.push_str("\n\n\n");
        }
        write!(
            paragraphs,
            "**Confirming Safety {idx}**\n\n{}",
            variants[idx % 3]
        )
        .unwrap();
    }
    paragraphs.push_str("\n\n\n");
    paragraphs.push_str(variants[0]);

    let mut detector = ThinkingLoopDetector::with_defaults();
    let mut mid_hit = None;
    for chunk in paragraphs.as_bytes().chunks(64) {
        let text = std::str::from_utf8(chunk).unwrap();
        if let Some(hit) = detector.push(text) {
            mid_hit = Some(hit);
            break;
        }
    }
    let hit = mid_hit.or_else(|| detector.flush()).unwrap();
    assert_eq!(
        detector.detection_kind(),
        Some(ThinkingLoopKind::NearDuplicateParagraph)
    );
    assert!(hit.repeat_count >= 4);
    assert!(hit.repeated_excerpt_len >= 60);
}

#[test]
fn progress_lexicon_stall_catches_reworded_filler_and_fixed_anchor_stalls() {
    let filler_words = [
        "proceeding",
        "pushing",
        "ahead",
        "forward",
        "focused",
        "keeping",
        "momentum",
        "relentless",
        "dedicated",
        "driven",
        "moving",
        "executing",
        "onward",
        "staying",
        "locked",
        "committed",
        "grinding",
        "continuing",
    ];
    let mut stall = String::new();
    for idx in 0..12 {
        if idx > 0 {
            stall.push_str("\n\n\n");
        }
        let rotated: Vec<&str> = filler_words
            .iter()
            .cycle()
            .skip(idx % filler_words.len())
            .take(filler_words.len())
            .copied()
            .collect();
        write!(
            stall,
            "**Momentum Phase {idx}**\n\nWorking src/memory.rs {} src/memory.rs again.",
            rotated.join(" ")
        )
        .unwrap();
    }

    let mut detector = ThinkingLoopDetector::with_defaults();
    let hit = feed_in_char_steps(&mut detector, &stall, 23).unwrap();
    assert_eq!(
        detector.detection_kind(),
        Some(ThinkingLoopKind::ProgressLexiconStall)
    );
    assert!(hit.repeat_count >= DEFAULT_LEX_STALL_MIN_RUN);
}

#[test]
fn normal_long_reasoning_and_structured_outputs_produce_no_false_positives() {
    let distinct_reasoning = [
        "First I read the agent loop to understand how the stream wrapper commits the final assistant message.",
        "Next I traced the retry classifier to see which error shapes are treated as transient by the session.",
        "The Vertex transport needs ADC, so its credential path differs from the OpenRouter completions route entirely.",
        "I should add a regression covering the empty-content terminal so the auto-retry gate stays satisfied later.",
        "The tokenizer counts code points, which matters for the wide-emoji case in the truncation helper above here.",
        "Compaction journals are per-request, so they never persist into the on-disk session transcript at all ever.",
        "The mock provider emits one delta per block, so streaming nuances need a direct detector unit test instead.",
        "Finally I will run the focused package suite and the type checker before touching the changelog entries now.",
        "Telemetry spans wrap each provider call, so failing one must still close its span in the catch branch too.",
        "A device default of CPU keeps the tiny model worker from crashing cleanly on teardown across every platform now.",
    ]
    .join("\n\n\n");

    let mut detector = ThinkingLoopDetector::with_defaults();
    assert_eq!(
        feed_in_char_steps(&mut detector, &distinct_reasoning, 19),
        None
    );

    let single_file = [
        "Reading src/memory.rs I see the AsRawFd import was dropped during the last edit near the top of the file.",
        "The mmap call in src/memory.rs passes MAP_PRIVATE, so the page cache stays per process rather than shared.",
        "Down in src/memory.rs the unmap path forgets to check the length argument before calling munmap on it.",
        "A second look at src/memory.rs shows the guard page is allocated but never released on the error branch.",
        "The fault handler referenced from src/memory.rs assumes a tiny page, which breaks on the larger Apple platform.",
        "Tracing ownership through src/memory.rs reveals the Arc is cloned twice but only dropped once on shutdown.",
        "The harness around src/memory.rs maps a zero length region, which the freshly added assertion now rejects.",
        "Finally src/memory.rs needs the volatile read restored or the optimiser elides the probe under release builds.",
        "Updating src/memory.rs documentation explains the lock hierarchy between arena compaction and page reclamation.",
    ]
    .join("\n\n\n");
    detector.reset();
    assert_eq!(feed_in_char_steps(&mut detector, &single_file, 13), None);

    let targets = [
        ("approval-mode", "AgentSession"),
        ("gh", "TempDir"),
        ("todo", "renderResult"),
        ("hook-editor", "requestRender"),
        ("mcp-client", "McpSession"),
        ("lsp-pool", "LspWorker"),
        ("dap-session", "DapBridge"),
        ("stats-sync", "SyncWorker"),
        ("auth-store", "TokenCache"),
        ("wire-frame", "FrameCodec"),
    ];
    let per_file = targets
        .iter()
        .enumerate()
        .map(|(idx, (name, sym))| {
            format!(
                "{}. Refactor task:\n  - target: packages/coding-agent/test/{name}.test.ts\n  - assignment: Replace the ReturnType annotation in packages/coding-agent/test/{name}.test.ts with the explicit type {sym} and verify where {sym} is imported from before checking.",
                idx + 1
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n");
    detector.reset();
    assert_eq!(feed_in_char_steps(&mut detector, &per_file, 31), None);

    let hexdump = "0000 0000 0000 0000 ".repeat(150);
    detector.reset();
    assert_eq!(feed_in_char_steps(&mut detector, &hexdump, 37), None);

    let table = (0..12)
        .map(|row| {
            format!(
                "| field_{row} | string | validated bounded payload description for row {row} |\n| status_{row} | ok | ready for production deployment verification |"
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n");
    detector.reset();
    assert_eq!(feed_in_char_steps(&mut detector, &table, 29), None);
}

#[test]
fn cjk_advancing_plan_does_not_false_positive_while_cjk_filler_loop_is_detected() {
    let vocab = [
        "tool_a",
        "tool_b",
        "campaign",
        "spend",
        "impressions",
        "clicks",
        "dashboard",
        "ctr",
        "roi",
        "budget",
    ];
    let steps = [
        "首先确认用户要的是哪个广告账户，以及统计周期是最近七天还是自然月，这决定了查询参数怎么填。",
        "接着检查返回的字段里有没有缺失值，如果某天没有投放，需要补零而不是直接跳过，否则折线图会断开。",
        "然后按渠道分组汇总花费，计算每个渠道的点击率和千次展示成本，并把结果按花费从高到低排序。",
        "第四步是设计面板布局：顶部放核心指标卡片，中间放趋势折线图，底部放渠道明细表格，方便老板快速浏览。",
        "颜色方面，花费用橙色，点击用蓝色，转化用绿色，保持和公司品牌规范一致，避免红绿色盲用户看不清。",
        "另外要考虑时区问题，接口返回的是协调世界时，而用户在北京，需要统一换算成东八区再按天切分。",
        "如果某个活动在周期中途被暂停，表格里应该标注状态，并在备注列说明暂停原因，免得被误读为数据异常。",
        "写入之前先做一次小规模试跑，只写一个面板验证格式正确，确认无误后再批量创建剩余的六个面板。",
        "最后整理一段中文说明，告诉用户每个指标的口径、数据刷新频率，以及遇到空数据时应该联系谁处理。",
        "还要设置每天早上八点自动刷新，并在刷新失败时给负责人发送提醒消息，保证看板数据始终是最新的。",
    ];
    let plan = steps
        .iter()
        .enumerate()
        .map(|(idx, step)| {
            let mut suffix = String::new();
            for word in vocab.iter().cycle().skip(idx).take(vocab.len()) {
                write!(suffix, "{word} 的").unwrap();
            }
            format!("{step}{suffix}")
        })
        .collect::<Vec<_>>()
        .join("\n\n");
    let mut detector = ThinkingLoopDetector::with_defaults();
    assert_eq!(feed_in_char_steps(&mut detector, &plan, 17), None);

    let clauses = [
        "我现在继续推进这个任务",
        "保持专注并且全力执行",
        "确保一切都正确无误",
        "不再犹豫而是马上行动",
        "持续保持当前的节奏",
        "坚定地朝着目标前进",
    ];
    let cjk_loop = (0..12)
        .map(|idx| {
            let rotated: Vec<&str> = clauses
                .iter()
                .cycle()
                .skip(idx % clauses.len())
                .take(clauses.len())
                .copied()
                .collect();
            format!("{}。", rotated.join("，"))
        })
        .collect::<Vec<_>>()
        .join("\n\n");
    detector.reset();
    let hit = feed_in_char_steps(&mut detector, &cjk_loop, 11).unwrap();
    assert!(matches!(
        detector.detection_kind(),
        Some(ThinkingLoopKind::NearDuplicateParagraph | ThinkingLoopKind::ProgressLexiconStall)
    ));
    assert!(hit.repeat_count >= 4);
}

#[test]
fn detector_memory_stays_strictly_bounded_under_large_non_looping_streams() {
    let subjects = [
        "scheduler",
        "allocator",
        "tokenizer",
        "serializer",
        "validator",
        "dispatcher",
        "reconciler",
        "compactor",
        "transport",
        "handshake",
        "manifest",
        "projection",
        "journal",
        "checkpoint",
        "watchdog",
        "formatter",
    ];
    let verbs = [
        "verifies",
        "normalizes",
        "attaches",
        "replays",
        "encodes",
        "partitions",
        "inspects",
        "enforces",
        "filters",
        "bridges",
        "rotates",
        "compiles",
        "audits",
    ];
    let objects = [
        "boundaries",
        "signatures",
        "quotas",
        "snapshots",
        "frames",
        "epochs",
        "receipts",
        "grants",
        "digests",
        "streams",
        "headers",
    ];
    let config = ThinkingLoopConfig::new()
        .with_tail_window_bytes(2_048)
        .with_exact_max_unit_bytes(512);
    let mut detector = ThinkingLoopDetector::new(config);
    for idx in 0..200 {
        let subj = subjects[idx % subjects.len()];
        let verb = verbs[(idx / subjects.len() + idx * 3) % verbs.len()];
        let obj = objects[(idx * 5 + 2) % objects.len()];
        let sym = format!("handler{idx}State");
        let paragraph = format!(
            "Phase {idx}: the {subj} component {verb} incoming {obj} inside crates/mod_{idx}/src/{subj}.rs via `{sym}` while checking invariants.\n\n"
        );
        assert_eq!(detector.push(&paragraph), None);
        assert!(
            detector.buffered_bytes() <= 64 * 1024,
            "buffered bytes {} exceeded strict bound",
            detector.buffered_bytes()
        );
    }
    assert_eq!(detector.flush(), None);
    assert!(detector.total_reasoning_bytes() > 20_000);
}

#[test]
fn custom_thresholds_and_exact_only_mode_are_respected() {
    let exact_only = ThinkingLoopConfig::new().with_semantic_heuristics(false);
    let mut detector = ThinkingLoopDetector::new(exact_only);
    let variants = [
        "I am now verifying the test module to guarantee there are no compile errors and the code is completely safe.",
        "I am now verifying the test module once more to ensure there are no compile errors and the code stays completely safe.",
        "I am now re-verifying the test module to confirm there are no compile errors and the code remains completely safe.",
    ];
    let semantic_only_loop = (0..10)
        .map(|idx| format!("**Step {idx}**\n\n{}", variants[idx % 3]))
        .collect::<Vec<_>>()
        .join("\n\n");
    assert_eq!(
        feed_in_char_steps(&mut detector, &semantic_only_loop, 25),
        None
    );

    let tight = ThinkingLoopConfig::new().with_short_cycle_thresholds(32, 3, 24);
    let mut tight_detector = ThinkingLoopDetector::new(tight);
    let hit = tight_detector
        .push("abcde12345abcde12345abcde12345")
        .or_else(|| tight_detector.flush())
        .unwrap();
    assert_eq!(hit.repeated_excerpt_len, 10);
    assert_eq!(hit.repeat_count, 3);
}

#[test]
fn punctuation_and_newline_cycles_require_long_floor_while_json_records_are_skipped() {
    let mut detector = ThinkingLoopDetector::with_defaults();
    let status_lines = "Still indexing the repository...\n".repeat(12);
    assert_eq!(feed_in_char_steps(&mut detector, &status_lines, 19), None);

    detector.reset();
    let divider = "?!?!".repeat(40);
    assert_eq!(feed_in_char_steps(&mut detector, &divider, 13), None);

    detector.reset();
    let runaway_punct = format!("Checking latency {}", "?!?!".repeat(300));
    let punct_hit = feed_in_char_steps(&mut detector, &runaway_punct, 29).unwrap();
    assert_eq!(
        detector.detection_kind(),
        Some(ThinkingLoopKind::ExactCycle)
    );
    assert!(punct_hit.repeat_count >= 256);

    detector.reset();
    let json_stream = (0..14)
        .map(|idx| {
            format!(
                r#"{{"status": "ok", "module": "component_{idx}", "latency_ms": {idx}, "tags": ["a", "b"], "healthy": true}}"#
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n");
    assert_eq!(feed_in_char_steps(&mut detector, &json_stream, 31), None);
}

#[test]
fn wall_of_text_loop_and_mid_delta_runaway_are_caught_with_bounded_buffers() {
    let repeated_sentence = "I need to double check the safety of this module before calling any tool so nothing breaks in production. ";
    let wall_of_text = repeated_sentence.repeat(40);
    let mut detector = ThinkingLoopDetector::with_defaults();
    let hit = detector
        .push(&wall_of_text)
        .or_else(|| detector.flush())
        .unwrap();
    assert!(hit.repeat_count >= 3);
    assert!(detector.buffered_bytes() <= 64 * 1024);

    let loop_unit = "repeating exact unit here! ";
    let mut distinct_suffix = String::new();
    let nouns = [
        "scheduler",
        "transport",
        "tokenizer",
        "checkpoint",
        "compactor",
        "validator",
        "reconciler",
        "journal",
        "manifest",
        "dispatcher",
    ];
    let actions = [
        "audited",
        "confirmed",
        "replayed",
        "verified",
        "normalized",
        "encoded",
        "checked",
        "inspected",
        "bounded",
        "sealed",
    ];
    for idx in 0..80 {
        let noun = nouns[idx % nouns.len()];
        let action = actions[(idx * 3 + idx / nouns.len()) % actions.len()];
        write!(
            distinct_suffix,
            "Distinct note {idx} {action} {noun} module_{idx} cleanly. "
        )
        .unwrap();
    }
    detector.reset();
    assert_eq!(detector.push(&distinct_suffix), None);
    assert_eq!(detector.flush(), None);

    let mut giant = String::from("Intro prose before loop. ");
    giant.push_str(&loop_unit.repeat(20));
    let loop_end = giant.len();
    giant.push_str(&distinct_suffix);
    detector.reset();
    let mid_hit = detector.push(&giant).unwrap();
    assert_eq!(
        detector.detection_kind(),
        Some(ThinkingLoopKind::ExactCycle)
    );
    assert_eq!(mid_hit.repeated_excerpt_len, loop_unit.len());
    assert!(mid_hit.total_reasoning_bytes < loop_end);
}

#[test]
fn lowered_punctuation_and_long_cycle_thresholds_bypass_needle_fast_reject() {
    let punct_cfg = ThinkingLoopConfig::new().with_punctuation_min_repeated_bytes(32);
    let mut punct_detector = ThinkingLoopDetector::new(punct_cfg);
    let punct_stream = format!("prefix1234{}", "!@#$%^&*".repeat(4));
    let punct_hit = punct_detector
        .push(&punct_stream)
        .or_else(|| punct_detector.flush())
        .unwrap();
    assert_eq!(
        punct_detector.detection_kind(),
        Some(ThinkingLoopKind::ExactCycle)
    );
    assert_eq!(punct_hit.repeated_excerpt_len, 8);
    assert_eq!(punct_hit.repeat_count, 4);

    let newline_cfg = ThinkingLoopConfig::new().with_long_cycle_thresholds(3, 32);
    let mut newline_detector = ThinkingLoopDetector::new(newline_cfg);
    let newline_stream = format!("prefix1234{}", "looping\n".repeat(4));
    let newline_hit = newline_detector
        .push(&newline_stream)
        .or_else(|| newline_detector.flush())
        .unwrap();
    assert_eq!(
        newline_detector.detection_kind(),
        Some(ThinkingLoopKind::ExactCycle)
    );
    assert_eq!(newline_hit.repeated_excerpt_len, 8);
    assert_eq!(newline_hit.repeat_count, 4);
}

#[test]
fn config_setters_maintain_cross_field_invariants_regardless_of_call_order() {
    let small_window = ThinkingLoopConfig::new().with_tail_window_bytes(256);
    assert_eq!(small_window.tail_window_bytes(), 256);
    assert!(small_window.exact_max_unit_bytes <= 128);
    assert!(small_window.exact_short_max_unit_bytes <= small_window.exact_max_unit_bytes);
    assert!(small_window.exact_short_min_repeated_bytes <= 256);
    assert!(small_window.exact_long_min_repeated_bytes <= 256);
    assert!(small_window.exact_punctuation_min_repeated_bytes <= 256);
    assert!(small_window.exact_check_stride_bytes <= 256);

    let small_unit = ThinkingLoopConfig::new().with_exact_max_unit_bytes(16);
    assert_eq!(small_unit.exact_max_unit_bytes, 16);
    assert_eq!(small_unit.exact_short_max_unit_bytes, 16);

    let mut detector = ThinkingLoopDetector::new(small_window);
    let punct_runaway = "?!?!".repeat(64);
    let hit = detector
        .push(&punct_runaway)
        .or_else(|| detector.flush())
        .unwrap();
    assert_eq!(
        detector.detection_kind(),
        Some(ThinkingLoopKind::ExactCycle)
    );
    assert!(hit.repeat_count >= 64);
}

#[test]
fn config_clamps_extreme_values_to_compile_time_hard_caps() {
    let clamped = ThinkingLoopConfig::new()
        .with_tail_window_bytes(usize::MAX)
        .with_exact_max_unit_bytes(usize::MAX)
        .with_exact_check_stride_bytes(0)
        .with_short_cycle_thresholds(0, 0, 0)
        .with_long_cycle_thresholds(usize::MAX, usize::MAX)
        .with_punctuation_min_repeated_bytes(0)
        .with_paragraph_thresholds(usize::MAX, 0, usize::MAX, u16::MAX)
        .with_lex_stall_thresholds(usize::MAX, u16::MAX, 0)
        .with_segment_byte_bounds(usize::MAX, usize::MAX);
    assert_eq!(clamped.tail_window_bytes(), HARD_MAX_TAIL_WINDOW_BYTES);
    assert_eq!(clamped.exact_max_unit_bytes, HARD_MAX_EXACT_UNIT_BYTES);
    assert_eq!(clamped.exact_check_stride_bytes, 1);
    assert_eq!(clamped.segment_window, HARD_MAX_SEGMENT_WINDOW);
    assert_eq!(clamped.lex_novelty_window, HARD_MAX_LEX_NOVELTY_WINDOW);
    assert_eq!(clamped.segment_max_bytes, HARD_MAX_SEGMENT_BYTES);
}

#[test]
fn progressing_numeric_proof_loop_trace_and_file_audit_do_not_false_positive() {
    // 1. Numeric proof checking n = 0..=11 where prose template is identical except numbers.
    let prime_checks = (0..12)
        .map(|n| {
            let val = n * n + n + 41;
            format!(
                "For n = {n}, n^2 + n + 41 = {val}, which is prime, so the claim holds here and I can move on to the next value."
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n");
    let mut detector = ThinkingLoopDetector::with_defaults();
    assert_eq!(
        feed_in_char_steps(&mut detector, &prime_checks, 23),
        None,
        "progressing numeric proof must not trip NearDuplicateParagraph"
    );

    // 2. Step-by-step execution trace of a loop with distinct iteration state values.
    let loop_trace = (0..12)
        .map(|step| {
            let total = (step + 1) * (step + 2) / 2;
            format!(
                "After iteration {step}, the accumulator holds {total} and the loop invariant still holds so we advance to the next step."
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n");
    detector.reset();
    assert_eq!(
        feed_in_char_steps(&mut detector, &loop_trace, 19),
        None,
        "step-by-step loop trace must not trip NearDuplicateParagraph"
    );

    // 3. Per-file audit naming a different file in each paragraph with identical summary text.
    let files = [
        "auth.rs",
        "broker.rs",
        "config.rs",
        "daemon.rs",
        "engine.rs",
        "grants.rs",
        "memory.rs",
        "policy.rs",
        "router.rs",
        "schema.rs",
        "server.rs",
        "worker.rs",
    ];
    let file_audit = files
        .iter()
        .map(|file| {
            format!(
                "Audited src/{file} and confirmed every error path fails closed without leaking secrets or holding locks across awaits."
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n");
    detector.reset();
    assert_eq!(
        feed_in_char_steps(&mut detector, &file_audit, 29),
        None,
        "distinct-file audit must not trip NearDuplicateParagraph"
    );
}

#[test]
fn repeated_single_token_with_separator_uses_long_threshold_for_hex_and_none_lists() {
    // 1. 64-byte zeroed key buffer (`0x00, ` * 64 = 384 bytes < 1,024).
    let zero_buf = format!(
        "The key buffer is initialised as [{}] and is filled by the KDF afterwards.",
        vec!["0x00"; 64].join(", ")
    );
    let mut detector = ThinkingLoopDetector::with_defaults();
    assert_eq!(
        feed_in_char_steps(&mut detector, &zero_buf, 17),
        None,
        "64-byte 0x00 array must not trip ExactCycle"
    );

    // 2. 96 bytes of `ff` padding from a hex dump (`ff ` * 96 = 288 bytes < 1,024).
    let hex_padding = format!(
        "The trailing sector contains {}followed by the footer checksum.",
        "ff ".repeat(96)
    );
    detector.reset();
    assert_eq!(
        feed_in_char_steps(&mut detector, &hex_padding, 13),
        None,
        "96 bytes of ff hex padding must not trip ExactCycle"
    );

    // 3. List of 64 `None` values (`None, ` * 64 = 384 bytes < 1,024).
    let none_list = format!(
        "Initial slot table: [{}] ready for population.",
        vec!["None"; 64].join(", ")
    );
    detector.reset();
    assert_eq!(
        feed_in_char_steps(&mut detector, &none_list, 11),
        None,
        "64-element None list must not trip ExactCycle"
    );

    // True runaway >= 1,024 repeated bytes still triggers ExactCycle.
    let runaway_none = format!("Table: [{}]", vec!["None"; 220].join(", "));
    detector.reset();
    let hit = feed_in_char_steps(&mut detector, &runaway_none, 29).unwrap();
    assert_eq!(
        detector.detection_kind(),
        Some(ThinkingLoopKind::ExactCycle)
    );
    assert!(hit.repeat_count >= 4);
}
