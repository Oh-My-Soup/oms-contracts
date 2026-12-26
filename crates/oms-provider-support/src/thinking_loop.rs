//! Streaming degenerate thinking-loop detector (`CS-35`, `CS-36`, `CS-37`).
//!
//! Detects runaway reasoning loops in streamed model thinking deltas across three complementary
//! shapes while using strictly bounded ring buffers:
//!
//! 1. **Exact suffix cycles** — byte-identical cycles repeating back-to-back at the stream tail
//!    (short stutters, long verbatim loops, and kilobyte punctuation runs).
//! 2. **Near-duplicate paragraphs** — paragraphs that normalize to nearly identical word-trigram
//!    shingle sets despite cosmetic wording drift or changing section headers.
//! 3. **Progress-lexicon stalls** — runs of low-novelty paragraphs that recycle prior vocabulary
//!    without introducing any new concrete path, code span, or identifier anchor.
//!
//! Every internal buffer is hard-capped at compile time (`CS-37`), every UTF-8 slice is boundary
//! checked (`CS-35`), and every arithmetic operation uses checked or saturating math (`CS-36`).

mod exact;
mod semantic;
mod text;

#[cfg(test)]
mod tests;

use std::fmt;

use serde::{Deserialize, Serialize};

use self::{
    exact::{ExactCycleScanner, floor_char_boundary},
    semantic::SemanticLoopScanner,
};

/// Default rolling tail window in bytes for exact suffix-cycle detection.
pub const DEFAULT_TAIL_WINDOW_BYTES: usize = 4_096;
/// Hard upper bound on rolling tail window in bytes (`CS-37`).
pub const HARD_MAX_TAIL_WINDOW_BYTES: usize = 16_384;

/// Default maximum cycle period in bytes inspected by the exact detector.
pub const DEFAULT_EXACT_MAX_UNIT_BYTES: usize = 1_024;
/// Hard upper bound on exact cycle period in bytes (`CS-37`).
pub const HARD_MAX_EXACT_UNIT_BYTES: usize = 4_096;

/// Default new-byte stride between exact suffix scans.
pub const DEFAULT_EXACT_CHECK_STRIDE_BYTES: usize = 128;

/// Default short-cycle unit threshold in bytes.
pub const DEFAULT_EXACT_SHORT_MAX_UNIT_BYTES: usize = 60;
/// Default minimum back-to-back repetitions for short exact cycles.
pub const DEFAULT_EXACT_SHORT_MIN_REPEATS: usize = 4;
/// Default minimum repeated bytes for short exact cycles.
pub const DEFAULT_EXACT_SHORT_MIN_REPEATED_BYTES: usize = 180;

/// Default minimum back-to-back repetitions for long exact cycles (or newline-spanning cycles).
pub const DEFAULT_EXACT_LONG_MIN_REPEATS: usize = 3;
/// Default minimum repeated bytes for long exact cycles.
pub const DEFAULT_EXACT_LONG_MIN_REPEATED_BYTES: usize = 1_024;
/// Default minimum repeated bytes for punctuation-only exact cycles.
pub const DEFAULT_EXACT_PUNCTUATION_MIN_REPEATED_BYTES: usize = 1_024;

/// Default byte cap forcing a paragraph flush for wall-of-text streams without blank lines.
pub const DEFAULT_SEGMENT_MAX_BYTES: usize = 700;
/// Hard upper bound on a single buffered paragraph segment (`CS-37`).
pub const HARD_MAX_SEGMENT_BYTES: usize = 4_096;

/// Default minimum normalized prose bytes required for a segment to enter semantic analysis.
pub const DEFAULT_SEGMENT_MIN_NORMALIZED_BYTES: usize = 60;
/// Default number of recent paragraph fingerprints kept in the ring buffer.
pub const DEFAULT_SEGMENT_WINDOW: usize = 16;
/// Hard upper bound on the paragraph fingerprint ring buffer (`CS-37`).
pub const HARD_MAX_SEGMENT_WINDOW: usize = 64;

/// Default word-trigram Jaccard similarity threshold in basis points (`8_000` = `0.80`).
pub const DEFAULT_SEGMENT_SIMILARITY_BPS: u16 = 8_000;
/// Default warm-up segment count before semantic heuristics may fire.
pub const DEFAULT_SEGMENT_MIN_COUNT: usize = 8;
/// Default near-duplicate cluster size (current segment + prior matches) that triggers a hit.
pub const DEFAULT_SEGMENT_MIN_CLUSTER: usize = 4;

/// Default number of recent segments forming the unigram/anchor novelty baseline.
pub const DEFAULT_LEX_NOVELTY_WINDOW: usize = 8;
/// Hard upper bound on the lexical novelty window (`CS-37`).
pub const HARD_MAX_LEX_NOVELTY_WINDOW: usize = 32;

/// Default lexical novelty ceiling in basis points (`2_000` = `0.20`).
pub const DEFAULT_LEX_STALL_NOVELTY_FLOOR_BPS: u16 = 2_000;
/// Default consecutive low-information segments required to trip a progress-lexicon stall.
pub const DEFAULT_LEX_STALL_MIN_RUN: usize = 8;

/// Hard upper bound on repetition count thresholds (`CS-37`).
pub const HARD_MAX_REPEAT_THRESHOLD: usize = 64;

/// Classification of which loop heuristic tripped [`ThinkingLoopDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThinkingLoopKind {
    /// Byte-identical suffix cycle repeating back-to-back.
    ExactCycle,
    /// Cluster of near-duplicate reasoning paragraphs (high word-trigram Jaccard).
    NearDuplicateParagraph,
    /// Consecutive low-novelty paragraphs recycling vocabulary with no new concrete anchors.
    ProgressLexiconStall,
}

impl fmt::Display for ThinkingLoopKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExactCycle => f.write_str("exact_cycle"),
            Self::NearDuplicateParagraph => f.write_str("near_duplicate_paragraph"),
            Self::ProgressLexiconStall => f.write_str("progress_lexicon_stall"),
        }
    }
}

/// Typed detection emitted when [`ThinkingLoopDetector`] recognizes a degenerate reasoning loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ThinkingLoopDetection {
    /// Byte length of the repeated cycle unit or representative looping paragraph.
    pub repeated_excerpt_len: usize,
    /// Number of repeats, near-duplicate cluster members, or consecutive stall segments.
    pub repeat_count: usize,
    /// Cumulative reasoning bytes observed when the loop was detected.
    pub total_reasoning_bytes: usize,
}

impl fmt::Display for ThinkingLoopDetection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "thinking loop detected: {} bytes repeated {}x across {} total reasoning bytes",
            self.repeated_excerpt_len, self.repeat_count, self.total_reasoning_bytes
        )
    }
}

/// Bounded configuration for [`ThinkingLoopDetector`].
///
/// All setters clamp values against compile-time hard caps (`HARD_MAX_*`) so misconfigured
/// callers can never trigger unbounded memory allocations or division-by-zero (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThinkingLoopConfig {
    semantic_heuristics: bool,
    tail_window_bytes: usize,
    exact_max_unit_bytes: usize,
    exact_check_stride_bytes: usize,
    exact_short_max_unit_bytes: usize,
    exact_short_min_repeats: usize,
    exact_short_min_repeated_bytes: usize,
    exact_long_min_repeats: usize,
    exact_long_min_repeated_bytes: usize,
    exact_punctuation_min_repeated_bytes: usize,
    segment_max_bytes: usize,
    segment_min_normalized_bytes: usize,
    segment_window: usize,
    segment_similarity_bps: u16,
    segment_min_count: usize,
    segment_min_cluster: usize,
    lex_novelty_window: usize,
    lex_stall_novelty_floor_bps: u16,
    lex_stall_min_run: usize,
}

impl Default for ThinkingLoopConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl ThinkingLoopConfig {
    /// Calibrated defaults: exact suffix cycles only.
    ///
    /// The semantic heuristics can mistake long, careful reasoning for a loop, so callers enable
    /// them only for model families that are known to stall.
    pub const fn new() -> Self {
        Self {
            semantic_heuristics: false,
            tail_window_bytes: DEFAULT_TAIL_WINDOW_BYTES,
            exact_max_unit_bytes: DEFAULT_EXACT_MAX_UNIT_BYTES,
            exact_check_stride_bytes: DEFAULT_EXACT_CHECK_STRIDE_BYTES,
            exact_short_max_unit_bytes: DEFAULT_EXACT_SHORT_MAX_UNIT_BYTES,
            exact_short_min_repeats: DEFAULT_EXACT_SHORT_MIN_REPEATS,
            exact_short_min_repeated_bytes: DEFAULT_EXACT_SHORT_MIN_REPEATED_BYTES,
            exact_long_min_repeats: DEFAULT_EXACT_LONG_MIN_REPEATS,
            exact_long_min_repeated_bytes: DEFAULT_EXACT_LONG_MIN_REPEATED_BYTES,
            exact_punctuation_min_repeated_bytes: DEFAULT_EXACT_PUNCTUATION_MIN_REPEATED_BYTES,
            segment_max_bytes: DEFAULT_SEGMENT_MAX_BYTES,
            segment_min_normalized_bytes: DEFAULT_SEGMENT_MIN_NORMALIZED_BYTES,
            segment_window: DEFAULT_SEGMENT_WINDOW,
            segment_similarity_bps: DEFAULT_SEGMENT_SIMILARITY_BPS,
            segment_min_count: DEFAULT_SEGMENT_MIN_COUNT,
            segment_min_cluster: DEFAULT_SEGMENT_MIN_CLUSTER,
            lex_novelty_window: DEFAULT_LEX_NOVELTY_WINDOW,
            lex_stall_novelty_floor_bps: DEFAULT_LEX_STALL_NOVELTY_FLOOR_BPS,
            lex_stall_min_run: DEFAULT_LEX_STALL_MIN_RUN,
        }
    }

    /// Enable or disable semantic paragraph/lexicon heuristics (leaving exact suffix cycles on).
    pub const fn with_semantic_heuristics(mut self, enabled: bool) -> Self {
        self.semantic_heuristics = enabled;
        self
    }

    /// Configure the rolling tail window in bytes (clamped to `256..=HARD_MAX_TAIL_WINDOW_BYTES`).
    pub const fn with_tail_window_bytes(mut self, bytes: usize) -> Self {
        self.tail_window_bytes = clamp_usize(bytes, 256, HARD_MAX_TAIL_WINDOW_BYTES);
        let max_unit = self.tail_window_bytes / 2;
        if self.exact_max_unit_bytes > max_unit {
            self.exact_max_unit_bytes = max_unit;
        }
        if self.exact_short_max_unit_bytes > self.exact_max_unit_bytes {
            self.exact_short_max_unit_bytes = self.exact_max_unit_bytes;
        }
        if self.exact_short_min_repeated_bytes > self.tail_window_bytes {
            self.exact_short_min_repeated_bytes = self.tail_window_bytes;
        }
        if self.exact_long_min_repeated_bytes > self.tail_window_bytes {
            self.exact_long_min_repeated_bytes = self.tail_window_bytes;
        }
        if self.exact_punctuation_min_repeated_bytes > self.tail_window_bytes {
            self.exact_punctuation_min_repeated_bytes = self.tail_window_bytes;
        }
        if self.exact_check_stride_bytes > self.tail_window_bytes {
            self.exact_check_stride_bytes = self.tail_window_bytes;
        }
        self
    }

    /// Configure maximum exact cycle period in bytes (clamped to `16..=HARD_MAX_EXACT_UNIT_BYTES`
    /// and at most `tail_window_bytes / 2`).
    pub const fn with_exact_max_unit_bytes(mut self, bytes: usize) -> Self {
        let upper = min_usize(HARD_MAX_EXACT_UNIT_BYTES, self.tail_window_bytes / 2);
        self.exact_max_unit_bytes = clamp_usize(bytes, 16, upper);
        if self.exact_short_max_unit_bytes > self.exact_max_unit_bytes {
            self.exact_short_max_unit_bytes = self.exact_max_unit_bytes;
        }
        self
    }

    /// Configure how many new bytes accumulate between exact suffix scans.
    pub const fn with_exact_check_stride_bytes(mut self, bytes: usize) -> Self {
        self.exact_check_stride_bytes = clamp_usize(bytes, 1, self.tail_window_bytes);
        self
    }

    /// Configure short-cycle repetition threshold and minimum total repeated bytes.
    pub const fn with_short_cycle_thresholds(
        mut self,
        max_unit_bytes: usize,
        min_repeats: usize,
        min_repeated_bytes: usize,
    ) -> Self {
        self.exact_short_max_unit_bytes = clamp_usize(max_unit_bytes, 4, self.exact_max_unit_bytes);
        self.exact_short_min_repeats = clamp_usize(min_repeats, 2, HARD_MAX_REPEAT_THRESHOLD);
        self.exact_short_min_repeated_bytes =
            clamp_usize(min_repeated_bytes, 8, self.tail_window_bytes);
        self
    }

    /// Configure long-cycle repetition threshold and minimum total repeated bytes.
    pub const fn with_long_cycle_thresholds(
        mut self,
        min_repeats: usize,
        min_repeated_bytes: usize,
    ) -> Self {
        self.exact_long_min_repeats = clamp_usize(min_repeats, 2, HARD_MAX_REPEAT_THRESHOLD);
        self.exact_long_min_repeated_bytes =
            clamp_usize(min_repeated_bytes, 32, self.tail_window_bytes);
        self
    }

    /// Configure minimum repeated bytes before a punctuation-only run counts as a loop.
    pub const fn with_punctuation_min_repeated_bytes(mut self, bytes: usize) -> Self {
        self.exact_punctuation_min_repeated_bytes = clamp_usize(bytes, 32, self.tail_window_bytes);
        self
    }

    /// Configure semantic paragraph segmentation and similarity thresholds.
    pub const fn with_paragraph_thresholds(
        mut self,
        segment_window: usize,
        min_count: usize,
        min_cluster: usize,
        similarity_bps: u16,
    ) -> Self {
        self.segment_window = clamp_usize(segment_window, 2, HARD_MAX_SEGMENT_WINDOW);
        self.segment_min_count = clamp_usize(min_count, 2, HARD_MAX_REPEAT_THRESHOLD);
        self.segment_min_cluster = clamp_usize(min_cluster, 2, self.segment_window);
        self.segment_similarity_bps = clamp_u16(similarity_bps, 1_000, 10_000);
        self
    }

    /// Configure progress-lexicon stall window, novelty floor (basis points), and run length.
    pub const fn with_lex_stall_thresholds(
        mut self,
        novelty_window: usize,
        novelty_floor_bps: u16,
        min_run: usize,
    ) -> Self {
        self.lex_novelty_window = clamp_usize(novelty_window, 2, HARD_MAX_LEX_NOVELTY_WINDOW);
        self.lex_stall_novelty_floor_bps = clamp_u16(novelty_floor_bps, 0, 10_000);
        self.lex_stall_min_run = clamp_usize(min_run, 2, HARD_MAX_REPEAT_THRESHOLD);
        self
    }

    /// Configure forced paragraph flush cap and minimum normalized segment byte floor.
    pub const fn with_segment_byte_bounds(
        mut self,
        segment_max_bytes: usize,
        segment_min_normalized_bytes: usize,
    ) -> Self {
        self.segment_max_bytes = clamp_usize(segment_max_bytes, 64, HARD_MAX_SEGMENT_BYTES);
        self.segment_min_normalized_bytes =
            clamp_usize(segment_min_normalized_bytes, 8, self.segment_max_bytes);
        self
    }

    /// Whether semantic heuristics are enabled.
    pub const fn semantic_heuristics(&self) -> bool {
        self.semantic_heuristics
    }

    /// Configured rolling tail window in bytes.
    pub const fn tail_window_bytes(&self) -> usize {
        self.tail_window_bytes
    }
}

/// Stateful streaming detector for degenerate model reasoning loops.
#[derive(Debug, Clone)]
pub struct ThinkingLoopDetector {
    config: ThinkingLoopConfig,
    exact: ExactCycleScanner,
    semantic: SemanticLoopScanner,
    total_reasoning_bytes: usize,
    loop_start_byte: usize,
    detected: Option<ThinkingLoopDetection>,
    detection_kind: Option<ThinkingLoopKind>,
}

impl Default for ThinkingLoopDetector {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl ThinkingLoopDetector {
    /// Create a detector using `config`.
    pub fn new(config: ThinkingLoopConfig) -> Self {
        let exact = ExactCycleScanner::new(&config);
        let semantic = SemanticLoopScanner::new(&config);
        Self {
            config,
            exact,
            semantic,
            total_reasoning_bytes: 0,
            loop_start_byte: 0,
            detected: None,
            detection_kind: None,
        }
    }

    /// Create a detector using [`ThinkingLoopConfig::default`].
    pub fn with_defaults() -> Self {
        Self::new(ThinkingLoopConfig::default())
    }

    /// Borrow the active detector configuration.
    pub const fn config(&self) -> &ThinkingLoopConfig {
        &self.config
    }

    /// Latched detection if a loop has already been reported.
    pub const fn detected(&self) -> Option<ThinkingLoopDetection> {
        self.detected
    }

    /// Classification of the detected loop, if any.
    pub const fn detection_kind(&self) -> Option<ThinkingLoopKind> {
        self.detection_kind
    }

    /// Byte offset in the fed reasoning stream where the earliest evidence of the detected loop
    /// begins (guaranteed valid UTF-8 boundary of the fed stream).
    pub const fn loop_start_byte(&self) -> usize {
        self.loop_start_byte
    }

    /// Total reasoning bytes fed into this detector so far.
    pub const fn total_reasoning_bytes(&self) -> usize {
        self.total_reasoning_bytes
    }

    /// Approximate bytes currently retained across internal bounded buffers (`CS-37`).
    pub fn buffered_bytes(&self) -> usize {
        self.exact
            .buffered_bytes()
            .saturating_add(self.semantic.buffered_bytes())
    }

    /// Clear all internal buffers and detection state for reuse on a new stream.
    pub fn reset(&mut self) {
        self.exact.reset();
        self.semantic.reset();
        self.total_reasoning_bytes = 0;
        self.loop_start_byte = 0;
        self.detected = None;
        self.detection_kind = None;
    }

    /// Feed the next streamed reasoning/thinking delta.
    ///
    /// Returns `Some(ThinkingLoopDetection)` the first time a loop is recognized and latches the
    /// detection so subsequent calls return `None` until [`Self::reset`].
    pub fn push(&mut self, delta: &str) -> Option<ThinkingLoopDetection> {
        if delta.is_empty() || self.detected.is_some() {
            return None;
        }
        // Process arbitrarily large deltas in bounded UTF-8-safe slices capped by the exact check
        // stride so transient buffers stay bounded and mid-delta cycles are caught immediately.
        let step_cap = self
            .config
            .exact_check_stride_bytes
            .min(self.config.tail_window_bytes);
        let mut offset = 0;
        while offset < delta.len() {
            let Some(remaining) = delta.get(offset..) else {
                break;
            };
            let take = if remaining.len() <= step_cap {
                remaining.len()
            } else {
                let floored = floor_char_boundary(remaining, step_cap);
                if floored > 0 {
                    floored
                } else {
                    remaining.chars().next().map_or(0, char::len_utf8)
                }
            };
            if take == 0 {
                break;
            }
            let Some(slice) = remaining.get(..take) else {
                break;
            };
            if let Some(hit) = self.push_bounded_slice(slice) {
                return Some(hit);
            }
            offset = offset.saturating_add(take);
        }
        None
    }

    /// Inspect any buffered trailing paragraph and run a final exact suffix scan at stream EOF.
    pub fn flush(&mut self) -> Option<ThinkingLoopDetection> {
        if self.detected.is_some() {
            return None;
        }
        if let Some(hit) = self.exact.scan(&self.config) {
            return Some(self.record_exact_hit(hit));
        }
        if self.config.semantic_heuristics {
            if let Some(hit) = self.semantic.flush(&self.config) {
                return Some(self.record_semantic_hit(hit));
            }
        }
        None
    }

    fn push_bounded_slice(&mut self, slice: &str) -> Option<ThinkingLoopDetection> {
        let slice_start = self.total_reasoning_bytes;
        self.total_reasoning_bytes = self.total_reasoning_bytes.saturating_add(slice.len());

        if let Some(hit) = self.exact.push_chunk(slice, &self.config) {
            return Some(self.record_exact_hit(hit));
        }
        if self.config.semantic_heuristics {
            if let Some(hit) = self.semantic.push_chunk(slice, slice_start, &self.config) {
                return Some(self.record_semantic_hit(hit));
            }
        }
        None
    }

    fn record_exact_hit(&mut self, hit: exact::ExactCycleHit) -> ThinkingLoopDetection {
        let detection = ThinkingLoopDetection {
            repeated_excerpt_len: hit.unit_bytes,
            repeat_count: hit.repeat_count,
            total_reasoning_bytes: self.total_reasoning_bytes,
        };
        self.loop_start_byte = self.total_reasoning_bytes.saturating_sub(hit.run_bytes);
        self.detected = Some(detection);
        self.detection_kind = Some(ThinkingLoopKind::ExactCycle);
        detection
    }

    fn record_semantic_hit(&mut self, hit: semantic::SemanticHit) -> ThinkingLoopDetection {
        let detection = ThinkingLoopDetection {
            repeated_excerpt_len: hit.excerpt_bytes,
            repeat_count: hit.repeat_count,
            total_reasoning_bytes: self.total_reasoning_bytes,
        };
        self.loop_start_byte = hit.loop_start_byte;
        self.detected = Some(detection);
        self.detection_kind = Some(hit.kind);
        detection
    }
}

const fn clamp_usize(value: usize, low: usize, high: usize) -> usize {
    if value < low {
        low
    } else if value > high {
        high
    } else {
        value
    }
}

const fn min_usize(left: usize, right: usize) -> usize {
    if left < right { left } else { right }
}

const fn clamp_u16(value: u16, low: u16, high: u16) -> u16 {
    if value < low {
        low
    } else if value > high {
        high
    } else {
        value
    }
}
