//! Exact suffix-cycle detector over a bounded UTF-8 rolling tail window (`CS-35`, `CS-37`).
//!
//! Uses a linear-time reversed Z-array over the tail bytes (plus a 32-byte SIMD-friendly fast
//! reject when configured thresholds guarantee `z[period] >= 32`) to identify byte-identical
//! repeated cycles back-to-back without panicking on multi-byte UTF-8 boundaries.

use super::ThinkingLoopConfig;

/// Result returned when an exact back-to-back suffix cycle crosses configured thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ExactCycleHit {
    /// Byte length of one complete repeated cycle unit (guaranteed valid UTF-8).
    pub(super) unit_bytes: usize,
    /// Number of complete back-to-back repetitions observed at the suffix.
    pub(super) repeat_count: usize,
    /// Total byte length of the periodic suffix run (UTF-8 aligned for safe prefix slicing).
    pub(super) run_bytes: usize,
}

/// Bounded rolling tail scanner for exact back-to-back suffix cycles.
#[derive(Debug, Clone)]
pub(super) struct ExactCycleScanner {
    tail: String,
    bytes_since_scan: usize,
    z_scratch: Vec<u16>,
}

impl ExactCycleScanner {
    pub(super) fn new(config: &ThinkingLoopConfig) -> Self {
        let scratch_len = config.exact_max_unit_bytes.saturating_add(1);
        Self {
            tail: String::new(),
            bytes_since_scan: 0,
            z_scratch: vec![0; scratch_len],
        }
    }

    pub(super) fn buffered_bytes(&self) -> usize {
        self.tail.len()
    }

    pub(super) fn reset(&mut self) {
        self.tail.clear();
        self.bytes_since_scan = 0;
    }

    pub(super) fn push_chunk(
        &mut self,
        chunk: &str,
        config: &ThinkingLoopConfig,
    ) -> Option<ExactCycleHit> {
        if chunk.is_empty() {
            return None;
        }
        self.append_bounded(chunk, config.tail_window_bytes);
        self.bytes_since_scan = self.bytes_since_scan.saturating_add(chunk.len());
        if self.bytes_since_scan >= config.exact_check_stride_bytes
            || chunk.len() >= config.exact_check_stride_bytes
        {
            self.bytes_since_scan = 0;
            return self.scan(config);
        }
        None
    }

    pub(super) fn scan(&mut self, config: &ThinkingLoopConfig) -> Option<ExactCycleHit> {
        let bytes = self.tail.as_bytes();
        let total = bytes.len();
        let min_bytes_floor = config
            .exact_short_min_repeated_bytes
            .min(config.exact_long_min_repeated_bytes)
            .min(config.exact_punctuation_min_repeated_bytes);
        if total < min_bytes_floor || total < 4 {
            return None;
        }

        let min_repeats_floor = config
            .exact_short_min_repeats
            .min(config.exact_long_min_repeats)
            .max(2);
        let max_unit = config.exact_max_unit_bytes.min(total / min_repeats_floor);
        if max_unit < 2 {
            return None;
        }

        if needle_fast_reject(bytes, max_unit, config) {
            return None;
        }

        let needed_len = max_unit.saturating_add(1);
        if self.z_scratch.len() < needed_len {
            self.z_scratch.resize(needed_len, 0);
        }

        // Compute reversed Z-array z[1..=max_unit] over `bytes` without allocating a reversed copy.
        let last = total.saturating_sub(1);
        let mut left: usize = 0;
        let mut right: usize = 0;
        for idx in 1..=max_unit {
            let mut z_val = if idx <= right {
                let prev_idx = idx.saturating_sub(left);
                let prev_z = self.z_scratch.get(prev_idx).copied().map_or(0, usize::from);
                right.saturating_sub(idx).saturating_add(1).min(prev_z)
            } else {
                0
            };
            while idx.saturating_add(z_val) < total {
                let rhs_pos = last.saturating_sub(z_val);
                let lhs_pos = last.saturating_sub(idx.saturating_add(z_val));
                if bytes.get(rhs_pos) != bytes.get(lhs_pos) {
                    break;
                }
                z_val = z_val.saturating_add(1);
            }
            if let Some(slot) = self.z_scratch.get_mut(idx) {
                *slot = u16::try_from(z_val).unwrap_or(u16::MAX);
            }
            if z_val > 0 {
                let extent = idx.saturating_add(z_val).saturating_sub(1);
                if extent > right {
                    left = idx;
                    right = extent;
                }
            }
        }

        for unit_len in 2..=max_unit {
            let z_val = self.z_scratch.get(unit_len).copied().map_or(0, usize::from);
            let repeat_count = 1usize.saturating_add(z_val / unit_len);
            let min_repeats = if unit_len <= config.exact_short_max_unit_bytes {
                config.exact_short_min_repeats
            } else {
                config.exact_long_min_repeats
            };
            if repeat_count < min_repeats {
                continue;
            }
            let Some(unit_start) = total.checked_sub(unit_len) else {
                continue;
            };
            // Guarantee the period starts on a UTF-8 char boundary (`CS-35`).
            let Some(unit) = self.tail.get(unit_start..) else {
                continue;
            };

            let repeated_bytes = unit_len.saturating_mul(repeat_count);
            if has_letter_or_emoji(unit) {
                let min_bytes =
                    if unit.contains('\n') || unit_len > config.exact_short_max_unit_bytes {
                        config.exact_long_min_repeated_bytes
                    } else if is_single_token_with_separator(primitive_period(unit)) {
                        config.exact_punctuation_min_repeated_bytes
                    } else {
                        config.exact_short_min_repeated_bytes
                    };
                if repeated_bytes >= min_bytes {
                    let raw_run = unit_len.saturating_add(z_val).min(total);
                    let run_start = ceil_char_boundary(&self.tail, total.saturating_sub(raw_run));
                    return Some(ExactCycleHit {
                        unit_bytes: unit_len,
                        repeat_count,
                        run_bytes: total.saturating_sub(run_start),
                    });
                }
                continue;
            }

            if is_digits_and_whitespace_only(unit) {
                continue;
            }

            if repeated_bytes >= config.exact_punctuation_min_repeated_bytes {
                let raw_run = unit_len.saturating_add(z_val).min(total);
                let run_start = ceil_char_boundary(&self.tail, total.saturating_sub(raw_run));
                return Some(ExactCycleHit {
                    unit_bytes: unit_len,
                    repeat_count,
                    run_bytes: total.saturating_sub(run_start),
                });
            }
        }

        None
    }

    fn append_bounded(&mut self, chunk: &str, max_bytes: usize) {
        if chunk.len() >= max_bytes {
            let cut = ceil_char_boundary(chunk, chunk.len().saturating_sub(max_bytes));
            self.tail.clear();
            if let Some(slice) = chunk.get(cut..) {
                self.tail.push_str(slice);
            }
            return;
        }
        self.tail.push_str(chunk);
        if self.tail.len() > max_bytes {
            let cut = ceil_char_boundary(&self.tail, self.tail.len().saturating_sub(max_bytes));
            if cut > 0 {
                self.tail.drain(..cut);
            }
        }
    }
}

/// Fast-reject tails that cannot contain any cycle of length `2..=max_unit` when thresholds
/// mathematically guarantee `z[unit_len] >= 32` for every valid match.
fn needle_fast_reject(bytes: &[u8], max_unit: usize, config: &ThinkingLoopConfig) -> bool {
    const NEEDLE_LEN: usize = 32;
    let short_min_repeated_bytes = config
        .exact_short_min_repeated_bytes
        .min(config.exact_long_min_repeated_bytes)
        .min(config.exact_punctuation_min_repeated_bytes);
    let short_max_unit = config.exact_short_max_unit_bytes.min(max_unit);
    let short_min_z = short_min_repeated_bytes.saturating_sub(short_max_unit);
    let long_min_z = if max_unit > config.exact_short_max_unit_bytes {
        config
            .exact_long_min_repeats
            .saturating_sub(1)
            .saturating_mul(config.exact_short_max_unit_bytes.saturating_add(1))
    } else {
        usize::MAX
    };
    if short_min_z < NEEDLE_LEN || long_min_z < NEEDLE_LEN || bytes.len() < NEEDLE_LEN + 2 {
        return false;
    }

    let needle_start = bytes.len().saturating_sub(NEEDLE_LEN);
    let Some(needle) = bytes.get(needle_start..) else {
        return false;
    };
    let search_start = needle_start.saturating_sub(max_unit);
    let search_end = bytes.len().saturating_sub(2);
    let Some(haystack) = bytes.get(search_start..search_end) else {
        return false;
    };
    !haystack.windows(NEEDLE_LEN).any(|window| window == needle)
}

/// Smallest valid UTF-8 char boundary `>= index` within `text` (clamped to `text.len()`).
pub(super) fn ceil_char_boundary(text: &str, index: usize) -> usize {
    let mut pos = index.min(text.len());
    while pos < text.len() && !text.is_char_boundary(pos) {
        pos = pos.saturating_add(1);
    }
    pos
}

/// Largest valid UTF-8 char boundary `<= index` within `text`.
pub(super) fn floor_char_boundary(text: &str, index: usize) -> usize {
    let mut pos = index.min(text.len());
    while pos > 0 && !text.is_char_boundary(pos) {
        pos = pos.saturating_sub(1);
    }
    pos
}

fn has_letter_or_emoji(unit: &str) -> bool {
    unit.chars()
        .any(|ch| ch.is_alphabetic() || is_pictographic_emoji(ch))
}

/// Return the shortest UTF-8 prefix whose exact repetition reconstructs `unit`.
fn primitive_period(unit: &str) -> &str {
    let bytes = unit.as_bytes();
    let len = bytes.len();
    for period in 1..=(len / 2) {
        if len.is_multiple_of(period)
            && unit.is_char_boundary(period)
            && bytes.get(..len.saturating_sub(period)) == bytes.get(period..)
        {
            if let Some(prefix) = unit.get(..period) {
                return prefix;
            }
        }
    }
    unit
}

/// Returns `true` when `unit` (viewed cyclically, since suffix periods can start at any offset
/// within the repeated unit) consists of a single alphanumeric/underscore token plus separator
/// characters (e.g. `"0x00, "`, `"ff "`, `"None, "`, or rotations like `"00, 0x"`, `"ne, No"`).
fn is_single_token_with_separator(unit: &str) -> bool {
    let mut has_token_char = false;
    let mut has_separator = false;
    let mut first_is_token = false;
    let mut prev_is_token = false;
    let mut transitions_to_token: usize = 0;

    for (idx, ch) in unit.chars().enumerate() {
        let is_token = ch.is_alphanumeric() || ch == '_';
        if idx == 0 {
            first_is_token = is_token;
        }
        if is_token {
            has_token_char = true;
            if idx > 0 && !prev_is_token {
                transitions_to_token = transitions_to_token.saturating_add(1);
            }
        } else {
            has_separator = true;
        }
        prev_is_token = is_token;
    }

    if !has_token_char || !has_separator {
        return false;
    }
    if first_is_token && !prev_is_token {
        transitions_to_token = transitions_to_token.saturating_add(1);
    }
    transitions_to_token == 1
}

fn is_pictographic_emoji(ch: char) -> bool {
    matches!(
        ch,
        '\u{2300}'..='\u{27BF}' | '\u{2B50}'..='\u{2B55}' | '\u{1F000}'..='\u{1FAFF}'
    )
}

fn is_digits_and_whitespace_only(unit: &str) -> bool {
    unit.chars().all(|ch| ch.is_numeric() || ch.is_whitespace())
}
