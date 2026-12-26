//! Semantic near-duplicate paragraph and progress-lexicon stall detector (`CS-35`, `CS-36`, `CS-37`).
//!
//! Operates strictly on bounded ring buffers (`VecDeque`) of compact 128-bit sorted shingle,
//! unigram, and concrete-anchor hash sets so memory remains constant regardless of reasoning
//! length. Skips code lines, JSON records, and Markdown tables to prevent false positives on
//! legitimate technical reasoning.

use std::collections::VecDeque;

use super::{
    ThinkingLoopConfig, ThinkingLoopKind,
    exact::{ceil_char_boundary, floor_char_boundary},
    text::{
        Hash128, extract_concrete_anchor_hashes, is_structured_segment, jaccard_at_least,
        normalize_tokens, strip_code_lines, strip_summary_titles, tokens_joined_byte_len,
        trigram_shingle_hashes, unique_token_hashes,
    },
};

const BPS_DENOM: u128 = 10_000;

/// Result returned when semantic near-duplicate or progress-lexicon stall heuristics trip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SemanticHit {
    /// Byte length of the triggering paragraph segment.
    pub(super) excerpt_bytes: usize,
    /// Cluster size or consecutive low-information stall run count.
    pub(super) repeat_count: usize,
    /// Byte offset in the fed reasoning stream where the earliest loop evidence begins.
    pub(super) loop_start_byte: usize,
    /// Specific semantic heuristic that triggered.
    pub(super) kind: ThinkingLoopKind,
}

#[derive(Debug, Clone)]
struct WindowEntry {
    start_byte: usize,
    shingles: Vec<Hash128>,
    anchors: Vec<Hash128>,
}

/// Bounded streaming semantic loop detector covering near-duplicate paragraphs and
/// progress-lexicon stalls.
#[derive(Debug, Clone)]
pub(super) struct SemanticLoopScanner {
    pending: String,
    pending_start_byte: usize,
    segment_window: VecDeque<WindowEntry>,
    word_window: VecDeque<Vec<Hash128>>,
    anchor_window: VecDeque<Vec<Hash128>>,
    segment_count: usize,
    lex_stall_run: usize,
    stall_start_byte: usize,
    title_start_byte: Option<usize>,
}

impl SemanticLoopScanner {
    pub(super) fn new(config: &ThinkingLoopConfig) -> Self {
        Self {
            pending: String::new(),
            pending_start_byte: 0,
            segment_window: VecDeque::with_capacity(config.segment_window),
            word_window: VecDeque::with_capacity(config.lex_novelty_window),
            anchor_window: VecDeque::with_capacity(config.lex_novelty_window),
            segment_count: 0,
            lex_stall_run: 0,
            stall_start_byte: 0,
            title_start_byte: None,
        }
    }

    pub(super) fn buffered_bytes(&self) -> usize {
        let hash_size = size_of::<Hash128>();
        let shingle_bytes: usize = self
            .segment_window
            .iter()
            .map(|entry| {
                entry
                    .shingles
                    .len()
                    .saturating_add(entry.anchors.len())
                    .saturating_mul(hash_size)
            })
            .sum();
        let word_bytes: usize = self
            .word_window
            .iter()
            .map(|words| words.len().saturating_mul(hash_size))
            .sum();
        let anchor_bytes: usize = self
            .anchor_window
            .iter()
            .map(|anchors| anchors.len().saturating_mul(hash_size))
            .sum();
        self.pending
            .len()
            .saturating_add(shingle_bytes)
            .saturating_add(word_bytes)
            .saturating_add(anchor_bytes)
    }

    pub(super) fn reset(&mut self) {
        self.pending.clear();
        self.pending_start_byte = 0;
        self.segment_window.clear();
        self.word_window.clear();
        self.anchor_window.clear();
        self.segment_count = 0;
        self.lex_stall_run = 0;
        self.stall_start_byte = 0;
        self.title_start_byte = None;
    }

    pub(super) fn push_chunk(
        &mut self,
        chunk: &str,
        chunk_start_byte: usize,
        config: &ThinkingLoopConfig,
    ) -> Option<SemanticHit> {
        if chunk.is_empty() {
            return None;
        }
        if self.pending.is_empty() {
            self.pending_start_byte = chunk_start_byte;
        }
        self.pending.push_str(chunk);

        loop {
            if let Some((seg_end, next_start)) = find_paragraph_boundary(&self.pending) {
                let seg_start = self.pending_start_byte;
                let raw = self.pending.get(..seg_end).unwrap_or_default().to_owned();
                self.pending.drain(..next_start);
                self.pending_start_byte = self.pending_start_byte.saturating_add(next_start);
                if let Some(hit) = self.consume_chunks(&raw, seg_start, config) {
                    return Some(hit);
                }
                continue;
            }
            if self.pending.len() > config.segment_max_bytes {
                let seg_start = self.pending_start_byte;
                let cut = split_cap_boundary(&self.pending, config.segment_max_bytes);
                let raw = self.pending.get(..cut).unwrap_or_default().to_owned();
                self.pending.drain(..cut);
                self.pending_start_byte = self.pending_start_byte.saturating_add(cut);
                if let Some(hit) = self.consume_chunks(&raw, seg_start, config) {
                    return Some(hit);
                }
                continue;
            }
            return None;
        }
    }

    pub(super) fn flush(&mut self, config: &ThinkingLoopConfig) -> Option<SemanticHit> {
        if self.pending.is_empty() {
            return None;
        }
        let seg_start = self.pending_start_byte;
        let raw = std::mem::take(&mut self.pending);
        self.pending_start_byte = seg_start.saturating_add(raw.len());
        self.consume_chunks(&raw, seg_start, config)
    }

    fn consume_chunks(
        &mut self,
        raw: &str,
        start_byte: usize,
        config: &ThinkingLoopConfig,
    ) -> Option<SemanticHit> {
        let mut offset = 0;
        while offset < raw.len() {
            let Some(remaining) = raw.get(offset..) else {
                break;
            };
            let take = split_cap_boundary(remaining, config.segment_max_bytes);
            if take == 0 {
                break;
            }
            let Some(piece) = remaining.get(..take) else {
                break;
            };
            if let Some(hit) =
                self.consume_segment(piece, start_byte.saturating_add(offset), config)
            {
                return Some(hit);
            }
            offset = offset.saturating_add(take);
        }
        None
    }

    fn consume_segment(
        &mut self,
        raw: &str,
        start_byte: usize,
        config: &ThinkingLoopConfig,
    ) -> Option<SemanticHit> {
        let untitled = strip_summary_titles(raw);
        if untitled.trim().is_empty() {
            if self.title_start_byte.is_none() {
                self.title_start_byte = Some(start_byte);
            }
            return None;
        }
        let title_at = self.title_start_byte.take();
        let prose = strip_code_lines(&untitled);
        let tokens = normalize_tokens(&prose);
        let normalized_bytes = tokens_joined_byte_len(&tokens);
        if normalized_bytes < config.segment_min_normalized_bytes {
            return None;
        }
        if is_structured_segment(&prose) {
            return None;
        }

        let effective_start = title_at.unwrap_or(start_byte);

        // (a) Near-duplicate word-trigram cluster.
        let shingles = trigram_shingle_hashes(&tokens);
        let mut cluster: usize = 1;
        let mut cluster_start = effective_start;
        for entry in &self.segment_window {
            if jaccard_at_least(&shingles, &entry.shingles, config.segment_similarity_bps) {
                if cluster == 1 {
                    cluster_start = entry.start_byte;
                }
                cluster = cluster.saturating_add(1);
            }
        }

        // (b) Progress-lexicon stall: low vocabulary novelty + no new concrete anchor.
        let words = unique_token_hashes(&tokens);
        let prior_non_empty = self.word_window.iter().any(|set| !set.is_empty());
        let unseen_words = if prior_non_empty {
            words
                .iter()
                .filter(|hash| {
                    self.word_window
                        .iter()
                        .all(|prior| prior.binary_search(hash).is_err())
                })
                .count()
        } else {
            words.len()
        };
        let low_novelty = prior_non_empty
            && !words.is_empty()
            && u128::try_from(unseen_words)
                .unwrap_or(u128::MAX)
                .saturating_mul(BPS_DENOM)
                <= u128::try_from(words.len())
                    .unwrap_or(u128::MAX)
                    .saturating_mul(u128::from(config.lex_stall_novelty_floor_bps));

        let anchors = extract_concrete_anchor_hashes(&prose);
        let has_new_segment_anchor = anchors.iter().any(|anchor| {
            self.segment_window
                .iter()
                .all(|entry| entry.anchors.binary_search(anchor).is_err())
        });
        let has_new_anchor = anchors.iter().any(|anchor| {
            self.anchor_window
                .iter()
                .all(|seen| seen.binary_search(anchor).is_err())
        });

        if low_novelty && !has_new_anchor {
            if self.lex_stall_run == 0 {
                self.stall_start_byte = effective_start;
            }
            self.lex_stall_run = self.lex_stall_run.saturating_add(1);
        } else {
            self.lex_stall_run = 0;
        }

        self.segment_window.push_back(WindowEntry {
            start_byte: effective_start,
            shingles,
            anchors: anchors.clone(),
        });
        while self.segment_window.len() > config.segment_window {
            self.segment_window.pop_front();
        }
        self.word_window.push_back(words);
        while self.word_window.len() > config.lex_novelty_window {
            self.word_window.pop_front();
        }
        self.anchor_window.push_back(anchors);
        while self.anchor_window.len() > config.lex_novelty_window {
            self.anchor_window.pop_front();
        }
        self.segment_count = self.segment_count.saturating_add(1);

        if self.segment_count >= config.segment_min_count {
            if cluster >= config.segment_min_cluster && !has_new_segment_anchor {
                return Some(SemanticHit {
                    excerpt_bytes: raw.len(),
                    repeat_count: cluster,
                    loop_start_byte: cluster_start,
                    kind: ThinkingLoopKind::NearDuplicateParagraph,
                });
            }
            if self.lex_stall_run >= config.lex_stall_min_run {
                return Some(SemanticHit {
                    excerpt_bytes: raw.len(),
                    repeat_count: self.lex_stall_run,
                    loop_start_byte: self.stall_start_byte,
                    kind: ThinkingLoopKind::ProgressLexiconStall,
                });
            }
        }
        None
    }
}

/// Find the earliest blank-line separator (`\n[ \t\r]*\n`), returning `(segment_end, next_start)`.
fn find_paragraph_boundary(text: &str) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        let rel_nl = bytes.get(pos..)?.iter().position(|byte| *byte == b'\n')?;
        let first_nl = pos.saturating_add(rel_nl);
        let mut scan = first_nl.saturating_add(1);
        while let Some(&byte) = bytes.get(scan) {
            if matches!(byte, b' ' | b'\t' | b'\r') {
                scan = scan.saturating_add(1);
            } else {
                break;
            }
        }
        if bytes.get(scan) == Some(&b'\n') {
            let mut next = scan.saturating_add(1);
            while let Some(&byte) = bytes.get(next) {
                if byte == b'\n' {
                    next = next.saturating_add(1);
                } else if matches!(byte, b' ' | b'\t' | b'\r') {
                    let mut look = next;
                    while let Some(&ws) = bytes.get(look) {
                        if matches!(ws, b' ' | b'\t' | b'\r') {
                            look = look.saturating_add(1);
                        } else {
                            break;
                        }
                    }
                    if bytes.get(look) == Some(&b'\n') {
                        next = look.saturating_add(1);
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            return Some((first_nl, next));
        }
        pos = first_nl.saturating_add(1);
    }
    None
}

fn split_cap_boundary(text: &str, max_bytes: usize) -> usize {
    if text.len() <= max_bytes {
        return text.len();
    }
    let floored = floor_char_boundary(text, max_bytes);
    if floored > 0 {
        floored
    } else {
        ceil_char_boundary(text, 1)
    }
}
