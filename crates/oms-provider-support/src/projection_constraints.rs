//! Projection, caching and compaction constraints of a request plan (RFC-0001 §4.4 Slot 1).

use std::collections::{BTreeSet, HashMap, HashSet};

use oms_contracts::{
    CanonicalMessage, ContentBlock, LogicalCallId, MessageRole, ProjectionConstraints,
    ReplayAttachment, SpanRange,
};

use crate::tool_results::host_calls;

/// Builder for the [`ProjectionConstraints`] of a provider.
///
/// A new outline has the tool exchange groups and protects the leading system and developer
/// messages, whose end is also a cache position. The provider adds what its API needs, and
/// [`Self::into_constraints`] protects the active exchange and derives the rewrite regions.
#[derive(Debug)]
pub struct ProjectionOutline<'a> {
    messages: &'a [CanonicalMessage],
    index_by_entry: HashMap<u64, usize>,
    exchanges: ExchangeGroups,
    protected: ProtectedMessages,
    cache_positions: BTreeSet<u32>,
}

impl<'a> ProjectionOutline<'a> {
    /// Outline for an API that identifies each tool result by the ID of its call.
    pub fn new(messages: &'a [CanonicalMessage]) -> Self {
        Self::with_exchanges(messages, ExchangeGroups::collect(messages, false))
    }

    /// Outline for an API that may omit call IDs. A result without a native ID and with an
    /// unknown call belongs to the assistant turn that it directly follows.
    pub fn with_positional_results(messages: &'a [CanonicalMessage]) -> Self {
        Self::with_exchanges(messages, ExchangeGroups::collect(messages, true))
    }

    fn with_exchanges(messages: &'a [CanonicalMessage], exchanges: ExchangeGroups) -> Self {
        let mut outline = Self {
            messages,
            index_by_entry: messages
                .iter()
                .enumerate()
                .map(|(index, message)| (message.entry_id, index))
                .collect(),
            exchanges,
            protected: ProtectedMessages::default(),
            cache_positions: BTreeSet::new(),
        };

        let mut leading_end = None;
        for (index, message) in messages.iter().enumerate() {
            if !matches!(message.role, MessageRole::System | MessageRole::Developer) {
                break;
            }
            outline.protected.indices.insert(index);
            leading_end = Some((index, message.entry_id));
        }
        if let (Some(first), Some((index, end_entry))) = (messages.first(), leading_end) {
            outline.protected.push_span(first.entry_id, end_entry);
            outline.mark_cache_position(index);
        }
        outline
    }

    /// Protect the entries that each of the `attachments` covers.
    pub fn protect_attachments<'b>(
        &mut self,
        attachments: impl IntoIterator<Item = &'b ReplayAttachment>,
    ) {
        for attachment in attachments {
            self.protected
                .add(&attachment.covered_entries, &self.index_by_entry);
        }
    }

    /// Protect each assistant message that has signed reasoning.
    pub fn protect_signed_reasoning(&mut self) {
        for (index, message) in self.messages.iter().enumerate() {
            if message.role == MessageRole::Assistant && has_signed_reasoning(message) {
                self.protected.indices.insert(index);
                self.protected.push_span(message.entry_id, message.entry_id);
            }
        }
    }

    /// Mark the message at `index` as a cacheable position and a warm prefix boundary.
    pub fn mark_cache_position(&mut self, index: usize) {
        self.cache_positions
            .insert(u32::try_from(index).unwrap_or(u32::MAX));
    }

    /// Mark the end of each tool exchange and each assistant message without host tool calls.
    pub fn mark_exchange_ends(&mut self) {
        let mut ends: Vec<usize> = self
            .exchanges
            .groups
            .iter()
            .filter_map(|group| self.index_by_entry.get(group.last()?).copied())
            .collect();
        ends.extend(
            self.messages
                .iter()
                .enumerate()
                .filter(|(_, message)| {
                    message.role == MessageRole::Assistant
                        && !self
                            .exchanges
                            .group_by_entry
                            .contains_key(&message.entry_id)
                })
                .map(|(index, _)| index),
        );
        for index in ends {
            self.mark_cache_position(index);
        }
    }

    /// Mark the end of the input that a continuation acknowledged, if it is a prefix of the
    /// messages.
    pub fn mark_acknowledged_prefix(&mut self, acknowledged_input: &[u64]) {
        let Some(last_index) = acknowledged_input.len().checked_sub(1) else {
            return;
        };
        let is_prefix = acknowledged_input.len() <= self.messages.len()
            && self
                .messages
                .iter()
                .zip(acknowledged_input)
                .all(|(message, entry_id)| message.entry_id == *entry_id);
        if is_prefix {
            self.mark_cache_position(last_index);
        }
    }

    /// Protect the last message with its tool exchange, and return the constraints.
    pub fn into_constraints(
        mut self,
        native_replay_requirements: &[&str],
        estimated_input_cost: u64,
    ) -> ProjectionConstraints {
        self.protect_active_exchange();
        let permitted_rewrite_regions = self.rewrite_regions();
        let cache_positions: Vec<u32> = self.cache_positions.into_iter().collect();

        ProjectionConstraints {
            protected_spans: self.protected.spans,
            atomic_exchange_groups: self.exchanges.groups,
            cacheable_block_positions: cache_positions.clone(),
            warm_prefix_boundaries: cache_positions,
            permitted_rewrite_regions,
            native_replay_requirements: native_replay_requirements
                .iter()
                .map(|requirement| (*requirement).to_owned())
                .collect(),
            estimated_input_cost,
        }
    }

    fn protect_active_exchange(&mut self) {
        let Some((last_index, last)) = self.messages.iter().enumerate().next_back() else {
            return;
        };
        if let Some(group) = self
            .exchanges
            .group_by_entry
            .get(&last.entry_id)
            .and_then(|group| self.exchanges.groups.get(*group))
        {
            self.protected.add(group, &self.index_by_entry);
        } else if self.protected.indices.insert(last_index) {
            self.protected.push_span(last.entry_id, last.entry_id);
        }
    }

    /// Contiguous spans of messages that are not protected.
    fn rewrite_regions(&self) -> Vec<SpanRange> {
        let mut regions = Vec::new();
        let mut open: Option<SpanRange> = None;
        for (index, message) in self.messages.iter().enumerate() {
            if self.protected.indices.contains(&index) {
                regions.extend(open.take());
            } else {
                open = Some(SpanRange {
                    start_entry: open.map_or(message.entry_id, |region| region.start_entry),
                    end_entry: message.entry_id,
                });
            }
        }
        regions.extend(open);
        regions
    }
}

/// Assistant messages with host-owned tool calls, each with the messages that hold its results.
#[derive(Debug, Default)]
struct ExchangeGroups {
    /// Entry IDs of each group.
    groups: Vec<Vec<u64>>,
    group_by_entry: HashMap<u64, usize>,
}

impl ExchangeGroups {
    fn collect(messages: &[CanonicalMessage], positional_results: bool) -> Self {
        let mut exchanges = Self::default();
        let mut group_by_logical_id: HashMap<LogicalCallId, usize> = HashMap::new();
        let mut group_by_native_id: HashMap<&str, usize> = HashMap::new();
        let mut preceding_group: Option<usize> = None;

        for message in messages {
            if message.role == MessageRole::Assistant {
                let new_group = exchanges.groups.len();
                preceding_group = None;
                for call in host_calls(message) {
                    group_by_logical_id.insert(call.logical_call_id, new_group);
                    if let Some(native_id) = &call.provider_call_id {
                        group_by_native_id.insert(native_id.as_str(), new_group);
                    }
                    preceding_group = Some(new_group);
                }
                if preceding_group.is_some() {
                    exchanges.groups.push(vec![message.entry_id]);
                    exchanges.group_by_entry.insert(message.entry_id, new_group);
                }
                continue;
            }

            let mut matched_groups: BTreeSet<usize> = BTreeSet::new();
            for block in &message.content {
                let ContentBlock::ToolResult(result) = block else {
                    continue;
                };
                let group = group_by_logical_id
                    .get(&result.logical_call_id)
                    .copied()
                    .or_else(|| match &result.provider_call_id {
                        Some(native_id) => group_by_native_id.get(native_id.as_str()).copied(),
                        None if positional_results => preceding_group,
                        None => None,
                    });
                matched_groups.extend(group);
            }
            for group in matched_groups {
                exchanges.add_entry(group, message.entry_id);
            }
            if message.role != MessageRole::Tool {
                preceding_group = None;
            }
        }
        exchanges
    }

    fn add_entry(&mut self, group: usize, entry_id: u64) {
        if let Some(entries) = self.groups.get_mut(group) {
            if !entries.contains(&entry_id) {
                entries.push(entry_id);
            }
            self.group_by_entry.insert(entry_id, group);
        }
    }
}

/// Messages that must stay as they are.
#[derive(Debug, Default)]
struct ProtectedMessages {
    spans: Vec<SpanRange>,
    indices: HashSet<usize>,
}

impl ProtectedMessages {
    /// Protect `entries` and the span from the first to the last of them.
    fn add(&mut self, entries: &[u64], index_by_entry: &HashMap<u64, usize>) {
        if let (Some(&first), Some(&last)) = (entries.first(), entries.last()) {
            self.push_span(first, last);
            self.indices.extend(
                entries
                    .iter()
                    .filter_map(|entry_id| index_by_entry.get(entry_id)),
            );
        }
    }

    fn push_span(&mut self, start_entry: u64, end_entry: u64) {
        let span = SpanRange {
            start_entry,
            end_entry,
        };
        if !self.spans.contains(&span) {
            self.spans.push(span);
        }
    }
}

fn has_signed_reasoning(message: &CanonicalMessage) -> bool {
    message.content.iter().any(|block| {
        matches!(
            block,
            ContentBlock::Reasoning {
                signature: Some(signature),
                ..
            } if !signature.is_empty()
        )
    })
}

#[cfg(test)]
mod tests {
    use oms_contracts::{BlobRef, ContentDigest, ModuleId, ReplayMode};

    use super::*;
    use crate::test_plan::{compatibility_key, message, text, tool_call, tool_result};

    fn span(start_entry: u64, end_entry: u64) -> SpanRange {
        SpanRange {
            start_entry,
            end_entry,
        }
    }

    fn result(number: u64, native_id: Option<&str>) -> ContentBlock {
        ContentBlock::ToolResult(tool_result(number, native_id))
    }

    fn attachment(covered_entries: Vec<u64>) -> ReplayAttachment {
        ReplayAttachment {
            owner: ModuleId::new("oms/provider-test").unwrap(),
            format_version: semver::Version::new(1, 0, 0),
            scope: "turn".to_owned(),
            covered_entries,
            base_projection_digest: ContentDigest::sha256_of(b"base"),
            compatibility_key: compatibility_key(),
            payload_ref: BlobRef::new("blob:1").unwrap(),
            replay_mode: ReplayMode::SignedBlock,
        }
    }

    /// Two instructions, a finished tool exchange, an answer and an open tool exchange.
    fn conversation() -> Vec<CanonicalMessage> {
        vec![
            message(10, MessageRole::System, vec![text("rules")]),
            message(11, MessageRole::Developer, vec![text("more rules")]),
            message(12, MessageRole::User, vec![text("question")]),
            message(
                13,
                MessageRole::Assistant,
                vec![tool_call(1, Some("call_1")), tool_call(2, None)],
            ),
            message(14, MessageRole::Tool, vec![result(9, Some("call_1"))]),
            message(15, MessageRole::Tool, vec![result(2, None)]),
            message(16, MessageRole::Assistant, vec![text("answer")]),
            message(17, MessageRole::User, vec![text("next question")]),
            message(
                18,
                MessageRole::Assistant,
                vec![tool_call(3, Some("call_3"))],
            ),
            message(19, MessageRole::Tool, vec![result(3, Some("call_3"))]),
        ]
    }

    #[test]
    fn exchanges_stay_together_and_the_active_one_is_protected() {
        let messages = conversation();
        let mut outline = ProjectionOutline::new(&messages);
        outline.mark_exchange_ends();
        assert_eq!(
            outline.into_constraints(&["keep_pairs"], 7),
            ProjectionConstraints {
                protected_spans: vec![span(10, 11), span(18, 19)],
                atomic_exchange_groups: vec![vec![13, 14, 15], vec![18, 19]],
                cacheable_block_positions: vec![1, 5, 6, 9],
                warm_prefix_boundaries: vec![1, 5, 6, 9],
                permitted_rewrite_regions: vec![span(12, 17)],
                native_replay_requirements: vec!["keep_pairs".to_owned()],
                estimated_input_cost: 7,
            }
        );
    }

    #[test]
    fn attachments_and_signed_reasoning_split_the_rewrite_regions() {
        let mut messages = conversation();
        messages.truncate(8);
        for (index, signature) in [(3, ""), (6, "sig")] {
            messages[index].content.push(ContentBlock::Reasoning {
                text: String::new(),
                signature: Some(signature.to_owned()),
            });
        }
        let attachments = [attachment(vec![13, 14]), attachment(vec![13, 14])];

        let mut outline = ProjectionOutline::new(&messages);
        outline.protect_attachments(&attachments);
        outline.protect_signed_reasoning();
        let constraints = outline.into_constraints(&[], 0);
        assert_eq!(
            constraints.protected_spans,
            [span(10, 11), span(13, 14), span(16, 16), span(17, 17)]
        );
        assert_eq!(
            constraints.permitted_rewrite_regions,
            [span(12, 12), span(15, 15)]
        );
        assert_eq!(constraints.cacheable_block_positions, [1]);
    }

    #[test]
    fn positional_results_belong_to_the_turn_before_them() {
        let messages = [
            message(1, MessageRole::Assistant, vec![tool_call(1, None)]),
            message(2, MessageRole::Tool, vec![result(8, None)]),
            message(3, MessageRole::Tool, vec![result(8, Some("other"))]),
            message(4, MessageRole::User, vec![text("stop")]),
            message(5, MessageRole::Tool, vec![result(8, None)]),
        ];
        let groups = |outline: ProjectionOutline<'_>| {
            outline.into_constraints(&[], 0).atomic_exchange_groups
        };
        assert_eq!(
            groups(ProjectionOutline::with_positional_results(&messages)),
            [vec![1, 2]]
        );
        assert_eq!(groups(ProjectionOutline::new(&messages)), [vec![1]]);
    }

    #[test]
    fn only_an_acknowledged_prefix_is_a_cache_position() {
        let messages = conversation();
        for (acknowledged, positions) in [
            (vec![10, 11, 12], vec![1, 2]),
            (vec![10, 12], vec![1]),
            (vec![], vec![1]),
            ((10..=20).collect(), vec![1]),
        ] {
            let mut outline = ProjectionOutline::new(&messages);
            outline.mark_acknowledged_prefix(&acknowledged);
            let constraints = outline.into_constraints(&[], 0);
            assert_eq!(constraints.warm_prefix_boundaries, positions);
        }
    }

    #[test]
    fn an_empty_plan_has_no_constraints() {
        assert_eq!(
            ProjectionOutline::new(&[]).into_constraints(&[], 0),
            ProjectionConstraints::default()
        );
    }
}
