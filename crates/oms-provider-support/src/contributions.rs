//! Prompt contributions that a provider adds to a request (RFC-0001 §4.4 Slot 2).

use std::{cmp::Ordering, collections::HashSet, hash::BuildHasher};

use oms_contracts::{InjectionReceipt, PromptRegion, ProviderRequestPlan};
use oms_sdk::ContributionResolver;

/// Text of the rendered contributions in `plan` that no message already contains, as system
/// parts and developer parts.
///
/// Contributions are in the order of their region, ordering key and ID. Repeated and empty ones
/// are left out. With `is_continuation`, only system instructions and turn-local text are
/// returned, because the server already has the rest.
pub fn collect_contributions<S: BuildHasher>(
    plan: &ProviderRequestPlan,
    embedded_injection_ids: &HashSet<&str, S>,
    resolver: Option<&dyn ContributionResolver>,
    is_continuation: bool,
) -> (Vec<String>, Vec<String>) {
    let Some(resolver) = resolver else {
        return (Vec::new(), Vec::new());
    };

    let mut ordered: Vec<&InjectionReceipt> = plan.rendered_contributions.iter().collect();
    ordered.sort_by(|left, right| compare_receipts(left, right));

    let mut seen_keys: HashSet<(&str, &str)> = HashSet::new();
    let mut system_parts = Vec::new();
    let mut developer_parts = Vec::new();

    for receipt in ordered {
        if embedded_injection_ids.contains(receipt.injection_id.as_str()) {
            continue;
        }
        let dedup_key = (
            receipt.injection_id.as_str(),
            receipt.rendered_content_digest.as_hex(),
        );
        if !seen_keys.insert(dedup_key) {
            continue;
        }
        let parts = match receipt.placement {
            PromptRegion::SystemInstructions => &mut system_parts,
            PromptRegion::TurnLocalRecall | PromptRegion::VolatileTail => &mut developer_parts,
            // Prefix contributions are already present in the server state when continuing a
            // response; only emit them in full-history mode.
            PromptRegion::ToolDefs
            | PromptRegion::SessionStartMemory
            | PromptRegion::HistoricalExchanges
            | PromptRegion::CompactionEpoch => {
                if is_continuation {
                    continue;
                }
                &mut developer_parts
            }
        };
        if let Some(text) = resolver
            .resolve_contribution(receipt)
            .filter(|text| !text.is_empty())
        {
            parts.push(text);
        }
    }

    (system_parts, developer_parts)
}

/// Order of contributions in a request.
pub(crate) fn compare_receipts(left: &InjectionReceipt, right: &InjectionReceipt) -> Ordering {
    (
        left.placement,
        left.ordering_key.as_str(),
        left.injection_id.as_str(),
    )
        .cmp(&(
            right.placement,
            right.ordering_key.as_str(),
            right.injection_id.as_str(),
        ))
}

#[cfg(test)]
mod tests {
    use oms_sdk::InMemoryContributionResolver;

    use super::*;
    use crate::test_plan::{plan, receipt};

    #[test]
    fn contributions_are_ordered_and_split_by_region() {
        let receipts = [
            receipt("tail", PromptRegion::VolatileTail, "a"),
            receipt("memory-2", PromptRegion::SessionStartMemory, "b"),
            receipt("memory-1", PromptRegion::SessionStartMemory, "a"),
            receipt("rules", PromptRegion::SystemInstructions, "z"),
            receipt("embedded", PromptRegion::SystemInstructions, "a"),
            receipt("rules", PromptRegion::SystemInstructions, "z"),
            receipt("empty", PromptRegion::SystemInstructions, "a"),
            receipt("unknown", PromptRegion::SystemInstructions, "a"),
        ];
        let mut resolver = InMemoryContributionResolver::new();
        for receipt in &receipts {
            let text = match receipt.injection_id.as_str() {
                "unknown" => continue,
                "empty" => "",
                id => id,
            };
            resolver.insert(receipt.rendered_content_ref.clone(), text);
        }
        let mut request = plan(Vec::new());
        request.rendered_contributions = receipts.to_vec();
        let embedded = HashSet::from(["embedded"]);

        assert_eq!(
            collect_contributions(&request, &embedded, Some(&resolver), false),
            (
                vec!["rules".to_owned()],
                vec![
                    "memory-1".to_owned(),
                    "memory-2".to_owned(),
                    "tail".to_owned()
                ]
            )
        );
        assert_eq!(
            collect_contributions(&request, &embedded, Some(&resolver), true),
            (vec!["rules".to_owned()], vec!["tail".to_owned()])
        );
        assert_eq!(
            collect_contributions(&request, &embedded, None, false),
            (Vec::new(), Vec::new())
        );
    }
}
