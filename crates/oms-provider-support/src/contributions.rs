//! Prompt contributions that a provider adds to a request (RFC-0001 §4.4 Slot 2).

use std::{
    cmp::Ordering,
    collections::{BTreeSet, HashSet},
    hash::BuildHasher,
};

use oms_contracts::{DeliveryState, InjectionReceipt, PromptRegion, ProviderRequestPlan};
use oms_sdk::ContributionResolver;
use thiserror::Error;

/// A contribution that the request must contain has no stored text.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("prompt contribution `{injection_id}` has no stored text, so the request was not sent")]
pub struct UnresolvedContribution {
    pub injection_id: String,
}

/// Text of the prompt contributions of one request, by where it belongs in the request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedContributions {
    pub system: Vec<String>,
    /// Text that goes before the history.
    pub prefix: Vec<String>,
    /// Turn-local recall and the volatile tail, which go to [`crate::turn_local_position`].
    pub turn_local: Vec<String>,
    /// Value of `Continuation::delivered_injection_ids` after this request.
    pub delivered_injection_ids: BTreeSet<String>,
}

/// Resolve the rendered contributions in `plan` that no message already contains.
///
/// Contributions are in the order of their region, ordering key and ID. Repeated and empty ones
/// are left out. `delivered_injection_ids` is the set from the continuation that the request
/// uses, or `None` for the full history. Those contributions are left out too, except system
/// instructions. An adopted contribution is not always in that set: a response that started from
/// the full history lacks the turn-local recall of earlier runs.
///
/// The runtime records every contribution of a request as delivered. One without text is an
/// error for that reason, except when it is adopted: then its text was erased by a deletion.
pub fn resolve_request_contributions<S: BuildHasher>(
    plan: &ProviderRequestPlan,
    embedded_injection_ids: &HashSet<&str, S>,
    resolver: Option<&dyn ContributionResolver>,
    delivered_injection_ids: Option<&BTreeSet<String>>,
) -> Result<ResolvedContributions, UnresolvedContribution> {
    let mut ordered: Vec<&InjectionReceipt> = plan
        .rendered_contributions
        .iter()
        .filter(|receipt| !embedded_injection_ids.contains(receipt.injection_id.as_str()))
        .collect();
    ordered.sort_by(|left, right| compare_receipts(left, right));

    let mut seen_keys: HashSet<(&str, &str)> = HashSet::new();
    let mut parts = ResolvedContributions {
        delivered_injection_ids: delivered_injection_ids.cloned().unwrap_or_default(),
        ..ResolvedContributions::default()
    };
    for receipt in ordered {
        let is_system = receipt.placement == PromptRegion::SystemInstructions;
        let is_delivered =
            delivered_injection_ids.is_some_and(|ids| ids.contains(&receipt.injection_id));
        let key = (
            receipt.injection_id.as_str(),
            receipt.rendered_content_digest.as_hex(),
        );
        if (is_delivered && !is_system) || !seen_keys.insert(key) {
            continue;
        }
        let Some(text) = resolver.and_then(|resolver| resolver.resolve_contribution(receipt))
        else {
            if receipt.delivery_state == DeliveryState::CanonicallyAdopted {
                continue;
            }
            return Err(UnresolvedContribution {
                injection_id: receipt.injection_id.clone(),
            });
        };
        if text.trim().is_empty() {
            continue;
        }
        if is_system {
            parts.system.push(text);
            continue;
        }
        parts
            .delivered_injection_ids
            .insert(receipt.injection_id.clone());
        match receipt.placement {
            PromptRegion::TurnLocalRecall | PromptRegion::VolatileTail => {
                parts.turn_local.push(text);
            }
            _ => parts.prefix.push(text),
        }
    }
    Ok(parts)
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
        ];
        let mut resolver = InMemoryContributionResolver::new();
        for receipt in &receipts {
            let text = match receipt.injection_id.as_str() {
                "empty" => "",
                id => id,
            };
            resolver.insert(receipt.rendered_content_ref.clone(), text);
        }
        let mut request = plan(Vec::new());
        request.rendered_contributions = receipts.to_vec();
        let embedded = HashSet::from(["embedded"]);

        let parts =
            resolve_request_contributions(&request, &embedded, Some(&resolver), None).unwrap();
        assert_eq!(parts.system, ["rules"]);
        assert_eq!(parts.prefix, ["memory-1", "memory-2"]);
        assert_eq!(parts.turn_local, ["tail"]);
    }

    #[test]
    fn a_continuation_leaves_out_only_what_its_responses_contain() {
        let mut receipts = [
            receipt("rules", PromptRegion::SystemInstructions, "a"),
            receipt("sent-memory", PromptRegion::SessionStartMemory, "a"),
            receipt("sent-recall", PromptRegion::TurnLocalRecall, "a"),
            // Adopted in an earlier run, whose recall is not in the continued responses.
            receipt("repeated-recall", PromptRegion::TurnLocalRecall, "b"),
            receipt("new-history", PromptRegion::HistoricalExchanges, "a"),
        ];
        let mut resolver = InMemoryContributionResolver::new();
        for receipt in &receipts {
            resolver.insert(
                receipt.rendered_content_ref.clone(),
                receipt.injection_id.as_str(),
            );
        }
        for receipt in receipts.iter_mut().take(4) {
            receipt.delivery_state = DeliveryState::CanonicallyAdopted;
        }
        let mut request = plan(Vec::new());
        request.rendered_contributions = receipts.to_vec();
        let resolve = |delivered: Option<&BTreeSet<String>>| {
            let embedded: HashSet<&str> = HashSet::new();
            resolve_request_contributions(&request, &embedded, Some(&resolver), delivered).unwrap()
        };

        let sent = ["sent-memory", "sent-recall", "older"]
            .map(ToOwned::to_owned)
            .into();
        let continued = resolve(Some(&sent));
        assert_eq!(continued.system, ["rules"]);
        assert_eq!(continued.prefix, ["new-history"]);
        assert_eq!(continued.turn_local, ["repeated-recall"]);
        assert!(continued.delivered_injection_ids.is_superset(&sent));
        assert_eq!(continued.delivered_injection_ids.len(), 5);

        let full = resolve(None);
        assert_eq!(full.system, ["rules"]);
        assert_eq!(full.prefix, ["sent-memory", "new-history"]);
        assert_eq!(full.turn_local, ["sent-recall", "repeated-recall"]);
        assert_eq!(
            full.delivered_injection_ids.into_iter().collect::<Vec<_>>(),
            [
                "new-history",
                "repeated-recall",
                "sent-memory",
                "sent-recall"
            ]
        );
    }

    #[test]
    fn a_contribution_without_text_is_an_error_until_it_is_adopted() {
        let resolver = InMemoryContributionResolver::new();
        let embedded: HashSet<&str> = HashSet::new();
        let mut request = plan(Vec::new());
        request.rendered_contributions = vec![receipt("lost", PromptRegion::TurnLocalRecall, "a")];
        for resolver in [Some(&resolver as &dyn ContributionResolver), None] {
            assert_eq!(
                resolve_request_contributions(&request, &embedded, resolver, None),
                Err(UnresolvedContribution {
                    injection_id: "lost".to_owned()
                })
            );
        }

        for receipt in &mut request.rendered_contributions {
            receipt.delivery_state = DeliveryState::CanonicallyAdopted;
        }
        assert_eq!(
            resolve_request_contributions(&request, &embedded, Some(&resolver), None),
            Ok(ResolvedContributions::default())
        );
    }
}
