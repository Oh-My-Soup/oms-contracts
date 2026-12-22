//! Digest of the part of a request that a continuation or replay attachment builds on
//! (RFC-0001 §4.4 Slot 1).

use std::collections::HashMap;

use oms_contracts::{
    CanonicalMessage, ContentDigest, InjectionReceipt, PromptRegion, ProviderRequestPlan,
    ReplayCompatibilityKey,
};
use serde_json::{Map, Value, json};

use crate::contributions::compare_receipts;

/// Digest over the `covered_entries` of `plan`, its tools, its prefix contributions, the
/// `compatibility_key` and the provider `settings` that change the request.
///
/// `settings` holds one JSON member per setting, such as `("model", json!(model))`. The digests
/// are stored, so the names and values must not change.
pub fn compute_projection_digest(
    plan: &ProviderRequestPlan,
    covered_entries: &[u64],
    compatibility_key: &ReplayCompatibilityKey,
    settings: impl IntoIterator<Item = (&'static str, Value)>,
) -> ContentDigest {
    let messages_by_id: HashMap<u64, &CanonicalMessage> = plan
        .messages
        .iter()
        .map(|message| (message.entry_id, message))
        .collect();
    let covered_messages: Vec<Value> = covered_entries
        .iter()
        .filter_map(|entry_id| messages_by_id.get(entry_id))
        .map(|message| {
            let receipts: Vec<Value> = message
                .injection_receipts
                .iter()
                .map(receipt_immutable_fingerprint)
                .collect();
            json!({
                "entry_id": message.entry_id,
                "parent_entry_id": message.parent_entry_id,
                "role": message.role,
                "content": message.content,
                "receipts": receipts,
            })
        })
        .collect();

    let tools: Vec<Value> = plan
        .tools
        .iter()
        .map(|tool| {
            json!({
                "tool_id": tool.tool_id,
                "description": tool.description,
                "input_schema_json": tool.input_schema_json,
            })
        })
        .collect();

    let mut prefix_receipts: Vec<&InjectionReceipt> = plan
        .rendered_contributions
        .iter()
        .filter(|receipt| {
            matches!(
                receipt.placement,
                PromptRegion::SystemInstructions
                    | PromptRegion::ToolDefs
                    | PromptRegion::SessionStartMemory
                    | PromptRegion::CompactionEpoch
            )
        })
        .collect();
    prefix_receipts.sort_by(|left, right| compare_receipts(left, right));
    let prefix_contributions: Vec<Value> = prefix_receipts
        .into_iter()
        .map(receipt_immutable_fingerprint)
        .collect();

    let mut payload: Map<String, Value> = settings
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect();
    payload.insert("compatibility_key".to_owned(), json!(compatibility_key));
    payload.insert("tools".to_owned(), Value::Array(tools));
    payload.insert(
        "prefix_contributions".to_owned(),
        Value::Array(prefix_contributions),
    );
    payload.insert("messages".to_owned(), Value::Array(covered_messages));

    // `serde_json::to_vec` produces deterministic key ordering because `preserve_order` is disabled.
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    ContentDigest::sha256_of(&bytes)
}

/// The fields of a receipt that do not change when it is delivered.
fn receipt_immutable_fingerprint(receipt: &InjectionReceipt) -> Value {
    json!({
        "injection_id": receipt.injection_id,
        "module_digest": receipt.module_digest,
        "config_digest": receipt.config_digest,
        "renderer_version": receipt.renderer_version,
        "placement": receipt.placement,
        "ordering_key": receipt.ordering_key,
        "rendered_content_digest": receipt.rendered_content_digest,
        "visibility_scope": receipt.visibility_scope,
    })
}

#[cfg(test)]
mod tests {
    use oms_contracts::{ArtifactDigest, DeliveryState, MessageRole};

    use super::*;
    use crate::test_plan::{compatibility_key, message, plan, receipt, text, tool};

    #[test]
    fn the_digest_covers_the_canonical_json_of_the_prefix() {
        let mut first = message(1, MessageRole::User, vec![text("hello")]);
        first
            .injection_receipts
            .push(receipt("note", PromptRegion::TurnLocalRecall, "a"));
        let mut request = plan(vec![
            first,
            message(2, MessageRole::User, vec![text("new")]),
        ]);
        request.tools = vec![tool(json!({"type": "object"}))];
        request.rendered_contributions = vec![
            receipt("tail", PromptRegion::VolatileTail, "a"),
            receipt("memory", PromptRegion::SessionStartMemory, "a"),
            receipt("rules", PromptRegion::SystemInstructions, "b"),
        ];

        let fingerprint = |id: &str, placement: &str, ordering_key: &str| {
            json!({
                "injection_id": id,
                "module_digest": ArtifactDigest::sha256_of(b"module"),
                "config_digest": ContentDigest::sha256_of(b"config"),
                "renderer_version": "1.0.0",
                "placement": placement,
                "ordering_key": ordering_key,
                "rendered_content_digest": ContentDigest::sha256_of(id.as_bytes()),
                "visibility_scope": {"kind": "user_global"},
            })
        };
        let expected = json!({
            "compatibility_key": {
                "provider_impl": "oms/provider-test",
                "api_family": "test",
                "endpoint": "https://example.com",
                "account_scope": "account",
                "model_compat_class": "test-v1",
                "encoding_rev": "v1",
            },
            "model": "m",
            "instructions_override": null,
            "tools": [{
                "tool_id": "read",
                "description": "Read a file",
                "input_schema_json": {"type": "object"},
            }],
            "prefix_contributions": [
                fingerprint("rules", "system_instructions", "b"),
                fingerprint("memory", "session_start_memory", "a"),
            ],
            "messages": [{
                "entry_id": 1,
                "parent_entry_id": null,
                "role": "user",
                "content": [{"type": "text", "text": "hello"}],
                "receipts": [fingerprint("note", "turn_local_recall", "a")],
            }],
        });
        let digest = |request: &ProviderRequestPlan| {
            compute_projection_digest(
                request,
                &[1, 99],
                &compatibility_key(),
                [
                    ("model", json!("m")),
                    ("instructions_override", json!(None::<String>)),
                ],
            )
        };
        assert_eq!(
            digest(&request),
            ContentDigest::sha256_of(&serde_json::to_vec(&expected).unwrap())
        );

        let before = digest(&request);
        for delivered in &mut request.rendered_contributions {
            delivered.delivery_state = DeliveryState::Acknowledged;
            delivered.delivered_at_unix_ms = Some(5);
        }
        assert_eq!(digest(&request), before);
    }
}
