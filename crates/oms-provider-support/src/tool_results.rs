//! Encoding of host tool results for APIs that identify each call by a native ID.

use std::{
    collections::{HashMap, HashSet},
    hash::BuildHasher,
};

use oms_contracts::{
    CanonicalMessage, ContentBlock, ExecutionOwner, LogicalCallId, ProviderCallId, ToolCallSpec,
    ToolOutcome, ToolOutput, ToolResultBlock,
};
use serde_json::json;

/// The host-owned tool calls of a message.
pub(crate) fn host_calls(message: &CanonicalMessage) -> impl Iterator<Item = &ToolCallSpec> {
    message.content.iter().filter_map(|block| match block {
        ContentBlock::ToolCall(spec) if spec.execution_owner == ExecutionOwner::Host => Some(spec),
        _ => None,
    })
}

/// IDs of the host-owned tool calls of an assistant message, in call order.
pub fn extract_host_call_order(
    msg: &CanonicalMessage,
) -> Vec<(LogicalCallId, Option<ProviderCallId>)> {
    host_calls(msg)
        .map(|spec| (spec.logical_call_id, spec.provider_call_id.clone()))
        .collect()
}

/// A tool result has no native call ID, neither itself nor through its call.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MissingNativeCallId<'a> {
    pub result: &'a ToolResultBlock,
}

/// Pair each tool result with its trimmed native call ID, in the order of the preceding
/// assistant turn's calls.
///
/// A result without an ID of its own gets the one that `call_id_by_logical` has for its call.
/// Results of unknown calls come last, in their original order. Of several results with the same
/// native ID only the first is kept.
pub fn order_tool_results<'a, S: BuildHasher>(
    results: &[&'a ToolResultBlock],
    call_id_by_logical: &'a HashMap<LogicalCallId, ProviderCallId, S>,
    expected_call_order: &[(LogicalCallId, Option<ProviderCallId>)],
) -> Result<Vec<(&'a str, &'a ToolResultBlock)>, MissingNativeCallId<'a>> {
    let mut resolved: Vec<(usize, &'a str, &'a ToolResultBlock)> =
        Vec::with_capacity(results.len());
    for &result in results {
        let native_id = result
            .provider_call_id
            .as_ref()
            .or_else(|| call_id_by_logical.get(&result.logical_call_id))
            .map(|id| id.as_str().trim())
            .filter(|id| !id.is_empty())
            .ok_or(MissingNativeCallId { result })?;
        let canonical_pos = expected_call_order
            .iter()
            .position(|(expected_logical, expected_native)| {
                *expected_logical == result.logical_call_id
                    || expected_native
                        .as_ref()
                        .is_some_and(|expected| expected.as_str() == native_id)
            })
            .unwrap_or(usize::MAX);
        resolved.push((canonical_pos, native_id, result));
    }
    // The sort is stable, so ties keep their original order.
    resolved.sort_by_key(|(canonical_pos, ..)| *canonical_pos);

    let mut emitted_call_ids: HashSet<&str> = HashSet::with_capacity(resolved.len());
    Ok(resolved
        .into_iter()
        .filter(|&(_, native_id, _)| emitted_call_ids.insert(native_id))
        .map(|(_, native_id, result)| (native_id, result))
        .collect())
}

/// Encode a tool outcome as the text of a tool result.
///
/// Every outcome other than a completed call becomes a JSON object with a `status`.
pub fn encode_tool_outcome(outcome: &ToolOutcome) -> String {
    match outcome {
        ToolOutcome::Completed { output } => encode_tool_output(output),
        ToolOutcome::Failed {
            error_code,
            message,
            retryable,
        } => {
            let message = non_blank_or(message, "tool execution failed");
            json!({
                "status": "failed",
                "error_code": error_code,
                "message": message,
                "retryable": retryable,
            })
            .to_string()
        }
        ToolOutcome::Denied {
            reason,
            hard_denial,
        } => {
            let reason = non_blank_or(reason, "tool execution denied");
            json!({
                "status": "denied",
                "reason": reason,
                "hard_denial": hard_denial,
            })
            .to_string()
        }
        ToolOutcome::Cancelled {
            reason,
            non_execution_proven,
        } => {
            let reason = non_blank_or(reason, "tool execution cancelled");
            json!({
                "status": "cancelled",
                "reason": reason,
                "non_execution_proven": non_execution_proven,
            })
            .to_string()
        }
        ToolOutcome::OutcomeUnknown {
            reason,
            last_observed_state,
        } => {
            let reason = non_blank_or(reason, "tool execution outcome unknown");
            json!({
                "status": "outcome_unknown",
                "reason": reason,
                "last_observed_state": last_observed_state,
            })
            .to_string()
        }
    }
}

fn encode_tool_output(output: &ToolOutput) -> String {
    let mut text_segments: Vec<String> = Vec::new();
    for block in &output.content_blocks {
        match block {
            ContentBlock::Text { text } => text_segments.push(text.clone()),
            ContentBlock::Redacted { reason, .. } => {
                text_segments.push(format!("[redacted: {reason}]"));
            }
            ContentBlock::ArtifactRef {
                blob_ref,
                media_type,
                label,
            } => {
                let display = label.as_deref().unwrap_or(blob_ref.as_str());
                text_segments.push(format!("[artifact: {display} ({media_type})]"));
            }
            ContentBlock::ImageRef {
                blob_ref,
                media_type,
            } => {
                text_segments.push(format!("[image_ref: {media_type} {blob_ref}]"));
            }
            ContentBlock::Reasoning { .. }
            | ContentBlock::ToolCall(_)
            | ContentBlock::ToolResult(_) => {}
        }
    }
    let joined = text_segments.join("\n");
    if !joined.is_empty() {
        joined
    } else if !output.details_json.is_null() {
        output.details_json.to_string()
    } else if output.is_error {
        "tool execution failed".to_owned()
    } else {
        String::new()
    }
}

fn non_blank_or<'a>(text: &'a str, fallback: &'a str) -> &'a str {
    if text.trim().is_empty() {
        fallback
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use oms_contracts::{BlobRef, EffectLifecycleState, MessageRole};

    use super::*;
    use crate::test_plan::{message, text, tool_call, tool_result};

    #[test]
    fn results_follow_the_order_of_the_calls() {
        let assistant = message(
            1,
            MessageRole::Assistant,
            vec![
                text("calling"),
                tool_call(1, Some("call_1")),
                tool_call(2, Some("call_2")),
                tool_call(3, None),
            ],
        );
        let order = extract_host_call_order(&assistant);
        let call_ids = HashMap::from([
            (
                LogicalCallId::new(1),
                ProviderCallId::new("call_1").unwrap(),
            ),
            (
                LogicalCallId::new(3),
                ProviderCallId::new(" call_3 ").unwrap(),
            ),
        ]);

        let results = [
            tool_result(8, Some("call_8")),
            tool_result(3, None),
            tool_result(9, Some("call_2")),
            tool_result(1, None),
            tool_result(1, Some("call_1")),
        ];
        let result_refs: Vec<&ToolResultBlock> = results.iter().collect();
        let ordered: Vec<(&str, u64)> = order_tool_results(&result_refs, &call_ids, &order)
            .unwrap()
            .into_iter()
            .map(|(native_id, result)| (native_id, result.logical_call_id.as_u64()))
            .collect();
        assert_eq!(
            ordered,
            [("call_1", 1), ("call_2", 9), ("call_3", 3), ("call_8", 8)]
        );

        let unknown = tool_result(7, None);
        assert_eq!(
            order_tool_results(&[&unknown], &call_ids, &order),
            Err(MissingNativeCallId { result: &unknown })
        );
    }

    #[test]
    fn completed_output_becomes_text() {
        let blob_ref = BlobRef::new("blob:1").unwrap();
        let mut output = ToolOutput::text("done");
        output.content_blocks.extend([
            ContentBlock::ArtifactRef {
                blob_ref: blob_ref.clone(),
                media_type: "text/plain".to_owned(),
                label: None,
            },
            ContentBlock::ImageRef {
                blob_ref,
                media_type: "image/png".to_owned(),
            },
            ContentBlock::Redacted {
                reason: "key".to_owned(),
                digest: None,
            },
        ]);
        assert_eq!(
            encode_tool_outcome(&ToolOutcome::Completed {
                output: output.clone()
            }),
            "done\n[artifact: blob:1 (text/plain)]\n[image_ref: image/png blob:1]\n[redacted: key]"
        );

        output.content_blocks.clear();
        output.is_error = true;
        assert_eq!(encode_tool_output(&output), "tool execution failed");
        output.details_json = json!({"code": 1});
        assert_eq!(encode_tool_output(&output), r#"{"code":1}"#);
    }

    #[test]
    fn other_outcomes_become_json_with_a_status() {
        for (outcome, expected) in [
            (
                ToolOutcome::Failed {
                    error_code: "io".to_owned(),
                    message: " ".to_owned(),
                    retryable: true,
                },
                r#"{"error_code":"io","message":"tool execution failed","retryable":true,"status":"failed"}"#,
            ),
            (
                ToolOutcome::Denied {
                    reason: "policy".to_owned(),
                    hard_denial: true,
                },
                r#"{"hard_denial":true,"reason":"policy","status":"denied"}"#,
            ),
            (
                ToolOutcome::Cancelled {
                    reason: String::new(),
                    non_execution_proven: false,
                },
                r#"{"non_execution_proven":false,"reason":"tool execution cancelled","status":"cancelled"}"#,
            ),
            (
                ToolOutcome::OutcomeUnknown {
                    reason: String::new(),
                    last_observed_state: EffectLifecycleState::Dispatched,
                },
                r#"{"last_observed_state":"dispatched","reason":"tool execution outcome unknown","status":"outcome_unknown"}"#,
            ),
        ] {
            assert_eq!(encode_tool_outcome(&outcome), expected);
        }
    }
}
