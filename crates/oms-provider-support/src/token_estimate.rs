//! Rough input token estimate of a request plan.

use std::io;

use oms_contracts::{ContentBlock, ProviderRequestPlan};
use serde::Serialize;

/// Deterministic approximate input token cost of `plan` (~4 bytes/token).
///
/// `instructions` is the configured instruction text that the provider adds. Set
/// `count_reasoning` to `false` when the provider removes reasoning from the history.
pub fn estimate_plan_tokens(
    plan: &ProviderRequestPlan,
    instructions: Option<&str>,
    count_reasoning: bool,
) -> u64 {
    let mut total_bytes = instructions.map_or(0, text_bytes);

    for block in plan.messages.iter().flat_map(|message| &message.content) {
        let block_bytes = match block {
            ContentBlock::Text { text } => text_bytes(text),
            ContentBlock::Reasoning { text, .. } => {
                if count_reasoning {
                    text_bytes(text)
                } else {
                    0
                }
            }
            ContentBlock::ToolCall(spec) => {
                text_bytes(&spec.tool_name).saturating_add(json_bytes(&spec.arguments_json))
            }
            ContentBlock::ToolResult(result) => {
                text_bytes(&result.tool_name).saturating_add(json_bytes(&result.outcome))
            }
            ContentBlock::ImageRef { media_type, .. } => text_bytes(media_type).saturating_add(64),
            ContentBlock::ArtifactRef {
                media_type, label, ..
            } => text_bytes(media_type).saturating_add(label.as_deref().map_or(0, text_bytes)),
            ContentBlock::Redacted { reason, .. } => text_bytes(reason),
        };
        total_bytes = total_bytes.saturating_add(block_bytes);
    }

    for tool in &plan.tools {
        total_bytes = total_bytes
            .saturating_add(text_bytes(&tool.tool_id))
            .saturating_add(text_bytes(&tool.description))
            .saturating_add(json_bytes(&tool.input_schema_json));
    }

    total_bytes.saturating_add(3) / 4
}

fn text_bytes(text: &str) -> u64 {
    text.len() as u64
}

/// Length of `value` as compact JSON, or 0 when it cannot be written as JSON.
fn json_bytes(value: &impl Serialize) -> u64 {
    let mut counter = ByteCounter(0);
    match serde_json::to_writer(&mut counter, value) {
        Ok(()) => counter.0,
        Err(_) => 0,
    }
}

/// Writer that only counts.
struct ByteCounter(u64);

impl io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use oms_contracts::{BlobRef, MessageRole};
    use serde_json::json;

    use super::*;
    use crate::test_plan::{message, plan, text, tool, tool_call, tool_result};

    #[test]
    fn four_bytes_count_as_one_token() {
        let blob_ref = BlobRef::new("blob:1").unwrap();
        let result = tool_result(1, None);
        let outcome_bytes = serde_json::to_string(&result.outcome).unwrap().len() as u64;
        let mut request = plan(vec![
            message(
                1,
                MessageRole::Assistant,
                vec![
                    text("12345"),
                    ContentBlock::Reasoning {
                        text: "x".repeat(400),
                        signature: None,
                    },
                    tool_call(1, None),
                    ContentBlock::ImageRef {
                        blob_ref: blob_ref.clone(),
                        media_type: "image/png".to_owned(),
                    },
                    ContentBlock::ArtifactRef {
                        blob_ref,
                        media_type: "text/plain".to_owned(),
                        label: Some("log".to_owned()),
                    },
                    ContentBlock::Redacted {
                        reason: "secret".to_owned(),
                        digest: None,
                    },
                ],
            ),
            message(2, MessageRole::Tool, vec![ContentBlock::ToolResult(result)]),
        ]);
        request.tools = vec![tool(json!({"type": "object"}))];

        // Instructions, text, call, image, artifact and redaction, then result and tool.
        let bytes = 4 + 5 + 16 + 73 + 13 + 6 + (4 + outcome_bytes) + (4 + 11 + 17);
        assert_eq!(
            estimate_plan_tokens(&request, Some("rule"), false),
            bytes.div_ceil(4)
        );
        assert_eq!(
            estimate_plan_tokens(&request, Some("rule"), true),
            (bytes + 400).div_ceil(4)
        );
    }
}
