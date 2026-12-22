//! Token usage of Chat Completions responses.

use oms_contracts::TokenUsage;
use serde_json::Value;

/// Read the `usage` object of a Chat Completions response or stream chunk.
///
/// The field names of the Responses API are accepted too. The result is `None` when the object
/// has no token count.
pub fn parse_chat_token_usage(usage: &Value) -> Option<TokenUsage> {
    if !usage.is_object() {
        return None;
    }
    let prompt_tokens = usage
        .get("prompt_tokens")
        .or_else(|| usage.get("input_tokens"))
        .and_then(Value::as_u64);
    let completion_tokens = usage
        .get("completion_tokens")
        .or_else(|| usage.get("output_tokens"))
        .and_then(Value::as_u64);
    let total_tokens = usage.get("total_tokens").and_then(Value::as_u64);

    if prompt_tokens.is_none() && completion_tokens.is_none() && total_tokens.is_none() {
        return None;
    }

    let input_tokens = prompt_tokens.unwrap_or(0);
    let output_tokens =
        completion_tokens.unwrap_or_else(|| total_tokens.unwrap_or(0).saturating_sub(input_tokens));
    let cached_input_tokens = usage
        .pointer("/prompt_tokens_details/cached_tokens")
        .or_else(|| usage.pointer("/input_tokens_details/cached_tokens"))
        .or_else(|| usage.get("cached_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let reasoning_tokens = usage
        .pointer("/completion_tokens_details/reasoning_tokens")
        .or_else(|| usage.pointer("/output_tokens_details/reasoning_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    Some(TokenUsage {
        input_tokens,
        output_tokens,
        cached_input_tokens,
        reasoning_tokens,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn both_naming_schemes_and_a_bare_total_are_read() {
        let expected = Some(TokenUsage {
            input_tokens: 100,
            output_tokens: 20,
            cached_input_tokens: 64,
            reasoning_tokens: 8,
        });
        for usage in [
            json!({
                "prompt_tokens": 100,
                "completion_tokens": 20,
                "prompt_tokens_details": {"cached_tokens": 64},
                "completion_tokens_details": {"reasoning_tokens": 8},
            }),
            json!({
                "input_tokens": 100,
                "output_tokens": 20,
                "input_tokens_details": {"cached_tokens": 64},
                "output_tokens_details": {"reasoning_tokens": 8},
            }),
            json!({
                "prompt_tokens": 100,
                "total_tokens": 120,
                "cached_tokens": 64,
                "completion_tokens_details": {"reasoning_tokens": 8},
            }),
        ] {
            assert_eq!(parse_chat_token_usage(&usage), expected, "{usage}");
        }
    }

    #[test]
    fn usage_without_counts_is_ignored() {
        for usage in [json!(null), json!({}), json!({"cost": 0.1})] {
            assert_eq!(parse_chat_token_usage(&usage), None);
        }
    }
}
