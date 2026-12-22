//! Call IDs of a request that replays history from several providers (RFC-0001 §2.1, B4).
//!
//! Some providers have no native call IDs, so their calls have none in the history. APIs that
//! need an ID on each call could not replay that history after a switch. This is the documented
//! recovery for that case. It does not apply to a batch that a provider just returned: a missing
//! ID there is malformed and stays an error.

use std::{
    collections::{HashMap, HashSet},
    hash::BuildHasher,
};

use oms_contracts::{
    CanonicalMessage, ContentBlock, ExecutionOwner, LogicalCallId, ProviderCallId,
};
use thiserror::Error;

use crate::tool_results::host_calls;

/// A native call ID in the history is equal to an ID that the request would derive.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("native call ID `{call_id}` is equal to the derived ID of {logical_call_id}")]
pub struct WireCallIdConflict {
    pub logical_call_id: LogicalCallId,
    pub call_id: ProviderCallId,
}

/// `call_id`, unless it is an `ollama-call-<n>` that earlier versions stored. Those repeat in each
/// reply, so they count as missing.
pub fn native_call_id(call_id: Option<&ProviderCallId>) -> Option<&ProviderCallId> {
    call_id.filter(|call_id| {
        call_id
            .as_str()
            .trim()
            .strip_prefix("ollama-call-")
            .is_none_or(|number| {
                number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit())
            })
    })
}

/// Native IDs of the host-owned calls in `messages`. Calls without one are left out.
///
/// Use this for a request that continues a response.
pub fn native_call_ids(messages: &[CanonicalMessage]) -> HashMap<LogicalCallId, ProviderCallId> {
    messages
        .iter()
        .flat_map(host_calls)
        .filter_map(|call| {
            let call_id = native_call_id(call.provider_call_id.as_ref())?;
            Some((call.logical_call_id, call_id.clone()))
        })
        .collect()
}

/// IDs for all host-owned calls in `messages`, for a request that sends the full history.
///
/// A call without a native ID gets `oms_call_<LogicalCallId>`. Send it with the call and its
/// result. Never store it as a [`ProviderCallId`] of the call. Look a call up here before you use
/// the ID in the history, which can be an unusable one (see [`native_call_id`]).
pub fn full_history_call_ids(
    messages: &[CanonicalMessage],
) -> Result<HashMap<LogicalCallId, ProviderCallId>, WireCallIdConflict> {
    let mut call_ids = native_call_ids(messages);
    let used_ids: HashSet<&str> = messages
        .iter()
        .flat_map(|message| &message.content)
        .filter_map(|block| match block {
            ContentBlock::ToolCall(call) => call.provider_call_id.as_ref(),
            ContentBlock::ToolResult(result) => result.provider_call_id.as_ref(),
            _ => None,
        })
        .map(|call_id| call_id.as_str().trim())
        .collect();

    for call in messages.iter().flat_map(host_calls) {
        if native_call_id(call.provider_call_id.as_ref()).is_some() {
            continue;
        }
        let logical_call_id = call.logical_call_id;
        // The derived text is always a valid ID. Without one, the encoder rejects the call.
        let Ok(call_id) = ProviderCallId::new(format!("oms_call_{}", logical_call_id.as_u64()))
        else {
            continue;
        };
        if used_ids.contains(call_id.as_str()) {
            return Err(WireCallIdConflict {
                logical_call_id,
                call_id,
            });
        }
        call_ids.entry(logical_call_id).or_insert(call_id);
    }
    Ok(call_ids)
}

/// Whether each host-owned call and each tool result in `new_messages` has a native ID, itself or
/// through its call in `native_ids`.
///
/// A request can continue a response only then. Otherwise send the full history.
pub fn has_native_call_ids<S: BuildHasher>(
    new_messages: &[CanonicalMessage],
    native_ids: &HashMap<LogicalCallId, ProviderCallId, S>,
) -> bool {
    new_messages
        .iter()
        .flat_map(|message| &message.content)
        .all(|block| match block {
            ContentBlock::ToolCall(call) => {
                call.execution_owner != ExecutionOwner::Host
                    || native_call_id(call.provider_call_id.as_ref()).is_some()
            }
            ContentBlock::ToolResult(result) => {
                native_call_id(result.provider_call_id.as_ref()).is_some()
                    || native_ids.contains_key(&result.logical_call_id)
            }
            _ => true,
        })
}

#[cfg(test)]
mod tests {
    use oms_contracts::MessageRole;

    use super::*;
    use crate::test_plan::{message, tool_call, tool_result};

    fn result(number: u64, native_id: Option<&str>) -> ContentBlock {
        ContentBlock::ToolResult(tool_result(number, native_id))
    }

    fn history(native_id: Option<&str>) -> Vec<CanonicalMessage> {
        vec![
            message(
                1,
                MessageRole::Assistant,
                vec![tool_call(7, native_id), tool_call(8, None)],
            ),
            message(
                2,
                MessageRole::Tool,
                vec![result(7, native_id), result(8, None)],
            ),
        ]
    }

    fn id(call_ids: &HashMap<LogicalCallId, ProviderCallId>, number: u64) -> Option<&str> {
        call_ids
            .get(&LogicalCallId::new(number))
            .map(ProviderCallId::as_str)
    }

    #[test]
    fn only_the_full_history_gets_derived_ids() {
        let messages = history(Some("call_a"));
        let full = full_history_call_ids(&messages).unwrap();
        assert_eq!(id(&full, 7), Some("call_a"));
        assert_eq!(id(&full, 8), Some("oms_call_8"));

        let native = native_call_ids(&messages);
        assert_eq!(id(&native, 7), Some("call_a"));
        assert_eq!(id(&native, 8), None);
    }

    #[test]
    fn stored_ollama_ids_count_as_missing() {
        let mut messages = history(Some("ollama-call-0"));
        messages.extend([
            message(
                3,
                MessageRole::Assistant,
                vec![tool_call(9, Some("ollama-call-0"))],
            ),
            message(4, MessageRole::Tool, vec![result(9, Some("ollama-call-0"))]),
        ]);
        let full = full_history_call_ids(&messages).unwrap();
        assert_eq!(id(&full, 7), Some("oms_call_7"));
        assert_eq!(id(&full, 9), Some("oms_call_9"));
        assert!(native_call_ids(&messages).is_empty());
        assert!(!has_native_call_ids(&messages[3..], &HashMap::new()));

        for other in ["ollama-call-", "ollama-call-x", "call_0"] {
            let other = ProviderCallId::new(other).unwrap();
            assert_eq!(native_call_id(Some(&other)), Some(&other));
        }
    }

    #[test]
    fn a_native_id_equal_to_a_derived_one_is_a_conflict() {
        assert_eq!(
            full_history_call_ids(&history(Some("oms_call_8"))),
            Err(WireCallIdConflict {
                logical_call_id: LogicalCallId::new(8),
                call_id: ProviderCallId::new("oms_call_8").unwrap(),
            })
        );
    }

    #[test]
    fn new_messages_need_native_ids_to_continue() {
        let messages = history(Some("call_a"));
        let native = native_call_ids(&messages);
        assert!(!has_native_call_ids(&messages[1..], &native));

        let complete = [message(3, MessageRole::Tool, vec![result(7, None)])];
        assert!(has_native_call_ids(&complete, &native));
        assert!(!has_native_call_ids(&complete, &HashMap::new()));
    }
}
