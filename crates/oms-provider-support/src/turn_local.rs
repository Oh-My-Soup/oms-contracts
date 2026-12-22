//! Position of turn-local contributions in the history (RFC-0001 §4.4 Slot 2).

use oms_contracts::{CanonicalMessage, ContentBlock, MessageRole};

/// Index in `messages` before which turn-local recall and the volatile tail are sent: the last
/// user message, or the end when there is none.
///
/// These contributions change with each run. After the older history, they leave its prompt cache
/// valid. A user message with tool results is skipped, because the results must directly follow
/// their calls.
pub fn turn_local_position(messages: &[CanonicalMessage]) -> usize {
    messages
        .iter()
        .rposition(|message| {
            message.role == MessageRole::User
                && !message
                    .content
                    .iter()
                    .any(|block| matches!(block, ContentBlock::ToolResult(_)))
        })
        .unwrap_or(messages.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_plan::{message, text, tool_call, tool_result};

    #[test]
    fn the_position_is_the_last_user_message_without_tool_results() {
        let messages = [
            message(1, MessageRole::User, vec![text("old")]),
            message(2, MessageRole::Assistant, vec![text("answer")]),
            message(3, MessageRole::User, vec![text("new")]),
            message(4, MessageRole::Assistant, vec![tool_call(1, None)]),
            message(
                5,
                MessageRole::User,
                vec![ContentBlock::ToolResult(tool_result(1, None))],
            ),
        ];
        assert_eq!(turn_local_position(&messages), 2);
        assert_eq!(turn_local_position(&messages[3..]), 2);
        assert_eq!(turn_local_position(&[]), 0);
    }
}
