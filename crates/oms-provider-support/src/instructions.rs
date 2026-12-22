//! Plain text for the system instructions of a request.

use oms_contracts::{CanonicalMessage, ContentBlock};

/// Join the configured instructions and the system contributions with blank lines. Blank parts
/// are left out, and the result is `None` when nothing remains.
pub fn join_instructions(
    configured: Option<&str>,
    system_contributions: &[String],
) -> Option<String> {
    let parts: Vec<&str> = configured
        .into_iter()
        .chain(system_contributions.iter().map(String::as_str))
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    (!parts.is_empty()).then(|| parts.join("\n\n"))
}

/// The non-empty text blocks of a message, one per line.
pub fn plain_text(message: &CanonicalMessage) -> String {
    let parts: Vec<&str> = message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } if !text.is_empty() => Some(text.as_str()),
            _ => None,
        })
        .collect();
    parts.join("\n")
}

#[cfg(test)]
mod tests {
    use oms_contracts::MessageRole;

    use super::*;
    use crate::test_plan::{message, text};

    #[test]
    fn blank_instructions_are_left_out() {
        let contributions = [" one ".to_owned(), " ".to_owned(), "two".to_owned()];
        assert_eq!(
            join_instructions(Some(" base\n"), &contributions).as_deref(),
            Some("base\n\none\n\ntwo")
        );
        assert_eq!(join_instructions(Some(" "), &[]), None);
        assert_eq!(join_instructions(None, &[]), None);
    }

    #[test]
    fn only_text_blocks_become_plain_text() {
        let system = message(
            1,
            MessageRole::System,
            vec![
                text(" a"),
                text(""),
                ContentBlock::Redacted {
                    reason: "secret".to_owned(),
                    digest: None,
                },
                text("b"),
            ],
        );
        assert_eq!(plain_text(&system), " a\nb");
    }
}
