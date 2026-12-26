//! Durable session notes attached to a conversation branch (additive domain contracts).
//!
//! Session notes capture pinned or unpinned working state that survives context compaction and
//! session resume without altering existing transcript or header schemas.

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::{error::ContractError, ids::SessionNoteId, wit::MAX_SESSION_NOTE_BODY_BYTES};

/// A typed working note persisted alongside a session.
///
/// Validates fail-closed on construction and deserialization:
/// - `id`: valid bounded [`SessionNoteId`]
/// - `body`: non-blank UTF-8 text of at most [`MAX_SESSION_NOTE_BODY_BYTES`] bytes without NUL
///   bytes
/// - `created_at_unix_ms`: Unix epoch timestamp in milliseconds
/// - `pinned`: whether this note stays pinned across compaction/pruning sweeps
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionNote {
    /// Typed stable identifier for this note within a session.
    pub id: SessionNoteId,
    /// Human- or agent-authored note body text.
    pub body: String,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_unix_ms: u64,
    /// Whether the note is pinned for priority retention across compaction.
    #[serde(default)]
    pub pinned: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSessionNote {
    id: SessionNoteId,
    body: String,
    created_at_unix_ms: u64,
    #[serde(default)]
    pinned: bool,
}

impl SessionNote {
    /// Validate and construct a [`SessionNote`].
    pub fn new(
        id: SessionNoteId,
        body: impl Into<String>,
        created_at_unix_ms: u64,
        pinned: bool,
    ) -> Result<Self, ContractError> {
        let note = Self {
            id,
            body: body.into(),
            created_at_unix_ms,
            pinned,
        };
        note.validate()?;
        Ok(note)
    }

    /// Return a copy with an updated `pinned` flag.
    pub const fn with_pinned(mut self, pinned: bool) -> Self {
        self.pinned = pinned;
        self
    }

    /// Re-validate all note invariants fail-closed.
    pub fn validate(&self) -> Result<(), ContractError> {
        validate_note_body(&self.body)
    }
}

impl<'de> Deserialize<'de> for SessionNote {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawSessionNote::deserialize(deserializer)?;
        validate_note_body(&raw.body).map_err(de::Error::custom)?;
        Ok(Self {
            id: raw.id,
            body: raw.body,
            created_at_unix_ms: raw.created_at_unix_ms,
            pinned: raw.pinned,
        })
    }
}

fn validate_note_body(body: &str) -> Result<(), ContractError> {
    if body.trim().is_empty() {
        return Err(ContractError::InvalidParameter {
            field: "session_note.body",
            reason: "note body must not be empty or whitespace-only".to_owned(),
        });
    }
    if body.len() > MAX_SESSION_NOTE_BODY_BYTES {
        return Err(ContractError::SchemaLimitExceeded {
            field: "session_note.body",
            max: MAX_SESSION_NOTE_BODY_BYTES,
            actual: body.len(),
        });
    }
    if body.bytes().any(|byte| byte == 0) {
        return Err(ContractError::InvalidParameter {
            field: "session_note.body",
            reason: "note body must not contain NUL bytes".to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_BOUNDED_ID_LEN;

    #[test]
    fn session_note_roundtrips_json_and_defaults_pinned_to_false() {
        let note_id = SessionNoteId::new("deploy-checklist").unwrap();
        let note = SessionNote::new(
            note_id.clone(),
            "Verify migrations before release.",
            1_735_000_000_000,
            true,
        )
        .unwrap();
        assert_eq!(note.id, note_id);
        assert_eq!(note.body, "Verify migrations before release.");
        assert_eq!(note.created_at_unix_ms, 1_735_000_000_000);
        assert!(note.pinned);
        assert_eq!(note.validate(), Ok(()));

        let unpinned = note.clone().with_pinned(false);
        assert!(!unpinned.pinned);

        let encoded = serde_json::to_string(&note).unwrap();
        let decoded: SessionNote = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, note);

        let without_pinned =
            r#"{"id":"note-1","body":"Keep this context","created_at_unix_ms":42}"#;
        let defaulted: SessionNote = serde_json::from_str(without_pinned).unwrap();
        assert!(!defaulted.pinned);
        assert_eq!(defaulted.id.as_str(), "note-1");
        assert_eq!(defaulted.created_at_unix_ms, 42);
    }

    #[test]
    fn session_note_rejects_invalid_ids_and_bodies_fail_closed() {
        for bad_id in [
            "",
            " leading",
            "trailing ",
            "has\0nul",
            "has\nnewline",
            "has\x1besc",
            &"a".repeat(MAX_BOUNDED_ID_LEN + 1),
        ] {
            assert!(
                SessionNoteId::new(bad_id).is_err(),
                "expected invalid SessionNoteId to fail: {bad_id:?}"
            );
        }

        let valid_id = SessionNoteId::new("ok-note").unwrap();
        for bad_body in ["", "   \n\t  ", "bad\0body"] {
            assert!(
                SessionNote::new(valid_id.clone(), bad_body, 100, false).is_err(),
                "expected invalid note body to fail: {bad_body:?}"
            );
        }

        let oversized = "x".repeat(MAX_SESSION_NOTE_BODY_BYTES + 1);
        assert!(matches!(
            SessionNote::new(valid_id, oversized, 100, false),
            Err(ContractError::SchemaLimitExceeded { .. })
        ));

        for invalid_json in [
            r#"{"id":"","body":"hello","created_at_unix_ms":1}"#,
            r#"{"id":"ok","body":"   ","created_at_unix_ms":1}"#,
            r#"{"id":"ok","body":"bad\u0000text","created_at_unix_ms":1}"#,
            r#"{"id":"ok","body":"hello","created_at_unix_ms":1,"pined":true}"#,
            r#"{"id":"ok","body":"hello","created_at_ms":1}"#,
        ] {
            assert!(
                serde_json::from_str::<SessionNote>(invalid_json).is_err(),
                "expected deserialization error for {invalid_json}"
            );
        }
    }
}
