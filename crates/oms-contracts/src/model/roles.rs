//! Logical OMS model roles and context compaction modes
//! (RFC-0001 §4.4 Slot 1, Wave 0 additive contracts).

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{error::ContractError, wit::MAX_MODEL_ROLE_SLUG_LEN};

/// Validated, bounded lowercase ASCII slug for a custom [`ModelRole`].
///
/// Accepts `1..=64` bytes matching `[a-z0-9][a-z0-9_-]*` and rejects reserved built-in
/// [`ModelRole`] names fail-closed so [`ModelRole::Custom`] can never shadow a built-in variant
/// (`CS-83`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ModelRoleSlug(String);

impl ModelRoleSlug {
    /// Validate and construct a bounded custom model role slug.
    ///
    /// Rejects built-in [`ModelRole`] names fail-closed so built-in roles always use their
    /// dedicated enum variant.
    pub fn new(raw: impl Into<String>) -> Result<Self, ContractError> {
        let slug = raw.into();
        if slug.is_empty() {
            return Err(ContractError::InvalidIdentifier {
                field: "model_role",
                reason: "must not be empty".to_owned(),
            });
        }
        if slug.len() > MAX_MODEL_ROLE_SLUG_LEN {
            return Err(ContractError::InvalidIdentifier {
                field: "model_role",
                reason: format!(
                    "length {} exceeds max {MAX_MODEL_ROLE_SLUG_LEN}",
                    slug.len()
                ),
            });
        }
        let Some(first) = slug.bytes().next() else {
            return Err(ContractError::InvalidIdentifier {
                field: "model_role",
                reason: "must not be empty".to_owned(),
            });
        };
        if !matches!(first, b'a'..=b'z' | b'0'..=b'9') {
            return Err(ContractError::InvalidIdentifier {
                field: "model_role",
                reason: "must start with a lowercase ASCII letter or digit".to_owned(),
            });
        }
        if !slug
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        {
            return Err(ContractError::InvalidIdentifier {
                field: "model_role",
                reason: "must contain only lowercase ASCII letters, digits, `-`, or `_`".to_owned(),
            });
        }
        if ModelRole::from_builtin_name(&slug).is_some() {
            return Err(ContractError::InvalidIdentifier {
                field: "model_role",
                reason: format!("`{slug}` is a reserved built-in model role"),
            });
        }
        Ok(Self(slug))
    }

    /// Borrow the validated slug text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ModelRoleSlug {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for ModelRoleSlug {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for ModelRoleSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Logical OMS model role selecting which configured model handles a task.
///
/// Covers all 15 built-in roles plus [`Self::Custom`] for bounded user-defined slugs
/// (16 variants total). Serializes as a flat lowercase role string so built-in and
/// custom roles share a single canonical wire/config representation.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModelRole {
    /// Primary conversational and coding model role.
    #[default]
    Default,
    /// Fast, lightweight model for cheap helper tasks.
    Smol,
    /// Deeper-reasoning model for complex analysis.
    Slow,
    /// Vision-capable model for image inspection tasks.
    Vision,
    /// Architectural and planning model role.
    Plan,
    /// Commit-message generation role.
    Commit,
    /// Ultra-compact model for classification or short transforms.
    Tiny,
    /// Memory extraction and recall summarization role.
    Memory,
    /// Subagent / delegated task execution role.
    Task,
    /// Advisory / second-opinion review role.
    Advisor,
    /// Background job widget rendering / summarization role.
    Widget,
    /// Evaluation / quality judgment role.
    Judge,
    /// Transcript and handoff summarization role.
    Summary,
    /// Session title generation role.
    Title,
    /// Inline input autocomplete role.
    Autocomplete,
    /// User-defined role identified by a validated bounded slug.
    Custom(ModelRoleSlug),
}

impl ModelRole {
    /// All 15 built-in OMS model roles in canonical order.
    pub const BUILTIN_ROLES: &[Self] = &[
        Self::Default,
        Self::Smol,
        Self::Slow,
        Self::Vision,
        Self::Plan,
        Self::Commit,
        Self::Tiny,
        Self::Memory,
        Self::Task,
        Self::Advisor,
        Self::Widget,
        Self::Judge,
        Self::Summary,
        Self::Title,
        Self::Autocomplete,
    ];

    fn from_builtin_name(raw: &str) -> Option<Self> {
        match raw {
            "default" => Some(Self::Default),
            "smol" => Some(Self::Smol),
            "slow" => Some(Self::Slow),
            "vision" => Some(Self::Vision),
            "plan" => Some(Self::Plan),
            "commit" => Some(Self::Commit),
            "tiny" => Some(Self::Tiny),
            "memory" => Some(Self::Memory),
            "task" => Some(Self::Task),
            "advisor" => Some(Self::Advisor),
            "widget" => Some(Self::Widget),
            "judge" => Some(Self::Judge),
            "summary" => Some(Self::Summary),
            "title" => Some(Self::Title),
            "autocomplete" => Some(Self::Autocomplete),
            _ => None,
        }
    }

    /// Parse a canonical role string into a [`ModelRole`].
    ///
    /// Built-in names always map to their dedicated enum variant; any other valid
    /// [`ModelRoleSlug`] maps to [`Self::Custom`]. Invalid strings fail closed.
    pub fn parse(raw: &str) -> Result<Self, ContractError> {
        if let Some(builtin) = Self::from_builtin_name(raw) {
            return Ok(builtin);
        }
        ModelRoleSlug::new(raw).map(Self::Custom)
    }

    /// Borrow the canonical lowercase role identifier.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Default => "default",
            Self::Smol => "smol",
            Self::Slow => "slow",
            Self::Vision => "vision",
            Self::Plan => "plan",
            Self::Commit => "commit",
            Self::Tiny => "tiny",
            Self::Memory => "memory",
            Self::Task => "task",
            Self::Advisor => "advisor",
            Self::Widget => "widget",
            Self::Judge => "judge",
            Self::Summary => "summary",
            Self::Title => "title",
            Self::Autocomplete => "autocomplete",
            Self::Custom(slug) => slug.as_str(),
        }
    }

    /// Returns `true` when this role is a user-defined [`Self::Custom`] slug.
    pub const fn is_custom(&self) -> bool {
        matches!(self, Self::Custom(_))
    }
}

impl fmt::Display for ModelRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ModelRole {
    type Err = ContractError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl Serialize for ModelRole {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ModelRole {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Strategy governing how long session transcripts are compacted.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CompactionMode {
    /// Summarize older history while preserving recent exchanges in place.
    #[default]
    Soft,
    /// Model-assisted handoff generating a focused brief for a fresh continuation context.
    Handoff,
    /// Deterministic local handoff without invoking a remote summarization model.
    LocalHandoff,
    /// Surgical transcript shake trimming non-protected spans under provider constraints.
    Shake,
}

impl CompactionMode {
    /// Canonical snake-case wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Soft => "soft",
            Self::Handoff => "handoff",
            Self::LocalHandoff => "local_handoff",
            Self::Shake => "shake",
        }
    }
}

impl fmt::Display for CompactionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CompactionMode {
    type Err = ContractError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "soft" => Ok(Self::Soft),
            "handoff" => Ok(Self::Handoff),
            "local_handoff" => Ok(Self::LocalHandoff),
            "shake" => Ok(Self::Shake),
            _ => Err(ContractError::InvalidParameter {
                field: "compaction_mode",
                reason: format!("unknown compaction mode `{raw}`"),
            }),
        }
    }
}

/// Extended context compaction strategy adding provider-native remote compaction alongside
/// all local [`CompactionMode`] strategies.
///
/// Purely additive relative to [`CompactionMode`] so existing exhaustive matches on
/// [`CompactionMode`] remain 100% source- and wire-compatible.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CompactionStrategy {
    /// Summarize older history while preserving recent exchanges in place.
    #[default]
    Soft,
    /// Model-assisted handoff generating a focused brief for a fresh continuation context.
    Handoff,
    /// Deterministic local handoff without invoking a remote summarization model.
    LocalHandoff,
    /// Surgical transcript shake trimming non-protected spans under provider constraints.
    Shake,
    /// Delegate compaction to a provider-native remote compaction endpoint.
    Remote,
}

impl CompactionStrategy {
    /// All [`CompactionStrategy`] variants in canonical order.
    pub const ALL: &[Self] = &[
        Self::Soft,
        Self::Handoff,
        Self::LocalHandoff,
        Self::Shake,
        Self::Remote,
    ];

    /// Canonical snake-case wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Soft => "soft",
            Self::Handoff => "handoff",
            Self::LocalHandoff => "local_handoff",
            Self::Shake => "shake",
            Self::Remote => "remote",
        }
    }

    /// Returns `true` when this strategy delegates compaction remotely to the provider.
    pub const fn is_remote(self) -> bool {
        matches!(self, Self::Remote)
    }
}

impl fmt::Display for CompactionStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CompactionStrategy {
    type Err = ContractError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "soft" => Ok(Self::Soft),
            "handoff" => Ok(Self::Handoff),
            "local_handoff" => Ok(Self::LocalHandoff),
            "shake" => Ok(Self::Shake),
            "remote" => Ok(Self::Remote),
            _ => Err(ContractError::InvalidParameter {
                field: "compaction_strategy",
                reason: format!("unknown compaction strategy `{raw}`"),
            }),
        }
    }
}

impl From<CompactionMode> for CompactionStrategy {
    fn from(mode: CompactionMode) -> Self {
        match mode {
            CompactionMode::Soft => Self::Soft,
            CompactionMode::Handoff => Self::Handoff,
            CompactionMode::LocalHandoff => Self::LocalHandoff,
            CompactionMode::Shake => Self::Shake,
        }
    }
}

impl TryFrom<CompactionStrategy> for CompactionMode {
    type Error = ContractError;

    fn try_from(strategy: CompactionStrategy) -> Result<Self, Self::Error> {
        match strategy {
            CompactionStrategy::Soft => Ok(Self::Soft),
            CompactionStrategy::Handoff => Ok(Self::Handoff),
            CompactionStrategy::LocalHandoff => Ok(Self::LocalHandoff),
            CompactionStrategy::Shake => Ok(Self::Shake),
            CompactionStrategy::Remote => Err(ContractError::InvalidParameter {
                field: "compaction_mode",
                reason: "`remote` compaction strategy has no local CompactionMode equivalent"
                    .to_owned(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_role_covers_all_builtin_variants_and_validates_custom_slugs() {
        assert_eq!(ModelRole::BUILTIN_ROLES.len(), 15);
        for role in ModelRole::BUILTIN_ROLES {
            assert!(!role.is_custom());
            let parsed = ModelRole::parse(role.as_str()).unwrap();
            assert_eq!(&parsed, role);
            let json = serde_json::to_string(role).unwrap();
            let decoded: ModelRole = serde_json::from_str(&json).unwrap();
            assert_eq!(&decoded, role);
        }

        let custom = ModelRole::parse("code_review-2").unwrap();
        assert!(custom.is_custom());
        assert_eq!(custom.as_str(), "code_review-2");
        let custom_json = serde_json::to_string(&custom).unwrap();
        assert_eq!(custom_json, "\"code_review-2\"");
        assert_eq!(
            serde_json::from_str::<ModelRole>(&custom_json).unwrap(),
            custom
        );

        for invalid in [
            "",
            "-leading-dash",
            "_leading_underscore",
            "UpperCase",
            "has space",
            "has/slash",
            "@smol",
            "nul\0byte",
            &"a".repeat(MAX_MODEL_ROLE_SLUG_LEN + 1),
        ] {
            assert!(
                ModelRole::parse(invalid).is_err(),
                "expected invalid role slug to fail: {invalid:?}"
            );
            assert!(
                serde_json::from_str::<ModelRole>(&serde_json::to_string(invalid).unwrap())
                    .is_err(),
                "expected invalid JSON role slug to fail: {invalid:?}"
            );
        }
    }

    #[test]
    fn compaction_mode_roundtrips_all_variants() {
        for (mode, wire) in [
            (CompactionMode::Soft, "soft"),
            (CompactionMode::Handoff, "handoff"),
            (CompactionMode::LocalHandoff, "local_handoff"),
            (CompactionMode::Shake, "shake"),
        ] {
            assert_eq!(mode.as_str(), wire);
            assert_eq!(mode.to_string(), wire);
            assert_eq!(CompactionMode::from_str(wire), Ok(mode));
            let json = serde_json::to_string(&mode).unwrap();
            assert_eq!(json, format!("\"{wire}\""));
            assert_eq!(serde_json::from_str::<CompactionMode>(&json).unwrap(), mode);
        }
        assert!(CompactionMode::from_str("hard").is_err());
    }

    #[test]
    fn compaction_strategy_roundtrips_and_converts_with_compaction_mode() {
        assert_eq!(CompactionStrategy::ALL.len(), 5);
        for (strategy, wire, remote) in [
            (CompactionStrategy::Soft, "soft", false),
            (CompactionStrategy::Handoff, "handoff", false),
            (CompactionStrategy::LocalHandoff, "local_handoff", false),
            (CompactionStrategy::Shake, "shake", false),
            (CompactionStrategy::Remote, "remote", true),
        ] {
            assert_eq!(strategy.as_str(), wire);
            assert_eq!(strategy.to_string(), wire);
            assert_eq!(strategy.is_remote(), remote);
            assert_eq!(CompactionStrategy::from_str(wire), Ok(strategy));
            let json = serde_json::to_string(&strategy).unwrap();
            assert_eq!(json, format!("\"{wire}\""));
            assert_eq!(
                serde_json::from_str::<CompactionStrategy>(&json).unwrap(),
                strategy
            );
        }
        assert!(CompactionStrategy::from_str("unknown").is_err());

        for mode in [
            CompactionMode::Soft,
            CompactionMode::Handoff,
            CompactionMode::LocalHandoff,
            CompactionMode::Shake,
        ] {
            let strategy = CompactionStrategy::from(mode);
            assert_eq!(CompactionMode::try_from(strategy), Ok(mode));
        }
        assert!(CompactionMode::try_from(CompactionStrategy::Remote).is_err());
    }

    #[test]
    fn model_role_slug_rejects_all_builtin_role_names_on_construction_and_deserialization() {
        for role in ModelRole::BUILTIN_ROLES {
            assert!(
                ModelRoleSlug::new(role.as_str()).is_err(),
                "expected ModelRoleSlug::new to reject built-in role `{}`",
                role.as_str()
            );
            let encoded = serde_json::to_string(role.as_str()).unwrap();
            assert!(
                serde_json::from_str::<ModelRoleSlug>(&encoded).is_err(),
                "expected ModelRoleSlug deserialization to reject built-in role `{}`",
                role.as_str()
            );
        }
    }
}
