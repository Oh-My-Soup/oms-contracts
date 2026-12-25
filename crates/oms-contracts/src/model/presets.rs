//! Reasoning effort policies and named model presets (additive domain contracts).
//!
//! All types in this module are strictly additive, WIT-compatible, and validate fail-closed on
//! both construction and deserialization (`CS-34`, `CS-37`).

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::{
    error::ContractError,
    model::{CacheRetention, ServiceTier},
    wit::{MAX_MODEL_ID_LEN, MAX_MODEL_PRESET_NAME_LEN},
};

/// Explicit reasoning effort depth requested for a model turn.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ThinkingEffort {
    /// Disable extended reasoning.
    Off,
    /// Minimal reasoning token budget.
    Minimal,
    /// Fast, lightweight reasoning depth.
    Low,
    /// Balanced reasoning depth and latency.
    Medium,
    /// Thorough multi-step reasoning depth.
    #[default]
    High,
    /// Extended deep reasoning depth for complex tasks.
    Xhigh,
    /// Maximum reasoning budget supported by the model.
    Max,
}

impl ThinkingEffort {
    /// All [`ThinkingEffort`] levels ordered from lowest to highest budget.
    pub const ALL: &[Self] = &[
        Self::Off,
        Self::Minimal,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Xhigh,
        Self::Max,
    ];

    /// Canonical lowercase wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Xhigh => "xhigh",
            Self::Max => "max",
        }
    }

    /// Advance to the next effort level, wrapping from [`Self::Max`] back to [`Self::Off`].
    pub const fn cycle_next(self) -> Self {
        match self {
            Self::Off => Self::Minimal,
            Self::Minimal => Self::Low,
            Self::Low => Self::Medium,
            Self::Medium => Self::High,
            Self::High => Self::Xhigh,
            Self::Xhigh => Self::Max,
            Self::Max => Self::Off,
        }
    }
}

impl fmt::Display for ThinkingEffort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ThinkingEffort {
    type Err = ContractError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "off" => Ok(Self::Off),
            "minimal" => Ok(Self::Minimal),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "xhigh" => Ok(Self::Xhigh),
            "max" => Ok(Self::Max),
            _ => Err(ContractError::InvalidParameter {
                field: "thinking_effort",
                reason: format!("unknown thinking effort `{raw}`"),
            }),
        }
    }
}

/// Reasoning effort selection policy attached to a session, subagent, or [`ModelPreset`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(
    tag = "policy",
    content = "effort",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum EffortPolicy {
    /// Automatically choose reasoning effort from model defaults and task shape.
    #[default]
    Auto,
    /// Pin reasoning effort persistently to an explicit [`ThinkingEffort`] level.
    Persistent(ThinkingEffort),
    /// Inherit the effective effort policy from the parent session or configuration scope.
    Inherit,
}

impl EffortPolicy {
    /// Return the pinned [`ThinkingEffort`] when this policy is [`Self::Persistent`].
    pub const fn persistent_effort(self) -> Option<ThinkingEffort> {
        match self {
            Self::Persistent(effort) => Some(effort),
            Self::Auto | Self::Inherit => None,
        }
    }

    /// Returns `true` when this policy is [`Self::Auto`].
    pub const fn is_auto(self) -> bool {
        matches!(self, Self::Auto)
    }

    /// Returns `true` when this policy is [`Self::Inherit`].
    pub const fn is_inherit(self) -> bool {
        matches!(self, Self::Inherit)
    }
}

impl fmt::Display for EffortPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Persistent(effort) => write!(f, "persistent:{effort}"),
            Self::Inherit => f.write_str("inherit"),
        }
    }
}

/// Validated bounded name for a [`ModelPreset`].
///
/// Accepts `1..=MAX_MODEL_PRESET_NAME_LEN` ASCII bytes starting with an ASCII letter or digit and
/// containing only ASCII letters, digits, `-`, or `_`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ModelPresetName(String);

impl ModelPresetName {
    /// Validate and construct a bounded [`ModelPresetName`].
    pub fn new(raw: impl Into<String>) -> Result<Self, ContractError> {
        let name = raw.into();
        if name.is_empty() {
            return Err(ContractError::InvalidIdentifier {
                field: "model_preset.name",
                reason: "must not be empty".to_owned(),
            });
        }
        if name.len() > MAX_MODEL_PRESET_NAME_LEN {
            return Err(ContractError::InvalidIdentifier {
                field: "model_preset.name",
                reason: format!(
                    "length {} exceeds max {MAX_MODEL_PRESET_NAME_LEN}",
                    name.len()
                ),
            });
        }
        let Some(first) = name.bytes().next() else {
            return Err(ContractError::InvalidIdentifier {
                field: "model_preset.name",
                reason: "must not be empty".to_owned(),
            });
        };
        if !first.is_ascii_alphanumeric() {
            return Err(ContractError::InvalidIdentifier {
                field: "model_preset.name",
                reason: "must start with an ASCII letter or digit".to_owned(),
            });
        }
        if !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(ContractError::InvalidIdentifier {
                field: "model_preset.name",
                reason: "must contain only ASCII letters, digits, `-`, or `_`".to_owned(),
            });
        }
        Ok(Self(name))
    }

    /// Borrow the validated preset name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ModelPresetName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for ModelPresetName {
    type Err = ContractError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::new(raw)
    }
}

impl<'de> Deserialize<'de> for ModelPresetName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(de::Error::custom)
    }
}

impl fmt::Display for ModelPresetName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Named model configuration preset bundling model selector, reasoning effort policy,
/// serving priority tier, and prompt-cache retention hint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelPreset {
    /// Typed bounded preset identifier.
    pub name: ModelPresetName,
    /// Target model identifier or selector (e.g. `"gpt-5.4"` or `"anthropic/claude-sonnet-4-5"`).
    pub model: String,
    /// Reasoning effort policy applied when this preset is active.
    #[serde(default)]
    pub effort: EffortPolicy,
    /// Serving latency and priority tier hint.
    #[serde(default)]
    pub service_tier: ServiceTier,
    /// Prompt-cache retention hint.
    #[serde(default)]
    pub cache_retention: CacheRetention,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawModelPreset {
    name: ModelPresetName,
    model: String,
    #[serde(default)]
    effort: EffortPolicy,
    #[serde(default)]
    service_tier: ServiceTier,
    #[serde(default)]
    cache_retention: CacheRetention,
}

impl ModelPreset {
    /// Validate and construct a [`ModelPreset`] with default effort policy, service tier, and
    /// cache retention.
    pub fn new(name: ModelPresetName, model: impl Into<String>) -> Result<Self, ContractError> {
        let preset = Self {
            name,
            model: model.into(),
            effort: EffortPolicy::default(),
            service_tier: ServiceTier::default(),
            cache_retention: CacheRetention::default(),
        };
        preset.validate()?;
        Ok(preset)
    }

    /// Set the [`EffortPolicy`] for this preset.
    pub const fn with_effort(mut self, effort: EffortPolicy) -> Self {
        self.effort = effort;
        self
    }

    /// Set the [`ServiceTier`] hint for this preset.
    pub const fn with_service_tier(mut self, service_tier: ServiceTier) -> Self {
        self.service_tier = service_tier;
        self
    }

    /// Set the [`CacheRetention`] hint for this preset.
    pub const fn with_cache_retention(mut self, cache_retention: CacheRetention) -> Self {
        self.cache_retention = cache_retention;
        self
    }

    /// Validate all fields fail-closed.
    pub fn validate(&self) -> Result<(), ContractError> {
        validate_preset_model(&self.model)
    }
}

impl<'de> Deserialize<'de> for ModelPreset {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawModelPreset::deserialize(deserializer)?;
        validate_preset_model(&raw.model).map_err(de::Error::custom)?;
        Ok(Self {
            name: raw.name,
            model: raw.model,
            effort: raw.effort,
            service_tier: raw.service_tier,
            cache_retention: raw.cache_retention,
        })
    }
}

fn validate_preset_model(model: &str) -> Result<(), ContractError> {
    if model.is_empty() {
        return Err(ContractError::InvalidParameter {
            field: "model_preset.model",
            reason: "model selector must not be empty".to_owned(),
        });
    }
    if model.len() > MAX_MODEL_ID_LEN {
        return Err(ContractError::SchemaLimitExceeded {
            field: "model_preset.model",
            max: MAX_MODEL_ID_LEN,
            actual: model.len(),
        });
    }
    if model.trim() != model {
        return Err(ContractError::InvalidParameter {
            field: "model_preset.model",
            reason: "model selector must not have leading or trailing whitespace".to_owned(),
        });
    }
    if model.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(ContractError::InvalidParameter {
            field: "model_preset.model",
            reason: "model selector must not contain NUL or ASCII control characters".to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thinking_effort_roundtrips_wire_strings_and_cycles_exhaustively() {
        assert_eq!(ThinkingEffort::ALL.len(), 7);
        for (effort, wire) in [
            (ThinkingEffort::Off, "off"),
            (ThinkingEffort::Minimal, "minimal"),
            (ThinkingEffort::Low, "low"),
            (ThinkingEffort::Medium, "medium"),
            (ThinkingEffort::High, "high"),
            (ThinkingEffort::Xhigh, "xhigh"),
            (ThinkingEffort::Max, "max"),
        ] {
            assert_eq!(effort.as_str(), wire);
            assert_eq!(effort.to_string(), wire);
            assert_eq!(ThinkingEffort::from_str(wire), Ok(effort));
            let json = serde_json::to_string(&effort).unwrap();
            assert_eq!(json, format!("\"{wire}\""));
            assert_eq!(
                serde_json::from_str::<ThinkingEffort>(&json).unwrap(),
                effort
            );
        }
        assert!(ThinkingEffort::from_str("extreme").is_err());

        let mut cursor = ThinkingEffort::Off;
        for expected in [
            ThinkingEffort::Minimal,
            ThinkingEffort::Low,
            ThinkingEffort::Medium,
            ThinkingEffort::High,
            ThinkingEffort::Xhigh,
            ThinkingEffort::Max,
            ThinkingEffort::Off,
        ] {
            cursor = cursor.cycle_next();
            assert_eq!(cursor, expected);
        }
    }

    #[test]
    fn effort_policy_roundtrips_json_and_toml() {
        for policy in [
            EffortPolicy::Auto,
            EffortPolicy::Persistent(ThinkingEffort::Low),
            EffortPolicy::Persistent(ThinkingEffort::Xhigh),
            EffortPolicy::Inherit,
        ] {
            let json = serde_json::to_string(&policy).unwrap();
            let from_json: EffortPolicy = serde_json::from_str(&json).unwrap();
            assert_eq!(from_json, policy);

            let toml_text = toml::to_string(&policy).unwrap();
            let from_toml: EffortPolicy = toml::from_str(&toml_text).unwrap();
            assert_eq!(from_toml, policy);
        }

        assert!(EffortPolicy::Auto.is_auto());
        assert!(EffortPolicy::Inherit.is_inherit());
        assert_eq!(
            EffortPolicy::Persistent(ThinkingEffort::Max).persistent_effort(),
            Some(ThinkingEffort::Max)
        );
        assert_eq!(EffortPolicy::Auto.persistent_effort(), None);
        assert_eq!(EffortPolicy::Inherit.persistent_effort(), None);
    }

    #[test]
    fn model_preset_roundtrips_with_defaults_and_rejects_invalid_inputs() {
        let preset = ModelPreset::new(ModelPresetName::new("Deep_Code-1").unwrap(), "gpt-5.4")
            .unwrap()
            .with_effort(EffortPolicy::Persistent(ThinkingEffort::High))
            .with_service_tier(ServiceTier::Fast)
            .with_cache_retention(CacheRetention::Persistent);
        assert_eq!(preset.name.as_str(), "Deep_Code-1");
        assert_eq!(preset.model, "gpt-5.4");
        assert_eq!(
            preset.effort,
            EffortPolicy::Persistent(ThinkingEffort::High)
        );
        assert_eq!(preset.service_tier, ServiceTier::Fast);
        assert_eq!(preset.cache_retention, CacheRetention::Persistent);
        assert_eq!(preset.validate(), Ok(()));

        let json = serde_json::to_string(&preset).unwrap();
        let from_json: ModelPreset = serde_json::from_str(&json).unwrap();
        assert_eq!(from_json, preset);

        let toml_text = toml::to_string(&preset).unwrap();
        let from_toml: ModelPreset = toml::from_str(&toml_text).unwrap();
        assert_eq!(from_toml, preset);

        let minimal_json = r#"{"name":"fast","model":"openai/gpt-5-mini"}"#;
        let defaulted: ModelPreset = serde_json::from_str(minimal_json).unwrap();
        assert_eq!(defaulted.effort, EffortPolicy::Auto);
        assert_eq!(defaulted.service_tier, ServiceTier::Default);
        assert_eq!(defaulted.cache_retention, CacheRetention::Default);

        for bad_name in [
            "",
            "-dash",
            "_under",
            "has space",
            "has/slash",
            "bad\0nul",
            &"a".repeat(MAX_MODEL_PRESET_NAME_LEN + 1),
        ] {
            assert!(
                ModelPresetName::new(bad_name).is_err(),
                "expected invalid preset name to fail: {bad_name:?}"
            );
        }

        let valid_name = ModelPresetName::new("ok").unwrap();
        for bad_model in ["", " leading", "trailing ", "bad\0model", "bad\nmodel"] {
            assert!(
                ModelPreset::new(valid_name.clone(), bad_model).is_err(),
                "expected invalid model selector to fail: {bad_model:?}"
            );
        }
        assert!(matches!(
            ModelPreset::new(valid_name, "m".repeat(MAX_MODEL_ID_LEN + 1)),
            Err(ContractError::SchemaLimitExceeded { .. })
        ));
    }

    #[test]
    fn model_preset_deserialization_rejects_unknown_fields() {
        let json_with_unknown = r#"{
            "name": "fast",
            "model": "gpt-5.4",
            "unexpected_option": true
        }"#;
        let json_err = serde_json::from_str::<ModelPreset>(json_with_unknown).unwrap_err();
        assert!(
            json_err.to_string().contains("unknown field"),
            "expected unknown-field JSON error, got: {json_err}"
        );

        let toml_with_unknown = concat!(
            "name = \"fast\"\n",
            "model = \"gpt-5.4\"\n",
            "unexpected_option = true\n",
        );
        let toml_err = toml::from_str::<ModelPreset>(toml_with_unknown).unwrap_err();
        assert!(
            toml_err.to_string().contains("unknown field"),
            "expected unknown-field TOML error, got: {toml_err}"
        );

        let typo_effort_json = r#"{
            "name": "fast",
            "model": "gpt-5.4",
            "effort": { "policy": "auto", "efort": "max" }
        }"#;
        let effort_err = serde_json::from_str::<ModelPreset>(typo_effort_json).unwrap_err();
        assert!(
            effort_err.to_string().contains("efort"),
            "expected error naming unknown field in nested EffortPolicy, got: {effort_err}"
        );

        let typo_effort_toml = concat!(
            "name = \"fast\"\n",
            "model = \"gpt-5.4\"\n",
            "[effort]\n",
            "policy = \"auto\"\n",
            "efort = \"max\"\n",
        );
        assert!(toml::from_str::<ModelPreset>(typo_effort_toml).is_err());
    }
}
