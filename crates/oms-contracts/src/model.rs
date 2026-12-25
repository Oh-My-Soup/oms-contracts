//! Model request options, logical model roles, sampling parameters, and compaction modes
//! (RFC-0001 §4.4 Slot 1).
//!
//! All types in this module are strictly additive and WIT-compatible: bounded lists,
//! explicit tagged enums, finite validated numeric parameters, and fail-closed
//! deserialization (`CS-34`, `CS-37`).

mod presets;
mod roles;

use std::{fmt, str::FromStr};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, IgnoredAny, SeqAccess, Visitor},
};

pub use self::{
    presets::{EffortPolicy, ModelPreset, ModelPresetName, ThinkingEffort},
    roles::{CompactionMode, ModelRole, ModelRoleSlug},
};
use crate::{
    error::ContractError,
    turn::ProviderRequestPlan,
    wit::{MAX_STOP_SEQUENCE_BYTES, MAX_STOP_SEQUENCES},
};

/// Minimum valid sampling temperature (`0.0`).
pub const MIN_TEMPERATURE: f64 = 0.0;

/// Maximum valid sampling temperature (`2.0`).
pub const MAX_TEMPERATURE: f64 = 2.0;

/// Minimum valid nucleus sampling probability (`0.0`).
pub const MIN_TOP_P: f64 = 0.0;

/// Maximum valid nucleus sampling probability (`1.0`).
pub const MAX_TOP_P: f64 = 1.0;

/// Provider serving latency and priority tier hint for a model request.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ServiceTier {
    /// Provider default serving tier.
    #[default]
    Default,
    /// Low-latency / priority serving lane where supported by the provider.
    Fast,
    /// Ultra-low-latency serving lane where supported by the upstream model.
    UltraFast,
    /// Lower-priority / cost-optimized serving lane (e.g. `flex` tier).
    Slow,
}

impl ServiceTier {
    /// Canonical snake-case wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Fast => "fast",
            Self::UltraFast => "ultra_fast",
            Self::Slow => "slow",
        }
    }
}

impl fmt::Display for ServiceTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ServiceTier {
    type Err = ContractError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "default" => Ok(Self::Default),
            "fast" => Ok(Self::Fast),
            "ultra_fast" => Ok(Self::UltraFast),
            "slow" => Ok(Self::Slow),
            _ => Err(ContractError::InvalidParameter {
                field: "service_tier",
                reason: format!("unknown service tier `{raw}`"),
            }),
        }
    }
}

/// Prompt-cache retention hint forwarded to model providers that expose cache TTL controls.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CacheRetention {
    /// Use the provider's default prompt-caching behavior.
    #[default]
    Default,
    /// Short-lived / ephemeral prompt cache retention.
    Ephemeral,
    /// Extended / persistent prompt cache retention where supported.
    Persistent,
}

impl CacheRetention {
    /// Canonical snake-case wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Ephemeral => "ephemeral",
            Self::Persistent => "persistent",
        }
    }
}

impl fmt::Display for CacheRetention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CacheRetention {
    type Err = ContractError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "default" => Ok(Self::Default),
            "ephemeral" => Ok(Self::Ephemeral),
            "persistent" => Ok(Self::Persistent),
            _ => Err(ContractError::InvalidParameter {
                field: "cache_retention",
                reason: format!("unknown cache retention `{raw}`"),
            }),
        }
    }
}

/// Validated, optional decoding and sampling parameters for a model request.
///
/// Every parameter is validated fail-closed on construction and deserialization:
/// - `temperature`: finite value in `[0.0, 2.0]`
/// - `top_p`: finite value in `[0.0, 1.0]`
/// - `top_k`: strictly positive (`>= 1`)
/// - `max_output_tokens`: strictly positive (`>= 1`)
/// - `stop_sequences`: at most [`MAX_STOP_SEQUENCES`] non-empty sequences, each at most
///   [`MAX_STOP_SEQUENCE_BYTES`] bytes without NUL bytes
///
/// Unknown fields are refused on deserialization, also those of a newer version, so that a
/// requested limit is never dropped silently.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct SamplingParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    temperature: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    top_p: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    top_k: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_output_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    stop_sequences: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSamplingParams {
    #[serde(default)]
    temperature: Option<f64>,
    #[serde(default)]
    top_p: Option<f64>,
    #[serde(default)]
    top_k: Option<u32>,
    #[serde(default)]
    max_output_tokens: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_bounded_stop_sequences")]
    stop_sequences: Vec<String>,
}

struct BoundedStopSequence(String);

impl<'de> Deserialize<'de> for BoundedStopSequence {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StopSequenceVisitor;

        impl Visitor<'_> for StopSequenceVisitor {
            type Value = BoundedStopSequence;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "a non-empty UTF-8 stop sequence of at most {MAX_STOP_SEQUENCE_BYTES} bytes without NUL bytes"
                )
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                validate_stop_sequence(v).map_err(E::custom)?;
                Ok(BoundedStopSequence(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                validate_stop_sequence(&v).map_err(E::custom)?;
                Ok(BoundedStopSequence(v))
            }
        }

        deserializer.deserialize_str(StopSequenceVisitor)
    }
}

fn deserialize_bounded_stop_sequences<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct StopSequencesVisitor;

    impl<'de> Visitor<'de> for StopSequencesVisitor {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                formatter,
                "a sequence of at most {MAX_STOP_SEQUENCES} stop sequences"
            )
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let initial_cap = seq.size_hint().unwrap_or(0).min(MAX_STOP_SEQUENCES);
            let mut sequences = Vec::with_capacity(initial_cap);
            while sequences.len() < MAX_STOP_SEQUENCES {
                let Some(BoundedStopSequence(entry)) = seq.next_element()? else {
                    return Ok(sequences);
                };
                sequences.push(entry);
            }
            if seq.next_element::<IgnoredAny>()?.is_some() {
                return Err(de::Error::custom(ContractError::SchemaLimitExceeded {
                    field: "sampling.stop_sequences",
                    max: MAX_STOP_SEQUENCES,
                    actual: MAX_STOP_SEQUENCES.saturating_add(1),
                }));
            }
            Ok(sequences)
        }
    }

    deserializer.deserialize_seq(StopSequencesVisitor)
}

impl SamplingParams {
    /// Create an empty [`SamplingParams`] with all parameters unset.
    pub const fn new() -> Self {
        Self {
            temperature: None,
            top_p: None,
            top_k: None,
            max_output_tokens: None,
            stop_sequences: Vec::new(),
        }
    }

    /// Set a validated sampling temperature in `[0.0, 2.0]`.
    pub fn with_temperature(mut self, temperature: f64) -> Result<Self, ContractError> {
        self.temperature = Some(validate_temperature(temperature)?);
        Ok(self)
    }

    /// Set a validated nucleus sampling `top_p` in `[0.0, 1.0]`.
    pub fn with_top_p(mut self, top_p: f64) -> Result<Self, ContractError> {
        self.top_p = Some(validate_top_p(top_p)?);
        Ok(self)
    }

    /// Set a validated `top_k` sampling cutoff (`>= 1`).
    pub fn with_top_k(mut self, top_k: u32) -> Result<Self, ContractError> {
        self.top_k = Some(validate_positive_u32("top_k", top_k)?);
        Ok(self)
    }

    /// Set a validated `max_output_tokens` ceiling (`>= 1`).
    pub fn with_max_output_tokens(mut self, max_output_tokens: u32) -> Result<Self, ContractError> {
        self.max_output_tokens = Some(validate_positive_u32(
            "max_output_tokens",
            max_output_tokens,
        )?);
        Ok(self)
    }

    /// Set validated stop sequences (at most [`MAX_STOP_SEQUENCES`] non-empty entries).
    pub fn with_stop_sequences(
        mut self,
        stop_sequences: Vec<String>,
    ) -> Result<Self, ContractError> {
        validate_stop_sequences(&stop_sequences)?;
        self.stop_sequences = stop_sequences;
        Ok(self)
    }

    /// Configured sampling temperature, if any.
    pub const fn temperature(&self) -> Option<f64> {
        self.temperature
    }

    /// Configured nucleus sampling `top_p`, if any.
    pub const fn top_p(&self) -> Option<f64> {
        self.top_p
    }

    /// Configured `top_k` cutoff, if any.
    pub const fn top_k(&self) -> Option<u32> {
        self.top_k
    }

    /// Configured `max_output_tokens` ceiling, if any.
    pub const fn max_output_tokens(&self) -> Option<u32> {
        self.max_output_tokens
    }

    /// Configured stop sequences (empty when unset).
    pub fn stop_sequences(&self) -> &[String] {
        &self.stop_sequences
    }

    /// Returns `true` when no sampling overrides are set.
    pub const fn is_empty(&self) -> bool {
        self.temperature.is_none()
            && self.top_p.is_none()
            && self.top_k.is_none()
            && self.max_output_tokens.is_none()
            && self.stop_sequences.is_empty()
    }

    /// Re-validate all fields against contract bounds.
    pub fn validate(&self) -> Result<(), ContractError> {
        if let Some(temperature) = self.temperature {
            validate_temperature(temperature)?;
        }
        if let Some(top_p) = self.top_p {
            validate_top_p(top_p)?;
        }
        if let Some(top_k) = self.top_k {
            validate_positive_u32("top_k", top_k)?;
        }
        if let Some(max_output_tokens) = self.max_output_tokens {
            validate_positive_u32("max_output_tokens", max_output_tokens)?;
        }
        validate_stop_sequences(&self.stop_sequences)?;
        Ok(())
    }
}

impl<'de> Deserialize<'de> for SamplingParams {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawSamplingParams::deserialize(deserializer)?;
        let temperature = raw
            .temperature
            .map(validate_temperature)
            .transpose()
            .map_err(de::Error::custom)?;
        let top_p = raw
            .top_p
            .map(validate_top_p)
            .transpose()
            .map_err(de::Error::custom)?;
        let top_k = raw
            .top_k
            .map(|value| validate_positive_u32("top_k", value))
            .transpose()
            .map_err(de::Error::custom)?;
        let max_output_tokens = raw
            .max_output_tokens
            .map(|value| validate_positive_u32("max_output_tokens", value))
            .transpose()
            .map_err(de::Error::custom)?;
        validate_stop_sequences(&raw.stop_sequences).map_err(de::Error::custom)?;
        Ok(Self {
            temperature,
            top_p,
            top_k,
            max_output_tokens,
            stop_sequences: raw.stop_sequences,
        })
    }
}

fn validate_temperature(value: f64) -> Result<f64, ContractError> {
    if !value.is_finite() || !(MIN_TEMPERATURE..=MAX_TEMPERATURE).contains(&value) {
        return Err(ContractError::InvalidParameter {
            field: "temperature",
            reason: format!(
                "must be finite and within {MIN_TEMPERATURE}..={MAX_TEMPERATURE}, got {value}"
            ),
        });
    }
    Ok(if value == 0.0 { 0.0 } else { value })
}

fn validate_top_p(value: f64) -> Result<f64, ContractError> {
    if !value.is_finite() || !(MIN_TOP_P..=MAX_TOP_P).contains(&value) {
        return Err(ContractError::InvalidParameter {
            field: "top_p",
            reason: format!("must be finite and within {MIN_TOP_P}..={MAX_TOP_P}, got {value}"),
        });
    }
    Ok(if value == 0.0 { 0.0 } else { value })
}

fn validate_positive_u32(field: &'static str, value: u32) -> Result<u32, ContractError> {
    if value == 0 {
        return Err(ContractError::InvalidParameter {
            field,
            reason: "must be at least 1".to_owned(),
        });
    }
    Ok(value)
}

fn validate_stop_sequence(sequence: &str) -> Result<(), ContractError> {
    if sequence.is_empty() {
        return Err(ContractError::InvalidParameter {
            field: "stop_sequences",
            reason: "stop sequences must not be empty".to_owned(),
        });
    }
    if sequence.len() > MAX_STOP_SEQUENCE_BYTES {
        return Err(ContractError::InvalidParameter {
            field: "stop_sequences",
            reason: format!(
                "stop sequence byte length {} exceeds max {MAX_STOP_SEQUENCE_BYTES}",
                sequence.len()
            ),
        });
    }
    if sequence.bytes().any(|byte| byte == 0) {
        return Err(ContractError::InvalidParameter {
            field: "stop_sequences",
            reason: "stop sequences must not contain NUL bytes".to_owned(),
        });
    }
    Ok(())
}

fn validate_stop_sequences(sequences: &[String]) -> Result<(), ContractError> {
    if sequences.len() > MAX_STOP_SEQUENCES {
        return Err(ContractError::SchemaLimitExceeded {
            field: "sampling.stop_sequences",
            max: MAX_STOP_SEQUENCES,
            actual: sequences.len(),
        });
    }
    for sequence in sequences {
        validate_stop_sequence(sequence)?;
    }
    Ok(())
}

/// Additive, backwards-compatible options carried alongside a [`ProviderRequestPlan`].
///
/// Marked `#[non_exhaustive]` so future request knobs can be added without breaking
/// downstream callers. Construct with [`Self::new`] / [`Default::default`] and chain
/// builder methods.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ModelRequestOptions {
    /// Serving priority / latency tier hint.
    #[serde(default)]
    pub service_tier: ServiceTier,
    /// Prompt-cache retention hint.
    #[serde(default)]
    pub cache_retention: CacheRetention,
    /// Optional validated sampling and output-token parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampling: Option<SamplingParams>,
    /// Optional logical [`ModelRole`] that resolved the target model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_role: Option<ModelRole>,
}

impl ModelRequestOptions {
    /// Construct default request options (`ServiceTier::Default`, `CacheRetention::Default`,
    /// no sampling overrides, no explicit role).
    pub const fn new() -> Self {
        Self {
            service_tier: ServiceTier::Default,
            cache_retention: CacheRetention::Default,
            sampling: None,
            model_role: None,
        }
    }

    /// Set the [`ServiceTier`] hint.
    pub const fn with_service_tier(mut self, service_tier: ServiceTier) -> Self {
        self.service_tier = service_tier;
        self
    }

    /// Set the [`CacheRetention`] hint.
    pub const fn with_cache_retention(mut self, cache_retention: CacheRetention) -> Self {
        self.cache_retention = cache_retention;
        self
    }

    /// Attach validated [`SamplingParams`].
    pub fn with_sampling(mut self, sampling: SamplingParams) -> Result<Self, ContractError> {
        sampling.validate()?;
        self.sampling = Some(sampling);
        Ok(self)
    }

    /// Attach the logical [`ModelRole`] for this request.
    pub fn with_model_role(mut self, model_role: ModelRole) -> Self {
        self.model_role = Some(model_role);
        self
    }

    /// Returns `true` when all fields hold their default values (`self == Self::default()`).
    pub const fn is_default(&self) -> bool {
        matches!(self.service_tier, ServiceTier::Default)
            && matches!(self.cache_retention, CacheRetention::Default)
            && self.sampling.is_none()
            && self.model_role.is_none()
    }

    /// Validate all nested option constraints fail-closed.
    pub fn validate(&self) -> Result<(), ContractError> {
        if let Some(sampling) = &self.sampling {
            sampling.validate()?;
        }
        Ok(())
    }
}

/// Frozen [`ProviderRequestPlan`] paired with additive [`ModelRequestOptions`].
///
/// Leaves [`ProviderRequestPlan`] struct literals 100% source-compatible across downstream
/// crates while allowing providers and runtimes to pass typed request options.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderRequestEnvelope {
    /// Canonical frozen provider request plan.
    pub plan: ProviderRequestPlan,
    /// Additive request options (defaults cleanly when absent in serialized payloads).
    #[serde(default, skip_serializing_if = "ModelRequestOptions::is_default")]
    pub options: ModelRequestOptions,
}

impl ProviderRequestEnvelope {
    /// Wrap a [`ProviderRequestPlan`] with default [`ModelRequestOptions`].
    pub const fn from_plan(plan: ProviderRequestPlan) -> Self {
        Self {
            plan,
            options: ModelRequestOptions::new(),
        }
    }

    /// Wrap a [`ProviderRequestPlan`] with explicit [`ModelRequestOptions`].
    pub const fn new(plan: ProviderRequestPlan, options: ModelRequestOptions) -> Self {
        Self { plan, options }
    }

    /// Validate nested request options fail-closed.
    pub fn validate(&self) -> Result<(), ContractError> {
        self.options.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AttemptId, AuthorizationDomain, BranchId, ContentDigest, RunId, SessionId, TurnId,
    };

    #[test]
    fn service_tier_and_cache_retention_roundtrip_wire_strings() {
        for (tier, wire) in [
            (ServiceTier::Default, "default"),
            (ServiceTier::Fast, "fast"),
            (ServiceTier::UltraFast, "ultra_fast"),
            (ServiceTier::Slow, "slow"),
        ] {
            assert_eq!(tier.as_str(), wire);
            assert_eq!(tier.to_string(), wire);
            assert_eq!(ServiceTier::from_str(wire), Ok(tier));
            let json = serde_json::to_string(&tier).unwrap();
            assert_eq!(json, format!("\"{wire}\""));
            assert_eq!(serde_json::from_str::<ServiceTier>(&json).unwrap(), tier);
        }
        assert!(ServiceTier::from_str("turbo").is_err());

        for (retention, wire) in [
            (CacheRetention::Default, "default"),
            (CacheRetention::Ephemeral, "ephemeral"),
            (CacheRetention::Persistent, "persistent"),
        ] {
            assert_eq!(retention.as_str(), wire);
            assert_eq!(retention.to_string(), wire);
            assert_eq!(CacheRetention::from_str(wire), Ok(retention));
            let json = serde_json::to_string(&retention).unwrap();
            assert_eq!(json, format!("\"{wire}\""));
            assert_eq!(
                serde_json::from_str::<CacheRetention>(&json).unwrap(),
                retention
            );
        }
        assert!(CacheRetention::from_str("forever").is_err());
    }

    #[test]
    fn sampling_params_validate_bounds_and_normalize_negative_zero() {
        let params = SamplingParams::new()
            .with_temperature(-0.0)
            .unwrap()
            .with_top_p(0.95)
            .unwrap()
            .with_top_k(40)
            .unwrap()
            .with_max_output_tokens(4096)
            .unwrap()
            .with_stop_sequences(vec!["END".to_owned(), "\n\n".to_owned()])
            .unwrap();
        assert!(!params.is_empty());
        assert_eq!(params.temperature(), Some(0.0));
        assert!(params.temperature().unwrap().is_sign_positive());
        assert_eq!(params.top_p(), Some(0.95));
        assert_eq!(params.top_k(), Some(40));
        assert_eq!(params.max_output_tokens(), Some(4096));
        assert_eq!(params.stop_sequences(), &["END", "\n\n"]);
        assert_eq!(params.validate(), Ok(()));

        let encoded = serde_json::to_string(&params).unwrap();
        let decoded: SamplingParams = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, params);

        let empty_decoded: SamplingParams = serde_json::from_str("{}").unwrap();
        assert!(empty_decoded.is_empty());
    }

    #[test]
    fn sampling_params_reject_invalid_values_on_build_and_deserialize() {
        for bad_temp in [-0.1, 2.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(SamplingParams::new().with_temperature(bad_temp).is_err());
        }
        for bad_top_p in [-0.01, 1.01, f64::NAN, f64::INFINITY] {
            assert!(SamplingParams::new().with_top_p(bad_top_p).is_err());
        }
        assert!(SamplingParams::new().with_top_k(0).is_err());
        assert!(SamplingParams::new().with_max_output_tokens(0).is_err());
        assert!(
            SamplingParams::new()
                .with_stop_sequences(vec![String::new()])
                .is_err()
        );
        assert!(
            SamplingParams::new()
                .with_stop_sequences(vec!["a\0b".to_owned()])
                .is_err()
        );
        assert!(
            SamplingParams::new()
                .with_stop_sequences(vec!["x".repeat(MAX_STOP_SEQUENCE_BYTES + 1)])
                .is_err()
        );
        assert!(matches!(
            SamplingParams::new().with_stop_sequences(vec!["s".to_owned(); MAX_STOP_SEQUENCES + 1]),
            Err(ContractError::SchemaLimitExceeded { .. })
        ));

        for invalid_json in [
            r#"{"temperature": 2.5}"#,
            r#"{"temperature": -0.5}"#,
            r#"{"top_p": 1.5}"#,
            r#"{"top_k": 0}"#,
            r#"{"max_output_tokens": 0}"#,
            r#"{"stop_sequences": [""]}"#,
            r#"{"max_tokens": 100}"#,
        ] {
            assert!(
                serde_json::from_str::<SamplingParams>(invalid_json).is_err(),
                "expected deserialization error for {invalid_json}"
            );
        }
    }

    #[test]
    fn request_envelope_defaults_when_options_field_is_absent() {
        let plan = ProviderRequestPlan {
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            run_id: RunId::initial(),
            turn_id: TurnId::initial(),
            attempt_id: AttemptId::initial(),
            model: "gpt-5.4".to_owned(),
            messages: Vec::new(),
            tools: Vec::new(),
            rendered_contributions: Vec::new(),
            replay_attachments: Vec::new(),
            continuation: None,
            projection_constraints: None,
            cache_routing_key: None,
            prefix_fingerprint: None,
            authorization_domain: AuthorizationDomain::new("domain-main").unwrap(),
            plan_digest: ContentDigest::sha256_of(b"plan"),
        };

        let default_envelope = plan.clone().with_options(ModelRequestOptions::new());
        assert!(default_envelope.options.is_default());
        let serialized_default = serde_json::to_value(&default_envelope).unwrap();
        assert!(serialized_default.get("options").is_none());
        let deserialized_default: ProviderRequestEnvelope =
            serde_json::from_value(serialized_default).unwrap();
        assert_eq!(deserialized_default, default_envelope);

        let options = ModelRequestOptions::new()
            .with_service_tier(ServiceTier::Fast)
            .with_cache_retention(CacheRetention::Persistent)
            .with_model_role(ModelRole::Plan)
            .with_sampling(
                SamplingParams::new()
                    .with_temperature(0.2)
                    .unwrap()
                    .with_max_output_tokens(2048)
                    .unwrap(),
            )
            .unwrap();
        let envelope = plan.with_options(options);
        assert_eq!(envelope.validate(), Ok(()));
        let json = serde_json::to_string(&envelope).unwrap();
        let roundtripped: ProviderRequestEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtripped, envelope);
    }

    #[test]
    fn request_envelope_roundtrips_explicit_empty_sampling_params() {
        let plan = ProviderRequestPlan {
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            run_id: RunId::initial(),
            turn_id: TurnId::initial(),
            attempt_id: AttemptId::initial(),
            model: "gpt-5.4".to_owned(),
            messages: Vec::new(),
            tools: Vec::new(),
            rendered_contributions: Vec::new(),
            replay_attachments: Vec::new(),
            continuation: None,
            projection_constraints: None,
            cache_routing_key: None,
            prefix_fingerprint: None,
            authorization_domain: AuthorizationDomain::new("domain-main").unwrap(),
            plan_digest: ContentDigest::sha256_of(b"plan"),
        };

        let explicit_empty = ModelRequestOptions::new()
            .with_sampling(SamplingParams::new())
            .unwrap();
        assert!(!explicit_empty.is_default());
        assert_ne!(explicit_empty, ModelRequestOptions::default());

        let envelope = plan.with_options(explicit_empty);
        let serialized = serde_json::to_value(&envelope).unwrap();
        assert!(serialized.get("options").is_some());
        let roundtripped: ProviderRequestEnvelope = serde_json::from_value(serialized).unwrap();
        assert_eq!(roundtripped, envelope);
    }

    #[test]
    fn sampling_params_deserialization_bounds_stop_sequences_before_allocating() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        use serde::de::{
            DeserializeSeed, MapAccess,
            value::{Error as DeValueError, StrDeserializer},
        };

        struct HugeSeqAccess {
            pulled: Arc<AtomicUsize>,
            total: usize,
        }

        impl<'de> SeqAccess<'de> for HugeSeqAccess {
            type Error = DeValueError;

            fn next_element_seed<T>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error>
            where
                T: DeserializeSeed<'de>,
            {
                let pulled_index = self.pulled.fetch_add(1, Ordering::Relaxed);
                if pulled_index >= self.total {
                    return Ok(None);
                }
                seed.deserialize(StrDeserializer::<DeValueError>::new("stop"))
                    .map(Some)
            }

            fn size_hint(&self) -> Option<usize> {
                Some(self.total)
            }
        }

        struct HugeSeqDeserializer {
            pulled: Arc<AtomicUsize>,
            total: usize,
        }

        impl<'de> Deserializer<'de> for HugeSeqDeserializer {
            type Error = DeValueError;

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map struct enum identifier ignored_any
            }

            fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
            where
                V: Visitor<'de>,
            {
                visitor.visit_seq(HugeSeqAccess {
                    pulled: self.pulled,
                    total: self.total,
                })
            }
        }

        struct SingleFieldMap {
            emitted: bool,
            pulled: Arc<AtomicUsize>,
            total: usize,
        }

        impl<'de> MapAccess<'de> for SingleFieldMap {
            type Error = DeValueError;

            fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
            where
                K: DeserializeSeed<'de>,
            {
                if self.emitted {
                    return Ok(None);
                }
                self.emitted = true;
                seed.deserialize(StrDeserializer::<DeValueError>::new("stop_sequences"))
                    .map(Some)
            }

            fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
            where
                V: DeserializeSeed<'de>,
            {
                seed.deserialize(HugeSeqDeserializer {
                    pulled: Arc::clone(&self.pulled),
                    total: self.total,
                })
            }
        }

        struct MapDeserializer {
            pulled: Arc<AtomicUsize>,
            total: usize,
        }

        impl<'de> Deserializer<'de> for MapDeserializer {
            type Error = DeValueError;

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map struct enum identifier ignored_any
            }

            fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
            where
                V: Visitor<'de>,
            {
                visitor.visit_map(SingleFieldMap {
                    emitted: false,
                    pulled: self.pulled,
                    total: self.total,
                })
            }
        }

        // Exact boundaries (16 sequences of 256 bytes each) succeed.
        let max_entry = "x".repeat(MAX_STOP_SEQUENCE_BYTES);
        let at_limit = serde_json::json!({
            "stop_sequences": vec![max_entry; MAX_STOP_SEQUENCES],
        });
        let decoded: SamplingParams = serde_json::from_value(at_limit).unwrap();
        assert_eq!(decoded.stop_sequences().len(), MAX_STOP_SEQUENCES);

        // Over-length single stop sequence and >16 sequences fail JSON deserialization.
        let oversized_entry = serde_json::json!({
            "stop_sequences": ["x".repeat(MAX_STOP_SEQUENCE_BYTES + 1)],
        });
        assert!(serde_json::from_value::<SamplingParams>(oversized_entry).is_err());

        let too_many = serde_json::json!({
            "stop_sequences": vec!["stop"; MAX_STOP_SEQUENCES + 1],
        });
        assert!(serde_json::from_value::<SamplingParams>(too_many).is_err());

        // A streaming SeqAccess with 1_000_000 elements and a huge size_hint stops at element 17.
        let pulled = Arc::new(AtomicUsize::new(0));
        let result = SamplingParams::deserialize(MapDeserializer {
            pulled: Arc::clone(&pulled),
            total: 1_000_000,
        });
        assert!(result.is_err());
        assert_eq!(pulled.load(Ordering::Relaxed), MAX_STOP_SEQUENCES + 1);
    }
}
