//! Fail-closed validation and bounded deserialization helpers for MCP form elicitations.

use std::collections::{BTreeMap, BTreeSet};

use serde::{
    Deserialize, Deserializer,
    de::{self, IgnoredAny, SeqAccess, Visitor},
};

use super::{ElicitationChoice, ElicitationField, ElicitationFieldKind, ElicitationFieldValue};
use crate::{
    error::ContractError,
    ids::MAX_BOUNDED_ID_LEN,
    wit::{
        MAX_ELICITATION_CHOICES, MAX_ELICITATION_FIELD_TEXT_BYTES, MAX_ELICITATION_FIELDS,
        MAX_ELICITATION_RESPONSE_VALUE_BYTES, MAX_ELICITATION_SCHEMA_DEPTH,
    },
};

pub(super) fn validate_field_kind(
    kind: &ElicitationFieldKind,
    depth: usize,
    total_fields: &mut usize,
) -> Result<(), ContractError> {
    match kind {
        ElicitationFieldKind::String {
            min_length,
            max_length,
            choices,
            default,
            ..
        } => {
            if let (Some(min_len), Some(max_len)) = (min_length, max_length) {
                if min_len > max_len {
                    return Err(ContractError::InvalidParameter {
                        field: "elicitation.field.string",
                        reason: format!("min_length ({min_len}) exceeds max_length ({max_len})"),
                    });
                }
            }
            validate_choice_list("elicitation.field.string.choices", choices, false)?;
            if let Some(default_value) = default {
                validate_bounded_utf8_no_nul(
                    "elicitation.field.string.default",
                    default_value,
                    MAX_ELICITATION_RESPONSE_VALUE_BYTES,
                )?;
                if !choices.is_empty() && !choices.iter().any(|item| item.value == *default_value) {
                    return Err(ContractError::InvalidParameter {
                        field: "elicitation.field.string.default",
                        reason: "default value must match one of the declared choices".to_owned(),
                    });
                }
            }
            Ok(())
        }
        ElicitationFieldKind::Number {
            minimum,
            maximum,
            default,
        } => {
            if let Some(min_val) = minimum {
                validate_finite("elicitation.field.number.minimum", *min_val)?;
            }
            if let Some(max_val) = maximum {
                validate_finite("elicitation.field.number.maximum", *max_val)?;
            }
            if let (Some(min_val), Some(max_val)) = (minimum, maximum) {
                if min_val > max_val {
                    return Err(ContractError::InvalidParameter {
                        field: "elicitation.field.number",
                        reason: format!("minimum ({min_val}) exceeds maximum ({max_val})"),
                    });
                }
            }
            if let Some(default_val) = default {
                validate_finite("elicitation.field.number.default", *default_val)?;
                if let Some(min_val) = minimum {
                    if *default_val < *min_val {
                        return Err(ContractError::InvalidParameter {
                            field: "elicitation.field.number.default",
                            reason: "default value is below minimum".to_owned(),
                        });
                    }
                }
                if let Some(max_val) = maximum {
                    if *default_val > *max_val {
                        return Err(ContractError::InvalidParameter {
                            field: "elicitation.field.number.default",
                            reason: "default value exceeds maximum".to_owned(),
                        });
                    }
                }
            }
            Ok(())
        }
        ElicitationFieldKind::Integer {
            minimum,
            maximum,
            default,
        } => {
            if let (Some(min_val), Some(max_val)) = (minimum, maximum) {
                if min_val > max_val {
                    return Err(ContractError::InvalidParameter {
                        field: "elicitation.field.integer",
                        reason: format!("minimum ({min_val}) exceeds maximum ({max_val})"),
                    });
                }
            }
            if let Some(default_val) = default {
                if let Some(min_val) = minimum {
                    if *default_val < *min_val {
                        return Err(ContractError::InvalidParameter {
                            field: "elicitation.field.integer.default",
                            reason: "default value is below minimum".to_owned(),
                        });
                    }
                }
                if let Some(max_val) = maximum {
                    if *default_val > *max_val {
                        return Err(ContractError::InvalidParameter {
                            field: "elicitation.field.integer.default",
                            reason: "default value exceeds maximum".to_owned(),
                        });
                    }
                }
            }
            Ok(())
        }
        ElicitationFieldKind::Boolean { .. } => Ok(()),
        ElicitationFieldKind::MultiSelect {
            min_items,
            max_items,
            choices,
            default,
        } => {
            if let (Some(min_count), Some(max_count)) = (min_items, max_items) {
                if min_count > max_count {
                    return Err(ContractError::InvalidParameter {
                        field: "elicitation.field.multi_select",
                        reason: format!("min_items ({min_count}) exceeds max_items ({max_count})"),
                    });
                }
            }
            validate_choice_list("elicitation.field.multi_select.choices", choices, true)?;
            if default.len() > MAX_ELICITATION_CHOICES {
                return Err(ContractError::SchemaLimitExceeded {
                    field: "elicitation.field.multi_select.default",
                    max: MAX_ELICITATION_CHOICES,
                    actual: default.len(),
                });
            }
            for item in default {
                if !choices.iter().any(|choice| choice.value == *item) {
                    return Err(ContractError::InvalidParameter {
                        field: "elicitation.field.multi_select.default",
                        reason: format!("default choice `{item}` is not in declared choices"),
                    });
                }
            }
            Ok(())
        }
        ElicitationFieldKind::Group { schema } => {
            let next_depth = depth
                .checked_add(1)
                .ok_or(ContractError::SchemaLimitExceeded {
                    field: "elicitation.schema.depth",
                    max: MAX_ELICITATION_SCHEMA_DEPTH,
                    actual: usize::MAX,
                })?;
            schema.validate_at_depth(next_depth, total_fields)
        }
    }
}

pub(super) fn validate_choice_list(
    field: &'static str,
    choices: &[ElicitationChoice],
    require_non_empty: bool,
) -> Result<(), ContractError> {
    if require_non_empty && choices.is_empty() {
        return Err(ContractError::InvalidParameter {
            field,
            reason: "multi-select field must declare at least one choice".to_owned(),
        });
    }
    if choices.len() > MAX_ELICITATION_CHOICES {
        return Err(ContractError::SchemaLimitExceeded {
            field,
            max: MAX_ELICITATION_CHOICES,
            actual: choices.len(),
        });
    }
    let mut seen = BTreeSet::new();
    for choice in choices {
        choice.validate()?;
        if !seen.insert(choice.value.as_str()) {
            return Err(ContractError::InvalidParameter {
                field,
                reason: format!("duplicate choice value `{}`", choice.value),
            });
        }
    }
    Ok(())
}

pub(super) fn validate_response_map(
    values: &BTreeMap<String, ElicitationFieldValue>,
    depth: usize,
    total_entries: &mut usize,
) -> Result<(), ContractError> {
    if depth > MAX_ELICITATION_SCHEMA_DEPTH {
        return Err(ContractError::SchemaLimitExceeded {
            field: "elicitation.response.depth",
            max: MAX_ELICITATION_SCHEMA_DEPTH,
            actual: depth,
        });
    }
    for (name, value) in values {
        validate_identifier("elicitation.response.field", name)?;
        *total_entries =
            total_entries
                .checked_add(1)
                .ok_or(ContractError::SchemaLimitExceeded {
                    field: "elicitation.response.fields",
                    max: MAX_ELICITATION_FIELDS,
                    actual: usize::MAX,
                })?;
        if *total_entries > MAX_ELICITATION_FIELDS {
            return Err(ContractError::SchemaLimitExceeded {
                field: "elicitation.response.fields",
                max: MAX_ELICITATION_FIELDS,
                actual: *total_entries,
            });
        }
        validate_response_value(value, depth, total_entries)?;
    }
    Ok(())
}

fn validate_response_value(
    value: &ElicitationFieldValue,
    depth: usize,
    total_entries: &mut usize,
) -> Result<(), ContractError> {
    match value {
        ElicitationFieldValue::String(text) => validate_bounded_utf8_no_nul(
            "elicitation.response.string",
            text,
            MAX_ELICITATION_RESPONSE_VALUE_BYTES,
        ),
        ElicitationFieldValue::Number(number) => {
            validate_finite("elicitation.response.number", *number)
        }
        ElicitationFieldValue::Integer(_) | ElicitationFieldValue::Boolean(_) => Ok(()),
        ElicitationFieldValue::MultiSelect(items) => {
            if items.len() > MAX_ELICITATION_CHOICES {
                return Err(ContractError::SchemaLimitExceeded {
                    field: "elicitation.response.multi_select",
                    max: MAX_ELICITATION_CHOICES,
                    actual: items.len(),
                });
            }
            for item in items {
                validate_bounded_utf8_no_nul(
                    "elicitation.response.multi_select.item",
                    item,
                    MAX_ELICITATION_FIELD_TEXT_BYTES,
                )?;
            }
            Ok(())
        }
        ElicitationFieldValue::Group(nested) => {
            let next_depth = depth
                .checked_add(1)
                .ok_or(ContractError::SchemaLimitExceeded {
                    field: "elicitation.response.depth",
                    max: MAX_ELICITATION_SCHEMA_DEPTH,
                    actual: usize::MAX,
                })?;
            validate_response_map(nested, next_depth, total_entries)
        }
    }
}

pub(super) fn validate_identifier(field: &'static str, value: &str) -> Result<(), ContractError> {
    if value.is_empty() {
        return Err(ContractError::InvalidIdentifier {
            field,
            reason: "must not be empty".to_owned(),
        });
    }
    if value.len() > MAX_BOUNDED_ID_LEN {
        return Err(ContractError::InvalidIdentifier {
            field,
            reason: format!("length {} exceeds max {MAX_BOUNDED_ID_LEN}", value.len()),
        });
    }
    if value.trim() != value {
        return Err(ContractError::InvalidIdentifier {
            field,
            reason: "must not have leading or trailing whitespace".to_owned(),
        });
    }
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(ContractError::InvalidIdentifier {
            field,
            reason: "must not contain NUL or ASCII control characters".to_owned(),
        });
    }
    Ok(())
}

pub(super) fn validate_non_empty_text(
    field: &'static str,
    value: &str,
    max_bytes: usize,
) -> Result<(), ContractError> {
    if value.trim().is_empty() {
        return Err(ContractError::InvalidParameter {
            field,
            reason: "must not be empty or whitespace-only".to_owned(),
        });
    }
    validate_bounded_utf8_no_nul(field, value, max_bytes)
}

fn validate_bounded_utf8_no_nul(
    field: &'static str,
    value: &str,
    max_bytes: usize,
) -> Result<(), ContractError> {
    if value.len() > max_bytes {
        return Err(ContractError::SchemaLimitExceeded {
            field,
            max: max_bytes,
            actual: value.len(),
        });
    }
    if value.bytes().any(|byte| byte == 0) {
        return Err(ContractError::InvalidParameter {
            field,
            reason: "must not contain NUL bytes".to_owned(),
        });
    }
    Ok(())
}

fn validate_finite(field: &'static str, value: f64) -> Result<(), ContractError> {
    if !value.is_finite() {
        return Err(ContractError::InvalidParameter {
            field,
            reason: "numeric value must be finite".to_owned(),
        });
    }
    Ok(())
}

pub(super) fn deserialize_bounded_fields<'de, D>(
    deserializer: D,
) -> Result<Vec<ElicitationField>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_bounded_vec(deserializer, MAX_ELICITATION_FIELDS, "elicitation fields")
}

pub(super) fn deserialize_bounded_choices<'de, D>(
    deserializer: D,
) -> Result<Vec<ElicitationChoice>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_bounded_vec(deserializer, MAX_ELICITATION_CHOICES, "elicitation choices")
}

pub(super) fn deserialize_bounded_string_vec<'de, D>(
    deserializer: D,
) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_bounded_vec(deserializer, MAX_ELICITATION_CHOICES, "default choices")
}

fn deserialize_bounded_vec<'de, D, T>(
    deserializer: D,
    max_items: usize,
    label: &'static str,
) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct BoundedVecVisitor<T> {
        max_items: usize,
        label: &'static str,
        marker: std::marker::PhantomData<T>,
    }

    impl<'de, T> Visitor<'de> for BoundedVecVisitor<T>
    where
        T: Deserialize<'de>,
    {
        type Value = Vec<T>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                formatter,
                "a sequence of at most {} {}",
                self.max_items, self.label
            )
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(self.max_items));
            while items.len() < self.max_items {
                let Some(item) = seq.next_element()? else {
                    return Ok(items);
                };
                items.push(item);
            }
            if seq.next_element::<IgnoredAny>()?.is_some() {
                return Err(de::Error::custom(format!(
                    "schema limit exceeded for `{}`: max {}",
                    self.label, self.max_items
                )));
            }
            Ok(items)
        }
    }

    deserializer.deserialize_seq(BoundedVecVisitor {
        max_items,
        label,
        marker: std::marker::PhantomData,
    })
}
