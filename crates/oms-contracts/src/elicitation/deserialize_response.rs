//! Depth- and budget-tracked `DeserializeSeed` visitors for MCP elicitation responses (`CS-37`).
//!
//! Bounds map cardinality, nesting depth, multi-select sequence length, and string lengths
//! while streaming JSON tokens so hostile responses cannot trigger unbounded allocations
//! or deep recursion prior to validation.

use std::{collections::BTreeMap, fmt};

use serde::{
    Deserializer,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};

use super::{
    ElicitationActionDto, ElicitationChannel, ElicitationFieldValue,
    deserialize::{BoundedStringSeed, BoundedStringSeqSeed, reject_duplicate},
};
use crate::{
    ids::MAX_BOUNDED_ID_LEN,
    wit::{
        MAX_ELICITATION_CHOICES, MAX_ELICITATION_FIELD_TEXT_BYTES, MAX_ELICITATION_FIELDS,
        MAX_ELICITATION_RESPONSE_VALUE_BYTES, MAX_ELICITATION_SCHEMA_DEPTH,
    },
};

pub(super) struct RawResponseParts {
    pub(super) request_id: String,
    pub(super) action: ElicitationActionDto,
    pub(super) content: Option<BTreeMap<String, ElicitationFieldValue>>,
    pub(super) channel: ElicitationChannel,
}

pub(super) fn deserialize_bounded_response<'de, D>(
    deserializer: D,
) -> Result<RawResponseParts, D::Error>
where
    D: Deserializer<'de>,
{
    struct ResponseVisitor;

    impl<'de> Visitor<'de> for ResponseVisitor {
        type Value = RawResponseParts;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an ElicitationResponseDto object")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            const ALLOWED: &[&str] = &["request_id", "action", "content", "channel"];
            let mut request_id: Option<String> = None;
            let mut action: Option<ElicitationActionDto> = None;
            let mut content: Option<Option<BTreeMap<String, ElicitationFieldValue>>> = None;
            let mut channel: Option<ElicitationChannel> = None;

            while let Some(key) = map.next_key::<String>()? {
                match key.as_str() {
                    "request_id" => {
                        reject_duplicate(request_id.is_some(), "request_id")?;
                        request_id = Some(map.next_value_seed(BoundedStringSeed {
                            max_bytes: MAX_BOUNDED_ID_LEN,
                            field: "elicitation.response.request_id",
                        })?);
                    }
                    "action" => {
                        reject_duplicate(action.is_some(), "action")?;
                        action = Some(map.next_value()?);
                    }
                    "content" => {
                        reject_duplicate(content.is_some(), "content")?;
                        let mut remaining = MAX_ELICITATION_FIELDS;
                        content = Some(map.next_value_seed(OptionalResponseMapSeed {
                            depth: 1,
                            remaining_entries: &mut remaining,
                        })?);
                    }
                    "channel" => {
                        reject_duplicate(channel.is_some(), "channel")?;
                        channel = Some(map.next_value()?);
                    }
                    unknown => return Err(de::Error::unknown_field(unknown, ALLOWED)),
                }
            }

            Ok(RawResponseParts {
                request_id: request_id.ok_or_else(|| de::Error::missing_field("request_id"))?,
                action: action.ok_or_else(|| de::Error::missing_field("action"))?,
                content: content.flatten(),
                channel: channel.unwrap_or_default(),
            })
        }
    }

    deserializer.deserialize_struct(
        "ElicitationResponseDto",
        &["request_id", "action", "content", "channel"],
        ResponseVisitor,
    )
}

struct OptionalResponseMapSeed<'budget> {
    depth: usize,
    remaining_entries: &'budget mut usize,
}

impl<'de> DeserializeSeed<'de> for OptionalResponseMapSeed<'_> {
    type Value = Option<BTreeMap<String, ElicitationFieldValue>>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_option(self)
    }
}

impl<'de> Visitor<'de> for OptionalResponseMapSeed<'_> {
    type Value = Option<BTreeMap<String, ElicitationFieldValue>>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an optional bounded map of elicitation response field values")
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(None)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(None)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        ResponseMapSeed {
            depth: self.depth,
            remaining_entries: self.remaining_entries,
        }
        .deserialize(deserializer)
        .map(Some)
    }
}

struct ResponseMapSeed<'budget> {
    depth: usize,
    remaining_entries: &'budget mut usize,
}

impl<'de> DeserializeSeed<'de> for ResponseMapSeed<'_> {
    type Value = BTreeMap<String, ElicitationFieldValue>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > MAX_ELICITATION_SCHEMA_DEPTH {
            return Err(de::Error::custom(format!(
                "schema limit exceeded for `elicitation.response.depth`: max {MAX_ELICITATION_SCHEMA_DEPTH}"
            )));
        }
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for ResponseMapSeed<'_> {
    type Value = BTreeMap<String, ElicitationFieldValue>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "a map of at most {MAX_ELICITATION_FIELDS} elicitation response values"
        )
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut entries = BTreeMap::new();
        while let Some(key) = map.next_key_seed(BoundedStringSeed {
            max_bytes: MAX_BOUNDED_ID_LEN,
            field: "elicitation.response.field",
        })? {
            let Some(after) = self.remaining_entries.checked_sub(1) else {
                return Err(de::Error::custom(format!(
                    "schema limit exceeded for `elicitation.response.fields`: max {MAX_ELICITATION_FIELDS}"
                )));
            };
            *self.remaining_entries = after;
            let value = map.next_value_seed(FieldValueSeed {
                depth: self.depth,
                remaining_entries: self.remaining_entries,
            })?;
            entries.insert(key, value);
        }
        Ok(entries)
    }
}

pub(super) struct FieldValueSeed<'budget> {
    pub(super) depth: usize,
    pub(super) remaining_entries: &'budget mut usize,
}

impl<'de> DeserializeSeed<'de> for FieldValueSeed<'_> {
    type Value = ElicitationFieldValue;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > MAX_ELICITATION_SCHEMA_DEPTH {
            return Err(de::Error::custom(format!(
                "schema limit exceeded for `elicitation.response.depth`: max {MAX_ELICITATION_SCHEMA_DEPTH}"
            )));
        }
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for FieldValueSeed<'_> {
    type Value = ElicitationFieldValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a tagged ElicitationFieldValue object with `kind` and `value`")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut kind: Option<String> = None;
        let mut parsed_value: Option<ElicitationFieldValue> = None;
        let mut deferred_value: Option<BoundedDeferredFieldValue> = None;

        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "kind" => {
                    reject_duplicate(kind.is_some(), "kind")?;
                    kind = Some(map.next_value_seed(BoundedStringSeed {
                        max_bytes: 32,
                        field: "elicitation.response.kind",
                    })?);
                }
                "value" => {
                    reject_duplicate(parsed_value.is_some() || deferred_value.is_some(), "value")?;
                    match kind.as_deref() {
                        Some("string") => {
                            let text = map.next_value_seed(BoundedStringSeed {
                                max_bytes: MAX_ELICITATION_RESPONSE_VALUE_BYTES,
                                field: "elicitation.response.string",
                            })?;
                            parsed_value = Some(ElicitationFieldValue::String(text));
                        }
                        Some("number") => {
                            parsed_value = Some(ElicitationFieldValue::Number(map.next_value()?));
                        }
                        Some("integer") => {
                            parsed_value = Some(ElicitationFieldValue::Integer(map.next_value()?));
                        }
                        Some("boolean") => {
                            parsed_value = Some(ElicitationFieldValue::Boolean(map.next_value()?));
                        }
                        Some("multi_select") => {
                            let items = map.next_value_seed(BoundedStringSeqSeed {
                                max_items: MAX_ELICITATION_CHOICES,
                                max_item_bytes: MAX_ELICITATION_FIELD_TEXT_BYTES,
                                field: "elicitation.response.multi_select",
                            })?;
                            parsed_value = Some(ElicitationFieldValue::MultiSelect(items));
                        }
                        Some("group") => {
                            let next_depth = self.depth.checked_add(1).ok_or_else(|| {
                                de::Error::custom(format!(
                                    "schema limit exceeded for `elicitation.response.depth`: max {MAX_ELICITATION_SCHEMA_DEPTH}"
                                ))
                            })?;
                            let nested = map.next_value_seed(ResponseMapSeed {
                                depth: next_depth,
                                remaining_entries: self.remaining_entries,
                            })?;
                            parsed_value = Some(ElicitationFieldValue::Group(nested));
                        }
                        Some(unknown) => {
                            return Err(de::Error::unknown_variant(
                                unknown,
                                &[
                                    "string",
                                    "number",
                                    "integer",
                                    "boolean",
                                    "multi_select",
                                    "group",
                                ],
                            ));
                        }
                        None => {
                            deferred_value = Some(map.next_value_seed(BoundedDeferredSeed {
                                depth: self.depth,
                                remaining_entries: self.remaining_entries,
                            })?);
                        }
                    }
                }
                unknown => return Err(de::Error::unknown_field(unknown, &["kind", "value"])),
            }
        }

        let kind = kind.ok_or_else(|| de::Error::missing_field("kind"))?;
        if let Some(value) = parsed_value {
            return Ok(value);
        }
        let deferred = deferred_value.ok_or_else(|| de::Error::missing_field("value"))?;
        match (kind.as_str(), deferred) {
            ("string", BoundedDeferredFieldValue::String(text)) => {
                Ok(ElicitationFieldValue::String(text))
            }
            ("number", BoundedDeferredFieldValue::Float(val)) => {
                Ok(ElicitationFieldValue::Number(val))
            }
            ("number", BoundedDeferredFieldValue::Int(val)) => {
                let float_val = serde_json::Number::from(val).as_f64().ok_or_else(|| {
                    de::Error::custom("integer value is not representable as f64")
                })?;
                Ok(ElicitationFieldValue::Number(float_val))
            }
            ("number", BoundedDeferredFieldValue::Uint(val)) => {
                let float_val = serde_json::Number::from(val).as_f64().ok_or_else(|| {
                    de::Error::custom("unsigned integer value is not representable as f64")
                })?;
                Ok(ElicitationFieldValue::Number(float_val))
            }
            ("integer", BoundedDeferredFieldValue::Int(val)) => {
                Ok(ElicitationFieldValue::Integer(val))
            }
            ("integer", BoundedDeferredFieldValue::Uint(val)) => i64::try_from(val)
                .map(ElicitationFieldValue::Integer)
                .map_err(|_| de::Error::custom("integer value out of i64 range")),
            ("boolean", BoundedDeferredFieldValue::Bool(flag)) => {
                Ok(ElicitationFieldValue::Boolean(flag))
            }
            ("multi_select", BoundedDeferredFieldValue::MultiSelect(items)) => {
                Ok(ElicitationFieldValue::MultiSelect(items))
            }
            ("group", BoundedDeferredFieldValue::Group(nested)) => {
                Ok(ElicitationFieldValue::Group(nested))
            }
            (unknown, _)
                if !matches!(
                    unknown,
                    "string" | "number" | "integer" | "boolean" | "multi_select" | "group"
                ) =>
            {
                Err(de::Error::unknown_variant(
                    unknown,
                    &[
                        "string",
                        "number",
                        "integer",
                        "boolean",
                        "multi_select",
                        "group",
                    ],
                ))
            }
            (expected, _) => Err(de::Error::custom(format!(
                "mismatched `value` type for elicitation kind `{expected}`"
            ))),
        }
    }
}

enum BoundedDeferredFieldValue {
    String(String),
    Float(f64),
    Int(i64),
    Uint(u64),
    Bool(bool),
    MultiSelect(Vec<String>),
    Group(BTreeMap<String, ElicitationFieldValue>),
}

struct BoundedDeferredSeed<'budget> {
    depth: usize,
    remaining_entries: &'budget mut usize,
}

impl<'de> DeserializeSeed<'de> for BoundedDeferredSeed<'_> {
    type Value = BoundedDeferredFieldValue;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for BoundedDeferredSeed<'_> {
    type Value = BoundedDeferredFieldValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded elicitation field value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(BoundedDeferredFieldValue::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(BoundedDeferredFieldValue::Int(v))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(BoundedDeferredFieldValue::Uint(v))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
        Ok(BoundedDeferredFieldValue::Float(v))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if v.len() > MAX_ELICITATION_RESPONSE_VALUE_BYTES {
            return Err(de::Error::custom(format!(
                "schema limit exceeded for `elicitation.response.string`: max {MAX_ELICITATION_RESPONSE_VALUE_BYTES}"
            )));
        }
        Ok(BoundedDeferredFieldValue::String(v.to_owned()))
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let items = BoundedStringSeqSeed {
            max_items: MAX_ELICITATION_CHOICES,
            max_item_bytes: MAX_ELICITATION_FIELD_TEXT_BYTES,
            field: "elicitation.response.multi_select",
        }
        .visit_seq(seq)?;
        Ok(BoundedDeferredFieldValue::MultiSelect(items))
    }

    fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let next_depth = self.depth.checked_add(1).ok_or_else(|| {
            de::Error::custom(format!(
                "schema limit exceeded for `elicitation.response.depth`: max {MAX_ELICITATION_SCHEMA_DEPTH}"
            ))
        })?;
        if next_depth > MAX_ELICITATION_SCHEMA_DEPTH {
            return Err(de::Error::custom(format!(
                "schema limit exceeded for `elicitation.response.depth`: max {MAX_ELICITATION_SCHEMA_DEPTH}"
            )));
        }
        let nested = ResponseMapSeed {
            depth: next_depth,
            remaining_entries: self.remaining_entries,
        }
        .visit_map(map)?;
        Ok(BoundedDeferredFieldValue::Group(nested))
    }
}
