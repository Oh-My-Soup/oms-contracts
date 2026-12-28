//! Depth- and budget-tracked `DeserializeSeed` visitors for MCP elicitation schemas (`CS-37`).
//!
//! Enforces `MAX_ELICITATION_SCHEMA_DEPTH`, `MAX_ELICITATION_FIELDS`,
//! `MAX_ELICITATION_CHOICES`, and per-string byte limits *while streaming JSON tokens* so
//! deeply nested or exponentially branching hostile schemas fail immediately before
//! allocating an unbounded in-memory tree.

use std::{fmt, marker::PhantomData};

use serde::{
    Deserialize, Deserializer,
    de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor},
};

use super::{
    ElicitationChoice, ElicitationField, ElicitationFieldKind, ElicitationSchema,
    ElicitationStringFormat,
};
use crate::{
    ids::MAX_BOUNDED_ID_LEN,
    wit::{
        MAX_ELICITATION_CHOICES, MAX_ELICITATION_FIELD_TEXT_BYTES, MAX_ELICITATION_FIELDS,
        MAX_ELICITATION_RESPONSE_VALUE_BYTES, MAX_ELICITATION_SCHEMA_DEPTH,
    },
};

pub(super) struct SchemaSeed<'budget> {
    pub(super) depth: usize,
    pub(super) remaining_fields: &'budget mut usize,
}

impl<'de> DeserializeSeed<'de> for SchemaSeed<'_> {
    type Value = ElicitationSchema;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > MAX_ELICITATION_SCHEMA_DEPTH {
            return Err(de::Error::custom(format!(
                "schema limit exceeded for `elicitation.schema.depth`: max {MAX_ELICITATION_SCHEMA_DEPTH}"
            )));
        }
        deserializer.deserialize_struct("ElicitationSchema", &["fields"], self)
    }
}

impl<'de> Visitor<'de> for SchemaSeed<'_> {
    type Value = ElicitationSchema;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an ElicitationSchema object with a bounded `fields` array")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut fields: Option<Vec<ElicitationField>> = None;
        while let Some(key) = map.next_key::<String>()? {
            if key == "fields" {
                reject_duplicate(fields.is_some(), "fields")?;
                fields = Some(map.next_value_seed(FieldVecSeed {
                    depth: self.depth,
                    remaining_fields: self.remaining_fields,
                })?);
            } else {
                return Err(de::Error::unknown_field(&key, &["fields"]));
            }
        }
        let fields = fields.ok_or_else(|| de::Error::missing_field("fields"))?;
        Ok(ElicitationSchema { fields })
    }
}

struct FieldVecSeed<'budget> {
    depth: usize,
    remaining_fields: &'budget mut usize,
}

impl<'de> DeserializeSeed<'de> for FieldVecSeed<'_> {
    type Value = Vec<ElicitationField>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for FieldVecSeed<'_> {
    type Value = Vec<ElicitationField>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "a sequence of at most {MAX_ELICITATION_FIELDS} elicitation fields"
        )
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let cap = seq.size_hint().unwrap_or(0).min(*self.remaining_fields);
        let mut fields = Vec::with_capacity(cap);
        loop {
            if *self.remaining_fields == 0 {
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom(format!(
                        "schema limit exceeded for `elicitation.schema.fields`: max {MAX_ELICITATION_FIELDS}"
                    )));
                }
                return Ok(fields);
            }
            let Some(field) = seq.next_element_seed(FieldSeed {
                depth: self.depth,
                remaining_fields: self.remaining_fields,
            })?
            else {
                return Ok(fields);
            };
            fields.push(field);
        }
    }
}

pub(super) struct FieldSeed<'budget> {
    pub(super) depth: usize,
    pub(super) remaining_fields: &'budget mut usize,
}

impl<'de> DeserializeSeed<'de> for FieldSeed<'_> {
    type Value = ElicitationField;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > MAX_ELICITATION_SCHEMA_DEPTH {
            return Err(de::Error::custom(format!(
                "schema limit exceeded for `elicitation.schema.depth`: max {MAX_ELICITATION_SCHEMA_DEPTH}"
            )));
        }
        let Some(after) = self.remaining_fields.checked_sub(1) else {
            return Err(de::Error::custom(format!(
                "schema limit exceeded for `elicitation.schema.fields`: max {MAX_ELICITATION_FIELDS}"
            )));
        };
        *self.remaining_fields = after;
        deserializer.deserialize_struct(
            "ElicitationField",
            &["name", "title", "description", "required", "kind"],
            self,
        )
    }
}

impl<'de> Visitor<'de> for FieldSeed<'_> {
    type Value = ElicitationField;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an ElicitationField object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        const ALLOWED: &[&str] = &["name", "title", "description", "required", "kind"];
        let mut name: Option<String> = None;
        let mut title: Option<Option<String>> = None;
        let mut description: Option<Option<String>> = None;
        let mut required: Option<bool> = None;
        let mut kind: Option<ElicitationFieldKind> = None;

        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "name" => {
                    reject_duplicate(name.is_some(), "name")?;
                    name = Some(map.next_value_seed(BoundedStringSeed {
                        max_bytes: MAX_BOUNDED_ID_LEN,
                        field: "elicitation.field.name",
                    })?);
                }
                "title" => {
                    reject_duplicate(title.is_some(), "title")?;
                    title = Some(map.next_value_seed(OptionalBoundedStringSeed {
                        max_bytes: MAX_ELICITATION_FIELD_TEXT_BYTES,
                        field: "elicitation.field.title",
                    })?);
                }
                "description" => {
                    reject_duplicate(description.is_some(), "description")?;
                    description = Some(map.next_value_seed(OptionalBoundedStringSeed {
                        max_bytes: MAX_ELICITATION_FIELD_TEXT_BYTES,
                        field: "elicitation.field.description",
                    })?);
                }
                "required" => {
                    reject_duplicate(required.is_some(), "required")?;
                    required = Some(map.next_value()?);
                }
                "kind" => {
                    reject_duplicate(kind.is_some(), "kind")?;
                    kind = Some(map.next_value_seed(FieldKindSeed {
                        depth: self.depth,
                        remaining_fields: self.remaining_fields,
                    })?);
                }
                unknown => return Err(de::Error::unknown_field(unknown, ALLOWED)),
            }
        }

        let name = name.ok_or_else(|| de::Error::missing_field("name"))?;
        let kind = kind.ok_or_else(|| de::Error::missing_field("kind"))?;
        Ok(ElicitationField {
            name,
            title: title.flatten(),
            description: description.flatten(),
            required: required.unwrap_or(false),
            kind,
        })
    }
}

struct FieldKindSeed<'budget> {
    depth: usize,
    remaining_fields: &'budget mut usize,
}

impl<'de> DeserializeSeed<'de> for FieldKindSeed<'_> {
    type Value = ElicitationFieldKind;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for FieldKindSeed<'_> {
    type Value = ElicitationFieldKind;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a tagged ElicitationFieldKind object with a `type` discriminator")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut kind_tag: Option<String> = None;
        let mut min_length: Option<Option<u32>> = None;
        let mut max_length: Option<Option<u32>> = None;
        let mut format: Option<Option<ElicitationStringFormat>> = None;
        let mut choices: Option<Vec<ElicitationChoice>> = None;
        let mut default_val: Option<BoundedDefaultValue> = None;
        let mut minimum_num: Option<Option<f64>> = None;
        let mut maximum_num: Option<Option<f64>> = None;
        let mut minimum_int: Option<Option<i64>> = None;
        let mut maximum_int: Option<Option<i64>> = None;
        let mut min_items: Option<Option<u32>> = None;
        let mut max_items: Option<Option<u32>> = None;
        let mut group_schema: Option<ElicitationSchema> = None;

        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "type" => {
                    reject_duplicate(kind_tag.is_some(), "type")?;
                    kind_tag = Some(map.next_value_seed(BoundedStringSeed {
                        max_bytes: 32,
                        field: "elicitation.field.kind.type",
                    })?);
                }
                "min_length" => {
                    reject_duplicate(min_length.is_some(), "min_length")?;
                    min_length = Some(map.next_value()?);
                }
                "max_length" => {
                    reject_duplicate(max_length.is_some(), "max_length")?;
                    max_length = Some(map.next_value()?);
                }
                "format" => {
                    reject_duplicate(format.is_some(), "format")?;
                    format = Some(map.next_value()?);
                }
                "choices" => {
                    reject_duplicate(choices.is_some(), "choices")?;
                    choices = Some(map.next_value_seed(BoundedSeqSeed::<ElicitationChoice> {
                        max_items: MAX_ELICITATION_CHOICES,
                        label: "elicitation choices",
                        marker: PhantomData,
                    })?);
                }
                "default" => {
                    reject_duplicate(default_val.is_some(), "default")?;
                    default_val = Some(map.next_value_seed(BoundedDefaultSeed)?);
                }
                "minimum" => {
                    reject_duplicate(minimum_num.is_some() || minimum_int.is_some(), "minimum")?;
                    match kind_tag.as_deref() {
                        Some("integer") => minimum_int = Some(map.next_value()?),
                        Some("number") => minimum_num = Some(map.next_value()?),
                        _ => {
                            let parsed: Option<NumberOrInt> = map.next_value()?;
                            match parsed {
                                None => {
                                    minimum_num = Some(None);
                                    minimum_int = Some(None);
                                }
                                Some(NumberOrInt::Int(val)) => {
                                    minimum_int = Some(Some(val));
                                    minimum_num = Some(serde_json::Number::from(val).as_f64());
                                }
                                Some(NumberOrInt::Uint(val)) => {
                                    minimum_num = Some(serde_json::Number::from(val).as_f64());
                                    if let Ok(signed) = i64::try_from(val) {
                                        minimum_int = Some(Some(signed));
                                    }
                                }
                                Some(NumberOrInt::Float(val)) => {
                                    minimum_num = Some(Some(val));
                                }
                            }
                        }
                    }
                }
                "maximum" => {
                    reject_duplicate(maximum_num.is_some() || maximum_int.is_some(), "maximum")?;
                    match kind_tag.as_deref() {
                        Some("integer") => maximum_int = Some(map.next_value()?),
                        Some("number") => maximum_num = Some(map.next_value()?),
                        _ => {
                            let parsed: Option<NumberOrInt> = map.next_value()?;
                            match parsed {
                                None => {
                                    maximum_num = Some(None);
                                    maximum_int = Some(None);
                                }
                                Some(NumberOrInt::Int(val)) => {
                                    maximum_int = Some(Some(val));
                                    maximum_num = Some(serde_json::Number::from(val).as_f64());
                                }
                                Some(NumberOrInt::Uint(val)) => {
                                    maximum_num = Some(serde_json::Number::from(val).as_f64());
                                    if let Ok(signed) = i64::try_from(val) {
                                        maximum_int = Some(Some(signed));
                                    }
                                }
                                Some(NumberOrInt::Float(val)) => {
                                    maximum_num = Some(Some(val));
                                }
                            }
                        }
                    }
                }
                "min_items" => {
                    reject_duplicate(min_items.is_some(), "min_items")?;
                    min_items = Some(map.next_value()?);
                }
                "max_items" => {
                    reject_duplicate(max_items.is_some(), "max_items")?;
                    max_items = Some(map.next_value()?);
                }
                "schema" => {
                    reject_duplicate(group_schema.is_some(), "schema")?;
                    let next_depth = self.depth.checked_add(1).ok_or_else(|| {
                        de::Error::custom(format!(
                            "schema limit exceeded for `elicitation.schema.depth`: max {MAX_ELICITATION_SCHEMA_DEPTH}"
                        ))
                    })?;
                    if next_depth > MAX_ELICITATION_SCHEMA_DEPTH {
                        return Err(de::Error::custom(format!(
                            "schema limit exceeded for `elicitation.schema.depth`: max {MAX_ELICITATION_SCHEMA_DEPTH}"
                        )));
                    }
                    group_schema = Some(map.next_value_seed(SchemaSeed {
                        depth: next_depth,
                        remaining_fields: self.remaining_fields,
                    })?);
                }
                unknown => {
                    return Err(de::Error::unknown_field(
                        unknown,
                        &[
                            "type",
                            "min_length",
                            "max_length",
                            "format",
                            "choices",
                            "default",
                            "minimum",
                            "maximum",
                            "min_items",
                            "max_items",
                            "schema",
                        ],
                    ));
                }
            }
        }

        let tag = kind_tag.ok_or_else(|| de::Error::missing_field("type"))?;
        match tag.as_str() {
            "string" => {
                reject_present_for_variant(
                    minimum_num.is_some() || minimum_int.is_some(),
                    "minimum",
                    "string",
                )?;
                reject_present_for_variant(
                    maximum_num.is_some() || maximum_int.is_some(),
                    "maximum",
                    "string",
                )?;
                reject_present_for_variant(min_items.is_some(), "min_items", "string")?;
                reject_present_for_variant(max_items.is_some(), "max_items", "string")?;
                reject_present_for_variant(group_schema.is_some(), "schema", "string")?;
                let default = match default_val {
                    None | Some(BoundedDefaultValue::Null) => None,
                    Some(BoundedDefaultValue::String(text)) => Some(text),
                    Some(_) => {
                        return Err(de::Error::custom(
                            "invalid `default` type for `string` field",
                        ));
                    }
                };
                Ok(ElicitationFieldKind::String {
                    min_length: min_length.flatten(),
                    max_length: max_length.flatten(),
                    format: format.flatten(),
                    choices: choices.unwrap_or_default(),
                    default,
                })
            }
            "number" => {
                reject_present_for_variant(min_length.is_some(), "min_length", "number")?;
                reject_present_for_variant(max_length.is_some(), "max_length", "number")?;
                reject_present_for_variant(format.is_some(), "format", "number")?;
                reject_present_for_variant(choices.is_some(), "choices", "number")?;
                reject_present_for_variant(min_items.is_some(), "min_items", "number")?;
                reject_present_for_variant(max_items.is_some(), "max_items", "number")?;
                reject_present_for_variant(group_schema.is_some(), "schema", "number")?;
                let default = match default_val {
                    None | Some(BoundedDefaultValue::Null) => None,
                    Some(BoundedDefaultValue::Float(val)) => Some(val),
                    Some(BoundedDefaultValue::Int(val)) => serde_json::Number::from(val).as_f64(),
                    Some(BoundedDefaultValue::Uint(val)) => serde_json::Number::from(val).as_f64(),
                    Some(_) => {
                        return Err(de::Error::custom(
                            "invalid `default` type for `number` field",
                        ));
                    }
                };
                Ok(ElicitationFieldKind::Number {
                    minimum: minimum_num.flatten(),
                    maximum: maximum_num.flatten(),
                    default,
                })
            }
            "integer" => {
                reject_present_for_variant(min_length.is_some(), "min_length", "integer")?;
                reject_present_for_variant(max_length.is_some(), "max_length", "integer")?;
                reject_present_for_variant(format.is_some(), "format", "integer")?;
                reject_present_for_variant(choices.is_some(), "choices", "integer")?;
                reject_present_for_variant(min_items.is_some(), "min_items", "integer")?;
                reject_present_for_variant(max_items.is_some(), "max_items", "integer")?;
                reject_present_for_variant(group_schema.is_some(), "schema", "integer")?;
                if minimum_num.flatten().is_some() && minimum_int.is_none() {
                    return Err(de::Error::custom("integer `minimum` must be an integer"));
                }
                if maximum_num.flatten().is_some() && maximum_int.is_none() {
                    return Err(de::Error::custom("integer `maximum` must be an integer"));
                }
                let default = match default_val {
                    None | Some(BoundedDefaultValue::Null) => None,
                    Some(BoundedDefaultValue::Int(val)) => Some(val),
                    Some(BoundedDefaultValue::Uint(val)) => Some(
                        i64::try_from(val)
                            .map_err(|_| de::Error::custom("default integer out of i64 range"))?,
                    ),
                    Some(_) => {
                        return Err(de::Error::custom(
                            "invalid `default` type for `integer` field",
                        ));
                    }
                };
                Ok(ElicitationFieldKind::Integer {
                    minimum: minimum_int.flatten(),
                    maximum: maximum_int.flatten(),
                    default,
                })
            }
            "boolean" => {
                reject_present_for_variant(min_length.is_some(), "min_length", "boolean")?;
                reject_present_for_variant(max_length.is_some(), "max_length", "boolean")?;
                reject_present_for_variant(format.is_some(), "format", "boolean")?;
                reject_present_for_variant(choices.is_some(), "choices", "boolean")?;
                reject_present_for_variant(
                    minimum_num.is_some() || minimum_int.is_some(),
                    "minimum",
                    "boolean",
                )?;
                reject_present_for_variant(
                    maximum_num.is_some() || maximum_int.is_some(),
                    "maximum",
                    "boolean",
                )?;
                reject_present_for_variant(min_items.is_some(), "min_items", "boolean")?;
                reject_present_for_variant(max_items.is_some(), "max_items", "boolean")?;
                reject_present_for_variant(group_schema.is_some(), "schema", "boolean")?;
                let default = match default_val {
                    None | Some(BoundedDefaultValue::Null) => None,
                    Some(BoundedDefaultValue::Bool(flag)) => Some(flag),
                    Some(_) => {
                        return Err(de::Error::custom(
                            "invalid `default` type for `boolean` field",
                        ));
                    }
                };
                Ok(ElicitationFieldKind::Boolean { default })
            }
            "multi_select" => {
                reject_present_for_variant(min_length.is_some(), "min_length", "multi_select")?;
                reject_present_for_variant(max_length.is_some(), "max_length", "multi_select")?;
                reject_present_for_variant(format.is_some(), "format", "multi_select")?;
                reject_present_for_variant(
                    minimum_num.is_some() || minimum_int.is_some(),
                    "minimum",
                    "multi_select",
                )?;
                reject_present_for_variant(
                    maximum_num.is_some() || maximum_int.is_some(),
                    "maximum",
                    "multi_select",
                )?;
                reject_present_for_variant(group_schema.is_some(), "schema", "multi_select")?;
                let choices = choices.ok_or_else(|| de::Error::missing_field("choices"))?;
                let default = match default_val {
                    None | Some(BoundedDefaultValue::Null) => Vec::new(),
                    Some(BoundedDefaultValue::StringList(list)) => list,
                    Some(_) => {
                        return Err(de::Error::custom(
                            "invalid `default` type for `multi_select` field",
                        ));
                    }
                };
                Ok(ElicitationFieldKind::MultiSelect {
                    min_items: min_items.flatten(),
                    max_items: max_items.flatten(),
                    choices,
                    default,
                })
            }
            "group" => {
                reject_present_for_variant(min_length.is_some(), "min_length", "group")?;
                reject_present_for_variant(max_length.is_some(), "max_length", "group")?;
                reject_present_for_variant(format.is_some(), "format", "group")?;
                reject_present_for_variant(choices.is_some(), "choices", "group")?;
                reject_present_for_variant(default_val.is_some(), "default", "group")?;
                reject_present_for_variant(
                    minimum_num.is_some() || minimum_int.is_some(),
                    "minimum",
                    "group",
                )?;
                reject_present_for_variant(
                    maximum_num.is_some() || maximum_int.is_some(),
                    "maximum",
                    "group",
                )?;
                reject_present_for_variant(min_items.is_some(), "min_items", "group")?;
                reject_present_for_variant(max_items.is_some(), "max_items", "group")?;
                let schema = group_schema.ok_or_else(|| de::Error::missing_field("schema"))?;
                Ok(ElicitationFieldKind::Group {
                    schema: Box::new(schema),
                })
            }
            unknown => Err(de::Error::unknown_variant(
                unknown,
                &[
                    "string",
                    "number",
                    "integer",
                    "boolean",
                    "multi_select",
                    "group",
                ],
            )),
        }
    }
}

enum BoundedDefaultValue {
    Null,
    String(String),
    Float(f64),
    Int(i64),
    Uint(u64),
    Bool(bool),
    StringList(Vec<String>),
}

struct BoundedDefaultSeed;

impl<'de> DeserializeSeed<'de> for BoundedDefaultSeed {
    type Value = BoundedDefaultValue;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for BoundedDefaultSeed {
    type Value = BoundedDefaultValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded primitive or string-array default value")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(BoundedDefaultValue::Null)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(BoundedDefaultValue::Null)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(BoundedDefaultValue::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(BoundedDefaultValue::Int(v))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(BoundedDefaultValue::Uint(v))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
        Ok(BoundedDefaultValue::Float(v))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if v.len() > MAX_ELICITATION_RESPONSE_VALUE_BYTES {
            return Err(de::Error::custom(format!(
                "schema limit exceeded for `elicitation.field.default`: max {MAX_ELICITATION_RESPONSE_VALUE_BYTES}"
            )));
        }
        Ok(BoundedDefaultValue::String(v.to_owned()))
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let items = BoundedStringSeqSeed {
            max_items: MAX_ELICITATION_CHOICES,
            max_item_bytes: MAX_ELICITATION_FIELD_TEXT_BYTES,
            field: "elicitation.field.multi_select.default",
        }
        .visit_seq(seq)?;
        Ok(BoundedDefaultValue::StringList(items))
    }
}

enum NumberOrInt {
    Int(i64),
    Uint(u64),
    Float(f64),
}

impl<'de> Deserialize<'de> for NumberOrInt {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct NumVisitor;

        impl Visitor<'_> for NumVisitor {
            type Value = NumberOrInt;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a finite integer or floating-point number")
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(NumberOrInt::Int(v))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(NumberOrInt::Uint(v))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(NumberOrInt::Float(v))
            }
        }

        deserializer.deserialize_any(NumVisitor)
    }
}

pub(super) struct BoundedStringSeed {
    pub(super) max_bytes: usize,
    pub(super) field: &'static str,
}

impl<'de> DeserializeSeed<'de> for BoundedStringSeed {
    type Value = String;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for BoundedStringSeed {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "a string of at most {} bytes for `{}`",
            self.max_bytes, self.field
        )
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if v.len() > self.max_bytes {
            return Err(de::Error::custom(format!(
                "schema limit exceeded for `{}`: max {}",
                self.field, self.max_bytes
            )));
        }
        Ok(v.to_owned())
    }
}

struct OptionalBoundedStringSeed {
    max_bytes: usize,
    field: &'static str,
}

impl<'de> DeserializeSeed<'de> for OptionalBoundedStringSeed {
    type Value = Option<String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_option(self)
    }
}

impl<'de> Visitor<'de> for OptionalBoundedStringSeed {
    type Value = Option<String>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "an optional string of at most {} bytes for `{}`",
            self.max_bytes, self.field
        )
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        BoundedStringSeed {
            max_bytes: self.max_bytes,
            field: self.field,
        }
        .deserialize(deserializer)
        .map(Some)
    }
}

pub(super) struct BoundedStringSeqSeed {
    pub(super) max_items: usize,
    pub(super) max_item_bytes: usize,
    pub(super) field: &'static str,
}

impl<'de> DeserializeSeed<'de> for BoundedStringSeqSeed {
    type Value = Vec<String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for BoundedStringSeqSeed {
    type Value = Vec<String>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "a sequence of at most {} strings for `{}`",
            self.max_items, self.field
        )
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(self.max_items));
        while items.len() < self.max_items {
            let Some(item) = seq.next_element_seed(BoundedStringSeed {
                max_bytes: self.max_item_bytes,
                field: self.field,
            })?
            else {
                return Ok(items);
            };
            items.push(item);
        }
        if seq.next_element::<IgnoredAny>()?.is_some() {
            return Err(de::Error::custom(format!(
                "schema limit exceeded for `{}`: max {}",
                self.field, self.max_items
            )));
        }
        Ok(items)
    }
}

struct BoundedSeqSeed<T> {
    max_items: usize,
    label: &'static str,
    marker: PhantomData<T>,
}

impl<'de, T> DeserializeSeed<'de> for BoundedSeqSeed<T>
where
    T: Deserialize<'de>,
{
    type Value = Vec<T>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(self)
    }
}

impl<'de, T> Visitor<'de> for BoundedSeqSeed<T>
where
    T: Deserialize<'de>,
{
    type Value = Vec<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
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

pub(super) fn reject_duplicate<E>(is_present: bool, field: &'static str) -> Result<(), E>
where
    E: de::Error,
{
    if is_present {
        return Err(de::Error::duplicate_field(field));
    }
    Ok(())
}

fn reject_present_for_variant<E>(
    is_present: bool,
    field: &'static str,
    variant: &'static str,
) -> Result<(), E>
where
    E: de::Error,
{
    if is_present {
        return Err(de::Error::custom(format!(
            "unexpected field `{field}` for elicitation field kind `{variant}`"
        )));
    }
    Ok(())
}
