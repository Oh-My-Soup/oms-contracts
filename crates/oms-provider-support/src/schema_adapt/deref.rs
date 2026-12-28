//! Bounded local JSON Schema `$ref` dereferencing with explicit cycle and remote-ref guards.

use serde_json::{Map, Value};

use super::{SchemaAdaptError, SchemaAdaptLimits, value_kind_name};

const SCHEMA_MAP_KEYS: &[&str] = &[
    "properties",
    "patternProperties",
    "dependencies",
    "dependentSchemas",
];

const SCHEMA_ARRAY_KEYS: &[&str] = &["anyOf", "oneOf", "allOf", "prefixItems"];

const SCHEMA_VALUE_KEYS: &[&str] = &[
    "items",
    "additionalItems",
    "contains",
    "contentSchema",
    "propertyNames",
    "if",
    "then",
    "else",
    "not",
    "additionalProperties",
    "unevaluatedItems",
    "unevaluatedProperties",
];

/// Non-validating JSON Schema metadata and core keywords that can safely merge onto an
/// inlined `$ref` target without altering or widening validation semantics.
const NON_VALIDATING_REF_SIBLING_KEYS: &[&str] = &[
    "title",
    "description",
    "default",
    "examples",
    "$comment",
    "$schema",
    "deprecated",
    "readOnly",
    "writeOnly",
];

pub(crate) struct SchemaBudget {
    nodes: usize,
    max_nodes: usize,
    estimated_bytes: usize,
    max_output_bytes: usize,
}

impl SchemaBudget {
    pub(crate) const fn new(limits: SchemaAdaptLimits) -> Self {
        Self {
            nodes: 0,
            max_nodes: limits.max_nodes,
            estimated_bytes: 0,
            max_output_bytes: limits.max_output_bytes,
        }
    }

    pub(crate) fn charge_node(&mut self, extra_bytes: usize) -> Result<(), SchemaAdaptError> {
        let next_nodes = self
            .nodes
            .checked_add(1)
            .ok_or(SchemaAdaptError::NodeLimitExceeded {
                max_nodes: self.max_nodes,
            })?;
        if next_nodes > self.max_nodes {
            return Err(SchemaAdaptError::NodeLimitExceeded {
                max_nodes: self.max_nodes,
            });
        }
        self.nodes = next_nodes;
        self.charge_bytes(extra_bytes)
    }

    pub(crate) fn charge_bytes(&mut self, extra_bytes: usize) -> Result<(), SchemaAdaptError> {
        let next_bytes = self.estimated_bytes.checked_add(extra_bytes).ok_or(
            SchemaAdaptError::OutputSizeLimitExceeded {
                max_bytes: self.max_output_bytes,
                actual_bytes: usize::MAX,
            },
        )?;
        if next_bytes > self.max_output_bytes {
            return Err(SchemaAdaptError::OutputSizeLimitExceeded {
                max_bytes: self.max_output_bytes,
                actual_bytes: next_bytes,
            });
        }
        self.estimated_bytes = next_bytes;
        Ok(())
    }

    pub(crate) fn charge_opaque_value(
        &mut self,
        value: &Value,
        depth: usize,
        max_depth: usize,
    ) -> Result<(), SchemaAdaptError> {
        if depth > max_depth {
            return Err(SchemaAdaptError::MaxDepthExceeded { max_depth });
        }
        match value {
            Value::Null => self.charge_node(4),
            Value::Bool(flag) => self.charge_node(if *flag { 4 } else { 5 }),
            Value::Number(number) => self.charge_node(number.to_string().len()),
            Value::String(text) => self.charge_node(text.len().saturating_add(2)),
            Value::Array(items) => {
                self.charge_node(2)?;
                let next_depth = depth
                    .checked_add(1)
                    .ok_or(SchemaAdaptError::MaxDepthExceeded { max_depth })?;
                for item in items {
                    self.charge_opaque_value(item, next_depth, max_depth)?;
                }
                Ok(())
            }
            Value::Object(entries) => {
                self.charge_node(2)?;
                let next_depth = depth
                    .checked_add(1)
                    .ok_or(SchemaAdaptError::MaxDepthExceeded { max_depth })?;
                for (key, entry_value) in entries {
                    self.charge_bytes(key.len().saturating_add(3))?;
                    self.charge_opaque_value(entry_value, next_depth, max_depth)?;
                }
                Ok(())
            }
        }
    }
}

pub(crate) fn dereference_root(
    schema: &Value,
    limits: SchemaAdaptLimits,
) -> Result<Value, SchemaAdaptError> {
    let Some(root_map) = schema.as_object() else {
        return Err(SchemaAdaptError::NonObjectRoot {
            actual_kind: value_kind_name(schema),
        });
    };
    let mut visiting = Vec::new();
    let mut budget = SchemaBudget::new(limits);
    dereference_node(schema, root_map, &mut visiting, 0, limits, &mut budget)
}

fn dereference_node(
    node: &Value,
    root: &Map<String, Value>,
    visiting: &mut Vec<String>,
    depth: usize,
    limits: SchemaAdaptLimits,
    budget: &mut SchemaBudget,
) -> Result<Value, SchemaAdaptError> {
    if depth > limits.max_depth {
        return Err(SchemaAdaptError::MaxDepthExceeded {
            max_depth: limits.max_depth,
        });
    }

    let Some(object) = node.as_object() else {
        budget.charge_opaque_value(node, depth, limits.max_depth)?;
        return Ok(node.clone());
    };
    budget.charge_node(2)?;

    if let Some(ref_value) = object.get("$ref") {
        let Some(ref_str) = ref_value.as_str() else {
            return Err(SchemaAdaptError::InvalidRefPointer {
                reference: ref_value.to_string(),
                reason: "`$ref` value must be a JSON string".to_owned(),
            });
        };
        let segments = parse_local_ref_pointer(ref_str)?;
        if visiting.iter().any(|active| active == ref_str) {
            return Err(SchemaAdaptError::RefCycleDetected {
                reference: ref_str.to_owned(),
            });
        }
        let target = resolve_local_pointer(root, ref_str, &segments)?;
        let next_depth = depth
            .checked_add(1)
            .ok_or(SchemaAdaptError::MaxDepthExceeded {
                max_depth: limits.max_depth,
            })?;

        visiting.push(ref_str.to_owned());
        let resolved_result = dereference_node(target, root, visiting, next_depth, limits, budget);
        visiting.pop();
        let inlined = resolved_result?;

        let mut siblings = Map::new();
        for (key, value) in object {
            if key == "$ref" || key == "$defs" || key == "definitions" {
                continue;
            }
            budget.charge_bytes(key.len().saturating_add(3))?;
            let deref_value =
                dereference_keyword(key, value, root, visiting, next_depth, limits, budget)?;
            siblings.insert(key.clone(), deref_value);
        }
        if siblings.is_empty() {
            return Ok(inlined);
        }

        let only_non_validating_siblings = siblings
            .keys()
            .all(|key| NON_VALIDATING_REF_SIBLING_KEYS.contains(&key.as_str()));
        if only_non_validating_siblings {
            if let Value::Object(mut merged) = inlined {
                merged.extend(siblings);
                return Ok(Value::Object(merged));
            }
        }

        budget.charge_node(10)?;
        budget.charge_node(2)?;
        let mut conjunctive = Map::new();
        conjunctive.insert(
            "allOf".to_owned(),
            Value::Array(vec![inlined, Value::Object(siblings)]),
        );
        return Ok(Value::Object(conjunctive));
    }

    let next_depth = depth
        .checked_add(1)
        .ok_or(SchemaAdaptError::MaxDepthExceeded {
            max_depth: limits.max_depth,
        })?;
    let mut output = Map::new();
    for (key, value) in object {
        if key == "$defs" || key == "definitions" {
            continue;
        }
        budget.charge_bytes(key.len().saturating_add(3))?;
        let deref_value =
            dereference_keyword(key, value, root, visiting, next_depth, limits, budget)?;
        output.insert(key.clone(), deref_value);
    }
    Ok(Value::Object(output))
}

fn dereference_keyword(
    key: &str,
    value: &Value,
    root: &Map<String, Value>,
    visiting: &mut Vec<String>,
    depth: usize,
    limits: SchemaAdaptLimits,
    budget: &mut SchemaBudget,
) -> Result<Value, SchemaAdaptError> {
    if SCHEMA_MAP_KEYS.contains(&key) {
        if let Some(map) = value.as_object() {
            if depth > limits.max_depth {
                return Err(SchemaAdaptError::MaxDepthExceeded {
                    max_depth: limits.max_depth,
                });
            }
            budget.charge_node(2)?;
            let mut output = Map::new();
            for (entry_name, entry_schema) in map {
                budget.charge_bytes(entry_name.len().saturating_add(3))?;
                let deref_entry = if key == "dependencies" && !entry_schema.is_object() {
                    budget.charge_opaque_value(entry_schema, depth, limits.max_depth)?;
                    entry_schema.clone()
                } else {
                    dereference_node(entry_schema, root, visiting, depth, limits, budget)?
                };
                output.insert(entry_name.clone(), deref_entry);
            }
            return Ok(Value::Object(output));
        }
    }

    if (SCHEMA_ARRAY_KEYS.contains(&key) || key == "items") && value.is_array() {
        if depth > limits.max_depth {
            return Err(SchemaAdaptError::MaxDepthExceeded {
                max_depth: limits.max_depth,
            });
        }
        budget.charge_node(2)?;
        let items = value.as_array().map_or(&[][..], Vec::as_slice);
        let mut output = Vec::with_capacity(items.len());
        for item in items {
            output.push(dereference_node(
                item, root, visiting, depth, limits, budget,
            )?);
        }
        return Ok(Value::Array(output));
    }

    if SCHEMA_VALUE_KEYS.contains(&key) && value.is_object() {
        return dereference_node(value, root, visiting, depth, limits, budget);
    }

    budget.charge_opaque_value(value, depth, limits.max_depth)?;
    Ok(value.clone())
}

fn parse_local_ref_pointer(reference: &str) -> Result<Vec<String>, SchemaAdaptError> {
    if !reference.starts_with('#') {
        return Err(SchemaAdaptError::RemoteRefRejected {
            reference: reference.to_owned(),
        });
    }
    if reference == "#" {
        return Err(SchemaAdaptError::RefCycleDetected {
            reference: reference.to_owned(),
        });
    }
    let Some(rest) = reference.strip_prefix("#/") else {
        return Err(SchemaAdaptError::InvalidRefPointer {
            reference: reference.to_owned(),
            reason: "local `$ref` pointer must start with `#/`".to_owned(),
        });
    };

    let mut segments = Vec::new();
    for raw_segment in rest.split('/') {
        let decoded = decode_pointer_segment(reference, raw_segment)?;
        segments.push(decoded);
    }
    Ok(segments)
}

fn decode_pointer_segment(reference: &str, raw_segment: &str) -> Result<String, SchemaAdaptError> {
    let mut decoded = String::with_capacity(raw_segment.len());
    let mut chars = raw_segment.chars();
    while let Some(ch) = chars.next() {
        if ch != '~' {
            decoded.push(ch);
            continue;
        }
        match chars.next() {
            Some('0') => decoded.push('~'),
            Some('1') => decoded.push('/'),
            Some(other) => {
                return Err(SchemaAdaptError::InvalidRefPointer {
                    reference: reference.to_owned(),
                    reason: format!("invalid JSON Pointer escape `~{other}`"),
                });
            }
            None => {
                return Err(SchemaAdaptError::InvalidRefPointer {
                    reference: reference.to_owned(),
                    reason: "dangling `~` escape at end of JSON Pointer segment".to_owned(),
                });
            }
        }
    }
    Ok(decoded)
}

fn resolve_local_pointer<'a>(
    root: &'a Map<String, Value>,
    reference: &str,
    segments: &[String],
) -> Result<&'a Value, SchemaAdaptError> {
    let mut cursor: Option<&Value> = None;
    for (index, segment) in segments.iter().enumerate() {
        let next = if index == 0 {
            root.get(segment)
        } else {
            match cursor {
                Some(Value::Object(map)) => map.get(segment),
                Some(Value::Array(items)) => segment
                    .parse::<usize>()
                    .ok()
                    .and_then(|item_index| items.get(item_index)),
                _ => None,
            }
        };
        let Some(found) = next else {
            return Err(SchemaAdaptError::UnresolvedRef {
                reference: reference.to_owned(),
            });
        };
        cursor = Some(found);
    }

    let Some(target) = cursor else {
        return Err(SchemaAdaptError::UnresolvedRef {
            reference: reference.to_owned(),
        });
    };
    if !target.is_object() {
        return Err(SchemaAdaptError::InvalidRefPointer {
            reference: reference.to_owned(),
            reason: format!(
                "referenced definition must be a JSON object, got {}",
                value_kind_name(target)
            ),
        });
    }
    Ok(target)
}
