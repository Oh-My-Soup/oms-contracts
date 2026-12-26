//! `OpenAI` strict-mode JSON Schema sanitization and structural enforcement.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use super::{SchemaAdaptError, SchemaAdaptLimits, deref::SchemaBudget};

const NON_STRUCTURAL_STRICT_KEYS: &[&str] = &[
    "format",
    "pattern",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "minItems",
    "maxItems",
    "uniqueItems",
    "multipleOf",
    "$schema",
    "$id",
    "$anchor",
    "examples",
    "default",
    "title",
    "$comment",
    "if",
    "then",
    "else",
    "not",
    "unevaluatedProperties",
    "unevaluatedItems",
    "patternProperties",
    "propertyNames",
    "contains",
    "minContains",
    "maxContains",
    "dependentRequired",
    "dependentSchemas",
    "dependencies",
    "contentEncoding",
    "contentMediaType",
    "contentSchema",
    "deprecated",
    "readOnly",
    "writeOnly",
    "minProperties",
    "maxProperties",
    "$dynamicRef",
    "$dynamicAnchor",
    "x-mcp-header",
    "x-oms-path",
];

const COMBINATOR_KEYS: &[&str] = &["anyOf", "allOf", "oneOf"];

pub(crate) fn adapt_openai_strict(
    schema: &Value,
    limits: SchemaAdaptLimits,
    budget: &mut SchemaBudget,
) -> Result<Value, SchemaAdaptError> {
    let Some(root_obj) = schema.as_object() else {
        return Err(SchemaAdaptError::UnrepresentableStrictNode {
            path: "$".to_owned(),
            reason: "root schema must be a JSON object".to_owned(),
        });
    };
    let sanitized = sanitize_strict_node(root_obj, 0, limits, budget)?;
    let enforced = enforce_strict_node(&sanitized, "$", 0, limits, budget)?;
    Ok(Value::Object(enforced))
}

fn sanitize_strict_node(
    node: &Map<String, Value>,
    depth: usize,
    limits: SchemaAdaptLimits,
    budget: &mut SchemaBudget,
) -> Result<Map<String, Value>, SchemaAdaptError> {
    if depth > limits.max_depth {
        return Err(SchemaAdaptError::MaxDepthExceeded {
            max_depth: limits.max_depth,
        });
    }
    budget.charge_node(2)?;
    let next_depth = depth
        .checked_add(1)
        .ok_or(SchemaAdaptError::MaxDepthExceeded {
            max_depth: limits.max_depth,
        })?;

    if let Some(Value::Array(all_of_items)) = node.get("allOf") {
        if let [Value::Object(sole)] = all_of_items.as_slice() {
            let mut merged = node.clone();
            merged.remove("allOf");
            for (key, value) in sole {
                merged.insert(key.clone(), value.clone());
            }
            return sanitize_strict_node(&merged, next_depth, limits, budget);
        }
    }

    if let Some(Value::Array(type_items)) = node.get("type") {
        let type_variants: Vec<&str> = type_items.iter().filter_map(Value::as_str).collect();
        let mut without_type = node.clone();
        without_type.remove("type");
        let mut sanitized_base = sanitize_strict_node(&without_type, next_depth, limits, budget)?;
        if type_variants.is_empty() {
            return Ok(sanitized_base);
        }
        let hoisted_description = sanitized_base.remove("description");
        let mut variants = Vec::with_capacity(type_variants.len());
        for variant_type in type_variants {
            let mut branch = sanitized_base.clone();
            branch.insert("type".to_owned(), Value::String(variant_type.to_owned()));
            if variant_type != "object" {
                branch.remove("properties");
                branch.remove("required");
                branch.remove("additionalProperties");
            }
            if variant_type != "array" {
                branch.remove("items");
                branch.remove("prefixItems");
            }
            let sanitized_branch = sanitize_strict_node(&branch, next_depth, limits, budget)?;
            variants.push(Value::Object(sanitized_branch));
        }
        if variants.len() == 1 {
            if let Some(Value::Object(mut sole)) = variants.pop() {
                if let Some(description) = hoisted_description {
                    sole.entry("description".to_owned()).or_insert(description);
                }
                return Ok(sole);
            }
        }
        let mut union = Map::new();
        union.insert("anyOf".to_owned(), Value::Array(variants));
        if let Some(description) = hoisted_description {
            union.insert("description".to_owned(), description);
        }
        return Ok(union);
    }

    let mut sanitized = Map::new();
    for (key, value) in node {
        if NON_STRUCTURAL_STRICT_KEYS.contains(&key.as_str())
            || key == "type"
            || key == "const"
            || key == "nullable"
            || key == "additionalProperties"
        {
            continue;
        }

        if key == "properties" {
            if let Some(props) = value.as_object() {
                let mut clean_props = Map::new();
                for (prop_name, prop_schema) in props {
                    let clean_prop = match prop_schema.as_object() {
                        Some(prop_obj) => Value::Object(sanitize_strict_node(
                            prop_obj, next_depth, limits, budget,
                        )?),
                        None => prop_schema.clone(),
                    };
                    clean_props.insert(prop_name.clone(), clean_prop);
                }
                sanitized.insert("properties".to_owned(), Value::Object(clean_props));
                continue;
            }
        }

        if key == "items" {
            let clean_items = match value {
                Value::Object(item_obj) => {
                    Value::Object(sanitize_strict_node(item_obj, next_depth, limits, budget)?)
                }
                Value::Array(tuple_items) => {
                    let mut out = Vec::with_capacity(tuple_items.len());
                    for entry in tuple_items {
                        let clean = match entry.as_object() {
                            Some(entry_obj) => Value::Object(sanitize_strict_node(
                                entry_obj, next_depth, limits, budget,
                            )?),
                            None => entry.clone(),
                        };
                        out.push(clean);
                    }
                    Value::Array(out)
                }
                other => other.clone(),
            };
            sanitized.insert("items".to_owned(), clean_items);
            continue;
        }

        if key == "prefixItems" || COMBINATOR_KEYS.contains(&key.as_str()) {
            if let Some(entries) = value.as_array() {
                let mut out = Vec::with_capacity(entries.len());
                for entry in entries {
                    let clean = match entry.as_object() {
                        Some(entry_obj) => Value::Object(sanitize_strict_node(
                            entry_obj, next_depth, limits, budget,
                        )?),
                        None => entry.clone(),
                    };
                    out.push(clean);
                }
                sanitized.insert(key.clone(), Value::Array(out));
                continue;
            }
        }

        if key == "description" {
            if let (Some(description_text), Some(default_val)) =
                (value.as_str(), node.get("default"))
            {
                let formatted = match default_val.as_str() {
                    Some(text) => text.to_owned(),
                    None => default_val.to_string(),
                };
                let updated = if description_text.contains("(default:") {
                    description_text.to_owned()
                } else {
                    format!("{description_text} (default: {formatted})")
                };
                sanitized.insert("description".to_owned(), Value::String(updated));
                continue;
            }
        }

        sanitized.insert(key.clone(), value.clone());
    }

    if let Some(const_val) = node.get("const") {
        let mut enum_values = match sanitized.get("enum") {
            Some(Value::Array(existing)) => existing.clone(),
            _ => Vec::new(),
        };
        if !enum_values.iter().any(|existing| existing == const_val) {
            enum_values.push(const_val.clone());
        }
        sanitized.insert("enum".to_owned(), Value::Array(enum_values));
    }

    if let Some(Value::String(scalar_type)) = node.get("type") {
        sanitized.insert("type".to_owned(), Value::String(scalar_type.clone()));
    }

    if !sanitized.contains_key("type") && sanitized.get("properties").is_some_and(Value::is_object)
    {
        sanitized.insert("type".to_owned(), Value::String("object".to_owned()));
    }

    if !sanitized.contains_key("type")
        && (sanitized.contains_key("items") || sanitized.contains_key("prefixItems"))
    {
        sanitized.insert("type".to_owned(), Value::String("array".to_owned()));
    }

    if !sanitized.contains_key("type") {
        if let Some(inferred) = infer_primitive_type_from_enum(&sanitized) {
            sanitized.insert("type".to_owned(), Value::String(inferred.to_owned()));
        }
    }

    if node.get("nullable") == Some(&Value::Bool(true)) {
        let description = sanitized.remove("description");
        let mut wrapper = Map::new();
        wrapper.insert(
            "anyOf".to_owned(),
            Value::Array(vec![Value::Object(sanitized), json!({ "type": "null" })]),
        );
        if let Some(desc) = description {
            wrapper.insert("description".to_owned(), desc);
        }
        return Ok(wrapper);
    }

    Ok(sanitized)
}

fn enforce_strict_node(
    node: &Map<String, Value>,
    path: &str,
    depth: usize,
    limits: SchemaAdaptLimits,
    budget: &mut SchemaBudget,
) -> Result<Map<String, Value>, SchemaAdaptError> {
    if depth > limits.max_depth {
        return Err(SchemaAdaptError::MaxDepthExceeded {
            max_depth: limits.max_depth,
        });
    }
    budget.charge_node(2)?;
    let next_depth = depth
        .checked_add(1)
        .ok_or(SchemaAdaptError::MaxDepthExceeded {
            max_depth: limits.max_depth,
        })?;

    let mut result = node.clone();

    if result.get("type").and_then(Value::as_str) == Some("object") {
        result.insert("additionalProperties".to_owned(), Value::Bool(false));

        let original_required: BTreeSet<String> = result
            .get("required")
            .and_then(Value::as_array)
            .map_or_default(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            });

        let raw_properties = result
            .get("properties")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();

        let mut strict_properties = Map::new();
        let mut all_required = Vec::with_capacity(raw_properties.len());

        for (prop_name, prop_value) in raw_properties {
            let prop_path = format!("{path}.properties.{prop_name}");
            let processed_value = match prop_value.as_object() {
                Some(prop_obj) => Value::Object(enforce_strict_node(
                    prop_obj, &prop_path, next_depth, limits, budget,
                )?),
                None => {
                    return Err(SchemaAdaptError::UnrepresentableStrictNode {
                        path: prop_path,
                        reason: "property schema must be a JSON object".to_owned(),
                    });
                }
            };

            let final_prop = if original_required.contains(&prop_name) {
                processed_value
            } else {
                make_property_nullable(processed_value)
            };

            all_required.push(Value::String(prop_name.clone()));
            strict_properties.insert(prop_name, final_prop);
        }

        result.insert("properties".to_owned(), Value::Object(strict_properties));
        result.insert("required".to_owned(), Value::Array(all_required));
    }

    if let Some(items_val) = result.get("items").cloned() {
        let enforced_items = match items_val {
            Value::Object(item_obj) => Value::Object(enforce_strict_node(
                &item_obj,
                &format!("{path}.items"),
                next_depth,
                limits,
                budget,
            )?),
            Value::Array(tuple_items) => {
                let mut out = Vec::with_capacity(tuple_items.len());
                for (index, entry) in tuple_items.iter().enumerate() {
                    let entry_path = format!("{path}.items[{index}]");
                    let Some(entry_obj) = entry.as_object() else {
                        return Err(SchemaAdaptError::UnrepresentableStrictNode {
                            path: entry_path,
                            reason: "tuple item schema must be a JSON object".to_owned(),
                        });
                    };
                    out.push(Value::Object(enforce_strict_node(
                        entry_obj,
                        &entry_path,
                        next_depth,
                        limits,
                        budget,
                    )?));
                }
                Value::Array(out)
            }
            _ => {
                return Err(SchemaAdaptError::UnrepresentableStrictNode {
                    path: format!("{path}.items"),
                    reason: "`items` must be a schema object or array of schema objects".to_owned(),
                });
            }
        };
        result.insert("items".to_owned(), enforced_items);
    }

    if let Some(Value::Array(prefix_items)) = result.get("prefixItems").cloned() {
        let mut out = Vec::with_capacity(prefix_items.len());
        for (index, entry) in prefix_items.iter().enumerate() {
            let entry_path = format!("{path}.prefixItems[{index}]");
            let Some(entry_obj) = entry.as_object() else {
                return Err(SchemaAdaptError::UnrepresentableStrictNode {
                    path: entry_path,
                    reason: "prefixItems entry must be a JSON object".to_owned(),
                });
            };
            out.push(Value::Object(enforce_strict_node(
                entry_obj,
                &entry_path,
                next_depth,
                limits,
                budget,
            )?));
        }
        result.insert("prefixItems".to_owned(), Value::Array(out));
    }

    for combiner in COMBINATOR_KEYS {
        if let Some(Value::Array(branches)) = result.get(*combiner).cloned() {
            let mut out = Vec::with_capacity(branches.len());
            for (index, branch) in branches.iter().enumerate() {
                let branch_path = format!("{path}.{combiner}[{index}]");
                let Some(branch_obj) = branch.as_object() else {
                    return Err(SchemaAdaptError::UnrepresentableStrictNode {
                        path: branch_path,
                        reason: "combinator branch must be a JSON object".to_owned(),
                    });
                };
                out.push(Value::Object(enforce_strict_node(
                    branch_obj,
                    &branch_path,
                    next_depth,
                    limits,
                    budget,
                )?));
            }
            result.insert((*combiner).to_owned(), Value::Array(out));
        }
    }

    if let Some(Value::Array(any_of)) = result.get("anyOf").cloned() {
        if any_of.iter().any(is_pure_any_of_node) {
            let mut flattened = Vec::new();
            for branch in any_of {
                if let Value::Object(mut branch_obj) = branch {
                    if is_pure_any_of_map(&branch_obj) {
                        if let Some(Value::Array(inner_branches)) = branch_obj.remove("anyOf") {
                            flattened.extend(inner_branches);
                        }
                        if let Some(desc) = branch_obj.remove("description") {
                            result.entry("description".to_owned()).or_insert(desc);
                        }
                        continue;
                    }
                    flattened.push(Value::Object(branch_obj));
                } else {
                    flattened.push(branch);
                }
            }
            result.insert("anyOf".to_owned(), Value::Array(flattened));
        }
    }

    if !result.contains_key("type") {
        if let Some(inferred) = infer_primitive_type_from_enum(&result) {
            result.insert("type".to_owned(), Value::String(inferred.to_owned()));
        }
    }

    let has_combinator = COMBINATOR_KEYS
        .iter()
        .any(|key| result.get(*key).is_some_and(Value::is_array));
    if !result.contains_key("type") && !has_combinator {
        return Err(SchemaAdaptError::UnrepresentableStrictNode {
            path: path.to_owned(),
            reason: "schema node has no `type` or combinator (`anyOf`/`oneOf`/`allOf`)".to_owned(),
        });
    }

    Ok(result)
}

fn make_property_nullable(processed: Value) -> Value {
    let Value::Object(mut prop_map) = processed else {
        return json!({ "anyOf": [processed, { "type": "null" }] });
    };

    if let Some(Value::Array(branches)) = prop_map.get("anyOf") {
        if branches.iter().any(|branch| {
            branch.as_object().and_then(|obj| obj.get("type")) == Some(&json!("null"))
        }) {
            return Value::Object(prop_map);
        }
        if is_pure_any_of_map(&prop_map) {
            if let Some(Value::Array(mut owned_branches)) = prop_map.remove("anyOf") {
                owned_branches.push(json!({ "type": "null" }));
                prop_map.insert("anyOf".to_owned(), Value::Array(owned_branches));
                return Value::Object(prop_map);
            }
        }
    }

    let description = prop_map.remove("description");
    let mut wrapper = Map::new();
    wrapper.insert(
        "anyOf".to_owned(),
        Value::Array(vec![Value::Object(prop_map), json!({ "type": "null" })]),
    );
    if let Some(desc) = description {
        wrapper.insert("description".to_owned(), desc);
    }
    Value::Object(wrapper)
}

fn is_pure_any_of_node(value: &Value) -> bool {
    value.as_object().is_some_and(is_pure_any_of_map)
}

fn is_pure_any_of_map(map: &Map<String, Value>) -> bool {
    map.get("anyOf").is_some_and(Value::is_array)
        && map.keys().all(|key| key == "anyOf" || key == "description")
}

fn infer_primitive_type_from_enum(map: &Map<String, Value>) -> Option<&'static str> {
    let values = map.get("enum")?.as_array()?;
    if values.is_empty() {
        return None;
    }
    let mut inferred: Option<&'static str> = None;
    for entry in values {
        let kind = match entry {
            Value::String(_) => "string",
            Value::Bool(_) => "boolean",
            Value::Null => "null",
            Value::Number(number) => {
                if number.is_i64() || number.is_u64() {
                    "integer"
                } else {
                    "number"
                }
            }
            Value::Array(_) | Value::Object(_) => return None,
        };
        match inferred {
            None => inferred = Some(kind),
            Some(prev) if prev == kind => {}
            Some("integer") if kind == "number" => inferred = Some("number"),
            Some("number") if kind == "integer" => {}
            Some(_) => return None,
        }
    }
    inferred
}
