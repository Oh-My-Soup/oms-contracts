//! Gemini, Vertex, Ollama, and generic JSON Schema dialect adaptation.

use serde_json::{Map, Value, json};

use super::{SchemaAdaptError, SchemaAdaptLimits, deref::SchemaBudget, value_kind_name};

const GOOGLE_UNSUPPORTED_FIELDS: &[&str] = &[
    "$schema",
    "$id",
    "$anchor",
    "$ref",
    "$defs",
    "definitions",
    "$dynamicRef",
    "$dynamicAnchor",
    "examples",
    "prefixItems",
    "unevaluatedProperties",
    "unevaluatedItems",
    "patternProperties",
    "additionalProperties",
    "propertyNames",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minProperties",
    "maxProperties",
    "contains",
    "minContains",
    "maxContains",
    "additionalItems",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "pattern",
    "format",
    "contentEncoding",
    "contentMediaType",
    "contentSchema",
    "dependencies",
    "dependentSchemas",
    "dependentRequired",
    "if",
    "then",
    "else",
    "not",
    "x-mcp-header",
    "x-oms-path",
    "deprecated",
    "readOnly",
    "writeOnly",
    "$comment",
    "default",
];

const LIFTABLE_TO_DESCRIPTION_FIELDS: &[&str] = &[
    "pattern",
    "format",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minProperties",
    "maxProperties",
    "default",
    "examples",
];

const OLLAMA_UNSUPPORTED_FIELDS: &[&str] = &[
    "$schema",
    "$id",
    "$anchor",
    "$comment",
    "$dynamicRef",
    "$dynamicAnchor",
    "x-mcp-header",
    "x-oms-path",
    "deprecated",
    "readOnly",
    "writeOnly",
    "examples",
    "contentEncoding",
    "contentMediaType",
    "contentSchema",
    "unevaluatedProperties",
    "unevaluatedItems",
    "propertyNames",
    "dependentRequired",
    "dependentSchemas",
    "dependencies",
    "prefixItems",
    "contains",
    "minContains",
    "maxContains",
    "if",
    "then",
    "else",
    "not",
];

const GENERIC_STRIPPED_FIELDS: &[&str] = &[
    "$schema",
    "$id",
    "$anchor",
    "$comment",
    "x-mcp-header",
    "x-oms-path",
];

pub(crate) fn adapt_gemini_or_vertex(
    schema: &Value,
    limits: SchemaAdaptLimits,
    budget: &mut SchemaBudget,
    is_vertex: bool,
) -> Result<Value, SchemaAdaptError> {
    let Some(root_obj) = schema.as_object() else {
        return Err(SchemaAdaptError::NonObjectRoot {
            actual_kind: value_kind_name(schema),
        });
    };
    let adapted = normalize_google_node(root_obj, 0, limits, budget, is_vertex)?;
    Ok(Value::Object(adapted))
}

pub(crate) fn adapt_ollama(
    schema: &Value,
    limits: SchemaAdaptLimits,
    budget: &mut SchemaBudget,
) -> Result<Value, SchemaAdaptError> {
    let Some(root_obj) = schema.as_object() else {
        return Err(SchemaAdaptError::NonObjectRoot {
            actual_kind: value_kind_name(schema),
        });
    };
    let adapted = normalize_ollama_node(root_obj, 0, limits, budget)?;
    Ok(Value::Object(adapted))
}

pub(crate) fn adapt_generic(
    schema: &Value,
    limits: SchemaAdaptLimits,
    budget: &mut SchemaBudget,
) -> Result<Value, SchemaAdaptError> {
    let Some(root_obj) = schema.as_object() else {
        return Err(SchemaAdaptError::NonObjectRoot {
            actual_kind: value_kind_name(schema),
        });
    };
    let adapted = normalize_generic_node(root_obj, 0, limits, budget)?;
    Ok(Value::Object(adapted))
}

fn normalize_google_node(
    raw_node: &Map<String, Value>,
    depth: usize,
    limits: SchemaAdaptLimits,
    budget: &mut SchemaBudget,
    is_vertex: bool,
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

    let node = rename_snake_case_aliases(raw_node);

    let mut out = Map::new();
    let mut spilled: Vec<(String, Value)> = Vec::new();

    for (key, value) in &node {
        if is_vertex && key == "propertyOrdering" {
            continue;
        }
        if GOOGLE_UNSUPPORTED_FIELDS.contains(&key.as_str()) {
            if LIFTABLE_TO_DESCRIPTION_FIELDS.contains(&key.as_str()) {
                spilled.push((key.clone(), value.clone()));
            }
            continue;
        }
        if key == "const" || key == "type" {
            continue;
        }
        if key == "oneOf" && is_vertex {
            if let Some(entries) = value.as_array() {
                let mut converted = Vec::with_capacity(entries.len());
                for entry in entries {
                    converted.push(normalize_google_child(
                        entry, next_depth, limits, budget, true,
                    )?);
                }
                append_any_of(&mut out, converted);
                continue;
            }
        }
        if key == "properties" {
            if let Some(props) = value.as_object() {
                let mut clean_props = Map::new();
                for (prop_name, prop_schema) in props {
                    let clean_prop =
                        normalize_google_child(prop_schema, next_depth, limits, budget, is_vertex)?;
                    clean_props.insert(prop_name.clone(), clean_prop);
                }
                out.insert("properties".to_owned(), Value::Object(clean_props));
                continue;
            }
        }
        if key == "items" {
            let clean_items = normalize_google_child(value, next_depth, limits, budget, is_vertex)?;
            out.insert("items".to_owned(), clean_items);
            continue;
        }
        if matches!(key.as_str(), "anyOf" | "oneOf" | "allOf") {
            if let Some(entries) = value.as_array() {
                let mut clean_entries = Vec::with_capacity(entries.len());
                for entry in entries {
                    clean_entries.push(normalize_google_child(
                        entry, next_depth, limits, budget, is_vertex,
                    )?);
                }
                out.insert(key.clone(), Value::Array(clean_entries));
                continue;
            }
        }
        out.insert(key.clone(), value.clone());
    }

    if let Some(const_val) = node.get("const") {
        let mut enum_values = match out.get("enum") {
            Some(Value::Array(existing)) => existing.clone(),
            _ => Vec::new(),
        };
        if !enum_values.iter().any(|existing| existing == const_val) {
            enum_values.push(const_val.clone());
        }
        out.insert("enum".to_owned(), Value::Array(enum_values));
    }

    match node.get("type") {
        Some(Value::String(scalar_type)) => {
            out.insert("type".to_owned(), Value::String(scalar_type.clone()));
            drop_foreign_type_keywords(&mut out, scalar_type);
        }
        Some(Value::Array(type_entries)) => {
            let mut has_null = false;
            let mut non_null_types: Vec<&str> = Vec::new();
            for entry in type_entries {
                if let Some(type_name) = entry.as_str() {
                    if type_name == "null" {
                        has_null = true;
                    } else if !non_null_types.contains(&type_name) {
                        non_null_types.push(type_name);
                    }
                }
            }
            match non_null_types.as_slice() {
                [] if has_null => {
                    out.remove("nullable");
                    out.insert("type".to_owned(), Value::String("null".to_owned()));
                    drop_foreign_type_keywords(&mut out, "null");
                }
                [single_type] => {
                    if has_null {
                        out.insert("nullable".to_owned(), Value::Bool(true));
                    }
                    out.insert("type".to_owned(), Value::String((*single_type).to_owned()));
                    drop_foreign_type_keywords(&mut out, single_type);
                }
                many if many.len() >= 2 => {
                    if has_null {
                        out.insert("nullable".to_owned(), Value::Bool(true));
                    }
                    let type_specific = extract_all_type_specific_keywords(&mut out);
                    let mut branches = Vec::with_capacity(many.len());
                    for variant_type in many {
                        let mut branch = Map::new();
                        branch.insert("type".to_owned(), Value::String((*variant_type).to_owned()));
                        for (spec_key, spec_val) in &type_specific {
                            if keyword_belongs_to_type(spec_key, variant_type) {
                                branch.insert(spec_key.clone(), spec_val.clone());
                            }
                        }
                        if *variant_type == "object" && !branch.contains_key("properties") {
                            branch.insert("properties".to_owned(), Value::Object(Map::new()));
                        }
                        branches.push(Value::Object(branch));
                    }
                    append_any_of(&mut out, branches);
                }
                _ => {}
            }
        }
        _ => {}
    }

    if !out.contains_key("type") && out.get("properties").is_some_and(Value::is_object) {
        out.insert("type".to_owned(), Value::String("object".to_owned()));
    }
    if out.get("type").and_then(Value::as_str) == Some("object") && !out.contains_key("properties")
    {
        out.insert("properties".to_owned(), Value::Object(Map::new()));
    }

    spill_to_description(&mut out, &spilled);
    Ok(out)
}

fn normalize_google_child(
    value: &Value,
    depth: usize,
    limits: SchemaAdaptLimits,
    budget: &mut SchemaBudget,
    is_vertex: bool,
) -> Result<Value, SchemaAdaptError> {
    match value {
        Value::Object(obj) => Ok(Value::Object(normalize_google_node(
            obj, depth, limits, budget, is_vertex,
        )?)),
        Value::Array(items) => {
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
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(normalize_google_child(
                    item, next_depth, limits, budget, is_vertex,
                )?);
            }
            Ok(Value::Array(out))
        }
        other => Ok(other.clone()),
    }
}

fn normalize_ollama_node(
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

    let mut out = Map::new();
    let mut nullable_flag = node.get("nullable") == Some(&Value::Bool(true));

    for (key, value) in node {
        if OLLAMA_UNSUPPORTED_FIELDS.contains(&key.as_str())
            || key == "nullable"
            || key == "type"
            || key == "const"
        {
            continue;
        }
        if key == "properties" {
            if let Some(props) = value.as_object() {
                let mut clean_props = Map::new();
                for (prop_name, prop_schema) in props {
                    let clean_prop = match prop_schema.as_object() {
                        Some(prop_obj) => Value::Object(normalize_ollama_node(
                            prop_obj, next_depth, limits, budget,
                        )?),
                        None => prop_schema.clone(),
                    };
                    clean_props.insert(prop_name.clone(), clean_prop);
                }
                out.insert("properties".to_owned(), Value::Object(clean_props));
                continue;
            }
        }
        if key == "items" {
            if let Some(item_obj) = value.as_object() {
                out.insert(
                    "items".to_owned(),
                    Value::Object(normalize_ollama_node(item_obj, next_depth, limits, budget)?),
                );
                continue;
            }
        }
        if matches!(key.as_str(), "anyOf" | "oneOf" | "allOf") {
            if let Some(entries) = value.as_array() {
                let mut clean_entries = Vec::with_capacity(entries.len());
                for entry in entries {
                    let clean = match entry.as_object() {
                        Some(entry_obj) => Value::Object(normalize_ollama_node(
                            entry_obj, next_depth, limits, budget,
                        )?),
                        None => entry.clone(),
                    };
                    clean_entries.push(clean);
                }
                out.insert(key.clone(), Value::Array(clean_entries));
                continue;
            }
        }
        out.insert(key.clone(), value.clone());
    }

    if let Some(const_val) = node.get("const") {
        let mut enum_values = match out.get("enum") {
            Some(Value::Array(existing)) => existing.clone(),
            _ => Vec::new(),
        };
        if !enum_values.iter().any(|existing| existing == const_val) {
            enum_values.push(const_val.clone());
        }
        out.insert("enum".to_owned(), Value::Array(enum_values));
    }

    match node.get("type") {
        Some(Value::String(scalar_type)) => {
            out.insert("type".to_owned(), Value::String(scalar_type.clone()));
            drop_foreign_ollama_keywords(&mut out, scalar_type);
        }
        Some(Value::Array(type_entries)) => {
            let mut has_null = false;
            let mut non_null: Vec<&str> = Vec::new();
            for entry in type_entries {
                if let Some(type_name) = entry.as_str() {
                    if type_name == "null" {
                        has_null = true;
                    } else if !non_null.contains(&type_name) {
                        non_null.push(type_name);
                    }
                }
            }
            match non_null.as_slice() {
                [] if has_null => {
                    nullable_flag = false;
                    out.insert("type".to_owned(), Value::String("null".to_owned()));
                    drop_foreign_ollama_keywords(&mut out, "null");
                }
                [single] => {
                    if has_null {
                        nullable_flag = true;
                    }
                    out.insert("type".to_owned(), Value::String((*single).to_owned()));
                    drop_foreign_ollama_keywords(&mut out, single);
                }
                many if many.len() >= 2 => {
                    let type_specific = extract_all_ollama_type_specific_keywords(&mut out);
                    let mut branches = Vec::with_capacity(many.len().saturating_add(1));
                    for variant_type in many {
                        let mut branch = Map::new();
                        branch.insert("type".to_owned(), Value::String((*variant_type).to_owned()));
                        for (spec_key, spec_val) in &type_specific {
                            if ollama_keyword_belongs_to_type(spec_key, variant_type) {
                                branch.insert(spec_key.clone(), spec_val.clone());
                            }
                        }
                        if *variant_type == "object" && !branch.contains_key("properties") {
                            branch.insert("properties".to_owned(), Value::Object(Map::new()));
                        }
                        branches.push(Value::Object(branch));
                    }
                    if has_null || nullable_flag {
                        branches.push(json!({ "type": "null" }));
                        nullable_flag = false;
                    }
                    append_any_of(&mut out, branches);
                }
                _ => {}
            }
        }
        _ => {}
    }

    if !out.contains_key("type") && out.get("properties").is_some_and(Value::is_object) {
        out.insert("type".to_owned(), Value::String("object".to_owned()));
    }
    if out.get("type").and_then(Value::as_str) == Some("object") && !out.contains_key("properties")
    {
        out.insert("properties".to_owned(), Value::Object(Map::new()));
    }

    if nullable_flag && out.get("type").and_then(Value::as_str) != Some("null") {
        let already_has_null = out
            .get("anyOf")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|entry| {
                    entry.as_object().and_then(|obj| obj.get("type")) == Some(&json!("null"))
                })
            });
        if !already_has_null {
            let description = out.remove("description");
            let mut wrapper = Map::new();
            wrapper.insert(
                "anyOf".to_owned(),
                Value::Array(vec![Value::Object(out), json!({ "type": "null" })]),
            );
            if let Some(desc) = description {
                wrapper.insert("description".to_owned(), desc);
            }
            return Ok(wrapper);
        }
    }

    Ok(out)
}

fn normalize_generic_node(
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

    let mut out = Map::new();
    for (key, value) in node {
        if GENERIC_STRIPPED_FIELDS.contains(&key.as_str()) {
            continue;
        }
        if key == "properties" {
            if let Some(props) = value.as_object() {
                let mut clean_props = Map::new();
                for (prop_name, prop_schema) in props {
                    let clean_prop = match prop_schema.as_object() {
                        Some(prop_obj) => Value::Object(normalize_generic_node(
                            prop_obj, next_depth, limits, budget,
                        )?),
                        None => prop_schema.clone(),
                    };
                    clean_props.insert(prop_name.clone(), clean_prop);
                }
                out.insert("properties".to_owned(), Value::Object(clean_props));
                continue;
            }
        }
        if key == "items" || key == "additionalProperties" {
            if let Some(child_obj) = value.as_object() {
                out.insert(
                    key.clone(),
                    Value::Object(normalize_generic_node(
                        child_obj, next_depth, limits, budget,
                    )?),
                );
                continue;
            }
        }
        if matches!(key.as_str(), "anyOf" | "oneOf" | "allOf" | "prefixItems") {
            if let Some(entries) = value.as_array() {
                let mut clean_entries = Vec::with_capacity(entries.len());
                for entry in entries {
                    let clean = match entry.as_object() {
                        Some(entry_obj) => Value::Object(normalize_generic_node(
                            entry_obj, next_depth, limits, budget,
                        )?),
                        None => entry.clone(),
                    };
                    clean_entries.push(clean);
                }
                out.insert(key.clone(), Value::Array(clean_entries));
                continue;
            }
        }
        out.insert(key.clone(), value.clone());
    }

    if !out.contains_key("type") && out.get("properties").is_some_and(Value::is_object) {
        out.insert("type".to_owned(), Value::String("object".to_owned()));
    }
    Ok(out)
}

fn rename_snake_case_aliases(node: &Map<String, Value>) -> Map<String, Value> {
    let mut renamed = Map::new();
    for (key, value) in node {
        let canonical = match key.as_str() {
            "additional_properties" => "additionalProperties",
            "any_of" => "anyOf",
            "prefix_items" => "prefixItems",
            "property_ordering" => "propertyOrdering",
            other => other,
        };
        if canonical != key.as_str() || !renamed.contains_key(canonical) {
            renamed.insert(canonical.to_owned(), value.clone());
        }
    }
    renamed
}

fn append_any_of(target: &mut Map<String, Value>, mut incoming: Vec<Value>) {
    match target.get_mut("anyOf") {
        Some(Value::Array(existing)) => existing.append(&mut incoming),
        _ => {
            target.insert("anyOf".to_owned(), Value::Array(incoming));
        }
    }
}

fn spill_to_description(node: &mut Map<String, Value>, spilled: &[(String, Value)]) {
    if spilled.is_empty() {
        return;
    }
    let parts: Vec<String> = spilled
        .iter()
        .map(|(key, value)| format!("{key}: {value}"))
        .collect();
    let block = format!("{{{}}}", parts.join(", "));
    let updated = match node.get("description").and_then(Value::as_str) {
        Some(existing) if !existing.is_empty() => format!("{existing}\n\n{block}"),
        _ => block,
    };
    node.insert("description".to_owned(), Value::String(updated));
}

fn keyword_belongs_to_type(keyword: &str, schema_type: &str) -> bool {
    match schema_type {
        "array" => matches!(keyword, "items" | "prefixItems"),
        "object" => matches!(keyword, "properties" | "required" | "propertyOrdering"),
        _ => false,
    }
}

fn is_any_type_specific_keyword(keyword: &str) -> bool {
    matches!(
        keyword,
        "items" | "prefixItems" | "properties" | "required" | "propertyOrdering"
    )
}

fn drop_foreign_type_keywords(node: &mut Map<String, Value>, scalar_type: &str) {
    let foreign_keys: Vec<String> = node
        .keys()
        .filter(|key| {
            is_any_type_specific_keyword(key) && !keyword_belongs_to_type(key, scalar_type)
        })
        .cloned()
        .collect();
    for key in foreign_keys {
        node.remove(&key);
    }
}

fn extract_all_type_specific_keywords(node: &mut Map<String, Value>) -> Vec<(String, Value)> {
    let matching_keys: Vec<String> = node
        .keys()
        .filter(|key| is_any_type_specific_keyword(key))
        .cloned()
        .collect();
    let mut extracted = Vec::with_capacity(matching_keys.len());
    for key in matching_keys {
        if let Some(val) = node.remove(&key) {
            extracted.push((key, val));
        }
    }
    extracted
}

fn ollama_keyword_belongs_to_type(keyword: &str, schema_type: &str) -> bool {
    match schema_type {
        "object" => matches!(
            keyword,
            "properties" | "required" | "additionalProperties" | "minProperties" | "maxProperties"
        ),
        "array" => matches!(keyword, "items" | "minItems" | "maxItems" | "uniqueItems"),
        "string" => matches!(keyword, "minLength" | "maxLength" | "pattern" | "format"),
        "number" | "integer" => matches!(
            keyword,
            "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" | "multipleOf"
        ),
        _ => false,
    }
}

fn is_any_ollama_type_specific_keyword(keyword: &str) -> bool {
    matches!(
        keyword,
        "properties"
            | "required"
            | "additionalProperties"
            | "minProperties"
            | "maxProperties"
            | "items"
            | "minItems"
            | "maxItems"
            | "uniqueItems"
            | "minLength"
            | "maxLength"
            | "pattern"
            | "format"
            | "minimum"
            | "maximum"
            | "exclusiveMinimum"
            | "exclusiveMaximum"
            | "multipleOf"
    )
}

fn drop_foreign_ollama_keywords(node: &mut Map<String, Value>, scalar_type: &str) {
    let foreign_keys: Vec<String> = node
        .keys()
        .filter(|key| {
            is_any_ollama_type_specific_keyword(key)
                && !ollama_keyword_belongs_to_type(key, scalar_type)
        })
        .cloned()
        .collect();
    for key in foreign_keys {
        node.remove(&key);
    }
}

fn extract_all_ollama_type_specific_keywords(
    node: &mut Map<String, Value>,
) -> Vec<(String, Value)> {
    let matching_keys: Vec<String> = node
        .keys()
        .filter(|key| is_any_ollama_type_specific_keyword(key))
        .cloned()
        .collect();
    let mut extracted = Vec::with_capacity(matching_keys.len());
    for key in matching_keys {
        if let Some(val) = node.remove(&key) {
            extracted.push((key, val));
        }
    }
    extracted
}
