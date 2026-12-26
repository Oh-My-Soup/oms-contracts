//! Behavior-named tests for JSON Schema dereferencing and provider target adaptation (`CS-84`).

use serde_json::{Value, json};

use super::*;

#[test]
fn dereference_inlines_local_defs_merges_siblings_and_strips_defs() {
    let schema = json!({
        "$defs": {
            "FilePath": {
                "type": "string",
                "description": "Default path description"
            },
            "Target": {
                "type": "object",
                "properties": {
                    "path": { "$ref": "#/$defs/FilePath", "description": "Override path description" }
                },
                "required": ["path"]
            }
        },
        "type": "object",
        "properties": {
            "target": { "$ref": "#/$defs/Target" },
            "$ref": { "type": "string" }
        },
        "required": ["target"]
    });

    let dereferenced = dereference_json_schema(&schema).unwrap();
    assert!(dereferenced.get("$defs").is_none());
    assert_eq!(
        dereferenced["properties"]["target"]["properties"]["path"]["type"],
        json!("string")
    );
    assert_eq!(
        dereferenced["properties"]["target"]["properties"]["path"]["description"],
        json!("Override path description")
    );
    // A literal property named "$ref" inside `properties` is preserved verbatim.
    assert_eq!(dereferenced["properties"]["$ref"]["type"], json!("string"));
}

#[test]
fn dereference_rejects_remote_http_file_and_relative_refs_fail_closed() {
    for remote_ref in [
        "https://evil.example.com/schema.json",
        "http://169.254.169.254/latest/meta-data",
        "file:///etc/passwd",
        "./other.json#/$defs/Secret",
        "external.schema.json",
    ] {
        let schema = json!({
            "type": "object",
            "properties": {
                "payload": { "$ref": remote_ref }
            }
        });
        assert_eq!(
            dereference_json_schema(&schema),
            Err(SchemaAdaptError::RemoteRefRejected {
                reference: remote_ref.to_owned(),
            }),
            "expected remote ref `{remote_ref}` to be rejected fail-closed"
        );
        assert_eq!(
            adapt_tool_schema(&schema, SchemaTarget::OpenAiStrict),
            Err(SchemaAdaptError::RemoteRefRejected {
                reference: remote_ref.to_owned(),
            })
        );
    }
}

#[test]
fn dereference_rejects_direct_and_mutual_ref_cycles_and_root_self_ref() {
    let direct_cycle = json!({
        "$defs": {
            "Node": {
                "type": "object",
                "properties": {
                    "next": { "$ref": "#/$defs/Node" }
                }
            }
        },
        "type": "object",
        "properties": {
            "root": { "$ref": "#/$defs/Node" }
        }
    });
    assert_eq!(
        dereference_json_schema(&direct_cycle),
        Err(SchemaAdaptError::RefCycleDetected {
            reference: "#/$defs/Node".to_owned(),
        })
    );

    let mutual_cycle = json!({
        "$defs": {
            "Alpha": {
                "type": "object",
                "properties": { "beta": { "$ref": "#/$defs/Beta" } }
            },
            "Beta": {
                "type": "object",
                "properties": { "alpha": { "$ref": "#/$defs/Alpha" } }
            }
        },
        "type": "object",
        "properties": { "entry": { "$ref": "#/$defs/Alpha" } }
    });
    assert_eq!(
        dereference_json_schema(&mutual_cycle),
        Err(SchemaAdaptError::RefCycleDetected {
            reference: "#/$defs/Alpha".to_owned(),
        })
    );

    let root_cycle = json!({
        "type": "object",
        "properties": { "self": { "$ref": "#" } }
    });
    assert_eq!(
        dereference_json_schema(&root_cycle),
        Err(SchemaAdaptError::RefCycleDetected {
            reference: "#".to_owned(),
        })
    );
}

#[test]
fn dereference_enforces_max_depth_node_count_and_output_byte_caps() {
    let mut deeply_nested = json!({ "type": "string" });
    for _ in 0..=HARD_MAX_SCHEMA_DEPTH {
        deeply_nested = json!({
            "type": "object",
            "properties": { "child": deeply_nested }
        });
    }
    assert_eq!(
        dereference_json_schema(&deeply_nested),
        Err(SchemaAdaptError::MaxDepthExceeded {
            max_depth: DEFAULT_MAX_SCHEMA_DEPTH,
        })
    );

    // Diamond `$ref` DAG bomb: 12 levels of 2x fanout would produce 2^12 = 4096 leaves.
    let mut defs = serde_json::Map::new();
    defs.insert("L0".to_owned(), json!({ "type": "string" }));
    for level in 1..=12 {
        let prev = format!("#/$defs/L{}", level - 1);
        defs.insert(
            format!("L{level}"),
            json!({
                "type": "object",
                "properties": {
                    "left": { "$ref": prev },
                    "right": { "$ref": prev }
                }
            }),
        );
    }
    let bomb = json!({
        "$defs": Value::Object(defs),
        "type": "object",
        "properties": { "top": { "$ref": "#/$defs/L12" } }
    });
    let tight_limits = SchemaAdaptLimits::new(32, 256, 64 * 1024).unwrap();
    assert_eq!(
        dereference_json_schema_with_limits(&bomb, tight_limits),
        Err(SchemaAdaptError::NodeLimitExceeded { max_nodes: 256 })
    );

    let tiny_output_limits = SchemaAdaptLimits::new(16, 1_024, 32).unwrap();
    let medium_schema = json!({
        "type": "object",
        "properties": {
            "long_property_name": { "type": "string", "description": "Some longer explanation" }
        }
    });
    assert!(matches!(
        dereference_json_schema_with_limits(&medium_schema, tiny_output_limits),
        Err(SchemaAdaptError::OutputSizeLimitExceeded { max_bytes: 32, .. })
    ));

    assert!(SchemaAdaptLimits::new(0, 100, 1024).is_err());
    assert!(SchemaAdaptLimits::new(HARD_MAX_SCHEMA_DEPTH + 1, 100, 1024).is_err());
    assert!(SchemaAdaptLimits::new(16, HARD_MAX_SCHEMA_NODES + 1, 1024).is_err());
    assert!(SchemaAdaptLimits::new(16, 100, HARD_MAX_SCHEMA_OUTPUT_BYTES + 1).is_err());
}

#[test]
fn openai_strict_mode_sets_additional_properties_false_requires_all_keys_and_wraps_optionals() {
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "pattern": "^[a-z/]+$",
                "description": "Relative file path",
                "default": "README.md"
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "description": "Maximum lines"
            },
            "mode": {
                "const": "fast"
            },
            "nested": {
                "type": "object",
                "properties": {
                    "flag": { "type": "boolean" }
                }
            }
        },
        "required": ["path"]
    });

    let adapted = adapt_tool_schema(&schema, SchemaTarget::OpenAiStrict).unwrap();
    assert_eq!(adapted["additionalProperties"], json!(false));
    assert!(adapted.get("$schema").is_none());

    let required = adapted["required"].as_array().unwrap();
    let required_names: Vec<&str> = required.iter().filter_map(Value::as_str).collect();
    assert_eq!(required_names, vec!["limit", "mode", "nested", "path"]);

    // Required property stays non-nullable, drops `pattern`, and preserves `(default: ...)` in description.
    assert_eq!(adapted["properties"]["path"]["type"], json!("string"));
    assert!(adapted["properties"]["path"].get("pattern").is_none());
    assert_eq!(
        adapted["properties"]["path"]["description"],
        json!("Relative file path (default: README.md)")
    );

    // Optional property becomes nullable `anyOf` with description hoisted.
    assert_eq!(
        adapted["properties"]["limit"],
        json!({
            "anyOf": [{ "type": "integer" }, { "type": "null" }],
            "description": "Maximum lines"
        })
    );

    // Optional `const` converts to typed single-value `enum` wrapped with null.
    assert_eq!(
        adapted["properties"]["mode"],
        json!({
            "anyOf": [{ "type": "string", "enum": ["fast"] }, { "type": "null" }]
        })
    );

    // Nested object also gets `additionalProperties: false` and required optional fields made nullable.
    let nested_object = &adapted["properties"]["nested"]["anyOf"][0];
    assert_eq!(nested_object["additionalProperties"], json!(false));
    assert_eq!(nested_object["required"], json!(["flag"]));
    assert_eq!(
        nested_object["properties"]["flag"],
        json!({ "anyOf": [{ "type": "boolean" }, { "type": "null" }] })
    );

    // Unrepresentable empty schema fails closed in OpenAI strict mode.
    let empty = json!({ "type": "object", "properties": { "anything": {} } });
    assert!(matches!(
        adapt_tool_schema(&empty, SchemaTarget::OpenAiStrict),
        Err(SchemaAdaptError::UnrepresentableStrictNode { .. })
    ));
}

#[test]
fn gemini_and_vertex_strip_unsupported_keywords_spill_constraints_and_scalarize_types() {
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additional_properties": false,
        "property_ordering": ["query", "format"],
        "properties": {
            "query": {
                "type": ["string", "null"],
                "pattern": "^[a-z]+$",
                "minLength": 2,
                "description": "Search term",
                "items": { "type": "string" }
            },
            "format": {
                "const": "json",
                "x-mcp-header": "X-Format"
            },
            "choice": {
                "oneOf": [
                    { "type": "string" },
                    { "type": "integer" }
                ]
            },
            "empty_obj": {
                "type": "object"
            }
        }
    });

    let gemini = adapt_tool_schema(&schema, SchemaTarget::Gemini).unwrap();
    assert!(gemini.get("$schema").is_none());
    assert!(gemini.get("additionalProperties").is_none());
    assert_eq!(gemini["propertyOrdering"], json!(["query", "format"]));
    // Property literally named `format` under `properties` MUST NOT be stripped!
    assert_eq!(gemini["properties"]["format"]["enum"], json!(["json"]));
    assert!(gemini["properties"]["format"].get("x-mcp-header").is_none());
    // Type array scalarized + foreign `items` dropped on string + constraints spilled to description.
    assert_eq!(gemini["properties"]["query"]["type"], json!("string"));
    assert_eq!(gemini["properties"]["query"]["nullable"], json!(true));
    assert!(gemini["properties"]["query"].get("items").is_none());
    assert!(gemini["properties"]["query"].get("pattern").is_none());
    let query_desc = gemini["properties"]["query"]["description"]
        .as_str()
        .unwrap();
    assert!(query_desc.contains("Search term"));
    assert!(query_desc.contains("pattern"));
    assert!(query_desc.contains("minLength"));
    assert_eq!(gemini["properties"]["empty_obj"]["properties"], json!({}));

    let vertex = adapt_tool_schema(&schema, SchemaTarget::Vertex).unwrap();
    assert!(vertex.get("propertyOrdering").is_none());
    assert!(vertex["properties"]["choice"].get("oneOf").is_none());
    assert_eq!(
        vertex["properties"]["choice"]["anyOf"],
        json!([{ "type": "string" }, { "type": "integer" }])
    );
}

#[test]
fn ollama_and_generic_targets_normalize_dialects_while_preserving_supported_keywords() {
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$comment": "internal note",
        "x-oms-path": "cwd",
        "type": "object",
        "properties": {
            "count": {
                "type": ["integer", "null"],
                "minimum": 1,
                "deprecated": true,
                "description": "Number of matches"
            },
            "tag": {
                "const": "stable"
            }
        },
        "required": ["tag"]
    });

    let ollama = adapt_tool_schema(&schema, SchemaTarget::Ollama).unwrap();
    assert!(ollama.get("$schema").is_none());
    assert!(ollama.get("$comment").is_none());
    assert!(ollama.get("x-oms-path").is_none());
    assert_eq!(
        ollama["properties"]["count"],
        json!({
            "anyOf": [
                { "type": "integer", "minimum": 1 },
                { "type": "null" }
            ],
            "description": "Number of matches"
        })
    );
    assert_eq!(ollama["properties"]["tag"]["enum"], json!(["stable"]));

    let generic = adapt_tool_schema(&schema, SchemaTarget::Generic).unwrap();
    assert!(generic.get("$schema").is_none());
    assert!(generic.get("$comment").is_none());
    assert!(generic.get("x-oms-path").is_none());
    assert_eq!(generic["properties"]["count"]["minimum"], json!(1));
}

#[test]
fn openai_strict_rejects_unsupported_combinators_tuples_and_itemless_arrays_and_deduplicates_nulls()
{
    for unrepresentable in [
        json!({ "type": "object", "properties": { "choice": { "oneOf": [{ "type": "string" }, { "type": "integer" }] } }, "required": ["choice"] }),
        json!({ "type": "object", "properties": { "combo": { "allOf": [{ "type": "string" }, { "enum": ["a"] }] } }, "required": ["combo"] }),
        json!({ "type": "object", "properties": { "tuple": { "type": "array", "prefixItems": [{ "type": "string" }] } }, "required": ["tuple"] }),
        json!({ "type": "object", "properties": { "tuple": { "type": "array", "items": [{ "type": "string" }] } }, "required": ["tuple"] }),
        json!({ "type": "object", "properties": { "untyped_arr": { "type": "array" } }, "required": ["untyped_arr"] }),
    ] {
        assert!(
            matches!(
                adapt_tool_schema(&unrepresentable, SchemaTarget::OpenAiStrict),
                Err(SchemaAdaptError::UnrepresentableStrictNode { .. })
            ),
            "expected strict rejection for {unrepresentable}"
        );
    }

    let edge_schema = json!({
        "type": "object",
        "properties": {
            "bare_default": { "type": "string", "default": "auto" },
            "already_null": { "type": "null", "nullable": true },
            "nullable_union": { "type": ["string", "string", "null"], "nullable": true },
            "single_all_of": {
                "description": "Outer description wins",
                "allOf": [{ "type": "string", "description": "Inner description loses" }]
            }
        },
        "required": ["bare_default", "already_null", "nullable_union", "single_all_of"]
    });

    let adapted = adapt_tool_schema(&edge_schema, SchemaTarget::OpenAiStrict).unwrap();
    assert_eq!(
        adapted["properties"]["bare_default"]["description"],
        json!("(default: auto)")
    );
    assert_eq!(
        adapted["properties"]["already_null"],
        json!({ "type": "null" })
    );
    // Duplicate `string` and duplicate `nullable: true` collapse cleanly to two unique branches.
    assert_eq!(
        adapted["properties"]["nullable_union"],
        json!({ "anyOf": [{ "type": "string" }, { "type": "null" }] })
    );
    assert_eq!(
        adapted["properties"]["single_all_of"]["description"],
        json!("Outer description wins")
    );
}

#[test]
fn gemini_vertex_and_ollama_handle_min_max_properties_multi_type_keywords_and_null_only_types() {
    let schema = json!({
        "type": "object",
        "minProperties": 1,
        "maxProperties": 4,
        "properties": {
            "only_null": { "type": ["null"] },
            "hybrid": {
                "type": ["string", "object"],
                "minLength": 2,
                "properties": {
                    "id": { "type": "string" }
                },
                "required": ["id"]
            }
        }
    });

    let gemini = adapt_tool_schema(&schema, SchemaTarget::Gemini).unwrap();
    assert!(gemini.get("minProperties").is_none());
    assert!(gemini.get("maxProperties").is_none());
    let root_desc = gemini["description"].as_str().unwrap();
    assert!(root_desc.contains("minProperties"));
    assert!(root_desc.contains("maxProperties"));
    assert_eq!(gemini["properties"]["only_null"], json!({ "type": "null" }));

    let ollama = adapt_tool_schema(&schema, SchemaTarget::Ollama).unwrap();
    assert_eq!(ollama["properties"]["only_null"], json!({ "type": "null" }));
    let hybrid = &ollama["properties"]["hybrid"];
    // Type-specific keywords must move onto their matching branches rather than staying on outer node.
    assert!(hybrid.get("properties").is_none());
    assert!(hybrid.get("required").is_none());
    assert!(hybrid.get("minLength").is_none());
    assert_eq!(
        hybrid["anyOf"],
        json!([
            { "type": "string", "minLength": 2 },
            { "type": "object", "properties": { "id": { "type": "string" } }, "required": ["id"] }
        ])
    );

    // Nested arrays inside Gemini/Vertex schemas respect depth caps.
    let mut nested_array = json!({ "type": "string" });
    for _ in 0..8 {
        nested_array = json!([nested_array]);
    }
    let array_depth_schema = json!({
        "type": "object",
        "properties": { "deep": { "type": "array", "items": nested_array } }
    });
    let tight = SchemaAdaptLimits::new(4, 1_024, 64 * 1024).unwrap();
    assert!(matches!(
        adapt_tool_schema_with_limits(&array_depth_schema, SchemaTarget::Gemini, tight),
        Err(SchemaAdaptError::MaxDepthExceeded { max_depth: 4 })
    ));
}
