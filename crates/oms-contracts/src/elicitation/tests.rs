//! Behavior-named tests for MCP interactive form elicitation DTOs (`CS-84`).

use std::collections::BTreeMap;

use super::*;

#[test]
fn elicitation_request_and_response_roundtrip_json_on_host_ui_port() {
    let env_field = ElicitationField::new(
        "environment",
        ElicitationFieldKind::String {
            min_length: None,
            max_length: Some(32),
            format: None,
            choices: vec![
                ElicitationChoice::new("staging", Some("Staging".to_owned())).unwrap(),
                ElicitationChoice::new("prod", Some("Production".to_owned())).unwrap(),
            ],
            default: Some("staging".to_owned()),
        },
        true,
    )
    .unwrap()
    .with_title("Target environment")
    .unwrap()
    .with_description("Choose where the deployment should run.")
    .unwrap();

    let retries_field = ElicitationField::new(
        "retries",
        ElicitationFieldKind::Integer {
            minimum: Some(0),
            maximum: Some(5),
            default: Some(2),
        },
        false,
    )
    .unwrap();

    let regions_field = ElicitationField::new(
        "regions",
        ElicitationFieldKind::MultiSelect {
            min_items: Some(1),
            max_items: Some(2),
            choices: vec![
                ElicitationChoice::new("us-east", None).unwrap(),
                ElicitationChoice::new("eu-west", None).unwrap(),
            ],
            default: vec!["us-east".to_owned()],
        },
        true,
    )
    .unwrap();

    let schema = ElicitationSchema::new(vec![env_field, retries_field, regions_field]).unwrap();
    assert_eq!(schema.depth(), 1);
    assert_eq!(schema.total_field_count(), 3);
    assert!(schema.field("environment").is_some());

    let request = ElicitationRequestDto::new(
        "elicit-42",
        "deploy-mcp",
        "Select deployment parameters before running.",
        schema,
    )
    .unwrap();
    assert_eq!(request.channel, ElicitationChannel::HostUiPort);
    assert_eq!(request.channel.as_str(), "host_ui_port");

    let encoded_req = serde_json::to_string(&request).unwrap();
    let decoded_req: ElicitationRequestDto = serde_json::from_str(&encoded_req).unwrap();
    assert_eq!(decoded_req, request);

    let mut content = BTreeMap::new();
    content.insert(
        "environment".to_owned(),
        ElicitationFieldValue::String("staging".to_owned()),
    );
    content.insert("retries".to_owned(), ElicitationFieldValue::Integer(2));
    content.insert(
        "regions".to_owned(),
        ElicitationFieldValue::MultiSelect(vec!["us-east".to_owned()]),
    );
    let accepted = ElicitationResponseDto::accept("elicit-42", content).unwrap();
    let encoded_resp = serde_json::to_string(&accepted).unwrap();
    let decoded_resp: ElicitationResponseDto = serde_json::from_str(&encoded_resp).unwrap();
    assert_eq!(decoded_resp, accepted);
    assert_eq!(decoded_resp.action, ElicitationActionDto::Accept);
    assert_eq!(decoded_resp.channel, ElicitationChannel::HostUiPort);

    let declined = ElicitationResponseDto::decline("elicit-42").unwrap();
    assert_eq!(
        serde_json::from_str::<ElicitationResponseDto>(&serde_json::to_string(&declined).unwrap())
            .unwrap(),
        declined
    );

    let cancelled = ElicitationResponseDto::cancel("elicit-42").unwrap();
    assert_eq!(
        serde_json::from_str::<ElicitationResponseDto>(&serde_json::to_string(&cancelled).unwrap())
            .unwrap(),
        cancelled
    );
}

#[test]
fn elicitation_schema_enforces_depth_and_total_field_bounds_fail_closed() {
    let leaf = ElicitationSchema::new(vec![
        ElicitationField::new(
            "leaf",
            ElicitationFieldKind::Boolean {
                default: Some(true),
            },
            false,
        )
        .unwrap(),
    ])
    .unwrap();

    let mut nested = leaf;
    for level in 2..=MAX_ELICITATION_SCHEMA_DEPTH {
        nested = ElicitationSchema::new(vec![
            ElicitationField::new(
                format!("level_{level}"),
                ElicitationFieldKind::Group {
                    schema: Box::new(nested),
                },
                false,
            )
            .unwrap(),
        ])
        .unwrap();
    }
    assert_eq!(nested.depth(), MAX_ELICITATION_SCHEMA_DEPTH);

    let too_deep = ElicitationField::new(
        "too_deep",
        ElicitationFieldKind::Group {
            schema: Box::new(nested),
        },
        false,
    );
    assert!(matches!(
        too_deep,
        Err(ContractError::SchemaLimitExceeded {
            field: "elicitation.schema.depth",
            max: MAX_ELICITATION_SCHEMA_DEPTH,
            ..
        })
    ));

    let mut oversized_fields = Vec::with_capacity(MAX_ELICITATION_FIELDS + 1);
    for index in 0..=MAX_ELICITATION_FIELDS {
        oversized_fields.push(
            ElicitationField::new(
                format!("field_{index}"),
                ElicitationFieldKind::Boolean { default: None },
                false,
            )
            .unwrap(),
        );
    }
    assert!(matches!(
        ElicitationSchema::new(oversized_fields),
        Err(ContractError::SchemaLimitExceeded {
            field: "elicitation.schema.fields",
            max: MAX_ELICITATION_FIELDS,
            ..
        })
    ));
}

#[test]
fn elicitation_deserialization_rejects_trusted_approval_channel_and_malformed_payloads() {
    let forged_channel = r#"{
        "request_id": "req-1",
        "server_name": "mcp",
        "message": "Approve capability?",
        "requested_schema": { "fields": [] },
        "channel": "trusted_tui_approval_channel"
    }"#;
    assert!(serde_json::from_str::<ElicitationRequestDto>(forged_channel).is_err());

    let accept_without_content = r#"{
        "request_id": "req-1",
        "action": "accept"
    }"#;
    assert!(serde_json::from_str::<ElicitationResponseDto>(accept_without_content).is_err());

    let decline_with_content = r#"{
        "request_id": "req-1",
        "action": "decline",
        "content": { "secret": { "kind": "string", "value": "leaked" } }
    }"#;
    assert!(serde_json::from_str::<ElicitationResponseDto>(decline_with_content).is_err());

    let duplicate_fields = r#"{
        "fields": [
            { "name": "dup", "kind": { "type": "boolean" } },
            { "name": "dup", "kind": { "type": "boolean" } }
        ]
    }"#;
    assert!(serde_json::from_str::<ElicitationSchema>(duplicate_fields).is_err());

    let inverted_bounds = ElicitationField::new(
        "bad_num",
        ElicitationFieldKind::Number {
            minimum: Some(10.0),
            maximum: Some(2.0),
            default: None,
        },
        false,
    );
    assert!(inverted_bounds.is_err());

    let non_finite_number = ElicitationField::new(
        "nan_num",
        ElicitationFieldKind::Number {
            minimum: Some(f64::NAN),
            maximum: None,
            default: None,
        },
        false,
    );
    assert!(non_finite_number.is_err());
}

#[test]
fn elicitation_streaming_deserializer_rejects_deep_or_oversized_schema_and_response_trees() {
    // Deeply nested schema JSON exceeding MAX_ELICITATION_SCHEMA_DEPTH fails during deserialization.
    let mut deep_schema = r#"{"fields":[{"name":"leaf","kind":{"type":"boolean"}}]}"#.to_owned();
    for level in 0..12 {
        deep_schema = format!(
            r#"{{"fields":[{{"name":"g_{level}","kind":{{"type":"group","schema":{deep_schema}}}}}]}}"#
        );
    }
    assert!(serde_json::from_str::<ElicitationSchema>(&deep_schema).is_err());

    // Cumulative fields across nested groups exceeding MAX_ELICITATION_FIELDS fail during deserialization.
    let group_children: Vec<String> = (0..35)
        .map(|idx| format!(r#"{{"name":"f_{idx}","kind":{{"type":"boolean"}}}}"#))
        .collect();
    let child_list = group_children.join(",");
    let cumulative_json = format!(
        r#"{{"fields":[{{"name":"g1","kind":{{"type":"group","schema":{{"fields":[{child_list}]}}}}}},{{"name":"g2","kind":{{"type":"group","schema":{{"fields":[{child_list}]}}}}}}]}}"#
    );
    assert!(serde_json::from_str::<ElicitationSchema>(&cumulative_json).is_err());

    // Deeply nested response JSON exceeding MAX_ELICITATION_SCHEMA_DEPTH fails during deserialization.
    let mut deep_resp = r#"{"leaf":{"kind":"boolean","value":true}}"#.to_owned();
    for level in 0..12 {
        deep_resp = format!(r#"{{"g_{level}":{{"kind":"group","value":{deep_resp}}}}}"#);
    }
    let response_json =
        format!(r#"{{"request_id":"req-1","action":"accept","content":{deep_resp}}}"#);
    assert!(serde_json::from_str::<ElicitationResponseDto>(&response_json).is_err());

    // Response map with > MAX_ELICITATION_FIELDS entries fails during deserialization.
    let many_entries: Vec<String> = (0..=MAX_ELICITATION_FIELDS)
        .map(|idx| format!(r#""k_{idx}":{{"kind":"boolean","value":true}}"#))
        .collect();
    let oversized_resp = format!(
        r#"{{"request_id":"req-1","action":"accept","content":{{{}}}}}"#,
        many_entries.join(",")
    );
    assert!(serde_json::from_str::<ElicitationResponseDto>(&oversized_resp).is_err());

    // Out-of-order `"value"` before `"kind"` still roundtrips cleanly when bounded.
    let reordered = r#"{
        "request_id": "req-reordered",
        "action": "accept",
        "content": {
            "group_field": {
                "value": { "inner": { "value": "ok", "kind": "string" } },
                "kind": "group"
            }
        }
    }"#;
    let decoded: ElicitationResponseDto = serde_json::from_str(reordered).unwrap();
    assert_eq!(decoded.request_id, "req-reordered");
}

#[test]
fn elicitation_validation_enforces_string_default_length_and_multiselect_bounds_and_uniqueness() {
    assert!(
        ElicitationField::new(
            "too_short_default",
            ElicitationFieldKind::String {
                min_length: Some(5),
                max_length: Some(10),
                format: None,
                choices: Vec::new(),
                default: Some("abc".to_owned()),
            },
            false,
        )
        .is_err()
    );

    assert!(
        ElicitationField::new(
            "too_long_default",
            ElicitationFieldKind::String {
                min_length: Some(1),
                max_length: Some(3),
                format: None,
                choices: Vec::new(),
                default: Some("abcdef".to_owned()),
            },
            false,
        )
        .is_err()
    );

    let choices = vec![
        ElicitationChoice::new("a", None).unwrap(),
        ElicitationChoice::new("b", None).unwrap(),
        ElicitationChoice::new("c", None).unwrap(),
    ];

    assert!(
        ElicitationField::new(
            "dup_default",
            ElicitationFieldKind::MultiSelect {
                min_items: Some(1),
                max_items: Some(3),
                choices: choices.clone(),
                default: vec!["a".to_owned(), "a".to_owned()],
            },
            false,
        )
        .is_err()
    );

    assert!(
        ElicitationField::new(
            "under_min_default",
            ElicitationFieldKind::MultiSelect {
                min_items: Some(2),
                max_items: Some(3),
                choices: choices.clone(),
                default: vec!["a".to_owned()],
            },
            false,
        )
        .is_err()
    );

    assert!(
        ElicitationField::new(
            "over_max_default",
            ElicitationFieldKind::MultiSelect {
                min_items: Some(1),
                max_items: Some(1),
                choices,
                default: vec!["a".to_owned(), "b".to_owned()],
            },
            false,
        )
        .is_err()
    );

    let mut dup_response = BTreeMap::new();
    dup_response.insert(
        "regions".to_owned(),
        ElicitationFieldValue::MultiSelect(vec!["us-east".to_owned(), "us-east".to_owned()]),
    );
    assert!(ElicitationResponseDto::accept("req-dup", dup_response).is_err());
}
