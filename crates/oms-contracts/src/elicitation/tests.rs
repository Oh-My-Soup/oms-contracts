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
