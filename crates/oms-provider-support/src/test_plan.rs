//! Builders for the request plans in the unit tests.

use oms_contracts::{
    ApprovalSeverity, ArtifactDigest, AttemptId, AuthorizationDomain, BlobRef, BranchId,
    CanonicalMessage, ContentBlock, ContentDigest, DeliveryState, ExecutionContextScope,
    ExecutionOwner, InjectionReceipt, LogicalCallId, MessageRole, MountMode, PromptRegion,
    ProviderAccountAffinity, ProviderCallId, ProviderRequestPlan, ReplayCompatibilityKey, RunId,
    SchedulingClass, SessionId, SpeculationClass, ToolCallSpec, ToolDescriptor, ToolOutcome,
    ToolOutput, ToolResultBlock, TurnId,
};
use serde_json::{Value, json};

pub(crate) fn plan(messages: Vec<CanonicalMessage>) -> ProviderRequestPlan {
    ProviderRequestPlan {
        session_id: SessionId::new(1),
        branch_id: BranchId::new(1),
        run_id: RunId::new(1),
        turn_id: TurnId::new(1),
        attempt_id: AttemptId::new(1),
        model: "model".to_owned(),
        messages,
        tools: Vec::new(),
        rendered_contributions: Vec::new(),
        replay_attachments: Vec::new(),
        continuation: None,
        projection_constraints: None,
        cache_routing_key: None,
        prefix_fingerprint: None,
        authorization_domain: AuthorizationDomain::new("domain").unwrap(),
        plan_digest: ContentDigest::sha256_of(b"plan"),
    }
}

pub(crate) fn message(
    entry_id: u64,
    role: MessageRole,
    content: Vec<ContentBlock>,
) -> CanonicalMessage {
    CanonicalMessage {
        entry_id,
        parent_entry_id: entry_id.checked_sub(1).filter(|parent| *parent > 0),
        turn_id: TurnId::new(1),
        role,
        content,
        created_at_unix_ms: 1,
        injection_receipts: Vec::new(),
    }
}

pub(crate) fn text(text: &str) -> ContentBlock {
    ContentBlock::Text {
        text: text.to_owned(),
    }
}

pub(crate) fn tool_call(number: u64, native_id: Option<&str>) -> ContentBlock {
    ContentBlock::ToolCall(ToolCallSpec {
        logical_call_id: LogicalCallId::new(number),
        provider_call_id: native_id.map(|id| ProviderCallId::new(id).unwrap()),
        provider_item_id: None,
        execution_owner: ExecutionOwner::Host,
        tool_name: "read".to_owned(),
        arguments_json: json!({"path": "a"}),
    })
}

pub(crate) fn tool_result(number: u64, native_id: Option<&str>) -> ToolResultBlock {
    ToolResultBlock {
        logical_call_id: LogicalCallId::new(number),
        provider_call_id: native_id.map(|id| ProviderCallId::new(id).unwrap()),
        provider_item_id: None,
        tool_name: "read".to_owned(),
        outcome: ToolOutcome::Completed {
            output: ToolOutput::text("ok"),
        },
    }
}

pub(crate) fn tool(input_schema_json: Value) -> ToolDescriptor {
    ToolDescriptor {
        tool_id: "read".to_owned(),
        description: "Read a file".to_owned(),
        input_schema_json,
        scheduling_class: SchedulingClass::Read,
        conflict_footprint: None,
        approval_severity: ApprovalSeverity::Low,
        speculation_class: SpeculationClass::None,
        mount_mode: MountMode::TopLevel,
        required_capabilities: Vec::new(),
    }
}

pub(crate) fn receipt(id: &str, placement: PromptRegion, ordering_key: &str) -> InjectionReceipt {
    InjectionReceipt {
        injection_id: id.to_owned(),
        module_digest: ArtifactDigest::sha256_of(b"module"),
        config_digest: ContentDigest::sha256_of(b"config"),
        renderer_version: semver::Version::new(1, 0, 0),
        placement,
        ordering_key: ordering_key.to_owned(),
        rendered_content_ref: BlobRef::new(format!("blob:{id}")).unwrap(),
        rendered_content_digest: ContentDigest::sha256_of(id.as_bytes()),
        visibility_scope: ExecutionContextScope::UserGlobal,
        delivery_state: DeliveryState::Frozen,
        delivered_at_unix_ms: None,
    }
}

pub(crate) fn compatibility_key() -> ReplayCompatibilityKey {
    ReplayCompatibilityKey {
        provider_impl: "oms/provider-test".to_owned(),
        api_family: "test".to_owned(),
        endpoint: "https://example.com".to_owned(),
        account_scope: ProviderAccountAffinity::new("account").unwrap(),
        model_compat_class: "test-v1".to_owned(),
        encoding_rev: "v1".to_owned(),
    }
}
