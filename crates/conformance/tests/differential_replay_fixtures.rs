//! RFC-0001 v5 Phase 2 Cross-Provider Differential Replay & Cache-Identity Conformance Fixtures
//! (§4.4 Slot 1, §6.2, Astra 6.3 R9–R11 & R25).
//!
//! Exercises the real `oms-provider-anthropic`, `oms-provider-openai`, `oms-provider-google`,
//! and `oms-kernel` implementations side-by-side across 5 conformance fixtures:
//!
//! 1. `fixture_1_anthropic_signed_replay_and_cross_provider_switch`:
//!    Anthropic SSE capture with empty-text signed `thinking` + non-empty signed `thinking` +
//!    `redacted_thinking` + signed `NativeCompaction` + unsorted `tool_changes` -> byte-exact
//!    verbatim replay in Anthropic on Turn 2, AND clean mid-session switching to `OpenAI` or
//!    Google (plus compatibility-mismatched Anthropic) stripping foreign signed attachments
//!    with zero encrypted/signed JSON garbage or reasoning plaintext leakage.
//! 2. `fixture_2_anthropic_cache_breakpoint_exhaustion_and_20_block_lookback`:
//!    >25-block multi-turn conversation + 16-tool parallel batch through `AnthropicMessagesProvider`,
//!    > verifying `ProjectionConstraints` (`cacheable_block_positions`, atomic exchange groups,
//!    > protected signed spans, warm prefix boundaries) and enforcing at most 4 `cache_control`
//!    > breakpoints placed at valid ~20-block lookback boundaries.
//! 3. `fixture_3_openai_native_compaction_replace_prefix_vs_append_delta`:
//!    `OpenAI` `AppendDelta` vs `ReplacePrefix` / `NativeCompaction` attachments coupled with
//!    `oms_kernel::plan_compaction`, stale pre-compaction continuation rejection, and expired
//!    `Continuation` full-history fallback — zero duplicated prefix turns and zero plaintext
//!    leakage of encrypted reasoning payloads.
//! 4. `fixture_4_live_steering_uncertainty_continuation_invalidation`:
//!    `oms_kernel::SteeringQueue` (`Queued -> Claimed -> Submitted -> Uncertain -> Restored`)
//!    coupled with `OpenAiResponsesProvider` continuation encoding: `Uncertain` ack immediately
//!    invalidates `Continuation` (`ContinuationStatus::Invalidated`), freezes FIFO delivery so
//!    later steering cannot overtake deferred items, and forces clean full-history canonical
//!    replay without duplicating or reordering steered messages.
//! 5. `fixture_5_subagent_six_identity_separation_and_fork_cache_eligibility`:
//!    Parent session, compatible prefix-fork subagent, and unrelated sibling subagent across
//!    all 6 distinct RFC §4.4 identities (`SessionId`, `ConversationId`,
//!    `ProviderAccountAffinity`, `PromptCacheRoutingKey`, `PromptPrefixFingerprint`,
//!    `AuthorizationDomain`), proving non-inheritance of `Continuation` (`previous_response_id`),
//!    `AuthorizationDomain`, secret handles, and session mutation leases, and proving that
//!    changing model, tool schemas, system instructions, or account affinity changes
//!    `PromptPrefixFingerprint` and recomputes cache eligibility across all three providers.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, ArtifactDigest, AttemptId, AuthorizationDomain, BlobRef, BranchId,
    CanonicalMessage, ConnectionEpoch, ContentBlock, ContentDigest, Continuation, ConversationId,
    DeliveryState, ExecutionContextScope, ExecutionOwner, HttpBrokerRequest, HttpBrokerResponse,
    InjectionReceipt, LogicalCallId, MessageRole, ModuleId, MountMode, PROVIDER_ATTACHMENT_VERSION,
    PromptCacheRoutingKey, PromptPrefixFingerprint, PromptRegion, ProviderAccountAffinity,
    ProviderCallId, ProviderEvent, ProviderFinishReason, ProviderRequestPlan, ReplayAttachment,
    ReplayMode, RunId, SchedulingClass, SecretHandleId, SessionId, SpanRange, SpeculationClass,
    ToolCallSpec, ToolDescriptor, ToolOutcome, ToolOutput, ToolResultBlock, TurnId,
};
use oms_kernel::{
    AuthorityLayers, BranchId as KernelBranchId, CapFlags, CapabilitySet,
    ConnectionEpoch as KernelConnectionEpoch, ContinuationStatus, Digest256, EntryKind,
    FencedWriteGuard, KernelError, LeaseEpoch as KernelLeaseEpoch, LeaseState, MoveState,
    QueueItemState, QueueKind, ResourceScope, Revision as KernelRevision, SessionArena,
    SteeringQueue, WriterId as KernelWriterId, admit_capability, check_fenced_cas,
    delegate_capabilities, delegate_strict_attenuate, plan_compaction,
};
use oms_provider_anthropic::{
    AnthropicCacheTtl, AnthropicMessagesConfig, AnthropicMessagesProvider,
    AnthropicSignedBlockKind, AnthropicSignedBlocksPayload, AnthropicThinkingConfig,
    BreakpointTarget, CACHE_LOOKBACK_BLOCKS, COMPACTION_BETA, DEFAULT_ANTHROPIC_MESSAGES_ENDPOINT,
    EncodeOptions as AnthropicEncodeOptions, FixedClock as AnthropicFixedClock,
    INTERLEAVED_THINKING_BETA, MAX_CACHE_BREAKPOINTS, PROVIDER_MODULE_ID as ANTHROPIC_PROVIDER_ID,
    VerbatimJson, VerbatimSignedBlock,
    compute_projection_digest as compute_anthropic_projection_digest,
    encode_messages_request_with_options, store_verified_payload as store_anthropic_payload,
};
use oms_provider_google::{
    DEFAULT_GOOGLE_API_BASE_URL, EncodeOptions as GoogleEncodeOptions,
    FixedClock as GoogleFixedClock, GoogleGeminiConfig, GoogleGeminiProvider, GoogleThinkingConfig,
    GoogleThinkingLevel, compute_projection_digest as compute_google_projection_digest,
    encode_generate_content_request_with_options,
};
use oms_provider_openai::{
    Clock as OpenAiClock, DEFAULT_OPENAI_RESPONSES_ENDPOINT, EncodeOptions as OpenAiEncodeOptions,
    FallbackReason, FixedClock as OpenAiFixedClock,
    InMemoryContributionResolver as OpenAiContributionResolver, OpenAiResponsesConfig,
    OpenAiResponsesProvider, PROVIDER_MODULE_ID as OPENAI_PROVIDER_ID, RequestReplayStrategy,
    compute_projection_digest as compute_openai_projection_digest,
    encode_responses_request_with_options,
};
use oms_sdk::{HttpCredentialBroker, Provider, SdkError};
use serde_json::{Value, json};
use tokio::sync::mpsc;

// ============================================================================
// Shared Broker & Transcript Helpers
// ============================================================================

struct RecordingHttpBroker {
    allowed_secrets: Option<BTreeSet<SecretHandleId>>,
    captured_requests: Mutex<Vec<HttpBrokerRequest>>,
    queued_responses: Mutex<VecDeque<HttpBrokerResponse>>,
}

impl RecordingHttpBroker {
    fn new(responses: Vec<HttpBrokerResponse>) -> Self {
        Self {
            allowed_secrets: None,
            captured_requests: Mutex::new(Vec::new()),
            queued_responses: Mutex::new(responses.into()),
        }
    }

    fn with_allowed_secrets(mut self, allowed: impl IntoIterator<Item = SecretHandleId>) -> Self {
        self.allowed_secrets = Some(allowed.into_iter().collect());
        self
    }

    fn captured(&self) -> Vec<HttpBrokerRequest> {
        self.captured_requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl HttpCredentialBroker for RecordingHttpBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        if let Some(allowed) = &self.allowed_secrets {
            match &req.secret_handle {
                Some(handle) if allowed.contains(handle) => {}
                Some(handle) => {
                    return Err(SdkError::CapabilityDenied(format!(
                        "secret handle `{handle}` is not authorized in this execution domain"
                    )));
                }
                None => {
                    return Err(SdkError::CapabilityDenied(
                        "missing brokered secret handle".to_owned(),
                    ));
                }
            }
        }
        self.captured_requests.lock().unwrap().push(req);
        Ok(self
            .queued_responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("RecordingHttpBroker ran out of queued responses"))
    }
}

fn sse_response(final_url: &str, sse_body: &str) -> HttpBrokerResponse {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_owned(), "text/event-stream".to_owned());
    HttpBrokerResponse {
        status: 200,
        headers,
        body: sse_body.as_bytes().to_vec(),
        final_url: final_url.to_owned(),
        redirect_count: 0,
    }
}

fn json_response(final_url: &str, raw_json: &str) -> HttpBrokerResponse {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_owned(), "application/json".to_owned());
    HttpBrokerResponse {
        status: 200,
        headers,
        body: raw_json.as_bytes().to_vec(),
        final_url: final_url.to_owned(),
        redirect_count: 0,
    }
}

fn sample_tool(name: &str, required_arg: &str) -> ToolDescriptor {
    ToolDescriptor {
        tool_id: name.to_owned(),
        description: format!("Brokered {name} tool"),
        input_schema_json: json!({
            "type": "object",
            "properties": {
                required_arg: { "type": "string" }
            },
            "required": [required_arg]
        }),
        scheduling_class: SchedulingClass::Read,
        conflict_footprint: None,
        approval_severity: ApprovalSeverity::Low,
        speculation_class: SpeculationClass::None,
        mount_mode: MountMode::TopLevel,
        required_capabilities: Vec::new(),
    }
}

fn canonical_msg(
    entry_id: u64,
    parent_entry_id: Option<u64>,
    turn_id: u64,
    role: MessageRole,
    content: Vec<ContentBlock>,
) -> CanonicalMessage {
    CanonicalMessage {
        entry_id,
        parent_entry_id,
        turn_id: TurnId::new(turn_id),
        role,
        content,
        created_at_unix_ms: 1_760_000_000_000 + entry_id,
        injection_receipts: Vec::new(),
    }
}

fn make_plan(
    session_id: u64,
    turn_id: u64,
    model: &str,
    auth_domain: &str,
    messages: Vec<CanonicalMessage>,
    tools: Vec<ToolDescriptor>,
) -> ProviderRequestPlan {
    ProviderRequestPlan {
        session_id: SessionId::new(session_id),
        branch_id: BranchId::initial(),
        run_id: RunId::initial(),
        turn_id: TurnId::new(turn_id),
        attempt_id: AttemptId::initial(),
        model: model.to_owned(),
        messages,
        tools,
        rendered_contributions: Vec::new(),
        replay_attachments: Vec::new(),
        continuation: None,
        projection_constraints: None,
        cache_routing_key: None,
        prefix_fingerprint: None,
        authorization_domain: AuthorizationDomain::new(auth_domain).unwrap(),
        plan_digest: ContentDigest::sha256_of(
            format!("plan:{session_id}:{turn_id}:{model}:{auth_domain}").as_bytes(),
        ),
    }
}

async fn drain_provider_events(mut rx: mpsc::Receiver<ProviderEvent>) -> Vec<ProviderEvent> {
    let mut out = Vec::new();
    while let Some(ev) = rx.recv().await {
        out.push(ev);
    }
    out
}

fn count_wire_cache_breakpoints(body: &Value) -> (usize, Vec<String>) {
    let mut count = 0usize;
    let mut locations = Vec::new();

    if let Some(sys) = body.get("system").and_then(Value::as_array) {
        for (i, block) in sys.iter().enumerate() {
            if block.get("cache_control").is_some() {
                count += 1;
                locations.push(format!("system[{i}]"));
            }
        }
    }
    if let Some(tools) = body.get("tools").and_then(Value::as_array) {
        for (i, tool) in tools.iter().enumerate() {
            if tool.get("cache_control").is_some() {
                count += 1;
                locations.push(format!("tools[{i}]"));
            }
        }
    }
    if let Some(msgs) = body.get("messages").and_then(Value::as_array) {
        for (msg_index, msg) in msgs.iter().enumerate() {
            if let Some(blocks) = msg.get("content").and_then(Value::as_array) {
                for (block_index, block) in blocks.iter().enumerate() {
                    if block.get("cache_control").is_some() {
                        count += 1;
                        let ty = block
                            .get("type")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown");
                        assert!(
                            matches!(ty, "text" | "image" | "tool_use" | "tool_result"),
                            "cache_control placed on non-cacheable block `{ty}` at messages[{msg_index}].content[{block_index}]"
                        );
                        locations.push(format!(
                            "messages[{msg_index}].content[{block_index}]({ty})"
                        ));
                    }
                }
            }
        }
    }
    (count, locations)
}

fn digest_of_str(text: &str) -> Digest256 {
    let hex = ContentDigest::sha256_of(text.as_bytes());
    let mut bytes = [0u8; 32];
    for (byte, chunk) in bytes
        .iter_mut()
        .zip(hex.as_hex().as_bytes().as_chunks::<2>().0)
    {
        *byte = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
    }
    Digest256::from_bytes(&bytes)
}

// ============================================================================
// FIXTURE 1: Anthropic Verbatim Signed Replay & Mid-Session Cross-Provider Switch
// ============================================================================

#[tokio::test]
async fn fixture_1_anthropic_signed_replay_and_cross_provider_switch() {
    // Deliberately unsorted JSON keys inside `compaction` and `tool_changes` so any intermediate
    // Value re-serialization or key sorting would corrupt the byte sequence!
    let raw_compaction_block = r#"{"type":"compaction","signature":"sig_cmp_VERBATIM_9001==","content":"Compacted prior architectural context","tool_changes":[{"z_action":"added","a_tool":"read_file","meta":{"zeta":99,"alpha":1,"middle":true}}]}"#;
    let empty_thinking_sig = "EqoB_EMPTY_THINKING_SIG_EXACT_BYTES_001==";
    let rich_sig_part_a = "EqoB_RICH_THINKING_SIG_PART_A_";
    let rich_sig_part_b = "PART_B_EXACT_002==";
    let rich_thinking_sig = format!("{rich_sig_part_a}{rich_sig_part_b}");
    let raw_redacted_block =
        r#"{"type":"redacted_thinking","data":"EmwK_ANTHROPIC_REDACTED_CIPHERTEXT_BLOB_777=="}"#;

    let anthropic_turn1_sse = format!(
        concat!(
            "event: message_start\n",
            "data: {{\"type\":\"message_start\",\"message\":{{\"id\":\"msg_ant_diff_01\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":320,\"cache_creation_input_tokens\":40,\"cache_read_input_tokens\":160,\"output_tokens\":1}}}}}}\n\n",
            // Block 0: Signed NativeCompaction with unsorted `tool_changes`
            "event: content_block_start\n",
            "data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{raw_compaction_block}}}\n\n",
            "event: content_block_stop\n",
            "data: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n",
            // Block 1: Signed thinking with EMPTY visible text (`""`)
            "event: content_block_start\n",
            "data: {{\"type\":\"content_block_start\",\"index\":1,\"content_block\":{{\"type\":\"thinking\",\"thinking\":\"\"}}}}\n\n",
            "event: content_block_delta\n",
            "data: {{\"type\":\"content_block_delta\",\"index\":1,\"delta\":{{\"type\":\"signature_delta\",\"signature\":\"{empty_thinking_sig}\"}}}}\n\n",
            "event: content_block_stop\n",
            "data: {{\"type\":\"content_block_stop\",\"index\":1}}\n\n",
            // Block 2: Signed thinking with streamed reasoning + split signature_delta
            "event: content_block_start\n",
            "data: {{\"type\":\"content_block_start\",\"index\":2,\"content_block\":{{\"type\":\"thinking\",\"thinking\":\"\"}}}}\n\n",
            "event: content_block_delta\n",
            "data: {{\"type\":\"content_block_delta\",\"index\":2,\"delta\":{{\"type\":\"thinking_delta\",\"thinking\":\"SECRET_ANTHROPIC_CHAIN_OF_THOUGHT: \"}}}}\n\n",
            "event: content_block_delta\n",
            "data: {{\"type\":\"content_block_delta\",\"index\":2,\"delta\":{{\"type\":\"thinking_delta\",\"thinking\":\"check Cargo.toml\"}}}}\n\n",
            "event: content_block_delta\n",
            "data: {{\"type\":\"content_block_delta\",\"index\":2,\"delta\":{{\"type\":\"signature_delta\",\"signature\":\"{rich_sig_part_a}\"}}}}\n\n",
            "event: content_block_delta\n",
            "data: {{\"type\":\"content_block_delta\",\"index\":2,\"delta\":{{\"type\":\"signature_delta\",\"signature\":\"{rich_sig_part_b}\"}}}}\n\n",
            "event: content_block_stop\n",
            "data: {{\"type\":\"content_block_stop\",\"index\":2}}\n\n",
            // Block 3: Redacted thinking block
            "event: content_block_start\n",
            "data: {{\"type\":\"content_block_start\",\"index\":3,\"content_block\":{raw_redacted_block}}}\n\n",
            "event: content_block_stop\n",
            "data: {{\"type\":\"content_block_stop\",\"index\":3}}\n\n",
            // Block 4: Visible assistant text
            "event: content_block_start\n",
            "data: {{\"type\":\"content_block_start\",\"index\":4,\"content_block\":{{\"type\":\"text\",\"text\":\"\"}}}}\n\n",
            "event: content_block_delta\n",
            "data: {{\"type\":\"content_block_delta\",\"index\":4,\"delta\":{{\"type\":\"text_delta\",\"text\":\"Reading Cargo.toml via broker.\"}}}}\n\n",
            "event: content_block_stop\n",
            "data: {{\"type\":\"content_block_stop\",\"index\":4}}\n\n",
            // Block 5: Host-owned tool_use
            "event: content_block_start\n",
            "data: {{\"type\":\"content_block_start\",\"index\":5,\"content_block\":{{\"type\":\"tool_use\",\"id\":\"toolu_diff_01\",\"name\":\"read_file\",\"input\":{{}}}}}}\n\n",
            "event: content_block_delta\n",
            "data: {{\"type\":\"content_block_delta\",\"index\":5,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":\"{{\\\"path\\\":\\\"Cargo.toml\\\"}}\"}}}}\n\n",
            "event: content_block_stop\n",
            "data: {{\"type\":\"content_block_stop\",\"index\":5}}\n\n",
            "event: message_delta\n",
            "data: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"tool_use\"}},\"usage\":{{\"output_tokens\":95}}}}\n\n",
            "event: message_stop\n",
            "data: {{\"type\":\"message_stop\"}}\n\n"
        ),
        raw_compaction_block = raw_compaction_block,
        empty_thinking_sig = empty_thinking_sig,
        rich_sig_part_a = rich_sig_part_a,
        rich_sig_part_b = rich_sig_part_b,
        raw_redacted_block = raw_redacted_block,
    );

    let anthropic_turn2_sse = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_ant_diff_02\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"usage\":{\"input_tokens\":600,\"output_tokens\":1}}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"Cargo.toml verified on Anthropic.\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":14}}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n"
    );

    let ant_broker = Arc::new(RecordingHttpBroker::new(vec![
        sse_response(DEFAULT_ANTHROPIC_MESSAGES_ENDPOINT, &anthropic_turn1_sse),
        sse_response(DEFAULT_ANTHROPIC_MESSAGES_ENDPOINT, anthropic_turn2_sse),
    ]));

    let ant_config = AnthropicMessagesConfig::new(
        DEFAULT_ANTHROPIC_MESSAGES_ENDPOINT,
        "claude-sonnet-4-5",
        ProviderAccountAffinity::new("acct-anthropic-team").unwrap(),
        SecretHandleId::new("secret-anthropic-key").unwrap(),
    )
    .with_system_override("You are a rigorous multi-provider conformance assistant.")
    .with_thinking(AnthropicThinkingConfig::enabled_with_budget(4096));

    let ant_provider = AnthropicMessagesProvider::new(ant_config.clone(), ant_broker.clone())
        .unwrap()
        .with_clock(Arc::new(AnthropicFixedClock::new(1_760_000_100_000)));

    let tools = vec![sample_tool("read_file", "path")];

    // 1. Capture Turn 1 from Anthropic SSE.
    let user_entry_1 = canonical_msg(
        1,
        None,
        1,
        MessageRole::User,
        vec![ContentBlock::Text {
            text: "Inspect Cargo.toml".to_owned(),
        }],
    );
    let plan_turn1 = make_plan(
        1,
        1,
        "claude-sonnet-4-5",
        "domain-fixture-1",
        vec![user_entry_1.clone()],
        tools.clone(),
    );

    let (tx1, rx1) = mpsc::channel(64);
    let turn1_res = ant_provider.stream_turn(plan_turn1, tx1).await.unwrap();
    let turn1_events = drain_provider_events(rx1).await;

    assert_eq!(turn1_res.finish_reason, ProviderFinishReason::ToolCalls);
    assert_eq!(turn1_res.tool_calls.len(), 1);
    assert_eq!(
        turn1_res.tool_calls[0]
            .provider_call_id
            .as_ref()
            .unwrap()
            .as_str(),
        "toolu_diff_01"
    );

    // Empty-text signed thinking block MUST be retained in canonical assistant_content.
    assert!(turn1_res.assistant_content.iter().any(|block| matches!(
        block,
        ContentBlock::Reasoning { text, signature: Some(sig) }
        if text.is_empty() && sig == empty_thinking_sig
    )));
    // Non-empty signed thinking block MUST be retained with reassembled signature.
    assert!(turn1_res.assistant_content.iter().any(|block| matches!(
        block,
        ContentBlock::Reasoning { text, signature: Some(sig) }
        if text == "SECRET_ANTHROPIC_CHAIN_OF_THOUGHT: check Cargo.toml" && sig == &rich_thinking_sig
    )));
    // Redacted thinking block MUST be represented canonically as ContentBlock::Redacted (digest only).
    assert!(turn1_res.assistant_content.iter().any(|block| matches!(
        block,
        ContentBlock::Redacted { reason, digest: Some(_) }
        if reason == "anthropic_redacted_thinking"
    )));

    // Verify all 3 durable ReplayAttachments were minted (`SignedBlock`, `NativeCompaction`, `CorrelationMetadata`).
    let has_signed = turn1_res
        .replay_attachments
        .iter()
        .any(|attachment| attachment.replay_mode == ReplayMode::SignedBlock);
    let has_compaction = turn1_res
        .replay_attachments
        .iter()
        .any(|attachment| attachment.replay_mode == ReplayMode::NativeCompaction);
    let has_corr = turn1_res
        .replay_attachments
        .iter()
        .any(|attachment| attachment.replay_mode == ReplayMode::CorrelationMetadata);
    assert!(has_signed && has_compaction && has_corr);
    assert_eq!(
        turn1_events
            .iter()
            .filter(|event| matches!(event, ProviderEvent::ReplayAttachmentProduced(_)))
            .count(),
        3
    );

    // Build shared Turn 2 canonical transcript (Entries 1, 2, 3) + Anthropic replay attachments.
    let assistant_entry_2 = canonical_msg(
        2,
        Some(1),
        1,
        MessageRole::Assistant,
        turn1_res.assistant_content.clone(),
    );
    let tool_entry_3 = canonical_msg(
        3,
        Some(2),
        1,
        MessageRole::Tool,
        vec![ContentBlock::ToolResult(ToolResultBlock {
            logical_call_id: turn1_res.tool_calls[0].logical_call_id,
            provider_call_id: turn1_res.tool_calls[0].provider_call_id.clone(),
            provider_item_id: None,
            tool_name: "read_file".to_owned(),
            outcome: ToolOutcome::Completed {
                output: ToolOutput::text("[package]\nname = \"oms-conformance-fixture\""),
            },
        })],
    );
    let shared_transcript = vec![user_entry_1, assistant_entry_2, tool_entry_3];

    // 2A. Turn 2 on Anthropic: verify byte-for-byte verbatim replay of every signed block + unsorted `tool_changes`!
    let mut ant_plan_turn2 = make_plan(
        1,
        2,
        "claude-sonnet-4-5",
        "domain-fixture-1",
        shared_transcript.clone(),
        tools.clone(),
    );
    ant_plan_turn2.replay_attachments = turn1_res.replay_attachments.clone();

    let (tx2_ant, _rx2_ant) = mpsc::channel(32);
    let ant_turn2_res = ant_provider
        .stream_turn(ant_plan_turn2.clone(), tx2_ant)
        .await
        .unwrap();
    assert_eq!(ant_turn2_res.finish_reason, ProviderFinishReason::Stop);

    let ant_captured = ant_broker.captured();
    assert_eq!(ant_captured.len(), 2);
    let ant_turn2_raw = std::str::from_utf8(&ant_captured[1].body).unwrap();

    let expected_verbatim_empty_thinking = format!(
        "{{\"type\":\"thinking\",\"thinking\":\"\",\"signature\":\"{empty_thinking_sig}\"}}"
    );
    let expected_verbatim_rich_thinking = format!(
        "{{\"type\":\"thinking\",\"thinking\":\"SECRET_ANTHROPIC_CHAIN_OF_THOUGHT: check Cargo.toml\",\"signature\":\"{rich_thinking_sig}\"}}"
    );

    assert!(
        ant_turn2_raw.contains(raw_compaction_block),
        "Anthropic Turn 2 MUST replay signed NativeCompaction + unsorted tool_changes byte-for-byte!\nbody={ant_turn2_raw}"
    );
    assert!(
        ant_turn2_raw.contains(&expected_verbatim_empty_thinking),
        "Anthropic Turn 2 MUST replay empty-text signed thinking byte-for-byte!\nbody={ant_turn2_raw}"
    );
    assert!(
        ant_turn2_raw.contains(&expected_verbatim_rich_thinking),
        "Anthropic Turn 2 MUST replay rich signed thinking byte-for-byte!\nbody={ant_turn2_raw}"
    );
    assert!(
        ant_turn2_raw.contains(raw_redacted_block),
        "Anthropic Turn 2 MUST replay redacted_thinking byte-for-byte!\nbody={ant_turn2_raw}"
    );

    let ant_beta_header = ant_captured[1]
        .headers
        .get("anthropic-beta")
        .expect("expected anthropic-beta header on Turn 2");
    assert!(ant_beta_header.contains(COMPACTION_BETA));
    assert!(ant_beta_header.contains(INTERLEAVED_THINKING_BETA));

    // Also verify same-provider `compatibility_key` mismatch (e.g. different Anthropic account scope)
    // cleanly strips all 3 signed/compaction attachments instead of sending invalid cross-account signatures!
    let alt_ant_config = AnthropicMessagesConfig::new(
        DEFAULT_ANTHROPIC_MESSAGES_ENDPOINT,
        "claude-sonnet-4-5",
        ProviderAccountAffinity::new("acct-anthropic-DIFFERENT-ORG").unwrap(),
        SecretHandleId::new("secret-anthropic-alt").unwrap(),
    );
    let alt_ant_encoded = encode_messages_request_with_options(
        &alt_ant_config,
        &ant_plan_turn2,
        &AnthropicEncodeOptions::new().with_replay_store(ant_provider.replay_store().as_ref()),
    )
    .unwrap();
    assert_eq!(alt_ant_encoded.stripped_foreign_attachments, 3);
    let alt_ant_raw = std::str::from_utf8(&alt_ant_encoded.body_bytes).unwrap();
    assert!(!alt_ant_raw.contains(empty_thinking_sig));
    assert!(!alt_ant_raw.contains("sig_cmp_VERBATIM_9001=="));
    assert!(!alt_ant_raw.contains("EmwK_ANTHROPIC_REDACTED_CIPHERTEXT_BLOB_777=="));

    // 2B. Switch mid-session to OpenAI (`OpenAiResponsesProvider`):
    //     Pass the EXACT same canonical transcript + Anthropic `replay_attachments`!
    let openai_turn2_sse = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_oa_switched_02\",\"status\":\"in_progress\"}}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"delta\":\"Switched cleanly to OpenAI.\"}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_oa_switched_02\",\"status\":\"completed\",\"usage\":{\"input_tokens\":120,\"output_tokens\":8}}}\n\n"
    );
    let oa_broker = Arc::new(RecordingHttpBroker::new(vec![sse_response(
        DEFAULT_OPENAI_RESPONSES_ENDPOINT,
        openai_turn2_sse,
    )]));
    let oa_config = OpenAiResponsesConfig::new(
        DEFAULT_OPENAI_RESPONSES_ENDPOINT,
        "gpt-5.4",
        ProviderAccountAffinity::new("acct-openai-team").unwrap(),
        SecretHandleId::new("secret-openai-key").unwrap(),
    )
    .with_instructions_override("You are a rigorous multi-provider conformance assistant.");
    let oa_provider = OpenAiResponsesProvider::new(oa_config, oa_broker.clone())
        .unwrap()
        .with_clock(Arc::new(OpenAiFixedClock::new(1_760_000_200_000)));

    let mut oa_plan_turn2 = make_plan(
        1,
        2,
        "gpt-5.4",
        "domain-fixture-1",
        shared_transcript.clone(),
        tools.clone(),
    );
    oa_plan_turn2.replay_attachments = turn1_res.replay_attachments.clone();

    let (tx2_oa, _rx2_oa) = mpsc::channel(32);
    let oa_turn2_res = oa_provider
        .stream_turn(oa_plan_turn2, tx2_oa)
        .await
        .unwrap();
    assert_eq!(oa_turn2_res.finish_reason, ProviderFinishReason::Stop);
    assert_eq!(
        oa_turn2_res.assistant_content,
        vec![ContentBlock::Text {
            text: "Switched cleanly to OpenAI.".to_owned(),
        }]
    );

    let oa_captured = oa_broker.captured();
    assert_eq!(oa_captured.len(), 1);
    let oa_raw_body = std::str::from_utf8(&oa_captured[0].body).unwrap();
    let oa_json: Value = serde_json::from_slice(&oa_captured[0].body).unwrap();

    // Verify canonical messages replayed cleanly on OpenAI (`user`, `assistant`, `function_call`, `function_call_output`).
    let oa_inputs = oa_json["input"].as_array().unwrap();
    assert!(
        oa_inputs.iter().any(
            |item| item["role"] == "user" && item["content"][0]["text"] == "Inspect Cargo.toml"
        )
    );
    assert!(
        oa_inputs
            .iter()
            .any(|item| item["type"] == "function_call" && item["call_id"] == "toolu_diff_01")
    );
    assert!(
        oa_inputs.iter().any(
            |item| item["type"] == "function_call_output" && item["call_id"] == "toolu_diff_01"
        )
    );

    // ZERO Anthropic signed/encrypted JSON garbage or reasoning plaintext downgrade in OpenAI wire payload!
    for forbidden in [
        empty_thinking_sig,
        rich_sig_part_a,
        "SECRET_ANTHROPIC_CHAIN_OF_THOUGHT",
        "EmwK_ANTHROPIC_REDACTED_CIPHERTEXT_BLOB_777==",
        "sig_cmp_VERBATIM_9001==",
        "tool_changes",
        "z_action",
        "\"type\":\"redacted_thinking\"",
    ] {
        assert!(
            !oa_raw_body.contains(forbidden),
            "OpenAI wire body leaked incompatible Anthropic payload `{forbidden}`!\nbody={oa_raw_body}"
        );
    }
    assert!(
        oa_raw_body.contains("[redacted: anthropic_redacted_thinking]"),
        "OpenAI wire body should carry only the safe canonical ContentBlock::Redacted marker"
    );

    // 2C. Switch mid-session to Google Gemini (`GoogleGeminiProvider`):
    //     Pass the EXACT same canonical transcript + Anthropic `replay_attachments`!
    let google_turn2_sse = "data: {\"responseId\":\"gem_switched_02\",\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Switched cleanly to Google Gemini.\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":110,\"candidatesTokenCount\":9,\"totalTokenCount\":119}}\n\n";
    let google_url = format!(
        "{DEFAULT_GOOGLE_API_BASE_URL}/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
    );
    let google_broker = Arc::new(RecordingHttpBroker::new(vec![sse_response(
        &google_url,
        google_turn2_sse,
    )]));
    let google_config = GoogleGeminiConfig::new(
        DEFAULT_GOOGLE_API_BASE_URL,
        "gemini-2.5-pro",
        ProviderAccountAffinity::new("acct-google-team").unwrap(),
        SecretHandleId::new("secret-google-key").unwrap(),
    )
    .with_system_instruction_override("You are a rigorous multi-provider conformance assistant.")
    .with_thinking(GoogleThinkingConfig::with_level(GoogleThinkingLevel::High));
    let google_provider = GoogleGeminiProvider::new(google_config.clone(), google_broker.clone())
        .unwrap()
        .with_clock(Arc::new(GoogleFixedClock::new(1_760_000_250_000)));

    let mut google_plan_turn2 = make_plan(
        1,
        2,
        "gemini-2.5-pro",
        "domain-fixture-1",
        shared_transcript,
        tools,
    );
    google_plan_turn2.replay_attachments = turn1_res.replay_attachments;

    // Directly confirm encoder reports all 3 incompatible Anthropic attachments stripped.
    let google_encoded = encode_generate_content_request_with_options(
        &google_config,
        &google_plan_turn2,
        &GoogleEncodeOptions::new(),
    )
    .unwrap();
    assert_eq!(google_encoded.stripped_foreign_attachments, 3);

    let (tx2_g, _rx2_g) = mpsc::channel(32);
    let google_turn2_res = google_provider
        .stream_turn(google_plan_turn2, tx2_g)
        .await
        .unwrap();
    assert_eq!(google_turn2_res.finish_reason, ProviderFinishReason::Stop);
    assert_eq!(
        google_turn2_res.assistant_content,
        vec![ContentBlock::Text {
            text: "Switched cleanly to Google Gemini.".to_owned(),
        }]
    );

    let google_captured = google_broker.captured();
    assert_eq!(google_captured.len(), 1);
    let google_raw_body = std::str::from_utf8(&google_captured[0].body).unwrap();
    let google_json: Value = serde_json::from_slice(&google_captured[0].body).unwrap();

    // Canonical contents (`user` -> `model` with `functionCall` -> `user` with `functionResponse`) replayed cleanly.
    let contents = google_json["contents"].as_array().unwrap();
    assert_eq!(contents.len(), 3);
    assert_eq!(contents[0]["role"], "user");
    assert_eq!(contents[1]["role"], "model");
    assert!(
        contents[1]["parts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|part| part["functionCall"]["name"] == "read_file"
                && part["functionCall"]["id"] == "toolu_diff_01")
    );
    assert_eq!(contents[2]["role"], "user");
    assert!(
        contents[2]["parts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|part| part["functionResponse"]["name"] == "read_file"
                && part["functionResponse"]["id"] == "toolu_diff_01")
    );

    // ZERO fake `thoughtSignature`, ZERO Anthropic signature bytes, ZERO encrypted/compaction leakage!
    for forbidden in [
        "thoughtSignature",
        empty_thinking_sig,
        rich_sig_part_a,
        "SECRET_ANTHROPIC_CHAIN_OF_THOUGHT",
        "EmwK_ANTHROPIC_REDACTED_CIPHERTEXT_BLOB_777==",
        "sig_cmp_VERBATIM_9001==",
        "tool_changes",
        "z_action",
        "\"type\":\"redacted_thinking\"",
    ] {
        assert!(
            !google_raw_body.contains(forbidden),
            "Google wire body leaked incompatible Anthropic payload `{forbidden}`!\nbody={google_raw_body}"
        );
    }
    assert!(
        google_raw_body.contains("[redacted: anthropic_redacted_thinking]"),
        "Google wire body should carry only the safe canonical ContentBlock::Redacted marker"
    );
}

// ============================================================================
// FIXTURE 2: Anthropic Cache Breakpoint Exhaustion & 20-Block Lookback
// ============================================================================

#[tokio::test]
async fn fixture_2_anthropic_cache_breakpoint_exhaustion_and_20_block_lookback() {
    let ant_turn_reply = r#"{"id":"msg_cache_ok","type":"message","role":"assistant","content":[{"type":"text","text":"16-tool parallel audit synthesized."}],"stop_reason":"end_turn","usage":{"input_tokens":4200,"cache_read_input_tokens":3100,"cache_creation_input_tokens":500,"output_tokens":24}}"#;
    let broker = Arc::new(RecordingHttpBroker::new(vec![json_response(
        DEFAULT_ANTHROPIC_MESSAGES_ENDPOINT,
        ant_turn_reply,
    )]));

    let config = AnthropicMessagesConfig::new(
        DEFAULT_ANTHROPIC_MESSAGES_ENDPOINT,
        "claude-sonnet-4-5",
        ProviderAccountAffinity::new("acct-anthropic-cache").unwrap(),
        SecretHandleId::new("secret-anthropic-cache").unwrap(),
    )
    .with_system_override("Primary system policy block.")
    .with_cache_ttl(AnthropicCacheTtl::Extended1h)
    .with_thinking(AnthropicThinkingConfig::enabled_with_budget(2048));

    let provider = AnthropicMessagesProvider::new(config.clone(), broker.clone()).unwrap();

    // Build a >25-block multi-turn conversation BEFORE the 16-tool parallel batch:
    // - Entry 1: Leading System message (2nd system block alongside `system_override`)
    // - 13 historical turns (26 user/assistant messages -> >25 historical blocks!), including:
    //   * Turn 4: Assistant turn with durable signed `thinking` + `redacted_thinking` attachment
    //     (non-cacheable blocks that still consume provider-visible lookback slots!)
    //   * Turn 7: Historical 2-tool exchange (atomic group)
    // - Turn 14: Pre-batch User prompt + 16-tool parallel `tool_use` Assistant turn +
    //   out-of-order `MessageRole::Tool` results (16 `tool_result` blocks, including a Denied error).
    let mut messages: Vec<CanonicalMessage> = Vec::new();
    let mut next_entry = 1u64;

    messages.push(canonical_msg(
        next_entry,
        None,
        1,
        MessageRole::System,
        vec![ContentBlock::Text {
            text: "Secondary repository-scoped system guideline.".to_owned(),
        }],
    ));
    next_entry += 1;

    let mut signed_assistant_entry = 0u64;
    let mut hist_tool_asst_entry = 0u64;
    let mut hist_tool_res_entry = 0u64;

    for turn in 1..=13u64 {
        let u_id = next_entry;
        next_entry += 1;
        messages.push(canonical_msg(
            u_id,
            Some(u_id - 1),
            turn,
            MessageRole::User,
            vec![ContentBlock::Text {
                text: format!("Historical user turn {turn}: analyze subsystem {turn}"),
            }],
        ));

        if turn == 7 {
            hist_tool_asst_entry = next_entry;
            next_entry += 1;
            let c1 = ProviderCallId::new("toolu_hist_01").unwrap();
            let c2 = ProviderCallId::new("toolu_hist_02").unwrap();
            messages.push(canonical_msg(
                hist_tool_asst_entry,
                Some(u_id),
                turn,
                MessageRole::Assistant,
                vec![
                    ContentBlock::ToolCall(ToolCallSpec {
                        logical_call_id: LogicalCallId::new(101),
                        provider_call_id: Some(c1.clone()),
                        provider_item_id: None,
                        execution_owner: ExecutionOwner::Host,
                        tool_name: "read_file".to_owned(),
                        arguments_json: json!({ "path": "crates/a.rs" }),
                    }),
                    ContentBlock::ToolCall(ToolCallSpec {
                        logical_call_id: LogicalCallId::new(102),
                        provider_call_id: Some(c2.clone()),
                        provider_item_id: None,
                        execution_owner: ExecutionOwner::Host,
                        tool_name: "list_dir".to_owned(),
                        arguments_json: json!({ "dir": "crates" }),
                    }),
                ],
            ));

            hist_tool_res_entry = next_entry;
            next_entry += 1;
            messages.push(canonical_msg(
                hist_tool_res_entry,
                Some(hist_tool_asst_entry),
                turn,
                MessageRole::Tool,
                vec![
                    ContentBlock::ToolResult(ToolResultBlock {
                        logical_call_id: LogicalCallId::new(101),
                        provider_call_id: Some(c1),
                        provider_item_id: None,
                        tool_name: "read_file".to_owned(),
                        outcome: ToolOutcome::Completed {
                            output: ToolOutput::text("pub mod a;"),
                        },
                    }),
                    ContentBlock::ToolResult(ToolResultBlock {
                        logical_call_id: LogicalCallId::new(102),
                        provider_call_id: Some(c2),
                        provider_item_id: None,
                        tool_name: "list_dir".to_owned(),
                        outcome: ToolOutcome::Completed {
                            output: ToolOutput::text("a.rs\nb.rs"),
                        },
                    }),
                ],
            ));

            let follow_asst = next_entry;
            next_entry += 1;
            messages.push(canonical_msg(
                follow_asst,
                Some(hist_tool_res_entry),
                turn,
                MessageRole::Assistant,
                vec![ContentBlock::Text {
                    text: "Historical subsystem 7 inspected.".to_owned(),
                }],
            ));
        } else {
            let a_id = next_entry;
            next_entry += 1;
            let mut blocks = vec![ContentBlock::Text {
                text: format!("Historical assistant turn {turn}: findings recorded."),
            }];
            if turn == 4 {
                signed_assistant_entry = a_id;
                blocks.insert(
                    0,
                    ContentBlock::Reasoning {
                        text: String::new(),
                        signature: Some("EqoB_TURN4_SIGNED_EMPTY_THINKING==".to_owned()),
                    },
                );
            }
            messages.push(canonical_msg(
                a_id,
                Some(u_id),
                turn,
                MessageRole::Assistant,
                blocks,
            ));
        }
    }

    // Store a verified SignedBlock ReplayAttachment for Turn 4 (`signed_assistant_entry`)
    // containing 2 non-cacheable blocks (`thinking` + `redacted_thinking`).
    let signed_payload = AnthropicSignedBlocksPayload {
        response_id: Some("msg_hist_t4".to_owned()),
        turn_id: TurnId::new(4),
        covered_entries: vec![signed_assistant_entry],
        blocks: vec![
            VerbatimSignedBlock {
                block_index: 0,
                kind: AnthropicSignedBlockKind::Thinking,
                raw_block_json: VerbatimJson::from_raw_json(
                    r#"{"type":"thinking","thinking":"","signature":"EqoB_TURN4_SIGNED_EMPTY_THINKING=="}"#,
                )
                .unwrap(),
            },
            VerbatimSignedBlock {
                block_index: 1,
                kind: AnthropicSignedBlockKind::RedactedThinking,
                raw_block_json: VerbatimJson::from_raw_json(
                    r#"{"type":"redacted_thinking","data":"EmwK_TURN4_REDACTED_DATA=="}"#,
                )
                .unwrap(),
            },
        ],
    };
    let signed_blob_ref = store_anthropic_payload(
        Some(provider.replay_store().as_ref()),
        serde_json::to_vec(&signed_payload).unwrap(),
    )
    .unwrap();
    let turn4_signed_attachment = ReplayAttachment {
        owner: ModuleId::new(ANTHROPIC_PROVIDER_ID).unwrap(),
        format_version: semver::Version::parse(PROVIDER_ATTACHMENT_VERSION).unwrap(),
        scope: "turn:4:signed_blocks".to_owned(),
        covered_entries: vec![signed_assistant_entry],
        base_projection_digest: ContentDigest::sha256_of(b"turn4-base"),
        compatibility_key: config.compatibility_key(),
        payload_ref: signed_blob_ref,
        replay_mode: ReplayMode::SignedBlock,
    };

    // Turn 14: Pre-batch user turn (historical warm prefix boundary right before 16-tool parallel batch!).
    let pre_batch_user_entry = next_entry;
    next_entry += 1;
    messages.push(canonical_msg(
        pre_batch_user_entry,
        Some(pre_batch_user_entry - 1),
        14,
        MessageRole::User,
        vec![ContentBlock::Text {
            text: "Audit all 16 crates in parallel now.".to_owned(),
        }],
    ));

    // 16-tool parallel batch (`16 tool_use + 16 tool_result = 32 provider blocks > 20-block lookback!`).
    let parallel_count = 16usize;
    let mut batch_calls = Vec::with_capacity(parallel_count);
    let mut batch_results_first_half = Vec::new();
    let mut batch_results_second_half = Vec::new();

    for i in 0..parallel_count {
        let logical_id = LogicalCallId::new(200 + i as u64);
        let native_id = ProviderCallId::new(format!("toolu_par16_{i:02}")).unwrap();
        batch_calls.push(ContentBlock::ToolCall(ToolCallSpec {
            logical_call_id: logical_id,
            provider_call_id: Some(native_id.clone()),
            provider_item_id: None,
            execution_owner: ExecutionOwner::Host,
            tool_name: "read_file".to_owned(),
            arguments_json: json!({ "path": format!("crates/mod_{i:02}/Cargo.toml") }),
        }));

        let outcome = if i == 11 {
            // Include a policy-denied tool call with whitespace reason to verify non-empty error invariant too.
            ToolOutcome::Denied {
                reason: "   ".to_owned(),
                hard_denial: true,
            }
        } else {
            ToolOutcome::Completed {
                output: ToolOutput::text(format!("[package]\nname = \"mod_{i:02}\"")),
            }
        };
        let res_block = ContentBlock::ToolResult(ToolResultBlock {
            logical_call_id: logical_id,
            provider_call_id: Some(native_id),
            provider_item_id: None,
            tool_name: "read_file".to_owned(),
            outcome,
        });
        if i < 8 {
            batch_results_first_half.push(res_block);
        } else {
            batch_results_second_half.push(res_block);
        }
    }

    let batch16_asst_entry = next_entry;
    next_entry += 1;
    messages.push(canonical_msg(
        batch16_asst_entry,
        Some(pre_batch_user_entry),
        14,
        MessageRole::Assistant,
        batch_calls,
    ));

    // Deliver second half BEFORE first half across two contiguous Tool entries to verify
    // merging + canonical tool_use call-order sorting!
    batch_results_second_half.reverse();
    batch_results_first_half.reverse();

    let batch16_tool_entry_a = next_entry;
    next_entry += 1;
    messages.push(canonical_msg(
        batch16_tool_entry_a,
        Some(batch16_asst_entry),
        14,
        MessageRole::Tool,
        batch_results_second_half,
    ));

    let batch16_tool_entry_b = next_entry;
    messages.push(canonical_msg(
        batch16_tool_entry_b,
        Some(batch16_tool_entry_a),
        14,
        MessageRole::Tool,
        batch_results_first_half,
    ));

    let tools = vec![
        sample_tool("read_file", "path"),
        sample_tool("list_dir", "dir"),
        sample_tool("grep_code", "pattern"),
    ];
    let mut plan = make_plan(
        2,
        15,
        "claude-sonnet-4-5",
        "domain-fixture-2",
        messages,
        tools,
    );
    plan.replay_attachments = vec![turn4_signed_attachment];

    // 1. Verify ProjectionConstraints via `AnthropicMessagesProvider::projection_constraints`.
    let constraints = provider.projection_constraints(&plan).await.unwrap();
    let encoded = encode_messages_request_with_options(
        provider.config(),
        &plan,
        &AnthropicEncodeOptions::new().with_replay_store(provider.replay_store().as_ref()),
    )
    .unwrap();

    // Total provider-visible blocks:
    // - 2 system blocks (`system_override` + leading System entry 1)
    // - 3 tool definitions
    // - 12 standard historical turns * 2 = 24 blocks
    // - Turn 4 extra 2 verbatim non-cacheable signed blocks (`thinking` + `redacted_thinking`) = 2 blocks
    // - Turn 7 historical exchange: 1 user + 2 tool_use + 2 tool_result + 1 follow-up assistant = 6 blocks
    // - Turn 14: 1 pre-batch user + 16 tool_use + 16 tool_result = 33 blocks
    // Total = 2 + 3 + 24 + 2 + 6 + 33 = 70 provider-visible blocks (68 cacheable + 2 non-cacheable signed).
    assert_eq!(encoded.cache_plan.total_provider_blocks, 70);
    assert_eq!(
        constraints.cacheable_block_positions.len(),
        68,
        "2 non-cacheable signed blocks MUST consume flat provider block slots without entering cacheable_block_positions"
    );

    // Atomic exchange groups MUST include both historical Turn 7 `[hist_tool_asst_entry, hist_tool_res_entry]`
    // and the trailing 16-tool batch `[batch16_asst_entry, batch16_tool_entry_a, batch16_tool_entry_b]`.
    assert!(
        constraints
            .atomic_exchange_groups
            .contains(&vec![hist_tool_asst_entry, hist_tool_res_entry])
    );
    assert!(constraints.atomic_exchange_groups.contains(&vec![
        batch16_asst_entry,
        batch16_tool_entry_a,
        batch16_tool_entry_b,
    ]));

    // Protected spans MUST cover leading System entry 1, signed Turn 4 entry, and trailing 16-tool exchange.
    let covers_entry = |spans: &[SpanRange], id: u64| {
        spans
            .iter()
            .any(|span| span.start_entry <= id && id <= span.end_entry)
    };
    assert!(covers_entry(&constraints.protected_spans, 1));
    assert!(covers_entry(
        &constraints.protected_spans,
        signed_assistant_entry
    ));
    assert!(covers_entry(
        &constraints.protected_spans,
        batch16_asst_entry
    ));
    assert!(covers_entry(
        &constraints.protected_spans,
        batch16_tool_entry_b
    ));

    // Permitted rewrite regions MUST NEVER overlap any protected span.
    for rw in &constraints.permitted_rewrite_regions {
        for prot in &constraints.protected_spans {
            let overlaps = rw.start_entry <= prot.end_entry && prot.start_entry <= rw.end_entry;
            assert!(
                !overlaps,
                "permitted_rewrite_region {rw:?} overlapped protected_span {prot:?}"
            );
        }
    }

    // 2. Drive full `AnthropicMessagesProvider::stream_turn` and inspect wire breakpoints!
    let (tx, _rx) = mpsc::channel(32);
    let turn_res = provider.stream_turn(plan, tx).await.unwrap();
    assert_eq!(turn_res.finish_reason, ProviderFinishReason::Stop);

    let captured = broker.captured();
    assert_eq!(captured.len(), 1);
    let wire_json: Value = serde_json::from_slice(&captured[0].body).unwrap();

    let (bp_count, bp_locations) = count_wire_cache_breakpoints(&wire_json);
    assert!(
        bp_count <= MAX_CACHE_BREAKPOINTS,
        "Anthropic wire request MUST NEVER exceed 4 cache_control breakpoints, got {bp_count}: {bp_locations:?}"
    );
    assert_eq!(bp_count, 4);
    assert!(
        encoded.cache_plan.lookback_bridge_placed,
        "32-block 16-tool parallel batch (>20-block lookback) MUST place historical warm-prefix bridge breakpoint"
    );

    // Verify exact breakpoint placement:
    // [0] system[1] (end of system prefix, flat pos 1)
    // [1] tools[2] (end of tool definitions, flat pos 4)
    // [2] pre-batch user prompt (right before the 16-tool parallel batch, flat pos 37)
    // [3] continuation edge (final 16th tool_result block, flat pos 69)
    assert_eq!(bp_locations[0], "system[1]");
    assert_eq!(bp_locations[1], "tools[2]");
    let msg_targets: Vec<(usize, usize, u32)> = encoded
        .cache_plan
        .breakpoints
        .iter()
        .filter_map(|bp| match *bp {
            BreakpointTarget::Message {
                message_index,
                block_index,
                flat_block_position,
            } => Some((message_index, block_index, flat_block_position)),
            _ => None,
        })
        .collect();
    assert_eq!(msg_targets.len(), 2);
    let (hist_msg_idx, _hist_blk_idx, hist_flat_pos) = msg_targets[0];
    let (tail_msg_idx, tail_blk_idx, tail_flat_pos) = msg_targets[1];
    assert_eq!(hist_flat_pos, 37);
    assert_eq!(tail_flat_pos, 69);
    assert!(
        (tail_flat_pos - hist_flat_pos) as usize > CACHE_LOOKBACK_BLOCKS,
        "16-tool exchange spanned {} blocks (>20), anchored cleanly at pre-batch boundary",
        tail_flat_pos - hist_flat_pos
    );
    for bp in &encoded.cache_plan.breakpoints {
        let pos = bp.flat_block_position();
        assert!(constraints.cacheable_block_positions.contains(&pos));
        assert!(constraints.warm_prefix_boundaries.contains(&pos));
    }
    assert_eq!(
        wire_json["messages"][hist_msg_idx]["content"][0]["text"],
        "Audit all 16 crates in parallel now."
    );

    // Verify all 16 parallel tool_result blocks were merged & sorted into canonical 00..=15 order
    // and item 11 preserved non-empty `is_error: true` content!
    let merged_tool_results = wire_json["messages"][tail_msg_idx]["content"]
        .as_array()
        .unwrap();
    assert_eq!(merged_tool_results.len(), 16);
    assert_eq!(tail_blk_idx, 15);
    for (i, tr) in merged_tool_results.iter().enumerate() {
        assert_eq!(tr["tool_use_id"], format!("toolu_par16_{i:02}"));
    }
    assert_eq!(merged_tool_results[11]["is_error"], true);
    assert_ne!(
        merged_tool_results[11]["content"].as_str().unwrap().trim(),
        ""
    );

    // 3. Pure Message-Only Exhaustion Sub-check (no system, no tools, 30 turns = 60 blocks):
    //    All 4 breakpoint slots are allocated to message exchange boundaries within valid lookback steps,
    //    still strictly capped at 4 breakpoints!
    let bare_config = AnthropicMessagesConfig::new(
        DEFAULT_ANTHROPIC_MESSAGES_ENDPOINT,
        "claude-sonnet-4-5",
        ProviderAccountAffinity::new("acct-anthropic-cache").unwrap(),
        SecretHandleId::new("secret-anthropic-cache").unwrap(),
    );
    let mut long_msgs = Vec::with_capacity(60);
    for i in 0..60u64 {
        let role = if i % 2 == 0 {
            MessageRole::User
        } else {
            MessageRole::Assistant
        };
        long_msgs.push(canonical_msg(
            i + 1,
            if i == 0 { None } else { Some(i) },
            (i / 2) + 1,
            role,
            vec![ContentBlock::Text {
                text: format!("Turn block {i}"),
            }],
        ));
    }
    let bare_plan = make_plan(
        2,
        31,
        "claude-sonnet-4-5",
        "domain-fixture-2",
        long_msgs,
        Vec::new(),
    );
    let bare_encoded = encode_messages_request_with_options(
        &bare_config,
        &bare_plan,
        &AnthropicEncodeOptions::new(),
    )
    .unwrap();
    let (bare_bp_count, _) = count_wire_cache_breakpoints(&bare_encoded.body);
    assert_eq!(bare_bp_count, MAX_CACHE_BREAKPOINTS);
    assert!(bare_encoded.cache_plan.lookback_bridge_placed);
    let bare_positions: Vec<u32> = bare_encoded
        .cache_plan
        .breakpoints
        .iter()
        .map(|breakpoint| breakpoint.flat_block_position())
        .collect();
    assert_eq!(bare_positions.len(), 4);
    for pair in bare_positions.windows(2) {
        assert!(
            pair[0] < pair[1] && (pair[1] - pair[0]) as usize <= CACHE_LOOKBACK_BLOCKS,
            "consecutive message breakpoints {bare_positions:?} must stay ordered and within 20-block lookback"
        );
    }
}

// ============================================================================
// FIXTURE 3: OpenAI NativeCompaction / ReplacePrefix vs AppendDelta & Fallback
// ============================================================================

#[tokio::test]
async fn fixture_3_openai_native_compaction_replace_prefix_vs_append_delta() {
    let turn1_sse = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_oa_cmp_t1\",\"status\":\"in_progress\"}}\n\n",
        "event: response.output_item.done\n",
        "data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"id\":\"rs_t1\",\"type\":\"reasoning\",\"summary\":[{\"type\":\"summary_text\",\"text\":\"ENCRYPTED_REASONING_T1_SUMMARY_DO_NOT_LEAK\"}],\"encrypted_content\":\"gAAAAAB_OPENAI_ENCRYPTED_REASONING_T1_CIPHERTEXT\"}}\n\n",
        "event: response.output_item.added\n",
        "data: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"id\":\"fc_oa_t1\",\"type\":\"function_call\",\"call_id\":\"call_oa_prefix_1\",\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"legacy_v1.rs\\\"}\"}}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_oa_cmp_t1\",\"status\":\"completed\",\"usage\":{\"input_tokens\":200,\"output_tokens\":45,\"output_tokens_details\":{\"reasoning_tokens\":30}}}}\n\n"
    );

    let turn2_sse = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_oa_cmp_t2\",\"status\":\"in_progress\"}}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"delta\":\"Legacy v1 module analyzed.\"}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_oa_cmp_t2\",\"status\":\"completed\",\"usage\":{\"input_tokens\":260,\"output_tokens\":16}}}\n\n"
    );

    let compacted_base_sse = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_oa_compacted_epoch1\",\"status\":\"in_progress\"}}\n\n",
        "event: response.output_item.done\n",
        "data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"id\":\"rs_t3\",\"type\":\"reasoning\",\"summary\":[{\"type\":\"summary_text\",\"text\":\"ENCRYPTED_REASONING_T3_POST_COMPACT_SECRET\"}],\"encrypted_content\":\"gAAAAAB_OPENAI_ENCRYPTED_REASONING_T3_CIPHERTEXT\"}}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":1,\"delta\":\"Compacted baseline acknowledged; ready for module v2.\"}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_oa_compacted_epoch1\",\"status\":\"completed\",\"usage\":{\"input_tokens\":140,\"output_tokens\":22,\"output_tokens_details\":{\"reasoning_tokens\":12}}}}\n\n"
    );

    let post_compact_delta_sse = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_oa_compacted_epoch2\",\"status\":\"in_progress\"}}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"delta\":\"Delta on compacted prefix succeeded.\"}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_oa_compacted_epoch2\",\"status\":\"completed\"}}\n\n"
    );

    let expired_fallback_sse = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_oa_compacted_fallback\",\"status\":\"in_progress\"}}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"delta\":\"Expired continuation recovered via compacted canonical history.\"}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_oa_compacted_fallback\",\"status\":\"completed\"}}\n\n"
    );

    let broker = Arc::new(RecordingHttpBroker::new(vec![
        sse_response(DEFAULT_OPENAI_RESPONSES_ENDPOINT, turn1_sse),
        sse_response(DEFAULT_OPENAI_RESPONSES_ENDPOINT, turn2_sse),
        sse_response(DEFAULT_OPENAI_RESPONSES_ENDPOINT, compacted_base_sse),
        sse_response(DEFAULT_OPENAI_RESPONSES_ENDPOINT, post_compact_delta_sse),
        sse_response(DEFAULT_OPENAI_RESPONSES_ENDPOINT, expired_fallback_sse),
    ]));

    let clock = Arc::new(OpenAiFixedClock::new(1_760_001_000_000));
    let config = OpenAiResponsesConfig::new(
        DEFAULT_OPENAI_RESPONSES_ENDPOINT,
        "gpt-5.4",
        ProviderAccountAffinity::new("acct-openai-compaction").unwrap(),
        SecretHandleId::new("secret-openai-compaction").unwrap(),
    )
    .with_continuation_ttl_ms(Some(60_000));

    let provider = OpenAiResponsesProvider::new(config.clone(), broker.clone())
        .unwrap()
        .with_clock(clock.clone());
    let tools = vec![sample_tool("read_file", "path")];

    // ------------------------------------------------------------------------
    // Phase A: Pre-compaction Turn 1 & Turn 2 (`AppendDelta` + valid `Continuation`)
    // ------------------------------------------------------------------------
    let sys_entry_1 = canonical_msg(
        1,
        None,
        1,
        MessageRole::System,
        vec![ContentBlock::Text {
            text: "Pinned system architecture invariant.".to_owned(),
        }],
    );
    let old_user_entry_2 = canonical_msg(
        2,
        Some(1),
        1,
        MessageRole::User,
        vec![ContentBlock::Text {
            text: "OLD_PRUNED_PREFIX_TURN: Inspect legacy_v1.rs".to_owned(),
        }],
    );

    let plan1 = make_plan(
        3,
        1,
        "gpt-5.4",
        "domain-fixture-3",
        vec![sys_entry_1.clone(), old_user_entry_2.clone()],
        tools.clone(),
    );
    let (tx1, _rx1) = mpsc::channel(32);
    let res1 = provider.stream_turn(plan1, tx1).await.unwrap();

    // Verify Turn 1 produced AppendDelta + CorrelationMetadata and captured encrypted Reasoning.
    assert!(
        res1.replay_attachments
            .iter()
            .any(
                |attachment| attachment.replay_mode == ReplayMode::AppendDelta
                    && attachment.covered_entries == vec![1, 2]
            )
    );
    assert!(res1.assistant_content.iter().any(|block| matches!(
        block,
        ContentBlock::Reasoning { text, signature: Some(sig) }
        if text == "ENCRYPTED_REASONING_T1_SUMMARY_DO_NOT_LEAK"
            && sig == "gAAAAAB_OPENAI_ENCRYPTED_REASONING_T1_CIPHERTEXT"
    )));

    let old_asst_entry_3 = canonical_msg(
        3,
        Some(2),
        1,
        MessageRole::Assistant,
        res1.assistant_content.clone(),
    );
    let old_tool_entry_4 = canonical_msg(
        4,
        Some(3),
        1,
        MessageRole::Tool,
        vec![ContentBlock::ToolResult(ToolResultBlock {
            logical_call_id: res1.tool_calls[0].logical_call_id,
            provider_call_id: res1.tool_calls[0].provider_call_id.clone(),
            provider_item_id: res1.tool_calls[0].provider_item_id.clone(),
            tool_name: "read_file".to_owned(),
            outcome: ToolOutcome::Completed {
                output: ToolOutput::text("// legacy_v1 contents"),
            },
        })],
    );

    // Turn 2 with AppendDelta + active Continuation: sends ONLY delta `function_call_output`!
    clock.advance_ms(5_000);
    let mut plan2 = make_plan(
        3,
        2,
        "gpt-5.4",
        "domain-fixture-3",
        vec![
            sys_entry_1.clone(),
            old_user_entry_2.clone(),
            old_asst_entry_3.clone(),
            old_tool_entry_4.clone(),
        ],
        tools.clone(),
    );
    plan2.replay_attachments = res1.replay_attachments.clone();
    plan2.continuation = res1.continuation.clone();

    let (tx2, _rx2) = mpsc::channel(32);
    let res2 = provider.stream_turn(plan2, tx2).await.unwrap();
    let pre_compaction_cont = res2.continuation.expect("turn 2 continuation");

    let captured_after_t2 = broker.captured();
    let t2_wire: Value = serde_json::from_slice(&captured_after_t2[1].body).unwrap();
    assert_eq!(t2_wire["previous_response_id"], "resp_oa_cmp_t1");
    assert_eq!(
        t2_wire["input"].as_array().unwrap().len(),
        1,
        "AppendDelta + valid Continuation MUST send only the 1 delta tool result without duplicating [1, 2, 3]"
    );

    // ------------------------------------------------------------------------
    // Phase B: Verified `oms_kernel::plan_compaction` -> `ReplacePrefix` & `NativeCompaction`
    // ------------------------------------------------------------------------
    // Populate `oms_kernel::SessionArena` with:
    // idx 0 (entry 1, System, protected=true, cost=40)
    // idx 1 (entry 2, User, cost=300)
    // idx 2 (entry 3, Assistant tool call, exchange_group=1, cost=300)
    // idx 3 (entry 4, Tool result, exchange_group=1, cost=300)
    // idx 4 (entry 5, Assistant summary reply, cost=200)
    // idx 5 (entry 6, Retained recent User message "Now design v2", cost=60)
    let mut arena = SessionArena::new(KernelRevision::new(0));
    let lease = LeaseState {
        holder: KernelWriterId::new(1),
        epoch: KernelLeaseEpoch::new(1),
        is_valid: true,
    };
    let k_branch = KernelBranchId::new(1);
    let arena_specs = [
        (None, EntryKind::Root, 40u64, 0u64, true),
        (Some(0), EntryKind::UserTurn, 300, 0, false),
        (Some(1), EntryKind::AssistantTurn, 300, 1, false),
        (Some(2), EntryKind::ToolExchange, 300, 1, false),
        (Some(3), EntryKind::AssistantTurn, 200, 0, false),
        (Some(4), EntryKind::UserTurn, 60, 0, false),
    ];
    for (rev_idx, (parent, kind, cost, group, prot)) in arena_specs.into_iter().enumerate() {
        let guard = FencedWriteGuard {
            expected_rev: KernelRevision::new(rev_idx as u64),
            writer_id: KernelWriterId::new(1),
            expected_epoch: KernelLeaseEpoch::new(1),
        };
        arena
            .append_fenced(
                parent,
                k_branch,
                kind,
                Digest256::from_u64(rev_idx as u64 + 1),
                cost,
                group,
                prot,
                &lease,
                MoveState::Active,
                &guard,
            )
            .unwrap();
    }

    // Context limit = 300, summary_cost = 80 -> 80% budget ceiling is `4 * 300 / 5 = 240`.
    // Retaining protected idx 0 (40) + summary (80) + recent user idx 5 (60) = 180 <= 240,
    // without splitting atomic exchange group 1 (`idx 2, 3`)!
    let cmp_plan = plan_compaction(&arena, 5, arena.revision(), 300, 80).unwrap();
    assert_eq!(cmp_plan.cut_idx, 5);
    assert_eq!(cmp_plan.compacted_entry_count, 4); // pruned idx 1, 2, 3, 4 (entries 2..=5)
    assert_eq!(cmp_plan.retained_indices, vec![0, 5]);
    assert!(5 * cmp_plan.retained_cost <= 4 * cmp_plan.context_limit);

    // Materialize the post-compaction canonical transcript (`ReplacePrefix` + `NativeCompaction`):
    // - Entry 1: Protected System root
    // - Entry 10: Compaction checkpoint replacing pruned prefix entries `[2, 3, 4, 5]`
    // - Entry 6: Retained real User message ("RETAINED_USER_TURN: Design module v2")
    let compaction_checkpoint_10 = canonical_msg(
        10,
        Some(1),
        3,
        MessageRole::Developer,
        vec![ContentBlock::Text {
            text: "[OpenAI NativeCompaction checkpoint covering entries 2..=5]".to_owned(),
        }],
    );
    let retained_user_6 = canonical_msg(
        6,
        Some(10),
        3,
        MessageRole::User,
        vec![ContentBlock::Text {
            text: "RETAINED_USER_TURN: Design module v2 cleanly.".to_owned(),
        }],
    );

    let compat_key = config.compatibility_key();
    let owner_mod = ModuleId::new(OPENAI_PROVIDER_ID).unwrap();
    let fmt_ver = semver::Version::parse(PROVIDER_ATTACHMENT_VERSION).unwrap();

    let mut compacted_plan_t3 = make_plan(
        3,
        3,
        "gpt-5.4",
        "domain-fixture-3",
        vec![
            sys_entry_1.clone(),
            compaction_checkpoint_10.clone(),
            retained_user_6.clone(),
        ],
        tools.clone(),
    );
    let compacted_digest_t3 =
        compute_openai_projection_digest(&config, &compacted_plan_t3, &[1, 10, 6]);

    let native_compaction_att = ReplayAttachment {
        owner: owner_mod.clone(),
        format_version: fmt_ver.clone(),
        scope: "compaction:epoch:1:native_compaction".to_owned(),
        covered_entries: vec![10],
        base_projection_digest: compacted_digest_t3.clone(),
        compatibility_key: compat_key.clone(),
        payload_ref: BlobRef::new(
            "blob:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap(),
        replay_mode: ReplayMode::NativeCompaction,
    };
    let replace_prefix_att = ReplayAttachment {
        owner: owner_mod,
        format_version: fmt_ver,
        scope: "compaction:epoch:1:replace_prefix".to_owned(),
        covered_entries: vec![1, 10],
        base_projection_digest: compute_openai_projection_digest(
            &config,
            &compacted_plan_t3,
            &[1, 10],
        ),
        compatibility_key: compat_key,
        payload_ref: BlobRef::new(
            "blob:sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        .unwrap(),
        replay_mode: ReplayMode::ReplacePrefix,
    };
    compacted_plan_t3.replay_attachments = vec![native_compaction_att, replace_prefix_att];
    // Deliberately leave the stale pre-compaction Continuation (`acknowledged_input: [1, 2, 3, 4]`,
    // `previous_response_id: "resp_oa_cmp_t2"`) attached to prove `ReplacePrefix` invalidates it!
    compacted_plan_t3.continuation = Some(pre_compaction_cont);

    // Verify `ProjectionConstraints` marks `NativeCompaction` entry 10 as a protected span!
    let oa_constraints = provider
        .projection_constraints(&compacted_plan_t3)
        .await
        .unwrap();
    assert!(
        oa_constraints
            .protected_spans
            .iter()
            .any(|span| span.start_entry <= 10 && 10 <= span.end_entry),
        "OpenAI ProjectionConstraints MUST protect compatible NativeCompaction span: {:?}",
        oa_constraints.protected_spans
    );

    // Verify pre-compaction `Continuation` is REJECTED (`AcknowledgedPrefixMismatch`) so
    // `ReplacePrefix` history is NEVER appended onto the uncompacted server response chain!
    let enc_t3 = encode_responses_request_with_options(
        &config,
        &compacted_plan_t3,
        &OpenAiEncodeOptions::new(clock.now_unix_ms())
            .with_connection_epoch(provider.connection_epoch()),
    )
    .unwrap();
    assert_eq!(
        enc_t3.strategy,
        RequestReplayStrategy::CanonicalFullHistoryFallback {
            reason: FallbackReason::AcknowledgedPrefixMismatch
        }
    );
    assert!(enc_t3.body.get("previous_response_id").is_none());

    // Execute Turn 3 on `OpenAiResponsesProvider` to establish the compacted baseline response.
    let (tx3, _rx3) = mpsc::channel(32);
    let res3 = provider
        .stream_turn(compacted_plan_t3.clone(), tx3)
        .await
        .unwrap();
    let compacted_cont = res3.continuation.expect("compacted epoch continuation");
    assert_eq!(
        compacted_cont.previous_response_id.as_deref(),
        Some("resp_oa_compacted_epoch1")
    );
    assert_eq!(compacted_cont.acknowledged_input, vec![1, 10, 6]);

    // ------------------------------------------------------------------------
    // Phase C: AppendDelta on Top of ReplacePrefix (Unexpired) vs Expired Fallback
    // ------------------------------------------------------------------------
    let asst_entry_11 = canonical_msg(
        11,
        Some(6),
        3,
        MessageRole::Assistant,
        res3.assistant_content.clone(), // Includes encrypted Reasoning `ENCRYPTED_REASONING_T3_POST_COMPACT_SECRET`!
    );
    let delta_user_12 = canonical_msg(
        12,
        Some(11),
        4,
        MessageRole::User,
        vec![ContentBlock::Text {
            text: "DELTA_TURN_4: Implement v2 trait impls.".to_owned(),
        }],
    );

    let mut plan4 = make_plan(
        3,
        4,
        "gpt-5.4",
        "domain-fixture-3",
        vec![
            sys_entry_1,
            compaction_checkpoint_10,
            retained_user_6,
            asst_entry_11,
            delta_user_12,
        ],
        tools,
    );
    // Combine `ReplacePrefix` / `NativeCompaction` attachments with Turn 3's new `AppendDelta`!
    plan4.replay_attachments = compacted_plan_t3.replay_attachments;
    plan4.replay_attachments.extend(res3.replay_attachments);
    plan4.continuation = Some(compacted_cont);

    // 1. Unexpired (`+10s < 60s TTL`): `AppendDelta` + `Continuation` sends `previous_response_id` + ONLY `DELTA_TURN_4`!
    clock.advance_ms(10_000);
    let (tx4_live, _rx4_live) = mpsc::channel(32);
    let _ = provider.stream_turn(plan4.clone(), tx4_live).await.unwrap();

    // 2. Advance clock past 60s TTL (`+60s >= expires_at`): `Continuation` EXPIRES ->
    //    clean full-history fallback over compacted `ReplacePrefix` projection!
    clock.advance_ms(60_000);
    let enc_t4_expired = encode_responses_request_with_options(
        &config,
        &plan4,
        &OpenAiEncodeOptions::new(clock.now_unix_ms())
            .with_connection_epoch(provider.connection_epoch()),
    )
    .unwrap();
    assert_eq!(
        enc_t4_expired.strategy,
        RequestReplayStrategy::CanonicalFullHistoryFallback {
            reason: FallbackReason::Expired
        }
    );

    let (tx4_exp, _rx4_exp) = mpsc::channel(32);
    let res4_exp = provider.stream_turn(plan4, tx4_exp).await.unwrap();
    assert_eq!(res4_exp.finish_reason, ProviderFinishReason::Stop);

    let all_captured = broker.captured();
    assert_eq!(all_captured.len(), 5);

    // Request #4 (index 3): Unexpired continuation on compacted base -> ONLY 1 delta input!
    let live_compact_wire: Value = serde_json::from_slice(&all_captured[3].body).unwrap();
    assert_eq!(
        live_compact_wire["previous_response_id"],
        "resp_oa_compacted_epoch1"
    );
    let live_inputs = live_compact_wire["input"].as_array().unwrap();
    assert_eq!(live_inputs.len(), 1);
    assert_eq!(
        live_inputs[0]["content"][0]["text"],
        "DELTA_TURN_4: Implement v2 trait impls."
    );

    // Request #5 (index 4): Expired continuation fallback -> ZERO `previous_response_id`,
    // ZERO pruned prefix turns, ZERO duplicate entries, ZERO encrypted reasoning plaintext leakage!
    let expired_raw = std::str::from_utf8(&all_captured[4].body).unwrap();
    let expired_wire: Value = serde_json::from_slice(&all_captured[4].body).unwrap();
    assert!(expired_wire.get("previous_response_id").is_none());

    let fallback_inputs = expired_wire["input"].as_array().unwrap();
    // Exact 5 non-duplicated canonical messages:
    // [0] system (entry 1)
    // [1] developer compaction checkpoint (entry 10)
    // [2] retained user message (entry 6)
    // [3] assistant visible text from entry 11 (reasoning stripped!)
    // [4] delta user message (entry 12)
    assert_eq!(fallback_inputs.len(), 5);
    assert_eq!(
        expired_raw
            .matches("RETAINED_USER_TURN: Design module v2 cleanly.")
            .count(),
        1,
        "retained user turn MUST appear once (zero duplication)"
    );
    assert_eq!(
        expired_raw
            .matches("DELTA_TURN_4: Implement v2 trait impls.")
            .count(),
        1,
        "delta user turn MUST appear once (zero duplication)"
    );

    for forbidden in [
        "OLD_PRUNED_PREFIX_TURN",
        "legacy_v1.rs",
        "call_oa_prefix_1",
        "ENCRYPTED_REASONING_T1_SUMMARY_DO_NOT_LEAK",
        "gAAAAAB_OPENAI_ENCRYPTED_REASONING_T1_CIPHERTEXT",
        "ENCRYPTED_REASONING_T3_POST_COMPACT_SECRET",
        "gAAAAAB_OPENAI_ENCRYPTED_REASONING_T3_CIPHERTEXT",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    ] {
        assert!(
            !expired_raw.contains(forbidden),
            "OpenAI expired fallback leaked pruned prefix or encrypted reasoning `{forbidden}`!\nbody={expired_raw}"
        );
    }
}

// ============================================================================
// FIXTURE 4: Live Steering Uncertainty -> Continuation Invalidation & FIFO Freeze
// ============================================================================

#[tokio::test]
async fn fixture_4_live_steering_uncertainty_continuation_invalidation() {
    let turn1_sse = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_steer_epoch1\",\"status\":\"in_progress\"}}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"delta\":\"Starting parser refactor.\"}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_steer_epoch1\",\"status\":\"completed\"}}\n\n"
    );

    let turn2_recovered_sse = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_steer_epoch2_s1\",\"status\":\"in_progress\"}}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"delta\":\"Adopted STEER_1 via clean full-history replay.\"}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_steer_epoch2_s1\",\"status\":\"completed\"}}\n\n"
    );

    let turn3_steer2_sse = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_steer_epoch2_s2\",\"status\":\"in_progress\"}}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"delta\":\"Adopted STEER_2 in strict FIFO order.\"}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_steer_epoch2_s2\",\"status\":\"completed\"}}\n\n"
    );

    let broker = Arc::new(RecordingHttpBroker::new(vec![
        sse_response(DEFAULT_OPENAI_RESPONSES_ENDPOINT, turn1_sse),
        sse_response(DEFAULT_OPENAI_RESPONSES_ENDPOINT, turn2_recovered_sse),
        sse_response(DEFAULT_OPENAI_RESPONSES_ENDPOINT, turn3_steer2_sse),
    ]));

    let clock = Arc::new(OpenAiFixedClock::new(1_760_002_000_000));
    let config = OpenAiResponsesConfig::new(
        DEFAULT_OPENAI_RESPONSES_ENDPOINT,
        "gpt-5.4",
        ProviderAccountAffinity::new("acct-openai-steering").unwrap(),
        SecretHandleId::new("secret-openai-steering").unwrap(),
    )
    .with_continuation_ttl_ms(Some(120_000));

    let provider = OpenAiResponsesProvider::new(config.clone(), broker.clone())
        .unwrap()
        .with_clock(clock.clone())
        .with_connection_epoch(ConnectionEpoch::new(1));

    // 1. Turn 1 establishes active continuation on epoch 1 (`resp_steer_epoch1`).
    let entry_1 = canonical_msg(
        1,
        None,
        1,
        MessageRole::User,
        vec![ContentBlock::Text {
            text: "INITIAL_PROMPT: Refactor parser.rs".to_owned(),
        }],
    );
    let plan1 = make_plan(
        4,
        1,
        "gpt-5.4",
        "domain-fixture-4",
        vec![entry_1.clone()],
        Vec::new(),
    );
    let (tx1, _rx1) = mpsc::channel(32);
    let res1 = provider.stream_turn(plan1, tx1).await.unwrap();
    let epoch1_cont = res1.continuation.expect("epoch 1 continuation");
    assert_eq!(epoch1_cont.connection_epoch, ConnectionEpoch::new(1));
    assert_eq!(
        epoch1_cont.previous_response_id.as_deref(),
        Some("resp_steer_epoch1")
    );

    let entry_2 = canonical_msg(
        2,
        Some(1),
        1,
        MessageRole::Assistant,
        res1.assistant_content.clone(),
    );

    // 2. Drive `oms_kernel::SteeringQueue` for live steering on epoch 1.
    let mut queue = SteeringQueue::new();
    let k_ep1 = KernelConnectionEpoch::new(1);
    queue.establish_continuation(k_ep1).unwrap();
    assert_eq!(
        queue.continuation_status(),
        ContinuationStatus::Valid { epoch: k_ep1 }
    );

    let steer_1_text = "STEER_1_MUST_BE_FIRST: Keep ParseError non-exhaustive.";
    let steer_2_text = "STEER_2_MUST_BE_SECOND: Add zero-copy span benchmarks.";

    let idx_s1 = queue
        .enqueue(QueueKind::Steering, digest_of_str(steer_1_text))
        .unwrap();
    let idx_s2 = queue
        .enqueue(QueueKind::Steering, digest_of_str(steer_2_text))
        .unwrap();
    assert_eq!((idx_s1, idx_s2), (0, 1));
    assert_eq!(queue.items()[idx_s1].state, QueueItemState::Queued);
    assert_eq!(queue.items()[idx_s2].state, QueueItemState::Queued);

    // Claim & submit Steer #1 against live continuation epoch 1 (`Queued -> Claimed -> Submitted`).
    assert_eq!(queue.claim_next_queued(), Ok(idx_s1));
    assert_eq!(queue.items()[idx_s1].state, QueueItemState::Claimed);
    // Exclusive single in-flight item invariant: cannot claim Steer #2 while Steer #1 is active.
    assert_eq!(
        queue.claim_next_queued(),
        Err(KernelError::InvalidStateTransition)
    );

    queue.submit_active(Some(k_ep1)).unwrap();
    assert_eq!(queue.items()[idx_s1].state, QueueItemState::Submitted);

    // Confirm before uncertainty that epoch 1 continuation would have encoded delta-only mode.
    let entry_3_s1 = canonical_msg(
        3,
        Some(2),
        2,
        MessageRole::User,
        vec![ContentBlock::Text {
            text: steer_1_text.to_owned(),
        }],
    );
    let mut pre_disconnect_plan = make_plan(
        4,
        2,
        "gpt-5.4",
        "domain-fixture-4",
        vec![entry_1.clone(), entry_2.clone(), entry_3_s1.clone()],
        Vec::new(),
    );
    pre_disconnect_plan.continuation = Some(epoch1_cont.clone());
    let pre_disconnect_enc = encode_responses_request_with_options(
        &config,
        &pre_disconnect_plan,
        &OpenAiEncodeOptions::new(clock.now_unix_ms())
            .with_connection_epoch(provider.connection_epoch()),
    )
    .unwrap();
    assert_eq!(
        pre_disconnect_enc.strategy,
        RequestReplayStrategy::Continuation
    );

    // 3. Socket disconnect / timeout before ack -> `Submitted -> Uncertain`!
    queue.mark_active_uncertain().unwrap();
    assert_eq!(queue.items()[idx_s1].state, QueueItemState::Uncertain);

    // INVARIANT A: `Uncertain` acknowledgement IMMEDIATELY invalidates `Continuation`!
    assert_eq!(
        queue.continuation_status(),
        ContinuationStatus::Invalidated { epoch: k_ep1 }
    );
    // Re-establishing the invalidated epoch (or any epoch <= 1) is strictly rejected!
    assert_eq!(
        queue.establish_continuation(k_ep1),
        Err(KernelError::ContinuationInvalidated)
    );

    // 4. Restore Steer #1 (`Uncertain -> Restored`) -> activates FIFO Monotonicity Freeze!
    assert_eq!(queue.restore_active(), Ok(idx_s1));
    assert_eq!(queue.items()[idx_s1].state, QueueItemState::Restored);
    assert!(
        queue.is_fifo_frozen(),
        "restoring deferred Uncertain item MUST freeze FIFO queue ordering"
    );

    // INVARIANT B: Subsequent `Queued` steering (`idx_s2`) CANNOT overtake deferred `idx_s1`!
    assert_eq!(
        queue.claim_next_queued(),
        Err(KernelError::FifoOrderFrozen),
        "later Queued steering item MUST NOT leapfrog Restored item!"
    );
    // Even after releasing `active_idx`, re-establishing stale `k_ep1` is STILL rejected!
    assert_eq!(
        queue.establish_continuation(k_ep1),
        Err(KernelError::ContinuationInvalidated)
    );

    // 5. Couple kernel invalidation to provider connection epoch bump (`epoch 1 -> epoch 2`).
    let bumped_epoch = provider.bump_connection_epoch().unwrap();
    assert_eq!(bumped_epoch, ConnectionEpoch::new(2));

    // Even if the stale `epoch1_cont` (`previous_response_id: "resp_steer_epoch1"`) were left on
    // the plan, `OpenAiResponsesProvider` at `ConnectionEpoch(2)` rejects it (`ConnectionEpochMismatch`)
    // and forces clean canonical full-history replay!
    let stale_cont_enc = encode_responses_request_with_options(
        &config,
        &pre_disconnect_plan,
        &OpenAiEncodeOptions::new(clock.now_unix_ms())
            .with_connection_epoch(provider.connection_epoch()),
    )
    .unwrap();
    assert_eq!(
        stale_cont_enc.strategy,
        RequestReplayStrategy::CanonicalFullHistoryFallback {
            reason: FallbackReason::ConnectionEpochMismatch
        }
    );
    assert!(stale_cont_enc.body.get("previous_response_id").is_none());

    // Reclaim deferred Steer #1 in strict FIFO order (`Restored -> Claimed -> Submitted(None)`).
    assert_eq!(queue.reclaim_next_restored(), Ok(idx_s1));
    assert_eq!(queue.items()[idx_s1].state, QueueItemState::Claimed);
    assert!(
        !queue.is_fifo_frozen(),
        "FIFO freeze lifts only after reclaiming the earliest Restored item"
    );
    // `idx_s2` still cannot overtake `idx_s1` while `idx_s1` is active in-flight.
    assert_eq!(
        queue.claim_next_queued(),
        Err(KernelError::InvalidStateTransition)
    );

    // Attempting live-steering submission against invalidated epoch 1 fails closed:
    assert_eq!(
        queue.submit_active(Some(k_ep1)),
        Err(KernelError::ContinuationInvalidated)
    );
    // Canonical full-history replay submission (`live_steering_epoch = None`) succeeds:
    queue.submit_active(None).unwrap();

    let mut recovery_plan = pre_disconnect_plan;
    recovery_plan.continuation = None; // Discarded per `ContinuationStatus::Invalidated`
    let (tx2, _rx2) = mpsc::channel(32);
    let res2 = provider.stream_turn(recovery_plan, tx2).await.unwrap();
    assert_eq!(res2.finish_reason, ProviderFinishReason::Stop);

    // Adopt Steer #1 (`Submitted -> Accepted -> Recorded`) only after confirmed provider response!
    queue.accept_active().unwrap();
    assert_eq!(queue.record_active(), Ok(idx_s1));
    assert_eq!(queue.items()[idx_s1].state, QueueItemState::Recorded);

    // Verify Turn 2 HTTP payload: full canonical history `[entry_1, entry_2, entry_3_s1]`,
    // ZERO `previous_response_id`, ZERO duplicate `STEER_1`, and ZERO premature `STEER_2`!
    let captured_after_recovery = broker.captured();
    assert_eq!(captured_after_recovery.len(), 2);
    let rec_raw = std::str::from_utf8(&captured_after_recovery[1].body).unwrap();
    let rec_wire: Value = serde_json::from_slice(&captured_after_recovery[1].body).unwrap();
    assert!(rec_wire.get("previous_response_id").is_none());

    let rec_inputs = rec_wire["input"].as_array().unwrap();
    assert_eq!(rec_inputs.len(), 3);
    assert_eq!(
        rec_inputs[0]["content"][0]["text"],
        "INITIAL_PROMPT: Refactor parser.rs"
    );
    assert_eq!(
        rec_inputs[1]["content"][0]["text"],
        "Starting parser refactor."
    );
    assert_eq!(rec_inputs[2]["content"][0]["text"], steer_1_text);
    assert_eq!(rec_raw.matches(steer_1_text).count(), 1);
    assert!(!rec_raw.contains(steer_2_text));

    // 6. Establish fresh epoch 2 continuation and deliver Steer #2 in strict FIFO order!
    let k_ep2 = KernelConnectionEpoch::new(2);
    queue.establish_continuation(k_ep2).unwrap();
    assert_eq!(
        queue.continuation_status(),
        ContinuationStatus::Valid { epoch: k_ep2 }
    );

    assert_eq!(queue.claim_next_queued(), Ok(idx_s2));
    queue.submit_active(Some(k_ep2)).unwrap();

    let entry_4_asst = canonical_msg(
        4,
        Some(3),
        2,
        MessageRole::Assistant,
        res2.assistant_content,
    );
    let entry_5_s2 = canonical_msg(
        5,
        Some(4),
        3,
        MessageRole::User,
        vec![ContentBlock::Text {
            text: steer_2_text.to_owned(),
        }],
    );
    let mut plan3 = make_plan(
        4,
        3,
        "gpt-5.4",
        "domain-fixture-4",
        vec![entry_1, entry_2, entry_3_s1, entry_4_asst, entry_5_s2],
        Vec::new(),
    );
    plan3.continuation = res2.continuation;
    plan3.replay_attachments = res2.replay_attachments;

    let (tx3, _rx3) = mpsc::channel(32);
    let res3 = provider.stream_turn(plan3, tx3).await.unwrap();
    assert_eq!(res3.finish_reason, ProviderFinishReason::Stop);

    queue.accept_active().unwrap();
    assert_eq!(queue.record_active(), Ok(idx_s2));

    // Verify Turn 3 used fresh epoch-2 continuation (`resp_steer_epoch2_s1`) and sent ONLY Steer #2!
    let final_captured = broker.captured();
    let t3_wire: Value = serde_json::from_slice(&final_captured[2].body).unwrap();
    assert_eq!(t3_wire["previous_response_id"], "resp_steer_epoch2_s1");
    let t3_inputs = t3_wire["input"].as_array().unwrap();
    assert_eq!(t3_inputs.len(), 1);
    assert_eq!(t3_inputs[0]["content"][0]["text"], steer_2_text);

    // Every item in `SteeringQueue` reached `Recorded` with strictly increasing IDs and seq_nos.
    assert_eq!(queue.len(), 2);
    assert_eq!(queue.items()[0].seq_no, 0);
    assert_eq!(queue.items()[0].state, QueueItemState::Recorded);
    assert_eq!(queue.items()[1].seq_no, 1);
    assert_eq!(queue.items()[1].state, QueueItemState::Recorded);
}

// ============================================================================
// FIXTURE 5: Subagent 6-Identity Separation & Declarative Fork Cache Eligibility
// ============================================================================

/// Bundles all 6 distinct RFC-0001 §4.4 identities for a session or subagent, plus its
/// execution authority (`oms_kernel::CapabilitySet`), session writer identity, and secret handle.
#[derive(Debug, Clone)]
struct AgentSixIdentities {
    session_id: SessionId,
    conversation_id: ConversationId,
    account_affinity: ProviderAccountAffinity,
    cache_routing_key: PromptCacheRoutingKey,
    prefix_fingerprint: PromptPrefixFingerprint,
    authorization_domain: AuthorizationDomain,
    writer_id: KernelWriterId,
    secret_handle: SecretHandleId,
    granted_caps: CapabilitySet,
    continuation: Option<Continuation>,
}

/// Declarative catalog cache-sharing rule (RFC-0001 §4.4 — zero ad-hoc model-name checks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DeclarativeCacheCatalogRule {
    allow_prefix_fork_reuse: bool,
    allow_sibling_routing_key_affinity: bool,
    require_same_account_affinity: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubagentCacheDecision {
    /// Compatible fork: shares immutable `PromptPrefixFingerprint` + `PromptCacheRoutingKey`,
    /// but NEVER inherits `Continuation`, `AuthorizationDomain`, secret handles, or write lease.
    PrefixForkCacheReuse,
    /// Unrelated sibling (or diverged prefix): may share `PromptCacheRoutingKey` under matching
    /// `ProviderAccountAffinity`, with zero shared prefix state or continuation.
    RoutingKeyAffinityOnly,
    /// Account mismatch or catalog policy denial: neither prefix cache nor routing key shared.
    IsolatedNoCacheSharing,
}

fn evaluate_declarative_subagent_cache(
    rule: DeclarativeCacheCatalogRule,
    parent: &AgentSixIdentities,
    child: &AgentSixIdentities,
) -> SubagentCacheDecision {
    if rule.require_same_account_affinity && parent.account_affinity != child.account_affinity {
        return SubagentCacheDecision::IsolatedNoCacheSharing;
    }
    if rule.allow_prefix_fork_reuse
        && parent.cache_routing_key == child.cache_routing_key
        && parent.prefix_fingerprint == child.prefix_fingerprint
    {
        return SubagentCacheDecision::PrefixForkCacheReuse;
    }
    if rule.allow_sibling_routing_key_affinity
        && parent.cache_routing_key == child.cache_routing_key
    {
        return SubagentCacheDecision::RoutingKeyAffinityOnly;
    }
    SubagentCacheDecision::IsolatedNoCacheSharing
}

fn mint_prefix_fingerprint(digest: &ContentDigest) -> PromptPrefixFingerprint {
    PromptPrefixFingerprint::new(format!("pfx:sha256:{}", digest.as_hex())).unwrap()
}

#[tokio::test]
async fn fixture_5_subagent_six_identity_separation_and_fork_cache_eligibility() {
    let catalog_rule = DeclarativeCacheCatalogRule {
        allow_prefix_fork_reuse: true,
        allow_sibling_routing_key_affinity: true,
        require_same_account_affinity: true,
    };

    let shared_account = ProviderAccountAffinity::new("acct-org-prod-01").unwrap();
    let shared_routing_key = PromptCacheRoutingKey::new("cache-route-monorepo-main").unwrap();

    let parent_secret = SecretHandleId::new("secret-parent-privileged-openai").unwrap();
    let fork_secret = SecretHandleId::new("secret-fork-attenuated-openai").unwrap();
    let sibling_secret = SecretHandleId::new("secret-sibling-sandbox-openai").unwrap();

    let base_instructions = "You are the OMS workspace coordinator.";
    let base_tools = vec![sample_tool("read_file", "path")];

    // Frozen SessionStartMemory InjectionReceipt delivered on Turn 1 in Parent:
    // A compatible prefix fork inherits this delivered receipt identity so first-turn recall
    // is NOT duplicated, while preserving exact prefix byte stability!
    let mem_blob = BlobRef::new("blob:sha256:root-session-memory").unwrap();
    let root_memory_receipt = InjectionReceipt {
        injection_id: "inj-root-mem-001".to_owned(),
        module_digest: ArtifactDigest::sha256_of(b"oms-memory-local"),
        config_digest: ContentDigest::sha256_of(b"mem-cfg-v1"),
        renderer_version: semver::Version::new(0, 1, 0),
        placement: PromptRegion::SessionStartMemory,
        ordering_key: "0001".to_owned(),
        rendered_content_ref: mem_blob.clone(),
        rendered_content_digest: ContentDigest::sha256_of(
            b"Workspace invariant: forbid unsafe_code.",
        ),
        visibility_scope: ExecutionContextScope::UserGlobal,
        delivery_state: DeliveryState::CanonicallyAdopted,
        delivered_at_unix_ms: Some(1_760_003_000_000),
    };
    let mut oa_resolver = OpenAiContributionResolver::new();
    oa_resolver.insert(mem_blob, "Workspace invariant: forbid unsafe_code.");

    // Shared immutable prefix entries `[1, 2]` between Parent and Fork.
    let shared_prefix_msgs = vec![
        canonical_msg(
            1,
            None,
            1,
            MessageRole::User,
            vec![ContentBlock::Text {
                text: "Audit workspace crate boundaries.".to_owned(),
            }],
        ),
        canonical_msg(
            2,
            Some(1),
            1,
            MessageRole::Assistant,
            vec![ContentBlock::Text {
                text: "Ready to spawn specialized subagents.".to_owned(),
            }],
        ),
    ];

    // ------------------------------------------------------------------------
    // 1. Parent Session runs Turn 1 and acquires Continuation + exclusive Arena Lease
    // ------------------------------------------------------------------------
    let parent_oa_cfg = OpenAiResponsesConfig::new(
        DEFAULT_OPENAI_RESPONSES_ENDPOINT,
        "gpt-5.4",
        shared_account.clone(),
        parent_secret.clone(),
    )
    .with_instructions_override(base_instructions);

    let parent_turn1_sse = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_parent_private_chain_01\",\"status\":\"in_progress\"}}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"delta\":\"Ready to spawn specialized subagents.\"}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_parent_private_chain_01\",\"status\":\"completed\"}}\n\n"
    );
    let parent_broker = Arc::new(
        RecordingHttpBroker::new(vec![sse_response(
            DEFAULT_OPENAI_RESPONSES_ENDPOINT,
            parent_turn1_sse,
        )])
        .with_allowed_secrets([parent_secret.clone()]),
    );
    let parent_provider = OpenAiResponsesProvider::new(parent_oa_cfg.clone(), parent_broker)
        .unwrap()
        .with_clock(Arc::new(OpenAiFixedClock::new(1_760_003_000_000)))
        .with_contribution_resolver(Arc::new(oa_resolver.clone()));

    let mut parent_plan = make_plan(
        100,
        1,
        "gpt-5.4",
        "auth-domain:parent-rw-deploy",
        shared_prefix_msgs.clone(),
        base_tools.clone(),
    );
    parent_plan.rendered_contributions = vec![root_memory_receipt.clone()];
    parent_plan.cache_routing_key = Some(shared_routing_key.clone());
    let parent_pfx = mint_prefix_fingerprint(&compute_openai_projection_digest(
        &parent_oa_cfg,
        &parent_plan,
        &[1, 2],
    ));
    parent_plan.prefix_fingerprint = Some(parent_pfx.clone());

    let (tx_p, _rx_p) = mpsc::channel(32);
    let parent_res = parent_provider
        .stream_turn(parent_plan.clone(), tx_p)
        .await
        .unwrap();
    let mut parent_cont = parent_res.continuation.expect("parent continuation");
    parent_cont.remote_conversation_id = Some(ConversationId::new("conv-parent-100").unwrap());

    // Parent capability grant: holds FsRead, FsWrite, NetworkConnect, SecretUse(9001), SessionAppend, Delegate.
    let parent_caps = CapabilitySet {
        flags: CapFlags {
            fs_read: true,
            fs_write: true,
            process_spawn: false,
            network_connect: true,
            secret_use: true,
            session_read: true,
            session_append: true,
            artifact_read: true,
            delegate: true,
        },
        resource_scope: ResourceScope::Single(1001),
        secret_scope: ResourceScope::Single(9001),
    };

    let parent_ident = AgentSixIdentities {
        session_id: SessionId::new(100),
        conversation_id: ConversationId::new("conv-parent-100").unwrap(),
        account_affinity: shared_account.clone(),
        cache_routing_key: shared_routing_key.clone(),
        prefix_fingerprint: parent_pfx.clone(),
        authorization_domain: AuthorizationDomain::new("auth-domain:parent-rw-deploy").unwrap(),
        writer_id: KernelWriterId::new(1),
        secret_handle: parent_secret.clone(),
        granted_caps: parent_caps,
        continuation: Some(parent_cont.clone()),
    };

    // Parent holds the SOLE valid mutation lease on Parent's `SessionArena`!
    let parent_lease = LeaseState {
        holder: parent_ident.writer_id,
        epoch: KernelLeaseEpoch::new(7),
        is_valid: true,
    };
    let mut parent_arena = SessionArena::new(KernelRevision::new(0));
    let parent_guard = FencedWriteGuard {
        expected_rev: KernelRevision::new(0),
        writer_id: parent_ident.writer_id,
        expected_epoch: KernelLeaseEpoch::new(7),
    };
    parent_arena
        .append_fenced(
            None,
            KernelBranchId::new(1),
            EntryKind::Root,
            Digest256::from_u64(100),
            50,
            0,
            true,
            &parent_lease,
            MoveState::Active,
            &parent_guard,
        )
        .expect("parent writer holds valid lease");
    assert_eq!(parent_arena.revision(), KernelRevision::new(1));

    // ------------------------------------------------------------------------
    // 2. Compatible Prefix-Fork Subagent (Agent B)
    // ------------------------------------------------------------------------
    // Strictly attenuate capabilities via `oms_kernel::delegate_strict_attenuate`:
    // strip `fs_write`, `secret_use`, `session_append`, and `delegate`, and clear `secret_scope`!
    let strip_for_fork = CapFlags {
        fs_write: true,
        secret_use: true,
        session_append: true,
        delegate: true,
        ..CapFlags::empty()
    };
    let mut fork_caps = delegate_strict_attenuate(&parent_caps, &strip_for_fork).unwrap();
    fork_caps.secret_scope = ResourceScope::Empty;
    assert!(fork_caps.strict_subset_of(&parent_caps));

    let fork_oa_cfg = OpenAiResponsesConfig::new(
        DEFAULT_OPENAI_RESPONSES_ENDPOINT,
        "gpt-5.4",
        shared_account.clone(),
        fork_secret.clone(),
    )
    .with_instructions_override(base_instructions);

    let mut fork_msgs = shared_prefix_msgs.clone();
    fork_msgs.push(canonical_msg(
        3,
        Some(2),
        2,
        MessageRole::User,
        vec![ContentBlock::Text {
            text: "FORK_TASK: Inspect read-only conformance tests.".to_owned(),
        }],
    ));
    let mut fork_plan = make_plan(
        101,
        1,
        "gpt-5.4",
        "auth-domain:fork-readonly-audit",
        fork_msgs,
        base_tools.clone(),
    );
    // Inherit delivered root memory receipt identity (zero duplicate turn-1 recall!).
    fork_plan.rendered_contributions = vec![root_memory_receipt.clone()];
    fork_plan.cache_routing_key = Some(shared_routing_key.clone());
    let fork_pfx = mint_prefix_fingerprint(&compute_openai_projection_digest(
        &fork_oa_cfg,
        &fork_plan,
        &[1, 2],
    ));
    fork_plan.prefix_fingerprint = Some(fork_pfx.clone());

    let fork_ident = AgentSixIdentities {
        session_id: SessionId::new(101),
        conversation_id: ConversationId::new("conv-fork-101").unwrap(),
        account_affinity: shared_account.clone(),
        cache_routing_key: shared_routing_key.clone(),
        prefix_fingerprint: fork_pfx,
        authorization_domain: AuthorizationDomain::new("auth-domain:fork-readonly-audit").unwrap(),
        writer_id: KernelWriterId::new(2),
        secret_handle: fork_secret.clone(),
        granted_caps: fork_caps,
        continuation: None, // NEVER inherits parent Continuation!
    };

    assert_eq!(
        fork_ident.prefix_fingerprint, parent_ident.prefix_fingerprint,
        "compatible prefix fork with identical model, tools, instructions, and prefix MUST match PromptPrefixFingerprint"
    );
    assert_eq!(
        evaluate_declarative_subagent_cache(catalog_rule, &parent_ident, &fork_ident),
        SubagentCacheDecision::PrefixForkCacheReuse
    );

    // ------------------------------------------------------------------------
    // 3. Unrelated Sibling Subagent (Agent C): Shares `PromptCacheRoutingKey` +
    //    `ProviderAccountAffinity`, but has independent conversation, domain, secret, & lease!
    // ------------------------------------------------------------------------
    let sibling_caps = CapabilitySet {
        flags: CapFlags {
            fs_read: true,
            network_connect: true,
            ..CapFlags::empty()
        },
        resource_scope: ResourceScope::Single(2002), // disjoint sandbox workspace!
        secret_scope: ResourceScope::Empty,          // zero access to parent secret 9001!
    };

    let sibling_oa_cfg = OpenAiResponsesConfig::new(
        DEFAULT_OPENAI_RESPONSES_ENDPOINT,
        "gpt-5.4",
        shared_account.clone(),
        sibling_secret.clone(),
    )
    .with_instructions_override("You are an isolated lint runner sibling subagent.");

    let sibling_msgs = vec![canonical_msg(
        1,
        None,
        1,
        MessageRole::User,
        vec![ContentBlock::Text {
            text: "SIBLING_TASK: Check formatting in isolated sandbox.".to_owned(),
        }],
    )];
    let mut sibling_plan = make_plan(
        102,
        1,
        "gpt-5.4",
        "auth-domain:sibling-isolated-sandbox",
        sibling_msgs,
        base_tools.clone(),
    );
    sibling_plan.cache_routing_key = Some(shared_routing_key.clone());
    let sibling_pfx = mint_prefix_fingerprint(&compute_openai_projection_digest(
        &sibling_oa_cfg,
        &sibling_plan,
        &[1],
    ));
    sibling_plan.prefix_fingerprint = Some(sibling_pfx.clone());

    let sibling_ident = AgentSixIdentities {
        session_id: SessionId::new(102),
        conversation_id: ConversationId::new("conv-sibling-102").unwrap(),
        account_affinity: shared_account.clone(),
        cache_routing_key: shared_routing_key.clone(),
        prefix_fingerprint: sibling_pfx,
        authorization_domain: AuthorizationDomain::new("auth-domain:sibling-isolated-sandbox")
            .unwrap(),
        writer_id: KernelWriterId::new(3),
        secret_handle: sibling_secret.clone(),
        granted_caps: sibling_caps,
        continuation: None, // NEVER inherits parent Continuation!
    };

    // Verify all 6 identities behave cleanly:
    // - Shares `ProviderAccountAffinity` & `PromptCacheRoutingKey`
    // - Differs on `SessionId`, `ConversationId`, `PromptPrefixFingerprint`, and `AuthorizationDomain`!
    assert_eq!(
        sibling_ident.account_affinity,
        parent_ident.account_affinity
    );
    assert_eq!(
        sibling_ident.cache_routing_key,
        parent_ident.cache_routing_key
    );
    assert_ne!(sibling_ident.session_id, parent_ident.session_id);
    assert_ne!(sibling_ident.conversation_id, parent_ident.conversation_id);
    assert_ne!(
        sibling_ident.prefix_fingerprint,
        parent_ident.prefix_fingerprint
    );
    assert_ne!(
        sibling_ident.authorization_domain,
        parent_ident.authorization_domain
    );
    assert_ne!(sibling_ident.secret_handle, parent_ident.secret_handle);
    assert_ne!(fork_ident.secret_handle, parent_ident.secret_handle);
    assert_ne!(fork_ident.session_id, parent_ident.session_id);
    assert_ne!(fork_ident.conversation_id, parent_ident.conversation_id);
    assert_ne!(
        fork_ident.authorization_domain,
        parent_ident.authorization_domain
    );
    assert!(parent_ident.continuation.is_some());
    assert!(fork_ident.continuation.is_none());
    assert_eq!(
        evaluate_declarative_subagent_cache(catalog_rule, &parent_ident, &sibling_ident),
        SubagentCacheDecision::RoutingKeyAffinityOnly
    );

    // ------------------------------------------------------------------------
    // 4. Prove Non-Inheritance of Continuation, AuthorizationDomain, Secret Handles, & Lease!
    // ------------------------------------------------------------------------

    // 4A. Sibling wire execution shares `prompt_cache_key`, NEVER `previous_response_id` or parent secret!
    let sibling_sse = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_sibling_independent_01\",\"status\":\"in_progress\"}}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"delta\":\"Sibling completed independently.\"}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_sibling_independent_01\",\"status\":\"completed\"}}\n\n"
    );
    let sibling_broker = Arc::new(
        RecordingHttpBroker::new(vec![sse_response(
            DEFAULT_OPENAI_RESPONSES_ENDPOINT,
            sibling_sse,
        )])
        // Sibling's domain broker ONLY authorizes `sibling_secret` (never `parent_secret`!).
        .with_allowed_secrets([sibling_secret.clone()]),
    );
    let sibling_provider =
        OpenAiResponsesProvider::new(sibling_oa_cfg.clone(), sibling_broker.clone())
            .unwrap()
            .with_clock(Arc::new(OpenAiFixedClock::new(1_760_003_010_000)));

    assert!(sibling_ident.continuation.is_none());
    let (tx_sib, _rx_sib) = mpsc::channel(32);
    let sib_res = sibling_provider
        .stream_turn(sibling_plan.clone(), tx_sib)
        .await
        .unwrap();
    assert_eq!(sib_res.finish_reason, ProviderFinishReason::Stop);

    let sib_captured = sibling_broker.captured();
    assert_eq!(sib_captured.len(), 1);
    assert_eq!(sib_captured[0].secret_handle, Some(sibling_secret));
    assert_ne!(sib_captured[0].secret_handle, Some(parent_secret.clone()));
    assert_eq!(
        sib_captured[0]
            .headers
            .get("x-oms-prompt-cache-key")
            .map(String::as_str),
        Some(shared_routing_key.as_str())
    );
    let sib_wire: Value = serde_json::from_slice(&sib_captured[0].body).unwrap();
    assert_eq!(sib_wire["prompt_cache_key"], shared_routing_key.as_str());
    assert!(
        sib_wire.get("previous_response_id").is_none(),
        "Sibling sharing PromptCacheRoutingKey MUST NEVER inherit parent previous_response_id"
    );

    // Defense-in-depth: even if a buggy caller smuggled Parent's `Continuation` onto Sibling's plan,
    // `OpenAiResponsesProvider` refuses to emit `previous_response_id` because projection prefix mismatches!
    let mut smuggled_cont_plan = sibling_plan.clone();
    smuggled_cont_plan.continuation = Some(parent_cont);
    let smuggled_enc = encode_responses_request_with_options(
        &sibling_oa_cfg,
        &smuggled_cont_plan,
        &OpenAiEncodeOptions::new(1_760_003_010_000),
    )
    .unwrap();
    assert!(matches!(
        smuggled_enc.strategy,
        RequestReplayStrategy::CanonicalFullHistoryFallback { .. }
    ));
    assert!(smuggled_enc.body.get("previous_response_id").is_none());

    // Defense-in-depth at credential broker: if Sibling's domain attempts to use `parent_secret`,
    // the domain-scoped broker denies it fail-closed BEFORE any HTTP I/O!
    let unauthorized_cfg = OpenAiResponsesConfig::new(
        DEFAULT_OPENAI_RESPONSES_ENDPOINT,
        "gpt-5.4",
        shared_account.clone(),
        parent_secret,
    );
    let unauthorized_provider =
        OpenAiResponsesProvider::new(unauthorized_cfg, sibling_broker).unwrap();
    let (tx_unauth, _rx_unauth) = mpsc::channel(16);
    let unauth_err = unauthorized_provider
        .stream_turn(sibling_plan, tx_unauth)
        .await
        .expect_err("Sibling MUST NOT be allowed to dispatch using Parent's SecretHandleId");
    assert!(matches!(unauth_err, SdkError::CapabilityDenied(_)));

    // 4B. Kernel `AuthorityLayers` + `delegate_capabilities` prove non-amplification & secret isolation!
    let sibling_layers = AuthorityLayers {
        admin: CapabilitySet::unbounded(),
        user: CapabilitySet::unbounded(),
        module: CapabilitySet::unbounded(),
        session: sibling_ident.granted_caps,
        parent: parent_ident.granted_caps,
        invocation: CapabilitySet::unbounded(),
    };
    // Sibling requesting Parent's deploy secret (`secret_scope: Single(9001)`) or `fs_write` is DENIED!
    let parent_secret_req = CapabilitySet {
        flags: CapFlags {
            secret_use: true,
            ..CapFlags::empty()
        },
        resource_scope: ResourceScope::Empty,
        secret_scope: ResourceScope::Single(9001),
    };
    assert_eq!(
        admit_capability(&sibling_layers, &parent_secret_req),
        Err(KernelError::CapabilityDenied)
    );
    // Attenuated Fork cannot re-delegate or amplify back to `fs_write`!
    assert_eq!(
        delegate_capabilities(&fork_ident.granted_caps, &fork_ident.granted_caps),
        Err(KernelError::DelegationDenied)
    );
    assert_eq!(
        delegate_capabilities(&parent_ident.granted_caps, &CapabilitySet::unbounded()),
        Err(KernelError::AuthorityAmplification)
    );

    // 4C. Session Mutation Lease Isolation (`oms_kernel::check_fenced_cas` & `SessionArena::append_fenced`):
    // Neither Fork (`WriterId(2)`) nor Sibling (`WriterId(3)`) can mutate Parent's `SessionArena` —
    // even if they supply Parent's current revision (`1`) and `LeaseEpoch(7)`!
    for unauthorized_writer in [fork_ident.writer_id, sibling_ident.writer_id] {
        let forged_guard = FencedWriteGuard {
            expected_rev: parent_arena.revision(),
            writer_id: unauthorized_writer,
            expected_epoch: KernelLeaseEpoch::new(7),
        };
        assert_eq!(
            check_fenced_cas(
                parent_arena.revision(),
                &parent_lease,
                MoveState::Active,
                &forged_guard,
            ),
            Err(KernelError::StaleLeaseFence)
        );
        assert_eq!(
            parent_arena.append_fenced(
                Some(0),
                KernelBranchId::new(1),
                EntryKind::UserTurn,
                Digest256::from_u64(999),
                10,
                0,
                false,
                &parent_lease,
                MoveState::Active,
                &forged_guard,
            ),
            Err(KernelError::StaleLeaseFence)
        );
    }
    assert_eq!(parent_arena.len(), 1);
    assert_eq!(parent_arena.revision(), KernelRevision::new(1));

    // ------------------------------------------------------------------------
    // 5. Prove Changing Model, Tool Schemas, System Instructions, or Account Affinity
    //    Changes `PromptPrefixFingerprint` & Recomputes Cache Eligibility Across All 3 Providers!
    // ------------------------------------------------------------------------
    let ant_base_cfg = AnthropicMessagesConfig::new(
        DEFAULT_ANTHROPIC_MESSAGES_ENDPOINT,
        "claude-sonnet-4-5",
        shared_account.clone(),
        fork_secret.clone(),
    )
    .with_system_override(base_instructions);
    let google_base_cfg = GoogleGeminiConfig::new(
        DEFAULT_GOOGLE_API_BASE_URL,
        "gemini-2.5-pro",
        shared_account.clone(),
        fork_secret.clone(),
    )
    .with_system_instruction_override(base_instructions);

    let mut ant_parent_plan = parent_plan.clone();
    ant_parent_plan.model = "claude-sonnet-4-5".to_owned();
    let mut ant_fork_plan = fork_plan.clone();
    ant_fork_plan.model = "claude-sonnet-4-5".to_owned();

    let mut google_parent_plan = parent_plan.clone();
    google_parent_plan.model = "gemini-2.5-pro".to_owned();
    let mut google_fork_plan = fork_plan.clone();
    google_fork_plan.model = "gemini-2.5-pro".to_owned();

    let ant_base_pfx = mint_prefix_fingerprint(&compute_anthropic_projection_digest(
        &ant_base_cfg,
        &ant_parent_plan,
        &[1, 2],
    ));
    let google_base_pfx = mint_prefix_fingerprint(&compute_google_projection_digest(
        &google_base_cfg,
        &google_parent_plan,
        &[1, 2],
    ));

    // Baseline compatible fork matches across ALL 3 providers!
    assert_eq!(
        ant_base_pfx,
        mint_prefix_fingerprint(&compute_anthropic_projection_digest(
            &ant_base_cfg,
            &ant_fork_plan,
            &[1, 2],
        ))
    );
    assert_eq!(
        google_base_pfx,
        mint_prefix_fingerprint(&compute_google_projection_digest(
            &google_base_cfg,
            &google_fork_plan,
            &[1, 2],
        ))
    );

    // 5A. Model change -> changes `PromptPrefixFingerprint` across OpenAI, Anthropic, and Google
    //     and downgrades fork eligibility from `PrefixForkCacheReuse` to `RoutingKeyAffinityOnly`!
    let mut model_changed_oa_plan = fork_plan.clone();
    model_changed_oa_plan.model = "gpt-5.4-mini".to_owned();
    let oa_model_pfx = mint_prefix_fingerprint(&compute_openai_projection_digest(
        &fork_oa_cfg,
        &model_changed_oa_plan,
        &[1, 2],
    ));
    assert_ne!(oa_model_pfx, parent_pfx);

    let mut model_changed_ant_plan = ant_fork_plan.clone();
    model_changed_ant_plan.model = "claude-opus-4-6".to_owned();
    assert_ne!(
        mint_prefix_fingerprint(&compute_anthropic_projection_digest(
            &ant_base_cfg,
            &model_changed_ant_plan,
            &[1, 2],
        )),
        ant_base_pfx
    );

    let mut model_changed_google_plan = google_fork_plan.clone();
    model_changed_google_plan.model = "gemini-2.5-flash".to_owned();
    assert_ne!(
        mint_prefix_fingerprint(&compute_google_projection_digest(
            &google_base_cfg,
            &model_changed_google_plan,
            &[1, 2],
        )),
        google_base_pfx
    );

    let mut fork_after_model_change = fork_ident.clone();
    fork_after_model_change.prefix_fingerprint = oa_model_pfx;
    assert_eq!(
        evaluate_declarative_subagent_cache(catalog_rule, &parent_ident, &fork_after_model_change),
        SubagentCacheDecision::RoutingKeyAffinityOnly
    );

    // 5B. Tool schema change -> changes `PromptPrefixFingerprint` across all 3 providers!
    let mutated_tools = vec![
        sample_tool("read_file", "path"),
        sample_tool("write_file", "target_path"),
    ];
    let mut tools_changed_oa_plan = fork_plan.clone();
    tools_changed_oa_plan.tools = mutated_tools.clone();
    let oa_tools_pfx = mint_prefix_fingerprint(&compute_openai_projection_digest(
        &fork_oa_cfg,
        &tools_changed_oa_plan,
        &[1, 2],
    ));
    assert_ne!(oa_tools_pfx, parent_pfx);

    let mut tools_changed_ant_plan = ant_fork_plan.clone();
    tools_changed_ant_plan.tools = mutated_tools.clone();
    assert_ne!(
        mint_prefix_fingerprint(&compute_anthropic_projection_digest(
            &ant_base_cfg,
            &tools_changed_ant_plan,
            &[1, 2],
        )),
        ant_base_pfx
    );

    let mut tools_changed_google_plan = google_fork_plan.clone();
    tools_changed_google_plan.tools = mutated_tools;
    assert_ne!(
        mint_prefix_fingerprint(&compute_google_projection_digest(
            &google_base_cfg,
            &tools_changed_google_plan,
            &[1, 2],
        )),
        google_base_pfx
    );

    let mut fork_after_tool_change = fork_ident.clone();
    fork_after_tool_change.prefix_fingerprint = oa_tools_pfx;
    assert_eq!(
        evaluate_declarative_subagent_cache(catalog_rule, &parent_ident, &fork_after_tool_change),
        SubagentCacheDecision::RoutingKeyAffinityOnly
    );

    // 5C. System instructions change -> changes `PromptPrefixFingerprint` across all 3 providers!
    let updated_instructions = "You are a security-auditor subagent with strict read-only focus.";
    let instr_oa_cfg = fork_oa_cfg
        .clone()
        .with_instructions_override(updated_instructions);
    let oa_instr_pfx = mint_prefix_fingerprint(&compute_openai_projection_digest(
        &instr_oa_cfg,
        &fork_plan,
        &[1, 2],
    ));
    assert_ne!(oa_instr_pfx, parent_pfx);

    let instr_ant_cfg = ant_base_cfg
        .clone()
        .with_system_override(updated_instructions);
    assert_ne!(
        mint_prefix_fingerprint(&compute_anthropic_projection_digest(
            &instr_ant_cfg,
            &ant_fork_plan,
            &[1, 2],
        )),
        ant_base_pfx
    );

    let instr_google_cfg = google_base_cfg
        .clone()
        .with_system_instruction_override(updated_instructions);
    assert_ne!(
        mint_prefix_fingerprint(&compute_google_projection_digest(
            &instr_google_cfg,
            &google_fork_plan,
            &[1, 2],
        )),
        google_base_pfx
    );

    let mut fork_after_instr_change = fork_ident.clone();
    fork_after_instr_change.prefix_fingerprint = oa_instr_pfx;
    assert_eq!(
        evaluate_declarative_subagent_cache(catalog_rule, &parent_ident, &fork_after_instr_change),
        SubagentCacheDecision::RoutingKeyAffinityOnly
    );

    // 5D. Account affinity change -> changes `ReplayCompatibilityKey` + `PromptPrefixFingerprint`
    //     and isolates cache completely (`IsolatedNoCacheSharing`)!
    let other_account = ProviderAccountAffinity::new("acct-external-contractor-99").unwrap();
    let other_acct_oa_cfg = OpenAiResponsesConfig::new(
        DEFAULT_OPENAI_RESPONSES_ENDPOINT,
        "gpt-5.4",
        other_account.clone(),
        fork_secret,
    )
    .with_instructions_override(base_instructions);
    let oa_other_acct_pfx = mint_prefix_fingerprint(&compute_openai_projection_digest(
        &other_acct_oa_cfg,
        &fork_plan,
        &[1, 2],
    ));
    assert_ne!(oa_other_acct_pfx, parent_pfx);

    let mut fork_other_account = fork_ident;
    fork_other_account.account_affinity = other_account;
    fork_other_account.prefix_fingerprint = oa_other_acct_pfx;
    assert_eq!(
        evaluate_declarative_subagent_cache(catalog_rule, &parent_ident, &fork_other_account),
        SubagentCacheDecision::IsolatedNoCacheSharing
    );
}
