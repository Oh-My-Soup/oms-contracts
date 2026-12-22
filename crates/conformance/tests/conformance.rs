//! RFC-0001 v5 Conformance Test Suite for `oms-contracts`, `oms-wire`, and `oms-sdk`.
//!
//! Proves:
//! 1. Length-prefixed Protobuf framing roundtrip, oversized frame rejection BEFORE
//!    allocation, and fail-closed rejection of `UNSPECIFIED = 0` / unknown security enums.
//! 2. Scenario 9: Mid-invocation `HostCall` callbacks (`fs_read` / `fs_list`) over the
//!    same full-duplex connection — zero deadlock, concurrent multi-invocation safety,
//!    and capability/epoch denial enforcement.
//! 3. Scenario 8: Progress `Data` flooding — strictly bounded host memory, deterministic
//!    overload `Fault`/teardown on credit violation, and priority cancellation responsiveness.
//! 4. R17 Stalled Peer: Silent hang (invocation deadline), write stall (write deadline),
//!    and ignored cancel (cancel deadline) trigger immediate local teardown and synthesize
//!    EXACTLY ONE local terminal outcome per open stream without peer cooperation.
//! 5. Connection Epoch Rejection, Request ID Parity, Sequence Ordering, & Single Terminal Frame.
//! 6. Domain Contract Invariants (`oms-contracts`).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

use std::{
    collections::BTreeMap,
    io::Cursor,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, ArtifactDigest, AuthorizationBinding, BlobRef, BranchId, CapabilityEpoch,
    CapabilitySpec, ConnectionEpoch, ContentBlock, ContentDigest, ContractError, ContractSlot,
    DeliveryState, EngineEvent, ExecutionContextScope, FsConstraints, InjectionReceipt, LeaseEpoch,
    LogicalCallId, ModuleId, ModuleManifest, MountMode, PolicyEpoch, PromptRegion,
    RelativeResourcePath, ResourceHandleId, RunId, SchedulingClass, SessionId, SpeculationClass,
    ToolDescriptor, ToolInvocation, ToolOutput, TrustClass, TurnId,
};
use oms_sdk::{
    CancelSignal, HostCapProxy, HostFsDirEntry, HostFsListRequest, HostFsListResponse,
    HostFsReadRequest, HostFsReadResponse, RpcToolClient, RpcToolServer, SdkError, Tool,
    ToolExecutionContext, ToolStreamEvent, default_handshake_info,
};
use oms_wire::{
    InvocationEvent, RpcEndpoint, WireDeadlines, WireError, WireLimits, open_tool_list,
    proto::{
        self, Envelope, WireApprovalSeverity, WireFaultCode, WireHostOpKind, WireMountMode,
        WireNonExecutionProof, WireSchedulingClass, WireSpeculationClass, WireToolDescriptor,
        WireTrustClass, data, envelope::Body, finish, host_call, host_reply, open,
    },
    read_frame, write_frame, write_raw_framed_bytes,
};
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite};

// ============================================================================
// Helper Fixtures
// ============================================================================

fn host_handshake(limits: &WireLimits) -> proto::HandshakeInfo {
    default_handshake_info(
        "oms-runtime-test",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        limits,
    )
}

fn plugin_handshake(limits: &WireLimits) -> proto::HandshakeInfo {
    default_handshake_info(
        "oms-tool-conformance",
        "0.1.0",
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

struct InMemoryHostCapProxy {
    allowed_root: ResourceHandleId,
    expected_lease_epoch: LeaseEpoch,
    files: BTreeMap<String, Vec<u8>>,
}

impl InMemoryHostCapProxy {
    fn new(root: &str, lease_epoch: u64) -> Self {
        let mut files = BTreeMap::new();
        files.insert(
            "README.md".to_owned(),
            b"Hello from OMS v2 brokered FS!".to_vec(),
        );
        files.insert(
            "src/main.rs".to_owned(),
            b"fn main() { println!(\"confined\"); }\n".to_vec(),
        );
        Self {
            allowed_root: ResourceHandleId::new(root).unwrap(),
            expected_lease_epoch: LeaseEpoch::new(lease_epoch),
            files,
        }
    }
}

#[async_trait]
impl HostCapProxy for InMemoryHostCapProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        if req.root_handle != self.allowed_root {
            return Err(SdkError::CapabilityDenied(format!(
                "unauthorized root handle `{}`",
                req.root_handle
            )));
        }
        if req.lease_epoch != self.expected_lease_epoch {
            return Err(SdkError::StaleEpoch(format!(
                "expected lease_epoch {}, got {}",
                self.expected_lease_epoch, req.lease_epoch
            )));
        }
        let Some(bytes) = self.files.get(req.relative_path.as_str()) else {
            return Err(SdkError::NotFound(format!(
                "file `{}` not found",
                req.relative_path
            )));
        };
        let start = usize::try_from(req.offset)
            .map_err(|error| SdkError::InvalidArgument(error.to_string()))?
            .min(bytes.len());
        let max_len = if req.max_bytes == 0 {
            bytes.len()
        } else {
            req.max_bytes as usize
        };
        let end = start.saturating_add(max_len).min(bytes.len());
        Ok(HostFsReadResponse {
            content: bytes[start..end].to_vec(),
            eof: end == bytes.len(),
            total_size: bytes.len() as u64,
        })
    }

    async fn fs_list(&self, req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        if req.root_handle != self.allowed_root {
            return Err(SdkError::CapabilityDenied(format!(
                "unauthorized root handle `{}`",
                req.root_handle
            )));
        }
        if req.lease_epoch != self.expected_lease_epoch {
            return Err(SdkError::StaleEpoch(format!(
                "expected lease_epoch {}, got {}",
                self.expected_lease_epoch, req.lease_epoch
            )));
        }
        let prefix = req.relative_path.as_str();
        let mut entries = Vec::new();
        for (path, data) in &self.files {
            if prefix.is_empty() || path.starts_with(prefix) {
                entries.push(HostFsDirEntry {
                    name: path.clone(),
                    is_dir: false,
                    byte_size: data.len() as u64,
                });
            }
        }
        let max = if req.max_entries == 0 {
            entries.len()
        } else {
            req.max_entries as usize
        };
        let truncated = entries.len() > max;
        entries.truncate(max);
        Ok(HostFsListResponse { entries, truncated })
    }
}

/// Tool that issues mid-invocation `HostCall`s (`fs_list` + `fs_read`) and streams progress.
struct BrokeredReadTool;

#[async_trait]
impl Tool for BrokeredReadTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "brokered_read".to_owned(),
            description: "Lists and reads files via HostCall capability broker".to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "properties": {
                    "root_handle": { "type": "string" },
                    "path": { "type": "string" },
                    "lease_epoch": { "type": "integer" }
                },
                "required": ["root_handle", "path"]
            }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![CapabilitySpec::FsRead {
                root_handle: ResourceHandleId::new("workspace-root").unwrap(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: Some(65536),
                    allow_list_dir: true,
                    allow_subdirectories: true,
                    allowed_extensions: Vec::new(),
                },
            }],
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let root_str = invocation.arguments_json["root_handle"]
            .as_str()
            .unwrap_or("workspace-root");
        let path_str = invocation.arguments_json["path"]
            .as_str()
            .unwrap_or("README.md");
        let lease_epoch = LeaseEpoch::new(
            invocation.arguments_json["lease_epoch"]
                .as_u64()
                .unwrap_or(7),
        );

        let root_handle = ResourceHandleId::new(root_str)?;
        let rel_path = RelativeResourcePath::parse(path_str)?;

        ctx.progress
            .emit("listing workspace", Some(1), Some(2))
            .await?;

        // Mid-invocation HostCall #1: fs_list
        let list_resp = ctx
            .host_caps
            .fs_list(HostFsListRequest {
                root_handle: root_handle.clone(),
                relative_path: RelativeResourcePath::root(),
                max_entries: 64,
                lease_epoch,
                policy_epoch: PolicyEpoch::initial(),
                capability_epoch: CapabilityEpoch::initial(),
            })
            .await?;

        // Mid-invocation HostCall #2: fs_read
        let read_resp = ctx
            .host_caps
            .fs_read(HostFsReadRequest {
                root_handle,
                relative_path: rel_path,
                offset: 0,
                max_bytes: 4096,
                lease_epoch,
                policy_epoch: PolicyEpoch::initial(),
                capability_epoch: CapabilityEpoch::initial(),
            })
            .await?;

        ctx.progress
            .emit(
                "read completed",
                Some(read_resp.content.len() as u64),
                Some(read_resp.total_size),
            )
            .await?;

        let content_text = String::from_utf8_lossy(&read_resp.content).into_owned();
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text: content_text }],
            details_json: serde_json::json!({
                "listed_count": list_resp.entries.len(),
                "total_size": read_resp.total_size,
                "eof": read_resp.eof,
            }),
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}

/// Tool that floods progress updates until cancelled or finished (for Scenario 8B).
struct FloodProgressTool;

#[async_trait]
impl Tool for FloodProgressTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "flood_progress".to_owned(),
            description: "Emits high-volume progress updates respecting flow control".to_owned(),
            input_schema_json: serde_json::json!({"type": "object"}),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: Vec::new(),
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let count = invocation.arguments_json["count"].as_u64().unwrap_or(500);
        let chunk_size = usize::try_from(
            invocation.arguments_json["chunk_size"]
                .as_u64()
                .unwrap_or(256),
        )
        .map_err(|error| SdkError::InvalidArgument(error.to_string()))?;
        let payload = vec![b'X'; chunk_size];

        for i in 0..count {
            if ctx.cancel.is_cancelled() {
                return Err(SdkError::Cancelled("observed cancel signal".into()));
            }
            ctx.progress
                .emit_with_chunk(
                    format!("chunk-{i}"),
                    Some((i + 1) * chunk_size as u64),
                    Some(count * chunk_size as u64),
                    payload.clone(),
                )
                .await?;
        }
        Ok(ToolOutput::text(format!("emitted {count} chunks")))
    }
}

async fn perform_raw_peer_handshake<R, W>(
    reader: &mut R,
    writer: &mut W,
    epoch: u64,
    limits: &WireLimits,
) -> Envelope
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let peer_hello = Envelope {
        connection_epoch: epoch,
        request_id: 0,
        parent_request_id: 0,
        stream_id: 0,
        sequence: 0,
        body: Some(Body::Hello(proto::Hello {
            info: Some(plugin_handshake(limits)),
        })),
    };
    let (write_res, read_res) = tokio::join!(
        write_frame(writer, &peer_hello, limits.max_frame_bytes),
        read_frame(reader, limits.max_frame_bytes),
    );
    write_res.expect("raw peer write Hello");
    read_res
        .expect("raw peer read Hello")
        .expect("host Hello frame")
        .0
}

// ============================================================================
// TEST 1: Protobuf Framing Roundtrip, Pre-Allocation Limit, Fail-Closed Enums
// ============================================================================

#[tokio::test]
async fn test_1_framing_roundtrip_oversized_prealloc_and_fail_closed_enums() {
    let max_frame = 4096u32;

    // 1A. Roundtrip every Envelope::Body variant cleanly.
    let envelopes = vec![
        Envelope {
            connection_epoch: 10,
            request_id: 0,
            parent_request_id: 0,
            stream_id: 0,
            sequence: 0,
            body: Some(Body::Hello(proto::Hello {
                info: Some(plugin_handshake(&WireLimits::default())),
            })),
        },
        Envelope {
            connection_epoch: 10,
            request_id: 1,
            parent_request_id: 0,
            stream_id: 1,
            sequence: 0,
            body: Some(Body::Open(open_tool_list(8192))),
        },
        Envelope {
            connection_epoch: 10,
            request_id: 1,
            parent_request_id: 0,
            stream_id: 1,
            sequence: 0,
            body: Some(Body::Data(proto::Data {
                payload: Some(data::Payload::ToolProgress(proto::ToolProgress {
                    logical_call_id: 9,
                    message: "reading".into(),
                    bytes_processed: 128,
                    total_bytes: 512,
                    chunk: b"abc".to_vec(),
                })),
            })),
        },
        Envelope {
            connection_epoch: 10,
            request_id: 1,
            parent_request_id: 0,
            stream_id: 1,
            sequence: 0,
            body: Some(Body::WindowUpdate(proto::WindowUpdate {
                credit_bytes: 512,
            })),
        },
        Envelope {
            connection_epoch: 10,
            request_id: 1,
            parent_request_id: 0,
            stream_id: 1,
            sequence: 1,
            body: Some(Body::Finish(proto::Finish {
                payload: Some(finish::Payload::ToolResult(proto::ToolResult {
                    logical_call_id: 9,
                    is_error: false,
                    content_blocks_json: "[]".into(),
                    details_json: "null".into(),
                    artifacts_json: "[]".into(),
                })),
            })),
        },
        Envelope {
            connection_epoch: 10,
            request_id: 1,
            parent_request_id: 0,
            stream_id: 1,
            sequence: 0,
            body: Some(Body::Cancel(proto::Cancel {
                reason: "user cancel".into(),
            })),
        },
        Envelope {
            connection_epoch: 10,
            request_id: 1,
            parent_request_id: 0,
            stream_id: 1,
            sequence: 0,
            body: Some(Body::CancelAck(proto::CancelAck {
                non_execution_proof: WireNonExecutionProof::PreDispatchRejected as i32,
                detail: "stopped before IO".into(),
            })),
        },
        Envelope {
            connection_epoch: 10,
            request_id: 2,
            parent_request_id: 1,
            stream_id: 2,
            sequence: 0,
            body: Some(Body::HostCall(proto::HostCall {
                op_kind: WireHostOpKind::FsRead as i32,
                callback_depth: 1,
                payload: Some(host_call::Payload::FsRead(proto::HostFsReadRequest {
                    root_handle: "workspace".into(),
                    relative_path: "README.md".into(),
                    offset: 0,
                    max_bytes: 1024,
                    lease_epoch: 1,
                    policy_epoch: 1,
                    capability_epoch: 1,
                })),
            })),
        },
        Envelope {
            connection_epoch: 10,
            request_id: 2,
            parent_request_id: 1,
            stream_id: 2,
            sequence: 0,
            body: Some(Body::HostReply(proto::HostReply {
                result: Some(host_reply::Result::FsRead(proto::HostFsReadResponse {
                    content: b"ok".to_vec(),
                    eof: true,
                    total_size: 2,
                })),
            })),
        },
        Envelope {
            connection_epoch: 10,
            request_id: 0,
            parent_request_id: 0,
            stream_id: 0,
            sequence: 0,
            body: Some(Body::Fault(proto::Fault {
                code: WireFaultCode::Overload as i32,
                message: "backpressure".into(),
                fatal: true,
            })),
        },
    ];

    let mut wire_buf = Vec::new();
    for env in &envelopes {
        write_frame(&mut wire_buf, env, max_frame)
            .await
            .expect("write valid envelope");
    }

    let mut cursor = Cursor::new(wire_buf);
    for expected in &envelopes {
        let (decoded, _bytes) = read_frame(&mut cursor, max_frame)
            .await
            .expect("decode valid envelope")
            .expect("non-EOF frame");
        assert_eq!(&decoded, expected);
    }
    assert!(read_frame(&mut cursor, max_frame).await.unwrap().is_none());

    // 1B. Oversized frame MUST be rejected BEFORE allocation!
    // Write a 4 GiB length header (`0xFFFF_FFFF`) with ZERO trailing bytes.
    // If read_frame attempted to allocate before checking, it would OOM or hit UnexpectedEof!
    let huge_header = u32::MAX.to_be_bytes().to_vec();
    let mut huge_cursor = Cursor::new(huge_header);
    let err = read_frame(&mut huge_cursor, max_frame)
        .await
        .expect_err("must reject 4 GiB frame before allocation");
    assert_eq!(
        err,
        WireError::FrameTooLarge {
            frame_bytes: u32::MAX,
            max_frame_bytes: max_frame,
        }
    );

    // 1C. Unknown & UNSPECIFIED (= 0) security enums MUST decode fail-closed!
    let bad_envelopes: Vec<(&str, Envelope)> = vec![
        (
            "Hello trust_class = UNSPECIFIED (0)",
            Envelope {
                connection_epoch: 1,
                request_id: 0,
                parent_request_id: 0,
                stream_id: 0,
                sequence: 0,
                body: Some(Body::Hello(proto::Hello {
                    info: Some(proto::HandshakeInfo {
                        trust_class: WireTrustClass::Unspecified as i32,
                        ..plugin_handshake(&WireLimits::default())
                    }),
                })),
            },
        ),
        (
            "Hello trust_class = unknown (99)",
            Envelope {
                connection_epoch: 1,
                request_id: 0,
                parent_request_id: 0,
                stream_id: 0,
                sequence: 0,
                body: Some(Body::Hello(proto::Hello {
                    info: Some(proto::HandshakeInfo {
                        trust_class: 99,
                        ..plugin_handshake(&WireLimits::default())
                    }),
                })),
            },
        ),
        (
            "Fault code = UNSPECIFIED (0)",
            Envelope {
                connection_epoch: 1,
                request_id: 0,
                parent_request_id: 0,
                stream_id: 0,
                sequence: 0,
                body: Some(Body::Fault(proto::Fault {
                    code: 0,
                    message: "bad".into(),
                    fatal: true,
                })),
            },
        ),
        (
            "Fault code = unknown (777)",
            Envelope {
                connection_epoch: 1,
                request_id: 0,
                parent_request_id: 0,
                stream_id: 0,
                sequence: 0,
                body: Some(Body::Fault(proto::Fault {
                    code: 777,
                    message: "future fault".into(),
                    fatal: true,
                })),
            },
        ),
        (
            "CancelAck non_execution_proof = unknown (42)",
            Envelope {
                connection_epoch: 1,
                request_id: 1,
                parent_request_id: 0,
                stream_id: 1,
                sequence: 0,
                body: Some(Body::CancelAck(proto::CancelAck {
                    non_execution_proof: 42,
                    detail: "unknown".into(),
                })),
            },
        ),
        (
            "HostCall op_kind = unknown (55)",
            Envelope {
                connection_epoch: 1,
                request_id: 2,
                parent_request_id: 1,
                stream_id: 2,
                sequence: 0,
                body: Some(Body::HostCall(proto::HostCall {
                    op_kind: 55,
                    callback_depth: 1,
                    payload: None,
                })),
            },
        ),
        (
            "HostReply error code = UNSPECIFIED (0)",
            Envelope {
                connection_epoch: 1,
                request_id: 2,
                parent_request_id: 1,
                stream_id: 2,
                sequence: 0,
                body: Some(Body::HostReply(proto::HostReply {
                    result: Some(host_reply::Result::Error(proto::HostCallError {
                        code: 0,
                        message: "bad error".into(),
                    })),
                })),
            },
        ),
        (
            "WireToolDescriptor scheduling_class = unknown (88)",
            Envelope {
                connection_epoch: 1,
                request_id: 1,
                parent_request_id: 0,
                stream_id: 1,
                sequence: 0,
                body: Some(Body::Finish(proto::Finish {
                    payload: Some(finish::Payload::ToolList(proto::ToolListResponse {
                        tools: vec![WireToolDescriptor {
                            tool_id: "t".into(),
                            description: "d".into(),
                            input_schema_json: "{}".into(),
                            scheduling_class: 88,
                            approval_severity: WireApprovalSeverity::Low as i32,
                            speculation_class: WireSpeculationClass::None as i32,
                            mount_mode: WireMountMode::TopLevel as i32,
                            required_capabilities_json: "[]".into(),
                            conflict_footprint_json: String::new(),
                        }],
                    })),
                })),
            },
        ),
        (
            "WireToolDescriptor mount_mode = UNSPECIFIED (0)",
            Envelope {
                connection_epoch: 1,
                request_id: 1,
                parent_request_id: 0,
                stream_id: 1,
                sequence: 0,
                body: Some(Body::Finish(proto::Finish {
                    payload: Some(finish::Payload::ToolList(proto::ToolListResponse {
                        tools: vec![WireToolDescriptor {
                            tool_id: "t".into(),
                            description: "d".into(),
                            input_schema_json: "{}".into(),
                            scheduling_class: WireSchedulingClass::Read as i32,
                            approval_severity: WireApprovalSeverity::Low as i32,
                            speculation_class: WireSpeculationClass::None as i32,
                            mount_mode: 0,
                            required_capabilities_json: "[]".into(),
                            conflict_footprint_json: String::new(),
                        }],
                    })),
                })),
            },
        ),
    ];

    for (label, bad_env) in bad_envelopes {
        let mut raw_bytes = Vec::new();
        bad_env.encode(&mut raw_bytes).unwrap();
        let mut framed = Vec::new();
        write_raw_framed_bytes(&mut framed, &raw_bytes)
            .await
            .unwrap();

        let mut cursor = Cursor::new(framed);
        let err = read_frame(&mut cursor, max_frame)
            .await
            .expect_err(&format!("case `{label}` MUST fail closed"));
        assert!(
            matches!(err, WireError::UnknownSecurityEnum { .. }),
            "case `{label}` expected UnknownSecurityEnum, got {err:?}"
        );
    }
}

// ============================================================================
// TEST 2 (Scenario 9): Mid-Invocation HostCall Callbacks Over Same Duplex Pipe
// ============================================================================

#[tokio::test]
async fn test_2_scenario_9_mid_invocation_host_call_callbacks_zero_deadlock() {
    let limits = WireLimits::default();
    let deadlines = WireDeadlines::default();
    let epoch = ConnectionEpoch::new(100);

    let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);

    let server = RpcToolServer::new(plugin_handshake(&limits))
        .with_tool(Arc::new(BrokeredReadTool))
        .with_limits(limits.clone())
        .with_deadlines(deadlines.clone());

    let server_task = tokio::spawn(async move { server.serve(plugin_r, plugin_w, epoch).await });

    let proxy = Arc::new(InMemoryHostCapProxy::new("workspace-root", 7));
    let client = RpcToolClient::connect(
        host_r,
        host_w,
        epoch,
        host_handshake(&limits),
        proxy,
        limits,
        deadlines,
    )
    .await
    .expect("connect RpcToolClient");

    // 2A. List tools roundtrip.
    let descriptors = client.list_tools().await.expect("list_tools");
    assert_eq!(descriptors.len(), 1);
    assert_eq!(descriptors[0].tool_id, "brokered_read");
    assert_eq!(descriptors[0].scheduling_class, SchedulingClass::Read);
    assert_eq!(descriptors[0].mount_mode, MountMode::TopLevel);

    let make_binding = |call_id: u64, root: &str, lease: u64| AuthorizationBinding {
        module_digest: ArtifactDigest::sha256_of(b"oms-tool-conformance"),
        tool_id: "brokered_read".into(),
        finalized_op_digest: ContentDigest::sha256_of(format!("op-{call_id}").as_bytes()),
        resolved_resource_ids: vec![ResourceHandleId::new(root).unwrap()],
        logical_call_id: LogicalCallId::new(call_id),
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        lease_epoch: LeaseEpoch::new(lease),
        policy_epoch: PolicyEpoch::initial(),
        capability_epoch: CapabilityEpoch::initial(),
    };
    let workspace_fs_grant = || {
        vec![CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new("workspace-root").unwrap(),
            subpath: None,
            constraints: FsConstraints {
                max_read_bytes: Some(65_536),
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: Vec::new(),
            },
        }]
    };

    // 2B. Single streaming invocation issuing BOTH fs_list & fs_read HostCalls mid-flight!
    let mut stream = client
        .invoke_tool_streaming(ToolInvocation {
            logical_call_id: LogicalCallId::new(1),
            tool_id: "brokered_read".into(),
            arguments_json: serde_json::json!({
                "root_handle": "workspace-root",
                "path": "README.md",
                "lease_epoch": 7
            }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: Some(make_binding(1, "workspace-root", 7)),
            granted_capabilities: workspace_fs_grant(),
        })
        .await
        .expect("start streaming invocation");

    let mut progress_messages = Vec::new();
    let mut terminal_count = 0usize;
    let mut output_opt = None;

    while let Some(ev) = stream.next_event().await {
        match ev {
            ToolStreamEvent::Progress { update, .. } => {
                progress_messages.push(update.message);
            }
            ToolStreamEvent::Terminal(res) => {
                terminal_count += 1;
                output_opt = Some(res.expect("tool succeeded"));
            }
        }
    }
    assert_eq!(
        terminal_count, 1,
        "must receive exactly one terminal outcome"
    );
    assert!(stream.next_event().await.is_none());
    assert_eq!(
        progress_messages,
        vec!["listing workspace".to_owned(), "read completed".to_owned()]
    );
    let output = output_opt.unwrap();
    assert!(!output.is_error);
    assert_eq!(
        output.content_blocks,
        vec![ContentBlock::Text {
            text: "Hello from OMS v2 brokered FS!".into()
        }]
    );
    assert_eq!(output.details_json["listed_count"], 2);

    // 2C. Fire 4 concurrent invocations simultaneously — ALL issuing mid-invocation HostCalls
    // over the exact same duplex connection with zero deadlock!
    let mut futs = Vec::new();
    for i in 0..4u64 {
        let path = if i % 2 == 0 {
            "README.md"
        } else {
            "src/main.rs"
        };
        let inv = ToolInvocation {
            logical_call_id: LogicalCallId::new(10 + i),
            tool_id: "brokered_read".into(),
            arguments_json: serde_json::json!({
                "root_handle": "workspace-root",
                "path": path,
                "lease_epoch": 7
            }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: Some(make_binding(10 + i, "workspace-root", 7)),
            granted_capabilities: workspace_fs_grant(),
        };
        futs.push(client.invoke_tool(inv));
    }
    let results = futures_join_all(futs).await;
    for res in results {
        let out = res.expect("concurrent mid-invocation HostCall must succeed");
        assert!(!out.is_error);
    }

    // 2D. Unauthorized root handle & stale lease_epoch MUST be denied!
    let denied = client
        .invoke_tool(ToolInvocation {
            logical_call_id: LogicalCallId::new(99),
            tool_id: "brokered_read".into(),
            arguments_json: serde_json::json!({
                "root_handle": "etc-secrets",
                "path": "README.md",
                "lease_epoch": 7
            }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: Some(make_binding(99, "workspace-root", 7)),
            granted_capabilities: workspace_fs_grant(),
        })
        .await
        .expect_err("unauthorized root handle must be denied");
    assert!(
        matches!(denied, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied, got {denied:?}"
    );

    let stale = client
        .invoke_tool(ToolInvocation {
            logical_call_id: LogicalCallId::new(100),
            tool_id: "brokered_read".into(),
            arguments_json: serde_json::json!({
                "root_handle": "workspace-root",
                "path": "README.md",
                "lease_epoch": 6
            }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: Some(make_binding(100, "workspace-root", 6)),
            granted_capabilities: workspace_fs_grant(),
        })
        .await
        .expect_err("stale lease_epoch must be denied");
    assert!(
        matches!(stale, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied for stale epoch over wire, got {stale:?}"
    );

    client.shutdown();
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

async fn futures_join_all<F, T>(futs: Vec<F>) -> Vec<T>
where
    F: std::future::Future<Output = T>,
{
    let mut out = Vec::with_capacity(futs.len());
    // Run concurrently by spawning? No, join using tokio::task::JoinSet or select!
    // Wait: futs may borrow `client`; use tokio::join! for 4 or sequential? Let's run truly concurrently!
    // Actually we can use a helper taking 4 futures via tokio::join!
    // Let's keep this simple or destructure 4 futures cleanly:
    let mut iter = futs.into_iter();
    if let (Some(f0), Some(f1), Some(f2), Some(f3)) =
        (iter.next(), iter.next(), iter.next(), iter.next())
    {
        let (r0, r1, r2, r3) = tokio::join!(f0, f1, f2, f3);
        out.extend([r0, r1, r2, r3]);
    }
    for fut in iter {
        out.push(fut.await);
    }
    out
}

// ============================================================================
// TEST 3 (Scenario 8): Progress Data Flood — Bounded Memory, Credit Violation
// Teardown, & Priority Cancellation Responsiveness
// ============================================================================

#[tokio::test]
async fn test_3a_scenario_8_malicious_credit_violation_triggers_deterministic_fault_and_bounds_memory()
 {
    let limits = WireLimits {
        max_frame_bytes: 8192,
        initial_stream_window_bytes: 512,
        max_outstanding_bytes: 1024,
        ..WireLimits::default()
    };
    let deadlines = WireDeadlines {
        write_deadline: Duration::from_secs(2),
        invocation_deadline: Duration::from_secs(5),
        ..WireDeadlines::default()
    };
    let epoch = ConnectionEpoch::new(8);

    let (host_stream, peer_stream) = tokio::io::duplex(64 * 1024);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (mut peer_r, mut peer_w) = tokio::io::split(peer_stream);

    let peer_limits = limits.clone();
    let peer_task = tokio::spawn(async move {
        let _hello =
            perform_raw_peer_handshake(&mut peer_r, &mut peer_w, epoch.as_u64(), &peer_limits)
                .await;

        // Read the Host's Open frame.
        let (open_env, _) = read_frame(&mut peer_r, peer_limits.max_frame_bytes)
            .await
            .expect("read Open")
            .expect("Open present");
        let req_id = open_env.request_id;

        // Ignore the 512-byte flow-control window and blast 20 x 200-byte Data frames (4000 bytes!).
        for seq in 0..20u64 {
            let env = Envelope {
                connection_epoch: epoch.as_u64(),
                request_id: req_id,
                parent_request_id: 0,
                stream_id: req_id,
                sequence: seq,
                body: Some(Body::Data(proto::Data {
                    payload: Some(data::Payload::Chunk(vec![0xAB; 200])),
                })),
            };
            if write_frame(&mut peer_w, &env, peer_limits.max_frame_bytes)
                .await
                .is_err()
            {
                break;
            }
        }

        // Observe the typed Fault frame emitted by the Host!
        let mut observed_fault = None;
        while let Ok(Some((env, _))) = read_frame(&mut peer_r, peer_limits.max_frame_bytes).await {
            if let Some(Body::Fault(fault)) = env.body {
                observed_fault = Some(fault);
                break;
            }
        }
        observed_fault
    });

    let endpoint = RpcEndpoint::connect_host(
        host_r,
        host_w,
        epoch,
        host_handshake(&limits),
        limits.clone(),
        deadlines,
    )
    .await
    .expect("host connect");

    let mut handle = endpoint
        .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
        .expect("open invocation");

    // Deliberately pause briefly WITHOUT draining `handle` so flooded Data piles up against window!
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Host memory MUST stay strictly bounded <= initial_stream_window_bytes (512) and <= max_outstanding_bytes (1024)!
    assert!(
        endpoint.peak_outstanding_bytes() <= limits.max_outstanding_bytes,
        "peak_outstanding_bytes {} exceeded max_outstanding_bytes {}",
        endpoint.peak_outstanding_bytes(),
        limits.max_outstanding_bytes
    );

    // Drain handle and verify deterministic FlowControlViolation terminal outcome (EXACTLY ONE!).
    let mut terminal_err = None;
    let mut terminal_count = 0usize;
    while let Some(ev) = handle.next_event().await {
        if let InvocationEvent::Terminal(res) = ev {
            terminal_count += 1;
            terminal_err = Some(res.expect_err("credit violation MUST fail stream"));
        }
    }
    assert_eq!(terminal_count, 1);
    assert!(
        matches!(terminal_err, Some(WireError::FlowControlViolation { .. })),
        "expected FlowControlViolation, got {terminal_err:?}"
    );
    assert!(endpoint.is_closed());

    let peer_fault = tokio::time::timeout(Duration::from_secs(2), peer_task)
        .await
        .expect("peer task finished")
        .expect("peer task ok")
        .expect("peer MUST observe typed Fault frame");
    assert_eq!(peer_fault.code, WireFaultCode::FlowControlViolation as i32);
    assert!(peer_fault.fatal);
}

#[tokio::test]
async fn test_3b_scenario_8_flooding_plugin_bounded_memory_and_responsive_priority_cancel() {
    let limits = WireLimits {
        max_frame_bytes: 16 * 1024,
        initial_stream_window_bytes: 1024,
        max_outstanding_bytes: 2048,
        data_queue_capacity: 4,
        control_queue_capacity: 32,
        stream_rx_queue_capacity: 8,
        ..WireLimits::default()
    };
    let deadlines = WireDeadlines {
        write_deadline: Duration::from_secs(5),
        invocation_deadline: Duration::from_secs(10),
        cancel_deadline: Duration::from_secs(2),
        ..WireDeadlines::default()
    };
    let epoch = ConnectionEpoch::new(88);

    let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);

    let server = RpcToolServer::new(plugin_handshake(&limits))
        .with_tool(Arc::new(FloodProgressTool))
        .with_limits(limits.clone())
        .with_deadlines(deadlines.clone());
    let server_task = tokio::spawn(async move { server.serve(plugin_r, plugin_w, epoch).await });

    let proxy = Arc::new(InMemoryHostCapProxy::new("workspace-root", 1));
    let client = RpcToolClient::connect(
        host_r,
        host_w,
        epoch,
        host_handshake(&limits),
        proxy,
        limits.clone(),
        deadlines,
    )
    .await
    .expect("connect");

    let mut stream = client
        .invoke_tool_streaming(ToolInvocation {
            logical_call_id: LogicalCallId::new(808),
            tool_id: "flood_progress".into(),
            arguments_json: serde_json::json!({ "count": 500, "chunk_size": 256 }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: None,
            granted_capabilities: Vec::new(),
        })
        .await
        .expect("start flood");

    // Read just 1 progress event, then pause while plugin saturates its flow-control window.
    match stream.next_event().await {
        Some(ToolStreamEvent::Progress { .. }) => {}
        other => panic!("expected first progress update, got {other:?}"),
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Host memory MUST remain strictly bounded <= max_outstanding_bytes despite 500 x 256B flood!
    assert!(
        client.endpoint().peak_outstanding_bytes() <= limits.max_outstanding_bytes,
        "peak memory {} exceeded cap {}",
        client.endpoint().peak_outstanding_bytes(),
        limits.max_outstanding_bytes
    );

    // Issue priority Cancel WITHOUT draining the remaining 499 flooded progress chunks!
    let start = Instant::now();
    let cancel_res = stream
        .cancel("user interrupted flood")
        .await
        .expect("priority cancel must succeed promptly");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "cancel was not responsive: {:?}",
        start.elapsed()
    );
    match cancel_res {
        oms_wire::CancelOutcome::Acknowledged {
            non_execution_proof,
            ..
        } => {
            assert_eq!(non_execution_proof, WireNonExecutionProof::None);
        }
        oms_wire::CancelOutcome::StreamAlreadyTerminated => {}
    }

    // Stream MUST finish with exactly one terminal outcome!
    let mut terminals = 0usize;
    while let Some(ev) = stream.next_event().await {
        if let ToolStreamEvent::Terminal(_) = ev {
            terminals += 1;
        }
    }
    assert_eq!(terminals, 1);

    client.shutdown();
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

// ============================================================================
// TEST 4 (R17 Stalled Peer): Silent Hang, Write Stall, & Cancel Stall
// Each MUST trigger local teardown and synthesize EXACTLY ONE local terminal
// outcome per open stream WITHOUT peer cooperation or Fault delivery!
// ============================================================================

#[tokio::test]
async fn test_4a_r17_silent_stalled_peer_synthesizes_exact_one_terminal_per_open_stream() {
    let limits = WireLimits::default();
    let deadlines = WireDeadlines {
        handshake_deadline: Duration::from_secs(2),
        write_deadline: Duration::from_secs(2),
        invocation_deadline: Duration::from_millis(150),
        callback_deadline: Duration::from_secs(2),
        cancel_deadline: Duration::from_secs(2),
    };
    let epoch = ConnectionEpoch::new(17);

    let (host_stream, peer_stream) = tokio::io::duplex(64 * 1024);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (mut peer_r, mut peer_w) = tokio::io::split(peer_stream);

    // Peer completes handshake, reads 3 Open frames, then hangs silently forever (0 limit violations!).
    let peer_limits = limits.clone();
    let peer_task = tokio::spawn(async move {
        let _hello =
            perform_raw_peer_handshake(&mut peer_r, &mut peer_w, epoch.as_u64(), &peer_limits)
                .await;
        for _ in 0..3 {
            let _ = read_frame(&mut peer_r, peer_limits.max_frame_bytes).await;
        }
        // Keep handles alive silently without reading or writing!
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop((peer_r, peer_w));
    });

    let endpoint = RpcEndpoint::connect_host(
        host_r,
        host_w,
        epoch,
        host_handshake(&limits),
        limits.clone(),
        deadlines,
    )
    .await
    .expect("handshake succeeds");

    // Open 3 concurrent streams simultaneously.
    let mut h1 = endpoint
        .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
        .unwrap();
    let mut h2 = endpoint
        .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
        .unwrap();
    let mut h3 = endpoint
        .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
        .unwrap();

    let start = Instant::now();
    let (e1, e2, e3) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(h1.next_event(), h2.next_event(), h3.next_event())
    })
    .await
    .expect("R17 invocation_deadline MUST fire without peer cooperation");

    assert!(start.elapsed() < Duration::from_secs(1));

    // Every single open stream receives EXACTLY ONE local terminal outcome!
    for (idx, ev) in [(1, e1), (2, e2), (3, e3)] {
        match ev {
            Some(InvocationEvent::Terminal(Err(WireError::InvocationDeadlineExceeded {
                ..
            }))) => {}
            other => panic!("stream {idx} expected InvocationDeadlineExceeded, got {other:?}"),
        }
    }
    // Confirm strictly AT MOST ONE terminal outcome per stream (second call yields None).
    assert!(h1.next_event().await.is_none());
    assert!(h2.next_event().await.is_none());
    assert!(h3.next_event().await.is_none());
    assert!(endpoint.is_closed());

    peer_task.abort();
}

#[tokio::test]
async fn test_4b_r17_write_stalled_peer_triggers_write_deadline_local_teardown() {
    let limits = WireLimits {
        max_frame_bytes: 4096,
        ..WireLimits::default()
    };
    let deadlines = WireDeadlines {
        handshake_deadline: Duration::from_secs(2),
        write_deadline: Duration::from_millis(120),
        invocation_deadline: Duration::from_secs(10), // Much longer than write_deadline!
        callback_deadline: Duration::from_secs(2),
        cancel_deadline: Duration::from_secs(2),
    };
    let epoch = ConnectionEpoch::new(18);

    // Tiny 256-byte duplex buffer so stopping reads causes write_all to block immediately!
    let (host_stream, peer_stream) = tokio::io::duplex(256);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (mut peer_r, mut peer_w) = tokio::io::split(peer_stream);

    let peer_limits = limits.clone();
    let peer_task = tokio::spawn(async move {
        let _hello =
            perform_raw_peer_handshake(&mut peer_r, &mut peer_w, epoch.as_u64(), &peer_limits)
                .await;
        // Stop reading completely while keeping pipe open so Host writer stalls!
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop((peer_r, peer_w));
    });

    let endpoint = RpcEndpoint::connect_host(
        host_r,
        host_w,
        epoch,
        host_handshake(&limits),
        limits,
        deadlines,
    )
    .await
    .expect("handshake succeeds");

    // Open two streams with 512-byte payloads that exceed the 256-byte unread duplex buffer!
    let big_open = proto::Open {
        method: "tool.invoke".into(),
        initial_window_bytes: 1024,
        min_data_charge_bytes: 0,
        payload: Some(open::Payload::RawPayload(vec![0xCC; 512])),
    };
    let mut h1 = endpoint.open_invocation(big_open.clone()).unwrap();
    let mut h2 = endpoint.open_invocation(big_open).unwrap();

    let start = Instant::now();
    let (e1, e2) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(h1.next_event(), h2.next_event())
    })
    .await
    .expect("R17 write_deadline MUST fire promptly when peer stops reading");

    assert!(start.elapsed() < Duration::from_secs(1));
    for (idx, ev) in [(1, e1), (2, e2)] {
        match ev {
            Some(InvocationEvent::Terminal(Err(WireError::WriteDeadlineExceeded))) => {}
            other => panic!("stream {idx} expected WriteDeadlineExceeded, got {other:?}"),
        }
    }
    assert!(h1.next_event().await.is_none());
    assert!(h2.next_event().await.is_none());

    peer_task.abort();
}

#[tokio::test]
async fn test_4c_r17_cancel_stalled_peer_triggers_cancel_deadline_local_teardown() {
    let limits = WireLimits::default();
    let deadlines = WireDeadlines {
        handshake_deadline: Duration::from_secs(2),
        write_deadline: Duration::from_secs(2),
        invocation_deadline: Duration::from_secs(10),
        callback_deadline: Duration::from_secs(2),
        cancel_deadline: Duration::from_millis(120),
    };
    let epoch = ConnectionEpoch::new(19);

    let (host_stream, peer_stream) = tokio::io::duplex(64 * 1024);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (mut peer_r, mut peer_w) = tokio::io::split(peer_stream);

    let peer_limits = limits.clone();
    let peer_task = tokio::spawn(async move {
        let _hello =
            perform_raw_peer_handshake(&mut peer_r, &mut peer_w, epoch.as_u64(), &peer_limits)
                .await;
        // Read Open and Cancel, then deliberately ignore Cancel without sending CancelAck!
        let _open = read_frame(&mut peer_r, peer_limits.max_frame_bytes).await;
        let _cancel = read_frame(&mut peer_r, peer_limits.max_frame_bytes).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop((peer_r, peer_w));
    });

    let endpoint = RpcEndpoint::connect_host(
        host_r,
        host_w,
        epoch,
        host_handshake(&limits),
        limits.clone(),
        deadlines,
    )
    .await
    .expect("handshake");

    let mut handle = endpoint
        .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
        .unwrap();

    let cancel_err = handle
        .cancel("please stop")
        .await
        .expect_err("ignored Cancel must hit cancel_deadline");
    assert!(matches!(
        cancel_err,
        WireError::CancelDeadlineExceeded { .. }
    ));

    // Open stream receives EXACTLY ONE local terminal outcome.
    match handle.next_event().await {
        Some(InvocationEvent::Terminal(Err(WireError::CancelDeadlineExceeded { .. }))) => {}
        other => panic!("expected CancelDeadlineExceeded terminal, got {other:?}"),
    }
    assert!(handle.next_event().await.is_none());

    peer_task.abort();
}

#[tokio::test]
async fn test_4d_r17_callback_deadline_tears_down_stalled_host_call() {
    let limits = WireLimits::default();
    let deadlines = WireDeadlines {
        handshake_deadline: Duration::from_secs(2),
        write_deadline: Duration::from_secs(2),
        invocation_deadline: Duration::from_secs(10),
        callback_deadline: Duration::from_millis(120),
        cancel_deadline: Duration::from_secs(2),
    };
    let epoch = ConnectionEpoch::new(20);

    let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);

    // Host completes handshake, opens invocation, reads HostCall, then NEVER replies!
    let host_limits = limits.clone();
    let host_deadlines = WireDeadlines {
        invocation_deadline: Duration::from_secs(10),
        // The host enforces the same deadline, and here the plugin has to be first.
        callback_deadline: Duration::from_secs(5),
        ..deadlines.clone()
    };
    let host_task = tokio::spawn(async move {
        let host = RpcEndpoint::connect_host(
            host_r,
            host_w,
            epoch,
            host_handshake(&host_limits),
            host_limits.clone(),
            host_deadlines,
        )
        .await
        .unwrap();
        let mut cb_rx = host.take_incoming_callbacks().unwrap();
        let mut handle = host
            .open_invocation(open_tool_list(host_limits.initial_stream_window_bytes))
            .unwrap();
        // Hold incoming HostCall without replying so Plugin hits callback_deadline!
        let _held_cb = cb_rx.recv().await.expect("received HostCall");
        let term = handle.next_event().await;
        (term, host.is_closed())
    });

    let plugin = RpcEndpoint::accept_plugin(
        plugin_r,
        plugin_w,
        epoch,
        plugin_handshake(&limits),
        limits,
        deadlines,
    )
    .await
    .unwrap();
    let mut inv_rx = plugin.take_incoming_invocations().unwrap();
    let inv = inv_rx.recv().await.expect("received Open");

    let start = Instant::now();
    let cb_err = inv
        .host_call(
            WireHostOpKind::FsList,
            1,
            host_call::Payload::FsList(proto::HostFsListRequest {
                root_handle: "workspace-root".into(),
                relative_path: String::new(),
                max_entries: 16,
                lease_epoch: 1,
                policy_epoch: 1,
                capability_epoch: 1,
            }),
        )
        .await
        .expect_err("stalled HostCall MUST hit callback_deadline");
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(matches!(cb_err, WireError::CallbackDeadlineExceeded { .. }));
    assert!(plugin.is_closed());

    let (host_term, _host_closed) = tokio::time::timeout(Duration::from_secs(2), host_task)
        .await
        .expect("host task resolved")
        .expect("host task ok");
    assert!(matches!(host_term, Some(InvocationEvent::Terminal(Err(_)))));
}

// ============================================================================
// TEST 5: Connection Epoch Rejection, Request ID Parity, Ordering, Single Terminal
// ============================================================================

#[tokio::test]
async fn test_5a_stale_connection_epoch_rejected_mid_session_and_handshake() {
    let limits = WireLimits::default();
    let deadlines = WireDeadlines::default();

    // 5A-1: Handshake epoch mismatch rejected immediately.
    {
        let (host_stream, peer_stream) = tokio::io::duplex(16 * 1024);
        let (host_r, host_w) = tokio::io::split(host_stream);
        let (mut peer_r, mut peer_w) = tokio::io::split(peer_stream);
        let peer_limits = limits.clone();
        let peer = tokio::spawn(async move {
            let stale_hello = Envelope {
                connection_epoch: 41, // Stale! Host expects 42.
                request_id: 0,
                parent_request_id: 0,
                stream_id: 0,
                sequence: 0,
                body: Some(Body::Hello(proto::Hello {
                    info: Some(plugin_handshake(&peer_limits)),
                })),
            };
            let _ = write_frame(&mut peer_w, &stale_hello, peer_limits.max_frame_bytes).await;
            let _ = read_frame(&mut peer_r, peer_limits.max_frame_bytes).await;
        });

        let Err(err) = RpcEndpoint::connect_host(
            host_r,
            host_w,
            ConnectionEpoch::new(42),
            host_handshake(&limits),
            limits.clone(),
            deadlines.clone(),
        )
        .await
        else {
            panic!("stale handshake epoch must be rejected")
        };
        assert_eq!(
            err,
            WireError::EpochMismatch {
                expected: 42,
                got: 41
            }
        );
        let _ = peer.await;
    }

    // 5A-2: Stale connection_epoch on an in-flight post-handshake frame rejected + torn down!
    {
        let epoch = ConnectionEpoch::new(42);
        let (host_stream, peer_stream) = tokio::io::duplex(16 * 1024);
        let (host_r, host_w) = tokio::io::split(host_stream);
        let (mut peer_r, mut peer_w) = tokio::io::split(peer_stream);
        let peer_limits = limits.clone();

        let peer = tokio::spawn(async move {
            let _ =
                perform_raw_peer_handshake(&mut peer_r, &mut peer_w, epoch.as_u64(), &peer_limits)
                    .await;
            let (open_env, _) = read_frame(&mut peer_r, peer_limits.max_frame_bytes)
                .await
                .unwrap()
                .unwrap();

            // Send Finish with STALE connection_epoch = 41!
            let stale_finish = Envelope {
                connection_epoch: 41,
                request_id: open_env.request_id,
                parent_request_id: 0,
                stream_id: open_env.request_id,
                sequence: 0,
                body: Some(Body::Finish(proto::Finish {
                    payload: Some(finish::Payload::ToolList(proto::ToolListResponse {
                        tools: Vec::new(),
                    })),
                })),
            };
            let _ = write_frame(&mut peer_w, &stale_finish, peer_limits.max_frame_bytes).await;

            // Peer should receive Fault(EpochMismatch).
            let mut fault_code = None;
            while let Ok(Some((env, _))) =
                read_frame(&mut peer_r, peer_limits.max_frame_bytes).await
            {
                if let Some(Body::Fault(fault)) = env.body {
                    fault_code = Some(fault.code);
                    break;
                }
            }
            fault_code
        });

        let endpoint = RpcEndpoint::connect_host(
            host_r,
            host_w,
            epoch,
            host_handshake(&limits),
            limits.clone(),
            deadlines,
        )
        .await
        .expect("handshake ok");

        let handle = endpoint
            .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
            .unwrap();
        let err = handle
            .wait_finish()
            .await
            .expect_err("stale epoch frame must fail stream");
        assert_eq!(
            err,
            WireError::EpochMismatch {
                expected: 42,
                got: 41
            }
        );

        let peer_fault = peer.await.unwrap();
        assert_eq!(peer_fault, Some(WireFaultCode::EpochMismatch as i32));
    }
}

#[tokio::test]
async fn test_5b_request_id_parity_sequence_order_and_duplicate_finish_rejection() {
    let limits = WireLimits::default();
    let deadlines = WireDeadlines::default();
    let epoch = ConnectionEpoch::new(55);

    // 5B-1: Plugin sends HostCall with ODD request_id (owned by Host!) -> UnauthorizedRequestId.
    {
        let (host_stream, peer_stream) = tokio::io::duplex(16 * 1024);
        let (host_r, host_w) = tokio::io::split(host_stream);
        let (mut peer_r, mut peer_w) = tokio::io::split(peer_stream);
        let peer_limits = limits.clone();

        let peer = tokio::spawn(async move {
            let _ =
                perform_raw_peer_handshake(&mut peer_r, &mut peer_w, epoch.as_u64(), &peer_limits)
                    .await;
            let (open_env, _) = read_frame(&mut peer_r, peer_limits.max_frame_bytes)
                .await
                .unwrap()
                .unwrap();

            let bad_cb = Envelope {
                connection_epoch: epoch.as_u64(),
                request_id: 99, // Odd -> belongs to Host, NOT Plugin!
                parent_request_id: open_env.request_id,
                stream_id: 99,
                sequence: 0,
                body: Some(Body::HostCall(proto::HostCall {
                    op_kind: WireHostOpKind::FsList as i32,
                    callback_depth: 1,
                    payload: Some(host_call::Payload::FsList(proto::HostFsListRequest {
                        root_handle: "workspace".into(),
                        relative_path: String::new(),
                        max_entries: 10,
                        lease_epoch: 1,
                        policy_epoch: 1,
                        capability_epoch: 1,
                    })),
                })),
            };
            let _ = write_frame(&mut peer_w, &bad_cb, peer_limits.max_frame_bytes).await;
        });

        let endpoint = RpcEndpoint::connect_host(
            host_r,
            host_w,
            epoch,
            host_handshake(&limits),
            limits.clone(),
            deadlines.clone(),
        )
        .await
        .unwrap();

        let handle = endpoint
            .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
            .unwrap();
        let err = handle
            .wait_finish()
            .await
            .expect_err("wrong parity rejected");
        assert!(matches!(
            err,
            WireError::UnauthorizedRequestId { request_id: 99, .. }
        ));
        let _ = peer.await;
    }

    // 5B-2: Out-of-order Finish sequence number rejected with ProtocolViolation.
    {
        let (host_stream, peer_stream) = tokio::io::duplex(16 * 1024);
        let (host_r, host_w) = tokio::io::split(host_stream);
        let (mut peer_r, mut peer_w) = tokio::io::split(peer_stream);
        let peer_limits = limits.clone();

        let peer = tokio::spawn(async move {
            let _ =
                perform_raw_peer_handshake(&mut peer_r, &mut peer_w, epoch.as_u64(), &peer_limits)
                    .await;
            let (open_env, _) = read_frame(&mut peer_r, peer_limits.max_frame_bytes)
                .await
                .unwrap()
                .unwrap();

            let bad_seq_finish = Envelope {
                connection_epoch: epoch.as_u64(),
                request_id: open_env.request_id,
                parent_request_id: 0,
                stream_id: open_env.request_id,
                sequence: 5, // Expected 0!
                body: Some(Body::Finish(proto::Finish {
                    payload: Some(finish::Payload::ToolList(proto::ToolListResponse {
                        tools: Vec::new(),
                    })),
                })),
            };
            let _ = write_frame(&mut peer_w, &bad_seq_finish, peer_limits.max_frame_bytes).await;
        });

        let endpoint = RpcEndpoint::connect_host(
            host_r,
            host_w,
            epoch,
            host_handshake(&limits),
            limits.clone(),
            deadlines.clone(),
        )
        .await
        .unwrap();

        let handle = endpoint
            .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
            .unwrap();
        let err = handle
            .wait_finish()
            .await
            .expect_err("out-of-order Finish sequence must be rejected");
        assert!(matches!(err, WireError::ProtocolViolation(_)));
        let _ = peer.await;
    }

    // 5B-3: Duplicate Finish frame never yields a second terminal outcome and triggers teardown!
    {
        let (host_stream, peer_stream) = tokio::io::duplex(16 * 1024);
        let (host_r, host_w) = tokio::io::split(host_stream);
        let (mut peer_r, mut peer_w) = tokio::io::split(peer_stream);
        let peer_limits = limits.clone();

        let peer = tokio::spawn(async move {
            let _ =
                perform_raw_peer_handshake(&mut peer_r, &mut peer_w, epoch.as_u64(), &peer_limits)
                    .await;
            let (open_env, _) = read_frame(&mut peer_r, peer_limits.max_frame_bytes)
                .await
                .unwrap()
                .unwrap();

            let fin = Envelope {
                connection_epoch: epoch.as_u64(),
                request_id: open_env.request_id,
                parent_request_id: 0,
                stream_id: open_env.request_id,
                sequence: 0,
                body: Some(Body::Finish(proto::Finish {
                    payload: Some(finish::Payload::ToolList(proto::ToolListResponse {
                        tools: Vec::new(),
                    })),
                })),
            };
            let _ = write_frame(&mut peer_w, &fin, peer_limits.max_frame_bytes).await;
            // Illegal second terminal frame for same request_id!
            let _ = write_frame(&mut peer_w, &fin, peer_limits.max_frame_bytes).await;
        });

        let endpoint = RpcEndpoint::connect_host(
            host_r,
            host_w,
            epoch,
            host_handshake(&limits),
            limits.clone(),
            deadlines,
        )
        .await
        .unwrap();

        let mut handle = endpoint
            .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
            .unwrap();

        // First terminal outcome is the valid Finish.
        match handle.next_event().await {
            Some(InvocationEvent::Terminal(Ok(_))) => {}
            other => panic!("expected first Finish Ok, got {other:?}"),
        }
        // Strictly NO second terminal outcome!
        assert!(handle.next_event().await.is_none());

        // Endpoint must tear down upon observing the illegal duplicate Finish.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(matches!(
            endpoint.close_reason(),
            Some(WireError::ProtocolViolation(_))
        ));
        let _ = peer.await;
    }
}

#[tokio::test]
async fn test_5c_callback_depth_and_orphan_parent_request_id_rejected() {
    let limits = WireLimits {
        max_callback_depth: 2,
        ..WireLimits::default()
    };
    let deadlines = WireDeadlines::default();
    let epoch = ConnectionEpoch::new(56);

    // 5C-1: callback_depth > max_callback_depth rejected deterministically!
    {
        let (host_stream, peer_stream) = tokio::io::duplex(16 * 1024);
        let (host_r, host_w) = tokio::io::split(host_stream);
        let (mut peer_r, mut peer_w) = tokio::io::split(peer_stream);
        let peer_limits = limits.clone();

        let peer = tokio::spawn(async move {
            let _ =
                perform_raw_peer_handshake(&mut peer_r, &mut peer_w, epoch.as_u64(), &peer_limits)
                    .await;
            let (open_env, _) = read_frame(&mut peer_r, peer_limits.max_frame_bytes)
                .await
                .unwrap()
                .unwrap();

            let too_deep = Envelope {
                connection_epoch: epoch.as_u64(),
                request_id: 2,
                parent_request_id: open_env.request_id,
                stream_id: 2,
                sequence: 0,
                body: Some(Body::HostCall(proto::HostCall {
                    op_kind: WireHostOpKind::FsList as i32,
                    callback_depth: 3, // Exceeds max_callback_depth = 2!
                    payload: Some(host_call::Payload::FsList(proto::HostFsListRequest {
                        root_handle: "workspace".into(),
                        relative_path: String::new(),
                        max_entries: 10,
                        lease_epoch: 1,
                        policy_epoch: 1,
                        capability_epoch: 1,
                    })),
                })),
            };
            let _ = write_frame(&mut peer_w, &too_deep, peer_limits.max_frame_bytes).await;
        });

        let endpoint = RpcEndpoint::connect_host(
            host_r,
            host_w,
            epoch,
            host_handshake(&limits),
            limits.clone(),
            deadlines.clone(),
        )
        .await
        .unwrap();

        let handle = endpoint
            .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
            .unwrap();
        let err = handle
            .wait_finish()
            .await
            .expect_err("excessive callback depth must fail");
        assert_eq!(
            err,
            WireError::CallbackDepthExceeded {
                depth: 3,
                max_depth: 2
            }
        );
        let _ = peer.await;
    }

    // 5C-2: HostCall referencing unknown parent_request_id rejected!
    {
        let (host_stream, peer_stream) = tokio::io::duplex(16 * 1024);
        let (host_r, host_w) = tokio::io::split(host_stream);
        let (mut peer_r, mut peer_w) = tokio::io::split(peer_stream);
        let peer_limits = limits.clone();

        let peer = tokio::spawn(async move {
            let _ =
                perform_raw_peer_handshake(&mut peer_r, &mut peer_w, epoch.as_u64(), &peer_limits)
                    .await;
            let _ = read_frame(&mut peer_r, peer_limits.max_frame_bytes).await;

            let orphan_cb = Envelope {
                connection_epoch: epoch.as_u64(),
                request_id: 2,
                parent_request_id: 9999, // Unknown parent!
                stream_id: 2,
                sequence: 0,
                body: Some(Body::HostCall(proto::HostCall {
                    op_kind: WireHostOpKind::FsList as i32,
                    callback_depth: 1,
                    payload: Some(host_call::Payload::FsList(proto::HostFsListRequest {
                        root_handle: "workspace".into(),
                        relative_path: String::new(),
                        max_entries: 10,
                        lease_epoch: 1,
                        policy_epoch: 1,
                        capability_epoch: 1,
                    })),
                })),
            };
            let _ = write_frame(&mut peer_w, &orphan_cb, peer_limits.max_frame_bytes).await;
        });

        let endpoint = RpcEndpoint::connect_host(
            host_r,
            host_w,
            epoch,
            host_handshake(&limits),
            limits.clone(),
            deadlines,
        )
        .await
        .unwrap();

        let handle = endpoint
            .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
            .unwrap();
        let err = handle
            .wait_finish()
            .await
            .expect_err("orphan parent_request_id must fail");
        assert!(matches!(
            err,
            WireError::UnauthorizedRequestId { request_id: 2, .. }
        ));
        let _ = peer.await;
    }
}

// ============================================================================
// TEST 6: Domain Contract Invariants (`oms-contracts`)
// ============================================================================

#[test]
fn test_6_oms_contracts_domain_invariants() {
    // Checked non-wrapping ID overflow.
    assert_eq!(
        LogicalCallId::new(u64::MAX).checked_next(),
        Err(ContractError::IdOverflow("logical_call"))
    );
    assert_eq!(
        LeaseEpoch::initial().checked_next().unwrap(),
        LeaseEpoch::new(2)
    );

    // RelativeResourcePath lexical containment (no `..`, no `/`, no `\`, no NUL).
    assert!(RelativeResourcePath::parse("src/lib.rs").is_ok());
    assert!(RelativeResourcePath::parse("").unwrap().is_root());
    assert!(RelativeResourcePath::parse("../etc/passwd").is_err());
    assert!(RelativeResourcePath::parse("a/../b").is_err());
    assert!(RelativeResourcePath::parse("/etc/passwd").is_err());
    assert!(RelativeResourcePath::parse("a\\b").is_err());
    assert!(RelativeResourcePath::parse("a//b").is_err());
    assert!(RelativeResourcePath::parse("a\0b").is_err());
    assert!(RelativeResourcePath::parse("C:foo").is_err());

    // Multi-interface `oms-module.toml` roundtrip & validation.
    let manifest_toml = r#"
manifest_schema_version = "0.1.0"
module_id = "oms-tool-files"
publisher_id = "pub-oms-dev"
module_package_version = "0.1.0"
rust_sdk_version = "0.1.0"
target_triple = "x86_64-unknown-linux-gnu"
transport = "native_rpc_stdio"
trust_class = "confined_native"
entrypoint = "bin/oms-tool-files"
description = "Confined read-only filesystem tool"

[[interfaces]]
slot = "tool"
version_range = "^0.1.0"
protocol_range = "^0.1.0"
negotiated_features = ["streaming_progress"]

[[interfaces.capabilities]]
cap = "fs_read"
root_handle = "workspace-root"
"#;
    let parsed = ModuleManifest::from_toml_str(manifest_toml).expect("parse valid oms-module.toml");
    assert_eq!(parsed.module_id, ModuleId::new("oms-tool-files").unwrap());
    assert_eq!(parsed.trust_class, TrustClass::ConfinedNative);
    assert_eq!(parsed.interfaces.len(), 1);
    assert_eq!(parsed.interfaces[0].slot, ContractSlot::Tool);

    let serialized = parsed.to_toml_string().expect("serialize manifest");
    let reparsed = ModuleManifest::from_toml_str(&serialized).expect("reparse manifest");
    assert_eq!(parsed, reparsed);

    // InjectionReceipt delivery state invariants (RFC-0001 §2.2 rule 6 / R12).
    let base_receipt = InjectionReceipt {
        injection_id: "inj-1".into(),
        module_digest: ArtifactDigest::sha256_of(b"memory-mod"),
        config_digest: ContentDigest::sha256_of(b"cfg"),
        renderer_version: semver::Version::new(0, 1, 0),
        placement: PromptRegion::SessionStartMemory,
        ordering_key: "0001".into(),
        rendered_content_ref: BlobRef::new("blob:1").unwrap(),
        rendered_content_digest: ContentDigest::sha256_of(b"rendered prompt"),
        visibility_scope: ExecutionContextScope::UserGlobal,
        delivery_state: DeliveryState::Submitted,
        delivered_at_unix_ms: None,
    };
    assert!(base_receipt.validate_delivery_invariants().is_ok());

    // Setting delivered_at on Submitted or DeliveryUnknown or NotDelivered MUST fail!
    for bad_state in [
        DeliveryState::Frozen,
        DeliveryState::Submitted,
        DeliveryState::NotDelivered,
        DeliveryState::DeliveryUnknown,
    ] {
        let mut receipt = base_receipt.clone();
        receipt.delivery_state = bad_state;
        receipt.delivered_at_unix_ms = Some(1_700_000_000_000);
        assert!(receipt.validate_delivery_invariants().is_err());
    }
    // Acknowledged / CanonicallyAdopted REQUIRE delivered_at_unix_ms!
    for good_state in [
        DeliveryState::Acknowledged,
        DeliveryState::CanonicallyAdopted,
    ] {
        let mut receipt = base_receipt.clone();
        receipt.delivery_state = good_state;
        receipt.delivered_at_unix_ms = None;
        assert!(receipt.validate_delivery_invariants().is_err());
        receipt.delivered_at_unix_ms = Some(1_700_000_000_000);
        assert!(receipt.validate_delivery_invariants().is_ok());
    }

    // Verify AuthorizationBinding serde roundtrip cleanly.
    let binding = AuthorizationBinding {
        module_digest: ArtifactDigest::sha256_of(b"tool-bin"),
        tool_id: "read_file".into(),
        finalized_op_digest: ContentDigest::sha256_of(b"op"),
        resolved_resource_ids: vec![ResourceHandleId::new("workspace-root").unwrap()],
        logical_call_id: LogicalCallId::initial(),
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        lease_epoch: LeaseEpoch::initial(),
        policy_epoch: PolicyEpoch::initial(),
        capability_epoch: CapabilityEpoch::initial(),
    };
    let json = serde_json::to_string(&binding).unwrap();
    let decoded: AuthorizationBinding = serde_json::from_str(&json).unwrap();
    assert_eq!(binding, decoded);
}

// ============================================================================
// TEST 7 (T1-C1): RPC HostCall Epoch-Fencing Override, No Live-Epoch Oracle,
// & Fail-Closed Host Capability Containment Enforcement
// ============================================================================

struct RecordingEpochHostCapProxy {
    allowed_root: ResourceHandleId,
    live_lease: LeaseEpoch,
    live_policy: PolicyEpoch,
    live_cap: CapabilityEpoch,
    files: BTreeMap<String, Vec<u8>>,
    fs_read_calls: AtomicUsize,
    fs_list_calls: AtomicUsize,
    observed_epochs: Mutex<Vec<(u64, u64, u64)>>,
    wrap_epoch_err_as_capability_denied: bool,
}

impl RecordingEpochHostCapProxy {
    fn new(root: &str, live_lease: u64, live_policy: u64, live_cap: u64) -> Self {
        let mut files = BTreeMap::new();
        files.insert("README.md".to_owned(), b"root readme".to_vec());
        files.insert("README.MD".to_owned(), b"UPPER readme".to_vec());
        files.insert("Makefile".to_owned(), b"all:\n".to_vec());
        files.insert(".md".to_owned(), b"dotfile".to_vec());
        files.insert("foo.".to_owned(), b"trailing dot".to_vec());
        files.insert("src/main.rs".to_owned(), b"fn main() {}".to_vec());
        files.insert("docs/guide.md".to_owned(), b"guide".to_vec());
        files.insert("docs/nested/deep.md".to_owned(), b"deep".to_vec());
        files.insert("docs_evil/secret.md".to_owned(), b"SECRET".to_vec());
        Self {
            allowed_root: ResourceHandleId::new(root).unwrap(),
            live_lease: LeaseEpoch::new(live_lease),
            live_policy: PolicyEpoch::new(live_policy),
            live_cap: CapabilityEpoch::new(live_cap),
            files,
            fs_read_calls: AtomicUsize::new(0),
            fs_list_calls: AtomicUsize::new(0),
            observed_epochs: Mutex::new(Vec::new()),
            wrap_epoch_err_as_capability_denied: false,
        }
    }

    fn total_calls(&self) -> usize {
        self.fs_read_calls.load(Ordering::SeqCst) + self.fs_list_calls.load(Ordering::SeqCst)
    }

    fn take_observed_epochs(&self) -> Vec<(u64, u64, u64)> {
        let mut guard = self.observed_epochs.lock().unwrap();
        std::mem::take(&mut *guard)
    }

    fn check_epochs(
        &self,
        lease: LeaseEpoch,
        policy: PolicyEpoch,
        cap: CapabilityEpoch,
    ) -> Result<(), SdkError> {
        self.observed_epochs
            .lock()
            .unwrap()
            .push((lease.as_u64(), policy.as_u64(), cap.as_u64()));
        if lease != self.live_lease || policy != self.live_policy || cap != self.live_cap {
            let verbose = format!(
                "epoch fence mismatch: lease_epoch (got {}, live {}), policy_epoch (got {}, live {}), capability_epoch (got {}, live {})",
                lease.as_u64(),
                self.live_lease.as_u64(),
                policy.as_u64(),
                self.live_policy.as_u64(),
                cap.as_u64(),
                self.live_cap.as_u64(),
            );
            if self.wrap_epoch_err_as_capability_denied {
                return Err(SdkError::CapabilityDenied(verbose));
            }
            return Err(SdkError::StaleEpoch(verbose));
        }
        Ok(())
    }
}

#[async_trait]
impl HostCapProxy for RecordingEpochHostCapProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        self.fs_read_calls.fetch_add(1, Ordering::SeqCst);
        self.check_epochs(req.lease_epoch, req.policy_epoch, req.capability_epoch)?;
        if req.root_handle != self.allowed_root {
            return Err(SdkError::CapabilityDenied("unknown root".into()));
        }
        let Some(bytes) = self.files.get(req.relative_path.as_str()) else {
            return Err(SdkError::NotFound(req.relative_path.as_str().to_owned()));
        };
        let end = (req.max_bytes as usize).min(bytes.len());
        Ok(HostFsReadResponse {
            content: bytes[..end].to_vec(),
            eof: end == bytes.len(),
            total_size: bytes.len() as u64,
        })
    }

    async fn fs_list(&self, req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        self.fs_list_calls.fetch_add(1, Ordering::SeqCst);
        self.check_epochs(req.lease_epoch, req.policy_epoch, req.capability_epoch)?;
        if req.root_handle != self.allowed_root {
            return Err(SdkError::CapabilityDenied("unknown root".into()));
        }
        Ok(HostFsListResponse {
            entries: vec![HostFsDirEntry {
                name: "README.md".to_owned(),
                is_dir: false,
                byte_size: 11,
            }],
            truncated: false,
        })
    }
}

/// Configurable plugin tool that issues raw `fs_read` / `fs_list` `HostCall`s with
/// attacker-controlled wire epochs and records the exact raw error string returned by
/// `HostReply::Error`.
struct ConfigurableHostCallTool {
    last_host_reply_error: Arc<Mutex<Option<String>>>,
}

#[async_trait]
impl Tool for ConfigurableHostCallTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "direct_host_call".into(),
            description: "Issues configurable fs_read/fs_list HostCalls".into(),
            input_schema_json: serde_json::json!({"type": "object"}),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: Vec::new(),
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let op = invocation.arguments_json["op"]
            .as_str()
            .unwrap_or("fs_read");
        let root_handle = ResourceHandleId::new(
            invocation.arguments_json["root_handle"]
                .as_str()
                .unwrap_or("workspace-root"),
        )?;
        let relative_path =
            RelativeResourcePath::parse(invocation.arguments_json["path"].as_str().unwrap_or(""))?;
        let wire_lease = LeaseEpoch::new(
            invocation.arguments_json["wire_lease"]
                .as_u64()
                .unwrap_or(1),
        );
        let wire_policy = PolicyEpoch::new(
            invocation.arguments_json["wire_policy"]
                .as_u64()
                .unwrap_or(1),
        );
        let wire_cap =
            CapabilityEpoch::new(invocation.arguments_json["wire_cap"].as_u64().unwrap_or(1));

        match op {
            "fs_read" => {
                let max_bytes = u32::try_from(
                    invocation.arguments_json["max_bytes"]
                        .as_u64()
                        .unwrap_or(64),
                )
                .map_err(|error| SdkError::InvalidArgument(error.to_string()))?;
                let res = ctx
                    .host_caps
                    .fs_read(HostFsReadRequest {
                        root_handle,
                        relative_path,
                        offset: 0,
                        max_bytes,
                        lease_epoch: wire_lease,
                        policy_epoch: wire_policy,
                        capability_epoch: wire_cap,
                    })
                    .await;
                match res {
                    Ok(resp) => Ok(ToolOutput::text(
                        String::from_utf8_lossy(&resp.content).into_owned(),
                    )),
                    Err(err) => {
                        let raw_msg = match &err {
                            SdkError::CapabilityDenied(message)
                            | SdkError::StaleEpoch(message)
                            | SdkError::NotFound(message)
                            | SdkError::InvalidArgument(message)
                            | SdkError::Internal(message) => message.clone(),
                            other => other.to_string(),
                        };
                        *self.last_host_reply_error.lock().unwrap() = Some(raw_msg);
                        Err(err)
                    }
                }
            }
            "fs_list" => {
                let res = ctx
                    .host_caps
                    .fs_list(HostFsListRequest {
                        root_handle,
                        relative_path,
                        max_entries: 32,
                        lease_epoch: wire_lease,
                        policy_epoch: wire_policy,
                        capability_epoch: wire_cap,
                    })
                    .await;
                match res {
                    Ok(resp) => Ok(ToolOutput::text(format!("entries={}", resp.entries.len()))),
                    Err(err) => {
                        let raw_msg = match &err {
                            SdkError::CapabilityDenied(message)
                            | SdkError::StaleEpoch(message)
                            | SdkError::NotFound(message)
                            | SdkError::InvalidArgument(message)
                            | SdkError::Internal(message) => message.clone(),
                            other => other.to_string(),
                        };
                        *self.last_host_reply_error.lock().unwrap() = Some(raw_msg);
                        Err(err)
                    }
                }
            }
            other => Err(SdkError::InvalidArgument(format!("unknown op {other}"))),
        }
    }
}

/// Label, host binding, granted capabilities, tool arguments, and expected error text.
type DeniedCase<'a> = (
    &'a str,
    Option<AuthorizationBinding>,
    Vec<CapabilitySpec>,
    serde_json::Value,
    &'a str,
);

fn test_binding(call_id: u64, lease: u64, policy: u64, cap: u64) -> AuthorizationBinding {
    AuthorizationBinding {
        module_digest: ArtifactDigest::sha256_of(b"c1-security-test"),
        tool_id: "direct_host_call".into(),
        finalized_op_digest: ContentDigest::sha256_of(format!("op-{call_id}").as_bytes()),
        resolved_resource_ids: vec![ResourceHandleId::new("workspace-root").unwrap()],
        logical_call_id: LogicalCallId::new(call_id),
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        lease_epoch: LeaseEpoch::new(lease),
        policy_epoch: PolicyEpoch::new(policy),
        capability_epoch: CapabilityEpoch::new(cap),
    }
}

#[tokio::test]
async fn test_7a_c1_forged_wire_epochs_cannot_bypass_stale_host_binding_and_no_epoch_oracle() {
    let limits = WireLimits::default();
    let deadlines = WireDeadlines::default();
    let epoch = ConnectionEpoch::new(701);

    let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);

    let last_err = Arc::new(Mutex::new(None));
    let server = RpcToolServer::new(plugin_handshake(&limits))
        .with_tool(Arc::new(ConfigurableHostCallTool {
            last_host_reply_error: Arc::clone(&last_err),
        }))
        .with_limits(limits.clone())
        .with_deadlines(deadlines.clone());
    let server_task = tokio::spawn(async move { server.serve(plugin_r, plugin_w, epoch).await });

    // Live epochs are (777, 888, 999).
    let proxy = Arc::new(RecordingEpochHostCapProxy::new(
        "workspace-root",
        777,
        888,
        999,
    ));
    let client = RpcToolClient::connect(
        host_r,
        host_w,
        epoch,
        host_handshake(&limits),
        proxy.clone(),
        limits,
        deadlines,
    )
    .await
    .expect("connect");

    let full_grant = vec![CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: Some(4096),
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }];

    // Attack 1..6: Plugin forges the EXACT live epochs (777, 888, 999) on the wire while the
    // host AuthorizationBinding carries stale lease / policy / capability epochs on BOTH fs_read & fs_list!
    let stale_cases = [
        ("fs_read", "README.md", (1, 888, 999)),
        ("fs_list", "", (1, 888, 999)),
        ("fs_read", "README.md", (777, 2, 999)),
        ("fs_list", "", (777, 2, 999)),
        ("fs_read", "README.md", (777, 888, 3)),
        ("fs_list", "", (777, 888, 3)),
    ];

    for (idx, (op, path, (b_lease, b_policy, b_cap))) in stale_cases.iter().enumerate() {
        *last_err.lock().unwrap() = None;
        let call_id = 10 + idx as u64;
        let err = client
            .invoke_tool(ToolInvocation {
                logical_call_id: LogicalCallId::new(call_id),
                tool_id: "direct_host_call".into(),
                arguments_json: serde_json::json!({
                    "op": op,
                    "root_handle": "workspace-root",
                    "path": path,
                    "max_bytes": 64,
                    // Malicious plugin forges the EXACT live epochs on the wire!
                    "wire_lease": 777,
                    "wire_policy": 888,
                    "wire_cap": 999,
                }),
                session_id: SessionId::initial(),
                branch_id: BranchId::initial(),
                turn_id: TurnId::initial(),
                binding: Some(test_binding(call_id, *b_lease, *b_policy, *b_cap)),
                granted_capabilities: full_grant.clone(),
            })
            .await
            .expect_err("forged wire epochs MUST NOT bypass stale host AuthorizationBinding");

        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "case {idx} ({op}) expected CapabilityDenied, got {err:?}"
        );

        // Verify HostCapProxy received the authoritative host binding epochs, NOT forged (777, 888, 999)!
        assert_eq!(
            proxy.take_observed_epochs(),
            vec![(*b_lease, *b_policy, *b_cap)],
            "host MUST override wire epochs from AuthorizationBinding"
        );

        // Verify ZERO live-epoch oracle leakage in HostReply::Error seen by the untrusted plugin!
        let plugin_seen = last_err
            .lock()
            .unwrap()
            .clone()
            .expect("plugin must have observed scrubbed HostReply::Error");
        assert_eq!(plugin_seen, "stale authorization epoch");
        assert!(
            !plugin_seen
                .chars()
                .any(|character| character.is_ascii_digit()),
            "HostReply::Error must contain ZERO digits (no live-epoch oracle), got {plugin_seen:?}"
        );
    }

    // Positive control: When host AuthorizationBinding holds live epochs (777, 888, 999),
    // even bogus wire epochs (0, 0, 0) are authoritatively overridden to (777, 888, 999) and succeed!
    let ok_out = client
        .invoke_tool(ToolInvocation {
            logical_call_id: LogicalCallId::new(50),
            tool_id: "direct_host_call".into(),
            arguments_json: serde_json::json!({
                "op": "fs_read",
                "root_handle": "workspace-root",
                "path": "README.md",
                "max_bytes": 64,
                "wire_lease": 0,
                "wire_policy": 0,
                "wire_cap": 0,
            }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: Some(test_binding(50, 777, 888, 999)),
            granted_capabilities: full_grant.clone(),
        })
        .await
        .expect("live host binding must override bogus wire epochs and succeed");
    assert_eq!(
        ok_out.content_blocks,
        vec![ContentBlock::Text {
            text: "root readme".into()
        }]
    );
    assert_eq!(proxy.take_observed_epochs(), vec![(777, 888, 999)]);

    client.shutdown();
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;

    // Also verify non-StaleEpoch errors carrying "epoch fence" details are scrubbed identically!
    let (host_s2, plugin_s2) = tokio::io::duplex(64 * 1024);
    let (hr2, hw2) = tokio::io::split(host_s2);
    let (pr2, pw2) = tokio::io::split(plugin_s2);
    let last_err2 = Arc::new(Mutex::new(None));
    let server2 = RpcToolServer::new(plugin_handshake(&WireLimits::default())).with_tool(Arc::new(
        ConfigurableHostCallTool {
            last_host_reply_error: Arc::clone(&last_err2),
        },
    ));
    let server_task2 =
        tokio::spawn(async move { server2.serve(pr2, pw2, ConnectionEpoch::new(702)).await });

    let mut wrapped_proxy = RecordingEpochHostCapProxy::new("workspace-root", 555, 666, 777);
    wrapped_proxy.wrap_epoch_err_as_capability_denied = true;
    let client2 = RpcToolClient::connect(
        hr2,
        hw2,
        ConnectionEpoch::new(702),
        host_handshake(&WireLimits::default()),
        Arc::new(wrapped_proxy),
        WireLimits::default(),
        WireDeadlines::default(),
    )
    .await
    .expect("connect 2");

    let _ = client2
        .invoke_tool(ToolInvocation {
            logical_call_id: LogicalCallId::new(51),
            tool_id: "direct_host_call".into(),
            arguments_json: serde_json::json!({
                "op": "fs_read",
                "root_handle": "workspace-root",
                "path": "README.md",
                "max_bytes": 64,
            }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: Some(test_binding(51, 1, 1, 1)),
            granted_capabilities: full_grant,
        })
        .await
        .expect_err("wrapped epoch fence error must fail");
    let seen2 = last_err2.lock().unwrap().clone().unwrap();
    assert_eq!(seen2, "stale authorization epoch");

    client2.shutdown();
    drop(client2);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task2).await;
}

#[tokio::test]
async fn test_7b_c1_missing_binding_and_capability_containment_fail_closed_before_host_cap_proxy() {
    let limits = WireLimits::default();
    let deadlines = WireDeadlines::default();
    let epoch = ConnectionEpoch::new(703);

    let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);

    let last_err = Arc::new(Mutex::new(None));
    let server = RpcToolServer::new(plugin_handshake(&limits))
        .with_tool(Arc::new(ConfigurableHostCallTool {
            last_host_reply_error: Arc::clone(&last_err),
        }))
        .with_limits(limits.clone())
        .with_deadlines(deadlines.clone());
    let server_task = tokio::spawn(async move { server.serve(plugin_r, plugin_w, epoch).await });

    let proxy = Arc::new(RecordingEpochHostCapProxy::new("workspace-root", 1, 1, 1));
    let client = RpcToolClient::connect(
        host_r,
        host_w,
        epoch,
        host_handshake(&limits),
        proxy.clone(),
        limits,
        deadlines,
    )
    .await
    .expect("connect");

    let ws_root = ResourceHandleId::new("workspace-root").unwrap();
    let full_grant = vec![CapabilitySpec::FsRead {
        root_handle: ws_root.clone(),
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: Some(64),
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }];

    // Every case below MUST fail closed BEFORE ever touching `HostCapProxy` (0 calls!).
    let denied_cases: Vec<DeniedCase<'_>> = vec![
        (
            "binding: None must fail closed",
            None,
            full_grant.clone(),
            serde_json::json!({"op": "fs_read", "root_handle": "workspace-root", "path": "README.md", "max_bytes": 32}),
            "missing host authorization binding",
        ),
        (
            "empty granted_capabilities must fail closed",
            Some(test_binding(1, 1, 1, 1)),
            Vec::new(),
            serde_json::json!({"op": "fs_read", "root_handle": "workspace-root", "path": "README.md", "max_bytes": 32}),
            "capability denied by host grant",
        ),
        (
            "non-FsRead grant only must fail closed",
            Some(test_binding(2, 1, 1, 1)),
            vec![CapabilitySpec::SessionRead {
                session_scope: None,
            }],
            serde_json::json!({"op": "fs_read", "root_handle": "workspace-root", "path": "README.md", "max_bytes": 32}),
            "capability denied by host grant",
        ),
        (
            "wrong root_handle must fail closed",
            Some(test_binding(3, 1, 1, 1)),
            full_grant.clone(),
            serde_json::json!({"op": "fs_read", "root_handle": "secrets-root", "path": "README.md", "max_bytes": 32}),
            "capability denied by host grant",
        ),
        (
            "fs_list with allow_list_dir: false must fail closed",
            Some(test_binding(4, 1, 1, 1)),
            vec![CapabilitySpec::FsRead {
                root_handle: ws_root.clone(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: Some(64),
                    allow_list_dir: false,
                    allow_subdirectories: true,
                    allowed_extensions: Vec::new(),
                },
            }],
            serde_json::json!({"op": "fs_list", "root_handle": "workspace-root", "path": ""}),
            "capability denied by host grant",
        ),
        (
            "fs_read exceeding max_read_bytes must fail closed",
            Some(test_binding(5, 1, 1, 1)),
            full_grant.clone(),
            serde_json::json!({"op": "fs_read", "root_handle": "workspace-root", "path": "README.md", "max_bytes": 65}),
            "capability denied by host grant",
        ),
        (
            "fs_read max_bytes == 0 bypass with max_read_bytes set must fail closed",
            Some(test_binding(6, 1, 1, 1)),
            full_grant.clone(),
            serde_json::json!({"op": "fs_read", "root_handle": "workspace-root", "path": "README.md", "max_bytes": 0}),
            "capability denied by host grant",
        ),
        (
            "fs_read nested path with allow_subdirectories: false must fail closed",
            Some(test_binding(7, 1, 1, 1)),
            vec![CapabilitySpec::FsRead {
                root_handle: ws_root.clone(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: Some(64),
                    allow_list_dir: true,
                    allow_subdirectories: false,
                    allowed_extensions: Vec::new(),
                },
            }],
            serde_json::json!({"op": "fs_read", "root_handle": "workspace-root", "path": "src/main.rs", "max_bytes": 32}),
            "capability denied by host grant",
        ),
        (
            "fs_list subdirectory with allow_subdirectories: false must fail closed",
            Some(test_binding(8, 1, 1, 1)),
            vec![CapabilitySpec::FsRead {
                root_handle: ws_root.clone(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: Some(64),
                    allow_list_dir: true,
                    allow_subdirectories: false,
                    allowed_extensions: Vec::new(),
                },
            }],
            serde_json::json!({"op": "fs_list", "root_handle": "workspace-root", "path": "src"}),
            "capability denied by host grant",
        ),
        (
            "subpath prefix outside docs must fail closed",
            Some(test_binding(9, 1, 1, 1)),
            vec![CapabilitySpec::FsRead {
                root_handle: ws_root.clone(),
                subpath: Some(RelativeResourcePath::parse("docs").unwrap()),
                constraints: FsConstraints {
                    max_read_bytes: Some(64),
                    allow_list_dir: true,
                    allow_subdirectories: false,
                    allowed_extensions: Vec::new(),
                },
            }],
            serde_json::json!({"op": "fs_read", "root_handle": "workspace-root", "path": "README.md", "max_bytes": 32}),
            "capability denied by host grant",
        ),
        (
            "subpath prefix-boundary bypass (docs_evil vs docs) must fail closed",
            Some(test_binding(10, 1, 1, 1)),
            vec![CapabilitySpec::FsRead {
                root_handle: ws_root.clone(),
                subpath: Some(RelativeResourcePath::parse("docs").unwrap()),
                constraints: FsConstraints {
                    max_read_bytes: Some(64),
                    allow_list_dir: true,
                    allow_subdirectories: true,
                    allowed_extensions: Vec::new(),
                },
            }],
            serde_json::json!({"op": "fs_read", "root_handle": "workspace-root", "path": "docs_evil/secret.md", "max_bytes": 32}),
            "capability denied by host grant",
        ),
        (
            "subpath nested subdir when allow_subdirectories: false must fail closed",
            Some(test_binding(11, 1, 1, 1)),
            vec![CapabilitySpec::FsRead {
                root_handle: ws_root.clone(),
                subpath: Some(RelativeResourcePath::parse("docs").unwrap()),
                constraints: FsConstraints {
                    max_read_bytes: Some(64),
                    allow_list_dir: true,
                    allow_subdirectories: false,
                    allowed_extensions: Vec::new(),
                },
            }],
            serde_json::json!({"op": "fs_read", "root_handle": "workspace-root", "path": "docs/nested/deep.md", "max_bytes": 32}),
            "capability denied by host grant",
        ),
        (
            "disallowed file extension (.rs when only md/.txt allowed) must fail closed",
            Some(test_binding(12, 1, 1, 1)),
            vec![CapabilitySpec::FsRead {
                root_handle: ws_root.clone(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: Some(64),
                    allow_list_dir: false,
                    allow_subdirectories: true,
                    allowed_extensions: vec!["md".into(), ".txt".into()],
                },
            }],
            serde_json::json!({"op": "fs_read", "root_handle": "workspace-root", "path": "src/main.rs", "max_bytes": 32}),
            "capability denied by host grant",
        ),
        (
            "extensionless file (Makefile) with allowed_extensions must fail closed",
            Some(test_binding(13, 1, 1, 1)),
            vec![CapabilitySpec::FsRead {
                root_handle: ws_root.clone(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: Some(64),
                    allow_list_dir: false,
                    allow_subdirectories: true,
                    allowed_extensions: vec!["md".into()],
                },
            }],
            serde_json::json!({"op": "fs_read", "root_handle": "workspace-root", "path": "Makefile", "max_bytes": 32}),
            "capability denied by host grant",
        ),
        (
            "dotfile (.md) with allowed_extensions must fail closed",
            Some(test_binding(14, 1, 1, 1)),
            vec![CapabilitySpec::FsRead {
                root_handle: ws_root.clone(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: Some(64),
                    allow_list_dir: false,
                    allow_subdirectories: true,
                    allowed_extensions: vec!["md".into()],
                },
            }],
            serde_json::json!({"op": "fs_read", "root_handle": "workspace-root", "path": ".md", "max_bytes": 32}),
            "capability denied by host grant",
        ),
        (
            "trailing-dot filename (foo.) with allowed_extensions must fail closed",
            Some(test_binding(15, 1, 1, 1)),
            vec![CapabilitySpec::FsRead {
                root_handle: ws_root.clone(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: Some(64),
                    allow_list_dir: false,
                    allow_subdirectories: true,
                    allowed_extensions: vec!["md".into()],
                },
            }],
            serde_json::json!({"op": "fs_read", "root_handle": "workspace-root", "path": "foo.", "max_bytes": 32}),
            "capability denied by host grant",
        ),
    ];

    for (idx, (label, binding, caps, args, expected_reply)) in denied_cases.into_iter().enumerate()
    {
        *last_err.lock().unwrap() = None;
        // Windows drops a trailing dot, so `foo.` is no valid path there. Like `../a`, it is an
        // invalid argument and never becomes a request that a grant could deny.
        let is_invalid_path = cfg!(windows) && args["path"] == "foo.";
        let err = client
            .invoke_tool(ToolInvocation {
                logical_call_id: LogicalCallId::new(100 + idx as u64),
                tool_id: "direct_host_call".into(),
                arguments_json: args,
                session_id: SessionId::initial(),
                branch_id: BranchId::initial(),
                turn_id: TurnId::initial(),
                binding,
                granted_capabilities: caps,
            })
            .await
            .expect_err(&format!("case `{label}` MUST fail closed"));
        if is_invalid_path {
            assert!(
                matches!(err, SdkError::InvalidArgument(_)),
                "case `{label}` expected InvalidArgument, got {err:?}"
            );
        } else {
            assert!(
                matches!(err, SdkError::CapabilityDenied(_)),
                "case `{label}` expected CapabilityDenied, got {err:?}"
            );
        }
        assert_eq!(
            last_err.lock().unwrap().as_deref(),
            (!is_invalid_path).then_some(expected_reply),
            "case `{label}` unexpected HostReply::Error"
        );
        assert_eq!(
            proxy.total_calls(),
            0,
            "case `{label}` MUST NEVER reach HostCapProxy!"
        );
    }

    // Positive controls: matching subpath, non-nested file with allow_subdirectories: false,
    // exact max_bytes == limit, case-insensitive extension match, and subpath fs_list all succeed!
    let scoped_docs_cap = vec![CapabilitySpec::FsRead {
        root_handle: ws_root,
        subpath: Some(RelativeResourcePath::parse("docs").unwrap()),
        constraints: FsConstraints {
            max_read_bytes: Some(64),
            allow_list_dir: true,
            allow_subdirectories: false,
            allowed_extensions: vec![".MD".into()],
        },
    }];

    let read_ok = client
        .invoke_tool(ToolInvocation {
            logical_call_id: LogicalCallId::new(200),
            tool_id: "direct_host_call".into(),
            arguments_json: serde_json::json!({
                "op": "fs_read",
                "root_handle": "workspace-root",
                "path": "docs/guide.md",
                "max_bytes": 64,
            }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: Some(test_binding(200, 1, 1, 1)),
            granted_capabilities: scoped_docs_cap.clone(),
        })
        .await
        .expect("authorized docs/guide.md read must succeed");
    assert_eq!(
        read_ok.content_blocks,
        vec![ContentBlock::Text {
            text: "guide".into()
        }]
    );

    let list_ok = client
        .invoke_tool(ToolInvocation {
            logical_call_id: LogicalCallId::new(201),
            tool_id: "direct_host_call".into(),
            arguments_json: serde_json::json!({
                "op": "fs_list",
                "root_handle": "workspace-root",
                "path": "docs",
            }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: Some(test_binding(201, 1, 1, 1)),
            granted_capabilities: scoped_docs_cap,
        })
        .await
        .expect("authorized docs fs_list must succeed");
    assert_eq!(
        list_ok.content_blocks,
        vec![ContentBlock::Text {
            text: "entries=1".into()
        }]
    );
    assert_eq!(proxy.total_calls(), 2);

    client.shutdown();
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

#[tokio::test]
async fn test_7c_c1_orphan_or_unregistered_parent_host_call_fails_closed_before_host_cap_proxy() {
    let limits = WireLimits::default();
    let deadlines = WireDeadlines::default();
    let epoch = ConnectionEpoch::new(704);

    let (host_stream, peer_stream) = tokio::io::duplex(64 * 1024);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (mut peer_r, mut peer_w) = tokio::io::split(peer_stream);

    // Raw malicious plugin attempts a HostCall while serving `tool.list` (an Open stream with
    // NO entry in `RpcToolClient.active_invocations`!).
    let peer_limits = limits.clone();
    let peer_task = tokio::spawn(async move {
        let _ = perform_raw_peer_handshake(&mut peer_r, &mut peer_w, epoch.as_u64(), &peer_limits)
            .await;
        let (open_env, _) = read_frame(&mut peer_r, peer_limits.max_frame_bytes)
            .await
            .unwrap()
            .unwrap();
        let parent_id = open_env.request_id;

        let illicit_cb = Envelope {
            connection_epoch: epoch.as_u64(),
            request_id: 2,
            parent_request_id: parent_id,
            stream_id: 2,
            sequence: 0,
            body: Some(Body::HostCall(proto::HostCall {
                op_kind: WireHostOpKind::FsRead as i32,
                callback_depth: 1,
                payload: Some(host_call::Payload::FsRead(proto::HostFsReadRequest {
                    root_handle: "workspace-root".into(),
                    relative_path: "README.md".into(),
                    offset: 0,
                    max_bytes: 32,
                    lease_epoch: 1,
                    policy_epoch: 1,
                    capability_epoch: 1,
                })),
            })),
        };
        write_frame(&mut peer_w, &illicit_cb, peer_limits.max_frame_bytes)
            .await
            .expect("send illicit HostCall");

        let (reply_env, _) = read_frame(&mut peer_r, peer_limits.max_frame_bytes)
            .await
            .expect("read HostReply")
            .expect("HostReply frame");

        // Finish tool.list cleanly afterward.
        let fin = Envelope {
            connection_epoch: epoch.as_u64(),
            request_id: parent_id,
            parent_request_id: 0,
            stream_id: parent_id,
            sequence: 0,
            body: Some(Body::Finish(proto::Finish {
                payload: Some(finish::Payload::ToolList(proto::ToolListResponse {
                    tools: Vec::new(),
                })),
            })),
        };
        let _ = write_frame(&mut peer_w, &fin, peer_limits.max_frame_bytes).await;
        reply_env
    });

    let proxy = Arc::new(RecordingEpochHostCapProxy::new("workspace-root", 1, 1, 1));
    let client = RpcToolClient::connect(
        host_r,
        host_w,
        epoch,
        host_handshake(&limits),
        proxy.clone(),
        limits,
        deadlines,
    )
    .await
    .expect("connect");

    let tools = client.list_tools().await.expect("list_tools finishes");
    assert_eq!(tools, [] as [ToolDescriptor; 0]);

    let reply_env = tokio::time::timeout(Duration::from_secs(2), peer_task)
        .await
        .expect("peer finishes")
        .expect("peer ok");
    match reply_env.body {
        Some(Body::HostReply(proto::HostReply {
            result: Some(host_reply::Result::Error(err)),
        })) => {
            assert_eq!(err.code, WireFaultCode::CapabilityDenied as i32);
            assert_eq!(err.message, "unknown or completed parent invocation");
        }
        other => panic!("expected CapabilityDenied HostReply::Error, got {other:?}"),
    }
    assert_eq!(
        proxy.total_calls(),
        0,
        "HostCall for non-invocation parent MUST NEVER reach HostCapProxy!"
    );

    client.shutdown();
}

// ============================================================================
// TEST 8 (T1-M5): Cancellation-Safe `send_data` & Clean `InvocationHandle::drop`
// ============================================================================

#[tokio::test]
async fn test_8a_m5_cancelled_send_data_does_not_leak_pending_count_or_stall_finish() {
    let limits = WireLimits {
        max_frame_bytes: 8 * 1024,
        initial_stream_window_bytes: 64 * 1024,
        max_outstanding_bytes: 64 * 1024,
        data_queue_capacity: 1, // Single slot so frame #2 blocks on `data_tx.reserve()`!
        control_queue_capacity: 16,
        stream_rx_queue_capacity: 16,
        ..WireLimits::default()
    };
    let deadlines = WireDeadlines {
        handshake_deadline: Duration::from_secs(2),
        write_deadline: Duration::from_millis(500),
        invocation_deadline: Duration::from_secs(5),
        callback_deadline: Duration::from_secs(2),
        cancel_deadline: Duration::from_secs(2),
    };
    let epoch = ConnectionEpoch::new(801);

    // Small 256-byte duplex buffer: pausing reads on the host stalls the plugin writer
    // on frame #0 (512B), fills the 1-slot `data_tx` queue with frame #1, and forces
    // frame #2's `send_data` future to suspend while awaiting outbound queue capacity!
    let (host_stream, plugin_stream) = tokio::io::duplex(256);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel::<()>();

    let plugin_limits = limits.clone();
    let plugin_deadlines = deadlines.clone();
    let plugin_task = tokio::spawn(async move {
        let plugin = RpcEndpoint::accept_plugin(
            plugin_r,
            plugin_w,
            epoch,
            plugin_handshake(&plugin_limits),
            plugin_limits,
            plugin_deadlines,
        )
        .await
        .expect("plugin accept");

        let mut inv_rx = plugin.take_incoming_invocations().unwrap();
        let inv = inv_rx.recv().await.expect("inbound Open");

        // Wait until host confirms stream is open; then fill writer + 1-slot `data_tx`.
        let _ = ready_rx.await;

        // Frame 0: picked up by writer and stalls in the 256-byte duplex pipe!
        inv.send_data(proto::Data {
            payload: Some(data::Payload::Chunk(vec![0x11; 512])),
        })
        .await
        .expect("frame 0 enqueued");

        // Give writer a brief moment to pull frame 0 out of `data_rx`.
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Frame 1: occupies the single capacity-1 slot in `data_tx`!
        inv.send_data(proto::Data {
            payload: Some(data::Payload::Chunk(vec![0x22; 512])),
        })
        .await
        .expect("frame 1 fills data_tx");

        // Frame 2: MUST suspend in `data_tx.reserve()` and then get DROPPED/cancelled by `select!`!
        let was_cancelled = tokio::select! {
            res = inv.send_data(proto::Data {
                payload: Some(data::Payload::Chunk(vec![0x33; 512])),
            }) => {
                panic!("frame 2 should have blocked on full data_tx, instead got {res:?}");
            }
            () = tokio::time::sleep(Duration::from_millis(35)) => true,
        };
        assert!(was_cancelled);

        // Tell host to resume reading now that frame 2's `send_data` future was dropped!
        let _ = resume_tx.send(());

        // Subsequent send_data MUST carry contiguous seq=2 (no gap!) and succeed.
        inv.send_data(proto::Data {
            payload: Some(data::Payload::Chunk(vec![0x44; 64])),
        })
        .await
        .expect("post-cancel frame 3 must succeed");

        // `finish()` MUST NOT stall waiting on a leaked `pending_data_in_queue`!
        let fin_start = Instant::now();
        inv.finish(proto::Finish {
            payload: Some(finish::Payload::RawPayload(b"clean-finish".to_vec())),
        })
        .await
        .expect("finish() MUST NOT stall after cancelled send_data");
        assert!(
            fin_start.elapsed() < Duration::from_millis(400),
            "finish() stalled: {:?}",
            fin_start.elapsed()
        );
        plugin
    });

    // Raw host peer holds off reading from `host_r` until the plugin cancels frame #2,
    // creating deterministic backpressure on the plugin's `data_tx` channel.
    let mut raw_host_r = host_r;
    let mut raw_host_w = host_w;

    let host_hello = Envelope {
        connection_epoch: epoch.as_u64(),
        request_id: 0,
        parent_request_id: 0,
        stream_id: 0,
        sequence: 0,
        body: Some(Body::Hello(proto::Hello {
            info: Some(host_handshake(&limits)),
        })),
    };
    let (w_res, r_res) = tokio::join!(
        write_frame(&mut raw_host_w, &host_hello, limits.max_frame_bytes),
        read_frame(&mut raw_host_r, limits.max_frame_bytes),
    );
    w_res.expect("host hello write");
    r_res.expect("host hello read").expect("plugin hello");

    let open_env = Envelope {
        connection_epoch: epoch.as_u64(),
        request_id: 1,
        parent_request_id: 0,
        stream_id: 1,
        sequence: 0,
        body: Some(Body::Open(open_tool_list(
            limits.initial_stream_window_bytes,
        ))),
    };
    write_frame(&mut raw_host_w, &open_env, limits.max_frame_bytes)
        .await
        .expect("write Open");
    let _ = ready_tx.send(());

    // Deliberately do NOT read from `raw_host_r` until plugin has cancelled frame #2!
    resume_rx.await.expect("plugin finished cancelling frame 2");

    // Now drain all frames and verify exact contiguous sequences 0, 1, 2 (Data) and 3 (Finish)!
    let mut observed_data_bytes = Vec::new();
    let mut observed_seqs = Vec::new();
    let mut finish_seq = None;
    let mut finish_payload = None;

    while let Some((env, _)) = tokio::time::timeout(
        Duration::from_secs(2),
        read_frame(&mut raw_host_r, limits.max_frame_bytes),
    )
    .await
    .expect("read frame promptly")
    .expect("valid frame")
    {
        match env.body {
            Some(Body::Data(proto::Data {
                payload: Some(data::Payload::Chunk(bytes)),
            })) => {
                observed_seqs.push(env.sequence);
                observed_data_bytes.push((bytes[0], bytes.len()));
            }
            Some(Body::Finish(proto::Finish {
                payload: Some(finish::Payload::RawPayload(bytes)),
            })) => {
                finish_seq = Some(env.sequence);
                finish_payload = Some(bytes);
                break;
            }
            other => panic!("unexpected frame after cancelled send_data: {other:?}"),
        }
    }

    assert_eq!(
        observed_seqs,
        vec![0, 1, 2],
        "sequence numbers must be strictly contiguous"
    );
    assert_eq!(
        observed_data_bytes,
        vec![(0x11, 512), (0x22, 512), (0x44, 64)],
        "cancelled frame 0x33 must never be transmitted"
    );
    assert_eq!(
        finish_seq,
        Some(3),
        "Finish sequence must immediately follow last Data"
    );
    assert_eq!(finish_payload, Some(b"clean-finish".to_vec()));

    let plugin = tokio::time::timeout(Duration::from_secs(2), plugin_task)
        .await
        .expect("plugin task completed")
        .expect("plugin task ok");
    assert!(!plugin.is_closed(), "plugin endpoint must remain healthy");
    plugin.shutdown();
}

#[tokio::test]
async fn test_8b_m5_dropping_unfinished_invocation_handle_keeps_sibling_stream_healthy() {
    // Part A: Raw RpcEndpoint — Stream 1 is dropped unfinished while peer completely ignores Cancel
    // for Stream 1; Stream 1's 150ms invocation_deadline watchdog MUST NOT fire or tear down
    // healthy sibling Stream 2 (which completes after 300ms)!
    {
        let limits = WireLimits::default();
        let deadlines = WireDeadlines {
            handshake_deadline: Duration::from_secs(2),
            write_deadline: Duration::from_secs(2),
            invocation_deadline: Duration::from_millis(150),
            callback_deadline: Duration::from_secs(2),
            cancel_deadline: Duration::from_secs(2),
        };
        let epoch = ConnectionEpoch::new(802);

        let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
        let (host_r, host_w) = tokio::io::split(host_stream);
        let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);

        let plugin_limits = limits.clone();
        let plugin_deadlines = WireDeadlines {
            invocation_deadline: Duration::from_secs(5),
            ..deadlines.clone()
        };
        let plugin_task = tokio::spawn(async move {
            let plugin = RpcEndpoint::accept_plugin(
                plugin_r,
                plugin_w,
                epoch,
                plugin_handshake(&plugin_limits),
                plugin_limits,
                plugin_deadlines,
            )
            .await
            .expect("plugin accept");
            let mut inv_rx = plugin.take_incoming_invocations().unwrap();

            // Stream 1: hang silently (even after receiving Cancel) until test ends.
            let inv1 = inv_rx.recv().await.expect("inv1");
            let inv1_cancelled_task = tokio::spawn(async move {
                inv1.cancelled().await;
                // Deliberately ignore Cancel and never send Finish/Fault; keep inv1 alive!
                tokio::time::sleep(Duration::from_secs(5)).await;
                drop(inv1);
            });

            // Stream 2 (opened before drop) finishes cleanly, AND Stream 3 (opened AFTER
            // Stream 1's 150ms watchdog window elapsed) finishes cleanly too!
            let inv2 = inv_rx.recv().await.expect("inv2");
            let inv2_task = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(80)).await;
                inv2.finish(proto::Finish {
                    payload: Some(finish::Payload::RawPayload(b"sibling-2-ok".to_vec())),
                })
                .await
                .expect("inv2 finish");
            });

            let inv3 = inv_rx.recv().await.expect("inv3");
            inv3.finish(proto::Finish {
                payload: Some(finish::Payload::RawPayload(b"sibling-3-ok".to_vec())),
            })
            .await
            .expect("inv3 finish");

            let _ = inv2_task.await;
            inv1_cancelled_task.abort();
            plugin
        });

        let endpoint = RpcEndpoint::connect_host(
            host_r,
            host_w,
            epoch,
            host_handshake(&limits),
            limits.clone(),
            deadlines,
        )
        .await
        .expect("host connect");

        let h1 = endpoint
            .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
            .expect("open h1");
        let h2 = endpoint
            .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
            .expect("open h2");

        // Drop unfinished h1 BEFORE completion!
        drop(h1);

        // Sibling h2 completes cleanly!
        let fin2 = h2
            .wait_finish()
            .await
            .expect("sibling stream 2 MUST complete cleanly after dropping h1");
        assert_eq!(
            fin2.payload,
            Some(finish::Payload::RawPayload(b"sibling-2-ok".to_vec()))
        );

        // Sleep past h1's original 150ms invocation_deadline to prove its watchdog was disarmed!
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !endpoint.is_closed(),
            "connection MUST stay open after h1's original invocation_deadline elapsed"
        );

        // Open a 3rd invocation on the SAME multiplexed connection and verify it succeeds!
        let h3 = endpoint
            .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
            .expect("open h3 after h1 watchdog window");
        let fin3 = h3.wait_finish().await.expect("h3 must succeed");
        assert_eq!(
            fin3.payload,
            Some(finish::Payload::RawPayload(b"sibling-3-ok".to_vec()))
        );

        endpoint.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(2), plugin_task).await;
    }

    // Part B: Full RpcToolClient + RpcToolServer — Stream 1 actively emits Data + HostCall +
    // CancelAck + non-fatal Fault while dropped unfinished; sibling Stream 2 and a follow-up
    // Stream 3 on the SAME multiplexed RpcToolClient remain completely healthy!
    {
        struct SlowStreamingTool;
        #[async_trait]
        impl Tool for SlowStreamingTool {
            fn descriptor(&self) -> ToolDescriptor {
                ToolDescriptor {
                    tool_id: "slow_stream".into(),
                    description: "Emits progress and waits".into(),
                    input_schema_json: serde_json::json!({"type": "object"}),
                    scheduling_class: SchedulingClass::Read,
                    conflict_footprint: None,
                    approval_severity: ApprovalSeverity::Low,
                    speculation_class: SpeculationClass::None,
                    mount_mode: MountMode::TopLevel,
                    required_capabilities: Vec::new(),
                }
            }

            async fn execute(
                &self,
                invocation: ToolInvocation,
                ctx: ToolExecutionContext,
            ) -> Result<ToolOutput, SdkError> {
                let label = invocation.arguments_json["label"]
                    .as_str()
                    .unwrap_or("x")
                    .to_owned();
                let wait_ms = invocation.arguments_json["wait_ms"].as_u64().unwrap_or(50);
                for i in 0..3u64 {
                    let _ = ctx
                        .progress
                        .emit_with_chunk(
                            format!("{label}-p{i}"),
                            Some(i + 1),
                            Some(3),
                            vec![0xAA; 64],
                        )
                        .await;
                    tokio::time::sleep(Duration::from_millis(wait_ms / 3)).await;
                }
                Ok(ToolOutput::text(format!("done:{label}")))
            }
        }

        let limits = WireLimits::default();
        let deadlines = WireDeadlines {
            invocation_deadline: Duration::from_millis(400),
            ..WireDeadlines::default()
        };
        let epoch = ConnectionEpoch::new(803);

        let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
        let (host_r, host_w) = tokio::io::split(host_stream);
        let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);

        let server = RpcToolServer::new(plugin_handshake(&limits))
            .with_tool(Arc::new(SlowStreamingTool))
            .with_limits(limits.clone())
            .with_deadlines(deadlines.clone());
        let server_task =
            tokio::spawn(async move { server.serve(plugin_r, plugin_w, epoch).await });

        let proxy = Arc::new(RecordingEpochHostCapProxy::new("workspace-root", 1, 1, 1));
        let client = RpcToolClient::connect(
            host_r,
            host_w,
            epoch,
            host_handshake(&limits),
            proxy,
            limits,
            deadlines,
        )
        .await
        .expect("connect");

        let make_inv = |id: u64, label: &str, wait_ms: u64| ToolInvocation {
            logical_call_id: LogicalCallId::new(id),
            tool_id: "slow_stream".into(),
            arguments_json: serde_json::json!({"label": label, "wait_ms": wait_ms}),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: Some(test_binding(id, 1, 1, 1)),
            granted_capabilities: Vec::new(),
        };

        let mut s1 = client
            .invoke_tool_streaming(make_inv(1, "dropped", 300))
            .await
            .expect("open s1");
        let s2 = client
            .invoke_tool_streaming(make_inv(2, "sibling", 150))
            .await
            .expect("open s2");

        // Receive 1 progress event from s1, then drop unfinished s1 mid-stream!
        match s1.next_event().await {
            Some(ToolStreamEvent::Progress { .. }) => {}
            other => panic!("expected first progress from s1, got {other:?}"),
        }
        drop(s1);

        // Sibling s2 MUST complete cleanly even as s1 emits CancelAck + Fault + in-flight Data!
        let out2 = s2
            .wait_output()
            .await
            .expect("sibling stream s2 MUST stay healthy after s1 drop");
        assert_eq!(
            out2.content_blocks,
            vec![ContentBlock::Text {
                text: "done:sibling".into()
            }]
        );

        // Follow-up invocation s3 on the same client MUST also succeed cleanly,
        // and unread outstanding bytes must drain back to 0!
        let out3 = client
            .invoke_tool(make_inv(3, "followup", 30))
            .await
            .expect("follow-up s3 must succeed");
        assert_eq!(
            out3.content_blocks,
            vec![ContentBlock::Text {
                text: "done:followup".into()
            }]
        );
        assert!(!client.endpoint().is_closed());
        assert_eq!(client.endpoint().outstanding_bytes(), 0);

        client.shutdown();
        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    // Part C: In-flight HostCall arriving for a dropped unfinished ToolInvocationStream
    // MUST fail closed (0 HostCapProxy calls!) AND keep the sibling stream completely healthy!
    {
        let limits = WireLimits::default();
        let deadlines = WireDeadlines::default();
        let epoch = ConnectionEpoch::new(804);

        let (host_stream, peer_stream) = tokio::io::duplex(64 * 1024);
        let (host_r, host_w) = tokio::io::split(host_stream);
        let (mut peer_r, mut peer_w) = tokio::io::split(peer_stream);

        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel::<()>();
        let peer_limits = limits.clone();
        let peer_task = tokio::spawn(async move {
            let _ =
                perform_raw_peer_handshake(&mut peer_r, &mut peer_w, epoch.as_u64(), &peer_limits)
                    .await;

            // Read Open #1 and Open #2.
            let (open1, _) = read_frame(&mut peer_r, peer_limits.max_frame_bytes)
                .await
                .unwrap()
                .unwrap();
            let (open2, _) = read_frame(&mut peer_r, peer_limits.max_frame_bytes)
                .await
                .unwrap()
                .unwrap();

            // Wait until host drops stream #1's handle, then send an in-flight HostCall for #1!
            let _ = dropped_rx.await;

            // Drain Cancel for stream #1 first (sent by InvocationHandle::drop).
            let (cancel_env, _) = read_frame(&mut peer_r, peer_limits.max_frame_bytes)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(cancel_env.request_id, open1.request_id);
            assert!(matches!(cancel_env.body, Some(Body::Cancel(_))));

            // Simulate an in-flight HostCall from stream #1 crossing Cancel on the wire!
            let inflight_cb = Envelope {
                connection_epoch: epoch.as_u64(),
                request_id: 2,
                parent_request_id: open1.request_id,
                stream_id: 2,
                sequence: 0,
                body: Some(Body::HostCall(proto::HostCall {
                    op_kind: WireHostOpKind::FsRead as i32,
                    callback_depth: 1,
                    payload: Some(host_call::Payload::FsRead(proto::HostFsReadRequest {
                        root_handle: "workspace-root".into(),
                        relative_path: "README.md".into(),
                        offset: 0,
                        max_bytes: 32,
                        lease_epoch: 1,
                        policy_epoch: 1,
                        capability_epoch: 1,
                    })),
                })),
            };
            write_frame(&mut peer_w, &inflight_cb, peer_limits.max_frame_bytes)
                .await
                .unwrap();

            let (reply_env, _) = read_frame(&mut peer_r, peer_limits.max_frame_bytes)
                .await
                .unwrap()
                .unwrap();

            // Complete sibling stream #2 cleanly with ToolResult!
            let fin2 = Envelope {
                connection_epoch: epoch.as_u64(),
                request_id: open2.request_id,
                parent_request_id: 0,
                stream_id: open2.request_id,
                sequence: 0,
                body: Some(Body::Finish(proto::Finish {
                    payload: Some(finish::Payload::ToolResult(proto::ToolResult {
                        logical_call_id: 2,
                        is_error: false,
                        content_blocks_json: serde_json::to_string(&vec![ContentBlock::Text {
                            text: "sibling-survived-inflight-hostcall".into(),
                        }])
                        .unwrap(),
                        details_json: "null".into(),
                        artifacts_json: "[]".into(),
                    })),
                })),
            };
            write_frame(&mut peer_w, &fin2, peer_limits.max_frame_bytes)
                .await
                .unwrap();
            (reply_env, peer_r, peer_w)
        });

        let proxy = Arc::new(RecordingEpochHostCapProxy::new("workspace-root", 1, 1, 1));
        let client = RpcToolClient::connect(
            host_r,
            host_w,
            epoch,
            host_handshake(&limits),
            proxy.clone(),
            limits,
            deadlines,
        )
        .await
        .expect("connect");

        let grant = vec![CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new("workspace-root").unwrap(),
            subpath: None,
            constraints: FsConstraints {
                max_read_bytes: Some(64),
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: Vec::new(),
            },
        }];
        let s1 = client
            .invoke_tool_streaming(ToolInvocation {
                logical_call_id: LogicalCallId::new(1),
                tool_id: "direct_host_call".into(),
                arguments_json: serde_json::json!({}),
                session_id: SessionId::initial(),
                branch_id: BranchId::initial(),
                turn_id: TurnId::initial(),
                binding: Some(test_binding(1, 1, 1, 1)),
                granted_capabilities: grant.clone(),
            })
            .await
            .expect("open s1");
        let s2 = client
            .invoke_tool_streaming(ToolInvocation {
                logical_call_id: LogicalCallId::new(2),
                tool_id: "direct_host_call".into(),
                arguments_json: serde_json::json!({}),
                session_id: SessionId::initial(),
                branch_id: BranchId::initial(),
                turn_id: TurnId::initial(),
                binding: Some(test_binding(2, 1, 1, 1)),
                granted_capabilities: grant,
            })
            .await
            .expect("open s2");

        // Drop unfinished s1 BEFORE completion, then notify peer to emit in-flight HostCall!
        drop(s1);
        let _ = dropped_tx.send(());

        let out2 = s2
            .wait_output()
            .await
            .expect("sibling stream s2 MUST survive dropped s1's in-flight HostCall");
        assert_eq!(
            out2.content_blocks,
            vec![ContentBlock::Text {
                text: "sibling-survived-inflight-hostcall".into()
            }]
        );

        let (reply_env, _peer_r, _peer_w) = tokio::time::timeout(Duration::from_secs(2), peer_task)
            .await
            .expect("peer finishes")
            .expect("peer ok");
        match reply_env.body {
            Some(Body::HostReply(proto::HostReply {
                result: Some(host_reply::Result::Error(err)),
            })) => {
                assert_eq!(err.code, WireFaultCode::CapabilityDenied as i32);
            }
            other => {
                panic!("expected CapabilityDenied HostReply for dropped stream, got {other:?}")
            }
        }
        assert_eq!(
            proxy.total_calls(),
            0,
            "HostCall for dropped stream MUST NEVER reach HostCapProxy!"
        );
        assert!(
            !client.endpoint().is_closed(),
            "connection must stay open after dropped stream's in-flight HostCall, close_reason={:?}",
            client.endpoint().close_reason()
        );

        client.shutdown();
    }
}

// ============================================================================
// TEST 9 (Astra 6.3 Remediations: H7, M7, H18, M19, M20, M21)
// ============================================================================

#[test]
fn test_9a_h7_m7_engine_event_reasoning_delta_and_turn_failed_roundtrip() {
    let reasoning = EngineEvent::AssistantReasoningDelta {
        session_id: SessionId::new(7),
        run_id: RunId::new(2),
        turn_id: TurnId::new(5),
        delta: "analyzing dependency graph".to_owned(),
    };
    let reasoning_json =
        serde_json::to_value(&reasoning).expect("serialize AssistantReasoningDelta");
    assert_eq!(reasoning_json["event"], "assistant_reasoning_delta");
    assert_eq!(reasoning_json["session_id"], 7);
    assert_eq!(reasoning_json["run_id"], 2);
    assert_eq!(reasoning_json["turn_id"], 5);
    assert_eq!(reasoning_json["delta"], "analyzing dependency graph");
    let decoded_reasoning: EngineEvent =
        serde_json::from_value(reasoning_json).expect("deserialize AssistantReasoningDelta");
    assert_eq!(decoded_reasoning, reasoning);

    let failed = EngineEvent::TurnFailed {
        session_id: SessionId::new(7),
        run_id: RunId::new(2),
        turn_id: TurnId::new(5),
        code: "PROVIDER_ERROR".to_owned(),
        message: "upstream 503".to_owned(),
    };
    let failed_json = serde_json::to_value(&failed).expect("serialize TurnFailed");
    assert_eq!(failed_json["event"], "turn_failed");
    assert_eq!(failed_json["session_id"], 7);
    assert_eq!(failed_json["run_id"], 2);
    assert_eq!(failed_json["turn_id"], 5);
    assert_eq!(failed_json["code"], "PROVIDER_ERROR");
    assert_eq!(failed_json["message"], "upstream 503");
    let decoded_failed: EngineEvent =
        serde_json::from_value(failed_json).expect("deserialize TurnFailed");
    assert_eq!(decoded_failed, failed);
}

#[tokio::test]
async fn test_9b_h18_cancel_signal_never_and_dropped_sender_stay_pending() {
    // 1. `CancelSignal::never()` MUST report `false` and NEVER complete `cancelled().await`.
    let mut never = CancelSignal::never();
    let mut never_clone = never.clone();
    assert!(!never.is_cancelled());
    assert!(!never_clone.is_cancelled());
    assert!(
        tokio::time::timeout(Duration::from_millis(80), never.cancelled())
            .await
            .is_err(),
        "CancelSignal::never().cancelled() MUST stay pending forever"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(80), never_clone.cancelled())
            .await
            .is_err(),
        "cloned CancelSignal::never().cancelled() MUST stay pending forever"
    );

    // 2. Dropping a `CancelSignal::channel()` sender while `false` MUST NOT spuriously cancel.
    let (tx_drop, mut sig_drop) = CancelSignal::channel();
    drop(tx_drop);
    assert!(!sig_drop.is_cancelled());
    assert!(
        tokio::time::timeout(Duration::from_millis(80), sig_drop.cancelled())
            .await
            .is_err(),
        "dropped sender without setting true MUST NOT spuriously resolve cancelled()"
    );

    // 3. Setting `true` resolves all cloned receivers promptly, even if sender drops right after.
    let (tx_live, mut sig_a) = CancelSignal::channel();
    let mut sig_b = sig_a.clone();
    tx_live.send_replace(false);
    assert!(
        tokio::time::timeout(Duration::from_millis(40), sig_a.cancelled())
            .await
            .is_err(),
        "sending false MUST NOT resolve cancelled()"
    );
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        tx_live.send_replace(true);
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(sig_a.cancelled(), sig_b.cancelled());
    })
    .await
    .expect("both receivers must resolve promptly when true is sent");
    assert!(sig_a.is_cancelled());
    assert!(sig_b.is_cancelled());

    // 4. Already-cancelled channel whose sender was dropped still resolves immediately.
    let (tx_pre, mut sig_pre) = CancelSignal::channel();
    tx_pre.send_replace(true);
    drop(tx_pre);
    assert!(sig_pre.is_cancelled());
    tokio::time::timeout(Duration::from_millis(50), sig_pre.cancelled())
        .await
        .expect("already-cancelled signal must resolve immediately");
}

struct ErrorModeTool;

#[async_trait]
impl Tool for ErrorModeTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "error_mode_tool".into(),
            description: "Returns requested SdkError classification or blocks for cancel".into(),
            input_schema_json: serde_json::json!({"type": "object"}),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: Vec::new(),
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        mut ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        match invocation.arguments_json["mode"].as_str().unwrap_or("") {
            "cancelled" => Err(SdkError::Cancelled("cooperative tool abort".into())),
            "timed_out" => Err(SdkError::TimedOut("wasm wall-clock limit".into())),
            "wait_cancel" => {
                ctx.progress.emit("running", None, None).await?;
                ctx.cancel.cancelled().await;
                Err(SdkError::Cancelled("host cancelled mid-flight".into()))
            }
            _ => Ok(ToolOutput::text("ok")),
        }
    }
}

#[tokio::test]
async fn test_9c_m19_m20_sdk_error_cancelled_and_timed_out_rpc_roundtrip() {
    // 1. Direct mapping invariants for `SdkError::Cancelled` (M20) & `SdkError::TimedOut` (M19).
    let cancel_err = SdkError::Cancelled("user requested stop".into());
    assert_eq!(cancel_err.to_wire_fault_code(), WireFaultCode::Cancelled);
    assert_eq!(
        SdkError::from_wire_fault(WireFaultCode::Cancelled, "user requested stop".into()),
        SdkError::Cancelled("user requested stop".into())
    );

    let timeout_err = SdkError::TimedOut("wasm epoch deadline exceeded".into());
    assert_eq!(
        timeout_err.to_wire_fault_code(),
        WireFaultCode::DeadlineExceeded
    );
    assert_eq!(
        SdkError::from_wire_fault(
            WireFaultCode::DeadlineExceeded,
            "wasm epoch deadline exceeded".into()
        ),
        SdkError::TimedOut("wasm epoch deadline exceeded".into())
    );

    // 2. Wire framing roundtrip of `WireFaultCode::Cancelled` (wire number 15).
    let cancel_fault = Envelope {
        connection_epoch: 11,
        request_id: 1,
        parent_request_id: 0,
        stream_id: 1,
        sequence: 0,
        body: Some(Body::Fault(proto::Fault {
            code: WireFaultCode::Cancelled as i32,
            message: "cancelled cleanly".into(),
            fatal: false,
        })),
    };
    let mut framed = Vec::new();
    write_frame(&mut framed, &cancel_fault, 4096)
        .await
        .expect("encode Cancelled fault");
    let mut cursor = Cursor::new(framed);
    let (decoded, _) = read_frame(&mut cursor, 4096)
        .await
        .expect("decode Cancelled fault")
        .expect("non-EOF");
    assert_eq!(decoded, cancel_fault);

    // 3. Full RPC roundtrip over `RpcToolServer` <-> `RpcToolClient`:
    //    - Tool returning `SdkError::Cancelled` decodes as `SdkError::Cancelled` on host.
    //    - Tool returning `SdkError::TimedOut` decodes as `SdkError::TimedOut` on host.
    //    - Host-initiated mid-flight cancellation decodes terminal as `SdkError::Cancelled`.
    let limits = WireLimits::default();
    let deadlines = WireDeadlines::default();
    let epoch = ConnectionEpoch::new(903);

    let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);

    let server = RpcToolServer::new(plugin_handshake(&limits))
        .with_tool(Arc::new(ErrorModeTool))
        .with_limits(limits.clone())
        .with_deadlines(deadlines.clone());
    let server_task = tokio::spawn(async move { server.serve(plugin_r, plugin_w, epoch).await });

    let proxy = Arc::new(InMemoryHostCapProxy::new("workspace-root", 1));
    let client = RpcToolClient::connect(
        host_r,
        host_w,
        epoch,
        host_handshake(&limits),
        proxy,
        limits,
        deadlines,
    )
    .await
    .expect("connect");

    // 3a. Direct `SdkError::Cancelled` returned by plugin tool preserves `SdkError::Cancelled`.
    let err_cancel = client
        .invoke_tool(ToolInvocation {
            logical_call_id: LogicalCallId::new(1),
            tool_id: "error_mode_tool".into(),
            arguments_json: serde_json::json!({ "mode": "cancelled" }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: None,
            granted_capabilities: Vec::new(),
        })
        .await
        .expect_err("must return Cancelled error");
    match err_cancel {
        SdkError::Cancelled(msg) => {
            assert!(
                msg.contains("cooperative tool abort"),
                "unexpected message: {msg}"
            );
        }
        other => panic!("expected SdkError::Cancelled across RPC, got {other:?}"),
    }

    // 3b. Direct `SdkError::TimedOut` returned by plugin tool preserves `SdkError::TimedOut`.
    let err_timeout = client
        .invoke_tool(ToolInvocation {
            logical_call_id: LogicalCallId::new(2),
            tool_id: "error_mode_tool".into(),
            arguments_json: serde_json::json!({ "mode": "timed_out" }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: None,
            granted_capabilities: Vec::new(),
        })
        .await
        .expect_err("must return TimedOut error");
    match err_timeout {
        SdkError::TimedOut(msg) => {
            assert!(
                msg.contains("wasm wall-clock limit"),
                "unexpected message: {msg}"
            );
        }
        other => panic!("expected SdkError::TimedOut across RPC, got {other:?}"),
    }

    // 3c. Host-initiated mid-flight cancel terminates stream with `SdkError::Cancelled`.
    let mut stream = client
        .invoke_tool_streaming(ToolInvocation {
            logical_call_id: LogicalCallId::new(3),
            tool_id: "error_mode_tool".into(),
            arguments_json: serde_json::json!({ "mode": "wait_cancel" }),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: None,
            granted_capabilities: Vec::new(),
        })
        .await
        .expect("start streaming");
    match stream.next_event().await {
        Some(ToolStreamEvent::Progress { .. }) => {}
        other => panic!("expected progress before cancel, got {other:?}"),
    }
    let cancel_outcome = stream
        .cancel("stop now")
        .await
        .expect("cancel must succeed");
    assert!(matches!(
        cancel_outcome,
        oms_wire::CancelOutcome::Acknowledged { .. }
    ));
    let terminal_err = stream
        .wait_output()
        .await
        .expect_err("cancelled invocation must terminate with SdkError::Cancelled");
    assert!(
        matches!(terminal_err, SdkError::Cancelled(_)),
        "expected SdkError::Cancelled after host cancel, got {terminal_err:?}"
    );

    client.shutdown();
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

#[tokio::test]
async fn test_9d_m21_concurrent_cancel_handles_all_receive_actual_cancel_ack() {
    // Part A: Multiple concurrent callers on cloned `InvocationCancelHandle`s MUST NOT
    // overwrite each other's oneshot or spuriously return `StreamAlreadyTerminated`;
    // only ONE `Cancel` frame is sent, and EVERY waiter receives the real `CancelAck`!
    {
        let limits = WireLimits::default();
        let deadlines = WireDeadlines {
            cancel_deadline: Duration::from_secs(2),
            ..WireDeadlines::default()
        };
        let epoch = ConnectionEpoch::new(904);

        let (host_stream, peer_stream) = tokio::io::duplex(64 * 1024);
        let (host_r, host_w) = tokio::io::split(host_stream);
        let (mut peer_r, mut peer_w) = tokio::io::split(peer_stream);

        let (release_ack_tx, release_ack_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_fault_tx, release_fault_rx) = tokio::sync::oneshot::channel::<()>();
        let peer_limits = limits.clone();
        let peer_task = tokio::spawn(async move {
            let _ =
                perform_raw_peer_handshake(&mut peer_r, &mut peer_w, epoch.as_u64(), &peer_limits)
                    .await;

            // Read Open
            let (open_env, _) = read_frame(&mut peer_r, peer_limits.max_frame_bytes)
                .await
                .unwrap()
                .unwrap();

            // Read first Cancel
            let (cancel_env, _) = read_frame(&mut peer_r, peer_limits.max_frame_bytes)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(cancel_env.request_id, open_env.request_id);
            assert!(matches!(cancel_env.body, Some(Body::Cancel(_))));

            // Wait until all concurrent callers are registered, also verifying NO duplicate
            // Cancel frame arrives while they wait.
            let _ = release_ack_rx.await;
            let dup = tokio::time::timeout(
                Duration::from_millis(60),
                read_frame(&mut peer_r, peer_limits.max_frame_bytes),
            )
            .await;
            assert!(
                dup.is_err(),
                "cloned cancel handles MUST NOT emit duplicate Cancel frames, saw {dup:?}"
            );

            // Emit single CancelAck with authoritative PreDispatchRejected proof.
            let ack = Envelope {
                connection_epoch: epoch.as_u64(),
                request_id: open_env.request_id,
                parent_request_id: 0,
                stream_id: open_env.request_id,
                sequence: 0,
                body: Some(Body::CancelAck(proto::CancelAck {
                    non_execution_proof: WireNonExecutionProof::PreDispatchRejected as i32,
                    detail: "stopped prior to dispatch".into(),
                })),
            };
            write_frame(&mut peer_w, &ack, peer_limits.max_frame_bytes)
                .await
                .unwrap();

            // Wait for test to verify late idempotent `cancel()` while stream is still open,
            // then emit stream-scoped Cancelled Fault.
            let _ = release_fault_rx.await;
            let dup_after_ack = tokio::time::timeout(
                Duration::from_millis(40),
                read_frame(&mut peer_r, peer_limits.max_frame_bytes),
            )
            .await;
            assert!(
                dup_after_ack.is_err(),
                "post-ack idempotent cancel MUST NOT emit another Cancel frame"
            );

            let fault = Envelope {
                connection_epoch: epoch.as_u64(),
                request_id: open_env.request_id,
                parent_request_id: 0,
                stream_id: open_env.request_id,
                sequence: 0,
                body: Some(Body::Fault(proto::Fault {
                    code: WireFaultCode::Cancelled as i32,
                    message: "cancelled cleanly".into(),
                    fatal: false,
                })),
            };
            write_frame(&mut peer_w, &fault, peer_limits.max_frame_bytes)
                .await
                .unwrap();
            (peer_r, peer_w)
        });

        let endpoint = RpcEndpoint::connect_host(
            host_r,
            host_w,
            epoch,
            host_handshake(&limits),
            limits.clone(),
            deadlines,
        )
        .await
        .expect("host connect");

        let handle = endpoint
            .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
            .expect("open invocation");

        let c1 = handle.cancel_handle();
        let c2 = c1.clone();
        let c3 = c1.clone();
        let c4 = c1.clone();

        let t1 = tokio::spawn(async move { c1.cancel("caller-1").await });
        let t2 = tokio::spawn(async move { c2.cancel("caller-2").await });
        let t3 = tokio::spawn(async move { c3.cancel("caller-3").await });

        // Give all 3 tasks time to enter `cancel()` concurrently before peer emits CancelAck!
        tokio::time::sleep(Duration::from_millis(40)).await;
        let _ = release_ack_tx.send(());

        let (r1, r2, r3) = tokio::time::timeout(Duration::from_secs(2), async {
            (t1.await.unwrap(), t2.await.unwrap(), t3.await.unwrap())
        })
        .await
        .expect("all 3 concurrent cancel waiters must resolve promptly");

        let expected = oms_wire::CancelOutcome::Acknowledged {
            non_execution_proof: WireNonExecutionProof::PreDispatchRejected,
            detail: "stopped prior to dispatch".into(),
        };
        assert_eq!(r1.expect("caller 1 ok"), expected);
        assert_eq!(r2.expect("caller 2 ok"), expected);
        assert_eq!(r3.expect("caller 3 ok"), expected);

        // Even a 4th caller arriving AFTER CancelAck but BEFORE terminal Fault observes
        // the cached Acknowledged outcome immediately without blocking or re-sending Cancel.
        let r4 = tokio::time::timeout(Duration::from_millis(100), c4.cancel("caller-4"))
            .await
            .expect("late idempotent cancel must resolve immediately")
            .expect("caller 4 ok");
        assert_eq!(r4, expected);

        let _ = release_fault_tx.send(());
        let term = handle
            .wait_finish()
            .await
            .expect_err("stream ends with Cancelled fault");
        assert!(matches!(
            term,
            WireError::RemoteFault {
                code: WireFaultCode::Cancelled,
                ..
            }
        ));

        let _ = tokio::time::timeout(Duration::from_secs(2), peer_task)
            .await
            .expect("peer task ok")
            .expect("peer join ok");
        endpoint.shutdown();
    }

    // Part B: Two concurrent cancel waiters when peer completely ignores Cancel BOTH receive
    // `Err(WireError::CancelDeadlineExceeded)` rather than one getting `StreamAlreadyTerminated`!
    {
        let limits = WireLimits::default();
        let deadlines = WireDeadlines {
            cancel_deadline: Duration::from_millis(120),
            invocation_deadline: Duration::from_secs(5),
            ..WireDeadlines::default()
        };
        let epoch = ConnectionEpoch::new(905);

        let (host_stream, peer_stream) = tokio::io::duplex(64 * 1024);
        let (host_r, host_w) = tokio::io::split(host_stream);
        let (mut peer_r, mut peer_w) = tokio::io::split(peer_stream);

        let peer_limits = limits.clone();
        let peer_task = tokio::spawn(async move {
            let _ =
                perform_raw_peer_handshake(&mut peer_r, &mut peer_w, epoch.as_u64(), &peer_limits)
                    .await;
            // Read Open & Cancel, then deliberately ignore Cancel!
            let _ = read_frame(&mut peer_r, peer_limits.max_frame_bytes).await;
            let _ = read_frame(&mut peer_r, peer_limits.max_frame_bytes).await;
            tokio::time::sleep(Duration::from_millis(400)).await;
            (peer_r, peer_w)
        });

        let endpoint = RpcEndpoint::connect_host(
            host_r,
            host_w,
            epoch,
            host_handshake(&limits),
            limits.clone(),
            deadlines,
        )
        .await
        .expect("host connect");

        let handle = endpoint
            .open_invocation(open_tool_list(limits.initial_stream_window_bytes))
            .expect("open invocation");
        let c1 = handle.cancel_handle();
        let c2 = c1.clone();

        let (r1, r2) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(c1.cancel("w1"), c2.cancel("w2"))
        })
        .await
        .expect("both cancel waiters must terminate by cancel_deadline");

        assert!(
            matches!(r1, Err(WireError::CancelDeadlineExceeded { .. })),
            "waiter 1 expected CancelDeadlineExceeded, got {r1:?}"
        );
        assert!(
            matches!(r2, Err(WireError::CancelDeadlineExceeded { .. })),
            "waiter 2 expected CancelDeadlineExceeded, got {r2:?}"
        );

        let _ = peer_task.await;
    }
}

// ============================================================================
// TEST 10: A Panicked or Dropped Handler Ends Its Stream Exactly Once
// ============================================================================

/// Counts the entries of the `items` argument, and panics when it is missing.
struct CountItemsTool;

#[async_trait]
impl Tool for CountItemsTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "count_items".into(),
            description: "Counts items and panics without them".into(),
            input_schema_json: serde_json::json!({"type": "object"}),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: Vec::new(),
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        _ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let items = invocation.arguments_json["items"]
            .as_array()
            .expect("deliberate test panic: `items` is missing");
        Ok(ToolOutput::text(format!("{} items", items.len())))
    }
}

#[tokio::test]
async fn test_10a_panicking_tool_faults_its_call_and_keeps_the_connection() {
    let limits = WireLimits::default();
    // The default invocation deadline is 60 seconds, far above the 1 second allowed below.
    let deadlines = WireDeadlines::default();
    let epoch = ConnectionEpoch::new(1001);

    let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);

    let server = RpcToolServer::new(plugin_handshake(&limits))
        .with_tool(Arc::new(CountItemsTool))
        .with_tool(Arc::new(ErrorModeTool))
        .with_limits(limits.clone())
        .with_deadlines(deadlines.clone());
    let server_task = tokio::spawn(async move { server.serve(plugin_r, plugin_w, epoch).await });

    let client = RpcToolClient::connect(
        host_r,
        host_w,
        epoch,
        host_handshake(&limits),
        Arc::new(InMemoryHostCapProxy::new("workspace-root", 1)),
        limits,
        deadlines,
    )
    .await
    .expect("connect");

    let make_inv = |id: u64, tool_id: &str, arguments_json: serde_json::Value| ToolInvocation {
        logical_call_id: LogicalCallId::new(id),
        tool_id: tool_id.into(),
        arguments_json,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
    };

    // Another call is in progress while the tool panics.
    let mut sibling = client
        .invoke_tool_streaming(make_inv(
            1,
            "error_mode_tool",
            serde_json::json!({ "mode": "wait_cancel" }),
        ))
        .await
        .expect("open sibling");
    match sibling.next_event().await {
        Some(ToolStreamEvent::Progress { .. }) => {}
        other => panic!("expected progress from the sibling, got {other:?}"),
    }

    let err = tokio::time::timeout(
        Duration::from_secs(1),
        client.invoke_tool(make_inv(2, "count_items", serde_json::json!({}))),
    )
    .await
    .expect("a panicking tool must not leave the host waiting")
    .expect_err("a panicking tool must fail its call");
    assert!(
        matches!(
            err,
            SdkError::Wire(WireError::RemoteFault {
                code: WireFaultCode::OutcomeUnknown,
                ..
            })
        ),
        "{err:?}"
    );
    assert!(!client.endpoint().is_closed());

    let output = client
        .invoke_tool(make_inv(
            3,
            "count_items",
            serde_json::json!({ "items": [1, 2] }),
        ))
        .await
        .expect("the same connection still serves calls");
    assert_eq!(
        output.content_blocks,
        vec![ContentBlock::Text {
            text: "2 items".into()
        }]
    );

    sibling.cancel("done").await.expect("cancel sibling");
    let sibling_err = sibling
        .wait_output()
        .await
        .expect_err("the sibling ends because it was cancelled");
    assert!(
        matches!(sibling_err, SdkError::Cancelled(_)),
        "{sibling_err:?}"
    );

    client.shutdown();
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

#[tokio::test]
async fn test_10b_inbound_invocation_sends_exactly_one_terminal_frame() {
    let limits = WireLimits::default();
    let epoch = ConnectionEpoch::new(1002);

    let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);
    let (host, plugin) = tokio::join!(
        RpcEndpoint::connect_host(
            host_r,
            host_w,
            epoch,
            host_handshake(&limits),
            limits.clone(),
            WireDeadlines::default(),
        ),
        RpcEndpoint::accept_plugin(
            plugin_r,
            plugin_w,
            epoch,
            plugin_handshake(&limits),
            limits.clone(),
            WireDeadlines::default(),
        ),
    );
    let host = host.expect("host connect");
    let plugin = plugin.expect("plugin accept");
    let mut inv_rx = plugin.take_incoming_invocations().unwrap();
    let open_call = || {
        host.open_invocation(open_tool_list(limits.initial_stream_window_bytes))
            .expect("open invocation")
    };

    // The host closes the connection when a stream gets a second terminal frame. Frames keep
    // their order, so each case below would fail if an earlier one had sent an extra frame.

    // `fail`
    let call = open_call();
    let inv = inv_rx.recv().await.expect("Open for fail");
    inv.fail(WireFaultCode::NotFound, "no such tool")
        .expect("send fault");
    assert!(matches!(
        call.wait_finish().await,
        Err(WireError::RemoteFault {
            code: WireFaultCode::NotFound,
            ..
        })
    ));

    // `finish`
    let call = open_call();
    let inv = inv_rx.recv().await.expect("Open for finish");
    let finish = proto::Finish {
        payload: Some(finish::Payload::RawPayload(b"done".to_vec())),
    };
    inv.finish(finish.clone()).await.expect("send finish");
    assert_eq!(call.wait_finish().await, Ok(finish));

    // Cancelled by the host, then dropped without an answer.
    let call = open_call();
    let inv = inv_rx.recv().await.expect("Open for cancel");
    let (outcome, ()) = tokio::join!(call.cancel("stop"), async move {
        inv.cancelled().await;
        drop(inv);
    });
    assert_eq!(
        outcome,
        Ok(oms_wire::CancelOutcome::StreamAlreadyTerminated)
    );
    assert!(matches!(
        call.wait_finish().await,
        Err(WireError::RemoteFault {
            code: WireFaultCode::OutcomeUnknown,
            ..
        })
    ));

    // Dropped after progress, on a thread that has no async runtime.
    let call = open_call();
    let inv = inv_rx.recv().await.expect("Open for drop");
    inv.send_data(proto::Data {
        payload: Some(data::Payload::Chunk(vec![1; 16])),
    })
    .await
    .expect("send progress");
    std::thread::spawn(move || drop(inv))
        .join()
        .expect("dropping outside a runtime must not panic");
    let result = tokio::time::timeout(Duration::from_secs(1), call.wait_finish())
        .await
        .expect("a dropped invocation must not leave the host waiting");
    assert!(matches!(
        result,
        Err(WireError::RemoteFault {
            code: WireFaultCode::OutcomeUnknown,
            ..
        })
    ));
    assert!(!host.is_closed(), "{:?}", host.close_reason());
    assert!(!plugin.is_closed(), "{:?}", plugin.close_reason());

    // Dropped after a normal shutdown: the close reason stays as it was.
    let _call = open_call();
    let inv = inv_rx.recv().await.expect("Open before shutdown");
    plugin.shutdown();
    let reason = plugin.close_reason();
    drop(inv);
    assert_eq!(plugin.close_reason(), reason);
    host.shutdown();
}
