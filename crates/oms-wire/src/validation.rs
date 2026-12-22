//! Fail-closed validation of security-sensitive Protobuf enums and conversions
//! between `oms-contracts` domain DTOs and `oms-wire::proto` messages.

use oms_contracts::{
    ApprovalSeverity, BranchId, LogicalCallId, MAX_ARTIFACTS_PER_OUTPUT,
    MAX_CAPABILITIES_PER_GRANT, MAX_CONTENT_BLOCKS, MAX_DIR_ENTRIES_PER_REPLY,
    MAX_TOOLS_PER_MODULE, MountMode, SchedulingClass, SessionId, SpeculationClass, ToolDescriptor,
    ToolInvocation, ToolOutput, TrustClass, TurnId,
};

use crate::{
    decode_limits::{JsonBudget, check_count},
    error::WireError,
    proto::{
        self, Envelope, WireApprovalSeverity, WireFaultCode, WireHostOpKind, WireMountMode,
        WireNonExecutionProof, WireSchedulingClass, WireSpeculationClass, WireToolDescriptor,
        WireTrustClass, envelope::Body, finish, host_call, host_reply, open,
    },
};

/// Decode a Protobuf `i32` into a security-sensitive enum, **failing closed** on
/// both unknown wire values AND explicit `UNSPECIFIED = 0`.
fn require_known_enum<T>(field: &'static str, raw: i32, unspecified: T) -> Result<T, WireError>
where
    T: TryFrom<i32> + PartialEq + Copy,
{
    match T::try_from(raw) {
        Ok(val) if val != unspecified => Ok(val),
        _ => Err(WireError::UnknownSecurityEnum { field, value: raw }),
    }
}

/// Validate every security-sensitive enum and required oneof inside an [`Envelope`].
///
/// Called automatically on EVERY frame decoded by `read_frame` AND before encoding
/// by `write_frame`, enforcing fail-closed semantics (RFC-0001 §4.1, §4.2).
pub fn validate_envelope(env: &Envelope) -> Result<(), WireError> {
    let body = env.body.as_ref().ok_or(WireError::MissingBody)?;

    match body {
        Body::Hello(hello) => {
            let info = hello.info.as_ref().ok_or_else(|| {
                WireError::ProtocolViolation("Hello missing HandshakeInfo".into())
            })?;
            require_known_enum(
                "handshake_info.trust_class",
                info.trust_class,
                WireTrustClass::Unspecified,
            )?;
        }
        Body::Open(open_msg) => {
            if open_msg.method.is_empty() {
                return Err(WireError::ProtocolViolation(
                    "Open missing method name".into(),
                ));
            }
            if open_msg.payload.is_none() {
                return Err(WireError::ProtocolViolation("Open missing payload".into()));
            }
        }
        Body::Data(data_msg) => {
            if data_msg.payload.is_none() {
                return Err(WireError::ProtocolViolation("Data missing payload".into()));
            }
        }
        Body::WindowUpdate(wu) => {
            if wu.credit_bytes == 0 {
                return Err(WireError::ProtocolViolation(
                    "WindowUpdate credit_bytes must be > 0".into(),
                ));
            }
        }
        Body::Finish(fin) => match fin.payload.as_ref() {
            Some(finish::Payload::ToolList(list)) => {
                check_count("tools", list.tools.len(), MAX_TOOLS_PER_MODULE)?;
                for desc in &list.tools {
                    validate_wire_tool_descriptor(desc)?;
                }
            }
            Some(finish::Payload::ToolResult(_) | finish::Payload::RawPayload(_)) => {}
            None => {
                return Err(WireError::ProtocolViolation(
                    "Finish missing payload".into(),
                ));
            }
        },
        Body::Cancel(_) => {}
        Body::CancelAck(ack) => {
            require_known_enum(
                "cancel_ack.non_execution_proof",
                ack.non_execution_proof,
                WireNonExecutionProof::Unspecified,
            )?;
        }
        Body::HostCall(hc) => {
            let op =
                require_known_enum("host_call.op_kind", hc.op_kind, WireHostOpKind::Unspecified)?;
            match (op, hc.payload.as_ref()) {
                (WireHostOpKind::FsRead, Some(host_call::Payload::FsRead(_)))
                | (WireHostOpKind::FsList, Some(host_call::Payload::FsList(_))) => {}
                _ => {
                    return Err(WireError::ProtocolViolation(
                        "HostCall op_kind does not match payload variant".into(),
                    ));
                }
            }
        }
        Body::HostReply(hr) => match hr.result.as_ref() {
            Some(host_reply::Result::Error(err)) => {
                require_known_enum(
                    "host_reply.error.code",
                    err.code,
                    WireFaultCode::Unspecified,
                )?;
            }
            Some(host_reply::Result::FsList(list)) => check_count(
                "directory entries",
                list.entries.len(),
                MAX_DIR_ENTRIES_PER_REPLY,
            )?,
            Some(host_reply::Result::FsRead(_)) => {}
            None => {
                return Err(WireError::ProtocolViolation(
                    "HostReply missing result".into(),
                ));
            }
        },
        Body::Fault(fault) => {
            require_known_enum("fault.code", fault.code, WireFaultCode::Unspecified)?;
        }
    }

    Ok(())
}

/// Validate all security-sensitive enums in a [`WireToolDescriptor`].
pub fn validate_wire_tool_descriptor(desc: &WireToolDescriptor) -> Result<(), WireError> {
    require_known_enum(
        "tool_descriptor.scheduling_class",
        desc.scheduling_class,
        WireSchedulingClass::Unspecified,
    )?;
    require_known_enum(
        "tool_descriptor.approval_severity",
        desc.approval_severity,
        WireApprovalSeverity::Unspecified,
    )?;
    require_known_enum(
        "tool_descriptor.speculation_class",
        desc.speculation_class,
        WireSpeculationClass::Unspecified,
    )?;
    require_known_enum(
        "tool_descriptor.mount_mode",
        desc.mount_mode,
        WireMountMode::Unspecified,
    )?;
    Ok(())
}

// ============================================================================
// Domain <-> Wire Conversions
// ============================================================================

pub fn trust_class_to_wire(tc: TrustClass) -> WireTrustClass {
    match tc {
        TrustClass::TrustedStatic => WireTrustClass::TrustedStatic,
        TrustClass::ConfinedNative => WireTrustClass::ConfinedNative,
        TrustClass::ConfinedComponent => WireTrustClass::ConfinedComponent,
        TrustClass::PrivilegedService => WireTrustClass::PrivilegedService,
    }
}

pub fn trust_class_from_wire(raw: i32) -> Result<TrustClass, WireError> {
    match require_known_enum("trust_class", raw, WireTrustClass::Unspecified)? {
        WireTrustClass::TrustedStatic => Ok(TrustClass::TrustedStatic),
        WireTrustClass::ConfinedNative => Ok(TrustClass::ConfinedNative),
        WireTrustClass::ConfinedComponent => Ok(TrustClass::ConfinedComponent),
        WireTrustClass::PrivilegedService => Ok(TrustClass::PrivilegedService),
        WireTrustClass::Unspecified => Err(WireError::UnknownSecurityEnum {
            field: "trust_class",
            value: raw,
        }),
    }
}

pub fn scheduling_class_to_wire(sc: SchedulingClass) -> WireSchedulingClass {
    match sc {
        SchedulingClass::Read => WireSchedulingClass::Read,
        SchedulingClass::Write => WireSchedulingClass::Write,
        SchedulingClass::Exec => WireSchedulingClass::Exec,
    }
}

pub fn scheduling_class_from_wire(raw: i32) -> Result<SchedulingClass, WireError> {
    match require_known_enum("scheduling_class", raw, WireSchedulingClass::Unspecified)? {
        WireSchedulingClass::Read => Ok(SchedulingClass::Read),
        WireSchedulingClass::Write => Ok(SchedulingClass::Write),
        WireSchedulingClass::Exec => Ok(SchedulingClass::Exec),
        WireSchedulingClass::Unspecified => Err(WireError::UnknownSecurityEnum {
            field: "scheduling_class",
            value: raw,
        }),
    }
}

pub fn approval_severity_to_wire(sev: ApprovalSeverity) -> WireApprovalSeverity {
    match sev {
        ApprovalSeverity::Low => WireApprovalSeverity::Low,
        ApprovalSeverity::Medium => WireApprovalSeverity::Medium,
        ApprovalSeverity::High => WireApprovalSeverity::High,
        ApprovalSeverity::Critical => WireApprovalSeverity::Critical,
    }
}

pub fn approval_severity_from_wire(raw: i32) -> Result<ApprovalSeverity, WireError> {
    match require_known_enum("approval_severity", raw, WireApprovalSeverity::Unspecified)? {
        WireApprovalSeverity::Low => Ok(ApprovalSeverity::Low),
        WireApprovalSeverity::Medium => Ok(ApprovalSeverity::Medium),
        WireApprovalSeverity::High => Ok(ApprovalSeverity::High),
        WireApprovalSeverity::Critical => Ok(ApprovalSeverity::Critical),
        WireApprovalSeverity::Unspecified => Err(WireError::UnknownSecurityEnum {
            field: "approval_severity",
            value: raw,
        }),
    }
}

pub fn speculation_class_to_wire(spec: SpeculationClass) -> WireSpeculationClass {
    match spec {
        SpeculationClass::None => WireSpeculationClass::None,
        SpeculationClass::Pure => WireSpeculationClass::Pure,
        SpeculationClass::SnapshotRead => WireSpeculationClass::SnapshotRead,
        SpeculationClass::Isolated => WireSpeculationClass::Isolated,
        SpeculationClass::Effectful => WireSpeculationClass::Effectful,
    }
}

pub fn speculation_class_from_wire(raw: i32) -> Result<SpeculationClass, WireError> {
    match require_known_enum("speculation_class", raw, WireSpeculationClass::Unspecified)? {
        WireSpeculationClass::None => Ok(SpeculationClass::None),
        WireSpeculationClass::Pure => Ok(SpeculationClass::Pure),
        WireSpeculationClass::SnapshotRead => Ok(SpeculationClass::SnapshotRead),
        WireSpeculationClass::Isolated => Ok(SpeculationClass::Isolated),
        WireSpeculationClass::Effectful => Ok(SpeculationClass::Effectful),
        WireSpeculationClass::Unspecified => Err(WireError::UnknownSecurityEnum {
            field: "speculation_class",
            value: raw,
        }),
    }
}

pub fn mount_mode_to_wire(mm: MountMode) -> WireMountMode {
    match mm {
        MountMode::TopLevel => WireMountMode::TopLevel,
        MountMode::LazyXdev => WireMountMode::LazyXdev,
    }
}

pub fn mount_mode_from_wire(raw: i32) -> Result<MountMode, WireError> {
    match require_known_enum("mount_mode", raw, WireMountMode::Unspecified)? {
        WireMountMode::TopLevel => Ok(MountMode::TopLevel),
        WireMountMode::LazyXdev => Ok(MountMode::LazyXdev),
        WireMountMode::Unspecified => Err(WireError::UnknownSecurityEnum {
            field: "mount_mode",
            value: raw,
        }),
    }
}

pub fn tool_descriptor_to_wire(desc: &ToolDescriptor) -> Result<WireToolDescriptor, WireError> {
    let input_schema_json = serde_json::to_string(&desc.input_schema_json)
        .map_err(|error| WireError::PayloadConversion(error.to_string()))?;
    let required_capabilities_json = serde_json::to_string(&desc.required_capabilities)
        .map_err(|error| WireError::PayloadConversion(error.to_string()))?;
    let conflict_footprint_json = match &desc.conflict_footprint {
        Some(fp) => serde_json::to_string(fp)
            .map_err(|error| WireError::PayloadConversion(error.to_string()))?,
        None => String::new(),
    };

    Ok(WireToolDescriptor {
        tool_id: desc.tool_id.clone(),
        description: desc.description.clone(),
        input_schema_json,
        scheduling_class: scheduling_class_to_wire(desc.scheduling_class) as i32,
        approval_severity: approval_severity_to_wire(desc.approval_severity) as i32,
        speculation_class: speculation_class_to_wire(desc.speculation_class) as i32,
        mount_mode: mount_mode_to_wire(desc.mount_mode) as i32,
        required_capabilities_json,
        conflict_footprint_json,
    })
}

pub fn tool_descriptor_from_wire(wire: &WireToolDescriptor) -> Result<ToolDescriptor, WireError> {
    decode_tool_descriptor(wire, &mut JsonBudget::new())
}

/// Convert all descriptors of a `tool.list` reply. They share one limit on the decoded size.
pub fn tool_list_from_wire(
    list: &proto::ToolListResponse,
) -> Result<Vec<ToolDescriptor>, WireError> {
    let mut budget = JsonBudget::new();
    list.tools
        .iter()
        .map(|wire| decode_tool_descriptor(wire, &mut budget))
        .collect()
}

fn decode_tool_descriptor(
    wire: &WireToolDescriptor,
    budget: &mut JsonBudget,
) -> Result<ToolDescriptor, WireError> {
    let input_schema_json = budget.decode(&wire.input_schema_json)?.unwrap_or_default();
    let required_capabilities: Vec<_> = budget
        .decode(&wire.required_capabilities_json)?
        .unwrap_or_default();
    check_payload_count(
        "required capabilities",
        required_capabilities.len(),
        MAX_CAPABILITIES_PER_GRANT,
    )?;
    let conflict_footprint = budget.decode(&wire.conflict_footprint_json)?;

    Ok(ToolDescriptor {
        tool_id: wire.tool_id.clone(),
        description: wire.description.clone(),
        input_schema_json,
        scheduling_class: scheduling_class_from_wire(wire.scheduling_class)?,
        conflict_footprint,
        approval_severity: approval_severity_from_wire(wire.approval_severity)?,
        speculation_class: speculation_class_from_wire(wire.speculation_class)?,
        mount_mode: mount_mode_from_wire(wire.mount_mode)?,
        required_capabilities,
    })
}

pub fn tool_invocation_to_wire(inv: &ToolInvocation) -> Result<proto::ToolInvoke, WireError> {
    let arguments_json = serde_json::to_string(&inv.arguments_json)
        .map_err(|error| WireError::PayloadConversion(error.to_string()))?;
    let granted_capabilities_json = serde_json::to_string(&inv.granted_capabilities)
        .map_err(|error| WireError::PayloadConversion(error.to_string()))?;
    let (lease_epoch, policy_epoch, capability_epoch, binding_json) = match &inv.binding {
        Some(binding) => (
            binding.lease_epoch.as_u64(),
            binding.policy_epoch.as_u64(),
            binding.capability_epoch.as_u64(),
            serde_json::to_string(binding)
                .map_err(|error| WireError::PayloadConversion(error.to_string()))?,
        ),
        None => (0, 0, 0, String::new()),
    };

    Ok(proto::ToolInvoke {
        logical_call_id: inv.logical_call_id.as_u64(),
        tool_id: inv.tool_id.clone(),
        arguments_json,
        session_id: inv.session_id.as_u64(),
        branch_id: inv.branch_id.as_u64(),
        turn_id: inv.turn_id.as_u64(),
        lease_epoch,
        policy_epoch,
        capability_epoch,
        granted_capabilities_json,
        binding_json,
    })
}

pub fn tool_invocation_from_wire(wire: &proto::ToolInvoke) -> Result<ToolInvocation, WireError> {
    let mut budget = JsonBudget::new();
    let arguments_json = budget.decode(&wire.arguments_json)?.unwrap_or_default();
    let granted_capabilities = budget
        .decode(&wire.granted_capabilities_json)?
        .unwrap_or_default();
    let binding = budget.decode(&wire.binding_json)?;

    Ok(ToolInvocation {
        logical_call_id: LogicalCallId::new(wire.logical_call_id),
        tool_id: wire.tool_id.clone(),
        arguments_json,
        session_id: SessionId::new(wire.session_id),
        branch_id: BranchId::new(wire.branch_id),
        turn_id: TurnId::new(wire.turn_id),
        binding,
        granted_capabilities,
    })
}

pub fn tool_output_to_wire(
    logical_call_id: LogicalCallId,
    output: &ToolOutput,
) -> Result<proto::ToolResult, WireError> {
    check_output_counts(output)?;
    let content_blocks_json = serde_json::to_string(&output.content_blocks)
        .map_err(|error| WireError::PayloadConversion(error.to_string()))?;
    let details_json = serde_json::to_string(&output.details_json)
        .map_err(|error| WireError::PayloadConversion(error.to_string()))?;
    let artifacts_json = serde_json::to_string(&output.artifacts)
        .map_err(|error| WireError::PayloadConversion(error.to_string()))?;

    Ok(proto::ToolResult {
        logical_call_id: logical_call_id.as_u64(),
        is_error: output.is_error,
        content_blocks_json,
        details_json,
        artifacts_json,
    })
}

pub fn tool_output_from_wire(wire: &proto::ToolResult) -> Result<ToolOutput, WireError> {
    let mut budget = JsonBudget::new();
    let output = ToolOutput {
        content_blocks: budget
            .decode(&wire.content_blocks_json)?
            .unwrap_or_default(),
        details_json: budget.decode(&wire.details_json)?.unwrap_or_default(),
        is_error: wire.is_error,
        artifacts: budget.decode(&wire.artifacts_json)?.unwrap_or_default(),
    };
    check_output_counts(&output)?;
    Ok(output)
}

fn check_output_counts(output: &ToolOutput) -> Result<(), WireError> {
    check_payload_count(
        "content blocks",
        output.content_blocks.len(),
        MAX_CONTENT_BLOCKS,
    )?;
    check_payload_count(
        "artifacts",
        output.artifacts.len(),
        MAX_ARTIFACTS_PER_OUTPUT,
    )
}

/// Like `check_count`, for a list in a JSON payload. It fails the call and not the connection.
fn check_payload_count(name: &'static str, count: usize, max: usize) -> Result<(), WireError> {
    if count > max {
        return Err(WireError::PayloadConversion(format!(
            "payload carries {count} {name}, the limit is {max}"
        )));
    }
    Ok(())
}

/// Build a canonical `Open` frame for `"tool.list"`.
pub fn open_tool_list(initial_window_bytes: u32) -> proto::Open {
    proto::Open {
        method: "tool.list".to_owned(),
        initial_window_bytes,
        min_data_charge_bytes: 0,
        payload: Some(open::Payload::ToolList(proto::ToolList {})),
    }
}

/// Build a canonical `Open` frame for `"tool.invoke"`.
pub fn open_tool_invoke(
    inv: &ToolInvocation,
    initial_window_bytes: u32,
) -> Result<proto::Open, WireError> {
    Ok(proto::Open {
        method: "tool.invoke".to_owned(),
        initial_window_bytes,
        min_data_charge_bytes: 0,
        payload: Some(open::Payload::ToolInvoke(tool_invocation_to_wire(inv)?)),
    })
}
