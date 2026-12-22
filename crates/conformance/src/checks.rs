//! The checks. Each one starts the module once.

use std::collections::HashSet;

use oms_contracts::{BranchId, ContractSlot, LogicalCallId, SessionId, ToolInvocation, TurnId};
use oms_wire::{
    open_tool_invoke, open_tool_list,
    proto::{self, WireFaultCode, envelope::Body, finish},
    tool_list_from_wire, tool_output_from_wire,
};

use crate::connection::{ConformanceError, ModuleCommand, ModuleConnection, Terminal};

/// Window of the sample call. It is small, so that progress updates use it up.
const SMALL_WINDOW_BYTES: u32 = 16 * 1024;

/// Minimum charge of a progress update of the sample call.
const SMALL_WINDOW_MIN_CHARGE_BYTES: u32 = 256;

const LIST_WINDOW_BYTES: u32 = 64 * 1024;

/// Trust class that no version of the protocol defines.
const UNKNOWN_TRUST_CLASS: i32 = 99;

/// Outcome of one check of [`check_module`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub name: &'static str,
    pub result: Result<(), ConformanceError>,
}

/// Run all checks. The checks of a tool call need [`ModuleCommand::with_sample_call`] and are left
/// out without it.
pub async fn check_module(module: &ModuleCommand) -> Vec<CheckResult> {
    let mut results = vec![
        CheckResult {
            name: "handshake",
            result: check_handshake(module).await,
        },
        CheckResult {
            name: "tool list",
            result: check_tool_list(module).await,
        },
        CheckResult {
            name: "unknown tool",
            result: check_unknown_tool(module).await,
        },
        CheckResult {
            name: "unknown enum value",
            result: check_unknown_enum(module).await,
        },
        CheckResult {
            name: "stale epoch",
            result: check_stale_epoch(module).await,
        },
        CheckResult {
            name: "oversized frame",
            result: check_oversized_frame(module).await,
        },
    ];
    if module.sample_call.is_some() {
        results.push(CheckResult {
            name: "sample call",
            result: check_sample_call(module).await,
        });
        results.push(CheckResult {
            name: "cancel",
            result: check_cancel(module).await,
        });
    }
    results
}

/// The module announces compatible protocol versions, the tool slot, its ID and its version.
pub async fn check_handshake(module: &ModuleCommand) -> Result<(), ConformanceError> {
    let (_connection, info) = ModuleConnection::open(module).await?;
    let tool_slot = ContractSlot::Tool.slot_name();
    if !info.supported_slots.iter().any(|slot| slot == tool_slot) {
        return violation(format!(
            "the handshake does not list the slot {tool_slot}, only {:?}",
            info.supported_slots
        ));
    }
    if info.module_id.is_empty() {
        return violation("the handshake has no module_id".into());
    }
    if let Err(error) = semver::Version::parse(&info.module_version) {
        return violation(format!(
            "module_version `{}` is not a semantic version: {error}",
            info.module_version
        ));
    }
    Ok(())
}

/// `tool.list` returns valid descriptors with different IDs.
pub async fn check_tool_list(module: &ModuleCommand) -> Result<(), ConformanceError> {
    let (mut connection, _info) = ModuleConnection::open(module).await?;
    list_tools(&mut connection).await
}

/// A call of a tool that does not exist ends with one `NotFound` fault and keeps the connection.
pub async fn check_unknown_tool(module: &ModuleCommand) -> Result<(), ConformanceError> {
    let (mut connection, _info) = ModuleConnection::open(module).await?;
    let open = invocation("oms-conformance-no-such-tool", &serde_json::Value::Null)?;
    match connection.call(open, false).await? {
        Terminal::Fault(fault) if fault.code == WireFaultCode::NotFound as i32 => {
            list_tools(&mut connection).await
        }
        other => violation(format!(
            "a call of an unknown tool must end with a NotFound fault, got {other:?}"
        )),
    }
}

/// A handshake with an unknown trust class is refused.
pub async fn check_unknown_enum(module: &ModuleCommand) -> Result<(), ConformanceError> {
    let mut connection = ModuleConnection::start(module)?;
    let mut info = connection.host_info();
    info.trust_class = UNKNOWN_TRUST_CLASS;
    connection.send_unchecked_hello(info).await?;
    // The module may already be gone, and then the frame cannot be written.
    let open = Body::Open(open_tool_list(LIST_WINDOW_BYTES));
    if connection.send(1, 0, open).await.is_err() {
        return Ok(());
    }
    connection.expect_end().await
}

/// A frame with the epoch of another connection ends the connection.
pub async fn check_stale_epoch(module: &ModuleCommand) -> Result<(), ConformanceError> {
    let (mut connection, _info) = ModuleConnection::open(module).await?;
    connection
        .send_stale_open(open_tool_list(LIST_WINDOW_BYTES))
        .await?;
    connection.expect_end().await
}

/// A frame that is announced as 4 GiB long ends the connection before its content arrives.
pub async fn check_oversized_frame(module: &ModuleCommand) -> Result<(), ConformanceError> {
    let (mut connection, _info) = ModuleConnection::open(module).await?;
    connection.send_raw(&u32::MAX.to_be_bytes()).await?;
    connection.expect_end().await
}

/// The sample call stays within its credit, numbers its frames in order and ends with exactly one
/// terminal frame. The call itself may fail.
pub async fn check_sample_call(module: &ModuleCommand) -> Result<(), ConformanceError> {
    let (mut connection, _info) = ModuleConnection::open(module).await?;
    match connection.call(sample_invocation(module)?, false).await? {
        Terminal::Finish(proto::Finish {
            payload: Some(finish::Payload::ToolResult(result)),
        }) => {
            tool_output_from_wire(&result)?;
        }
        Terminal::Fault(_) => {}
        Terminal::Finish(other) => {
            return violation(format!(
                "a tool call must return a ToolResult, got {other:?}"
            ));
        }
    }
    // A second terminal frame of the call would arrive before this answer.
    list_tools(&mut connection).await
}

/// A cancelled call ends with exactly one terminal frame and keeps the connection.
pub async fn check_cancel(module: &ModuleCommand) -> Result<(), ConformanceError> {
    let (mut connection, _info) = ModuleConnection::open(module).await?;
    connection.call(sample_invocation(module)?, true).await?;
    list_tools(&mut connection).await
}

async fn list_tools(connection: &mut ModuleConnection) -> Result<(), ConformanceError> {
    let list = match connection
        .call(open_tool_list(LIST_WINDOW_BYTES), false)
        .await?
    {
        Terminal::Finish(proto::Finish {
            payload: Some(finish::Payload::ToolList(list)),
        }) => list,
        other => {
            return violation(format!("tool.list must return a tool list, got {other:?}"));
        }
    };
    let tools = tool_list_from_wire(&list)?;
    if tools.is_empty() {
        return violation("the module has no tools".into());
    }
    let mut tool_ids = HashSet::new();
    for tool in &tools {
        if tool.tool_id.trim().is_empty() {
            return violation("a tool has an empty tool_id".into());
        }
        if !tool_ids.insert(tool.tool_id.as_str()) {
            return violation(format!("two tools have the tool_id `{}`", tool.tool_id));
        }
    }
    Ok(())
}

fn sample_invocation(module: &ModuleCommand) -> Result<proto::Open, ConformanceError> {
    let Some((tool_id, arguments)) = &module.sample_call else {
        return violation("the check needs ModuleCommand::with_sample_call".into());
    };
    invocation(tool_id, arguments)
}

fn invocation(
    tool_id: &str,
    arguments: &serde_json::Value,
) -> Result<proto::Open, ConformanceError> {
    let invocation = ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: tool_id.to_owned(),
        arguments_json: arguments.clone(),
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
    };
    let mut open = open_tool_invoke(&invocation, SMALL_WINDOW_BYTES)?;
    open.min_data_charge_bytes = SMALL_WINDOW_MIN_CHARGE_BYTES;
    Ok(open)
}

fn violation<T>(text: String) -> Result<T, ConformanceError> {
    Err(ConformanceError::Violation(text))
}
