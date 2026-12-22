//! Module used by the tests of the conformance checks. `--raw <mode>` runs a server without the SDK,
//! which breaks one rule of the protocol or speaks its first version.

#![forbid(unsafe_code)]
#![allow(clippy::print_stderr, reason = "test code")]

use std::{process::ExitCode, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, ConnectionEpoch, ContractSlot, LogicalCallId, MountMode, SchedulingClass,
    SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput, TrustClass,
};
use oms_sdk::{
    RpcToolServer, SdkError, Tool, ToolExecutionContext, default_handshake_info,
    parse_connection_epoch, run_stdio_server,
};
use oms_wire::{
    WireError, WireLimits,
    proto::{self, Envelope, HandshakeInfo, WireFaultCode, data, envelope::Body, finish, open},
    read_frame, tool_descriptor_to_wire, tool_output_to_wire, write_frame,
};
use serde_json::json;

const PROGRAM: &str = "oms-conformance-test-module";

/// Progress updates of one call. Together they are larger than the window of the checks.
const PROGRESS_UPDATES: u64 = 40;
const PROGRESS_BYTES: usize = 1024;

/// Small updates that fit in the window, but not if each had a minimum charge.
const SMALL_UPDATES: u64 = 100;

struct EchoTool;

fn descriptor() -> ToolDescriptor {
    ToolDescriptor {
        tool_id: "echo".to_owned(),
        description: "Returns its text after some progress updates".to_owned(),
        input_schema_json: json!({
            "type": "object",
            "properties": { "text": { "type": "string" } }
        }),
        scheduling_class: SchedulingClass::Read,
        conflict_footprint: None,
        approval_severity: ApprovalSeverity::Low,
        speculation_class: SpeculationClass::None,
        mount_mode: MountMode::TopLevel,
        required_capabilities: Vec::new(),
    }
}

#[async_trait]
impl Tool for EchoTool {
    fn descriptor(&self) -> ToolDescriptor {
        descriptor()
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        for step in 0..PROGRESS_UPDATES {
            ctx.progress
                .emit_with_chunk("working", Some(step), None, vec![0; PROGRESS_BYTES])
                .await?;
        }
        let text = invocation
            .arguments_json
            .get("text")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        Ok(ToolOutput::text(text))
    }
}

/// What the raw server does. All but `FirstVersion` break a rule.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RawMode {
    IgnoreCredit,
    SecondTerminal,
    IgnoreEpoch,
    FirstVersion,
}

/// Minimal server without the SDK, which would not allow any of this.
async fn serve_raw(
    mut info: HandshakeInfo,
    epoch: ConnectionEpoch,
    mode: RawMode,
) -> Result<(), SdkError> {
    if mode == RawMode::FirstVersion {
        info.rpc_protocol_semver = "0.1.0".into();
        info.max_wire_protocol_version = 0;
    }
    let max_frame_bytes = info.max_frame_bytes;
    let mut reader = tokio::io::stdin();
    let mut writer = tokio::io::stdout();
    let frame = |request_id: u64, sequence: u64, body: Body| Envelope {
        connection_epoch: epoch.as_u64(),
        request_id,
        parent_request_id: 0,
        stream_id: request_id,
        sequence,
        body: Some(body),
    };

    let hello = Body::Hello(proto::Hello { info: Some(info) });
    write_frame(&mut writer, &frame(0, 0, hello), max_frame_bytes).await?;
    while let Some((received, _)) = read_frame(&mut reader, max_frame_bytes).await? {
        let expected_epoch = received.connection_epoch == epoch.as_u64();
        if !expected_epoch && mode != RawMode::IgnoreEpoch {
            return Err(SdkError::Wire(WireError::EpochMismatch {
                expected: epoch.as_u64(),
                got: received.connection_epoch,
            }));
        }
        let Some(Body::Open(open)) = received.body else {
            continue;
        };
        let id = received.request_id;
        let mut sequence = 0;
        let payload = if matches!(open.payload, Some(open::Payload::ToolList(_))) {
            finish::Payload::ToolList(proto::ToolListResponse {
                tools: vec![tool_descriptor_to_wire(&descriptor())?],
            })
        } else {
            let (updates, bytes) = match mode {
                RawMode::IgnoreCredit => (PROGRESS_UPDATES, PROGRESS_BYTES),
                RawMode::FirstVersion => (SMALL_UPDATES, 1),
                RawMode::SecondTerminal | RawMode::IgnoreEpoch => (0, 0),
            };
            for _ in 0..updates {
                let progress = Body::Data(proto::Data {
                    payload: Some(data::Payload::Chunk(vec![0; bytes])),
                });
                write_frame(&mut writer, &frame(id, sequence, progress), max_frame_bytes).await?;
                sequence += 1;
            }
            let output = ToolOutput::text("done");
            finish::Payload::ToolResult(tool_output_to_wire(LogicalCallId::initial(), &output)?)
        };
        if mode == RawMode::FirstVersion && sequence > 0 {
            // The first SDK also counted updates that it dropped before a Fault.
            let fault = Body::Fault(proto::Fault {
                code: WireFaultCode::InternalError as i32,
                message: "failed".to_owned(),
                fatal: false,
            });
            let fault = frame(id, sequence + 3, fault);
            write_frame(&mut writer, &fault, max_frame_bytes).await?;
            continue;
        }
        let finish = frame(
            id,
            sequence,
            Body::Finish(proto::Finish {
                payload: Some(payload),
            }),
        );
        write_frame(&mut writer, &finish, max_frame_bytes).await?;
        if mode == RawMode::SecondTerminal {
            write_frame(&mut writer, &finish, max_frame_bytes).await?;
        }
    }
    Ok(())
}

fn parse_args() -> Result<(ConnectionEpoch, Option<RawMode>), String> {
    let mut epoch = ConnectionEpoch::initial();
    let mut mode = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {arg}"))?;
        match (arg.as_str(), value.as_str()) {
            ("--connection-epoch", raw) => epoch = parse_connection_epoch(raw)?,
            ("--raw", "ignore-credit") => mode = Some(RawMode::IgnoreCredit),
            ("--raw", "second-terminal") => mode = Some(RawMode::SecondTerminal),
            ("--raw", "ignore-epoch") => mode = Some(RawMode::IgnoreEpoch),
            ("--raw", "first-version") => mode = Some(RawMode::FirstVersion),
            _ => return Err(format!("unknown argument {arg} {value}")),
        }
    }
    Ok((epoch, mode))
}

fn main() -> ExitCode {
    let (epoch, mode) = match parse_args() {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("{PROGRAM}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let info = default_handshake_info(
        PROGRAM,
        env!("CARGO_PKG_VERSION"),
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        &WireLimits::default(),
    );
    run_stdio_server(PROGRAM, async move {
        match mode {
            Some(mode) => serve_raw(info, epoch, mode).await,
            None => {
                RpcToolServer::new(info)
                    .with_tool(Arc::new(EchoTool))
                    .serve_stdio(epoch)
                    .await
            }
        }
    })
}
