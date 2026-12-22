//! A module process and the host side of a raw connection to it.

use std::{ffi::OsString, path::PathBuf, process::Stdio, time::Duration};

use oms_contracts::{ContractSlot, RPC_PROTOCOL_WIRE_VERSION, TrustClass};
use oms_sdk::default_handshake_info;
use oms_wire::{
    WireError, WireLimits, data_charge_bytes, negotiate_wire_version,
    proto::{self, Envelope, HandshakeInfo, WireFaultCode, envelope::Body, host_reply},
    read_frame, write_frame, write_raw_framed_bytes,
};
use prost::Message;
use thiserror::Error;
use tokio::{
    io::AsyncWriteExt,
    process::{Child, ChildStdin, ChildStdout, Command},
};

/// Epoch of every checked connection. It is not 1, so that a module that ignores
/// `--connection-epoch` is found.
const CONNECTION_EPOCH: u64 = 7;

/// Silence after which a module counts as waiting for credit.
const STALL: Duration = Duration::from_millis(100);

/// Why a module failed a check.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConformanceError {
    /// The module process could not be started.
    #[error("cannot start the module: {0}")]
    Start(String),

    /// The connection broke, or the module sent a frame that cannot be decoded.
    #[error("{0}")]
    Wire(#[from] WireError),

    /// The module did not do something in time.
    #[error("the module did not {0} in time")]
    Timeout(&'static str),

    /// The module broke a rule of the protocol.
    #[error("{0}")]
    Violation(String),
}

/// How to start a module, and a call that the checks may make.
#[derive(Debug, Clone)]
pub struct ModuleCommand {
    program: PathBuf,
    args: Vec<OsString>,
    pub(crate) sample_call: Option<(String, serde_json::Value)>,
    deadline: Duration,
}

impl ModuleCommand {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            sample_call: None,
            deadline: Duration::from_secs(10),
        }
    }

    /// Add a command line argument.
    pub fn with_arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// A call that the checks may make several times. It should send progress updates and be safe
    /// to cancel. Host callbacks are denied, and the call may fail.
    pub fn with_sample_call(
        mut self,
        tool_id: impl Into<String>,
        arguments: serde_json::Value,
    ) -> Self {
        self.sample_call = Some((tool_id.into(), arguments));
        self
    }

    /// Longest time to wait for each reaction of the module. The default is 10 seconds.
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }
}

/// Terminal frame of a call.
#[derive(Debug)]
pub(crate) enum Terminal {
    Finish(proto::Finish),
    Fault(proto::Fault),
}

pub(crate) struct ModuleConnection {
    // Killed on drop.
    _child: Child,
    reader: ChildStdout,
    writer: ChildStdin,
    limits: WireLimits,
    deadline: Duration,
    /// Set by the handshake.
    wire_version: u32,
    next_request_id: u64,
}

impl ModuleConnection {
    /// Start the module without a handshake.
    pub(crate) fn start(command: &ModuleCommand) -> Result<Self, ConformanceError> {
        let mut child = Command::new(&command.program)
            .args(&command.args)
            .arg("--connection-epoch")
            .arg(CONNECTION_EPOCH.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| {
                ConformanceError::Start(format!("{}: {error}", command.program.display()))
            })?;
        let (Some(reader), Some(writer)) = (child.stdout.take(), child.stdin.take()) else {
            return Err(ConformanceError::Start("the module has no pipes".into()));
        };
        Ok(Self {
            _child: child,
            reader,
            writer,
            limits: WireLimits::default(),
            deadline: command.deadline,
            wire_version: RPC_PROTOCOL_WIRE_VERSION,
            next_request_id: 1,
        })
    }

    /// Start the module, exchange `Hello` and select the wire protocol version. Returns the handshake of the module.
    pub(crate) async fn open(
        command: &ModuleCommand,
    ) -> Result<(Self, HandshakeInfo), ConformanceError> {
        let mut connection = Self::start(command)?;
        connection.send_hello(connection.host_info()).await?;
        let hello = connection.receive("send Hello").await?;
        match (hello.request_id, hello.body) {
            (0, Some(Body::Hello(proto::Hello { info: Some(info) }))) => {
                connection.wire_version = negotiate_wire_version(&connection.host_info(), &info)?;
                Ok((connection, info))
            }
            (request_id, body) => Err(ConformanceError::Violation(format!(
                "the first frame must be Hello with request_id 0, got request_id {request_id} and {body:?}"
            ))),
        }
    }

    pub(crate) fn host_info(&self) -> HandshakeInfo {
        default_handshake_info(
            "oms-conformance",
            env!("CARGO_PKG_VERSION"),
            TrustClass::TrustedStatic,
            &[ContractSlot::Tool],
            &self.limits,
        )
    }

    pub(crate) async fn send_hello(&mut self, info: HandshakeInfo) -> Result<(), ConformanceError> {
        self.send(0, 0, Body::Hello(proto::Hello { info: Some(info) }))
            .await
    }

    pub(crate) async fn send(
        &mut self,
        request_id: u64,
        parent_request_id: u64,
        body: Body,
    ) -> Result<(), ConformanceError> {
        self.send_envelope(&envelope(request_id, parent_request_id, body))
            .await
    }

    /// Send an `Open` frame that carries the epoch of an earlier connection.
    pub(crate) async fn send_stale_open(
        &mut self,
        open: proto::Open,
    ) -> Result<(), ConformanceError> {
        self.send_envelope(&Envelope {
            connection_epoch: CONNECTION_EPOCH - 1,
            request_id: 1,
            parent_request_id: 0,
            stream_id: 1,
            sequence: 0,
            body: Some(Body::Open(open)),
        })
        .await
    }

    async fn send_envelope(&mut self, envelope: &Envelope) -> Result<(), ConformanceError> {
        let write = write_frame(&mut self.writer, envelope, self.limits.max_frame_bytes);
        tokio::time::timeout(self.deadline, write)
            .await
            .map_err(|_| ConformanceError::Timeout("read a frame"))??;
        Ok(())
    }

    /// Send a `Hello` without the validation of outgoing frames.
    pub(crate) async fn send_unchecked_hello(
        &mut self,
        info: HandshakeInfo,
    ) -> Result<(), ConformanceError> {
        let hello = envelope(0, 0, Body::Hello(proto::Hello { info: Some(info) }));
        write_raw_framed_bytes(&mut self.writer, &hello.encode_to_vec()).await?;
        Ok(())
    }

    /// Send bytes that are not a valid frame.
    pub(crate) async fn send_raw(&mut self, bytes: &[u8]) -> Result<(), ConformanceError> {
        let error = |error: std::io::Error| WireError::Io(error.to_string());
        self.writer.write_all(bytes).await.map_err(error)?;
        self.writer.flush().await.map_err(error)?;
        Ok(())
    }

    async fn receive(&mut self, expected: &'static str) -> Result<Envelope, ConformanceError> {
        self.receive_or_end(expected, None)
            .await?
            .0
            .ok_or(ConformanceError::Wire(WireError::UnexpectedEof))
    }

    /// Read a frame and check the fields that every frame has. `None` at the end of the stream.
    ///
    /// If no frame arrives for a moment, `when_stalled` is sent. The flag tells whether it was.
    async fn receive_or_end(
        &mut self,
        expected: &'static str,
        when_stalled: Option<Envelope>,
    ) -> Result<(Option<Envelope>, bool), ConformanceError> {
        let max_frame_bytes = self.limits.max_frame_bytes;
        // The read continues while the other frame is sent, because it cannot be restarted.
        let read =
            tokio::time::timeout(self.deadline, read_frame(&mut self.reader, max_frame_bytes));
        tokio::pin!(read);
        let mut stalled = false;
        let frame = if let Some(envelope) = when_stalled {
            tokio::select! {
                biased;
                frame = &mut read => frame,
                () = tokio::time::sleep(STALL) => {
                    stalled = true;
                    write_frame(&mut self.writer, &envelope, max_frame_bytes).await?;
                    read.await
                }
            }
        } else {
            read.await
        };
        let frame = frame.map_err(|_| ConformanceError::Timeout(expected))??;
        let Some((envelope, _frame_bytes)) = frame else {
            return Ok((None, stalled));
        };
        if envelope.connection_epoch != CONNECTION_EPOCH {
            return Err(ConformanceError::Violation(format!(
                "frame has connection_epoch {}, expected {CONNECTION_EPOCH}",
                envelope.connection_epoch
            )));
        }
        if envelope.stream_id != envelope.request_id {
            return Err(ConformanceError::Violation(format!(
                "frame has stream_id {} and request_id {}, they must be equal",
                envelope.stream_id, envelope.request_id
            )));
        }
        Ok((Some(envelope), stalled))
    }

    /// Check that the module ends the connection and answers no call any more.
    pub(crate) async fn expect_end(&mut self) -> Result<(), ConformanceError> {
        while let (Some(envelope), _) = self.receive_or_end("close the connection", None).await? {
            if let Some(Body::Finish(_) | Body::Data(_) | Body::HostCall(_)) = envelope.body {
                return Err(ConformanceError::Violation(
                    "the module kept working after a frame that it must refuse".into(),
                ));
            }
        }
        Ok(())
    }

    /// Make a call and check every frame up to its terminal frame. `cancel` sends `Cancel`
    /// directly after `Open`.
    pub(crate) async fn call(
        &mut self,
        mut open: proto::Open,
        cancel: bool,
    ) -> Result<Terminal, ConformanceError> {
        let request_id = self.next_request_id;
        self.next_request_id += 2;
        // Version 1 knows neither the minimum charge nor the exact sequence of a Fault.
        let first_version = self.wire_version < RPC_PROTOCOL_WIRE_VERSION;
        if first_version {
            open.min_data_charge_bytes = 0;
        }
        let min_charge = open.min_data_charge_bytes as usize;
        let mut credit = open.initial_window_bytes as usize;
        self.send(request_id, 0, Body::Open(open)).await?;
        if cancel {
            let reason = "conformance check".to_owned();
            self.send(request_id, 0, Body::Cancel(proto::Cancel { reason }))
                .await?;
        }

        // Credit is returned only when the module waits for it, so that a module that sends more
        // than it may is found.
        let window = credit;
        let violation = |text: String| Err(ConformanceError::Violation(text));
        let mut next_sequence = 0;
        let mut may_acknowledge = cancel;
        loop {
            let used = u32::try_from(window - credit).unwrap_or(u32::MAX);
            let update = (used > 0).then(|| {
                let update = proto::WindowUpdate { credit_bytes: used };
                envelope(request_id, 0, Body::WindowUpdate(update))
            });
            let (frame, credit_returned) = self.receive_or_end("end the call", update).await?;
            let frame = frame.ok_or(ConformanceError::Wire(WireError::UnexpectedEof))?;
            if credit_returned {
                credit = window;
            }
            if let Some(Body::HostCall(call)) = &frame.body {
                if frame.request_id == 0
                    || !frame.request_id.is_multiple_of(2)
                    || frame.parent_request_id != request_id
                    || call.callback_depth == 0
                {
                    return violation(format!(
                        "HostCall has request_id {}, parent_request_id {} and depth {}; expected an even request_id, parent {request_id} and a depth of at least 1",
                        frame.request_id, frame.parent_request_id, call.callback_depth
                    ));
                }
                let denied = host_reply::Result::Error(proto::HostCallError {
                    code: WireFaultCode::CapabilityDenied as i32,
                    message: "denied by the conformance check".into(),
                });
                let reply = proto::HostReply {
                    result: Some(denied),
                };
                self.send(frame.request_id, request_id, Body::HostReply(reply))
                    .await?;
                continue;
            }
            if frame.request_id != request_id {
                return violation(format!(
                    "frame for request {}, but only request {request_id} is open",
                    frame.request_id
                ));
            }
            let in_order = match frame.body {
                Some(Body::Fault(_)) if first_version => frame.sequence >= next_sequence,
                Some(Body::Data(_) | Body::Finish(_) | Body::Fault(_)) => {
                    frame.sequence == next_sequence
                }
                _ => true,
            };
            if !in_order {
                return violation(format!(
                    "frame has sequence {}, expected {next_sequence}",
                    frame.sequence
                ));
            }
            match frame.body {
                Some(Body::Data(data)) => {
                    next_sequence += 1;
                    let charge = data_charge_bytes(&data).max(min_charge);
                    let Some(left) = credit.checked_sub(charge) else {
                        return violation(format!(
                            "progress frame costs {charge} bytes, but only {credit} bytes of credit are left"
                        ));
                    };
                    credit = left;
                }
                Some(Body::CancelAck(_)) if may_acknowledge => may_acknowledge = false,
                Some(Body::Finish(finish)) => return Ok(Terminal::Finish(finish)),
                Some(Body::Fault(fault)) if !fault.fatal => return Ok(Terminal::Fault(fault)),
                other => return violation(format!("unexpected frame: {other:?}")),
            }
        }
    }
}

fn envelope(request_id: u64, parent_request_id: u64, body: Body) -> Envelope {
    Envelope {
        connection_epoch: CONNECTION_EPOCH,
        request_id,
        parent_request_id,
        stream_id: request_id,
        sequence: 0,
        body: Some(body),
    }
}
