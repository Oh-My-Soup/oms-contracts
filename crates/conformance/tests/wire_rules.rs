//! Rules of the wire protocol that keep one bad frame or slow peer from ending healthy calls,
//! and end the connection when the peer does break a rule (RFC-0001 §4.2).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, ArtifactDigest, AuthorizationBinding, BranchId, CapabilityEpoch,
    CapabilitySpec, ConnectionEpoch, ContentBlock, ContentDigest, ContractSlot, FsConstraints,
    LeaseEpoch, LogicalCallId, MAX_CONTENT_BLOCKS, MountMode, PolicyEpoch, RelativeResourcePath,
    ResourceHandleId, SchedulingClass, SessionId, SpeculationClass, ToolDescriptor, ToolInvocation,
    ToolOutput, TrustClass, TurnId,
};
use oms_sdk::{
    DenyAllHostCapProxy, HostCapProxy, HostFsListRequest, HostFsListResponse, HostFsReadRequest,
    HostFsReadResponse, RpcToolClient, RpcToolServer, SdkError, Tool, ToolExecutionContext,
    ToolStreamEvent, default_handshake_info,
};
use oms_wire::{
    InboundInvocation, InvocationEvent, RpcEndpoint, WireDeadlines, WireError, WireLimits,
    open_tool_list,
    proto::{
        self, Envelope, HandshakeInfo, WireFaultCode, WireHostOpKind, WireNonExecutionProof, data,
        envelope::Body, finish, host_call, host_reply, open,
    },
    read_frame, tool_output_to_wire, write_frame,
};
use tokio::{
    io::{DuplexStream, ReadHalf, WriteHalf},
    sync::mpsc,
};

const EPOCH: ConnectionEpoch = ConnectionEpoch::new(5);
const PATIENCE: Duration = Duration::from_secs(5);

fn handshake(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        "oms-wire-rules",
        "0.1.0",
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Two connected endpoints and the invocations that the plugin receives.
struct Pair {
    host: RpcEndpoint,
    plugin: RpcEndpoint,
    invocations: mpsc::Receiver<InboundInvocation>,
}

impl Pair {
    async fn connect(limits: WireLimits, host: WireDeadlines, plugin: WireDeadlines) -> Self {
        let info = handshake(&limits);
        Self::connect_as(info, limits, host, plugin).await
    }

    /// Connect a host that sends the handshake `host_info`.
    async fn connect_as(
        host_info: HandshakeInfo,
        limits: WireLimits,
        host: WireDeadlines,
        plugin: WireDeadlines,
    ) -> Self {
        let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
        let (host_r, host_w) = tokio::io::split(host_stream);
        let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);
        let info = handshake(&limits);
        let (host, plugin) = tokio::join!(
            RpcEndpoint::connect_host(host_r, host_w, EPOCH, host_info, limits.clone(), host),
            RpcEndpoint::accept_plugin(plugin_r, plugin_w, EPOCH, info, limits, plugin),
        );
        let plugin = plugin.expect("plugin accept");
        Self {
            host: host.expect("host connect"),
            invocations: plugin.take_incoming_invocations().unwrap(),
            plugin,
        }
    }

    async fn with_limits(limits: WireLimits) -> Self {
        Self::connect(limits, WireDeadlines::default(), WireDeadlines::default()).await
    }

    fn assert_open(&self) {
        assert_eq!(self.host.close_reason(), None);
        assert_eq!(self.plugin.close_reason(), None);
    }

    /// Prove that the connection still serves calls.
    async fn assert_serves_calls(&mut self) {
        let call = self.host.open_invocation(open_tool_list(0)).unwrap();
        let invocation = self.invocations.recv().await.expect("next Open");
        invocation.finish(raw_finish(b"alive")).await.unwrap();
        assert_eq!(call.wait_finish().await, Ok(raw_finish(b"alive")));
        self.assert_open();
    }
}

/// Host endpoint whose plugin is played by the test frame by frame.
struct RawPlugin {
    reader: ReadHalf<DuplexStream>,
    writer: WriteHalf<DuplexStream>,
}

impl RawPlugin {
    async fn connect(
        info: HandshakeInfo,
        deadlines: WireDeadlines,
        pipe_bytes: usize,
    ) -> (RpcEndpoint, Self) {
        let (host_stream, plugin_stream) = tokio::io::duplex(pipe_bytes);
        let (host_r, host_w) = tokio::io::split(host_stream);
        let (reader, writer) = tokio::io::split(plugin_stream);
        let mut raw = Self { reader, writer };
        let limits = WireLimits::default();
        let (host, ()) = tokio::join!(
            RpcEndpoint::connect_host(
                host_r,
                host_w,
                EPOCH,
                handshake(&limits),
                limits.clone(),
                deadlines
            ),
            async {
                let hello = Body::Hello(proto::Hello { info: Some(info) });
                let frame = envelope(0, 0, hello);
                let (sent, received) = tokio::join!(
                    write_frame(&mut raw.writer, &frame, u32::MAX),
                    read_frame(&mut raw.reader, u32::MAX),
                );
                sent.unwrap();
                received.unwrap().expect("host Hello");
            }
        );
        (host.expect("host connect"), raw)
    }

    async fn connect_default() -> (RpcEndpoint, Self) {
        Self::connect(
            handshake(&WireLimits::default()),
            WireDeadlines::default(),
            64 * 1024,
        )
        .await
    }

    async fn try_send(&mut self, frame: &Envelope) -> Result<usize, WireError> {
        write_frame(&mut self.writer, frame, u32::MAX).await
    }

    async fn send(&mut self, frame: &Envelope) {
        self.try_send(frame).await.unwrap();
    }

    async fn receive(&mut self) -> Envelope {
        read_frame(&mut self.reader, u32::MAX)
            .await
            .unwrap()
            .expect("frame from the host")
            .0
    }
}

/// Handshake of a tool binary that was built before wire protocol version 2.
fn old_handshake() -> HandshakeInfo {
    HandshakeInfo {
        rpc_protocol_semver: "0.1.0".into(),
        max_wire_protocol_version: 0,
        ..handshake(&WireLimits::default())
    }
}

fn envelope(request_id: u64, sequence: u64, body: Body) -> Envelope {
    Envelope {
        connection_epoch: EPOCH.as_u64(),
        request_id,
        parent_request_id: 0,
        stream_id: request_id,
        sequence,
        body: Some(body),
    }
}

fn chunk(bytes: usize) -> proto::Data {
    proto::Data {
        payload: Some(data::Payload::Chunk(vec![1; bytes])),
    }
}

fn raw_finish(payload: &[u8]) -> proto::Finish {
    proto::Finish {
        payload: Some(finish::Payload::RawPayload(payload.to_vec())),
    }
}

fn stream_fault(code: WireFaultCode) -> Body {
    Body::Fault(proto::Fault {
        code: code as i32,
        message: "failed".into(),
        fatal: false,
    })
}

fn fs_read_call() -> host_call::Payload {
    host_call::Payload::FsRead(proto::HostFsReadRequest {
        root_handle: "workspace".into(),
        relative_path: "secret.txt".into(),
        offset: 0,
        max_bytes: 16,
        lease_epoch: 1,
        policy_epoch: 1,
        capability_epoch: 1,
    })
}

async fn closed_with(endpoint: &RpcEndpoint) -> WireError {
    tokio::time::timeout(PATIENCE, endpoint.closed())
        .await
        .expect("the endpoint must close")
}

#[tokio::test]
async fn many_small_progress_frames_never_end_the_connection() {
    let mut pair = Pair::with_limits(WireLimits::default()).await;
    let mut call = pair.host.open_invocation(open_tool_list(0)).unwrap();
    let invocation = pair.invocations.recv().await.unwrap();
    let sender = tokio::spawn(async move {
        for _ in 0..500 {
            invocation.send_data(chunk(1)).await.unwrap();
        }
        invocation.finish(raw_finish(b"done")).await.unwrap();
    });
    // The caller is slow, so the sender uses up its credit.
    tokio::time::sleep(Duration::from_millis(50)).await;
    pair.assert_open();

    let mut frames = 0;
    loop {
        match call.next_event().await.unwrap() {
            InvocationEvent::Data(_) => frames += 1,
            InvocationEvent::Terminal(result) => {
                assert_eq!(result, Ok(raw_finish(b"done")));
                break;
            }
        }
    }
    assert_eq!(frames, 500);
    assert_eq!(pair.host.outstanding_bytes(), 0);
    sender.await.unwrap();
    pair.assert_serves_calls().await;
}

#[tokio::test]
async fn an_old_peer_is_charged_only_the_encoded_size() {
    // The small pipe makes the host wait whenever it sends credit that the peer does not read.
    let (host, mut raw) = RawPlugin::connect(old_handshake(), WireDeadlines::default(), 256).await;
    assert_eq!(host.wire_version(), 1);
    let mut call = host.open_invocation(open_tool_list(0)).unwrap();
    let open = raw.receive().await;
    let Some(Body::Open(payload)) = &open.body else {
        panic!("expected Open, got {open:?}");
    };
    assert_eq!(payload.min_data_charge_bytes, 0);

    let peer = tokio::spawn(async move {
        for sequence in 0..1000 {
            raw.send(&envelope(open.request_id, sequence, Body::Data(chunk(1))))
                .await;
        }
        let finish = Body::Finish(raw_finish(b"done"));
        raw.send(&envelope(open.request_id, 1000, finish)).await;
        raw
    });
    let mut frames = 0;
    while let Some(event) = call.next_event().await {
        match event {
            InvocationEvent::Data(_) => frames += 1,
            InvocationEvent::Terminal(result) => assert_eq!(result, Ok(raw_finish(b"done"))),
        }
    }
    assert_eq!(frames, 1000);
    assert_eq!(host.close_reason(), None);
    drop(peer.await.unwrap());
}

#[tokio::test]
async fn an_old_peer_cannot_queue_many_frames() {
    let (host, mut raw) =
        RawPlugin::connect(old_handshake(), WireDeadlines::default(), 64 * 1024).await;
    // The caller does not read the progress.
    let _call = host.open_invocation(open_tool_list(0)).unwrap();
    raw.receive().await;
    let empty = proto::Data {
        payload: Some(data::Payload::ToolProgress(proto::ToolProgress::default())),
    };
    let mut sent = 0;
    while host.close_reason().is_none() && sent < 20_000 {
        let frame = envelope(1, sent, Body::Data(empty.clone()));
        if raw.try_send(&frame).await.is_err() {
            break;
        }
        sent += 1;
    }
    assert!(matches!(
        closed_with(&host).await,
        WireError::FlowControlViolation { .. }
    ));
    assert!(host.peak_outstanding_bytes() <= 16 * 1024);
}

#[tokio::test]
async fn windows_of_all_calls_fit_in_the_outstanding_limit() {
    let mut pair = Pair::with_limits(WireLimits {
        initial_stream_window_bytes: 512,
        max_outstanding_bytes: 1024,
        ..WireLimits::default()
    })
    .await;
    let first = pair.host.open_invocation(open_tool_list(0)).unwrap();
    let _second = pair.host.open_invocation(open_tool_list(0)).unwrap();
    assert!(matches!(
        pair.host.open_invocation(open_tool_list(0)),
        Err(WireError::Overload(_))
    ));
    pair.assert_open();

    let invocation = pair.invocations.recv().await.unwrap();
    let _other = pair.invocations.recv().await.unwrap();
    invocation.finish(raw_finish(b"done")).await.unwrap();
    first.wait_finish().await.unwrap();
    pair.assert_serves_calls().await;
}

#[tokio::test]
async fn a_frame_that_is_too_large_fails_only_its_call() {
    let mut pair = Pair::with_limits(WireLimits {
        max_frame_bytes: 4096,
        ..WireLimits::default()
    })
    .await;
    let too_large = |error: &WireError| matches!(error, WireError::FrameTooLarge { .. });

    // Request
    let open = proto::Open {
        method: "tool.invoke".into(),
        initial_window_bytes: 0,
        min_data_charge_bytes: 0,
        payload: Some(open::Payload::RawPayload(vec![0; 5000])),
    };
    assert!(too_large(&pair.host.open_invocation(open).err().unwrap()));

    // Progress
    let call = pair.host.open_invocation(open_tool_list(0)).unwrap();
    let invocation = pair.invocations.recv().await.unwrap();
    assert!(too_large(
        &invocation.send_data(chunk(5000)).await.unwrap_err()
    ));

    // Result
    let error = invocation.finish(raw_finish(&[0; 5000])).await.unwrap_err();
    assert!(too_large(&error));
    assert!(matches!(
        call.wait_finish().await,
        Err(WireError::RemoteFault {
            code: WireFaultCode::OutcomeUnknown,
            ..
        })
    ));

    // Error text
    let call = pair.host.open_invocation(open_tool_list(0)).unwrap();
    let invocation = pair.invocations.recv().await.unwrap();
    invocation
        .fail(WireFaultCode::NotFound, "é".repeat(5000))
        .unwrap();
    assert!(matches!(
        call.wait_finish().await,
        Err(WireError::RemoteFault {
            code: WireFaultCode::NotFound,
            ..
        })
    ));
    pair.assert_serves_calls().await;
}

#[tokio::test]
async fn an_old_host_gets_only_fault_codes_that_it_knows() {
    let mut pair = Pair::connect_as(
        old_handshake(),
        WireLimits::default(),
        WireDeadlines::default(),
        WireDeadlines::default(),
    )
    .await;
    let call = pair.host.open_invocation(open_tool_list(0)).unwrap();
    drop(pair.invocations.recv().await.unwrap());
    assert!(matches!(
        call.wait_finish().await,
        Err(WireError::RemoteFault {
            code: WireFaultCode::InternalError,
            ..
        })
    ));
    pair.assert_serves_calls().await;
}

/// A plugin with wire protocol version 1 refuses an unknown code and ends the connection.
#[tokio::test]
async fn an_old_plugin_gets_only_fault_codes_that_it_knows() {
    for (info, expected) in [
        (old_handshake(), WireFaultCode::InternalError),
        (
            handshake(&WireLimits::default()),
            WireFaultCode::OutcomeUnknown,
        ),
    ] {
        let (host, mut raw) = RawPlugin::connect(info, WireDeadlines::default(), 64 * 1024).await;
        let mut callbacks = host.take_incoming_callbacks().unwrap();
        let _call = host.open_invocation(open_tool_list(0)).unwrap();
        let parent_request_id = raw.receive().await.request_id;
        let call = Body::HostCall(proto::HostCall {
            op_kind: WireHostOpKind::FsRead as i32,
            callback_depth: 1,
            payload: Some(fs_read_call()),
        });
        raw.send(&Envelope {
            parent_request_id,
            ..envelope(2, 0, call)
        })
        .await;

        let callback = callbacks.recv().await.unwrap();
        callback
            .reply_error(WireFaultCode::OutcomeUnknown, "the broker is gone")
            .unwrap();
        let reply = raw.receive().await;
        assert!(
            matches!(
                &reply.body,
                Some(Body::HostReply(proto::HostReply {
                    result: Some(host_reply::Result::Error(error)),
                })) if error.code == expected as i32
            ),
            "{reply:?}"
        );
    }
}

#[tokio::test]
async fn a_reply_that_is_too_large_becomes_an_error_reply() {
    let mut pair = Pair::with_limits(WireLimits {
        max_frame_bytes: 4096,
        ..WireLimits::default()
    })
    .await;
    let mut callbacks = pair.host.take_incoming_callbacks().unwrap();
    let call = pair.host.open_invocation(open_tool_list(0)).unwrap();
    let invocation = pair.invocations.recv().await.unwrap();
    let (reply, sent) = tokio::join!(
        invocation.host_call(WireHostOpKind::FsRead, 1, fs_read_call()),
        async {
            let callback = callbacks.recv().await.unwrap();
            callback.reply(host_reply::Result::FsRead(proto::HostFsReadResponse {
                content: vec![0; 5000],
                eof: true,
                total_size: 5000,
            }))
        }
    );
    assert!(matches!(sent, Err(WireError::FrameTooLarge { .. })));
    assert!(matches!(
        reply.unwrap().result,
        Some(host_reply::Result::Error(error)) if error.code == WireFaultCode::FrameTooLarge as i32
    ));
    invocation.finish(raw_finish(b"done")).await.unwrap();
    call.wait_finish().await.unwrap();
    pair.assert_serves_calls().await;
}

#[tokio::test]
async fn a_cancelled_call_gets_no_host_content() {
    let mut pair = Pair::with_limits(WireLimits::default()).await;
    let mut callbacks = pair.host.take_incoming_callbacks().unwrap();
    let call = pair.host.open_invocation(open_tool_list(0)).unwrap();
    let invocation = pair.invocations.recv().await.unwrap();

    let plugin = async {
        let reply = invocation
            .host_call(WireHostOpKind::FsRead, 1, fs_read_call())
            .await
            .unwrap();
        invocation
            .fail(WireFaultCode::Cancelled, "cancelled")
            .unwrap();
        reply
    };
    let host = async {
        // The broker has started the read when the call is cancelled.
        let callback = callbacks.recv().await.unwrap();
        tokio::join!(call.cancel("stop"), async {
            while callback.is_parent_active() {
                tokio::task::yield_now().await;
            }
            callback
                .reply(host_reply::Result::FsRead(proto::HostFsReadResponse {
                    content: b"secret".to_vec(),
                    eof: true,
                    total_size: 6,
                }))
                .unwrap();
        })
    };
    let (reply, (cancelled, ())) = tokio::join!(plugin, host);
    assert!(matches!(
        reply.result,
        Some(host_reply::Result::Error(error))
            if error.code == WireFaultCode::CapabilityDenied as i32
    ));
    cancelled.unwrap();
    pair.assert_serves_calls().await;
}

#[tokio::test]
async fn an_unanswered_callback_closes_the_connection_from_the_host() {
    let host_deadlines = WireDeadlines {
        callback_deadline: Duration::from_millis(50),
        ..WireDeadlines::default()
    };
    let mut pair = Pair::connect(
        WireLimits::default(),
        host_deadlines,
        WireDeadlines::default(),
    )
    .await;
    let mut callbacks = pair.host.take_incoming_callbacks().unwrap();
    let mut call = pair.host.open_invocation(open_tool_list(0)).unwrap();
    let invocation = pair.invocations.recv().await.unwrap();
    let plugin = tokio::spawn(async move {
        invocation
            .host_call(WireHostOpKind::FsRead, 1, fs_read_call())
            .await
    });
    let _unanswered = callbacks.recv().await.unwrap();

    assert!(matches!(
        closed_with(&pair.host).await,
        WireError::CallbackDeadlineExceeded { .. }
    ));
    assert!(matches!(
        call.next_event().await,
        Some(InvocationEvent::Terminal(Err(
            WireError::CallbackDeadlineExceeded { .. }
        )))
    ));
    assert!(call.connection_lost());
    assert!(plugin.await.unwrap().is_err());
}

#[tokio::test]
async fn a_dropped_callback_is_answered_with_an_error() {
    let mut pair = Pair::with_limits(WireLimits::default()).await;
    let mut callbacks = pair.host.take_incoming_callbacks().unwrap();
    let call = pair.host.open_invocation(open_tool_list(0)).unwrap();
    let invocation = pair.invocations.recv().await.unwrap();
    let (reply, ()) = tokio::join!(
        invocation.host_call(WireHostOpKind::FsRead, 1, fs_read_call()),
        async { drop(callbacks.recv().await.unwrap()) }
    );
    assert!(matches!(
        reply.unwrap().result,
        Some(host_reply::Result::Error(_))
    ));
    invocation.finish(raw_finish(b"done")).await.unwrap();
    call.wait_finish().await.unwrap();
    pair.assert_serves_calls().await;
}

// Paused time advances only when every task waits, so the short deadline does not race the test.
#[tokio::test(start_paused = true)]
async fn a_dropped_call_must_still_end_within_the_cancel_deadline() {
    let deadlines = WireDeadlines {
        cancel_deadline: Duration::from_millis(50),
        ..WireDeadlines::default()
    };
    let (host, mut raw) =
        RawPlugin::connect(handshake(&WireLimits::default()), deadlines, 64 * 1024).await;

    // A peer that ends the call in time keeps the connection.
    drop(host.open_invocation(open_tool_list(0)).unwrap());
    let open = raw.receive().await;
    assert!(matches!(raw.receive().await.body, Some(Body::Cancel(_))));
    let fault = stream_fault(WireFaultCode::Cancelled);
    raw.send(&envelope(open.request_id, 0, fault)).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(host.close_reason(), None);

    // An acknowledgement alone does not end the call.
    drop(host.open_invocation(open_tool_list(0)).unwrap());
    let open = raw.receive().await;
    let ack = Body::CancelAck(proto::CancelAck {
        non_execution_proof: WireNonExecutionProof::None as i32,
        detail: String::new(),
    });
    raw.send(&envelope(open.request_id, 0, ack)).await;
    assert_eq!(
        closed_with(&host).await,
        WireError::CancelDeadlineExceeded {
            request_id: open.request_id
        }
    );
    // The future is ready at once when the endpoint is already closed.
    closed_with(&host).await;
}

#[tokio::test]
async fn frames_that_contradict_the_stream_state_close_the_connection() {
    let ack = Body::CancelAck(proto::CancelAck {
        non_execution_proof: WireNonExecutionProof::PreDispatchRejected as i32,
        detail: String::new(),
    });
    let wrong_stream = Envelope {
        stream_id: 7,
        ..envelope(1, 0, Body::Finish(raw_finish(b"done")))
    };
    for (rule, frame) in [
        ("CancelAck without Cancel", envelope(1, 0, ack)),
        ("stream_id is the request_id", wrong_stream),
        (
            "Fault has the next sequence",
            envelope(1, 3, stream_fault(WireFaultCode::InternalError)),
        ),
    ] {
        let (host, mut raw) = RawPlugin::connect_default().await;
        let _call = host.open_invocation(open_tool_list(0)).unwrap();
        assert_eq!(raw.receive().await.request_id, 1);
        raw.send(&frame).await;
        assert!(
            matches!(closed_with(&host).await, WireError::ProtocolViolation(_)),
            "{rule}"
        );
        // The peer is told why.
        let fault = raw.receive().await;
        assert!(
            matches!(&fault.body, Some(Body::Fault(fault)) if fault.fatal),
            "{rule}: {fault:?}"
        );
    }
}

#[tokio::test]
async fn an_old_peer_may_skip_sequence_numbers_before_a_fault() {
    let (host, mut raw) =
        RawPlugin::connect(old_handshake(), WireDeadlines::default(), 64 * 1024).await;
    let call = host.open_invocation(open_tool_list(0)).unwrap();
    raw.receive().await;
    raw.send(&envelope(1, 3, stream_fault(WireFaultCode::NotFound)))
        .await;
    assert!(matches!(
        call.wait_finish().await,
        Err(WireError::RemoteFault {
            code: WireFaultCode::NotFound,
            ..
        })
    ));
    assert_eq!(host.close_reason(), None);
}

#[tokio::test]
async fn a_full_control_queue_sends_a_fault() {
    let limits = WireLimits::default();
    let (host_stream, plugin_stream) = tokio::io::duplex(256);
    let (mut host_r, mut host_w) = tokio::io::split(host_stream);
    let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);
    let info = handshake(&limits);
    let hello = envelope(
        0,
        0,
        Body::Hello(proto::Hello {
            info: Some(info.clone()),
        }),
    );
    let (plugin, sent, received) = tokio::join!(
        RpcEndpoint::accept_plugin(
            plugin_r,
            plugin_w,
            EPOCH,
            info,
            limits,
            WireDeadlines::default()
        ),
        write_frame(&mut host_w, &hello, u32::MAX),
        read_frame(&mut host_r, u32::MAX),
    );
    let plugin = plugin.unwrap();
    sent.unwrap();
    received.unwrap().unwrap();
    let mut invocations = plugin.take_incoming_invocations().unwrap();
    write_frame(
        &mut host_w,
        &envelope(1, 0, Body::Open(open_tool_list(1024))),
        u32::MAX,
    )
    .await
    .unwrap();
    let invocation = invocations.recv().await.unwrap();

    // The host does not read, so the queue fills up.
    let error = (0..10_000)
        .find_map(|_| {
            invocation
                .send_cancel_ack(WireNonExecutionProof::None, "")
                .err()
        })
        .expect("the queue is bounded");
    assert_eq!(error, WireError::ControlQueueBackpressure);
    assert_eq!(closed_with(&plugin).await, error);

    let mut last = None;
    while let Ok(Some((frame, _))) = read_frame(&mut host_r, u32::MAX).await {
        last = frame.body;
    }
    assert!(
        matches!(&last, Some(Body::Fault(fault)) if fault.fatal && fault.code == WireFaultCode::Overload as i32),
        "{last:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn ending_an_invocation_wakes_blocked_helpers_without_closing_the_connection() {
    for finish_normally in [false, true] {
        let limits = WireLimits {
            initial_stream_window_bytes: 1024,
            stream_rx_queue_capacity: 4,
            ..WireLimits::default()
        };
        let plugin_deadlines = WireDeadlines {
            write_deadline: Duration::from_millis(150),
            ..WireDeadlines::default()
        };
        let mut pair = Pair::connect(limits, WireDeadlines::default(), plugin_deadlines).await;

        let call = pair.host.open_invocation(open_tool_list(0)).unwrap();
        let sibling = pair.host.open_invocation(open_tool_list(0)).unwrap();
        let invocation = pair.invocations.recv().await.unwrap();
        let sibling_invocation = pair.invocations.recv().await.unwrap();
        let ctx = invocation.context_handle();

        // Fill the 1 KiB window (4 frames * 256-byte min charge) without the host draining `call`.
        for _ in 0..4 {
            ctx.send_data(chunk(1)).await.unwrap();
        }

        let send_ctx = ctx.clone();
        let blocked_send = tokio::spawn(async move { send_ctx.send_data(chunk(1)).await });
        let cancel_ctx = ctx.clone();
        let blocked_cancel = tokio::spawn(async move { cancel_ctx.cancelled().await });

        // Let both helpers register their notifications and park before ending the stream.
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!blocked_send.is_finished());
        assert!(!blocked_cancel.is_finished());

        if finish_normally {
            invocation.finish(raw_finish(b"done")).await.unwrap();
        } else {
            invocation
                .fail(WireFaultCode::InternalError, "ended locally")
                .unwrap();
        }

        let send_result = tokio::time::timeout(Duration::from_millis(50), blocked_send)
            .await
            .expect("send_data helper must wake as soon as the stream ends")
            .unwrap();
        assert!(
            matches!(send_result, Err(WireError::ConnectionClosed(_))),
            "finish_normally={finish_normally}: {send_result:?}"
        );
        tokio::time::timeout(Duration::from_millis(50), blocked_cancel)
            .await
            .expect("cancelled() helper must wake as soon as the stream ends")
            .unwrap();

        // Advance well past `write_deadline` to prove no stale timer tears down the connection.
        tokio::time::sleep(Duration::from_millis(300)).await;
        pair.assert_open();

        if finish_normally {
            assert_eq!(call.wait_finish().await, Ok(raw_finish(b"done")));
        } else {
            assert!(matches!(
                call.wait_finish().await,
                Err(WireError::RemoteFault {
                    code: WireFaultCode::InternalError,
                    ..
                })
            ));
        }

        sibling_invocation
            .finish(raw_finish(b"sibling ok"))
            .await
            .unwrap();
        assert_eq!(sibling.wait_finish().await, Ok(raw_finish(b"sibling ok")));
        pair.assert_serves_calls().await;
    }
}

#[tokio::test(start_paused = true)]
async fn host_call_queued_before_stream_ends_is_not_sent_to_the_host() {
    let limits = WireLimits::default();
    let plugin_deadlines = WireDeadlines {
        callback_deadline: Duration::from_millis(150),
        ..WireDeadlines::default()
    };
    let (host_stream, plugin_stream) = tokio::io::duplex(64);
    let (mut host_r, mut host_w) = tokio::io::split(host_stream);
    let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);
    let info = handshake(&limits);
    let hello = envelope(
        0,
        0,
        Body::Hello(proto::Hello {
            info: Some(info.clone()),
        }),
    );
    let (plugin, sent, received) = tokio::join!(
        RpcEndpoint::accept_plugin(plugin_r, plugin_w, EPOCH, info, limits, plugin_deadlines),
        write_frame(&mut host_w, &hello, u32::MAX),
        read_frame(&mut host_r, u32::MAX),
    );
    let plugin = plugin.unwrap();
    sent.unwrap();
    received.unwrap().unwrap();
    let mut invocations = plugin.take_incoming_invocations().unwrap();

    for request_id in [1, 3] {
        write_frame(
            &mut host_w,
            &envelope(request_id, 0, Body::Open(open_tool_list(8192))),
            u32::MAX,
        )
        .await
        .unwrap();
    }
    let inv1 = invocations.recv().await.unwrap();
    let inv3 = invocations.recv().await.unwrap();
    let ctx1 = inv1.context_handle();

    // Fill the tiny 64-byte duplex pipe on sibling stream 3 so the plugin writer pauses inside
    // `write_frame` while `host_call` and `fail()` both enqueue onto `control_tx`.
    inv3.send_data(chunk(128)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;

    let pending_host_call = tokio::spawn(async move {
        ctx1.host_call(WireHostOpKind::FsRead, 1, fs_read_call())
            .await
    });
    tokio::time::sleep(Duration::from_millis(10)).await;

    inv1.fail(WireFaultCode::InternalError, "ended locally")
        .unwrap();

    // Drain frames on the host until stream 1's Fault arrives; no orphan HostCall may leave.
    let mut saw_fault = false;
    while !saw_fault {
        let (frame, _) = read_frame(&mut host_r, u32::MAX).await.unwrap().unwrap();
        match frame.body {
            Some(Body::HostCall(_)) => {
                panic!("terminated parent stream must not transmit a queued HostCall: {frame:?}");
            }
            Some(Body::Fault(fault)) if frame.request_id == 1 && !fault.fatal => {
                saw_fault = true;
            }
            _ => {}
        }
    }

    let cb_result = tokio::time::timeout(Duration::from_millis(50), pending_host_call)
        .await
        .expect("dropped orphan HostCall must fail locally without waiting for callback_deadline")
        .unwrap();
    assert!(
        matches!(cb_result, Err(WireError::ConnectionClosed(_))),
        "{cb_result:?}"
    );

    // Advance well past `callback_deadline` to prove the connection stays open for sibling stream 3.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(plugin.close_reason(), None);

    let (finish_res, ()) = tokio::join!(inv3.finish(raw_finish(b"sibling ok")), async {
        loop {
            let (frame, _) = read_frame(&mut host_r, u32::MAX).await.unwrap().unwrap();
            if matches!(frame.body, Some(Body::Finish(_))) && frame.request_id == 3 {
                break;
            }
        }
    });
    finish_res.unwrap();
    assert_eq!(plugin.close_reason(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_host_call_and_stream_termination_keeps_sibling_calls_open() {
    let mut pair = Pair::with_limits(WireLimits::default()).await;
    let mut callbacks = pair.host.take_incoming_callbacks().unwrap();
    let callback_handler = tokio::spawn(async move {
        while let Some(callback) = callbacks.recv().await {
            let _ = callback.reply_error(WireFaultCode::CapabilityDenied, "denied");
        }
    });

    let sibling = pair.host.open_invocation(open_tool_list(0)).unwrap();
    let sibling_inv = pair.invocations.recv().await.unwrap();

    for round in 0..80_u32 {
        let call = pair.host.open_invocation(open_tool_list(0)).unwrap();
        let inv = pair.invocations.recv().await.unwrap();
        let ctx = inv.context_handle();

        let caller = tokio::spawn(async move {
            ctx.host_call(WireHostOpKind::FsRead, 1, fs_read_call())
                .await
        });
        let ender = tokio::spawn(async move {
            match round % 3 {
                0 => {
                    let _ = inv.fail(WireFaultCode::InternalError, "race fail");
                }
                1 => {
                    let _ = inv.finish(raw_finish(b"race finish")).await;
                }
                _ => drop(inv),
            }
        });

        let (cb_res, end_res) = tokio::join!(caller, ender);
        end_res.unwrap();
        let cb_res = cb_res.unwrap();
        assert!(
            !matches!(cb_res, Err(WireError::CallbackDeadlineExceeded { .. })),
            "round {round}: {cb_res:?}"
        );
        let _ = call.wait_finish().await;
        pair.assert_open();
    }

    sibling_inv.finish(raw_finish(b"sibling ok")).await.unwrap();
    assert_eq!(sibling.wait_finish().await, Ok(raw_finish(b"sibling ok")));
    pair.assert_serves_calls().await;
    drop(pair);
    callback_handler.await.unwrap();
}

// ============================================================================
// The same rules seen through the tool client and server
// ============================================================================

/// Returns what its `mode` argument asks for.
struct ModeTool;

#[async_trait]
impl Tool for ModeTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: "mode".into(),
            description: "Returns what its mode asks for".into(),
            input_schema_json: serde_json::json!({ "type": "object" }),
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
        match invocation
            .arguments_json
            .get("mode")
            .and_then(|mode| mode.as_str())
        {
            // Each NUL byte is six bytes long in JSON.
            Some("large output") => Ok(ToolOutput::text("\0".repeat(256 * 1024))),
            Some("many blocks") => Ok(ToolOutput {
                content_blocks: vec![
                    ContentBlock::Text { text: "a".into() };
                    MAX_CONTENT_BLOCKS + 1
                ],
                ..ToolOutput::text("")
            }),
            Some("read") => {
                let reply = ctx
                    .host_caps
                    .fs_read(HostFsReadRequest {
                        root_handle: ResourceHandleId::new("workspace")?,
                        relative_path: RelativeResourcePath::parse("large.bin")?,
                        offset: 0,
                        max_bytes: 4 * 1024 * 1024,
                        lease_epoch: LeaseEpoch::initial(),
                        policy_epoch: PolicyEpoch::initial(),
                        capability_epoch: CapabilityEpoch::initial(),
                    })
                    .await?;
                Ok(ToolOutput::text(format!(
                    "{} {}",
                    reply.content.len() > 1_000_000,
                    reply.eof
                )))
            }
            _ => Ok(ToolOutput::text("ok")),
        }
    }
}

/// Broker with one endless file.
struct EndlessFile;

#[async_trait]
impl HostCapProxy for EndlessFile {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        Ok(HostFsReadResponse {
            content: vec![b'x'; req.max_bytes as usize],
            eof: false,
            total_size: u64::MAX,
        })
    }

    async fn fs_list(&self, _req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        Err(SdkError::NotFound("no directories".into()))
    }
}

fn mode_call(mode: &str) -> ToolInvocation {
    let root_handle = ResourceHandleId::new("workspace").unwrap();
    ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: "mode".into(),
        arguments_json: serde_json::json!({ "mode": mode }),
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: Some(AuthorizationBinding {
            module_digest: ArtifactDigest::sha256_of(b"module"),
            tool_id: "mode".into(),
            finalized_op_digest: ContentDigest::sha256_of(b"op"),
            resolved_resource_ids: vec![root_handle.clone()],
            logical_call_id: LogicalCallId::initial(),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        }),
        granted_capabilities: vec![CapabilitySpec::FsRead {
            root_handle,
            subpath: None,
            constraints: FsConstraints {
                max_read_bytes: None,
                allow_list_dir: false,
                allow_subdirectories: true,
                allowed_extensions: Vec::new(),
            },
        }],
    }
}

#[tokio::test]
async fn large_results_and_reads_keep_the_tool_usable() {
    let limits = WireLimits::default();
    let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);
    let server = RpcToolServer::new(handshake(&limits)).with_tool(Arc::new(ModeTool));
    let server = tokio::spawn(server.serve(plugin_r, plugin_w, EPOCH));
    let client = RpcToolClient::connect(
        host_r,
        host_w,
        EPOCH,
        handshake(&limits),
        Arc::new(EndlessFile),
        limits,
        WireDeadlines::default(),
    )
    .await
    .unwrap();

    for mode in ["large output", "many blocks"] {
        let error = client.invoke_tool(mode_call(mode)).await.unwrap_err();
        assert!(
            matches!(
                error,
                SdkError::Wire(WireError::RemoteFault {
                    code: WireFaultCode::OutcomeUnknown,
                    ..
                })
            ),
            "{mode}: {error:?}"
        );
    }
    // The host shortens a read that would not fit in one reply.
    assert_eq!(
        client.invoke_tool(mode_call("read")).await,
        Ok(ToolOutput::text("true false"))
    );
    assert_eq!(client.endpoint().close_reason(), None);

    client.shutdown();
    drop(client);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_lost_connection_is_not_reported_as_a_failed_call() {
    let connect = |stream: DuplexStream| async move {
        let (reader, writer) = tokio::io::split(stream);
        let limits = WireLimits::default();
        RpcToolClient::connect(
            reader,
            writer,
            EPOCH,
            handshake(&limits),
            Arc::new(DenyAllHostCapProxy::new("no host access")),
            limits,
            WireDeadlines::default(),
        )
        .await
        .unwrap()
    };
    let fatal = Body::Fault(proto::Fault {
        code: WireFaultCode::InternalError as i32,
        message: "crashed".into(),
        fatal: true,
    });
    let bad_sequence = Body::Finish(raw_finish(b"done"));
    for (ending, frame, lost) in [
        ("end of file", None, true),
        ("fatal fault", Some(envelope(1, 0, fatal)), true),
        ("broken protocol", Some(envelope(1, 9, bad_sequence)), true),
        (
            "fault of the call",
            Some(envelope(1, 0, stream_fault(WireFaultCode::InternalError))),
            false,
        ),
    ] {
        let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
        let (mut reader, mut writer) = tokio::io::split(plugin_stream);
        let peer = tokio::spawn(async move {
            let info = handshake(&WireLimits::default());
            let hello = envelope(0, 0, Body::Hello(proto::Hello { info: Some(info) }));
            write_frame(&mut writer, &hello, u32::MAX).await.unwrap();
            read_frame(&mut reader, u32::MAX).await.unwrap().unwrap();
            read_frame(&mut reader, u32::MAX).await.unwrap().unwrap();
            if let Some(frame) = frame {
                write_frame(&mut writer, &frame, u32::MAX).await.unwrap();
            }
        });
        let client = connect(host_stream).await;
        let error = client.invoke_tool(mode_call("ok")).await.unwrap_err();
        assert_eq!(
            matches!(error, SdkError::ConnectionLost(_)),
            lost,
            "{ending}: {error:?}"
        );
        // The next call is refused before it is sent, so its outcome is certain.
        if lost {
            assert_eq!(error.to_wire_fault_code(), WireFaultCode::OutcomeUnknown);
            assert!(matches!(
                client.invoke_tool(mode_call("ok")).await,
                Err(SdkError::Wire(_))
            ));
        }
        peer.await.unwrap();
    }
}

#[tokio::test]
async fn progress_updates_always_keep_the_host_logical_call_id() {
    let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (mut peer_r, mut peer_w) = tokio::io::split(plugin_stream);
    let limits = WireLimits::default();

    let peer = tokio::spawn(async move {
        let info = handshake(&WireLimits::default());
        let hello = envelope(0, 0, Body::Hello(proto::Hello { info: Some(info) }));
        write_frame(&mut peer_w, &hello, u32::MAX).await.unwrap();
        read_frame(&mut peer_r, u32::MAX).await.unwrap().unwrap();

        let (open_a, _) = read_frame(&mut peer_r, u32::MAX).await.unwrap().unwrap();
        let (open_b, _) = read_frame(&mut peer_r, u32::MAX).await.unwrap().unwrap();

        // Untrusted plugin tries to spoof sibling call 11, an unseen synthetic call 9999,
        // and an unset zero ID on stream A (host-assigned LogicalCallId(10)).
        let forged_frames = [
            (0, 11, "forged sibling progress"),
            (1, 9999, "forged synthetic progress"),
            (2, 0, "unset call id progress"),
        ];
        for (sequence, spoofed_id, message) in forged_frames {
            let progress = Body::Data(proto::Data {
                payload: Some(data::Payload::ToolProgress(proto::ToolProgress {
                    logical_call_id: spoofed_id,
                    message: message.into(),
                    bytes_processed: 4,
                    total_bytes: 8,
                    chunk: b"ab".to_vec(),
                })),
            });
            write_frame(
                &mut peer_w,
                &envelope(open_a.request_id, sequence, progress),
                u32::MAX,
            )
            .await
            .unwrap();
        }
        let finish_a = Body::Finish(proto::Finish {
            payload: Some(finish::Payload::ToolResult(
                tool_output_to_wire(LogicalCallId::new(11), &ToolOutput::text("a")).unwrap(),
            )),
        });
        write_frame(
            &mut peer_w,
            &envelope(open_a.request_id, 3, finish_a),
            u32::MAX,
        )
        .await
        .unwrap();

        let progress_b = Body::Data(proto::Data {
            payload: Some(data::Payload::ToolProgress(proto::ToolProgress {
                logical_call_id: 11,
                message: "real sibling progress".into(),
                bytes_processed: 1,
                total_bytes: 1,
                chunk: Vec::new(),
            })),
        });
        write_frame(
            &mut peer_w,
            &envelope(open_b.request_id, 0, progress_b),
            u32::MAX,
        )
        .await
        .unwrap();
        let finish_b = Body::Finish(proto::Finish {
            payload: Some(finish::Payload::ToolResult(
                tool_output_to_wire(LogicalCallId::new(11), &ToolOutput::text("b")).unwrap(),
            )),
        });
        write_frame(
            &mut peer_w,
            &envelope(open_b.request_id, 1, finish_b),
            u32::MAX,
        )
        .await
        .unwrap();
        (peer_r, peer_w)
    });

    let client = RpcToolClient::connect(
        host_r,
        host_w,
        EPOCH,
        handshake(&limits),
        Arc::new(DenyAllHostCapProxy::new("no host access")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .unwrap();

    let call_a = ToolInvocation {
        logical_call_id: LogicalCallId::new(10),
        ..mode_call("ok")
    };
    let call_b = ToolInvocation {
        logical_call_id: LogicalCallId::new(11),
        ..mode_call("ok")
    };

    let mut stream_a = client.invoke_tool_streaming(call_a).await.unwrap();
    let mut stream_b = client.invoke_tool_streaming(call_b).await.unwrap();

    let mut observed_a = Vec::new();
    while let Some(event) = stream_a.next_event().await {
        match event {
            ToolStreamEvent::Progress { update, chunk } => {
                assert_eq!(update.logical_call_id, LogicalCallId::new(10));
                assert_eq!(chunk, b"ab");
                observed_a.push(update.message);
            }
            ToolStreamEvent::Terminal(result) => {
                assert_eq!(result, Ok(ToolOutput::text("a")));
            }
        }
    }
    assert_eq!(
        observed_a,
        vec![
            "forged sibling progress",
            "forged synthetic progress",
            "unset call id progress",
        ]
    );

    let mut observed_b = Vec::new();
    while let Some(event) = stream_b.next_event().await {
        match event {
            ToolStreamEvent::Progress { update, .. } => {
                assert_eq!(update.logical_call_id, LogicalCallId::new(11));
                observed_b.push(update.message);
            }
            ToolStreamEvent::Terminal(result) => {
                assert_eq!(result, Ok(ToolOutput::text("b")));
            }
        }
    }
    assert_eq!(observed_b, vec!["real sibling progress"]);
    assert_eq!(client.endpoint().close_reason(), None);

    drop(peer.await.unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_drained_wakes_promptly_under_concurrent_send_and_finish() {
    let limits = WireLimits {
        initial_stream_window_bytes: 4096,
        stream_rx_queue_capacity: 16,
        ..WireLimits::default()
    };
    let deadlines = WireDeadlines {
        write_deadline: Duration::from_millis(500),
        ..WireDeadlines::default()
    };
    let pair = Pair::connect(limits, deadlines.clone(), deadlines).await;

    let mut invocations = pair.invocations;
    let plugin_task = tokio::spawn(async move {
        let mut completed = 0usize;
        while let Some(invocation) = invocations.recv().await {
            invocation.send_data(chunk(1)).await.unwrap();
            invocation.finish(raw_finish(b"ok")).await.unwrap();
            completed += 1;
        }
        completed
    });

    for _ in 0..150 {
        let mut call = pair.host.open_invocation(open_tool_list(0)).unwrap();
        let data = tokio::time::timeout(Duration::from_secs(2), call.next_event())
            .await
            .expect("host must receive progress frame without deadline stall");
        assert!(matches!(data, Some(InvocationEvent::Data(_))));
        let finish = tokio::time::timeout(Duration::from_secs(2), call.wait_finish())
            .await
            .expect("plugin finish() must not lose data_drained wakeup")
            .unwrap();
        assert_eq!(finish, raw_finish(b"ok"));
    }

    assert_eq!(pair.host.close_reason(), None);
    assert_eq!(pair.plugin.close_reason(), None);
    drop(pair.host);
    drop(pair.plugin);
    let completed = tokio::time::timeout(Duration::from_secs(2), plugin_task)
        .await
        .expect("plugin task exits cleanly")
        .unwrap();
    assert_eq!(completed, 150);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flow_control_window_and_cancel_waiters_never_lose_concurrent_wakeups() {
    let limits = WireLimits {
        initial_stream_window_bytes: 512,
        stream_rx_queue_capacity: 2,
        ..WireLimits::default()
    };
    let deadlines = WireDeadlines {
        write_deadline: Duration::from_millis(500),
        ..WireDeadlines::default()
    };
    let mut pair = Pair::connect(limits, deadlines.clone(), deadlines).await;

    // 1. Concurrent window exhaustion + `WindowUpdate` credit return must never stall `send_data`.
    for _ in 0..60 {
        let mut call = pair.host.open_invocation(open_tool_list(0)).unwrap();
        let invocation = pair.invocations.recv().await.unwrap();
        let ctx = invocation.context_handle();

        // Fill the 2-frame window (2 * 256-byte min charge) so the third `send_data` must wait.
        ctx.send_data(chunk(1)).await.unwrap();
        ctx.send_data(chunk(1)).await.unwrap();

        let third_send = tokio::spawn(async move { ctx.send_data(chunk(1)).await });
        // Drain on the host concurrently so `WindowUpdate` races with `send_data`'s credit check.
        assert!(matches!(
            call.next_event().await,
            Some(InvocationEvent::Data(_))
        ));
        assert!(matches!(
            call.next_event().await,
            Some(InvocationEvent::Data(_))
        ));

        tokio::time::timeout(Duration::from_secs(2), third_send)
            .await
            .expect("send_data must not lose WindowUpdate wakeup")
            .unwrap()
            .unwrap();
        assert!(matches!(
            call.next_event().await,
            Some(InvocationEvent::Data(_))
        ));

        invocation.finish(raw_finish(b"credited")).await.unwrap();
        assert_eq!(call.wait_finish().await, Ok(raw_finish(b"credited")));
    }

    // 2. Concurrent `Cancel` must wake both `cancelled()` and blocked `send_data()` promptly.
    for _ in 0..60 {
        let call = pair.host.open_invocation(open_tool_list(0)).unwrap();
        let invocation = pair.invocations.recv().await.unwrap();
        let ctx = invocation.context_handle();

        ctx.send_data(chunk(1)).await.unwrap();
        ctx.send_data(chunk(1)).await.unwrap();

        let cancel_ctx = ctx.clone();
        let send_ctx = ctx.clone();
        let wait_cancel = tokio::spawn(async move { cancel_ctx.cancelled().await });
        let blocked_send = tokio::spawn(async move { send_ctx.send_data(chunk(1)).await });

        let cancel_handle = call.cancel_handle();
        let cancel_req =
            tokio::spawn(
                async move { cancel_handle.cancel("concurrent cancel wakeup check").await },
            );

        tokio::time::timeout(Duration::from_secs(2), wait_cancel)
            .await
            .expect("cancelled() must not lose concurrent Cancel wakeup")
            .unwrap();
        let send_res = tokio::time::timeout(Duration::from_secs(2), blocked_send)
            .await
            .expect("send_data() must not lose concurrent Cancel wakeup")
            .unwrap();
        assert!(
            matches!(send_res, Err(WireError::ConnectionClosed(_))),
            "expected ConnectionClosed on cancelled send_data, got {send_res:?}"
        );

        invocation
            .fail(WireFaultCode::Cancelled, "cancelled")
            .unwrap();
        let _ = call.wait_finish().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), cancel_req)
            .await
            .expect("cancel request resolves cleanly")
            .unwrap()
            .unwrap();
    }

    pair.assert_open();
    pair.assert_serves_calls().await;
}
