//! The `Hello` exchange: connection epoch, protocol versions and the limits of both sides.

use std::time::Duration;

use oms_contracts::{
    ConnectionEpoch, RPC_PROTOCOL_MIN_WIRE_VERSION, RPC_PROTOCOL_VERSION,
    RPC_PROTOCOL_WIRE_VERSION, check_compatible_version,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{
    error::WireError,
    framing::{read_frame, write_frame},
    limits::{EndpointRole, WireLimits},
    proto::{self, Envelope, HandshakeInfo, envelope::Body},
};

/// Smallest `max_frame_bytes` that either side may use.
const MIN_FRAME_LIMIT_BYTES: u32 = 256;

/// What both sides agreed on.
pub(super) struct Negotiated {
    pub(super) connection_epoch: ConnectionEpoch,
    pub(super) peer_info: HandshakeInfo,
    pub(super) wire_version: u32,
    pub(super) max_frame_bytes: u32,
    /// The local limits, with the concurrency limits lowered to those of the peer.
    pub(super) limits: WireLimits,
}

pub(super) async fn exchange_hello<R, W>(
    role: EndpointRole,
    reader: &mut R,
    writer: &mut W,
    connection_epoch: ConnectionEpoch,
    local_info: HandshakeInfo,
    limits: WireLimits,
    deadline: Duration,
) -> Result<Negotiated, WireError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    check_local_limits(&limits)?;

    // A plugin that was started without an epoch takes the one of the host.
    let adopt_epoch =
        role == EndpointRole::Plugin && connection_epoch == ConnectionEpoch::initial();
    let hello = |epoch: ConnectionEpoch| Envelope {
        connection_epoch: epoch.as_u64(),
        request_id: 0,
        parent_request_id: 0,
        stream_id: 0,
        sequence: 0,
        body: Some(Body::Hello(proto::Hello {
            info: Some(local_info.clone()),
        })),
    };

    let exchange = async {
        if adopt_epoch {
            let peer_hello = read_hello(reader, &limits).await?;
            let epoch = ConnectionEpoch::new(peer_hello.connection_epoch);
            if epoch < ConnectionEpoch::initial() {
                return Err(WireError::EpochMismatch {
                    expected: ConnectionEpoch::initial().as_u64(),
                    got: epoch.as_u64(),
                });
            }
            write_frame(writer, &hello(epoch), limits.max_frame_bytes).await?;
            Ok((epoch, peer_hello))
        } else {
            // Write and read concurrently, so small pipe buffers can never deadlock.
            let local_hello = hello(connection_epoch);
            let (write_res, read_res) = tokio::join!(
                write_frame(writer, &local_hello, limits.max_frame_bytes),
                read_hello(reader, &limits),
            );
            write_res?;
            Ok((connection_epoch, read_res?))
        }
    };
    let (connection_epoch, peer_hello) = tokio::time::timeout(deadline, exchange)
        .await
        .map_err(|_| WireError::HandshakeDeadlineExceeded)??;

    if peer_hello.connection_epoch != connection_epoch.as_u64() {
        return Err(WireError::EpochMismatch {
            expected: connection_epoch.as_u64(),
            got: peer_hello.connection_epoch,
        });
    }
    if peer_hello.request_id != 0 || peer_hello.stream_id != 0 {
        return Err(WireError::ProtocolViolation(
            "Hello frame must use request_id = 0 and stream_id = 0".into(),
        ));
    }
    let Some(Body::Hello(proto::Hello {
        info: Some(peer_info),
    })) = peer_hello.body
    else {
        return Err(WireError::ProtocolViolation(
            "first frame must be Hello with HandshakeInfo".into(),
        ));
    };

    let wire_version = negotiate_wire_version(&local_info, &peer_info)?;
    if peer_info.max_frame_bytes < MIN_FRAME_LIMIT_BYTES {
        return Err(WireError::ProtocolViolation(format!(
            "peer advertised max_frame_bytes < {MIN_FRAME_LIMIT_BYTES}"
        )));
    }

    Ok(Negotiated {
        connection_epoch,
        wire_version,
        max_frame_bytes: limits.max_frame_bytes.min(peer_info.max_frame_bytes),
        limits: WireLimits {
            max_concurrent_invocations: common_limit(
                limits.max_concurrent_invocations,
                peer_info.max_concurrent_invocations,
            ),
            max_concurrent_callbacks: common_limit(
                limits.max_concurrent_callbacks,
                peer_info.max_concurrent_callbacks,
            ),
            ..limits
        },
        peer_info,
    })
}

async fn read_hello<R>(reader: &mut R, limits: &WireLimits) -> Result<Envelope, WireError>
where
    R: AsyncRead + Unpin,
{
    let (hello, _frame_bytes) = read_frame(reader, limits.max_frame_bytes)
        .await?
        .ok_or(WireError::UnexpectedEof)?;
    Ok(hello)
}

fn check_local_limits(limits: &WireLimits) -> Result<(), WireError> {
    if limits.max_frame_bytes < MIN_FRAME_LIMIT_BYTES {
        return Err(WireError::ProtocolViolation(format!(
            "limits.max_frame_bytes must be >= {MIN_FRAME_LIMIT_BYTES}"
        )));
    }
    if limits.max_callback_depth == 0 {
        return Err(WireError::ProtocolViolation(
            "limits.max_callback_depth must be >= 1".into(),
        ));
    }
    if limits.initial_stream_window_bytes == 0 || limits.max_outstanding_bytes == 0 {
        return Err(WireError::ProtocolViolation(
            "limits.initial_stream_window_bytes and limits.max_outstanding_bytes must be >= 1"
                .into(),
        ));
    }
    Ok(())
}

/// The lower of both limits. A peer that sends 0 does not state one.
fn common_limit(local: usize, peer: u32) -> usize {
    if peer == 0 {
        local
    } else {
        local.min(peer as usize)
    }
}

/// Select the newest wire protocol version that both sides speak, and refuse a peer whose
/// protocol version is not compatible (RFC-0001 §4.1, R24).
pub fn negotiate_wire_version(
    local: &HandshakeInfo,
    peer: &HandshakeInfo,
) -> Result<u32, WireError> {
    check_compatible_version(
        "RPC protocol",
        &peer.rpc_protocol_semver,
        RPC_PROTOCOL_VERSION,
    )
    .map_err(|error| WireError::ProtocolViolation(error.to_string()))?;

    let newest = |info: &HandshakeInfo| {
        info.max_wire_protocol_version
            .max(info.wire_protocol_version)
    };
    let oldest = local
        .wire_protocol_version
        .max(peer.wire_protocol_version)
        .max(RPC_PROTOCOL_MIN_WIRE_VERSION);
    let selected = newest(local)
        .min(newest(peer))
        .min(RPC_PROTOCOL_WIRE_VERSION);
    if selected < oldest {
        return Err(WireError::ProtocolViolation(format!(
            "no common wire protocol version: this side speaks {} to {}, the peer speaks {} to {}",
            local.wire_protocol_version,
            newest(local),
            peer.wire_protocol_version,
            newest(peer)
        )));
    }
    Ok(selected)
}
