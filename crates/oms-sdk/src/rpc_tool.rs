//! Ready-to-use Protobuf RPC server (`RpcToolServer`) and host client (`RpcToolClient`)
//! for out-of-process Slot 3 tools (RFC-0001 §4.2, §4.4 Slot 3, Phase 1C).
//!
//! Supports full-duplex multiplexing, flow-controlled streaming progress, priority
//! cancellation, and mid-invocation `HostCall` callbacks (`fs_read` / `fs_list`)
//! backed by [`HostCapProxy`](crate::HostCapProxy).

mod client;
mod host_calls;
mod server;

use oms_contracts::{
    ContractSlot, RPC_PROTOCOL_MIN_WIRE_VERSION, RPC_PROTOCOL_VERSION, RPC_PROTOCOL_WIRE_VERSION,
    TrustClass,
};
use oms_wire::{
    WireLimits,
    proto::{HandshakeInfo, WireFaultCode},
    trust_class_to_wire,
};

pub use self::{
    client::{RpcToolClient, ToolInvocationStream, ToolStreamEvent},
    server::RpcToolServer,
};

/// Why a call fails, as the other side gets to know it.
struct CallFault {
    code: WireFaultCode,
    message: String,
}

impl CallFault {
    fn new(code: WireFaultCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Construct a validated [`HandshakeInfo`] populated from module metadata and [`WireLimits`].
pub fn default_handshake_info(
    module_id: impl Into<String>,
    module_version: impl Into<String>,
    trust_class: TrustClass,
    supported_slots: &[ContractSlot],
    limits: &WireLimits,
) -> HandshakeInfo {
    HandshakeInfo {
        wire_protocol_version: RPC_PROTOCOL_MIN_WIRE_VERSION,
        rpc_protocol_semver: RPC_PROTOCOL_VERSION.to_owned(),
        module_id: module_id.into(),
        module_version: module_version.into(),
        trust_class: trust_class_to_wire(trust_class) as i32,
        supported_slots: supported_slots
            .iter()
            .map(|slot| slot.slot_name().to_owned())
            .collect(),
        max_frame_bytes: limits.max_frame_bytes,
        initial_window_bytes: limits.initial_stream_window_bytes,
        max_concurrent_invocations: u32::try_from(limits.max_concurrent_invocations)
            .unwrap_or(u32::MAX),
        max_concurrent_callbacks: u32::try_from(limits.max_concurrent_callbacks)
            .unwrap_or(u32::MAX),
        max_callback_depth: limits.max_callback_depth,
        max_wire_protocol_version: RPC_PROTOCOL_WIRE_VERSION,
    }
}
