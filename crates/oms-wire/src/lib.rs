//! `oms-wire` — Length-prefixed Protobuf RPC schemas, fail-closed security enum
//! validation, pre-allocation frame limits, and deadlock-free multiplexed `RpcEndpoint`
//! (RFC-0001 §4.2, R17, B5).

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

/// Generated Protobuf types from `proto/oms_rpc_v1.proto`.
pub mod proto {
    #![allow(clippy::doc_markdown, reason = "generated code")]

    include!(concat!(env!("OUT_DIR"), "/oms.rpc.v1.rs"));
}

mod decode_limits;
pub mod endpoint;
pub mod error;
pub mod framing;
pub mod limits;
pub mod validation;

pub use decode_limits::{MAX_DECODED_JSON_BYTES, MAX_JSON_DEPTH};
pub use endpoint::{
    CancelOutcome, InboundInvocation, InboundInvocationContext, IncomingHostCall,
    InvocationCancelHandle, InvocationEvent, InvocationHandle, RpcEndpoint, negotiate_wire_version,
};
pub use error::WireError;
pub use framing::{data_charge_bytes, read_frame, write_frame, write_raw_framed_bytes};
pub use limits::{EndpointRole, WireDeadlines, WireLimits};
pub use validation::{
    approval_severity_from_wire, approval_severity_to_wire, mount_mode_from_wire,
    mount_mode_to_wire, open_tool_invoke, open_tool_list, scheduling_class_from_wire,
    scheduling_class_to_wire, speculation_class_from_wire, speculation_class_to_wire,
    tool_descriptor_from_wire, tool_descriptor_to_wire, tool_invocation_from_wire,
    tool_invocation_to_wire, tool_list_from_wire, tool_output_from_wire, tool_output_to_wire,
    trust_class_from_wire, trust_class_to_wire, validate_envelope, validate_wire_tool_descriptor,
};
