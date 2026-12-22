//! `oms-sdk` — Async Rust slot traits (`Provider`, `MemorySystem`, `Tool`, `SessionStore`,
//! `Middleware`, `HostCapProxy`, `HttpCredentialBroker`, `TrustedApprovalChannel`) and
//! ready-to-use `RpcToolServer` / `RpcToolClient` adapters (RFC-0001 §4.1–§4.4).

#![forbid(unsafe_code)]

pub mod error;
pub mod rpc_tool;
pub mod traits;

pub use error::SdkError;
pub use rpc_tool::{
    RpcToolClient, RpcToolServer, ToolInvocationStream, ToolStreamEvent, default_handshake_info,
};
pub use traits::{
    CancelSignal, HostCapProxy, HostFsDirEntry, HostFsListRequest, HostFsListResponse,
    HostFsReadRequest, HostFsReadResponse, HttpBrokerStreamResponse, HttpCredentialBroker,
    MemorySystem, Middleware, NoopProgressSink, ProgressReporter, ProgressSink, Provider,
    SessionStore, Tool, ToolExecutionContext, TrajectoryObserver, TrustedApprovalChannel,
};
