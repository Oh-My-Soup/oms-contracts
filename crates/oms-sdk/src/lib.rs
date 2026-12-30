//! `oms-sdk` — Async Rust slot traits (`Provider`, `MemorySystem`, `Tool`, `SessionStore`,
//! `Middleware`, `HostCapProxy`, `HttpCredentialBroker`, `TrustedApprovalChannel`) and
//! ready-to-use `RpcToolServer` / `RpcToolClient` adapters (RFC-0001 §4.1–§4.4).

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

pub mod clock;
pub mod contribution_resolver;
pub mod error;
pub mod fencing_epochs;
pub mod fs_grant;
pub mod hashline;
pub mod rpc_tool;
pub mod stdio_server;
pub mod terminal_text;
pub mod traits;

pub use clock::{Clock, FixedClock, SystemClock};
pub use contribution_resolver::{ContributionResolver, InMemoryContributionResolver};
pub use error::SdkError;
pub use fencing_epochs::{AtomicEpochProvider, EpochProvider, EpochSnapshot, StaticEpochProvider};
pub use rpc_tool::{
    RpcToolClient, RpcToolServer, ToolInvocationStream, ToolStreamEvent, default_handshake_info,
};
pub use stdio_server::{parse_connection_epoch, run_stdio_server};
pub use terminal_text::{is_bidi_control, sanitize_terminal_text};
pub use traits::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, HostCapProxy, HostFsDirEntry,
    HostFsEntryKind, HostFsGlobEntry, HostFsGlobRequest, HostFsGlobResponse, HostFsGrepMatch,
    HostFsGrepRequest, HostFsGrepResponse, HostFsListRequest, HostFsListResponse,
    HostFsReadRequest, HostFsReadResponse, HostFsRemoveRequest, HostFsRenameRequest,
    HostFsStatRequest, HostFsStatResponse, HostFsWriteRequest, HostFsWriteResponse,
    HttpBrokerStreamResponse, HttpCredentialBroker, MemorySystem, Middleware, NoopProgressSink,
    PinnedHttpBodyStream, PinnedHttpBodyWriter, PinnedHttpResponseHead, PinnedHttpResponseStream,
    PinnedHttpStreamChunk, PinnedHttpStreamError, PinnedHttpStreamFrame, ProgressReporter,
    ProgressSink, Provider, SessionStore, Tool, ToolExecutionContext, TrajectoryObserver,
    TrustedApprovalChannel,
};
