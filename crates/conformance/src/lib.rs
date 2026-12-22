//! Conformance checks for OMS modules that serve tools over native RPC.
//!
//! Module authors run them against their own binary:
//!
//! ```no_run
//! use oms_conformance::{ModuleCommand, check_module};
//!
//! # async fn example() {
//! let module = ModuleCommand::new("target/debug/my-tool")
//!     .with_sample_call("echo", serde_json::json!({ "text": "hello" }));
//! for check in check_module(&module).await {
//!     assert_eq!(check.result, Ok(()), "{}", check.name);
//! }
//! # }
//! ```
//!
//! In a real test the program is `env!("CARGO_BIN_EXE_<name>")`. The module runs with the rights of
//! the test process and not in the OMS sandbox. Each check starts it once, with
//! `--connection-epoch <n>` after the other arguments, as the OMS host does.
//!
//! The tests of this crate check the contracts, the wire protocol and the SDK themselves.

#![forbid(unsafe_code)]

mod checks;
mod connection;

pub use checks::{
    CheckResult, check_cancel, check_handshake, check_module, check_oversized_frame,
    check_sample_call, check_stale_epoch, check_tool_list, check_unknown_enum, check_unknown_tool,
};
pub use connection::{ConformanceError, ModuleCommand};
