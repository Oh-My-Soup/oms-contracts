//! `oms-contracts` — Pure semantic domain types, version constants, manifests,
//! and security DTOs for OMS v2 (RFC-0001 v5).
//!
//! # Architectural Guarantees
//! - `#![forbid(unsafe_code)]`
//! - **Zero runtime dependencies**: NO Tokio, NO Wasmtime, NO raw OS paths where
//!   an opaque resource handle is required, NO closures.
//! - **WIT-compatible design**: bounded lists, explicit tagged enums, opaque
//!   handle identifiers (`ResourceHandleId`, `SecretHandleId`).
//! - **Independent Versioning**: manifest schema, RPC protocol, session schema,
//!   provider attachments, and all 6 slots are independently versioned (`0.x`).

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

pub mod authority;
pub mod authority_notice;
pub mod elicitation;
pub mod error;
pub mod frontend;
pub mod ids;
pub mod manifest;
pub mod memory;
pub mod model;
pub mod session_note;
pub mod snapcompact;
pub mod tool;
pub mod turn;
pub mod versions;
pub mod wit;

pub use authority::*;
pub use authority_notice::*;
pub use elicitation::*;
pub use error::ContractError;
pub use frontend::*;
pub use ids::*;
pub use manifest::*;
pub use memory::*;
pub use model::*;
pub use session_note::*;
pub use snapcompact::*;
pub use tool::*;
pub use turn::*;
pub use versions::*;
pub use wit::*;
