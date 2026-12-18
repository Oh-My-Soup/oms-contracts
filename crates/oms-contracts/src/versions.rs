//! Independent semantic versioning constants for OMS v2 (RFC-0001 §4.1, R24).
//!
//! Per RFC-0001, contract schemas remain `0.x` until at least two independent
//! implementations per slot and all cross-provider replay compatibility fixtures pass.
//! Each protocol, manifest schema, storage schema, attachment schema, and slot
//! interface is versioned independently.

use serde::{Deserialize, Serialize};

/// Schema version for `oms-module.toml` manifests.
pub const MANIFEST_SCHEMA_VERSION: &str = "0.1.0";

/// Semantic version of the native length-prefixed Protobuf RPC wire protocol.
pub const RPC_PROTOCOL_VERSION: &str = "0.1.0";

/// Numeric wire protocol version advertised in `HandshakeInfo`.
pub const RPC_PROTOCOL_WIRE_VERSION: u32 = 1;

/// Rust SDK source-level helper crate version.
pub const RUST_SDK_VERSION: &str = "0.1.0";

/// Slot 1 (`oms.provider`) contract version.
pub const SLOT_PROVIDER_VERSION: &str = "0.1.0";

/// Slot 2 (`oms.memory`) contract version.
pub const SLOT_MEMORY_VERSION: &str = "0.1.0";

/// Slot 3 (`oms.tool`) contract version.
pub const SLOT_TOOL_VERSION: &str = "0.1.0";

/// Slot 4 (`oms.storage`) contract version.
pub const SLOT_STORAGE_VERSION: &str = "0.1.0";

/// Slot 5 (`oms.middleware`) contract version.
pub const SLOT_MIDDLEWARE_VERSION: &str = "0.1.0";

/// Slot 6 (`oms.frontend`) contract version.
pub const SLOT_FRONTEND_VERSION: &str = "0.1.0";

/// Durable SQLite WAL session/journal/transcript schema version.
pub const SESSION_SCHEMA_VERSION: &str = "0.1.0";

/// Provider `ReplayAttachment` envelope format version.
pub const PROVIDER_ATTACHMENT_VERSION: &str = "0.1.0";

/// The 6 versioned modular slots defined by RFC-0001 §4.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractSlot {
    /// Slot 1: `oms.provider`
    Provider,
    /// Slot 2: `oms.memory`
    Memory,
    /// Slot 3: `oms.tool`
    Tool,
    /// Slot 4: `oms.storage`
    Storage,
    /// Slot 5: `oms.middleware`
    Middleware,
    /// Slot 6: `oms.frontend`
    Frontend,
}

impl ContractSlot {
    /// Canonical dot-separated slot identifier used in manifests and handshakes.
    pub const fn slot_name(self) -> &'static str {
        match self {
            Self::Provider => "oms.provider",
            Self::Memory => "oms.memory",
            Self::Tool => "oms.tool",
            Self::Storage => "oms.storage",
            Self::Middleware => "oms.middleware",
            Self::Frontend => "oms.frontend",
        }
    }

    /// Current semantic contract version string for this slot.
    pub const fn current_version_str(self) -> &'static str {
        match self {
            Self::Provider => SLOT_PROVIDER_VERSION,
            Self::Memory => SLOT_MEMORY_VERSION,
            Self::Tool => SLOT_TOOL_VERSION,
            Self::Storage => SLOT_STORAGE_VERSION,
            Self::Middleware => SLOT_MIDDLEWARE_VERSION,
            Self::Frontend => SLOT_FRONTEND_VERSION,
        }
    }

    /// Parse a canonical slot name (`"oms.tool"`, etc.) into a `ContractSlot`.
    pub fn from_slot_name(name: &str) -> Option<Self> {
        match name {
            "oms.provider" => Some(Self::Provider),
            "oms.memory" => Some(Self::Memory),
            "oms.tool" => Some(Self::Tool),
            "oms.storage" => Some(Self::Storage),
            "oms.middleware" => Some(Self::Middleware),
            "oms.frontend" => Some(Self::Frontend),
            _ => None,
        }
    }
}

impl std::fmt::Display for ContractSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.slot_name())
    }
}
