//! WIT / WebAssembly Component Model compatibility design constants & notes
//! (RFC-0001 §4.1, §4.3 — Phase 2 `oms-wit` readiness).
//!
//! All types in `oms-contracts` are designed to map cleanly onto WIT interfaces
//! without redesign in Phase 2 (`ConfinedComponent` via Wasmtime):
//!
//! 1. **Bounded Lists**: Every collection carried across a slot boundary has an
//!    explicit upper bound (`MAX_*` below) enforced during validation so component
//!    imports/exports cannot trigger unbounded allocations.
//! 2. **Explicit Tagged Enums**: All security-sensitive discriminants use explicit
//!    Rust enums (never bare strings or bitmasks without typed wrappers) and map
//!    1:1 to WIT `enum` / `variant` types and Protobuf fail-closed enums.
//! 3. **No Closures or Runtime Handles**: Zero `Fn`/`FnMut`, zero Tokio/Wasmtime
//!    types, zero raw OS paths (`PathBuf` / FDs) in capability specs; resources are
//!    referenced by opaque [`crate::ids::ResourceHandleId`] / [`crate::ids::SecretHandleId`],
//!    which directly correspond to WIT `resource` handles.
//! 4. **Deterministic Serialization**: Pure data structs with `serde` support;
//!    never rely on Protobuf canonicalization for cryptographic hashes.

/// Maximum number of `[[interfaces]]` entries allowed in a single `oms-module.toml`.
pub const MAX_INTERFACES_PER_MANIFEST: usize = 32;

/// Maximum number of capabilities allowed in a single grant or interface declaration.
pub const MAX_CAPABILITIES_PER_GRANT: usize = 128;

/// Maximum number of tools a single module may advertise.
pub const MAX_TOOLS_PER_MODULE: usize = 128;

/// Maximum number of content blocks in a single canonical message or tool output.
pub const MAX_CONTENT_BLOCKS: usize = 256;

/// Maximum number of artifacts returned by a single tool invocation.
pub const MAX_ARTIFACTS_PER_OUTPUT: usize = 64;

/// Maximum number of directory entries in a single brokered listing reply.
pub const MAX_DIR_ENTRIES_PER_REPLY: usize = 16 * 1024;

/// Maximum number of replay attachments attached to a single provider request plan.
pub const MAX_REPLAY_ATTACHMENTS: usize = 128;

/// Maximum number of stop sequences permitted in [`crate::SamplingParams`].
pub const MAX_STOP_SEQUENCES: usize = 16;

/// Maximum byte length of a single stop sequence in [`crate::SamplingParams`].
pub const MAX_STOP_SEQUENCE_BYTES: usize = 256;

/// Maximum byte length of a custom [`crate::ModelRoleSlug`].
pub const MAX_MODEL_ROLE_SLUG_LEN: usize = 64;

/// Maximum number of [`crate::SessionNote`] entries retained per session snapshot.
pub const MAX_SESSION_NOTES: usize = 64;

/// Maximum byte length of a single [`crate::SessionNote`] body.
pub const MAX_SESSION_NOTE_BODY_BYTES: usize = 16 * 1024;

/// Maximum byte length of a [`crate::ModelPresetName`].
pub const MAX_MODEL_PRESET_NAME_LEN: usize = 64;

/// Maximum byte length of a model identifier string in a [`crate::ModelPreset`].
pub const MAX_MODEL_ID_LEN: usize = 256;
