//! Tool slot DTOs (RFC-0001 §4.4 Slot 3, R6, R13).
//!
//! Tools return structured [`ToolOutput`] (`content_blocks`, `details_json`, `is_error`,
//! `artifacts`) and NEVER render terminal ANSI directly.

use serde::{Deserialize, Serialize};

use crate::{
    authority::{
        ApprovalSeverity, AuthorizationBinding, CapabilitySpec, ConflictFootprint, SchedulingClass,
        SpeculationClass,
    },
    ids::{BlobRef, BranchId, ContentDigest, LogicalCallId, SessionId, TurnId},
    turn::ContentBlock,
};

/// Tool visibility / mounting mode in the session tool surface (RFC-0001 §4.4 Slot 3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountMode {
    /// Mounted eagerly in the top-level tool schema surface.
    #[default]
    TopLevel,
    /// Mounted lazily on demand (deferred schema/tool expansion).
    LazyXdev,
}

/// Static + schema descriptor advertised by a tool module.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDescriptor {
    pub tool_id: String,
    pub description: String,
    pub input_schema_json: serde_json::Value,
    pub scheduling_class: SchedulingClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_footprint: Option<ConflictFootprint>,
    pub approval_severity: ApprovalSeverity,
    #[serde(default)]
    pub speculation_class: SpeculationClass,
    #[serde(default)]
    pub mount_mode: MountMode,
    #[serde(default)]
    pub required_capabilities: Vec<CapabilitySpec>,
}

/// Runtime invocation request dispatched to a tool after authorization & journal linearization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolInvocation {
    pub logical_call_id: LogicalCallId,
    pub tool_id: String,
    pub arguments_json: serde_json::Value,
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub turn_id: TurnId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<AuthorizationBinding>,
    #[serde(default)]
    pub granted_capabilities: Vec<CapabilitySpec>,
}

/// Structured artifact reference returned by a tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolArtifact {
    pub name: String,
    pub media_type: String,
    pub blob_ref: BlobRef,
    pub digest: ContentDigest,
    pub byte_size: u64,
}

/// Structured tool output (RFC-0001 §4.4 Slot 3).
///
/// Never carries raw terminal ANSI escape sequences; frontends render from
/// `content_blocks`, `details_json`, and `artifacts`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolOutput {
    pub content_blocks: Vec<ContentBlock>,
    #[serde(default)]
    pub details_json: serde_json::Value,
    #[serde(default)]
    pub is_error: bool,
    #[serde(default)]
    pub artifacts: Vec<ToolArtifact>,
}

impl ToolOutput {
    /// Convenience constructor for a plain text success output.
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            content_blocks: vec![ContentBlock::Text { text: text.into() }],
            details_json: serde_json::Value::Null,
            is_error: false,
            artifacts: Vec::new(),
        }
    }

    /// Convenience constructor for a structured error output (non-empty content invariant per RFC §3.2).
    pub fn error(message: impl Into<String>) -> Self {
        let msg = message.into();
        let non_empty = if msg.is_empty() {
            "tool execution failed".to_owned()
        } else {
            msg
        };
        Self {
            content_blocks: vec![ContentBlock::Text { text: non_empty }],
            details_json: serde_json::Value::Null,
            is_error: true,
            artifacts: Vec::new(),
        }
    }
}

/// Streaming progress update emitted by an in-flight tool invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolProgressUpdate {
    pub logical_call_id: LogicalCallId,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_processed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
}
