//! Brokered filesystem callback DTOs (`HostCapProxy`) using opaque handles and
//! lexically validated relative paths (RFC-0001 §4.3, B3).

use oms_contracts::{
    CapabilityEpoch, LeaseEpoch, PolicyEpoch, RelativeResourcePath, ResourceHandleId,
};
use serde::{Deserialize, Serialize};

/// Brokered filesystem read request routed through [`crate::HostCapProxy`].
///
/// Uses an opaque [`ResourceHandleId`] + lexically validated [`RelativeResourcePath`]
/// rather than raw OS paths, plus fencing epochs revalidated by the broker before I/O.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsReadRequest {
    pub root_handle: ResourceHandleId,
    pub relative_path: RelativeResourcePath,
    pub offset: u64,
    pub max_bytes: u32,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

/// Brokered filesystem read response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsReadResponse {
    pub content: Vec<u8>,
    pub eof: bool,
    pub total_size: u64,
}

/// Brokered filesystem directory listing request routed through [`crate::HostCapProxy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsListRequest {
    pub root_handle: ResourceHandleId,
    pub relative_path: RelativeResourcePath,
    pub max_entries: u32,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

/// Single entry returned by [`crate::HostCapProxy::fs_list`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsDirEntry {
    pub name: String,
    pub is_dir: bool,
    pub byte_size: u64,
}

/// Brokered filesystem directory listing response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsListResponse {
    pub entries: Vec<HostFsDirEntry>,
    pub truncated: bool,
}

/// Brokered atomic filesystem write request routed through [`crate::HostCapProxy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsWriteRequest {
    pub root_handle: ResourceHandleId,
    pub relative_path: RelativeResourcePath,
    pub content: Vec<u8>,
    pub create_parents: bool,
    pub overwrite: bool,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

/// Brokered filesystem write response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsWriteResponse {
    pub bytes_written: u64,
}

/// Brokered filesystem regular-file removal request routed through [`crate::HostCapProxy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsRemoveRequest {
    pub root_handle: ResourceHandleId,
    pub relative_path: RelativeResourcePath,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

/// Brokered filesystem atomic regular-file rename/move request routed through
/// [`crate::HostCapProxy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsRenameRequest {
    pub root_handle: ResourceHandleId,
    pub from_path: RelativeResourcePath,
    pub to_path: RelativeResourcePath,
    pub create_parents: bool,
    pub overwrite: bool,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

/// Kind of filesystem entry reported by brokered metadata and glob operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostFsEntryKind {
    /// Regular file.
    File,
    /// Directory.
    Directory,
    /// Symbolic link (never followed outside the confined root).
    Symlink,
    /// Other OS-specific entry kind (FIFO, socket, device, etc.).
    Other,
}

/// Brokered filesystem metadata (`stat`) request routed through [`crate::HostCapProxy`].
///
/// Uses an opaque [`ResourceHandleId`] + lexically validated [`RelativeResourcePath`]
/// plus fencing epochs revalidated by the broker before I/O.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsStatRequest {
    pub root_handle: ResourceHandleId,
    pub relative_path: RelativeResourcePath,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

/// Brokered filesystem metadata (`stat`) response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsStatResponse {
    /// Whether the target path exists beneath the confined root handle.
    pub exists: bool,
    /// Entry kind when [`Self::exists`] is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<HostFsEntryKind>,
    /// File size in bytes (`0` for non-files or non-existent paths).
    pub byte_size: u64,
    /// Whether the entry is read-only according to host permissions.
    pub readonly: bool,
    /// Last modification timestamp in Unix milliseconds, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_unix_ms: Option<u64>,
}

/// Brokered glob pattern search request routed through [`crate::HostCapProxy`].
///
/// Matches relative paths beneath `root_handle` / `relative_path` against `pattern`
/// with explicit result bounds and fencing-epoch revalidation. Brokers skip `.git` and
/// entries ignored by `.gitignore` files below the search root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsGlobRequest {
    pub root_handle: ResourceHandleId,
    /// Subdirectory beneath `root_handle` anchoring the search (`root()` for handle root).
    pub relative_path: RelativeResourcePath,
    /// Glob pattern relative to `relative_path` (e.g. `"**/*.rs"`, `"src/*.toml"`).
    pub pattern: String,
    /// Maximum number of matched entries to return (brokers enforce a hard upper bound).
    pub max_results: u32,
    /// Whether dotfiles and hidden directories may be matched.
    #[serde(default)]
    pub include_hidden: bool,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

/// Single matched entry returned by [`crate::HostCapProxy::fs_glob`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsGlobEntry {
    /// Validated path relative to `root_handle`.
    pub relative_path: RelativeResourcePath,
    pub kind: HostFsEntryKind,
    pub byte_size: u64,
}

/// Brokered glob search response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsGlobResponse {
    pub entries: Vec<HostFsGlobEntry>,
    pub truncated: bool,
    /// Number of directories or entries skipped due to errors (e.g. unreadable or symlinked paths).
    #[serde(default)]
    pub skipped_entries: u64,
}

/// Brokered bounded content search (`grep`) request routed through [`crate::HostCapProxy`].
///
/// Searches regular files beneath `root_handle` / `relative_path` with explicit match,
/// per-file size, and fencing-epoch bounds (`CS-37`, RFC-0001 §4.3). Brokers skip `.git` and
/// entries ignored by `.gitignore` files below the search root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsGrepRequest {
    pub root_handle: ResourceHandleId,
    /// Subdirectory or single file beneath `root_handle` to search (`root()` for handle root).
    pub relative_path: RelativeResourcePath,
    /// Search pattern (literal substring or regular expression depending on [`Self::regex`]).
    pub pattern: String,
    /// When `true`, interpret `pattern` as a regular expression; when `false`, match literally.
    #[serde(default)]
    pub regex: bool,
    /// When `true`, perform case-insensitive matching.
    #[serde(default)]
    pub case_insensitive: bool,
    /// Optional glob filter restricting searched paths (e.g. `"*.rs"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_glob: Option<String>,
    /// Maximum number of line matches to return (brokers enforce a hard upper bound).
    pub max_matches: u32,
    /// Optional maximum bytes inspected per file; larger files are skipped cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_file_bytes: Option<u64>,
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

/// Single line match returned by [`crate::HostCapProxy::fs_grep`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsGrepMatch {
    /// Validated path relative to `root_handle`.
    pub relative_path: RelativeResourcePath,
    /// One-based line number of the match.
    pub line_number: u64,
    /// Zero-based byte column of the match start within `line_text`, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    /// Matched line text (may be truncated by the broker to a safe byte bound).
    pub line_text: String,
    /// Whether `line_text` was truncated by the broker before or after the returned slice
    /// (including multibyte UTF-8 boundary truncation shorter than the raw byte limit).
    #[serde(default)]
    pub line_truncated: bool,
}

/// Brokered content search (`grep`) response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFsGrepResponse {
    pub matches: Vec<HostFsGrepMatch>,
    /// Whether the search stopped early due to `max_matches` or broker scan limits.
    pub truncated: bool,
    /// Number of regular files scanned before completing or truncating.
    #[serde(default)]
    pub files_scanned: u64,
    /// Number of files or directories skipped during the search (including unreadable/symlinked
    /// paths and files exceeding the configured per-file size limit).
    #[serde(default)]
    pub skipped_entries: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_fs_stat_glob_grep_responses_roundtrip_json() {
        let stat = HostFsStatResponse {
            exists: true,
            kind: Some(HostFsEntryKind::File),
            byte_size: 42,
            readonly: false,
            modified_unix_ms: Some(1_700_000_000_000),
        };
        let stat_roundtrip: HostFsStatResponse =
            serde_json::from_str(&serde_json::to_string(&stat).unwrap()).unwrap();
        assert_eq!(stat_roundtrip, stat);

        let glob = HostFsGlobResponse {
            entries: vec![HostFsGlobEntry {
                relative_path: RelativeResourcePath::parse("src/lib.rs").unwrap(),
                kind: HostFsEntryKind::File,
                byte_size: 128,
            }],
            truncated: false,
            skipped_entries: 1,
        };
        let glob_roundtrip: HostFsGlobResponse =
            serde_json::from_str(&serde_json::to_string(&glob).unwrap()).unwrap();
        assert_eq!(glob_roundtrip, glob);

        let grep = HostFsGrepResponse {
            matches: vec![
                HostFsGrepMatch {
                    relative_path: RelativeResourcePath::parse("src/lib.rs").unwrap(),
                    line_number: 12,
                    column: Some(4),
                    line_text: "pub trait HostCapProxy".to_owned(),
                    line_truncated: false,
                },
                HostFsGrepMatch {
                    relative_path: RelativeResourcePath::parse("src/long.rs").unwrap(),
                    line_number: 99,
                    column: Some(0),
                    line_text: "needle 한한한".to_owned(),
                    line_truncated: true,
                },
            ],
            truncated: true,
            files_scanned: 3,
            skipped_entries: 2,
        };
        let grep_roundtrip: HostFsGrepResponse =
            serde_json::from_str(&serde_json::to_string(&grep).unwrap()).unwrap();
        assert_eq!(grep_roundtrip, grep);
        assert!(!grep_roundtrip.matches[0].line_truncated);
        assert!(grep_roundtrip.matches[1].line_truncated);

        // Omitted `line_truncated` in older serialized payloads defaults to `false`.
        let legacy_match: HostFsGrepMatch = serde_json::from_str(
            r#"{"relative_path":"src/lib.rs","line_number":12,"column":4,"line_text":"pub trait HostCapProxy"}"#,
        )
        .unwrap();
        assert!(!legacy_match.line_truncated);
        assert_eq!(legacy_match, grep.matches[0]);
    }
}
