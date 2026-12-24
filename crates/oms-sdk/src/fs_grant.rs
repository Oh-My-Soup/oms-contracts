//! Checks of brokered filesystem requests from confined code against its granted capabilities
//! (RFC-0001 §4.3, B3).
//!
//! The RPC client and the WebAssembly host both use them before they call a
//! [`HostCapProxy`](crate::HostCapProxy).

use std::path::Path;

use oms_contracts::{CapabilitySpec, RelativeResourcePath, ResourceHandleId};

use crate::error::SdkError;

/// Text that confined code gets for every stale epoch error.
pub const SCRUBBED_STALE_EPOCH_MESSAGE: &str = "stale authorization epoch";

/// Error and message of a failed host call as confined code may see them.
///
/// An error that says something about the live fencing epochs becomes
/// [`SdkError::StaleEpoch`] with [`SCRUBBED_STALE_EPOCH_MESSAGE`], so that a plugin cannot use
/// the host as an oracle for them. Other errors stay as they are.
pub fn scrub_stale_epoch(error: SdkError) -> (SdkError, String) {
    if !matches!(error, SdkError::StaleEpoch(_)) {
        let message = error.to_string();
        if matches!(error, SdkError::NotFound(_) | SdkError::InvalidArgument(_))
            || !mentions_epoch_fence(&message)
        {
            return (error, message);
        }
    }
    (
        SdkError::StaleEpoch(SCRUBBED_STALE_EPOCH_MESSAGE.to_owned()),
        SCRUBBED_STALE_EPOCH_MESSAGE.to_owned(),
    )
}

fn mentions_epoch_fence(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("epoch fence")
        || lower.contains("epoch mismatch")
        || lower.contains("lease_epoch")
        || lower.contains("policy_epoch")
        || lower.contains("capability_epoch")
        || lower.contains("stale epoch")
        || lower.contains("stale_epoch")
}

/// The part of `req_path` below `subpath`, or `None` when it is outside.
///
/// Compares the text as it is, on every system. Where the file system ignores case, `SRC/a` is
/// refused although it is the granted `src/a`. The reverse could grant a file that nobody named.
fn relative_path_within_prefix<'a>(
    subpath: Option<&RelativeResourcePath>,
    req_path: &'a RelativeResourcePath,
) -> Option<&'a str> {
    match subpath {
        None => Some(req_path.as_str()),
        Some(prefix) if prefix.is_root() => Some(req_path.as_str()),
        Some(prefix) => {
            let req = req_path.as_str();
            let pref = prefix.as_str();
            if req == pref {
                Some("")
            } else {
                req.strip_prefix(pref)
                    .and_then(|rest| rest.strip_prefix('/'))
            }
        }
    }
}

fn matches_allowed_extension(path: &RelativeResourcePath, allowed_extensions: &[String]) -> bool {
    if allowed_extensions.is_empty() {
        return true;
    }
    let file_name = path.as_str().rsplit('/').next().unwrap_or("");
    let Some(ext) = Path::new(file_name)
        .extension()
        .and_then(|extension| extension.to_str())
    else {
        return false;
    };
    if ext.is_empty() {
        return false;
    }
    allowed_extensions.iter().any(|allowed| {
        let normalized = allowed.strip_prefix('.').unwrap_or(allowed.as_str());
        !normalized.is_empty() && ext.eq_ignore_ascii_case(normalized)
    })
}

/// Whether one of `granted_capabilities` allows a read of at most `req_max_bytes` from `req_path`.
pub fn authorize_fs_read(
    granted_capabilities: &[CapabilitySpec],
    req_root: &ResourceHandleId,
    req_path: &RelativeResourcePath,
    req_max_bytes: u64,
) -> bool {
    for cap in granted_capabilities {
        let CapabilitySpec::FsRead {
            root_handle,
            subpath,
            constraints,
        } = cap
        else {
            continue;
        };

        if root_handle != req_root {
            continue;
        }

        let Some(rel_below) = relative_path_within_prefix(subpath.as_ref(), req_path) else {
            continue;
        };

        if !constraints.allow_subdirectories && rel_below.contains('/') {
            continue;
        }

        if !matches_allowed_extension(req_path, &constraints.allowed_extensions) {
            continue;
        }

        if let Some(limit) = constraints.max_read_bytes {
            // Reject over-budget reads AND zero-byte requests (which downstream proxies
            // may treat as unlimited) before ever touching `HostCapProxy`.
            if req_max_bytes == 0 || req_max_bytes > limit {
                continue;
            }
        }

        return true;
    }
    false
}

/// Whether one of `granted_capabilities` allows listing the directory `req_path`.
pub fn authorize_fs_list(
    granted_capabilities: &[CapabilitySpec],
    req_root: &ResourceHandleId,
    req_path: &RelativeResourcePath,
) -> bool {
    for cap in granted_capabilities {
        let CapabilitySpec::FsRead {
            root_handle,
            subpath,
            constraints,
        } = cap
        else {
            continue;
        };

        if root_handle != req_root {
            continue;
        }

        if !constraints.allow_list_dir {
            continue;
        }

        let Some(rel_below) = relative_path_within_prefix(subpath.as_ref(), req_path) else {
            continue;
        };

        if !constraints.allow_subdirectories && !rel_below.is_empty() {
            continue;
        }

        return true;
    }
    false
}

/// Whether one of `granted_capabilities` allows inspecting metadata (`fs_stat`) for `req_path`.
pub fn authorize_fs_stat(
    granted_capabilities: &[CapabilitySpec],
    req_root: &ResourceHandleId,
    req_path: &RelativeResourcePath,
) -> bool {
    for cap in granted_capabilities {
        let CapabilitySpec::FsRead {
            root_handle,
            subpath,
            constraints,
        } = cap
        else {
            continue;
        };

        if root_handle != req_root {
            continue;
        }

        let Some(rel_below) = relative_path_within_prefix(subpath.as_ref(), req_path) else {
            continue;
        };

        if !constraints.allow_subdirectories && rel_below.contains('/') {
            continue;
        }

        return true;
    }
    false
}

/// Whether one of `granted_capabilities` allows running a glob search (`fs_glob`) anchored at
/// `req_path`.
///
/// Requires `allow_list_dir`, and requires `allow_subdirectories` whenever `recursive` is `true`
/// or `req_path` descends below the granted `subpath`.
pub fn authorize_fs_glob(
    granted_capabilities: &[CapabilitySpec],
    req_root: &ResourceHandleId,
    req_path: &RelativeResourcePath,
    recursive: bool,
) -> bool {
    for cap in granted_capabilities {
        let CapabilitySpec::FsRead {
            root_handle,
            subpath,
            constraints,
        } = cap
        else {
            continue;
        };

        if root_handle != req_root || !constraints.allow_list_dir {
            continue;
        }

        let Some(rel_below) = relative_path_within_prefix(subpath.as_ref(), req_path) else {
            continue;
        };

        if !constraints.allow_subdirectories && (recursive || !rel_below.is_empty()) {
            continue;
        }

        return true;
    }
    false
}

/// Whether one of `granted_capabilities` allows content search (`fs_grep`) anchored at `req_path`.
///
/// Recursive searches require both `allow_list_dir` and `allow_subdirectories`; non-recursive
/// searches require `req_path` within `subpath` (respecting `allow_subdirectories`).
pub fn authorize_fs_grep(
    granted_capabilities: &[CapabilitySpec],
    req_root: &ResourceHandleId,
    req_path: &RelativeResourcePath,
    recursive: bool,
) -> bool {
    for cap in granted_capabilities {
        let CapabilitySpec::FsRead {
            root_handle,
            subpath,
            constraints,
        } = cap
        else {
            continue;
        };

        if root_handle != req_root {
            continue;
        }

        let Some(rel_below) = relative_path_within_prefix(subpath.as_ref(), req_path) else {
            continue;
        };

        if recursive && (!constraints.allow_list_dir || !constraints.allow_subdirectories) {
            continue;
        }

        if !constraints.allow_subdirectories && rel_below.contains('/') {
            continue;
        }

        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use oms_contracts::FsConstraints;

    use super::*;

    fn grant(subpath: &str, constraints: FsConstraints) -> Vec<CapabilitySpec> {
        vec![CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new("workspace").unwrap(),
            subpath: Some(RelativeResourcePath::parse(subpath).unwrap()),
            constraints,
        }]
    }

    fn may_read(grants: &[CapabilitySpec], path: &str, max_bytes: u64) -> bool {
        authorize_fs_read(
            grants,
            &ResourceHandleId::new("workspace").unwrap(),
            &RelativeResourcePath::parse(path).unwrap(),
            max_bytes,
        )
    }

    #[test]
    fn a_read_must_match_prefix_depth_extension_and_size() {
        let grants = grant(
            "src",
            FsConstraints {
                max_read_bytes: Some(10),
                allowed_extensions: vec![".rs".to_owned()],
                ..FsConstraints::default()
            },
        );
        assert!(may_read(&grants, "src/lib.RS", 10));
        for (path, max_bytes) in [
            ("src/lib.rs", 11),
            ("src/lib.rs", 0),
            ("src/lib.rs", u64::from(u32::MAX) + 2),
            ("src/lib.txt", 1),
            ("src/.rs", 1),
            ("src/nested/lib.rs", 1),
            ("src2/lib.rs", 1),
            ("lib.rs", 1),
            ("SRC/lib.rs", 1),
        ] {
            assert!(!may_read(&grants, path, max_bytes), "{path} {max_bytes}");
        }
    }

    #[test]
    fn only_epoch_errors_are_scrubbed() {
        let scrubbed = (
            SdkError::StaleEpoch("stale authorization epoch".to_owned()),
            "stale authorization epoch".to_owned(),
        );
        for error in [
            SdkError::StaleEpoch("live lease is 7".to_owned()),
            SdkError::Internal("Lease_Epoch 7 expected".to_owned()),
        ] {
            assert_eq!(scrub_stale_epoch(error), scrubbed);
        }

        let missing = SdkError::NotFound("policy_epoch.txt".to_owned());
        assert_eq!(
            scrub_stale_epoch(missing.clone()),
            (missing, "not found: policy_epoch.txt".to_owned())
        );
    }

    #[test]
    fn stat_glob_and_grep_grants_enforce_prefix_list_and_depth_bounds() {
        let root = ResourceHandleId::new("workspace").unwrap();
        let shallow_no_list = grant(
            "src",
            FsConstraints {
                allow_list_dir: false,
                allow_subdirectories: false,
                ..FsConstraints::default()
            },
        );
        let src_file = RelativeResourcePath::parse("src/lib.rs").unwrap();
        let nested_file = RelativeResourcePath::parse("src/sub/mod.rs").unwrap();
        let src_dir = RelativeResourcePath::parse("src").unwrap();
        let outside = RelativeResourcePath::parse("other/lib.rs").unwrap();

        assert!(authorize_fs_stat(&shallow_no_list, &root, &src_file));
        assert!(!authorize_fs_stat(&shallow_no_list, &root, &nested_file));
        assert!(!authorize_fs_stat(&shallow_no_list, &root, &outside));

        assert!(!authorize_fs_glob(&shallow_no_list, &root, &src_dir, false));
        assert!(authorize_fs_grep(&shallow_no_list, &root, &src_file, false));
        assert!(!authorize_fs_grep(&shallow_no_list, &root, &src_dir, true));

        let recursive_grant = grant(
            "src",
            FsConstraints {
                allow_list_dir: true,
                allow_subdirectories: true,
                ..FsConstraints::default()
            },
        );
        assert!(authorize_fs_glob(&recursive_grant, &root, &src_dir, true));
        assert!(authorize_fs_grep(&recursive_grant, &root, &src_dir, true));
        assert!(!authorize_fs_glob(&recursive_grant, &root, &outside, true));
        assert!(!authorize_fs_grep(&recursive_grant, &root, &outside, true));
    }
}
