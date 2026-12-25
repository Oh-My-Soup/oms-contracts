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
///
/// Enforces root handle, `subpath` prefix, `allow_subdirectories`, and `allowed_extensions` so
/// disallowed files cannot be probed for existence, size, or modification time (`CS-34`).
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

        if !matches_allowed_extension(req_path, &constraints.allowed_extensions) {
            continue;
        }

        return true;
    }
    false
}

/// Whether one of `granted_capabilities` allows running a glob search (`fs_glob`) anchored at
/// `req_path`.
///
/// [`HostFsGlobRequest`](crate::HostFsGlobRequest) cannot ask for a shallow search or filter by
/// extension, and its response has the name, kind and size of every match in the tree. So
/// authorization fails closed (`CS-34`) unless a matching [`CapabilitySpec::FsRead`] grant permits
/// both `allow_list_dir` and `allow_subdirectories` and has an empty `allowed_extensions`
/// allow-list.
pub fn authorize_fs_glob(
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

        if relative_path_within_prefix(subpath.as_ref(), req_path).is_none() {
            continue;
        }

        if !constraints.allow_list_dir || !constraints.allow_subdirectories {
            continue;
        }

        if !constraints.allowed_extensions.is_empty() {
            continue;
        }

        return true;
    }
    false
}

/// Whether one of `granted_capabilities` allows content search (`fs_grep`) anchored at `req_path`
/// with per-file byte limit `req_max_file_bytes`.
///
/// Because [`HostFsGrepRequest`](crate::HostFsGrepRequest) carries no non-recursive flag and
/// recursively walks directory targets without per-file extension filtering, authorization fails
/// closed (`CS-34`) unless a matching [`CapabilitySpec::FsRead`] grant:
/// - matches `req_root` and contains `req_path` within `subpath`;
/// - permits both `allow_list_dir` and `allow_subdirectories` (lexical pre-I/O checks cannot
///   distinguish a regular file from a directory on disk);
/// - has an empty `allowed_extensions` allow-list (directory grep walks all regular files without
///   enforcing extension restrictions); and
/// - satisfies `max_read_bytes` when set (`req_max_file_bytes` must be `Some(bytes)` with
///   `1 <= bytes <= limit`).
pub fn authorize_fs_grep(
    granted_capabilities: &[CapabilitySpec],
    req_root: &ResourceHandleId,
    req_path: &RelativeResourcePath,
    req_max_file_bytes: Option<u64>,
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

        if relative_path_within_prefix(subpath.as_ref(), req_path).is_none() {
            continue;
        }

        if !constraints.allow_list_dir || !constraints.allow_subdirectories {
            continue;
        }

        if !constraints.allowed_extensions.is_empty() {
            continue;
        }

        if let Some(limit) = constraints.max_read_bytes {
            // Reject omitted (`None`, which brokers default to a larger cap), zero, or
            // over-budget per-file limits before ever touching `HostCapProxy`.
            let Some(requested) = req_max_file_bytes else {
                continue;
            };
            if requested == 0 || requested > limit {
                continue;
            }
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
    fn a_glob_needs_a_grant_for_every_file_below_its_anchor() {
        let root = ResourceHandleId::new("workspace").unwrap();
        let anchor = RelativeResourcePath::parse("src").unwrap();
        let whole_tree = FsConstraints {
            allow_list_dir: true,
            allow_subdirectories: true,
            ..FsConstraints::default()
        };
        let too_narrow = [
            FsConstraints {
                allow_list_dir: false,
                ..whole_tree.clone()
            },
            FsConstraints {
                allow_subdirectories: false,
                ..whole_tree.clone()
            },
            FsConstraints {
                allowed_extensions: vec![".rs".to_owned()],
                ..whole_tree.clone()
            },
        ];

        let may_glob = |constraints: &FsConstraints| {
            let grants = grant("src", constraints.clone());
            authorize_fs_glob(&grants, &root, &anchor)
        };
        assert!(may_glob(&whole_tree));
        for constraints in &too_narrow {
            assert!(!may_glob(constraints), "{constraints:?}");
        }
    }

    #[test]
    fn stat_glob_and_grep_grants_enforce_prefix_list_depth_extension_and_size_bounds() {
        let root = ResourceHandleId::new("workspace").unwrap();
        let shallow_no_list = grant(
            "src",
            FsConstraints {
                allow_list_dir: false,
                allow_subdirectories: false,
                ..FsConstraints::default()
            },
        );
        let root_path = RelativeResourcePath::root();
        let src_file = RelativeResourcePath::parse("src/lib.rs").unwrap();
        let src_env = RelativeResourcePath::parse("src/.env").unwrap();
        let src_key = RelativeResourcePath::parse("src/secret.key").unwrap();
        let src_sub = RelativeResourcePath::parse("src/sub").unwrap();
        let nested_file = RelativeResourcePath::parse("src/sub/mod.rs").unwrap();
        let src_dir = RelativeResourcePath::parse("src").unwrap();
        let outside = RelativeResourcePath::parse("other/lib.rs").unwrap();

        assert!(authorize_fs_stat(&shallow_no_list, &root, &src_file));
        assert!(!authorize_fs_stat(&shallow_no_list, &root, &nested_file));
        assert!(!authorize_fs_stat(&shallow_no_list, &root, &outside));

        // `fs_stat` enforces `allowed_extensions` so disallowed files cannot be probed.
        let ext_restricted_stat = grant(
            "src",
            FsConstraints {
                allow_subdirectories: true,
                allowed_extensions: vec![".rs".to_owned()],
                ..FsConstraints::default()
            },
        );
        assert!(authorize_fs_stat(&ext_restricted_stat, &root, &src_file));
        assert!(authorize_fs_stat(&ext_restricted_stat, &root, &nested_file));
        assert!(!authorize_fs_stat(&ext_restricted_stat, &root, &src_env));
        assert!(!authorize_fs_stat(&ext_restricted_stat, &root, &src_key));
        assert!(!authorize_fs_stat(&ext_restricted_stat, &root, &src_dir));
        assert!(!authorize_fs_stat(&ext_restricted_stat, &root, &src_sub));

        // `fs_grep` denies every target unless both `allow_list_dir` and `allow_subdirectories`
        // are granted.
        for path in [&root_path, &src_dir, &src_sub, &src_file, &nested_file] {
            assert!(
                !authorize_fs_grep(&shallow_no_list, &root, path, Some(512)),
                "expected grep denial without list/subdir grants for {path}"
            );
        }

        let list_no_subdirs = grant(
            "src",
            FsConstraints {
                allow_list_dir: true,
                allow_subdirectories: false,
                ..FsConstraints::default()
            },
        );
        assert!(!authorize_fs_grep(
            &list_no_subdirs,
            &root,
            &src_dir,
            Some(512)
        ));
        assert!(!authorize_fs_grep(
            &list_no_subdirs,
            &root,
            &src_file,
            Some(512)
        ));

        let subdirs_no_list = grant(
            "src",
            FsConstraints {
                allow_list_dir: false,
                allow_subdirectories: true,
                ..FsConstraints::default()
            },
        );
        assert!(!authorize_fs_grep(
            &subdirs_no_list,
            &root,
            &src_dir,
            Some(512)
        ));

        // `fs_grep` fails closed whenever `allowed_extensions` restricts readable file types.
        let ext_restricted_grep = grant(
            "src",
            FsConstraints {
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: vec![".rs".to_owned()],
                max_read_bytes: Some(1024),
            },
        );
        for path in [&src_dir, &src_file, &src_env, &src_key] {
            assert!(
                !authorize_fs_grep(&ext_restricted_grep, &root, path, Some(512)),
                "expected grep denial when allowed_extensions is non-empty for {path}"
            );
        }

        // `fs_grep` enforces `max_read_bytes` (rejecting None, 0, and > limit).
        let byte_capped_grep = grant(
            "src",
            FsConstraints {
                allow_list_dir: true,
                allow_subdirectories: true,
                max_read_bytes: Some(1024),
                allowed_extensions: Vec::new(),
            },
        );
        assert!(authorize_fs_grep(
            &byte_capped_grep,
            &root,
            &src_dir,
            Some(1024)
        ));
        assert!(authorize_fs_grep(
            &byte_capped_grep,
            &root,
            &src_file,
            Some(1)
        ));
        assert!(!authorize_fs_grep(&byte_capped_grep, &root, &src_dir, None));
        assert!(!authorize_fs_grep(
            &byte_capped_grep,
            &root,
            &src_dir,
            Some(0)
        ));
        assert!(!authorize_fs_grep(
            &byte_capped_grep,
            &root,
            &src_dir,
            Some(1025)
        ));

        let recursive_grant = grant(
            "src",
            FsConstraints {
                allow_list_dir: true,
                allow_subdirectories: true,
                ..FsConstraints::default()
            },
        );
        assert!(authorize_fs_glob(&recursive_grant, &root, &src_dir));
        assert!(authorize_fs_grep(&recursive_grant, &root, &src_dir, None));
        assert!(authorize_fs_grep(
            &recursive_grant,
            &root,
            &src_file,
            Some(4096)
        ));
        assert!(!authorize_fs_glob(&recursive_grant, &root, &outside));
        assert!(!authorize_fs_grep(&recursive_grant, &root, &outside, None));
    }

    #[test]
    fn fs_glob_grant_denies_extension_restricted_and_non_recursive_capabilities_fail_closed() {
        let root = ResourceHandleId::new("workspace").unwrap();
        let other_root = ResourceHandleId::new("other").unwrap();
        let src_dir = RelativeResourcePath::parse("src").unwrap();
        let src_sub = RelativeResourcePath::parse("src/sub").unwrap();
        let outside = RelativeResourcePath::parse("other").unwrap();

        // Non-recursive grant (`allow_subdirectories: false`) must fail closed even when
        // `req_path == subpath`, because `HostFsGlobRequest` has no non-recursive bound and
        // brokers always walk recursively.
        let list_no_subdirs = grant(
            "src",
            FsConstraints {
                allow_list_dir: true,
                allow_subdirectories: false,
                ..FsConstraints::default()
            },
        );
        for path in [&src_dir, &src_sub] {
            assert!(
                !authorize_fs_glob(&list_no_subdirs, &root, path),
                "expected fs_glob denial without allow_subdirectories for {path}"
            );
        }

        // `allow_list_dir: false` must fail closed even when `allow_subdirectories: true`.
        let subdirs_no_list = grant(
            "src",
            FsConstraints {
                allow_list_dir: false,
                allow_subdirectories: true,
                ..FsConstraints::default()
            },
        );
        assert!(!authorize_fs_glob(&subdirs_no_list, &root, &src_dir));

        // Extension-restricted grants must fail closed so disallowed files (e.g. `.env`, `.key`)
        // cannot be probed for existence, kind, or byte size via `fs_glob`.
        let ext_restricted = grant(
            "src",
            FsConstraints {
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: vec![".rs".to_owned()],
                ..FsConstraints::default()
            },
        );
        for path in [&src_dir, &src_sub] {
            assert!(
                !authorize_fs_glob(&ext_restricted, &root, path),
                "expected fs_glob denial when allowed_extensions is non-empty for {path}"
            );
        }

        // Unrestricted recursive list grant permits `src` and nested `src/sub`, while denying
        // outside paths and other root handles.
        let unrestricted = grant(
            "src",
            FsConstraints {
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: Vec::new(),
                max_read_bytes: Some(1024),
            },
        );
        for path in [&src_dir, &src_sub] {
            assert!(authorize_fs_glob(&unrestricted, &root, path));
        }
        assert!(!authorize_fs_glob(&unrestricted, &root, &outside));
        assert!(!authorize_fs_glob(&unrestricted, &other_root, &src_dir));
    }
}
