//! Short label for capabilities that reach beyond the workspace, for approval prompts.

use crate::authority::CapabilitySpec;

/// Handle of the whole file system, for a call that no sandbox limits.
pub const HOST_FILESYSTEM_HANDLE: &str = "host-filesystem";

/// Name what `capabilities` allow beyond the workspace, or `None` if they stay in it.
///
/// An approval prompt shows this where it cannot scroll away or be cut, because the capabilities
/// themselves are too long for that.
pub fn wide_authority_notice(capabilities: &[CapabilitySpec]) -> Option<&'static str> {
    let mut starts_processes = false;
    let mut reaches_all_files = false;
    let mut has_network = false;
    for capability in capabilities {
        match capability {
            CapabilitySpec::ProcessSpawn { allow_network, .. } => {
                starts_processes = true;
                has_network |= *allow_network;
            }
            CapabilitySpec::NetworkConnect { .. } => has_network = true,
            CapabilitySpec::FsRead { root_handle, .. }
            | CapabilitySpec::FsWrite { root_handle, .. } => {
                reaches_all_files |= root_handle.as_str() == HOST_FILESYSTEM_HANDLE;
            }
            _ => {}
        }
    }
    match (reaches_all_files, starts_processes, has_network) {
        (true, true, _) => Some("NO SANDBOX"),
        (true, false, true) => Some("ALL FILES, NETWORK"),
        (true, false, false) => Some("ALL FILES"),
        (false, _, true) => Some("NETWORK"),
        (false, _, false) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::ResourceHandleId;

    fn write_to(root: &str) -> CapabilitySpec {
        CapabilitySpec::FsWrite {
            root_handle: ResourceHandleId::new(root).unwrap(),
            subpath: None,
            max_write_bytes: None,
        }
    }

    #[test]
    fn the_widest_authority_is_named() {
        let spawn = |allow_network| CapabilitySpec::ProcessSpawn {
            allowed_program_handles: Vec::new(),
            allow_network,
        };
        for (capabilities, expected) in [
            (vec![], None),
            (vec![spawn(false), write_to("workspace-root")], None),
            (
                vec![write_to("workspace-root"), spawn(true)],
                Some("NETWORK"),
            ),
            (vec![write_to(HOST_FILESYSTEM_HANDLE)], Some("ALL FILES")),
            (
                vec![spawn(true), write_to(HOST_FILESYSTEM_HANDLE)],
                Some("NO SANDBOX"),
            ),
        ] {
            assert_eq!(wide_authority_notice(&capabilities), expected);
        }
    }
}
