//! Short label for capabilities that reach beyond the workspace, for approval prompts.

use crate::authority::CapabilitySpec;

/// Handle of the whole file system, for a call that no sandbox limits.
pub const HOST_FILESYSTEM_HANDLE: &str = "host-filesystem";

/// Name what `capabilities` allow beyond the workspace, or `None` if they stay in it.
///
/// An approval prompt shows this where it cannot scroll away or be cut, because the capabilities
/// themselves are too long for that.
pub fn wide_authority_notice(capabilities: &[CapabilitySpec]) -> Option<&'static str> {
    let mut reach = Reach::default();
    reach.add(capabilities);
    match (
        reach.has_all_files,
        reach.starts_processes,
        reach.has_network,
    ) {
        (true, true, _) => Some("NO SANDBOX"),
        (true, false, true) => Some("ALL FILES, NETWORK"),
        (true, false, false) => Some("ALL FILES"),
        (false, _, true) => Some("NETWORK"),
        (false, _, false) => None,
    }
}

/// What capabilities allow that matters outside of the workspace.
#[derive(Default)]
struct Reach {
    has_all_files: bool,
    starts_processes: bool,
    has_network: bool,
}

impl Reach {
    fn add(&mut self, capabilities: &[CapabilitySpec]) {
        for capability in capabilities {
            match capability {
                CapabilitySpec::ProcessSpawn { allow_network, .. } => {
                    self.starts_processes = true;
                    self.has_network |= *allow_network;
                }
                CapabilitySpec::NetworkConnect { .. } => self.has_network = true,
                CapabilitySpec::FsRead { root_handle, .. }
                | CapabilitySpec::FsWrite { root_handle, .. } => {
                    self.has_all_files |= root_handle.as_str() == HOST_FILESYSTEM_HANDLE;
                }
                // What a call may pass on reaches as far as what it uses itself.
                CapabilitySpec::Delegate { delegatable, .. } => self.add(delegatable),
                CapabilitySpec::SecretUse { .. }
                | CapabilitySpec::SessionRead { .. }
                | CapabilitySpec::SessionAppend { .. }
                | CapabilitySpec::ArtifactRead { .. } => {}
            }
        }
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
        let delegate = |delegatable| CapabilitySpec::Delegate {
            delegatable,
            max_depth: 1,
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
            (vec![delegate(vec![write_to("workspace-root")])], None),
            (
                vec![
                    spawn(false),
                    delegate(vec![delegate(vec![write_to(HOST_FILESYSTEM_HANDLE)])]),
                ],
                Some("NO SANDBOX"),
            ),
        ] {
            assert_eq!(wide_authority_notice(&capabilities), expected);
        }
    }
}
