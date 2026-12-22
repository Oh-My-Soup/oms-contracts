//! Short label for capabilities that reach beyond the workspace, for approval prompts.

use crate::authority::CapabilitySpec;

/// Handle of the whole file system, for a call that no sandbox limits.
pub const HOST_FILESYSTEM_HANDLE: &str = "host-filesystem";

/// Deepest nesting of `Delegate` that a notice follows. No JSON decoder of OMS accepts more.
const MAX_DELEGATE_DEPTH: usize = 64;

/// Name what `capabilities` allow beyond the workspace, or `None` if they stay in it.
///
/// Capabilities that are nested too deeply to check count as the widest authority.
///
/// An approval prompt shows this where it cannot scroll away or be cut, because the capabilities
/// themselves are too long for that.
pub fn wide_authority_notice(capabilities: &[CapabilitySpec]) -> Option<&'static str> {
    let mut reach = Reach::default();
    reach.add(capabilities, MAX_DELEGATE_DEPTH);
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
    /// Add what `capabilities` allow, with at most `depth_left` more levels of `Delegate`.
    fn add(&mut self, capabilities: &[CapabilitySpec], depth_left: usize) {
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
                CapabilitySpec::Delegate { delegatable, .. } => match depth_left.checked_sub(1) {
                    Some(depth_left) => self.add(delegatable, depth_left),
                    None => {
                        *self = Self {
                            has_all_files: true,
                            starts_processes: true,
                            has_network: true,
                        };
                    }
                },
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

    #[test]
    fn authority_that_is_nested_too_deeply_counts_as_the_widest() {
        let nested = |levels: usize| {
            (0..levels).fold(vec![write_to("workspace-root")], |delegatable, _| {
                vec![CapabilitySpec::Delegate {
                    delegatable,
                    max_depth: 1,
                }]
            })
        };
        assert_eq!(wide_authority_notice(&nested(MAX_DELEGATE_DEPTH)), None);

        let too_deep = nested(MAX_DELEGATE_DEPTH + 1);
        assert_eq!(wide_authority_notice(&too_deep), Some("NO SANDBOX"));
        // Nothing that was decoded gets this far, so the notice is right for all of it.
        let json = serde_json::to_string(&too_deep).unwrap();
        assert!(serde_json::from_str::<Vec<CapabilitySpec>>(&json).is_err());
    }
}
