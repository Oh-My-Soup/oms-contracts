//! WebAssembly Component Model (WIT) definitions for OMS v2 `ConfinedComponent`
//! plugins (RFC-0001 §4.1, §4.3, §7 Phase 2).
//!
//! This crate embeds the canonical `oms:plugin@0.1.0` WIT contract (`wit/oms.wit`)
//! and exposes its source text, package/world/interface identifiers, and on-disk
//! WIT directory path for host (`wasmtime::component::bindgen!`) and guest
//! (`wit_bindgen::generate!`) code generation.

#![forbid(unsafe_code)]

use std::path::PathBuf;

/// Embedded canonical WIT source for `package oms:plugin@0.1.0`.
pub const OMS_WIT_SOURCE: &str = include_str!("../wit/oms.wit");

/// Canonical WIT package identifier (`oms:plugin@0.1.0`).
pub const OMS_WIT_PACKAGE: &str = "oms:plugin@0.1.0";

/// Canonical WIT world name for OMS v2 tool plugins.
pub const OMS_WIT_WORLD: &str = "tool-plugin";

/// Fully-qualified WIT interface name for host-brokered capabilities.
pub const OMS_WIT_HOST_CAPS_INTERFACE: &str = "oms:plugin/host-caps@0.1.0";

/// Fully-qualified WIT interface name for exported tool plugins.
pub const OMS_WIT_TOOL_INTERFACE: &str = "oms:plugin/tool@0.1.0";

/// Return the absolute path to the directory containing `oms.wit`.
pub fn wit_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("wit")
}

/// Return the absolute path to the `oms.wit` file.
pub fn wit_file() -> PathBuf {
    wit_dir().join("oms.wit")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_wit_matches_disk_and_declares_expected_contract() {
        let dir = wit_dir();
        let file = wit_file();
        assert!(
            dir.is_dir(),
            "wit_dir() must point to an existing directory"
        );
        assert!(file.is_file(), "wit_file() must point to wit/oms.wit");

        let on_disk = std::fs::read_to_string(&file).expect("read wit/oms.wit from disk");
        assert_eq!(on_disk, OMS_WIT_SOURCE);

        assert!(OMS_WIT_SOURCE.contains(&format!("package {OMS_WIT_PACKAGE};")));
        assert!(OMS_WIT_SOURCE.contains("interface host-caps"));
        assert!(OMS_WIT_SOURCE.contains("record fs-read-request"));
        assert!(OMS_WIT_SOURCE.contains("record fs-read-response"));
        assert!(
            OMS_WIT_SOURCE.contains(
                "fs-read: func(req: fs-read-request) -> result<fs-read-response, string>;"
            )
        );
        assert!(OMS_WIT_SOURCE.contains("interface tool"));
        assert!(OMS_WIT_SOURCE.contains("record tool-descriptor"));
        assert!(OMS_WIT_SOURCE.contains("record tool-request"));
        assert!(OMS_WIT_SOURCE.contains("record tool-response"));
        assert!(OMS_WIT_SOURCE.contains("list-tools: func() -> list<tool-descriptor>;"));
        assert!(
            OMS_WIT_SOURCE
                .contains("invoke: func(req: tool-request) -> result<tool-response, string>;")
        );
        assert!(OMS_WIT_SOURCE.contains(&format!("world {OMS_WIT_WORLD}")));
        assert!(OMS_WIT_SOURCE.contains("import host-caps;"));
        assert!(OMS_WIT_SOURCE.contains("export tool;"));
    }
}
