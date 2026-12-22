//! Modules and peers with other versions are accepted when they are compatible and refused
//! otherwise (RFC-0001 §4.1, R24).

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, reason = "test code")]

use std::sync::Arc;

use oms_contracts::{
    ConnectionEpoch, ContractError, ContractSlot, ModuleManifest, RPC_PROTOCOL_WIRE_VERSION,
    TrustClass,
};
use oms_sdk::{DenyAllHostCapProxy, RpcToolClient, SdkError, default_handshake_info};
use oms_wire::{
    RpcEndpoint, WireDeadlines, WireError, WireLimits, negotiate_wire_version, open_tool_list,
    proto::{self, HandshakeInfo, finish},
};

fn manifest_toml(schema: &str, transport: &str, interfaces: &str) -> String {
    let trust_class = if transport == "static_rust" {
        "trusted_static"
    } else {
        "confined_native"
    };
    format!(
        r#"
manifest_schema_version = "{schema}"
module_id = "example/tool"
publisher_id = "pub-example"
module_package_version = "1.2.3"
rust_sdk_version = "0.1.0"
target_triple = "x86_64-unknown-linux-gnu"
transport = "{transport}"
trust_class = "{trust_class}"
{interfaces}
"#
    )
}

fn interface(slot: &str, version_range: &str, protocol_range: &str) -> String {
    format!(
        r#"
[[interfaces]]
slot = "{slot}"
version_range = "{version_range}"
protocol_range = "{protocol_range}"
"#
    )
}

fn is_incompatible(result: &Result<(), ContractError>) -> bool {
    matches!(result, Err(ContractError::IncompatibleVersion { .. }))
}

#[test]
fn a_manifest_must_fit_the_versions_of_the_host() {
    let check = |interfaces: &str| {
        ModuleManifest::from_toml_str(&manifest_toml("0.1.0", "native_rpc_stdio", interfaces))
            .unwrap()
            .check_host_compatibility()
    };
    assert_eq!(check(&interface("tool", "^0.1.0", "^0.1.0")), Ok(()));
    // Built for the first protocol version only, which the host still speaks.
    assert_eq!(check(&interface("tool", "^0.1.0", "=0.1.0")), Ok(()));
    assert!(is_incompatible(&check(&interface("tool", "^9", "^0.1.0"))));
    assert!(is_incompatible(&check(&interface("tool", "^0.1.0", "^9"))));
    // Modules from before the check may have no protocol_range. They speak the first protocol.
    assert_eq!(
        check("[[interfaces]]\nslot = \"tool\"\nversion_range = \"^0.1.0\"\n"),
        Ok(())
    );

    // One usable interface is enough, and it is the one that is selected.
    let several = interface("tool", "^9", "^0.1.0") + &interface("tool", "^0.1", "^0.1.0");
    assert_eq!(check(&several), Ok(()));
    let manifest =
        ModuleManifest::from_toml_str(&manifest_toml("0.1.0", "native_rpc_stdio", &several))
            .unwrap();
    assert_eq!(
        manifest
            .compatible_interface(ContractSlot::Tool)
            .unwrap()
            .version_range
            .to_string(),
        "^0.1"
    );
    assert!(manifest.compatible_interface(ContractSlot::Memory).is_err());
}

#[test]
fn a_manifest_with_an_unknown_schema_is_not_parsed() {
    let interfaces = interface("tool", "^0.1.0", "^0.1.0");
    for (schema, accepted) in [("0.1.4", true), ("0.2.0", false), ("9.0.0", false)] {
        let toml = manifest_toml(schema, "native_rpc_stdio", &interfaces);
        let result = ModuleManifest::from_toml_str(&toml).map(|_| ());
        assert_eq!(!is_incompatible(&result), accepted, "{schema}");
    }
}

#[test]
fn a_static_module_does_not_need_an_rpc_protocol_but_a_fitting_sdk() {
    let toml = manifest_toml(
        "0.1.0",
        "static_rust",
        "[[interfaces]]\nslot = \"provider\"\nversion_range = \"^0.1.0\"\n",
    );
    let mut manifest = ModuleManifest::from_toml_str(&toml).unwrap();
    assert_eq!(manifest.check_host_compatibility(), Ok(()));
    manifest.rust_sdk_version = Some(semver::Version::new(9, 0, 0));
    assert!(is_incompatible(&manifest.check_host_compatibility()));
}

fn handshake(slots: &[ContractSlot]) -> HandshakeInfo {
    default_handshake_info(
        "example/tool",
        "1.2.3",
        TrustClass::ConfinedNative,
        slots,
        &WireLimits::default(),
    )
}

fn speaking(oldest: u32, newest: u32) -> HandshakeInfo {
    HandshakeInfo {
        wire_protocol_version: oldest,
        max_wire_protocol_version: newest,
        ..handshake(&[ContractSlot::Tool])
    }
}

#[test]
fn the_newest_common_wire_version_is_selected() {
    let host = handshake(&[ContractSlot::Tool]);
    for (oldest, newest, selected) in [
        (1, 0, Some(1)),
        (1, 1, Some(1)),
        (
            1,
            RPC_PROTOCOL_WIRE_VERSION,
            Some(RPC_PROTOCOL_WIRE_VERSION),
        ),
        (2, 99, Some(RPC_PROTOCOL_WIRE_VERSION)),
        (99, 0, None),
        (0, 0, None),
    ] {
        let peer = speaking(oldest, newest);
        assert_eq!(
            negotiate_wire_version(&host, &peer).ok(),
            selected,
            "{oldest} to {newest}"
        );
        assert_eq!(negotiate_wire_version(&peer, &host).ok(), selected);
    }

    let other_protocol = HandshakeInfo {
        rpc_protocol_semver: "9.0.0".into(),
        ..host.clone()
    };
    assert!(negotiate_wire_version(&host, &other_protocol).is_err());
}

/// Connect a host with epoch `host_epoch` to a plugin that was started with `plugin_epoch`.
async fn connect(
    host_epoch: u64,
    plugin_epoch: ConnectionEpoch,
    plugin_info: HandshakeInfo,
) -> (
    Result<RpcEndpoint, WireError>,
    Result<RpcEndpoint, WireError>,
) {
    let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
    let (host_r, host_w) = tokio::io::split(host_stream);
    let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);
    tokio::join!(
        RpcEndpoint::connect_host(
            host_r,
            host_w,
            ConnectionEpoch::new(host_epoch),
            handshake(&[ContractSlot::Tool]),
            WireLimits::default(),
            WireDeadlines::default(),
        ),
        RpcEndpoint::accept_plugin(
            plugin_r,
            plugin_w,
            plugin_epoch,
            plugin_info,
            WireLimits::default(),
            WireDeadlines::default(),
        ),
    )
}

#[tokio::test]
async fn a_plugin_without_an_epoch_adopts_the_one_of_the_host() {
    let info = handshake(&[ContractSlot::Tool]);
    let (host, plugin) = connect(9, ConnectionEpoch::initial(), info.clone()).await;
    let (host, plugin) = (host.unwrap(), plugin.unwrap());
    assert_eq!(plugin.connection_epoch(), ConnectionEpoch::new(9));
    assert_eq!(host.wire_version(), RPC_PROTOCOL_WIRE_VERSION);
    let mut invocations = plugin.take_incoming_invocations().unwrap();
    let call = host.open_invocation(open_tool_list(0)).unwrap();
    let finish = proto::Finish {
        payload: Some(finish::Payload::RawPayload(b"done".to_vec())),
    };
    let invocation = invocations.recv().await.unwrap();
    invocation.finish(finish.clone()).await.unwrap();
    assert_eq!(call.wait_finish().await, Ok(finish));

    // Any other epoch must match.
    let (host, plugin) = connect(9, ConnectionEpoch::new(3), info).await;
    assert!(matches!(
        host.err(),
        Some(WireError::EpochMismatch {
            expected: 9,
            got: 3
        })
    ));
    assert!(matches!(
        plugin.err(),
        Some(WireError::EpochMismatch {
            expected: 3,
            got: 9
        })
    ));
}

#[tokio::test]
async fn both_sides_refuse_a_peer_without_a_common_wire_version() {
    let (host, plugin) = connect(1, ConnectionEpoch::initial(), speaking(99, 99)).await;
    assert!(matches!(host.err(), Some(WireError::ProtocolViolation(_))));
    assert!(matches!(
        plugin.err(),
        Some(WireError::ProtocolViolation(_))
    ));
}

#[tokio::test]
async fn the_tool_client_checks_the_slot_and_the_identity_of_the_module() {
    let connect_client = |plugin_info: HandshakeInfo| async move {
        let (host_stream, plugin_stream) = tokio::io::duplex(64 * 1024);
        let (host_r, host_w) = tokio::io::split(host_stream);
        let (plugin_r, plugin_w) = tokio::io::split(plugin_stream);
        let (client, plugin) = tokio::join!(
            RpcToolClient::connect(
                host_r,
                host_w,
                ConnectionEpoch::initial(),
                handshake(&[ContractSlot::Tool]),
                Arc::new(DenyAllHostCapProxy::new("no host access")),
                WireLimits::default(),
                WireDeadlines::default(),
            ),
            RpcEndpoint::accept_plugin(
                plugin_r,
                plugin_w,
                ConnectionEpoch::initial(),
                plugin_info,
                WireLimits::default(),
                WireDeadlines::default(),
            ),
        );
        drop(plugin);
        client
    };

    let refused = connect_client(handshake(&[ContractSlot::Memory])).await;
    assert!(matches!(
        refused.err(),
        Some(SdkError::Wire(WireError::ProtocolViolation(_)))
    ));

    let client = connect_client(handshake(&[ContractSlot::Tool]))
        .await
        .unwrap();
    let verify = |module_id: &str, version: &str, trust_class: TrustClass| {
        client
            .verify_identity(module_id, version, trust_class)
            .is_ok()
    };
    assert!(verify("example/tool", "1.2.3", TrustClass::ConfinedNative));
    assert!(!verify(
        "example/other",
        "1.2.3",
        TrustClass::ConfinedNative
    ));
    assert!(!verify("example/tool", "1.2.4", TrustClass::ConfinedNative));
    assert!(!verify("example/tool", "1.2.3", TrustClass::TrustedStatic));
}
