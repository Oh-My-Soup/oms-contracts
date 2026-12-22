//! Multi-interface `oms-module.toml` manifest, cryptographic `ModuleIdentity`,
//! and enforceable `TrustClass` definitions (RFC-0001 §4.1, §4.3, §5.2).

use serde::{Deserialize, Serialize};

use crate::{
    authority::CapabilitySpec,
    error::ContractError,
    ids::{
        ArtifactDigest, ModuleId, PublisherId, RelativeResourcePath, StoreTrustRootId, TargetTriple,
    },
    versions::ContractSlot,
    wit::{MAX_CAPABILITIES_PER_GRANT, MAX_INTERFACES_PER_MANIFEST},
};

/// Enforceable module execution trust class (RFC-0001 §4.3).
///
/// Untrusted modules MUST only receive authority their execution boundary can actually enforce.
/// If required OS/WASM confinement cannot be enforced, activation fails closed (never downgrades).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustClass {
    /// Full process authority; explicitly part of the runtime TCB.
    TrustedStatic,
    /// Native out-of-process RPC module under mandatory OS confinement + host capability broker.
    ConfinedNative,
    /// Phase 2 Wasmtime Component Model (WIT) module with fuel/memory/import caps.
    ConfinedComponent,
    /// Independently trusted local/remote storage, vault, or daemon service.
    PrivilegedService,
}

/// Module execution transport advertised in a manifest and bound into [`ModuleIdentity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleTransport {
    /// Statically compiled Rust crate linked into the host binary (requires `TrustedStatic`).
    StaticRust,
    /// Native subprocess speaking length-prefixed Protobuf RPC over stdin/stdout.
    NativeRpcStdio,
    /// Native process speaking length-prefixed Protobuf RPC over UDS / named pipe.
    NativeRpcSocket,
    /// Phase 2 WebAssembly Component Model (`.wasm`).
    WasmComponent,
    /// Privileged local or remote service endpoint.
    ServiceEndpoint,
}

/// Cryptographically bound module identity (RFC-0001 §5.2).
///
/// Local store aliases are convenience names only and are NEVER part of `ModuleIdentity`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ModuleIdentity {
    pub store_trust_root_id: StoreTrustRootId,
    pub publisher_id: PublisherId,
    pub module_id: ModuleId,
    pub version: semver::Version,
    pub target_triple: TargetTriple,
    pub transport: ModuleTransport,
    pub artifact_digest: ArtifactDigest,
}

/// One `[[interfaces]]` entry inside `oms-module.toml` (RFC-0001 §4.1, R24).
///
/// Modules advertise multiple supported slot interfaces, semantic version ranges,
/// protocol ranges, and declared capabilities rather than a single `kind`/`abi` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceDeclaration {
    pub slot: ContractSlot,
    pub version_range: semver::VersionReq,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_range: Option<semver::VersionReq>,
    #[serde(default)]
    pub capabilities: Vec<CapabilitySpec>,
    #[serde(default)]
    pub negotiated_features: Vec<String>,
}

/// Strictly informational verification claim unless backed by a signed build attestation
/// (RFC-0001 §5.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationClaim {
    #[serde(default)]
    pub verus_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_ref: Option<String>,
}

/// Parsed `oms-module.toml` module manifest (RFC-0001 §4.1, §4.3, §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleManifest {
    pub manifest_schema_version: semver::Version,
    pub module_id: ModuleId,
    pub publisher_id: PublisherId,
    pub module_package_version: semver::Version,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_sdk_version: Option<semver::Version>,
    pub target_triple: TargetTriple,
    pub transport: ModuleTransport,
    pub trust_class: TrustClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<RelativeResourcePath>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub interfaces: Vec<InterfaceDeclaration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_claim: Option<VerificationClaim>,
}

impl ModuleManifest {
    /// Parse and validate an `oms-module.toml` document.
    pub fn from_toml_str(input: &str) -> Result<Self, ContractError> {
        let manifest: Self =
            toml::from_str(input).map_err(|error| ContractError::TomlError(error.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Serialize this manifest to canonical TOML text.
    pub fn to_toml_string(&self) -> Result<String, ContractError> {
        self.validate()?;
        toml::to_string_pretty(self).map_err(|error| ContractError::TomlError(error.to_string()))
    }

    /// Enforce structural, security-boundary, and WIT-bounded list invariants.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.interfaces.is_empty() {
            return Err(ContractError::InvalidManifest(
                "manifest must declare at least one [[interfaces]] entry".to_owned(),
            ));
        }
        if self.interfaces.len() > MAX_INTERFACES_PER_MANIFEST {
            return Err(ContractError::SchemaLimitExceeded {
                field: "manifest.interfaces",
                max: MAX_INTERFACES_PER_MANIFEST,
                actual: self.interfaces.len(),
            });
        }
        for iface in &self.interfaces {
            if iface.capabilities.len() > MAX_CAPABILITIES_PER_GRANT {
                return Err(ContractError::SchemaLimitExceeded {
                    field: "interface.capabilities",
                    max: MAX_CAPABILITIES_PER_GRANT,
                    actual: iface.capabilities.len(),
                });
            }
        }
        // Static Rust transport cannot be declared with non-TrustedStatic trust class.
        if self.transport == ModuleTransport::StaticRust
            && self.trust_class != TrustClass::TrustedStatic
        {
            return Err(ContractError::InvalidManifest(
                "static_rust transport requires trust_class = trusted_static".to_owned(),
            ));
        }
        // Native RPC transports require an entrypoint path when packaged.
        if matches!(
            self.transport,
            ModuleTransport::NativeRpcStdio | ModuleTransport::NativeRpcSocket
        ) && self
            .entrypoint
            .as_ref()
            .is_some_and(RelativeResourcePath::is_root)
        {
            return Err(ContractError::InvalidManifest(
                "native RPC entrypoint must not be the empty root path".to_owned(),
            ));
        }
        Ok(())
    }

    /// Construct a cryptographically bound [`ModuleIdentity`] once store root & digest are verified.
    pub fn into_identity(
        &self,
        store_trust_root_id: StoreTrustRootId,
        artifact_digest: ArtifactDigest,
    ) -> ModuleIdentity {
        ModuleIdentity {
            store_trust_root_id,
            publisher_id: self.publisher_id.clone(),
            module_id: self.module_id.clone(),
            version: self.module_package_version.clone(),
            target_triple: self.target_triple.clone(),
            transport: self.transport,
            artifact_digest,
        }
    }
}
