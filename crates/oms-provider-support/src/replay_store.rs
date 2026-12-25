//! Content-addressed storage of immutable replay payloads (RFC-0001 §4.4 Slot 1, R9).

use std::{
    collections::BTreeMap,
    sync::{PoisonError, RwLock, RwLockReadGuard},
};

use oms_contracts::{BlobRef, BlobVerificationError, ContentDigest, ContractError};

/// Content-addressed blob store used to persist and resolve immutable
/// [`oms_contracts::ReplayAttachment`] payloads referenced by [`BlobRef`].
pub trait ReplayPayloadStore: Send + Sync {
    /// Persist immutable raw payload bytes under `blob_ref`.
    fn store_bytes(&self, blob_ref: BlobRef, bytes: Vec<u8>);

    /// Load immutable raw payload bytes for `blob_ref`, if present.
    fn load_bytes(&self, blob_ref: &BlobRef) -> Option<Vec<u8>>;
}

/// Thread-safe in-memory [`ReplayPayloadStore`] keyed by content-addressed [`BlobRef`].
#[derive(Debug, Default)]
pub struct InMemoryReplayPayloadStore {
    blobs: RwLock<BTreeMap<BlobRef, Vec<u8>>>,
}

impl InMemoryReplayPayloadStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn contains(&self, blob_ref: &BlobRef) -> bool {
        self.read().contains_key(blob_ref)
    }

    fn read(&self) -> RwLockReadGuard<'_, BTreeMap<BlobRef, Vec<u8>>> {
        self.blobs.read().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ReplayPayloadStore for InMemoryReplayPayloadStore {
    fn store_bytes(&self, blob_ref: BlobRef, bytes: Vec<u8>) {
        self.blobs
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(blob_ref, bytes);
    }

    fn load_bytes(&self, blob_ref: &BlobRef) -> Option<Vec<u8>> {
        self.read().get(blob_ref).cloned()
    }
}

/// A stored replay payload does not match the digest in its reference, or its reference is not
/// `blob:sha256:` content-addressed.
pub type ReplayDigestMismatch = BlobVerificationError;

/// Content-address raw payload bytes with SHA-256 (`blob:sha256:<hex>`) and persist them
/// in `store` (if provided).
pub fn store_verified_payload(
    store: Option<&dyn ReplayPayloadStore>,
    bytes: Vec<u8>,
) -> Result<BlobRef, ContractError> {
    let digest = ContentDigest::sha256_of(&bytes);
    let blob_ref = BlobRef::from_sha256_digest(&digest);
    if let Some(payload_store) = store {
        payload_store.store_bytes(blob_ref.clone(), bytes);
    }
    Ok(blob_ref)
}

/// Load raw payload bytes from `store` and verify SHA-256 integrity against `blob_ref`.
///
/// Fails closed (`CS-34`) when `blob_ref` is not `blob:sha256:<hex>` content-addressed or when
/// the stored bytes do not match the digest in `blob_ref`.
pub fn load_verified_payload(
    store: &dyn ReplayPayloadStore,
    blob_ref: &BlobRef,
) -> Result<Option<Vec<u8>>, ReplayDigestMismatch> {
    let Some(bytes) = store.load_bytes(blob_ref) else {
        return Ok(None);
    };
    blob_ref.verify_sha256_bytes(&bytes)?;
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_payload_is_rejected() {
        let store = InMemoryReplayPayloadStore::new();
        let blob_ref = store_verified_payload(Some(&store), b"signed".to_vec()).unwrap();
        assert_eq!(
            load_verified_payload(&store, &blob_ref),
            Ok(Some(b"signed".to_vec()))
        );

        store.store_bytes(blob_ref.clone(), b"tampered".to_vec());
        let error = load_verified_payload(&store, &blob_ref).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "digest mismatch for {blob_ref}: expected {}, got {}",
                ContentDigest::sha256_of(b"signed").as_hex(),
                ContentDigest::sha256_of(b"tampered").as_hex()
            )
        );

        let missing = store_verified_payload(None, b"other".to_vec()).unwrap();
        assert_eq!(load_verified_payload(&store, &missing), Ok(None));

        let malformed = BlobRef::new("blob:sha256:not-hex").unwrap();
        store.store_bytes(malformed.clone(), b"payload".to_vec());
        assert!(load_verified_payload(&store, &malformed).is_err());

        let non_sha256 = BlobRef::new("blob:sha512:00").unwrap();
        store.store_bytes(non_sha256.clone(), b"payload".to_vec());
        let non_sha256_err = load_verified_payload(&store, &non_sha256).unwrap_err();
        assert_eq!(
            non_sha256_err,
            BlobVerificationError::NotContentAddressed {
                blob_ref: non_sha256,
            }
        );
    }
}
