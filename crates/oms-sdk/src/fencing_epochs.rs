//! Fencing epochs that a provider stamps onto each request to the
//! [`HttpCredentialBroker`](crate::HttpCredentialBroker) (RFC-0001 §4.3, B5).

use std::sync::{PoisonError, RwLock};

use oms_contracts::{CapabilityEpoch, LeaseEpoch, PolicyEpoch};

/// Snapshot of runtime fencing epochs stamped onto every [`oms_contracts::HttpBrokerRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochSnapshot {
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

impl Default for EpochSnapshot {
    fn default() -> Self {
        Self {
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        }
    }
}

/// Live source of runtime fencing epochs (`lease_epoch`, `policy_epoch`, `capability_epoch`)
/// forwarded to [`HttpCredentialBroker`](crate::HttpCredentialBroker) for dispatch-time
/// revalidation.
pub trait EpochProvider: Send + Sync {
    fn current_epochs(&self) -> EpochSnapshot;
}

/// Fixed epoch provider returning a constant [`EpochSnapshot`].
#[derive(Debug, Clone, Copy, Default)]
pub struct StaticEpochProvider {
    snapshot: EpochSnapshot,
}

impl StaticEpochProvider {
    pub const fn new(snapshot: EpochSnapshot) -> Self {
        Self { snapshot }
    }
}

impl EpochProvider for StaticEpochProvider {
    fn current_epochs(&self) -> EpochSnapshot {
        self.snapshot
    }
}

/// Thread-safe mutable epoch provider for live runtime integration.
///
/// One [`RwLock`] guards the whole [`EpochSnapshot`], so readers never observe
/// mixed-generation `(lease, policy, capability)` epochs.
#[derive(Debug)]
pub struct AtomicEpochProvider {
    snapshot: RwLock<EpochSnapshot>,
}

impl AtomicEpochProvider {
    pub const fn new(initial: EpochSnapshot) -> Self {
        Self {
            snapshot: RwLock::new(initial),
        }
    }

    pub fn set(&self, snapshot: EpochSnapshot) {
        let mut guard = self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = snapshot;
    }
}

impl Default for AtomicEpochProvider {
    fn default() -> Self {
        Self::new(EpochSnapshot::default())
    }
}

impl EpochProvider for AtomicEpochProvider {
    fn current_epochs(&self) -> EpochSnapshot {
        *self.snapshot.read().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;

    fn generation(number: u64) -> EpochSnapshot {
        EpochSnapshot {
            lease_epoch: LeaseEpoch::new(number),
            policy_epoch: PolicyEpoch::new(number),
            capability_epoch: CapabilityEpoch::new(number),
        }
    }

    #[test]
    fn readers_never_see_epochs_of_two_generations() {
        let provider = AtomicEpochProvider::default();
        thread::scope(|scope| {
            scope.spawn(|| {
                for number in 1..=10_000 {
                    provider.set(generation(number));
                }
            });
            for _ in 0..10_000 {
                let seen = provider.current_epochs();
                assert_eq!(seen, generation(seen.lease_epoch.as_u64()));
            }
        });
        assert_eq!(provider.current_epochs(), generation(10_000));
    }
}
