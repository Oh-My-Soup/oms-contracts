//! Time source that tests can replace.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

/// Time source abstraction used for acknowledgment timestamps, continuation expiration and
/// request signing.
pub trait Clock: Send + Sync {
    fn now_unix_ms(&self) -> u64;

    fn now_unix_secs(&self) -> u64 {
        self.now_unix_ms() / 1_000
    }
}

/// Wall-clock [`Clock`] backed by [`SystemTime::now`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            })
    }
}

/// Deterministic controllable [`Clock`] for tests (e.g., Scenario 12 continuation expiry).
#[derive(Debug)]
pub struct FixedClock {
    now_ms: AtomicU64,
}

impl FixedClock {
    pub const fn new(initial_unix_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_unix_ms),
        }
    }

    pub fn set_unix_ms(&self, unix_ms: u64) {
        self.now_ms.store(unix_ms, Ordering::Release);
    }

    /// Move the clock forward. It stops at `u64::MAX` and never wraps.
    pub fn advance_ms(&self, delta_ms: u64) {
        let mut current = self.now_ms.load(Ordering::Acquire);
        loop {
            let next = current.saturating_add(delta_ms);
            match self.now_ms.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
    }
}

impl Clock for FixedClock {
    fn now_unix_ms(&self) -> u64 {
        self.now_ms.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_clock_stops_at_the_maximum() {
        let clock = FixedClock::new(1_999);
        assert_eq!(clock.now_unix_secs(), 1);
        clock.advance_ms(1);
        assert_eq!(clock.now_unix_secs(), 2);
        clock.advance_ms(u64::MAX);
        assert_eq!(clock.now_unix_ms(), u64::MAX);
    }
}
