//! Allocation of internal [`LogicalCallId`]s.

use std::sync::atomic::{AtomicU64, Ordering};

use oms_contracts::LogicalCallId;
use thiserror::Error;

/// Every [`LogicalCallId`] up to `u64::MAX` was used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("logical_call_id counter exhausted (u64::MAX reached)")]
pub struct LogicalCallIdsExhausted;

/// Checked, monotonic, non-wrapping allocator for internal [`LogicalCallId`]s (RFC-0001 §2.2, B4).
#[derive(Debug)]
pub struct LogicalCallIdAllocator {
    /// The next identifier, or `0` after `u64::MAX` was allocated.
    next_id: AtomicU64,
}

impl LogicalCallIdAllocator {
    /// Create an allocator starting from `first_id` (must be non-zero).
    pub const fn new(first_id: LogicalCallId) -> Self {
        Self {
            next_id: AtomicU64::new(first_id.as_u64()),
        }
    }

    /// Allocate the next unique [`LogicalCallId`] using checked non-wrapping arithmetic.
    ///
    /// Never wraps or reuses an identifier.
    pub fn allocate(&self) -> Result<LogicalCallId, LogicalCallIdsExhausted> {
        let mut current = self.next_id.load(Ordering::Acquire);
        loop {
            if current == 0 {
                return Err(LogicalCallIdsExhausted);
            }
            let next = current.checked_add(1).unwrap_or(0);
            match self.next_id.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(LogicalCallId::new(current)),
                Err(observed) => current = observed,
            }
        }
    }
}

impl Default for LogicalCallIdAllocator {
    fn default() -> Self {
        Self::new(LogicalCallId::initial())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_never_wrap() {
        let allocator = LogicalCallIdAllocator::new(LogicalCallId::new(u64::MAX - 1));
        assert_eq!(allocator.allocate(), Ok(LogicalCallId::new(u64::MAX - 1)));
        assert_eq!(allocator.allocate(), Ok(LogicalCallId::new(u64::MAX)));
        assert_eq!(allocator.allocate(), Err(LogicalCallIdsExhausted));
        assert_eq!(allocator.allocate(), Err(LogicalCallIdsExhausted));
    }
}
