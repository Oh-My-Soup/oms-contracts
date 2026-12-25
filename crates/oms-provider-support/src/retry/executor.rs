//! Async pre-delta retry executor with cancellation racing and injectable clock/sleep hooks
//! (RFC-0001 §4.4 Slot 1, R9, R13).

use std::{
    future::{Future, poll_fn},
    pin::pin,
    task::Poll,
    time::Duration,
};

use oms_sdk::{CancelSignal, Clock};
use thiserror::Error;

use super::{RetryPolicy, compute_backoff_delay};

/// Category of pre-delta retry scheduled by [`execute_pre_delta_with_retry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetryKind {
    /// Transient HTTP status or pre-delta transport failure.
    TransientError,
    /// Benign empty completion with no visible assistant content.
    EmptyCompletion,
}

/// Diagnostic snapshot emitted immediately before sleeping for a retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryAttemptEvent {
    /// One-based index of the attempt that just completed.
    pub attempt: u32,
    /// Kind of retry being performed.
    pub kind: RetryKind,
    /// Delay scheduled before the next attempt.
    pub delay: Duration,
    /// Cumulative retry wait time including `delay`.
    pub cumulative_wait: Duration,
    /// Clock timestamp (Unix ms) when the retry wait was scheduled.
    pub scheduled_at_unix_ms: u64,
}

/// Outcome of one provider attempt executed by [`execute_pre_delta_with_retry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreDeltaAttemptOutcome<T, E> {
    /// Attempt completed with a deliverable result.
    Completed(T),
    /// Attempt failed with a transient error. Retried **only** if `emitted_any_delta` is `false`.
    RetryableError {
        /// Underlying provider error.
        error: E,
        /// Must be `true` once any assistant output delta has been forwarded downstream (`R9`, `R13`).
        emitted_any_delta: bool,
        /// Optional server-supplied `Retry-After` delay (unclamped).
        retry_after: Option<Duration>,
    },
    /// Attempt produced a benign empty completion. Retried **only** if `emitted_any_delta` is
    /// `false` and the empty-completion budget allows; otherwise `result` is returned cleanly.
    EmptyCompletion {
        /// Fallback result returned if retries are disabled, exhausted, or post-delta.
        result: T,
        /// Must be `true` once any assistant output delta has been forwarded downstream (`R9`, `R13`).
        emitted_any_delta: bool,
    },
    /// Attempt failed with a terminal, non-retryable error.
    FatalError(E),
}

/// Error returned by [`execute_pre_delta_with_retry`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PreDeltaRetryError<E> {
    /// Caller cancelled before an attempt started or while waiting between retries.
    #[error("pre-delta retry cancelled")]
    Cancelled,
    /// Underlying attempt error (terminal, post-delta, or retry/wait budget exhausted).
    #[error(transparent)]
    Attempt(E),
}

impl<E> PreDeltaRetryError<E> {
    /// Returns `true` when the retry loop stopped due to cancellation.
    pub const fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled)
    }

    /// Extract the underlying attempt error if this was not a cancellation.
    pub fn into_attempt_error(self) -> Option<E> {
        match self {
            Self::Cancelled => None,
            Self::Attempt(error) => Some(error),
        }
    }
}

/// Runtime hooks (policy, cancellation, clock, sleep, jitter, observer) for
/// [`execute_pre_delta_with_retry_hooks`].
pub struct PreDeltaRetryHooks<'a, S, J, O> {
    /// Bounded retry policy.
    pub policy: RetryPolicy,
    /// Cooperative cancellation signal checked before attempts and raced against sleeps.
    pub cancel: &'a CancelSignal,
    /// Clock used to stamp retry events and derive default jitter.
    pub clock: &'a dyn Clock,
    /// Async sleep implementation (e.g. `tokio::time::sleep` in production or an instant stub in tests).
    pub sleep: S,
    /// Deterministic jitter generator returning a unit value in `[0.0, 1.0]` for a retry index.
    pub next_jitter: J,
    /// Observer notified right before each retry wait begins.
    pub on_retry: O,
}

/// Execute a provider attempt closure with bounded pre-delta transient and empty-completion
/// retries.
///
/// Retries are strictly forbidden once an attempt reports `emitted_any_delta = true` (`R9`, `R13`).
/// Cancellation via `cancel` stops retries before starting an attempt or immediately interrupts
/// an in-progress backoff sleep. Jitter is derived deterministically from `clock` so tests using
/// [`oms_sdk::FixedClock`] and a no-op sleep closure execute instantaneously and deterministically.
pub async fn execute_pre_delta_with_retry<T, E, F, Fut, S, SleepFut>(
    policy: &RetryPolicy,
    cancel: &CancelSignal,
    clock: &dyn Clock,
    sleep: S,
    attempt: F,
) -> Result<T, PreDeltaRetryError<E>>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = PreDeltaAttemptOutcome<T, E>>,
    S: FnMut(Duration) -> SleepFut,
    SleepFut: Future<Output = ()>,
{
    execute_pre_delta_with_retry_hooks(
        PreDeltaRetryHooks {
            policy: *policy,
            cancel,
            clock,
            sleep,
            next_jitter: |retry_index| deterministic_jitter_unit(clock, retry_index),
            on_retry: |_| {},
        },
        attempt,
    )
    .await
}

/// Variant of [`execute_pre_delta_with_retry`] accepting explicit jitter and retry-observer hooks.
pub async fn execute_pre_delta_with_retry_hooks<T, E, F, Fut, S, SleepFut, J, O>(
    mut hooks: PreDeltaRetryHooks<'_, S, J, O>,
    mut attempt: F,
) -> Result<T, PreDeltaRetryError<E>>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = PreDeltaAttemptOutcome<T, E>>,
    S: FnMut(Duration) -> SleepFut,
    SleepFut: Future<Output = ()>,
    J: FnMut(u32) -> f64,
    O: FnMut(RetryAttemptEvent),
{
    let mut attempt_number: u32 = 0;
    let mut transient_retries_used: u32 = 0;
    let mut empty_retries_used: u32 = 0;
    let mut cumulative_wait = Duration::ZERO;
    let max_transient_retries = hooks.policy.max_attempts().saturating_sub(1);
    let hard_iteration_cap = hooks
        .policy
        .max_attempts()
        .saturating_add(hooks.policy.empty_completion_retries());

    while attempt_number < hard_iteration_cap {
        if hooks.cancel.is_cancelled() {
            return Err(PreDeltaRetryError::Cancelled);
        }

        let current_attempt = attempt_number.saturating_add(1);
        let outcome = attempt(current_attempt).await;
        attempt_number = current_attempt;

        match outcome {
            PreDeltaAttemptOutcome::Completed(result) => return Ok(result),
            PreDeltaAttemptOutcome::FatalError(error) => {
                return Err(PreDeltaRetryError::Attempt(error));
            }
            PreDeltaAttemptOutcome::RetryableError {
                error,
                emitted_any_delta,
                retry_after,
            } => {
                if hooks.cancel.is_cancelled() {
                    return Err(PreDeltaRetryError::Cancelled);
                }
                if emitted_any_delta || transient_retries_used >= max_transient_retries {
                    return Err(PreDeltaRetryError::Attempt(error));
                }
                let jitter = (hooks.next_jitter)(transient_retries_used);
                let delay = compute_backoff_delay(
                    transient_retries_used,
                    retry_after,
                    &hooks.policy,
                    jitter,
                );
                if delay > hooks.policy.max_delay() {
                    return Err(PreDeltaRetryError::Attempt(error));
                }
                let next_total_wait = cumulative_wait.saturating_add(delay);
                if next_total_wait > hooks.policy.max_total_wait() {
                    return Err(PreDeltaRetryError::Attempt(error));
                }
                transient_retries_used = transient_retries_used.saturating_add(1);
                cumulative_wait = next_total_wait;
                (hooks.on_retry)(RetryAttemptEvent {
                    attempt: current_attempt,
                    kind: RetryKind::TransientError,
                    delay,
                    cumulative_wait,
                    scheduled_at_unix_ms: hooks.clock.now_unix_ms(),
                });
                if !wait_or_cancel((hooks.sleep)(delay), hooks.cancel).await {
                    return Err(PreDeltaRetryError::Cancelled);
                }
            }
            PreDeltaAttemptOutcome::EmptyCompletion {
                result,
                emitted_any_delta,
            } => {
                if emitted_any_delta
                    || hooks.cancel.is_cancelled()
                    || empty_retries_used >= hooks.policy.empty_completion_retries()
                {
                    return Ok(result);
                }
                let jitter = (hooks.next_jitter)(empty_retries_used);
                let delay = compute_backoff_delay(empty_retries_used, None, &hooks.policy, jitter);
                let next_total_wait = cumulative_wait.saturating_add(delay);
                if next_total_wait > hooks.policy.max_total_wait() {
                    return Ok(result);
                }
                empty_retries_used = empty_retries_used.saturating_add(1);
                cumulative_wait = next_total_wait;
                (hooks.on_retry)(RetryAttemptEvent {
                    attempt: current_attempt,
                    kind: RetryKind::EmptyCompletion,
                    delay,
                    cumulative_wait,
                    scheduled_at_unix_ms: hooks.clock.now_unix_ms(),
                });
                if !wait_or_cancel((hooks.sleep)(delay), hooks.cancel).await {
                    return Err(PreDeltaRetryError::Cancelled);
                }
            }
        }
    }

    Err(PreDeltaRetryError::Cancelled)
}

/// Deterministic unit jitter in `[0.0, 1.0]` derived from clock time and retry index via a
/// `SplitMix64` mixing step (no external RNG dependency).
fn deterministic_jitter_unit(clock: &dyn Clock, retry_index: u32) -> f64 {
    let seed = clock
        .now_unix_ms()
        .wrapping_add(u64::from(retry_index).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let mut mixed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    mixed ^= mixed >> 31;
    let bucket = u32::try_from(mixed % 10_001).unwrap_or(0);
    f64::from(bucket) / 10_000.0
}

/// Race a retry sleep future against [`CancelSignal::cancelled`] without extra runtime deps.
///
/// Returns `true` when the sleep completed normally and `false` when cancelled.
async fn wait_or_cancel(sleep_fut: impl Future<Output = ()>, cancel: &CancelSignal) -> bool {
    if cancel.is_cancelled() {
        return false;
    }
    let mut cancel_wait = cancel.clone();
    let mut sleep_pin = pin!(sleep_fut);
    let mut cancel_pin = pin!(cancel_wait.cancelled());
    poll_fn(|cx| {
        if cancel_pin.as_mut().poll(cx).is_ready() {
            return Poll::Ready(false);
        }
        if sleep_pin.as_mut().poll(cx).is_ready() {
            return Poll::Ready(true);
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use oms_sdk::FixedClock;

    use super::*;

    #[tokio::test]
    async fn pre_delta_executor_retries_transient_errors_and_honors_retry_after_deterministically()
    {
        let clock = FixedClock::new(1_700_000_000_000);
        let cancel = CancelSignal::never();
        let policy = RetryPolicy::default()
            .with_max_attempts(4)
            .with_base_delay(Duration::from_millis(200))
            .with_max_delay(Duration::from_secs(5))
            .with_max_total_wait(Duration::from_secs(10));

        let slept = RefCell::new(Vec::new());
        let events = RefCell::new(Vec::new());
        let attempts = RefCell::new(0u32);

        let result = execute_pre_delta_with_retry_hooks(
            PreDeltaRetryHooks {
                policy,
                cancel: &cancel,
                clock: &clock,
                sleep: |delay: Duration| {
                    slept.borrow_mut().push(delay);
                    clock.advance_ms(u64::try_from(delay.as_millis()).unwrap_or(0));
                    std::future::ready(())
                },
                next_jitter: |_| 1.0,
                on_retry: |event| events.borrow_mut().push(event),
            },
            |attempt_num| {
                *attempts.borrow_mut() += 1;
                async move {
                    match attempt_num {
                        1 => PreDeltaAttemptOutcome::RetryableError {
                            error: "http 429",
                            emitted_any_delta: false,
                            retry_after: Some(Duration::from_millis(750)),
                        },
                        2 => PreDeltaAttemptOutcome::RetryableError {
                            error: "http 503",
                            emitted_any_delta: false,
                            retry_after: None,
                        },
                        _ => PreDeltaAttemptOutcome::Completed("ok"),
                    }
                }
            },
        )
        .await;

        assert_eq!(result, Ok("ok"));
        assert_eq!(*attempts.borrow(), 3);
        assert_eq!(
            *slept.borrow(),
            vec![Duration::from_millis(750), Duration::from_millis(400)]
        );
        assert_eq!(events.borrow().len(), 2);
        assert_eq!(events.borrow()[0].kind, RetryKind::TransientError);
        assert_eq!(events.borrow()[0].scheduled_at_unix_ms, 1_700_000_000_000);
        assert_eq!(events.borrow()[1].scheduled_at_unix_ms, 1_700_000_000_750);
    }

    #[tokio::test]
    async fn pre_delta_executor_never_retries_after_delta_is_emitted() {
        let clock = FixedClock::new(10_000);
        let cancel = CancelSignal::never();
        let policy = RetryPolicy::default()
            .with_max_attempts(4)
            .with_base_delay(Duration::from_millis(100));
        let attempts = RefCell::new(0u32);

        let result: Result<&str, PreDeltaRetryError<&str>> = execute_pre_delta_with_retry(
            &policy,
            &cancel,
            &clock,
            |_| std::future::ready(()),
            |_| {
                *attempts.borrow_mut() += 1;
                async {
                    PreDeltaAttemptOutcome::RetryableError {
                        error: "mid-stream reset",
                        emitted_any_delta: true,
                        retry_after: None,
                    }
                }
            },
        )
        .await;

        assert_eq!(result, Err(PreDeltaRetryError::Attempt("mid-stream reset")));
        assert_eq!(*attempts.borrow(), 1);
    }

    #[tokio::test]
    async fn pre_delta_executor_retries_empty_completions_within_budget_and_falls_back() {
        let clock = FixedClock::new(50_000);
        let cancel = CancelSignal::never();
        let policy = RetryPolicy::default()
            .with_max_attempts(1)
            .with_base_delay(Duration::from_millis(100))
            .with_max_delay(Duration::from_secs(2))
            .with_max_total_wait(Duration::from_secs(5))
            .with_empty_completion_retries(2);

        let attempts = RefCell::new(0u32);
        let recovered: Result<&str, PreDeltaRetryError<&str>> = execute_pre_delta_with_retry(
            &policy,
            &cancel,
            &clock,
            |_| std::future::ready(()),
            |attempt_num| {
                *attempts.borrow_mut() += 1;
                async move {
                    if attempt_num < 3 {
                        PreDeltaAttemptOutcome::EmptyCompletion {
                            result: "empty",
                            emitted_any_delta: false,
                        }
                    } else {
                        PreDeltaAttemptOutcome::Completed("visible text")
                    }
                }
            },
        )
        .await;
        assert_eq!(recovered, Ok("visible text"));
        assert_eq!(*attempts.borrow(), 3);

        // When all empty-completion retries remain empty, the last result is returned cleanly.
        let attempts_exhausted = RefCell::new(0u32);
        let fallback: Result<&str, PreDeltaRetryError<&str>> = execute_pre_delta_with_retry(
            &policy,
            &cancel,
            &clock,
            |_| std::future::ready(()),
            |_| {
                *attempts_exhausted.borrow_mut() += 1;
                async {
                    PreDeltaAttemptOutcome::EmptyCompletion {
                        result: "still-empty",
                        emitted_any_delta: false,
                    }
                }
            },
        )
        .await;
        assert_eq!(fallback, Ok("still-empty"));
        assert_eq!(*attempts_exhausted.borrow(), 3);
    }

    #[tokio::test]
    async fn pre_delta_executor_respects_total_wait_cap_and_mid_sleep_cancellation() {
        let clock = FixedClock::new(1_000);
        let cancel = CancelSignal::never();
        let tight_policy = RetryPolicy::default()
            .with_max_attempts(4)
            .with_base_delay(Duration::from_secs(2))
            .with_max_delay(Duration::from_secs(10))
            .with_max_total_wait(Duration::from_secs(1));

        let attempts = RefCell::new(0u32);
        let budget_stop: Result<&str, PreDeltaRetryError<&str>> = execute_pre_delta_with_retry(
            &tight_policy,
            &cancel,
            &clock,
            |_| std::future::ready(()),
            |_| {
                *attempts.borrow_mut() += 1;
                async {
                    PreDeltaAttemptOutcome::RetryableError {
                        error: "overloaded",
                        emitted_any_delta: false,
                        retry_after: Some(Duration::from_secs(5)),
                    }
                }
            },
        )
        .await;
        assert_eq!(budget_stop, Err(PreDeltaRetryError::Attempt("overloaded")));
        assert_eq!(*attempts.borrow(), 1);

        // Cancellation mid-sleep immediately interrupts the wait without running attempt 2.
        let (cancel_tx, cancel_rx) = CancelSignal::channel();
        let loose_policy = RetryPolicy::default()
            .with_max_attempts(3)
            .with_base_delay(Duration::from_millis(500));
        let cancel_attempts = RefCell::new(0u32);
        let cancelled: Result<&str, PreDeltaRetryError<&str>> = execute_pre_delta_with_retry(
            &loose_policy,
            &cancel_rx,
            &clock,
            |_| {
                cancel_tx.send(true).unwrap();
                std::future::pending::<()>()
            },
            |_| {
                *cancel_attempts.borrow_mut() += 1;
                async {
                    PreDeltaAttemptOutcome::RetryableError {
                        error: "http 503",
                        emitted_any_delta: false,
                        retry_after: None,
                    }
                }
            },
        )
        .await;
        assert_eq!(cancelled, Err(PreDeltaRetryError::Cancelled));
        assert_eq!(*cancel_attempts.borrow(), 1);
    }

    #[tokio::test]
    async fn pre_delta_executor_stops_immediately_on_fatal_error_no_retry_or_pre_cancel() {
        let clock = FixedClock::new(1_000);
        let cancel = CancelSignal::never();
        let policy = RetryPolicy::default();

        let fatal_attempts = RefCell::new(0u32);
        let fatal: Result<&str, PreDeltaRetryError<&str>> = execute_pre_delta_with_retry(
            &policy,
            &cancel,
            &clock,
            |_| std::future::ready(()),
            |_| {
                *fatal_attempts.borrow_mut() += 1;
                async { PreDeltaAttemptOutcome::FatalError("http 400 bad request") }
            },
        )
        .await;
        assert_eq!(
            fatal,
            Err(PreDeltaRetryError::Attempt("http 400 bad request"))
        );
        assert_eq!(*fatal_attempts.borrow(), 1);

        let no_retry_attempts = RefCell::new(0u32);
        let no_retry_res: Result<&str, PreDeltaRetryError<&str>> = execute_pre_delta_with_retry(
            &RetryPolicy::no_retry(),
            &cancel,
            &clock,
            |_| std::future::ready(()),
            |_| {
                *no_retry_attempts.borrow_mut() += 1;
                async {
                    PreDeltaAttemptOutcome::RetryableError {
                        error: "http 503",
                        emitted_any_delta: false,
                        retry_after: None,
                    }
                }
            },
        )
        .await;
        assert_eq!(no_retry_res, Err(PreDeltaRetryError::Attempt("http 503")));
        assert_eq!(*no_retry_attempts.borrow(), 1);

        let (cancel_tx, pre_cancelled) = CancelSignal::channel();
        cancel_tx.send(true).unwrap();
        let pre_cancel_attempts = RefCell::new(0u32);
        let cancelled: Result<&str, PreDeltaRetryError<&str>> = execute_pre_delta_with_retry(
            &policy,
            &pre_cancelled,
            &clock,
            |_| std::future::ready(()),
            |_| {
                *pre_cancel_attempts.borrow_mut() += 1;
                async { PreDeltaAttemptOutcome::Completed("should not run") }
            },
        )
        .await;
        assert!(cancelled.unwrap_err().is_cancelled());
        assert_eq!(*pre_cancel_attempts.borrow(), 0);
    }

    #[tokio::test]
    async fn pre_delta_executor_returns_error_immediately_when_retry_after_exceeds_max_delay() {
        let clock = FixedClock::new(1_000);
        let cancel = CancelSignal::never();
        // Default policy has max_delay = 30s and max_total_wait = 60s.
        let policy = RetryPolicy::default();
        let attempts = RefCell::new(0u32);
        let sleeps = RefCell::new(Vec::new());

        let result: Result<&str, PreDeltaRetryError<&str>> = execute_pre_delta_with_retry(
            &policy,
            &cancel,
            &clock,
            |delay| {
                sleeps.borrow_mut().push(delay);
                std::future::ready(())
            },
            |_| {
                *attempts.borrow_mut() += 1;
                async {
                    PreDeltaAttemptOutcome::RetryableError {
                        error: "http 429",
                        emitted_any_delta: false,
                        retry_after: Some(Duration::from_secs(120)),
                    }
                }
            },
        )
        .await;

        assert_eq!(result, Err(PreDeltaRetryError::Attempt("http 429")));
        assert_eq!(*attempts.borrow(), 1);
        assert!(sleeps.borrow().is_empty());

        // Even when Retry-After <= max_delay, exceeding remaining max_total_wait returns at once.
        let cumulative_policy = RetryPolicy::default()
            .with_max_attempts(4)
            .with_max_delay(Duration::from_secs(30))
            .with_max_total_wait(Duration::from_secs(40));
        let attempts2 = RefCell::new(0u32);
        let sleeps2 = RefCell::new(Vec::new());
        let result2: Result<&str, PreDeltaRetryError<&str>> = execute_pre_delta_with_retry(
            &cumulative_policy,
            &cancel,
            &clock,
            |delay| {
                sleeps2.borrow_mut().push(delay);
                std::future::ready(())
            },
            |attempt_num| {
                *attempts2.borrow_mut() += 1;
                async move {
                    if attempt_num == 1 {
                        PreDeltaAttemptOutcome::RetryableError {
                            error: "http 429 first",
                            emitted_any_delta: false,
                            retry_after: Some(Duration::from_secs(20)),
                        }
                    } else {
                        PreDeltaAttemptOutcome::RetryableError {
                            error: "http 429 second",
                            emitted_any_delta: false,
                            retry_after: Some(Duration::from_secs(25)),
                        }
                    }
                }
            },
        )
        .await;
        assert_eq!(result2, Err(PreDeltaRetryError::Attempt("http 429 second")));
        assert_eq!(*attempts2.borrow(), 2);
        assert_eq!(*sleeps2.borrow(), vec![Duration::from_secs(20)]);
    }
}
