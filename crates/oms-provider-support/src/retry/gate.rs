//! Shared pre-delta event gating, sleeper abstraction, receiver-close sleep racing, and
//! transport/completion classification shared across all OMS model providers
//! (RFC-0001 §4.4 Slot 1, R9, R13, `CS-37`, `CS-85`).

use std::{
    future::{Future, poll_fn},
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Poll,
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{ProviderEvent, ProviderTurnResult};
use oms_sdk::{CancelSignal, Clock, SdkError};
use thiserror::Error;
use tokio::sync::mpsc;

use super::{
    PreDeltaAttemptOutcome, PreDeltaRetryError, RetryPolicy, execute_pre_delta_with_retry,
    is_benign_empty_completion,
};

/// Upper bound on pre-delta lifecycle events staged before the first observable assistant delta
/// or final attempt commit (`CS-37`).
pub const MAX_STAGED_PRE_DELTA_EVENTS: usize = 64;

/// Downstream [`ProviderEvent`] channel closed while forwarding or flushing turn events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("provider stream event receiver closed")]
pub struct StreamReceiverClosed;

/// Async sleep abstraction used between pre-delta retry attempts so production uses
/// `tokio::time::sleep` while deterministic tests inject instant or recording sleepers.
#[async_trait]
pub trait RetrySleeper: Send + Sync {
    /// Wait for `duration` before the next retry attempt.
    async fn sleep(&self, duration: Duration);
}

/// Default [`RetrySleeper`] backed by [`tokio::time::sleep`].
#[derive(Debug, Default, Clone, Copy)]
pub struct TokioRetrySleeper;

#[async_trait]
impl RetrySleeper for TokioRetrySleeper {
    async fn sleep(&self, duration: Duration) {
        if !duration.is_zero() {
            tokio::time::sleep(duration).await;
        }
    }
}

/// Sleep for `delay` unless `downstream` closes first, avoiding stranded sleeps when the caller
/// cancels or drops its event receiver.
pub async fn sleep_or_receiver_closed(delay: Duration, downstream: mpsc::Sender<ProviderEvent>) {
    sleep_with_sleeper_or_closed(&TokioRetrySleeper, delay, &downstream).await;
}

/// Sleep via `sleeper` for `delay` unless `downstream` closes first.
pub async fn sleep_with_sleeper_or_closed(
    sleeper: &dyn RetrySleeper,
    delay: Duration,
    downstream: &mpsc::Sender<ProviderEvent>,
) {
    if delay.is_zero() || downstream.is_closed() {
        return;
    }
    let mut sleep_fut = pin!(sleeper.sleep(delay));
    let mut closed_fut = pin!(downstream.closed());
    poll_fn(|cx| {
        if closed_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        if sleep_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        Poll::Pending
    })
    .await;
}

/// Returns `true` when `event` represents observable assistant output that forbids any subsequent
/// pre-delta retry (`R9`, `R13`).
pub const fn is_observable_delta(event: &ProviderEvent) -> bool {
    matches!(
        event,
        ProviderEvent::TextDelta { .. }
            | ProviderEvent::ReasoningDelta { .. }
            | ProviderEvent::ToolCallArgumentsDelta { .. }
            | ProviderEvent::ToolCallProposed(_)
            | ProviderEvent::RefusalDiagnostic { .. }
    )
}

/// Decide whether a pre-response [`SdkError`] from the HTTP broker is eligible for pre-delta
/// retry (`CS-85`).
///
/// - [`SdkError::ConnectionLost`] is retryable **only** when the caller guarantees no HTTP
///   response has been received yet and no output delta was emitted (`R13`). Retrying after
///   `ConnectionLost` still carries duplicate-billing risk if the upstream server received the
///   request before the socket dropped; we accept that risk here because transient pre-response
///   resets are short-lived and the runtime has not yet observed any output delta.
/// - [`SdkError::ProviderRejected`] defers to its structured `retryable` flag, except that a
///   context overflow is never retried: the same request would overflow again.
/// - [`SdkError::TimedOut`] is **never** retried here because broker timeouts typically span
///   minutes after the request has already reached the upstream provider, where automatic retries
///   risk multi-minute stalls in addition to duplicate billing.
/// - Cancellations, epoch/fence/capability denials, invalid arguments, and internal errors are
///   never retried.
pub const fn is_retryable_sdk_error(error: &SdkError) -> bool {
    match error {
        SdkError::ConnectionLost(_) => true,
        SdkError::ProviderRejected {
            retryable,
            context_overflow,
            ..
        } => *retryable && !*context_overflow,
        SdkError::TimedOut(_)
        | SdkError::Cancelled(_)
        | SdkError::CapabilityDenied(_)
        | SdkError::StaleEpoch(_)
        | SdkError::FenceConflict(_)
        | SdkError::InvalidArgument(_)
        | SdkError::NotFound(_)
        | SdkError::Contract(_)
        | SdkError::MemoryDeleted(_)
        | SdkError::Wire(_)
        | SdkError::Internal(_) => false,
    }
}

/// Shared per-turn acknowledgement tracker passed to [`EventGate::pre_delta_with_ack`].
///
/// Cheaply cloneable handle backed by an `Arc<AtomicBool>` so async attempt closures can move a
/// clone cleanly without lifetime bounds. Ensures the first [`ProviderEvent::RequestAcknowledged`]
/// of a turn is forwarded downstream immediately (so pre-delta stream failures or cancellations
/// while thinking still record `Acknowledged` rather than `DeliveryUnknown`), while suppressing
/// duplicate acknowledgements from subsequent retry attempts.
#[derive(Debug, Clone, Default)]
pub struct TurnAckTracker {
    sent: Arc<AtomicBool>,
}

impl TurnAckTracker {
    /// Create a fresh tracker that has not yet emitted [`ProviderEvent::RequestAcknowledged`].
    pub fn new() -> Self {
        Self {
            sent: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Claim permission to emit [`ProviderEvent::RequestAcknowledged`]. Returns `true` for the
    /// first caller and `false` for all subsequent callers.
    pub fn claim_first(&self) -> bool {
        !self.sent.swap(true, Ordering::AcqRel)
    }

    /// Returns `true` if [`ProviderEvent::RequestAcknowledged`] has already been forwarded.
    pub fn was_sent(&self) -> bool {
        self.sent.load(Ordering::Acquire)
    }
}

/// Pre-delta event sink shared by OMS model providers (`R9`, `R13`, `CS-85`).
///
/// - Forwards the first [`ProviderEvent::RequestAcknowledged`] of a turn immediately without
///   marking `emitted_any_delta = true`, so pre-delta failures or cancellations after server
///   acknowledgement still report delivery accurately to the runtime.
/// - Stages other pre-delta lifecycle events (`UsageUpdate`, `ReplayAttachmentProduced`,
///   `ContinuationUpdated`, `Completed`) in a bounded buffer (`MAX_STAGED_PRE_DELTA_EVENTS`) until
///   the first observable delta arrives or the winning attempt commits, preventing duplicate
///   lifecycle events across pre-delta and empty-completion retries.
pub struct EventGate<'a> {
    downstream: &'a mpsc::Sender<ProviderEvent>,
    stage_pre_delta: bool,
    ack_tracker: Option<TurnAckTracker>,
    local_ack_sent: bool,
    buffered: Vec<ProviderEvent>,
    emitted_any_delta: bool,
}

impl<'a> EventGate<'a> {
    /// Direct pass-through sink used by standalone parsers that do not execute retries.
    pub const fn passthrough(downstream: &'a mpsc::Sender<ProviderEvent>) -> Self {
        Self {
            downstream,
            stage_pre_delta: false,
            ack_tracker: None,
            local_ack_sent: false,
            buffered: Vec::new(),
            emitted_any_delta: false,
        }
    }

    /// Pre-delta gating sink for a single attempt without cross-attempt acknowledgement
    /// deduplication. Prefer [`Self::pre_delta_with_ack`] inside retry loops.
    pub const fn pre_delta(downstream: &'a mpsc::Sender<ProviderEvent>) -> Self {
        Self {
            downstream,
            stage_pre_delta: true,
            ack_tracker: None,
            local_ack_sent: false,
            buffered: Vec::new(),
            emitted_any_delta: false,
        }
    }

    /// Pre-delta gating sink sharing `ack_tracker` across all retry attempts of one turn.
    pub const fn pre_delta_with_ack(
        downstream: &'a mpsc::Sender<ProviderEvent>,
        ack_tracker: TurnAckTracker,
    ) -> Self {
        Self {
            downstream,
            stage_pre_delta: true,
            ack_tracker: Some(ack_tracker),
            local_ack_sent: false,
            buffered: Vec::new(),
            emitted_any_delta: false,
        }
    }

    /// Returns `true` once any observable assistant output event has been forwarded downstream.
    pub const fn emitted_any_delta(&self) -> bool {
        self.emitted_any_delta
    }

    /// Returns `true` if the downstream receiver has already been dropped.
    pub fn is_receiver_closed(&self) -> bool {
        self.downstream.is_closed()
    }

    /// Emit or stage `event` according to pre-delta gating rules.
    pub async fn send(&mut self, event: ProviderEvent) -> Result<(), StreamReceiverClosed> {
        if self.downstream.is_closed() {
            return Err(StreamReceiverClosed);
        }

        if matches!(event, ProviderEvent::RequestAcknowledged { .. }) {
            let should_send = if let Some(tracker) = &self.ack_tracker {
                tracker.claim_first()
            } else {
                let first = !self.local_ack_sent;
                self.local_ack_sent = true;
                first
            };
            return if should_send {
                send_direct(self.downstream, event).await
            } else {
                Ok(())
            };
        }

        if !self.stage_pre_delta || self.emitted_any_delta {
            if is_observable_delta(&event) {
                self.emitted_any_delta = true;
            }
            return send_direct(self.downstream, event).await;
        }

        if is_observable_delta(&event) {
            self.emitted_any_delta = true;
            for staged in self.buffered.drain(..) {
                send_direct(self.downstream, staged).await?;
            }
            return send_direct(self.downstream, event).await;
        }

        if self.buffered.len() < MAX_STAGED_PRE_DELTA_EVENTS {
            self.buffered.push(event);
            Ok(())
        } else {
            // Bounded staging cap reached: flush staged events and transition to live pass-through
            // so we never duplicate already-forwarded events or grow memory unboundedly (`CS-37`).
            self.emitted_any_delta = true;
            for staged in self.buffered.drain(..) {
                send_direct(self.downstream, staged).await?;
            }
            send_direct(self.downstream, event).await
        }
    }

    /// Consume this gate and return `(emitted_any_delta, remaining_staged_events)`.
    pub fn into_staged(self) -> (bool, Vec<ProviderEvent>) {
        (self.emitted_any_delta, self.buffered)
    }

    /// Flush all remaining staged lifecycle events downstream directly.
    pub async fn flush_remaining(self) -> Result<(), StreamReceiverClosed> {
        flush_staged_events(self.downstream, self.buffered).await
    }
}

/// Completed provider attempt paired with staged pre-delta lifecycle events awaiting commit.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingTurnCommit {
    /// Finalized provider turn result.
    pub result: ProviderTurnResult,
    /// Staged lifecycle events to flush once this attempt is selected as final.
    pub staged_events: Vec<ProviderEvent>,
}

impl PendingTurnCommit {
    /// Pair a finalized [`ProviderTurnResult`] with remaining staged lifecycle events.
    pub const fn new(result: ProviderTurnResult, staged_events: Vec<ProviderEvent>) -> Self {
        Self {
            result,
            staged_events,
        }
    }

    /// Flush all staged lifecycle events to `downstream` and return the finalized result.
    pub async fn commit(
        self,
        downstream: &mpsc::Sender<ProviderEvent>,
    ) -> Result<ProviderTurnResult, StreamReceiverClosed> {
        flush_staged_events(downstream, self.staged_events).await?;
        Ok(self.result)
    }
}

/// Flush staged lifecycle events in order to `downstream`.
pub async fn flush_staged_events(
    downstream: &mpsc::Sender<ProviderEvent>,
    staged: Vec<ProviderEvent>,
) -> Result<(), StreamReceiverClosed> {
    for event in staged {
        send_direct(downstream, event).await?;
    }
    Ok(())
}

/// Classify a finalized turn attempt into [`PreDeltaAttemptOutcome::EmptyCompletion`] or
/// [`PreDeltaAttemptOutcome::Completed`] using [`is_benign_empty_completion`].
pub fn classify_turn_completion<E>(
    result: ProviderTurnResult,
    gate: EventGate<'_>,
) -> PreDeltaAttemptOutcome<PendingTurnCommit, E> {
    let (emitted_any_delta, staged_events) = gate.into_staged();
    let benign_empty = is_benign_empty_completion(&result, emitted_any_delta);
    let commit = PendingTurnCommit::new(result, staged_events);
    if benign_empty {
        PreDeltaAttemptOutcome::EmptyCompletion {
            result: commit,
            emitted_any_delta,
        }
    } else {
        PreDeltaAttemptOutcome::Completed(commit)
    }
}

/// Execute a streaming provider turn under [`execute_pre_delta_with_retry`] with a shared
/// [`TurnAckTracker`], whole-turn `event_tx.closed()` racing, and staged-event commit flushing.
///
/// Racing the entire turn (both active attempts and retry waits) against `event_tx.closed()`
/// guarantees that dropping the downstream event receiver aborts immediately with
/// `map_closed(StreamReceiverClosed)` and never starts subsequent retry attempts.
#[expect(
    clippy::too_many_arguments,
    reason = "orchestrates retry policy, cancellation, clock, sleeper, event sink, error mappers, and attempt closure"
)]
pub async fn run_pre_delta_turn<E, F, Fut>(
    policy: &RetryPolicy,
    cancel: &CancelSignal,
    clock: &dyn Clock,
    sleeper: &dyn RetrySleeper,
    event_tx: &mpsc::Sender<ProviderEvent>,
    mut map_retry_error: impl FnMut(PreDeltaRetryError<E>) -> E,
    mut map_closed: impl FnMut(StreamReceiverClosed) -> E,
    mut attempt: F,
) -> Result<ProviderTurnResult, E>
where
    F: FnMut(u32, TurnAckTracker) -> Fut,
    Fut: Future<Output = PreDeltaAttemptOutcome<PendingTurnCommit, E>>,
{
    if event_tx.is_closed() {
        return Err(map_closed(StreamReceiverClosed));
    }
    let ack_tracker = TurnAckTracker::new();
    let raced = {
        let mut turn_fut = pin!(execute_pre_delta_with_retry(
            policy,
            cancel,
            clock,
            |delay| async move {
                sleep_with_sleeper_or_closed(sleeper, delay, event_tx).await;
                if event_tx.is_closed() {
                    // The receiver can close after the race below polled `closed_fut`. Returning
                    // would start another attempt, so wait for the race to end the turn.
                    std::future::pending::<()>().await;
                }
            },
            |attempt_number| attempt(attempt_number, ack_tracker.clone()),
        ));
        let mut closed_fut = pin!(event_tx.closed());
        poll_fn(|cx| {
            if closed_fut.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(None));
            }
            match turn_fut.as_mut().poll(cx) {
                Poll::Ready(Ok(commit)) => Poll::Ready(Ok(commit)),
                Poll::Ready(Err(err)) => Poll::Ready(Err(Some(err))),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    };
    let commit = match raced {
        Ok(commit) => commit,
        Err(Some(err)) => return Err(map_retry_error(err)),
        Err(None) => return Err(map_closed(StreamReceiverClosed)),
    };

    commit.commit(event_tx).await.map_err(&mut map_closed)
}

async fn send_direct(
    downstream: &mpsc::Sender<ProviderEvent>,
    event: ProviderEvent,
) -> Result<(), StreamReceiverClosed> {
    downstream
        .send(event)
        .await
        .map_err(|_| StreamReceiverClosed)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use oms_contracts::{ContentBlock, ProviderFinishReason, TokenUsage};
    use oms_sdk::FixedClock;

    use super::*;

    struct RecordingSleeper {
        delays: std::sync::Mutex<Vec<Duration>>,
    }

    impl RecordingSleeper {
        fn new() -> Self {
            Self {
                delays: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl RetrySleeper for RecordingSleeper {
        async fn sleep(&self, duration: Duration) {
            self.delays.lock().unwrap().push(duration);
        }
    }

    struct PendingSleeper;

    #[async_trait]
    impl RetrySleeper for PendingSleeper {
        async fn sleep(&self, _duration: Duration) {
            std::future::pending::<()>().await;
        }
    }

    fn turn_with_text(text: &str) -> ProviderTurnResult {
        ProviderTurnResult {
            response_id: Some("resp-1".to_owned()),
            assistant_content: if text.is_empty() {
                Vec::new()
            } else {
                vec![ContentBlock::Text {
                    text: text.to_owned(),
                }]
            },
            tool_calls: Vec::new(),
            finish_reason: ProviderFinishReason::Stop,
            usage: TokenUsage::default(),
            replay_attachments: Vec::new(),
            continuation: None,
        }
    }

    #[tokio::test]
    async fn event_gate_forwards_first_request_acknowledged_immediately_and_deduplicates_retries() {
        let (tx, mut rx) = mpsc::channel(16);
        let tracker = TurnAckTracker::new();

        // Attempt 1 receives RequestAcknowledged and a staged UsageUpdate, then fails pre-delta.
        let mut gate1 = EventGate::pre_delta_with_ack(&tx, tracker.clone());
        gate1
            .send(ProviderEvent::RequestAcknowledged {
                response_id: Some("resp-attempt-1".to_owned()),
                acknowledged_at_unix_ms: 1_000,
            })
            .await
            .unwrap();
        gate1
            .send(ProviderEvent::UsageUpdate(TokenUsage {
                input_tokens: 10,
                ..TokenUsage::default()
            }))
            .await
            .unwrap();
        assert!(!gate1.emitted_any_delta());
        assert!(tracker.was_sent());

        // Even before attempt 1 commits (or if it errors), RequestAcknowledged is already live!
        let first = rx.try_recv().unwrap();
        assert_eq!(
            first,
            ProviderEvent::RequestAcknowledged {
                response_id: Some("resp-attempt-1".to_owned()),
                acknowledged_at_unix_ms: 1_000,
            }
        );
        // UsageUpdate remains staged (not yet sent) and is dropped when attempt 1 is discarded.
        assert!(rx.try_recv().is_err());
        drop(gate1);

        // Attempt 2 receives another RequestAcknowledged (suppressed) then a TextDelta.
        let mut gate2 = EventGate::pre_delta_with_ack(&tx, tracker.clone());
        gate2
            .send(ProviderEvent::RequestAcknowledged {
                response_id: Some("resp-attempt-2".to_owned()),
                acknowledged_at_unix_ms: 2_000,
            })
            .await
            .unwrap();
        gate2
            .send(ProviderEvent::UsageUpdate(TokenUsage {
                input_tokens: 12,
                output_tokens: 3,
                ..TokenUsage::default()
            }))
            .await
            .unwrap();
        gate2
            .send(ProviderEvent::TextDelta {
                delta: "hello".to_owned(),
            })
            .await
            .unwrap();
        assert!(gate2.emitted_any_delta());

        // Downstream sees attempt 2's UsageUpdate + TextDelta, with zero duplicate ack!
        assert!(
            matches!(rx.try_recv().unwrap(), ProviderEvent::UsageUpdate(usage) if usage.input_tokens == 12)
        );
        assert_eq!(
            rx.try_recv().unwrap(),
            ProviderEvent::TextDelta {
                delta: "hello".to_owned(),
            }
        );
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn sleep_with_sleeper_or_closed_wakes_immediately_when_receiver_drops() {
        let (tx, rx) = mpsc::channel::<ProviderEvent>(1);
        drop(rx);
        sleep_with_sleeper_or_closed(&PendingSleeper, Duration::from_secs(300), &tx).await;
    }

    #[tokio::test]
    async fn run_pre_delta_turn_stops_immediately_when_receiver_drops_during_retry_wait() {
        struct SignallingSleeper {
            entered: Arc<tokio::sync::Notify>,
        }

        #[async_trait]
        impl RetrySleeper for SignallingSleeper {
            async fn sleep(&self, _duration: Duration) {
                self.entered.notify_one();
                std::future::pending::<()>().await;
            }
        }

        let clock = FixedClock::new(10_000);
        let cancel = CancelSignal::never();
        let entered = Arc::new(tokio::sync::Notify::new());
        let sleeper = SignallingSleeper {
            entered: Arc::clone(&entered),
        };
        let policy = RetryPolicy::default()
            .with_max_attempts(4)
            .with_max_delay(Duration::from_secs(30))
            .with_max_total_wait(Duration::from_secs(60));
        let (tx, rx) = mpsc::channel(16);
        let attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));

        // Drop the receiver ONLY AFTER attempt 1 has failed with 429 Retry-After: 20s and entered
        // the retry sleep — `run_pre_delta_turn` must abort with `StreamReceiverClosed` immediately
        // and NEVER launch attempt 2, 3, or 4.
        let entered_wait = Arc::clone(&entered);
        let drop_task = tokio::spawn(async move {
            entered_wait.notified().await;
            drop(rx);
        });

        let attempts_ref = Arc::clone(&attempts);
        let err: Result<ProviderTurnResult, &'static str> = run_pre_delta_turn(
            &policy,
            &cancel,
            &clock,
            &sleeper,
            &tx,
            |retry_err| match retry_err {
                PreDeltaRetryError::Cancelled => "cancelled",
                PreDeltaRetryError::Attempt(inner) => inner,
            },
            |_| "closed",
            |_attempt_num, _ack_tracker| {
                attempts_ref.fetch_add(1, Ordering::SeqCst);
                async {
                    PreDeltaAttemptOutcome::RetryableError {
                        error: "rate_limited",
                        retry_after: Some(Duration::from_secs(20)),
                        emitted_any_delta: false,
                    }
                }
            },
        )
        .await;

        drop_task.await.unwrap();
        assert_eq!(err, Err("closed"));
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "dropping the receiver during retry wait must never start subsequent attempts"
        );
    }

    #[tokio::test]
    async fn run_pre_delta_turn_starts_no_attempt_after_the_receiver_drops_during_one() {
        let clock = FixedClock::new(10_000);
        let cancel = CancelSignal::never();
        let sleeper = RecordingSleeper::new();
        let (tx, rx) = mpsc::channel(16);
        let mut receiver = Some(rx);
        let mut attempts = 0u32;

        let result: Result<ProviderTurnResult, &'static str> = run_pre_delta_turn(
            &RetryPolicy::default(),
            &cancel,
            &clock,
            &sleeper,
            &tx,
            |err| err.into_attempt_error().unwrap_or("cancelled"),
            |_| "closed",
            |_attempt_num, _ack_tracker| {
                attempts += 1;
                // The drop and the failure happen in the same poll of the turn.
                drop(receiver.take());
                async {
                    PreDeltaAttemptOutcome::RetryableError {
                        error: "unavailable",
                        retry_after: None,
                        emitted_any_delta: false,
                    }
                }
            },
        )
        .await;

        assert_eq!(result, Err("closed"));
        assert_eq!(attempts, 1);
    }

    #[test]
    fn retryable_sdk_error_allows_connection_lost_and_rejects_timed_out() {
        assert!(is_retryable_sdk_error(&SdkError::connection_lost(
            "eof before headers"
        )));
        assert!(!is_retryable_sdk_error(&SdkError::TimedOut(
            "120s broker timeout".to_owned()
        )));
        assert!(!is_retryable_sdk_error(&SdkError::Cancelled(
            "user cancelled".to_owned()
        )));
        assert!(!is_retryable_sdk_error(&SdkError::StaleEpoch(
            "revoked".to_owned()
        )));
        assert!(is_retryable_sdk_error(&SdkError::ProviderRejected {
            status: 429,
            retryable: true,
            retry_after: Some(Duration::from_secs(2)),
            context_overflow: false,
            message: "rate limited".to_owned(),
        }));
        assert!(!is_retryable_sdk_error(&SdkError::ProviderRejected {
            status: 401,
            retryable: false,
            retry_after: None,
            context_overflow: false,
            message: "unauthorized".to_owned(),
        }));
        // Sending the same oversized request again cannot succeed.
        assert!(!is_retryable_sdk_error(&SdkError::ProviderRejected {
            status: 429,
            retryable: true,
            retry_after: None,
            context_overflow: true,
            message: "prompt is too long".to_owned(),
        }));
    }

    #[tokio::test]
    async fn run_pre_delta_turn_retries_benign_empty_completion_and_commits_staged_events() {
        let clock = FixedClock::new(10_000);
        let cancel = CancelSignal::never();
        let sleeper = RecordingSleeper::new();
        let policy = RetryPolicy::default()
            .with_base_delay(Duration::from_millis(50))
            .with_empty_completion_retries(2);
        let (tx, mut rx) = mpsc::channel(16);
        let attempts = RefCell::new(0u32);

        let result: Result<ProviderTurnResult, &'static str> = run_pre_delta_turn(
            &policy,
            &cancel,
            &clock,
            &sleeper,
            &tx,
            |err| match err {
                PreDeltaRetryError::Cancelled => "cancelled",
                PreDeltaRetryError::Attempt(inner) => inner,
            },
            |_| "closed",
            |attempt_num, ack_tracker| {
                *attempts.borrow_mut() += 1;
                let tx_ref = &tx;
                async move {
                    let mut gate = EventGate::pre_delta_with_ack(tx_ref, ack_tracker);
                    gate.send(ProviderEvent::RequestAcknowledged {
                        response_id: Some(format!("resp-{attempt_num}")),
                        acknowledged_at_unix_ms: 10_000,
                    })
                    .await
                    .unwrap();
                    if attempt_num == 1 {
                        let empty_turn = turn_with_text("");
                        gate.send(ProviderEvent::Completed(empty_turn.clone()))
                            .await
                            .unwrap();
                        classify_turn_completion(empty_turn, gate)
                    } else {
                        let ready_turn = turn_with_text("ready");
                        gate.send(ProviderEvent::Completed(ready_turn.clone()))
                            .await
                            .unwrap();
                        classify_turn_completion(ready_turn, gate)
                    }
                }
            },
        )
        .await;

        assert_eq!(result.unwrap().assistant_content.len(), 1);
        assert_eq!(*attempts.borrow(), 2);
        assert_eq!(sleeper.delays.lock().unwrap().len(), 1);

        let mut received = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            received.push(ev);
        }
        assert_eq!(
            received,
            vec![
                ProviderEvent::RequestAcknowledged {
                    response_id: Some("resp-1".to_owned()),
                    acknowledged_at_unix_ms: 10_000,
                },
                ProviderEvent::Completed(turn_with_text("ready")),
            ]
        );
    }
}
