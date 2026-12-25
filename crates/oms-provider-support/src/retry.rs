//! Bounded pre-delta transient HTTP retry and empty-completion retry primitives shared across
//! OMS model providers (RFC-0001 §4.4 Slot 1, R9, R13, `CS-36`, `CS-37`).
//!
//! # Replay Safety (`R9`, `R13`)
//! - Retries are permitted **only** before any observable assistant output delta has been emitted
//!   downstream. Once an attempt marks `emitted_any_delta = true`, a mid-stream failure is
//!   returned directly to the caller without replaying.
//! - Every policy bound (`max_attempts`, `base_delay`, `max_delay`, `max_total_wait`,
//!   `empty_completion_retries`) is clamped against compile-time hard caps (`CS-37`).
//! - Timing and waiting are injected via [`oms_sdk::Clock`] and an async sleep closure so unit
//!   tests run instantaneously and deterministically.

mod executor;
mod gate;
mod http_date;

use std::{collections::BTreeMap, time::Duration};

use oms_contracts::{ContentBlock, ProviderFinishReason, ProviderTurnResult};
use oms_sdk::SdkError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use self::http_date::header_value_ignore_ascii_case;
pub use self::{
    executor::{
        PreDeltaAttemptOutcome, PreDeltaRetryError, PreDeltaRetryHooks, RetryAttemptEvent,
        RetryKind, execute_pre_delta_with_retry, execute_pre_delta_with_retry_hooks,
    },
    gate::{
        EventGate, MAX_STAGED_PRE_DELTA_EVENTS, PendingTurnCommit, RetrySleeper,
        StreamReceiverClosed, TokioRetrySleeper, TurnAckTracker, classify_turn_completion,
        flush_staged_events, is_observable_delta, is_retryable_sdk_error, run_pre_delta_turn,
        sleep_or_receiver_closed, sleep_with_sleeper_or_closed,
    },
    http_date::{parse_retry_after, parse_retry_after_headers, parse_retry_after_ms},
};

/// Absolute hard upper bound on total attempts (initial + transient retries) per `CS-37`.
pub const HARD_MAX_ATTEMPTS: u32 = 8;

/// Absolute hard upper bound on the initial exponential backoff base delay per `CS-37`.
pub const HARD_MAX_BASE_DELAY: Duration = Duration::from_secs(30);

/// Absolute hard upper bound on any single retry wait (including `Retry-After`) per `CS-37`.
pub const HARD_MAX_DELAY: Duration = Duration::from_secs(120);

/// Absolute hard upper bound on cumulative retry sleep time across one turn per `CS-37`.
pub const HARD_MAX_TOTAL_WAIT: Duration = Duration::from_secs(300);

/// Absolute hard upper bound on benign empty-completion retries per `CS-37`.
pub const HARD_MAX_EMPTY_COMPLETION_RETRIES: u32 = 3;

const DEFAULT_BASE_DELAY_MS: u64 = 500;
const DEFAULT_MAX_DELAY_MS: u64 = 30_000;
const DEFAULT_MAX_TOTAL_WAIT_MS: u64 = 60_000;

/// Default total attempts (1 initial attempt + 3 transient retries).
pub const DEFAULT_MAX_ATTEMPTS: u32 = 4;

/// Default initial backoff step before exponential doubling.
pub const DEFAULT_BASE_DELAY: Duration = Duration::from_millis(DEFAULT_BASE_DELAY_MS);

/// Default per-retry delay ceiling.
pub const DEFAULT_MAX_DELAY: Duration = Duration::from_millis(DEFAULT_MAX_DELAY_MS);

/// Default cumulative wait budget across all retries of a single provider turn.
pub const DEFAULT_MAX_TOTAL_WAIT: Duration = Duration::from_millis(DEFAULT_MAX_TOTAL_WAIT_MS);

/// Default retry budget for benign empty completions before any assistant delta is emitted.
pub const DEFAULT_EMPTY_COMPLETION_RETRIES: u32 = 2;

const MIN_JITTER_BPS: u128 = 7_500;
const JITTER_SPAN_BPS: f64 = 2_500.0;
const BPS_DENOM: u128 = 10_000;

/// Bounded retry policy for pre-delta transient provider failures and empty completions.
///
/// Every constructor, builder setter, and deserialized value clamps fields to the compile-time
/// hard caps (`HARD_MAX_*`) so misconfigured policies can never trigger unbounded waits or
/// infinite retry loops (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    max_attempts: u32,
    base_delay: Duration,
    max_delay: Duration,
    max_total_wait: Duration,
    empty_completion_retries: u32,
}

#[derive(Serialize, Deserialize)]
struct RawRetryPolicy {
    #[serde(default = "default_max_attempts")]
    max_attempts: u32,
    #[serde(default = "default_base_delay_ms")]
    base_delay_ms: u64,
    #[serde(default = "default_max_delay_ms")]
    max_delay_ms: u64,
    #[serde(default = "default_max_total_wait_ms")]
    max_total_wait_ms: u64,
    #[serde(default = "default_empty_completion_retries")]
    empty_completion_retries: u32,
}

const fn default_max_attempts() -> u32 {
    DEFAULT_MAX_ATTEMPTS
}

const fn default_base_delay_ms() -> u64 {
    DEFAULT_BASE_DELAY_MS
}

const fn default_max_delay_ms() -> u64 {
    DEFAULT_MAX_DELAY_MS
}

const fn default_max_total_wait_ms() -> u64 {
    DEFAULT_MAX_TOTAL_WAIT_MS
}

const fn default_empty_completion_retries() -> u32 {
    DEFAULT_EMPTY_COMPLETION_RETRIES
}

pub(super) const fn min_duration(left: Duration, right: Duration) -> Duration {
    if left.as_secs() < right.as_secs()
        || (left.as_secs() == right.as_secs() && left.subsec_nanos() <= right.subsec_nanos())
    {
        left
    } else {
        right
    }
}

const fn clamp_u32(value: u32, min_val: u32, max_val: u32) -> u32 {
    if value < min_val {
        min_val
    } else if value > max_val {
        max_val
    } else {
        value
    }
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_ATTEMPTS,
            DEFAULT_BASE_DELAY,
            DEFAULT_MAX_DELAY,
            DEFAULT_MAX_TOTAL_WAIT,
            DEFAULT_EMPTY_COMPLETION_RETRIES,
        )
    }
}

impl RetryPolicy {
    /// Construct a bounded [`RetryPolicy`], clamping every field to its hard cap and clamping
    /// `base_delay` to `max_delay`.
    pub const fn new(
        max_attempts: u32,
        base_delay: Duration,
        max_delay: Duration,
        max_total_wait: Duration,
        empty_completion_retries: u32,
    ) -> Self {
        let clamped_max_delay = min_duration(max_delay, HARD_MAX_DELAY);
        let clamped_base = min_duration(
            min_duration(base_delay, HARD_MAX_BASE_DELAY),
            clamped_max_delay,
        );
        Self {
            max_attempts: clamp_u32(max_attempts, 1, HARD_MAX_ATTEMPTS),
            base_delay: clamped_base,
            max_delay: clamped_max_delay,
            max_total_wait: min_duration(max_total_wait, HARD_MAX_TOTAL_WAIT),
            empty_completion_retries: clamp_u32(
                empty_completion_retries,
                0,
                HARD_MAX_EMPTY_COMPLETION_RETRIES,
            ),
        }
    }

    /// Construct a policy that performs exactly one attempt with zero retries.
    pub const fn no_retry() -> Self {
        Self {
            max_attempts: 1,
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
            max_total_wait: Duration::ZERO,
            empty_completion_retries: 0,
        }
    }

    /// Set total attempts (clamped to `1..=HARD_MAX_ATTEMPTS`).
    pub const fn with_max_attempts(mut self, max_attempts: u32) -> Self {
        self.max_attempts = clamp_u32(max_attempts, 1, HARD_MAX_ATTEMPTS);
        self
    }

    /// Set initial backoff base delay (clamped to `HARD_MAX_BASE_DELAY` and `max_delay`).
    pub const fn with_base_delay(mut self, base_delay: Duration) -> Self {
        self.base_delay = min_duration(
            min_duration(base_delay, HARD_MAX_BASE_DELAY),
            self.max_delay,
        );
        self
    }

    /// Set per-attempt delay ceiling (clamped to `HARD_MAX_DELAY`, also clamping `base_delay`
    /// so `base_delay <= max_delay` always holds).
    pub const fn with_max_delay(mut self, max_delay: Duration) -> Self {
        self.max_delay = min_duration(max_delay, HARD_MAX_DELAY);
        self.base_delay = min_duration(self.base_delay, self.max_delay);
        self
    }

    /// Set cumulative wait budget across all retries (clamped to `HARD_MAX_TOTAL_WAIT`).
    pub const fn with_max_total_wait(mut self, max_total_wait: Duration) -> Self {
        self.max_total_wait = min_duration(max_total_wait, HARD_MAX_TOTAL_WAIT);
        self
    }

    /// Set empty-completion retry budget (clamped to `0..=HARD_MAX_EMPTY_COMPLETION_RETRIES`).
    pub const fn with_empty_completion_retries(mut self, empty_completion_retries: u32) -> Self {
        self.empty_completion_retries = clamp_u32(
            empty_completion_retries,
            0,
            HARD_MAX_EMPTY_COMPLETION_RETRIES,
        );
        self
    }

    /// Maximum total attempts including the initial attempt (`1..=HARD_MAX_ATTEMPTS`).
    pub const fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    /// Effective initial backoff delay (`<= max_delay()` and `<= HARD_MAX_BASE_DELAY`).
    pub const fn base_delay(&self) -> Duration {
        self.base_delay
    }

    /// Maximum delay for a single retry wait (`<= HARD_MAX_DELAY`).
    pub const fn max_delay(&self) -> Duration {
        self.max_delay
    }

    /// Maximum cumulative wait time across all retries (`<= HARD_MAX_TOTAL_WAIT`).
    pub const fn max_total_wait(&self) -> Duration {
        self.max_total_wait
    }

    /// Maximum retries allowed for benign empty completions (`0..=HARD_MAX_EMPTY_COMPLETION_RETRIES`).
    pub const fn empty_completion_retries(&self) -> u32 {
        self.empty_completion_retries
    }
}

impl Serialize for RetryPolicy {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let raw = RawRetryPolicy {
            max_attempts: self.max_attempts,
            base_delay_ms: u64::try_from(self.base_delay().as_millis()).unwrap_or(u64::MAX),
            max_delay_ms: u64::try_from(self.max_delay.as_millis()).unwrap_or(u64::MAX),
            max_total_wait_ms: u64::try_from(self.max_total_wait.as_millis()).unwrap_or(u64::MAX),
            empty_completion_retries: self.empty_completion_retries,
        };
        raw.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RetryPolicy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawRetryPolicy::deserialize(deserializer)?;
        Ok(Self::new(
            raw.max_attempts,
            Duration::from_millis(raw.base_delay_ms),
            Duration::from_millis(raw.max_delay_ms),
            Duration::from_millis(raw.max_total_wait_ms),
            raw.empty_completion_retries,
        ))
    }
}

/// Classification of an HTTP status code (and optional response headers) for pre-delta retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetryableHttpOutcome {
    /// HTTP 2xx response — not an error.
    Success,
    /// Transient HTTP failure eligible for pre-delta retry.
    Retryable {
        /// Upstream HTTP status code.
        status: u16,
        /// Optional server-supplied retry delay parsed from response headers (unclamped).
        retry_after: Option<Duration>,
    },
    /// Terminal / non-retryable HTTP failure (client rejection, zero-quota 429, or
    /// `x-should-retry: false`).
    NonRetryable {
        /// Upstream HTTP status code.
        status: u16,
    },
}

impl RetryableHttpOutcome {
    /// Returns `true` when the outcome is [`Self::Retryable`].
    pub const fn is_retryable(self) -> bool {
        matches!(self, Self::Retryable { .. })
    }

    /// Returns the server-supplied retry hint if this outcome is [`Self::Retryable`].
    pub const fn retry_after(self) -> Option<Duration> {
        match self {
            Self::Retryable { retry_after, .. } => retry_after,
            Self::Success | Self::NonRetryable { .. } => None,
        }
    }
}

/// Build a structured [`SdkError::ProviderRejected`] from a non-success [`RetryableHttpOutcome`]
/// and scrubbed diagnostic `message` (`CS-85`).
///
/// A context overflow is never retryable, whatever `outcome` says, because the same request would
/// overflow again.
///
/// Returns `None` when `outcome` is [`RetryableHttpOutcome::Success`].
pub fn provider_rejected_from_http_outcome(
    outcome: RetryableHttpOutcome,
    context_overflow: bool,
    message: impl Into<String>,
) -> Option<SdkError> {
    let (status, retryable, retry_after) = match outcome {
        RetryableHttpOutcome::Success => return None,
        RetryableHttpOutcome::Retryable {
            status,
            retry_after,
        } if !context_overflow => (status, true, retry_after),
        RetryableHttpOutcome::Retryable { status, .. }
        | RetryableHttpOutcome::NonRetryable { status } => (status, false, None),
    };
    Some(SdkError::ProviderRejected {
        status,
        retryable,
        retry_after,
        context_overflow,
        message: message.into(),
    })
}

/// Returns `true` when `status` is in the shared transient retryable HTTP status set:
/// `408`, `424`, `429`, `500`, `502`, `503`, `504`, `529`.
pub const fn is_retryable_http_status(status: u16) -> bool {
    matches!(status, 408 | 424 | 429 | 500 | 502 | 503 | 504 | 529)
}

/// Classify a bare HTTP `status` code into a [`RetryableHttpOutcome`].
pub const fn classify_retryable_status(status: u16) -> RetryableHttpOutcome {
    if status >= 200 && status <= 299 {
        RetryableHttpOutcome::Success
    } else if is_retryable_http_status(status) {
        RetryableHttpOutcome::Retryable {
            status,
            retry_after: None,
        }
    } else {
        RetryableHttpOutcome::NonRetryable { status }
    }
}

/// Classify an HTTP response using status code plus retry-control headers (`x-should-retry`,
/// zero-quota `x-ratelimit-limit-*`, `retry-after-ms`, and `retry-after`).
pub fn classify_http_response(
    status: u16,
    headers: &BTreeMap<String, String>,
    now_unix_ms: u64,
) -> RetryableHttpOutcome {
    if (200..=299).contains(&status) {
        return RetryableHttpOutcome::Success;
    }

    if let Some(should_retry) = header_value_ignore_ascii_case(headers, "x-should-retry") {
        let trimmed = should_retry.trim();
        if trimmed.eq_ignore_ascii_case("false") {
            return RetryableHttpOutcome::NonRetryable { status };
        }
        if trimmed.eq_ignore_ascii_case("true") {
            let retry_after = parse_retry_after_headers(headers, now_unix_ms);
            return RetryableHttpOutcome::Retryable {
                status,
                retry_after,
            };
        }
    }

    if status == 429 && has_zero_rate_limit_header(headers) {
        return RetryableHttpOutcome::NonRetryable { status };
    }

    if is_retryable_http_status(status) {
        let retry_after = parse_retry_after_headers(headers, now_unix_ms);
        RetryableHttpOutcome::Retryable {
            status,
            retry_after,
        }
    } else {
        RetryableHttpOutcome::NonRetryable { status }
    }
}

fn has_zero_rate_limit_header(headers: &BTreeMap<String, String>) -> bool {
    headers.iter().any(|(key, value)| {
        key.len() > "x-ratelimit-limit-".len()
            && key
                .get(.."x-ratelimit-limit-".len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("x-ratelimit-limit-"))
            && value.trim() == "0"
    })
}

/// Compute a bounded retry delay using checked/saturating arithmetic (`CS-36`).
///
/// - `attempt` is the zero-based retry index (`0` for the first retry after attempt 1 fails).
/// - Exponential backoff scales `policy.base_delay() * 2^attempt` capped at `policy.max_delay()`.
/// - `jitter_unit_f64` (clamped to `[0.0, 1.0]`, non-finite values treated as `1.0`) scales the
///   exponential backoff across `[75%, 100%]` so concurrent clients do not re-converge while
///   never collapsing backoff to zero.
/// - When `retry_after` is `Some(server_delay)`, the effective wait is
///   `server_delay.max(jittered_backoff)` without shortening a server-requested delay below what
///   the server demanded; callers compare the returned delay against `policy.max_delay()` and
///   remaining `policy.max_total_wait()` and fail fast rather than retrying prematurely.
pub fn compute_backoff_delay(
    attempt: u32,
    retry_after: Option<Duration>,
    policy: &RetryPolicy,
    jitter_unit_f64: f64,
) -> Duration {
    let max_ms = policy.max_delay().as_millis();
    let base_ms = policy.base_delay().as_millis();
    let shift = attempt.min(62);
    let multiplier = 1u128.checked_shl(shift).unwrap_or(u128::MAX);
    let raw_ms = base_ms.saturating_mul(multiplier).min(max_ms);

    let unit = if jitter_unit_f64.is_finite() {
        jitter_unit_f64.clamp(0.0, 1.0)
    } else {
        1.0
    };
    let scaled_offset = (unit * JITTER_SPAN_BPS).round();
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "scaled_offset is finite and clamped within 0.0..=2500.0"
    )]
    let offset_bps = scaled_offset as u32;
    let factor_bps = MIN_JITTER_BPS.saturating_add(u128::from(offset_bps));
    let jittered_ms = raw_ms
        .saturating_mul(factor_bps)
        .saturating_add(BPS_DENOM / 2)
        / BPS_DENOM;

    let jittered = Duration::from_millis(u64::try_from(jittered_ms).unwrap_or(u64::MAX));
    retry_after.map_or(jittered, |server_delay| server_delay.max(jittered))
}

/// Returns `true` when `result` contains visible assistant output worth delivering:
/// non-whitespace text, an image reference, an artifact reference, or any tool call.
///
/// Reasoning-only or whitespace-only responses return `false`.
pub fn has_visible_assistant_content(result: &ProviderTurnResult) -> bool {
    if !result.tool_calls.is_empty() {
        return true;
    }
    result.assistant_content.iter().any(|block| match block {
        ContentBlock::Text { text } => !text.trim().is_empty(),
        ContentBlock::ImageRef { .. }
        | ContentBlock::ArtifactRef { .. }
        | ContentBlock::ToolCall(_) => true,
        ContentBlock::Reasoning { .. }
        | ContentBlock::ToolResult(_)
        | ContentBlock::Redacted { .. } => false,
    })
}

/// Structured reason why an empty completion must not be retried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmptyCompletionSkipReason {
    /// Assistant output delta was already emitted downstream (`R9`, `R13`).
    OutputAlreadyEmitted,
    /// The completed turn already produced visible text, media, or tool calls.
    HasVisibleContent,
    /// Finish reason was not a benign [`ProviderFinishReason::Stop`].
    NonStopFinishReason,
    /// Output token count exceeds 1, indicating non-empty generation rather than an empty glitch.
    OutputTokensExceeded,
    /// Empty-completion retry budget is zero or exhausted.
    BudgetExhausted,
    /// Waiting the computed backoff would exceed [`RetryPolicy::max_total_wait`].
    TotalWaitBudgetExceeded,
}

/// Decision for whether a benign empty completion may be discarded and retried safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmptyCompletionRetryDecision {
    /// Discard the uncommitted empty attempt and retry after `delay`.
    Retry {
        /// Zero-based empty-completion retry index (`0` for the first retry).
        retry_index: u32,
        /// Bounded backoff delay before issuing the next attempt.
        delay: Duration,
    },
    /// Return the completion as-is without retrying.
    DoNotRetry {
        /// Reason the retry was declined.
        reason: EmptyCompletionSkipReason,
    },
}

impl EmptyCompletionRetryDecision {
    /// Returns `true` when this decision authorizes a retry.
    pub const fn should_retry(self) -> bool {
        matches!(self, Self::Retry { .. })
    }

    /// Returns the scheduled wait duration when [`Self::Retry`].
    pub const fn delay(self) -> Option<Duration> {
        match self {
            Self::Retry { delay, .. } => Some(delay),
            Self::DoNotRetry { .. } => None,
        }
    }
}

/// Returns `true` when `result` is a replay-safe benign empty completion eligible for
/// empty-completion retry (`CS-85`).
///
/// A turn qualifies when:
/// - no observable output delta was emitted downstream (`!emitted_any_delta`),
/// - the turn produced no visible assistant content (`!has_visible_assistant_content(result)`),
/// - `finish_reason == ProviderFinishReason::Stop`, and
/// - non-reasoning output tokens (`output_tokens.saturating_sub(reasoning_tokens)`) are at most `1`
///   (so thinking-only empty replies whose provider counts thought tokens inside `output_tokens`
///   still qualify).
pub fn is_benign_empty_completion(result: &ProviderTurnResult, emitted_any_delta: bool) -> bool {
    if emitted_any_delta {
        return false;
    }
    if has_visible_assistant_content(result) {
        return false;
    }
    if result.finish_reason != ProviderFinishReason::Stop {
        return false;
    }
    result
        .usage
        .output_tokens
        .saturating_sub(result.usage.reasoning_tokens)
        <= 1
}

/// Evaluate whether a completed [`ProviderTurnResult`] is a replay-safe benign empty completion
/// eligible for retry under `policy`.
pub fn evaluate_empty_completion_retry(
    result: &ProviderTurnResult,
    emitted_any_delta: bool,
    empty_retries_used: u32,
    cumulative_wait: Duration,
    policy: &RetryPolicy,
    jitter_unit_f64: f64,
) -> EmptyCompletionRetryDecision {
    if emitted_any_delta {
        return EmptyCompletionRetryDecision::DoNotRetry {
            reason: EmptyCompletionSkipReason::OutputAlreadyEmitted,
        };
    }
    if has_visible_assistant_content(result) {
        return EmptyCompletionRetryDecision::DoNotRetry {
            reason: EmptyCompletionSkipReason::HasVisibleContent,
        };
    }
    if result.finish_reason != ProviderFinishReason::Stop {
        return EmptyCompletionRetryDecision::DoNotRetry {
            reason: EmptyCompletionSkipReason::NonStopFinishReason,
        };
    }
    if result
        .usage
        .output_tokens
        .saturating_sub(result.usage.reasoning_tokens)
        > 1
    {
        return EmptyCompletionRetryDecision::DoNotRetry {
            reason: EmptyCompletionSkipReason::OutputTokensExceeded,
        };
    }
    if empty_retries_used >= policy.empty_completion_retries() {
        return EmptyCompletionRetryDecision::DoNotRetry {
            reason: EmptyCompletionSkipReason::BudgetExhausted,
        };
    }
    let delay = compute_backoff_delay(empty_retries_used, None, policy, jitter_unit_f64);
    if cumulative_wait.saturating_add(delay) > policy.max_total_wait() {
        return EmptyCompletionRetryDecision::DoNotRetry {
            reason: EmptyCompletionSkipReason::TotalWaitBudgetExceeded,
        };
    }
    EmptyCompletionRetryDecision::Retry {
        retry_index: empty_retries_used,
        delay,
    }
}

#[cfg(test)]
mod tests {
    use oms_contracts::{BlobRef, ExecutionOwner, LogicalCallId, TokenUsage, ToolCallSpec};
    use serde_json::json;

    use super::*;

    fn empty_turn(finish_reason: ProviderFinishReason, output_tokens: u64) -> ProviderTurnResult {
        ProviderTurnResult {
            response_id: Some("resp-empty".to_owned()),
            assistant_content: Vec::new(),
            tool_calls: Vec::new(),
            finish_reason,
            usage: TokenUsage {
                input_tokens: 10,
                output_tokens,
                cached_input_tokens: 0,
                reasoning_tokens: 0,
            },
            replay_attachments: Vec::new(),
            continuation: None,
        }
    }

    #[test]
    fn retry_policy_clamps_extreme_values_and_deserializes_within_hard_caps() {
        let clamped = RetryPolicy::new(
            999,
            Duration::from_secs(999),
            Duration::from_secs(999),
            Duration::from_secs(999),
            999,
        );
        assert_eq!(clamped.max_attempts(), HARD_MAX_ATTEMPTS);
        assert_eq!(clamped.base_delay(), HARD_MAX_BASE_DELAY);
        assert_eq!(clamped.max_delay(), HARD_MAX_DELAY);
        assert_eq!(clamped.max_total_wait(), HARD_MAX_TOTAL_WAIT);
        assert_eq!(
            clamped.empty_completion_retries(),
            HARD_MAX_EMPTY_COMPLETION_RETRIES
        );

        let zero_attempts = RetryPolicy::default().with_max_attempts(0);
        assert_eq!(zero_attempts.max_attempts(), 1);

        let base_capped_by_max = RetryPolicy::default()
            .with_base_delay(Duration::from_secs(10))
            .with_max_delay(Duration::from_secs(2));
        assert_eq!(base_capped_by_max.base_delay(), Duration::from_secs(2));
        let roundtripped_capped: RetryPolicy =
            serde_json::from_str(&serde_json::to_string(&base_capped_by_max).unwrap()).unwrap();
        assert_eq!(roundtripped_capped, base_capped_by_max);

        let constructed_over_max = RetryPolicy::new(
            4,
            Duration::from_secs(10),
            Duration::from_secs(2),
            Duration::from_secs(60),
            2,
        );
        assert_eq!(constructed_over_max.base_delay(), Duration::from_secs(2));
        let roundtripped_new: RetryPolicy =
            serde_json::from_str(&serde_json::to_string(&constructed_over_max).unwrap()).unwrap();
        assert_eq!(roundtripped_new, constructed_over_max);

        // Raising max_delay later must not resurrect an earlier unclamped base_delay.
        let raised_after_clamp = RetryPolicy::default()
            .with_max_delay(Duration::from_secs(2))
            .with_base_delay(Duration::from_secs(10))
            .with_max_delay(Duration::from_secs(10));
        assert_eq!(raised_after_clamp.base_delay(), Duration::from_secs(2));
        let shrunk_then_raised = base_capped_by_max.with_max_delay(Duration::from_secs(10));
        assert_eq!(shrunk_then_raised.base_delay(), Duration::from_secs(2));

        let from_json: RetryPolicy = serde_json::from_str(
            r#"{"max_attempts":0,"base_delay_ms":99999999,"max_delay_ms":99999999,"max_total_wait_ms":99999999,"empty_completion_retries":99}"#,
        )
        .unwrap();
        assert_eq!(from_json.max_attempts(), 1);
        assert_eq!(from_json.base_delay(), HARD_MAX_BASE_DELAY);
        assert_eq!(from_json.max_delay(), HARD_MAX_DELAY);
        assert_eq!(from_json.max_total_wait(), HARD_MAX_TOTAL_WAIT);
        assert_eq!(
            from_json.empty_completion_retries(),
            HARD_MAX_EMPTY_COMPLETION_RETRIES
        );
    }

    #[test]
    fn status_classification_covers_all_transient_codes_and_header_overrides() {
        for status in [408, 424, 429, 500, 502, 503, 504, 529] {
            assert!(is_retryable_http_status(status), "status {status}");
            assert_eq!(
                classify_retryable_status(status),
                RetryableHttpOutcome::Retryable {
                    status,
                    retry_after: None,
                }
            );
        }
        for status in [200, 201, 204, 299] {
            assert_eq!(
                classify_retryable_status(status),
                RetryableHttpOutcome::Success
            );
        }
        for status in [400, 401, 403, 404, 409, 422, 501] {
            assert!(!is_retryable_http_status(status), "status {status}");
            assert_eq!(
                classify_retryable_status(status),
                RetryableHttpOutcome::NonRetryable { status }
            );
        }

        let headers_no_retry = BTreeMap::from([("X-Should-Retry".to_owned(), "false".to_owned())]);
        assert_eq!(
            classify_http_response(503, &headers_no_retry, 1_000),
            RetryableHttpOutcome::NonRetryable { status: 503 }
        );

        let headers_zero_quota = BTreeMap::from([
            ("x-ratelimit-limit-requests".to_owned(), "0".to_owned()),
            ("retry-after".to_owned(), "5".to_owned()),
        ]);
        assert_eq!(
            classify_http_response(429, &headers_zero_quota, 1_000),
            RetryableHttpOutcome::NonRetryable { status: 429 }
        );

        let headers_retry_after = BTreeMap::from([
            ("Retry-After".to_owned(), "4".to_owned()),
            ("retry-after-ms".to_owned(), "6500".to_owned()),
        ]);
        assert_eq!(
            classify_http_response(429, &headers_retry_after, 1_000),
            RetryableHttpOutcome::Retryable {
                status: 429,
                retry_after: Some(Duration::from_millis(6_500)),
            }
        );

        // Long Retry-After is preserved unclamped so executors fail fast instead of retrying early.
        let headers_long_retry_after =
            BTreeMap::from([("Retry-After".to_owned(), "120".to_owned())]);
        assert_eq!(
            classify_http_response(429, &headers_long_retry_after, 1_000),
            RetryableHttpOutcome::Retryable {
                status: 429,
                retry_after: Some(Duration::from_secs(120)),
            }
        );
    }

    #[test]
    fn a_context_overflow_is_never_retryable() {
        let transient = RetryableHttpOutcome::Retryable {
            status: 429,
            retry_after: Some(Duration::from_secs(2)),
        };
        let rejected = |context_overflow, retryable, retry_after| {
            Some(SdkError::ProviderRejected {
                status: 429,
                retryable,
                retry_after,
                context_overflow,
                message: "m".to_owned(),
            })
        };

        assert_eq!(
            provider_rejected_from_http_outcome(transient, false, "m"),
            rejected(false, true, Some(Duration::from_secs(2)))
        );
        assert_eq!(
            provider_rejected_from_http_outcome(transient, true, "m"),
            rejected(true, false, None)
        );
    }

    #[test]
    fn compute_backoff_delay_uses_bounded_exponential_growth_jitter_and_retry_after() {
        let policy = RetryPolicy::default()
            .with_base_delay(Duration::from_millis(500))
            .with_max_delay(Duration::from_secs(4));

        assert_eq!(
            compute_backoff_delay(0, None, &policy, 0.0),
            Duration::from_millis(375)
        );
        assert_eq!(
            compute_backoff_delay(0, None, &policy, 1.0),
            Duration::from_millis(500)
        );
        assert_eq!(
            compute_backoff_delay(1, None, &policy, 1.0),
            Duration::from_millis(1_000)
        );
        assert_eq!(
            compute_backoff_delay(2, None, &policy, 1.0),
            Duration::from_millis(2_000)
        );
        assert_eq!(
            compute_backoff_delay(3, None, &policy, 1.0),
            Duration::from_secs(4)
        );
        // Huge attempt index saturates cleanly without overflow or panic.
        assert_eq!(
            compute_backoff_delay(u32::MAX, None, &policy, f64::NAN),
            Duration::from_secs(4)
        );
        // Server Retry-After wins when larger than backoff and is never shortened below what the
        // server requested (callers enforce max_delay / max_total_wait by failing fast).
        assert_eq!(
            compute_backoff_delay(0, Some(Duration::from_secs(3)), &policy, 0.0),
            Duration::from_secs(3)
        );
        assert_eq!(
            compute_backoff_delay(0, Some(Duration::from_secs(60)), &policy, 0.0),
            Duration::from_secs(60)
        );
        // Zero/past Retry-After falls back to jittered backoff instead of tight-looping.
        assert_eq!(
            compute_backoff_delay(1, Some(Duration::ZERO), &policy, 1.0),
            Duration::from_millis(1_000)
        );
    }

    #[test]
    fn empty_completion_retry_decision_enforces_safety_invariants() {
        let policy = RetryPolicy::default()
            .with_base_delay(Duration::from_millis(500))
            .with_max_delay(Duration::from_secs(5))
            .with_max_total_wait(Duration::from_secs(10))
            .with_empty_completion_retries(2);

        let benign_empty = empty_turn(ProviderFinishReason::Stop, 0);
        assert!(!has_visible_assistant_content(&benign_empty));
        assert_eq!(
            evaluate_empty_completion_retry(&benign_empty, false, 0, Duration::ZERO, &policy, 1.0),
            EmptyCompletionRetryDecision::Retry {
                retry_index: 0,
                delay: Duration::from_millis(500),
            }
        );

        // Emitted delta forbids retry (R9/R13).
        assert_eq!(
            evaluate_empty_completion_retry(&benign_empty, true, 0, Duration::ZERO, &policy, 1.0),
            EmptyCompletionRetryDecision::DoNotRetry {
                reason: EmptyCompletionSkipReason::OutputAlreadyEmitted,
            }
        );

        // Non-stop finish reason (e.g. refusal / content filter) must never retry.
        let refusal = empty_turn(ProviderFinishReason::Refusal, 0);
        assert_eq!(
            evaluate_empty_completion_retry(&refusal, false, 0, Duration::ZERO, &policy, 1.0),
            EmptyCompletionRetryDecision::DoNotRetry {
                reason: EmptyCompletionSkipReason::NonStopFinishReason,
            }
        );

        // Substantive non-reasoning output tokens (> 1) skip retry.
        let high_tokens = empty_turn(ProviderFinishReason::Stop, 42);
        assert!(!is_benign_empty_completion(&high_tokens, false));
        assert_eq!(
            evaluate_empty_completion_retry(&high_tokens, false, 0, Duration::ZERO, &policy, 1.0),
            EmptyCompletionRetryDecision::DoNotRetry {
                reason: EmptyCompletionSkipReason::OutputTokensExceeded,
            }
        );

        // Thinking-only empty replies whose provider counts reasoning tokens inside output_tokens
        // still qualify as benign empty completions.
        let mut thinking_only = empty_turn(ProviderFinishReason::Stop, 250);
        thinking_only.usage.reasoning_tokens = 250;
        assert!(is_benign_empty_completion(&thinking_only, false));
        assert!(
            evaluate_empty_completion_retry(&thinking_only, false, 0, Duration::ZERO, &policy, 1.0)
                .should_retry()
        );

        // Visible text, image, or tool call counts as visible output.
        let mut with_text = benign_empty.clone();
        with_text.assistant_content.push(ContentBlock::Text {
            text: "hello".to_owned(),
        });
        assert!(has_visible_assistant_content(&with_text));
        assert_eq!(
            evaluate_empty_completion_retry(&with_text, false, 0, Duration::ZERO, &policy, 1.0),
            EmptyCompletionRetryDecision::DoNotRetry {
                reason: EmptyCompletionSkipReason::HasVisibleContent,
            }
        );

        let mut with_image = benign_empty.clone();
        with_image.assistant_content.push(ContentBlock::ImageRef {
            blob_ref: BlobRef::new("blob:img").unwrap(),
            media_type: "image/png".to_owned(),
        });
        assert!(has_visible_assistant_content(&with_image));

        let mut with_tool = benign_empty.clone();
        with_tool.tool_calls.push(ToolCallSpec {
            logical_call_id: LogicalCallId::initial(),
            provider_call_id: None,
            provider_item_id: None,
            execution_owner: ExecutionOwner::Host,
            tool_name: "read".to_owned(),
            arguments_json: json!({}),
        });
        assert!(has_visible_assistant_content(&with_tool));

        // Exhausted retry budget or total wait budget skips retry.
        assert_eq!(
            evaluate_empty_completion_retry(&benign_empty, false, 2, Duration::ZERO, &policy, 1.0),
            EmptyCompletionRetryDecision::DoNotRetry {
                reason: EmptyCompletionSkipReason::BudgetExhausted,
            }
        );
        assert_eq!(
            evaluate_empty_completion_retry(
                &benign_empty,
                false,
                0,
                Duration::from_millis(9_800),
                &policy,
                1.0
            ),
            EmptyCompletionRetryDecision::DoNotRetry {
                reason: EmptyCompletionSkipReason::TotalWaitBudgetExceeded,
            }
        );
    }
}
