//! Request encoding, response parsing and error handling that several OMS model providers share
//! (RFC-0001 §4.4 Slot 1).
//!
//! Functions return small typed errors or plain data. Each provider maps them to its own error
//! type and text. Rules that hold for one API only stay in that provider.

#![forbid(unsafe_code)]

pub mod call_correlation;
pub mod contributions;
pub mod http_error;
pub mod http_stream;
pub mod instructions;
pub mod logical_call_ids;
pub mod media;
pub mod model_rules;
pub mod projection_constraints;
pub mod projection_digest;
pub mod replay_store;
pub mod request_compression;
pub mod retry;
pub mod schema_adapt;
pub mod scrub;
pub mod sse;
pub mod stream_heal;
pub mod think_tags;
pub mod thinking_loop;
pub mod token_estimate;
pub mod token_usage;
pub mod tool_results;
pub mod turn_local;
pub mod wire_call_ids;

#[cfg(test)]
mod test_plan;

pub use call_correlation::{
    MalformedCorrelationKind, NativeCall, NativeCallIdFault, check_native_call_ids,
};
pub use contributions::{
    ResolvedContributions, UnresolvedContribution, resolve_request_contributions,
};
pub use http_error::{ErrorCodeField, ErrorScrub, JsonErrorFormat, parse_error_json};
pub use http_stream::{ResponseBody, ResponseFrameError, ResponseFrames};
pub use instructions::{join_instructions, plain_text};
pub use logical_call_ids::{LogicalCallIdAllocator, LogicalCallIdsExhausted};
pub use media::{
    ALLOWED_IMAGE_MIME_TYPES, AllowedImageMime, EncodedImageBlock, ImageDetail, ImageEncodeError,
    ImagePayloadLookup, ImagePayloadResolver, InMemoryImagePayloadResolver, MAX_INLINE_IMAGE_BYTES,
    encode_base64, encode_image_data_uri, resolve_and_encode_image_ref,
    resolve_and_encode_image_ref_with_limit, validate_image_media_type,
};
pub use model_rules::{ModelRule, find_model_rule};
pub use projection_constraints::ProjectionOutline;
pub use projection_digest::compute_projection_digest;
pub use replay_store::{
    InMemoryReplayPayloadStore, ReplayDigestMismatch, ReplayPayloadStore, load_verified_payload,
    store_verified_payload,
};
pub use request_compression::{
    CompressedRequestBody, CompressionCodec, CompressionLimits, DEFAULT_GZIP_LEVEL,
    DEFAULT_MAX_CACHED_HOSTS, DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_ZSTD_LEVEL, HARD_MAX_CACHED_HOSTS, HARD_MAX_INPUT_BYTES, HARD_MAX_OUTPUT_BYTES,
    HostCompressionCache, MAX_HOST_KEY_BYTES, MIN_COMPRESSED_BODY_BYTES, RequestCompressionError,
    compress_request_body, compress_request_body_with_limits, is_compression_rejection_status,
    maybe_compress_request_body,
};
pub use retry::{
    DEFAULT_BASE_DELAY, DEFAULT_EMPTY_COMPLETION_RETRIES, DEFAULT_MAX_ATTEMPTS, DEFAULT_MAX_DELAY,
    DEFAULT_MAX_TOTAL_WAIT, EmptyCompletionRetryDecision, EmptyCompletionSkipReason, EventGate,
    HARD_MAX_ATTEMPTS, HARD_MAX_BASE_DELAY, HARD_MAX_DELAY, HARD_MAX_EMPTY_COMPLETION_RETRIES,
    HARD_MAX_TOTAL_WAIT, MAX_STAGED_PRE_DELTA_EVENTS, PendingTurnCommit, PreDeltaAttemptOutcome,
    PreDeltaRetryError, PreDeltaRetryHooks, RetryAttemptEvent, RetryKind, RetryPolicy,
    RetrySleeper, RetryableHttpOutcome, StreamReceiverClosed, TokioRetrySleeper, TurnAckTracker,
    classify_http_response, classify_retryable_status, classify_turn_completion,
    compute_backoff_delay, evaluate_empty_completion_retry, execute_pre_delta_with_retry,
    execute_pre_delta_with_retry_hooks, flush_staged_events, has_visible_assistant_content,
    is_benign_empty_completion, is_observable_delta, is_retryable_http_status,
    is_retryable_sdk_error, parse_retry_after, parse_retry_after_headers, parse_retry_after_ms,
    provider_rejected_from_http_outcome, run_pre_delta_turn, sleep_or_receiver_closed,
    sleep_with_sleeper_or_closed,
};
pub use schema_adapt::{
    DEFAULT_MAX_SCHEMA_DEPTH, DEFAULT_MAX_SCHEMA_NODES, DEFAULT_MAX_SCHEMA_OUTPUT_BYTES,
    HARD_MAX_SCHEMA_DEPTH, HARD_MAX_SCHEMA_NODES, HARD_MAX_SCHEMA_OUTPUT_BYTES, SchemaAdaptError,
    SchemaAdaptLimits, SchemaTarget, adapt_tool_schema, adapt_tool_schema_with_limits,
    dereference_json_schema, dereference_json_schema_with_limits,
};
pub use scrub::{
    REDACTED_CREDENTIAL, scrub_error_label, scrub_error_message, scrub_raw_body_excerpt,
};
pub use sse::{
    MAX_SSE_BODY_BYTES, MAX_SSE_LINE_BYTES, SseBodyError, SseDecoder, SseFrame, SseFrames,
    SseUtf8Error, is_sse_response, read_sse_body,
};
pub use stream_heal::{
    DsmlHealMode, HarmonyLeakDetection, HarmonySignal, HarmonySignalClass, HarmonySurface,
    StreamHealChunk, StreamHealConfig, StreamMarkupHealer, detect_harmony_leak,
    escape_harmony_control_tokens, escape_harmony_control_tokens_in_json, heal_stream_text,
    strip_dsml_argument_leak, strip_dsml_tool_markup,
};
pub use think_tags::{
    ThinkSplitChunk, ThinkTagStreamSplitter, ThinkingCallback, strip_leading_think_tags,
};
pub use thinking_loop::{
    DEFAULT_EXACT_CHECK_STRIDE_BYTES, DEFAULT_EXACT_LONG_MIN_REPEATED_BYTES,
    DEFAULT_EXACT_LONG_MIN_REPEATS, DEFAULT_EXACT_MAX_UNIT_BYTES,
    DEFAULT_EXACT_PUNCTUATION_MIN_REPEATED_BYTES, DEFAULT_EXACT_SHORT_MAX_UNIT_BYTES,
    DEFAULT_EXACT_SHORT_MIN_REPEATED_BYTES, DEFAULT_EXACT_SHORT_MIN_REPEATS,
    DEFAULT_LEX_NOVELTY_WINDOW, DEFAULT_LEX_STALL_MIN_RUN, DEFAULT_LEX_STALL_NOVELTY_FLOOR_BPS,
    DEFAULT_SEGMENT_MAX_BYTES, DEFAULT_SEGMENT_MIN_CLUSTER, DEFAULT_SEGMENT_MIN_COUNT,
    DEFAULT_SEGMENT_MIN_NORMALIZED_BYTES, DEFAULT_SEGMENT_SIMILARITY_BPS, DEFAULT_SEGMENT_WINDOW,
    DEFAULT_TAIL_WINDOW_BYTES, HARD_MAX_EXACT_UNIT_BYTES, HARD_MAX_LEX_NOVELTY_WINDOW,
    HARD_MAX_REPEAT_THRESHOLD, HARD_MAX_SEGMENT_BYTES, HARD_MAX_SEGMENT_WINDOW,
    HARD_MAX_TAIL_WINDOW_BYTES, ThinkingLoopConfig, ThinkingLoopDetection, ThinkingLoopDetector,
    ThinkingLoopKind,
};
pub use token_estimate::estimate_plan_tokens;
pub use token_usage::parse_chat_token_usage;
pub use tool_results::{
    MissingNativeCallId, encode_tool_outcome, extract_host_call_order, order_tool_results,
};
pub use turn_local::turn_local_position;
pub use wire_call_ids::{
    WireCallIdConflict, full_history_call_ids, has_native_call_ids, native_call_ids,
};
