//! Bounded HTTP request body compression and per-host fallback caching (`CS-37`).
//!
//! Compresses outbound provider request payloads using `gzip` or `zstd` while enforcing:
//!
//! - Strict pre-allocation input byte caps (`max_input_bytes <= HARD_MAX_INPUT_BYTES`) checked
//!   before allocating any encoder state.
//! - Strict streaming output byte caps (`max_output_bytes <= HARD_MAX_OUTPUT_BYTES`) enforced
//!   on every write chunk so incompressible inputs can never expand unboundedly in memory.
//! - Bounded per-host rejection caching ([`HostCompressionCache`]) so a `400`, `415`, or `501`
//!   rejection disables the failing codec for that host and falls back cleanly without
//!   disabling compression for unrelated hosts.

use std::{
    collections::BTreeMap,
    fmt,
    io::{self, Write},
    str::FromStr,
};

use flate2::{Compression, write::GzEncoder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Bodies smaller than one TCP segment gain nothing from compression.
pub const MIN_COMPRESSED_BODY_BYTES: usize = 1_024;

/// Default maximum uncompressed input body size in bytes (16 MiB).
pub const DEFAULT_MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// Hard upper bound on uncompressed input body size in bytes (64 MiB, `CS-37`).
pub const HARD_MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum compressed output body size in bytes (16 MiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// Hard upper bound on compressed output body size in bytes (64 MiB, `CS-37`).
pub const HARD_MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum number of distinct hosts retained in [`HostCompressionCache`].
pub const DEFAULT_MAX_CACHED_HOSTS: usize = 256;

/// Hard upper bound on distinct hosts retained in [`HostCompressionCache`] (`CS-37`).
pub const HARD_MAX_CACHED_HOSTS: usize = 4_096;

/// Maximum byte length of a normalized host or origin cache key.
pub const MAX_HOST_KEY_BYTES: usize = 256;

/// Default `gzip` compression level (balanced ratio and CPU cost).
pub const DEFAULT_GZIP_LEVEL: u32 = 6;

/// Default `zstd` compression level (high speed with strong transcript compression).
pub const DEFAULT_ZSTD_LEVEL: i32 = 3;

/// Upper bound on initial output vector pre-reservation so small or compressible bodies do not
/// eagerly reserve megabytes upfront.
const INITIAL_RESERVE_CAP_BYTES: usize = 64 * 1024;

/// Supported HTTP `Content-Encoding` codecs for outbound request body compression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionCodec {
    /// RFC 1952 `gzip` compression (`Content-Encoding: gzip`).
    Gzip,
    /// RFC 8878 `zstd` compression (`Content-Encoding: zstd`).
    Zstd,
}

impl CompressionCodec {
    /// HTTP `Content-Encoding` header token for this codec.
    pub const fn content_encoding(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
        }
    }

    /// Canonical lowercase name of this codec.
    pub const fn as_str(self) -> &'static str {
        self.content_encoding()
    }
}

impl fmt::Display for CompressionCodec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for CompressionCodec {
    type Err = RequestCompressionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        if raw.eq_ignore_ascii_case("gzip") {
            Ok(Self::Gzip)
        } else if raw.eq_ignore_ascii_case("zstd") {
            Ok(Self::Zstd)
        } else {
            Err(RequestCompressionError::UnsupportedCodec {
                codec: raw.to_owned(),
            })
        }
    }
}

/// Typed errors returned by request body compression and host cache operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RequestCompressionError {
    /// Uncompressed input exceeded `max_input_bytes` before encoder allocation (`CS-37`).
    #[error("request body size {actual_bytes} exceeds max input limit of {max_bytes} bytes")]
    InputTooLarge {
        /// Configured upper bound on input bytes.
        max_bytes: usize,
        /// Observed input byte length.
        actual_bytes: usize,
    },

    /// Compressed output exceeded `max_output_bytes` during streaming encoding (`CS-37`).
    #[error(
        "compressed request body size {actual_bytes} exceeds max output limit of {max_bytes} bytes"
    )]
    OutputTooLarge {
        /// Configured upper bound on output bytes.
        max_bytes: usize,
        /// Observed or projected output byte length.
        actual_bytes: usize,
    },

    /// Caller supplied a zero or out-of-range limit configuration.
    #[error("invalid compression limit for `{field}`: requested {requested}, hard max {hard_max}")]
    InvalidLimit {
        /// Name of the invalid configuration field.
        field: &'static str,
        /// Caller-requested limit value.
        requested: usize,
        /// Hard compile-time maximum permitted for the field.
        hard_max: usize,
    },

    /// Host or origin key was empty, oversized, or contained whitespace/control characters.
    #[error("invalid host compression cache key: {reason}")]
    InvalidHostKey {
        /// Validation failure description.
        reason: &'static str,
    },

    /// Codec name could not be parsed as a supported [`CompressionCodec`].
    #[error("unsupported request compression codec `{codec}`")]
    UnsupportedCodec {
        /// Unrecognized codec string.
        codec: String,
    },

    /// Underlying compression encoder returned an I/O or codec error.
    #[error("{codec} compression failed: {reason}")]
    EncodeFailed {
        /// Codec that failed to encode.
        codec: CompressionCodec,
        /// Diagnostic error detail from the encoder.
        reason: String,
    },
}

/// Validated byte caps controlling [`compress_request_body_with_limits`] and
/// [`maybe_compress_request_body`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressionLimits {
    /// Minimum input byte length for [`maybe_compress_request_body`] to attempt compression.
    pub min_body_bytes: usize,
    /// Strict pre-allocation ceiling on uncompressed input bytes.
    pub max_input_bytes: usize,
    /// Strict streaming ceiling on compressed output bytes.
    pub max_output_bytes: usize,
}

impl Default for CompressionLimits {
    fn default() -> Self {
        Self {
            min_body_bytes: MIN_COMPRESSED_BODY_BYTES,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

impl CompressionLimits {
    /// Validate and construct [`CompressionLimits`] bounded by compile-time hard caps (`CS-37`).
    pub fn new(
        min_body_bytes: usize,
        max_input_bytes: usize,
        max_output_bytes: usize,
    ) -> Result<Self, RequestCompressionError> {
        let limits = Self {
            min_body_bytes,
            max_input_bytes,
            max_output_bytes,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// Re-validate limit fields against compile-time hard caps (`CS-37`).
    pub fn validate(self) -> Result<(), RequestCompressionError> {
        if self.max_input_bytes == 0 || self.max_input_bytes > HARD_MAX_INPUT_BYTES {
            return Err(RequestCompressionError::InvalidLimit {
                field: "max_input_bytes",
                requested: self.max_input_bytes,
                hard_max: HARD_MAX_INPUT_BYTES,
            });
        }
        if self.max_output_bytes == 0 || self.max_output_bytes > HARD_MAX_OUTPUT_BYTES {
            return Err(RequestCompressionError::InvalidLimit {
                field: "max_output_bytes",
                requested: self.max_output_bytes,
                hard_max: HARD_MAX_OUTPUT_BYTES,
            });
        }
        Ok(())
    }
}

/// Compressed outbound request body accompanied by its wire codec and uncompressed size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressedRequestBody {
    /// Codec applied to produce `bytes`.
    pub codec: CompressionCodec,
    /// Encoded wire bytes ready to transmit with `Content-Encoding`.
    pub bytes: Vec<u8>,
    /// Original uncompressed byte length before compression.
    pub original_len: usize,
}

impl CompressedRequestBody {
    /// HTTP `Content-Encoding` header value corresponding to [`Self::codec`].
    pub const fn content_encoding(&self) -> &'static str {
        self.codec.content_encoding()
    }
}

/// Returns `true` when an HTTP status code indicates the host or edge rejected a compressed
/// request body (`400 Bad Request`, `415 Unsupported Media Type`, or `501 Not Implemented`).
pub const fn is_compression_rejection_status(status: u16) -> bool {
    matches!(status, 400 | 415 | 501)
}

/// Compress `body` using `codec` with default [`CompressionLimits`].
pub fn compress_request_body(
    body: &[u8],
    codec: CompressionCodec,
) -> Result<CompressedRequestBody, RequestCompressionError> {
    compress_request_body_with_limits(body, codec, CompressionLimits::default())
}

/// Compress `body` using `codec` under explicit pre-allocation input and streaming output caps
/// (`CS-37`).
pub fn compress_request_body_with_limits(
    body: &[u8],
    codec: CompressionCodec,
    limits: CompressionLimits,
) -> Result<CompressedRequestBody, RequestCompressionError> {
    limits.validate()?;
    if body.len() > limits.max_input_bytes {
        return Err(RequestCompressionError::InputTooLarge {
            max_bytes: limits.max_input_bytes,
            actual_bytes: body.len(),
        });
    }

    let initial_capacity = body
        .len()
        .min(limits.max_output_bytes)
        .min(INITIAL_RESERVE_CAP_BYTES);
    let mut writer = BoundedWriter::new(limits.max_output_bytes, initial_capacity);

    let encode_result = match codec {
        CompressionCodec::Gzip => encode_gzip(body, &mut writer),
        CompressionCodec::Zstd => encode_zstd(body, &mut writer),
    };

    if let Err(io_error) = encode_result {
        if let Some(actual_bytes) = writer.exceeded_bytes() {
            return Err(RequestCompressionError::OutputTooLarge {
                max_bytes: limits.max_output_bytes,
                actual_bytes,
            });
        }
        return Err(RequestCompressionError::EncodeFailed {
            codec,
            reason: io_error.to_string(),
        });
    }

    let bytes = writer.into_bytes();
    if bytes.len() > limits.max_output_bytes {
        return Err(RequestCompressionError::OutputTooLarge {
            max_bytes: limits.max_output_bytes,
            actual_bytes: bytes.len(),
        });
    }

    Ok(CompressedRequestBody {
        codec,
        bytes,
        original_len: body.len(),
    })
}

/// Compress `body` only when its length meets `limits.min_body_bytes` (while still enforcing
/// `limits.max_input_bytes` and `limits.max_output_bytes`).
///
/// Returns `Ok(None)` when `body.len() < limits.min_body_bytes` so small bodies below a single
/// TCP segment are transmitted uncompressed.
pub fn maybe_compress_request_body(
    body: &[u8],
    codec: CompressionCodec,
    limits: CompressionLimits,
) -> Result<Option<CompressedRequestBody>, RequestCompressionError> {
    limits.validate()?;
    if body.len() > limits.max_input_bytes {
        return Err(RequestCompressionError::InputTooLarge {
            max_bytes: limits.max_input_bytes,
            actual_bytes: body.len(),
        });
    }
    if body.len() < limits.min_body_bytes {
        return Ok(None);
    }
    compress_request_body_with_limits(body, codec, limits).map(Some)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct HostCodecState {
    gzip_disabled: bool,
    zstd_disabled: bool,
    last_touched_seq: u64,
}

impl HostCodecState {
    const fn is_disabled(self, codec: CompressionCodec) -> bool {
        match codec {
            CompressionCodec::Gzip => self.gzip_disabled,
            CompressionCodec::Zstd => self.zstd_disabled,
        }
    }

    const fn disable(&mut self, codec: CompressionCodec) {
        match codec {
            CompressionCodec::Gzip => self.gzip_disabled = true,
            CompressionCodec::Zstd => self.zstd_disabled = true,
        }
    }

    const fn disable_all(&mut self) {
        self.gzip_disabled = true;
        self.zstd_disabled = true;
    }

    const fn all_disabled(self) -> bool {
        self.gzip_disabled && self.zstd_disabled
    }
}

/// Bounded per-host compression rejection cache (`CS-37`).
///
/// Tracks which [`CompressionCodec`]s a given host or origin has rejected (e.g. with HTTP
/// `400`, `415`, or `501`) so subsequent requests fall back to another codec or send
/// uncompressed payloads without disabling compression for unrelated hosts.
///
/// When inserting a new host at capacity (`len == max_hosts`), the least-recently-updated host
/// entry is evicted deterministically so memory remains strictly bounded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCompressionCache {
    max_hosts: usize,
    next_seq: u64,
    entries: BTreeMap<String, HostCodecState>,
}

impl Default for HostCompressionCache {
    fn default() -> Self {
        Self {
            max_hosts: DEFAULT_MAX_CACHED_HOSTS,
            next_seq: 0,
            entries: BTreeMap::new(),
        }
    }
}

impl HostCompressionCache {
    /// Create a bounded [`HostCompressionCache`] retaining at most `max_hosts` host entries.
    pub fn new(max_hosts: usize) -> Result<Self, RequestCompressionError> {
        if max_hosts == 0 || max_hosts > HARD_MAX_CACHED_HOSTS {
            return Err(RequestCompressionError::InvalidLimit {
                field: "max_hosts",
                requested: max_hosts,
                hard_max: HARD_MAX_CACHED_HOSTS,
            });
        }
        Ok(Self {
            max_hosts,
            next_seq: 0,
            entries: BTreeMap::new(),
        })
    }

    /// Maximum number of host entries this cache retains.
    pub const fn max_hosts(&self) -> usize {
        self.max_hosts
    }

    /// Current number of tracked hosts in the cache.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no hosts have cached rejection state.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Select the first codec from `preferred` that has not been disabled for `host`.
    ///
    /// Invalid host keys fail closed to `None` (send uncompressed).
    pub fn select_codec(
        &self,
        host: &str,
        preferred: &[CompressionCodec],
    ) -> Option<CompressionCodec> {
        let Ok(key) = normalize_host_key(host) else {
            return None;
        };
        let state = self.entries.get(&key).copied().unwrap_or_default();
        preferred
            .iter()
            .copied()
            .find(|codec| !state.is_disabled(*codec))
    }

    /// Returns `true` if `codec` has been disabled for `host`.
    pub fn is_codec_disabled(&self, host: &str, codec: CompressionCodec) -> bool {
        let Ok(key) = normalize_host_key(host) else {
            return true;
        };
        self.entries
            .get(&key)
            .is_some_and(|state| state.is_disabled(codec))
    }

    /// Returns `true` if all codecs have been disabled for `host`.
    pub fn is_host_disabled(&self, host: &str) -> bool {
        let Ok(key) = normalize_host_key(host) else {
            return true;
        };
        self.entries
            .get(&key)
            .is_some_and(|state| state.all_disabled())
    }

    /// Inspect an HTTP response `status` for a compressed request sent with `codec` to `host`.
    ///
    /// When `status` is `400`, `415`, or `501`, disables `codec` for `host` and returns
    /// `Ok(true)`. For all other status codes, leaves the cache unchanged and returns `Ok(false)`.
    pub fn record_response_status(
        &mut self,
        host: &str,
        codec: CompressionCodec,
        status: u16,
    ) -> Result<bool, RequestCompressionError> {
        if !is_compression_rejection_status(status) {
            return Ok(false);
        }
        self.record_rejection(host, codec)?;
        Ok(true)
    }

    /// Disable a specific `codec` for `host`, evicting the oldest host entry if full.
    pub fn record_rejection(
        &mut self,
        host: &str,
        codec: CompressionCodec,
    ) -> Result<(), RequestCompressionError> {
        let key = normalize_host_key(host)?;
        self.touch_or_insert(key, |state| state.disable(codec));
        Ok(())
    }

    /// Disable all compression codecs for `host`, evicting the oldest host entry if full.
    pub fn disable_host(&mut self, host: &str) -> Result<(), RequestCompressionError> {
        let key = normalize_host_key(host)?;
        self.touch_or_insert(key, HostCodecState::disable_all);
        Ok(())
    }

    /// Remove cached rejection state for a single `host`.
    pub fn clear_host(&mut self, host: &str) {
        if let Ok(key) = normalize_host_key(host) {
            self.entries.remove(&key);
        }
    }

    /// Clear all cached host rejection state.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.next_seq = 0;
    }

    fn touch_or_insert(&mut self, key: String, mutate: impl FnOnce(&mut HostCodecState)) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        if let Some(existing) = self.entries.get_mut(&key) {
            mutate(existing);
            existing.last_touched_seq = seq;
            return;
        }

        if self.entries.len() >= self.max_hosts {
            if let Some(evict_key) = self
                .entries
                .iter()
                .min_by_key(|(_, state)| state.last_touched_seq)
                .map(|(entry_key, _)| entry_key.clone())
            {
                self.entries.remove(&evict_key);
            }
        }

        let mut state = HostCodecState {
            last_touched_seq: seq,
            ..HostCodecState::default()
        };
        mutate(&mut state);
        self.entries.insert(key, state);
    }
}

fn normalize_host_key(host: &str) -> Result<String, RequestCompressionError> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(RequestCompressionError::InvalidHostKey {
            reason: "host must not be empty",
        });
    }
    if trimmed.len() > MAX_HOST_KEY_BYTES {
        return Err(RequestCompressionError::InvalidHostKey {
            reason: "host exceeds maximum length",
        });
    }
    if trimmed.bytes().any(|byte| byte <= 0x20 || byte >= 0x7F) {
        return Err(RequestCompressionError::InvalidHostKey {
            reason: "host must contain only visible ASCII characters without whitespace",
        });
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn encode_gzip(body: &[u8], writer: &mut BoundedWriter) -> io::Result<()> {
    let mut encoder = GzEncoder::new(writer, Compression::new(DEFAULT_GZIP_LEVEL));
    encoder.write_all(body)?;
    encoder.finish()?;
    Ok(())
}

fn encode_zstd(body: &[u8], writer: &mut BoundedWriter) -> io::Result<()> {
    let mut encoder = zstd::stream::write::Encoder::new(writer, DEFAULT_ZSTD_LEVEL)?;
    encoder.write_all(body)?;
    encoder.finish()?;
    Ok(())
}

struct BoundedWriter {
    max_output_bytes: usize,
    bytes: Vec<u8>,
    exceeded: Option<usize>,
}

impl BoundedWriter {
    fn new(max_output_bytes: usize, initial_capacity: usize) -> Self {
        Self {
            max_output_bytes,
            bytes: Vec::with_capacity(initial_capacity),
            exceeded: None,
        }
    }

    const fn exceeded_bytes(&self) -> Option<usize> {
        self.exceeded
    }

    fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl Write for BoundedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(projected) = self.bytes.len().checked_add(buf.len()) else {
            self.exceeded = Some(usize::MAX);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "compressed output length overflowed",
            ));
        };
        if projected > self.max_output_bytes {
            self.exceeded = Some(projected);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "compressed output exceeded maximum byte cap",
            ));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read};

    use flate2::read::GzDecoder;

    use super::*;

    #[test]
    fn gzip_and_zstd_compress_request_body_roundtrip_and_shrink_repetitive_json() {
        let payload = serde_json::json!({
            "model": "gpt-test",
            "messages": vec!["The quick brown fox jumps over the lazy dog in a long transcript."; 128],
        })
        .to_string();
        let raw_bytes = payload.as_bytes();

        let gzipped = compress_request_body(raw_bytes, CompressionCodec::Gzip).unwrap();
        assert_eq!(gzipped.codec, CompressionCodec::Gzip);
        assert_eq!(gzipped.content_encoding(), "gzip");
        assert_eq!(gzipped.original_len, raw_bytes.len());
        assert!(gzipped.bytes.len() < raw_bytes.len());
        assert_eq!(gzipped.bytes.get(0..2), Some([0x1F, 0x8B].as_slice()));

        let mut gunzipped = Vec::new();
        GzDecoder::new(Cursor::new(&gzipped.bytes))
            .read_to_end(&mut gunzipped)
            .unwrap();
        assert_eq!(gunzipped, raw_bytes);

        let zstd_compressed = compress_request_body(raw_bytes, CompressionCodec::Zstd).unwrap();
        assert_eq!(zstd_compressed.codec, CompressionCodec::Zstd);
        assert_eq!(zstd_compressed.content_encoding(), "zstd");
        assert_eq!(zstd_compressed.original_len, raw_bytes.len());
        assert!(zstd_compressed.bytes.len() < raw_bytes.len());
        assert_eq!(
            zstd_compressed.bytes.get(0..4),
            Some([0x28, 0xB5, 0x2F, 0xFD].as_slice())
        );

        let zstd_decoded = zstd::stream::decode_all(Cursor::new(&zstd_compressed.bytes)).unwrap();
        assert_eq!(zstd_decoded, raw_bytes);
    }

    #[test]
    fn compress_request_body_enforces_preallocation_input_and_streaming_output_caps() {
        let tight_input = CompressionLimits::new(16, 64, 1_024).unwrap();
        let oversized_input = vec![b'a'; 65];
        assert_eq!(
            compress_request_body_with_limits(
                &oversized_input,
                CompressionCodec::Gzip,
                tight_input
            ),
            Err(RequestCompressionError::InputTooLarge {
                max_bytes: 64,
                actual_bytes: 65,
            })
        );
        assert_eq!(
            compress_request_body_with_limits(
                &oversized_input,
                CompressionCodec::Zstd,
                tight_input
            ),
            Err(RequestCompressionError::InputTooLarge {
                max_bytes: 64,
                actual_bytes: 65,
            })
        );

        // Pseudo-random incompressible bytes force output larger than the tight 32-byte cap.
        let mut incompressible = Vec::with_capacity(512);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..512 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            incompressible.push((state >> 56) as u8);
        }
        let tight_output = CompressionLimits::new(16, 4_096, 32).unwrap();
        assert!(matches!(
            compress_request_body_with_limits(
                &incompressible,
                CompressionCodec::Gzip,
                tight_output,
            ),
            Err(RequestCompressionError::OutputTooLarge { max_bytes: 32, .. })
        ));
        assert!(matches!(
            compress_request_body_with_limits(
                &incompressible,
                CompressionCodec::Zstd,
                tight_output,
            ),
            Err(RequestCompressionError::OutputTooLarge { max_bytes: 32, .. })
        ));

        let small = b"too short";
        assert_eq!(
            maybe_compress_request_body(
                small,
                CompressionCodec::Gzip,
                CompressionLimits::default()
            )
            .unwrap(),
            None
        );

        assert!(CompressionLimits::new(0, 0, 128).is_err());
        assert!(CompressionLimits::new(0, HARD_MAX_INPUT_BYTES + 1, 128).is_err());
        assert!(CompressionLimits::new(0, 128, HARD_MAX_OUTPUT_BYTES + 1).is_err());

        // Struct-constructed invalid limits must be rejected upfront even for small bodies
        // below `min_body_bytes`.
        let invalid_zero_output = CompressionLimits {
            min_body_bytes: 1_024,
            max_input_bytes: 2_048,
            max_output_bytes: 0,
        };
        assert_eq!(
            maybe_compress_request_body(b"tiny", CompressionCodec::Gzip, invalid_zero_output),
            Err(RequestCompressionError::InvalidLimit {
                field: "max_output_bytes",
                requested: 0,
                hard_max: HARD_MAX_OUTPUT_BYTES,
            })
        );
        let over_hard_cap_input = CompressionLimits {
            min_body_bytes: HARD_MAX_INPUT_BYTES + 10,
            max_input_bytes: HARD_MAX_INPUT_BYTES + 1,
            max_output_bytes: 1_024,
        };
        assert_eq!(
            maybe_compress_request_body(b"tiny", CompressionCodec::Zstd, over_hard_cap_input),
            Err(RequestCompressionError::InvalidLimit {
                field: "max_input_bytes",
                requested: HARD_MAX_INPUT_BYTES + 1,
                hard_max: HARD_MAX_INPUT_BYTES,
            })
        );
    }

    #[test]
    fn host_compression_cache_disables_codecs_on_400_415_501_and_evicts_bounded_entries() {
        let mut cache = HostCompressionCache::new(2).unwrap();
        let preferred = [CompressionCodec::Zstd, CompressionCodec::Gzip];

        assert_eq!(
            cache.select_codec("API.Example.com", &preferred),
            Some(CompressionCodec::Zstd)
        );

        // Non-rejection statuses (200, 429, 500) must not disable compression.
        for status in [200, 401, 403, 429, 500, 503] {
            assert!(
                !cache
                    .record_response_status("api.example.com", CompressionCodec::Zstd, status)
                    .unwrap()
            );
        }
        assert_eq!(
            cache.select_codec("api.example.com", &preferred),
            Some(CompressionCodec::Zstd)
        );

        // 415 disables zstd for that host and falls back to gzip.
        assert!(
            cache
                .record_response_status("API.Example.com", CompressionCodec::Zstd, 415)
                .unwrap()
        );
        assert!(cache.is_codec_disabled("api.example.com", CompressionCodec::Zstd));
        assert!(!cache.is_codec_disabled("api.example.com", CompressionCodec::Gzip));
        assert_eq!(
            cache.select_codec("api.example.com", &preferred),
            Some(CompressionCodec::Gzip)
        );
        // Unrelated host still gets zstd.
        assert_eq!(
            cache.select_codec("other.example.com", &preferred),
            Some(CompressionCodec::Zstd)
        );

        // 501 on gzip disables gzip too, leaving no codec for that host.
        assert!(
            cache
                .record_response_status("api.example.com", CompressionCodec::Gzip, 501)
                .unwrap()
        );
        assert!(cache.is_host_disabled("api.example.com"));
        assert_eq!(cache.select_codec("api.example.com", &preferred), None);

        // 400 disables zstd on second host.
        assert!(
            cache
                .record_response_status("host-two.example.com", CompressionCodec::Zstd, 400)
                .unwrap()
        );
        assert_eq!(cache.len(), 2);

        // Inserting a third host evicts the least-recently-updated host (`api.example.com`),
        // keeping the cache strictly capped at max_hosts = 2.
        cache.disable_host("host-three.example.com").unwrap();
        assert_eq!(cache.len(), 2);
        assert!(!cache.is_host_disabled("api.example.com"));
        assert!(cache.is_codec_disabled("host-two.example.com", CompressionCodec::Zstd));
        assert!(cache.is_host_disabled("host-three.example.com"));

        // Invalid host keys fail closed.
        assert!(cache.disable_host("").is_err());
        assert!(cache.disable_host("bad host with spaces").is_err());
        assert_eq!(cache.select_codec("bad\0host", &preferred), None);
        assert!(HostCompressionCache::new(0).is_err());
        assert!(HostCompressionCache::new(HARD_MAX_CACHED_HOSTS + 1).is_err());
    }

    #[test]
    fn compression_codec_parses_case_insensitively_and_rejects_unknown_names() {
        assert_eq!(
            "gzip".parse::<CompressionCodec>(),
            Ok(CompressionCodec::Gzip)
        );
        assert_eq!(
            "ZSTD".parse::<CompressionCodec>(),
            Ok(CompressionCodec::Zstd)
        );
        assert!(matches!(
            "br".parse::<CompressionCodec>(),
            Err(RequestCompressionError::UnsupportedCodec { .. })
        ));
    }
}
