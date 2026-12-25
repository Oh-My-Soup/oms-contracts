//! Multimodal `ImageRef` MIME allowlist validation, bounded base64 wire encoding, and payload
//! resolution shared across all OMS model providers (RFC-0001 §4.4 Slot 1, `CS-34`, `CS-37`).
//!
//! Instead of stringifying [`oms_contracts::ContentBlock::ImageRef`] to placeholder text,
//! providers resolve raw bytes through [`ImagePayloadResolver`], validate MIME type and payload
//! size fail-closed, and serialize provider-native inline image blocks from [`EncodedImageBlock`].

use std::{collections::BTreeMap, fmt};

use oms_contracts::{BlobRef, BlobVerificationError};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::{replay_store::ReplayDigestMismatch, scrub::scrub_error_label};

/// Hard upper bound on raw inline image payload bytes encoded into provider requests (`CS-37`).
pub const MAX_INLINE_IMAGE_BYTES: usize = 20 * 1024 * 1024;

/// Canonical allowlisted inline raster image MIME types.
pub const ALLOWED_IMAGE_MIME_TYPES: &[&str] =
    &["image/png", "image/jpeg", "image/webp", "image/gif"];

/// Allowlisted raster image MIME types permitted for inline provider wire encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AllowedImageMime {
    /// `image/png`
    #[serde(rename = "image/png")]
    Png,
    /// `image/jpeg`
    #[serde(rename = "image/jpeg")]
    Jpeg,
    /// `image/webp`
    #[serde(rename = "image/webp")]
    Webp,
    /// `image/gif`
    #[serde(rename = "image/gif")]
    Gif,
}

impl AllowedImageMime {
    /// Validate a declared MIME type against the strict inline image allowlist.
    ///
    /// Rejects control characters, NUL bytes, non-raster types (e.g. `image/svg+xml`), and
    /// non-canonical aliases fail-closed (`CS-34`). Optional RFC 2045 MIME parameters after `;`
    /// are stripped after rejecting control characters.
    pub fn parse(media_type: &str) -> Result<Self, ImageEncodeError> {
        if media_type.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
            return Err(ImageEncodeError::UnsupportedMediaType {
                media_type: scrub_error_label(media_type),
            });
        }
        let essence = media_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match essence.as_str() {
            "image/png" => Ok(Self::Png),
            "image/jpeg" => Ok(Self::Jpeg),
            "image/webp" => Ok(Self::Webp),
            "image/gif" => Ok(Self::Gif),
            _ => Err(ImageEncodeError::UnsupportedMediaType {
                media_type: scrub_error_label(media_type),
            }),
        }
    }

    /// Canonical lowercase MIME type string (`"image/png"`, `"image/jpeg"`, `"image/webp"`, `"image/gif"`).
    pub const fn as_mime_str(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
            Self::Gif => "image/gif",
        }
    }

    /// Short wire format token used by APIs such as Amazon Bedrock Converse (`"png"`, `"jpeg"`,
    /// `"webp"`, `"gif"`).
    pub const fn short_format(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpeg",
            Self::Webp => "webp",
            Self::Gif => "gif",
        }
    }
}

impl fmt::Display for AllowedImageMime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_mime_str())
    }
}

/// Optional vision detail level forwarded by providers that support resolution controls.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageDetail {
    /// Let the provider select resolution automatically.
    #[default]
    Auto,
    /// Low-resolution / lower-token inspection mode.
    Low,
    /// High-resolution / detailed inspection mode.
    High,
}

impl ImageDetail {
    /// Canonical lowercase wire token (`"auto"`, `"low"`, `"high"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Low => "low",
            Self::High => "high",
        }
    }
}

impl fmt::Display for ImageDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fail-closed validation or resolution error when encoding an inline image for a provider.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ImageEncodeError {
    /// Declared MIME type is not in [`ALLOWED_IMAGE_MIME_TYPES`] or contains invalid characters.
    #[error("unsupported inline image media type `{media_type}`")]
    UnsupportedMediaType {
        /// Scrubbed, bounded media type label.
        media_type: String,
    },

    /// Image payload was empty (0 bytes).
    #[error("inline image payload is empty")]
    EmptyPayload {
        /// Optional [`BlobRef`] whose payload was empty.
        blob_ref: Option<BlobRef>,
    },

    /// Image payload exceeded the configured or hard byte cap.
    #[error("inline image payload ({byte_len} bytes) exceeds maximum of {max_bytes} bytes")]
    PayloadTooLarge {
        /// Observed raw payload size in bytes.
        byte_len: usize,
        /// Effective maximum permitted size in bytes.
        max_bytes: usize,
    },

    /// Resolver had no payload available for the requested [`BlobRef`].
    #[error("image payload missing for {blob_ref}")]
    MissingPayload {
        /// Unresolved [`BlobRef`].
        blob_ref: BlobRef,
    },

    /// Image reference did not carry a `blob:sha256:` content digest, so integrity could not be
    /// verified (`CS-34`).
    #[error("image blob reference {blob_ref} is not SHA-256 content-addressed")]
    NotContentAddressed {
        /// Non-SHA-256 [`BlobRef`].
        blob_ref: BlobRef,
    },

    /// Content-addressed `blob:sha256:<hex>` image payload failed SHA-256 verification.
    #[error(transparent)]
    DigestMismatch(#[from] ReplayDigestMismatch),
}

/// Validate a MIME type string against [`ALLOWED_IMAGE_MIME_TYPES`].
pub fn validate_image_media_type(media_type: &str) -> Result<AllowedImageMime, ImageEncodeError> {
    AllowedImageMime::parse(media_type)
}

/// Pure-Rust RFC 4648 standard base64 encoder with `=` padding and zero `unsafe` code.
pub fn encode_base64(bytes: &[u8]) -> String {
    let encoded_len = bytes
        .len()
        .checked_add(2)
        .and_then(|padded| (padded / 3).checked_mul(4))
        .unwrap_or(0);
    let mut out = String::with_capacity(encoded_len);
    let (chunks, remainder) = bytes.as_chunks::<3>();

    for &[first, second, third] in chunks {
        let triple = (u32::from(first) << 16) | (u32::from(second) << 8) | u32::from(third);
        out.push(char::from(encode_sextet(((triple >> 18) & 0x3F) as u8)));
        out.push(char::from(encode_sextet(((triple >> 12) & 0x3F) as u8)));
        out.push(char::from(encode_sextet(((triple >> 6) & 0x3F) as u8)));
        out.push(char::from(encode_sextet((triple & 0x3F) as u8)));
    }

    match remainder {
        [first] => {
            let triple = u32::from(*first) << 16;
            out.push(char::from(encode_sextet(((triple >> 18) & 0x3F) as u8)));
            out.push(char::from(encode_sextet(((triple >> 12) & 0x3F) as u8)));
            out.push('=');
            out.push('=');
        }
        [first, second] => {
            let triple = (u32::from(*first) << 16) | (u32::from(*second) << 8);
            out.push(char::from(encode_sextet(((triple >> 18) & 0x3F) as u8)));
            out.push(char::from(encode_sextet(((triple >> 12) & 0x3F) as u8)));
            out.push(char::from(encode_sextet(((triple >> 6) & 0x3F) as u8)));
            out.push('=');
        }
        _ => {}
    }

    out
}

const fn encode_sextet(sextet: u8) -> u8 {
    match sextet {
        0..=25 => b'A'.saturating_add(sextet),
        26..=51 => b'a'.saturating_add(sextet.saturating_sub(26)),
        52..=61 => b'0'.saturating_add(sextet.saturating_sub(52)),
        62 => b'+',
        _ => b'/',
    }
}

/// Validated, base64-encoded inline image ready for provider wire serialization.
///
/// Implements a concise [`fmt::Debug`] that prints metadata and lengths rather than megabytes of
/// raw base64 payload data.
#[derive(Clone, PartialEq, Eq)]
pub struct EncodedImageBlock {
    media_type: AllowedImageMime,
    base64_data: String,
    raw_byte_len: usize,
    detail: Option<ImageDetail>,
}

impl fmt::Debug for EncodedImageBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncodedImageBlock")
            .field("media_type", &self.media_type)
            .field("raw_byte_len", &self.raw_byte_len)
            .field("base64_len", &self.base64_data.len())
            .field("detail", &self.detail)
            .finish()
    }
}

impl EncodedImageBlock {
    /// Validate MIME type and byte size against [`MAX_INLINE_IMAGE_BYTES`] and encode `bytes`
    /// as standard base64.
    pub fn from_bytes(
        media_type: &str,
        bytes: &[u8],
        detail: Option<ImageDetail>,
    ) -> Result<Self, ImageEncodeError> {
        Self::from_bytes_with_limit(media_type, bytes, MAX_INLINE_IMAGE_BYTES, detail)
    }

    /// Validate MIME type and byte size against `max_bytes.min(MAX_INLINE_IMAGE_BYTES)` and
    /// encode `bytes` as standard base64.
    ///
    /// Callers may tighten the limit (for example 10 MiB for Anthropic) but can never raise it
    /// above [`MAX_INLINE_IMAGE_BYTES`] (`CS-37`).
    pub fn from_bytes_with_limit(
        media_type: &str,
        bytes: &[u8],
        max_bytes: usize,
        detail: Option<ImageDetail>,
    ) -> Result<Self, ImageEncodeError> {
        let parsed_mime = AllowedImageMime::parse(media_type)?;
        let effective_limit = max_bytes.min(MAX_INLINE_IMAGE_BYTES);
        if bytes.is_empty() {
            return Err(ImageEncodeError::EmptyPayload { blob_ref: None });
        }
        if bytes.len() > effective_limit {
            return Err(ImageEncodeError::PayloadTooLarge {
                byte_len: bytes.len(),
                max_bytes: effective_limit,
            });
        }
        Ok(Self {
            media_type: parsed_mime,
            base64_data: encode_base64(bytes),
            raw_byte_len: bytes.len(),
            detail,
        })
    }

    /// Validated MIME type enum.
    pub const fn media_type(&self) -> AllowedImageMime {
        self.media_type
    }

    /// Canonical MIME type string (`"image/png"`, `"image/jpeg"`, `"image/webp"`, `"image/gif"`).
    pub const fn media_type_str(&self) -> &'static str {
        self.media_type.as_mime_str()
    }

    /// Standard RFC 4648 base64 payload without any `data:` prefix.
    pub fn base64_data(&self) -> &str {
        &self.base64_data
    }

    /// Length in bytes of the original unencoded raster image.
    pub const fn raw_byte_len(&self) -> usize {
        self.raw_byte_len
    }

    /// Optional vision detail hint.
    pub const fn detail(&self) -> Option<ImageDetail> {
        self.detail
    }

    /// Attach or override the vision detail hint.
    pub const fn with_detail(mut self, detail: ImageDetail) -> Self {
        self.detail = Some(detail);
        self
    }

    /// Format as an RFC 2397 base64 data URI (`data:<mime>;base64,<data>`).
    pub fn to_data_uri(&self) -> String {
        format!("data:{};base64,{}", self.media_type_str(), self.base64_data)
    }

    /// Encode as an `OpenAI` Chat Completions content block (`{"type": "image_url", ...}`).
    pub fn to_openai_chat_image_url_block(&self) -> Value {
        let mut image_url = Map::new();
        image_url.insert("url".to_owned(), Value::String(self.to_data_uri()));
        if let Some(detail) = self.detail {
            image_url.insert(
                "detail".to_owned(),
                Value::String(detail.as_str().to_owned()),
            );
        }
        json!({
            "type": "image_url",
            "image_url": Value::Object(image_url),
        })
    }

    /// Encode as an `OpenAI` Responses input content block (`{"type": "input_image", ...}`).
    pub fn to_openai_responses_input_image_block(&self) -> Value {
        let mut block = Map::new();
        block.insert("type".to_owned(), Value::String("input_image".to_owned()));
        block.insert("image_url".to_owned(), Value::String(self.to_data_uri()));
        if let Some(detail) = self.detail {
            block.insert(
                "detail".to_owned(),
                Value::String(detail.as_str().to_owned()),
            );
        }
        Value::Object(block)
    }

    /// Encode as an Anthropic Messages content block (`{"type": "image", "source": ...}`).
    pub fn to_anthropic_image_block(&self) -> Value {
        json!({
            "type": "image",
            "source": {
                "type": "base64",
                "media_type": self.media_type_str(),
                "data": self.base64_data,
            }
        })
    }

    /// Encode as a Google Gemini / Vertex AI inline data part (`{"inlineData": ...}`).
    pub fn to_google_inline_data_block(&self) -> Value {
        json!({
            "inlineData": {
                "mimeType": self.media_type_str(),
                "data": self.base64_data,
            }
        })
    }

    /// Encode as an Amazon Bedrock Converse image content block (`{"image": ...}`).
    pub fn to_bedrock_image_block(&self) -> Value {
        json!({
            "image": {
                "format": self.media_type.short_format(),
                "source": {
                    "bytes": self.base64_data,
                }
            }
        })
    }
}

/// Validate `media_type` and `bytes` and encode directly into a `data:<mime>;base64,<data>` URI.
pub fn encode_image_data_uri(media_type: &str, bytes: &[u8]) -> Result<String, ImageEncodeError> {
    EncodedImageBlock::from_bytes(media_type, bytes, None).map(|block| block.to_data_uri())
}

/// Outcome of resolving raw image bytes from an [`ImagePayloadResolver`] under an explicit byte
/// ceiling (`CS-37`).
///
/// Implements a concise [`fmt::Debug`] that prints byte length rather than dumping megabytes of
/// raw image payload bytes.
#[derive(Clone, PartialEq, Eq)]
pub enum ImagePayloadLookup {
    /// Raw image bytes resolved within `max_bytes`.
    Found(Vec<u8>),
    /// Blob is absent or unauthorized for the active request scope.
    Missing,
    /// Blob exists but exceeds `max_bytes` (rejected prior to allocating the full payload).
    TooLarge {
        /// Observed payload size in bytes (exact size or `max_bytes + 1` when bounded streaming
        /// stops early).
        byte_len: usize,
    },
}

impl fmt::Debug for ImagePayloadLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Found(bytes) => f
                .debug_struct("Found")
                .field("byte_len", &bytes.len())
                .finish(),
            Self::Missing => f.write_str("Missing"),
            Self::TooLarge { byte_len } => f
                .debug_struct("TooLarge")
                .field("byte_len", byte_len)
                .finish(),
        }
    }
}

/// Resolver loading raw bytes for canonical [`oms_contracts::ContentBlock::ImageRef`] blocks.
///
/// Providers accept an optional `&dyn ImagePayloadResolver` so canonical image references are
/// resolved and wire-encoded natively instead of being downgraded to placeholder text.
pub trait ImagePayloadResolver: Send + Sync {
    /// Load raw image bytes for `blob_ref` with declared `media_type`, enforcing `max_bytes`
    /// before reading or allocating the full payload (`CS-37`).
    ///
    /// Implementations backed by disk or blob storage should inspect size metadata or cap reads
    /// to `max_bytes + 1` bytes and return [`ImagePayloadLookup::TooLarge`] instead of reading an
    /// oversized payload into memory. Returns [`ImagePayloadLookup::Missing`] when the blob is
    /// absent or unauthorized for the active request scope.
    fn resolve_image_bytes(
        &self,
        blob_ref: &BlobRef,
        media_type: &str,
        max_bytes: usize,
    ) -> ImagePayloadLookup;
}

/// Simple in-memory [`ImagePayloadResolver`] keyed by [`BlobRef`] for hosts and unit tests.
#[derive(Debug, Default, Clone)]
pub struct InMemoryImagePayloadResolver {
    blobs: BTreeMap<BlobRef, Vec<u8>>,
}

impl InMemoryImagePayloadResolver {
    /// Create an empty in-memory image resolver.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register raw image bytes for `blob_ref`.
    pub fn insert(&mut self, blob_ref: BlobRef, bytes: Vec<u8>) {
        self.blobs.insert(blob_ref, bytes);
    }

    /// Number of stored image blobs.
    pub fn len(&self) -> usize {
        self.blobs.len()
    }

    /// Returns `true` when no image blobs are registered.
    pub fn is_empty(&self) -> bool {
        self.blobs.is_empty()
    }

    /// Returns `true` when `blob_ref` is present in this resolver.
    pub fn contains(&self, blob_ref: &BlobRef) -> bool {
        self.blobs.contains_key(blob_ref)
    }
}

impl ImagePayloadResolver for InMemoryImagePayloadResolver {
    fn resolve_image_bytes(
        &self,
        blob_ref: &BlobRef,
        _media_type: &str,
        max_bytes: usize,
    ) -> ImagePayloadLookup {
        let Some(bytes) = self.blobs.get(blob_ref) else {
            return ImagePayloadLookup::Missing;
        };
        if bytes.len() > max_bytes {
            return ImagePayloadLookup::TooLarge {
                byte_len: bytes.len(),
            };
        }
        ImagePayloadLookup::Found(bytes.clone())
    }
}

/// Resolve an [`oms_contracts::ContentBlock::ImageRef`] via `resolver`, verify MIME allowlist,
/// `blob:sha256:` content digest, and [`MAX_INLINE_IMAGE_BYTES`], and produce an
/// [`EncodedImageBlock`]. A payload whose reference has no such digest is refused.
pub fn resolve_and_encode_image_ref(
    blob_ref: &BlobRef,
    media_type: &str,
    resolver: &dyn ImagePayloadResolver,
    detail: Option<ImageDetail>,
) -> Result<EncodedImageBlock, ImageEncodeError> {
    resolve_and_encode_image_ref_with_limit(
        blob_ref,
        media_type,
        resolver,
        MAX_INLINE_IMAGE_BYTES,
        detail,
    )
}

/// Variant of [`resolve_and_encode_image_ref`] with a caller-specified byte cap (clamped to
/// [`MAX_INLINE_IMAGE_BYTES`]).
///
/// Validates `media_type` fail-closed **before** calling `resolver` and forwards the clamped
/// byte limit to [`ImagePayloadResolver::resolve_image_bytes`] so store-backed resolvers can
/// reject oversized blobs prior to reading or allocating them (`CS-34`, `CS-37`).
pub fn resolve_and_encode_image_ref_with_limit(
    blob_ref: &BlobRef,
    media_type: &str,
    resolver: &dyn ImagePayloadResolver,
    max_bytes: usize,
    detail: Option<ImageDetail>,
) -> Result<EncodedImageBlock, ImageEncodeError> {
    let parsed_mime = AllowedImageMime::parse(media_type)?;
    let effective_limit = max_bytes.min(MAX_INLINE_IMAGE_BYTES);

    let bytes =
        match resolver.resolve_image_bytes(blob_ref, parsed_mime.as_mime_str(), effective_limit) {
            ImagePayloadLookup::Found(bytes) => bytes,
            ImagePayloadLookup::Missing => {
                return Err(ImageEncodeError::MissingPayload {
                    blob_ref: blob_ref.clone(),
                });
            }
            ImagePayloadLookup::TooLarge { byte_len } => {
                return Err(ImageEncodeError::PayloadTooLarge {
                    byte_len,
                    max_bytes: effective_limit,
                });
            }
        };

    if bytes.is_empty() {
        return Err(ImageEncodeError::EmptyPayload {
            blob_ref: Some(blob_ref.clone()),
        });
    }
    if bytes.len() > effective_limit {
        return Err(ImageEncodeError::PayloadTooLarge {
            byte_len: bytes.len(),
            max_bytes: effective_limit,
        });
    }

    blob_ref
        .verify_sha256_bytes(&bytes)
        .map_err(|err| match err {
            BlobVerificationError::NotContentAddressed { blob_ref } => {
                ImageEncodeError::NotContentAddressed { blob_ref }
            }
            BlobVerificationError::Mismatch(mismatch) => {
                ImageEncodeError::DigestMismatch(ReplayDigestMismatch::from(mismatch))
            }
        })?;

    Ok(EncodedImageBlock {
        media_type: parsed_mime,
        base64_data: encode_base64(&bytes),
        raw_byte_len: bytes.len(),
        detail,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use oms_contracts::ContentDigest;

    use super::*;

    struct CountingResolver {
        calls: AtomicUsize,
        last_limit: AtomicUsize,
    }

    impl ImagePayloadResolver for CountingResolver {
        fn resolve_image_bytes(
            &self,
            _blob_ref: &BlobRef,
            _media_type: &str,
            max_bytes: usize,
        ) -> ImagePayloadLookup {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.last_limit.store(max_bytes, Ordering::Relaxed);
            ImagePayloadLookup::Found(vec![1, 2, 3])
        }
    }

    struct IgnoringLimitResolver;

    impl ImagePayloadResolver for IgnoringLimitResolver {
        fn resolve_image_bytes(
            &self,
            _blob_ref: &BlobRef,
            _media_type: &str,
            _max_bytes: usize,
        ) -> ImagePayloadLookup {
            ImagePayloadLookup::Found(vec![7u8; 64])
        }
    }

    #[test]
    fn base64_encoder_matches_rfc_4648_test_vectors() {
        for (input, expected) in [
            (b"".as_slice(), ""),
            (b"f".as_slice(), "Zg=="),
            (b"fo".as_slice(), "Zm8="),
            (b"foo".as_slice(), "Zm9v"),
            (b"foob".as_slice(), "Zm9vYg=="),
            (b"fooba".as_slice(), "Zm9vYmE="),
            (b"foobar".as_slice(), "Zm9vYmFy"),
            (
                &[0x00, 0xFF, 0xFE, 0xFB],
                "AP/+ +w==".replace(' ', "").as_str(),
            ),
        ] {
            assert_eq!(encode_base64(input), expected, "input={input:?}");
        }
    }

    #[test]
    fn mime_allowlist_accepts_only_canonical_raster_types_and_rejects_injections() {
        assert_eq!(
            validate_image_media_type("image/png"),
            Ok(AllowedImageMime::Png)
        );
        assert_eq!(
            validate_image_media_type(" IMAGE/JPEG ; charset=binary "),
            Ok(AllowedImageMime::Jpeg)
        );
        assert_eq!(
            validate_image_media_type("image/webp"),
            Ok(AllowedImageMime::Webp)
        );
        assert_eq!(
            validate_image_media_type("image/gif"),
            Ok(AllowedImageMime::Gif)
        );

        for disallowed in [
            "",
            "image/svg+xml",
            "image/jpg",
            "image/bmp",
            "text/html",
            "application/octet-stream",
            "image/png\r\nX-Injected: 1",
            "image/png\0",
        ] {
            assert!(
                matches!(
                    validate_image_media_type(disallowed),
                    Err(ImageEncodeError::UnsupportedMediaType { .. })
                ),
                "expected rejection for {disallowed:?}"
            );
        }
    }

    #[test]
    fn encoded_image_block_formats_all_provider_wire_shapes_and_redacts_debug() {
        let block =
            EncodedImageBlock::from_bytes("image/png", b"PNG!", Some(ImageDetail::High)).unwrap();
        assert_eq!(block.media_type(), AllowedImageMime::Png);
        assert_eq!(block.media_type_str(), "image/png");
        assert_eq!(block.base64_data(), "UE5HIQ==");
        assert_eq!(block.raw_byte_len(), 4);
        assert_eq!(block.detail(), Some(ImageDetail::High));
        assert_eq!(block.to_data_uri(), "data:image/png;base64,UE5HIQ==");

        let debug_text = format!("{block:?}");
        assert!(debug_text.contains("raw_byte_len: 4"));
        assert!(!debug_text.contains("UE5HIQ=="));

        assert_eq!(
            block.to_openai_chat_image_url_block(),
            json!({
                "type": "image_url",
                "image_url": {
                    "url": "data:image/png;base64,UE5HIQ==",
                    "detail": "high",
                }
            })
        );
        assert_eq!(
            block.to_openai_responses_input_image_block(),
            json!({
                "type": "input_image",
                "image_url": "data:image/png;base64,UE5HIQ==",
                "detail": "high",
            })
        );
        assert_eq!(
            block.to_anthropic_image_block(),
            json!({
                "type": "image",
                "source": {
                    "type": "base64",
                    "media_type": "image/png",
                    "data": "UE5HIQ==",
                }
            })
        );
        assert_eq!(
            block.to_google_inline_data_block(),
            json!({
                "inlineData": {
                    "mimeType": "image/png",
                    "data": "UE5HIQ==",
                }
            })
        );
        assert_eq!(
            block.to_bedrock_image_block(),
            json!({
                "image": {
                    "format": "png",
                    "source": {
                        "bytes": "UE5HIQ==",
                    }
                }
            })
        );
    }

    #[test]
    fn size_cap_and_empty_payload_fail_closed() {
        assert!(matches!(
            EncodedImageBlock::from_bytes("image/png", b"", None),
            Err(ImageEncodeError::EmptyPayload { blob_ref: None })
        ));
        assert!(matches!(
            EncodedImageBlock::from_bytes_with_limit("image/webp", &[7u8; 9], 8, None),
            Err(ImageEncodeError::PayloadTooLarge {
                byte_len: 9,
                max_bytes: 8,
            })
        ));
        // Exact boundary succeeds.
        assert!(EncodedImageBlock::from_bytes_with_limit("image/webp", &[7u8; 8], 8, None).is_ok());
        assert_eq!(
            encode_image_data_uri("image/gif", b"GIF").unwrap(),
            "data:image/gif;base64,R0lG"
        );
        // Callers cannot raise the byte cap above MAX_INLINE_IMAGE_BYTES.
        let oversized = vec![0u8; MAX_INLINE_IMAGE_BYTES + 1];
        assert!(matches!(
            EncodedImageBlock::from_bytes_with_limit("image/png", &oversized, usize::MAX, None),
            Err(ImageEncodeError::PayloadTooLarge {
                byte_len,
                max_bytes: MAX_INLINE_IMAGE_BYTES,
            }) if byte_len == MAX_INLINE_IMAGE_BYTES + 1
        ));

        // Optional detail is omitted when unset.
        let no_detail = EncodedImageBlock::from_bytes("image/png", b"PNG!", None).unwrap();
        assert!(
            no_detail
                .to_openai_chat_image_url_block()
                .get("image_url")
                .and_then(|obj| obj.get("detail"))
                .is_none()
        );
        assert!(
            no_detail
                .to_openai_responses_input_image_block()
                .get("detail")
                .is_none()
        );
    }

    #[test]
    fn resolver_validates_mime_before_lookup_and_verifies_sha256_digests() {
        let counter = CountingResolver {
            calls: AtomicUsize::new(0),
            last_limit: AtomicUsize::new(0),
        };
        let bad_ref = BlobRef::new("blob:svg").unwrap();
        assert!(matches!(
            resolve_and_encode_image_ref(&bad_ref, "image/svg+xml", &counter, None),
            Err(ImageEncodeError::UnsupportedMediaType { .. })
        ));
        assert_eq!(counter.calls.load(Ordering::Relaxed), 0);

        // Effective limit passed to resolver is clamped to MAX_INLINE_IMAGE_BYTES.
        let ok_ref = BlobRef::from_sha256_digest(&ContentDigest::sha256_of(&[1, 2, 3]));
        resolve_and_encode_image_ref_with_limit(&ok_ref, "image/png", &counter, usize::MAX, None)
            .unwrap();
        assert_eq!(
            counter.last_limit.load(Ordering::Relaxed),
            MAX_INLINE_IMAGE_BYTES
        );
        resolve_and_encode_image_ref_with_limit(&ok_ref, "image/png", &counter, 16, None).unwrap();
        assert_eq!(counter.last_limit.load(Ordering::Relaxed), 16);

        // Non-SHA-256 blob references fail closed (CS-34).
        for unverified in ["blob:ok", "blob:sha512:00", "blob:mode:plan"] {
            let unverified_ref = BlobRef::new(unverified).unwrap();
            assert_eq!(
                resolve_and_encode_image_ref(&unverified_ref, "image/png", &counter, None),
                Err(ImageEncodeError::NotContentAddressed {
                    blob_ref: unverified_ref,
                })
            );
        }

        let payload = b"jpeg-bytes".to_vec();
        let digest = ContentDigest::sha256_of(&payload);
        let blob_ref = BlobRef::from_sha256_digest(&digest);
        let mut resolver = InMemoryImagePayloadResolver::new();
        assert!(resolver.is_empty());
        resolver.insert(blob_ref.clone(), payload);
        assert_eq!(resolver.len(), 1);
        assert!(resolver.contains(&blob_ref));

        let encoded = resolve_and_encode_image_ref(
            &blob_ref,
            "image/jpeg",
            &resolver,
            Some(ImageDetail::Low),
        )
        .unwrap();
        assert_eq!(encoded.media_type(), AllowedImageMime::Jpeg);
        assert_eq!(encoded.detail(), Some(ImageDetail::Low));

        // Oversized payload is rejected directly by the resolver under effective_limit.
        let lookup = resolver.resolve_image_bytes(&blob_ref, "image/jpeg", 10);
        let lookup_debug = format!("{lookup:?}");
        assert!(lookup_debug.contains("byte_len: 10"));
        assert!(!lookup_debug.contains("106, 112"));
        assert_eq!(
            resolve_and_encode_image_ref_with_limit(&blob_ref, "image/jpeg", &resolver, 4, None),
            Err(ImageEncodeError::PayloadTooLarge {
                byte_len: 10,
                max_bytes: 4,
            })
        );

        // Even if a custom resolver ignores max_bytes, defense-in-depth rejects oversized bytes.
        assert_eq!(
            resolve_and_encode_image_ref_with_limit(
                &ok_ref,
                "image/png",
                &IgnoringLimitResolver,
                16,
                None
            ),
            Err(ImageEncodeError::PayloadTooLarge {
                byte_len: 64,
                max_bytes: 16,
            })
        );

        // Tampered payload fails SHA-256 verification fail-closed.
        resolver.insert(blob_ref.clone(), b"tampered".to_vec());
        assert!(matches!(
            resolve_and_encode_image_ref(&blob_ref, "image/jpeg", &resolver, None),
            Err(ImageEncodeError::DigestMismatch(_))
        ));

        // Missing blob returns MissingPayload.
        let missing_ref = BlobRef::new("blob:missing").unwrap();
        assert_eq!(
            resolve_and_encode_image_ref(&missing_ref, "image/png", &resolver, None),
            Err(ImageEncodeError::MissingPayload {
                blob_ref: missing_ref,
            })
        );
    }
}
