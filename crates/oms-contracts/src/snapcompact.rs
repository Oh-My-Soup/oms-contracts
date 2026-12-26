//! Snapcompact bitmap compaction geometry and frame descriptor DTOs.
//!
//! These additive, WIT-compatible DTOs describe rendered bitmap archive frames and their
//! pixel/character grid geometry without embedding raw OS paths or unbounded image byte
//! buffers. Rendered PNG bytes live in content-addressed blob storage referenced via
//! [`BlobRef`] and verified with [`ContentDigest`] (`CS-34`, `CS-37`).

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::{
    error::ContractError,
    ids::{BlobRef, ContentDigest},
    wit::{
        MAX_SNAPCOMPACT_COLUMNS, MAX_SNAPCOMPACT_FRAME_EDGE_PX, MAX_SNAPCOMPACT_FRAMES_PER_ARCHIVE,
        MAX_SNAPCOMPACT_LINE_REPEAT, MIN_SNAPCOMPACT_FRAME_EDGE_PX,
    },
};

/// Maximum byte length of a frame media-type string (e.g. `"image/png"`).
pub const MAX_SNAPCOMPACT_MEDIA_TYPE_BYTES: usize = 64;

/// Maximum byte length of an optional font label recorded on a rendered frame.
pub const MAX_SNAPCOMPACT_FONT_LABEL_BYTES: usize = 128;

/// Ink rendering palette for a snapcompact bitmap frame.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapcompactInkVariant {
    /// Monochrome black ink on a white background (`bw`).
    #[default]
    Bw,
    /// Sentence-boundary hue cycling (`sent`).
    Sent,
}

/// Optional vision detail hint forwarded when attaching a snapcompact frame image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapcompactImageDetail {
    /// Provider default vision resolution.
    Auto,
    /// Low-resolution preview tier.
    Low,
    /// High-resolution vision tier.
    High,
    /// Native original-pixel ingestion tier without downscaling.
    Original,
}

/// Pixel and character-grid geometry of a snapcompact bitmap frame layout.
///
/// Enforces fail-closed bounds on construction and deserialization:
/// - `frame_edge_px` in `[MIN_SNAPCOMPACT_FRAME_EDGE_PX, MAX_SNAPCOMPACT_FRAME_EDGE_PX]` (`64..=2576`)
/// - `cell_width_px` and `cell_height_px` non-zero and fitting within `frame_edge_px`
/// - `columns` in `1..=MAX_SNAPCOMPACT_COLUMNS` (`1..=2`)
/// - `line_repeat` in `1..=MAX_SNAPCOMPACT_LINE_REPEAT` (`1..=4`)
/// - `cols`, `rows`, and `capacity_chars` strictly positive and consistent with checked
///   grid arithmetic
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct SnapcompactGeometryDto {
    /// Target cell advance in pixels.
    pub cell_width_px: u16,
    /// Target cell row pitch in pixels.
    pub cell_height_px: u16,
    /// Configured square frame edge ceiling in pixels.
    pub frame_edge_px: u32,
    /// Characters per text row (per column when `columns == 2`).
    pub cols: u32,
    /// Maximum unique text rows fitting in one full-height frame.
    pub rows: u32,
    /// Nominal character capacity of one full-height frame (`cols * rows * columns`).
    pub capacity_chars: u32,
    /// Ink palette used for glyph rendering.
    #[serde(default)]
    pub ink_variant: SnapcompactInkVariant,
    /// Number of horizontal text columns (`1` for row-major grid, `2` for two-column layout).
    #[serde(default = "default_one_u8")]
    pub columns: u8,
    /// Number of printed copies per logical text line (`1` = no repetition).
    #[serde(default = "default_one_u8")]
    pub line_repeat: u8,
    /// Whether stopwords are rendered in dim ink.
    #[serde(default)]
    pub stopword_dim: bool,
    /// Whether wide glyphs occupy two narrow cells (`true`) or one cell (`false` for CJK grids).
    #[serde(default = "default_true")]
    pub wide_cells: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSnapcompactGeometryDto {
    cell_width_px: u16,
    cell_height_px: u16,
    frame_edge_px: u32,
    cols: u32,
    rows: u32,
    capacity_chars: u32,
    #[serde(default)]
    ink_variant: SnapcompactInkVariant,
    #[serde(default = "default_one_u8")]
    columns: u8,
    #[serde(default = "default_one_u8")]
    line_repeat: u8,
    #[serde(default)]
    stopword_dim: bool,
    #[serde(default = "default_true")]
    wide_cells: bool,
}

/// Parameters for constructing a [`SnapcompactGeometryDto`] from cell dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SnapcompactLayoutParams {
    /// Target cell advance in pixels.
    pub cell_width_px: u16,
    /// Target cell row pitch in pixels.
    pub cell_height_px: u16,
    /// Configured square frame edge ceiling in pixels (`64..=2576`).
    pub frame_edge_px: u32,
    /// Ink palette used for glyph rendering.
    pub ink_variant: SnapcompactInkVariant,
    /// Number of horizontal text columns (`1..=2`).
    pub columns: u8,
    /// Number of printed copies per logical text line (`1..=4`).
    pub line_repeat: u8,
    /// Whether stopwords are rendered in dim ink.
    pub stopword_dim: bool,
    /// Whether wide glyphs occupy two narrow cells (`true`) or one cell (`false`).
    pub wide_cells: bool,
}

impl SnapcompactLayoutParams {
    /// Default single-column, non-repeating, black-ink layout parameters for a cell grid.
    pub const fn new(cell_width_px: u16, cell_height_px: u16, frame_edge_px: u32) -> Self {
        Self {
            cell_width_px,
            cell_height_px,
            frame_edge_px,
            ink_variant: SnapcompactInkVariant::Bw,
            columns: 1,
            line_repeat: 1,
            stopword_dim: false,
            wide_cells: true,
        }
    }
}

impl SnapcompactGeometryDto {
    /// Derive and validate a [`SnapcompactGeometryDto`] from [`SnapcompactLayoutParams`]
    /// using checked integer arithmetic.
    pub fn from_layout(params: SnapcompactLayoutParams) -> Result<Self, ContractError> {
        validate_frame_edge("snapcompact.geometry.frame_edge_px", params.frame_edge_px)?;
        if params.cell_width_px == 0 || params.cell_height_px == 0 {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.geometry.cell",
                reason: "cell dimensions must be strictly positive".to_owned(),
            });
        }
        if params.columns == 0 || params.columns > MAX_SNAPCOMPACT_COLUMNS {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.geometry.columns",
                reason: format!(
                    "columns must be in 1..={MAX_SNAPCOMPACT_COLUMNS}, got {}",
                    params.columns
                ),
            });
        }
        if params.line_repeat == 0 || params.line_repeat > MAX_SNAPCOMPACT_LINE_REPEAT {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.geometry.line_repeat",
                reason: format!(
                    "line_repeat must be in 1..={MAX_SNAPCOMPACT_LINE_REPEAT}, got {}",
                    params.line_repeat
                ),
            });
        }

        let horizontal_stride = u32::from(params.cell_width_px)
            .checked_mul(u32::from(params.columns))
            .ok_or(ContractError::InvalidParameter {
                field: "snapcompact.geometry.cols",
                reason: "cell width * columns overflowed".to_owned(),
            })?;
        let vertical_stride = u32::from(params.cell_height_px)
            .checked_mul(u32::from(params.line_repeat))
            .ok_or(ContractError::InvalidParameter {
                field: "snapcompact.geometry.rows",
                reason: "cell height * line_repeat overflowed".to_owned(),
            })?;

        let cols = params
            .frame_edge_px
            .checked_div(horizontal_stride)
            .unwrap_or(0);
        let rows = params
            .frame_edge_px
            .checked_div(vertical_stride)
            .unwrap_or(0);
        let capacity_chars = cols
            .checked_mul(rows)
            .and_then(|cells| cells.checked_mul(u32::from(params.columns)))
            .ok_or(ContractError::InvalidParameter {
                field: "snapcompact.geometry.capacity_chars",
                reason: "grid capacity overflowed u32".to_owned(),
            })?;

        let geometry = Self {
            cell_width_px: params.cell_width_px,
            cell_height_px: params.cell_height_px,
            frame_edge_px: params.frame_edge_px,
            cols,
            rows,
            capacity_chars,
            ink_variant: params.ink_variant,
            columns: params.columns,
            line_repeat: params.line_repeat,
            stopword_dim: params.stopword_dim,
            wide_cells: params.wide_cells,
        };
        geometry.validate()?;
        Ok(geometry)
    }

    /// Re-validate all pixel, stride, and grid-capacity invariants fail-closed.
    pub fn validate(&self) -> Result<(), ContractError> {
        validate_frame_edge("snapcompact.geometry.frame_edge_px", self.frame_edge_px)?;
        if self.cell_width_px == 0 || self.cell_height_px == 0 {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.geometry.cell",
                reason: "cell_width_px and cell_height_px must be strictly positive".to_owned(),
            });
        }
        if self.columns == 0 || self.columns > MAX_SNAPCOMPACT_COLUMNS {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.geometry.columns",
                reason: format!(
                    "columns must be in 1..={MAX_SNAPCOMPACT_COLUMNS}, got {}",
                    self.columns
                ),
            });
        }
        if self.line_repeat == 0 || self.line_repeat > MAX_SNAPCOMPACT_LINE_REPEAT {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.geometry.line_repeat",
                reason: format!(
                    "line_repeat must be in 1..={MAX_SNAPCOMPACT_LINE_REPEAT}, got {}",
                    self.line_repeat
                ),
            });
        }
        if self.cols == 0 {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.geometry.cols",
                reason: "cols must be strictly positive".to_owned(),
            });
        }
        if self.rows == 0 {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.geometry.rows",
                reason: "rows must be strictly positive".to_owned(),
            });
        }

        let used_width = self
            .cols
            .checked_mul(u32::from(self.cell_width_px))
            .and_then(|width| width.checked_mul(u32::from(self.columns)))
            .ok_or(ContractError::InvalidParameter {
                field: "snapcompact.geometry.cols",
                reason: "horizontal pixel span overflowed".to_owned(),
            })?;
        if used_width > self.frame_edge_px {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.geometry.cols",
                reason: format!(
                    "horizontal grid span {used_width}px exceeds frame_edge_px ({}px)",
                    self.frame_edge_px
                ),
            });
        }

        let used_height = self
            .rows
            .checked_mul(u32::from(self.cell_height_px))
            .and_then(|height| height.checked_mul(u32::from(self.line_repeat)))
            .ok_or(ContractError::InvalidParameter {
                field: "snapcompact.geometry.rows",
                reason: "vertical pixel span overflowed".to_owned(),
            })?;
        if used_height > self.frame_edge_px {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.geometry.rows",
                reason: format!(
                    "vertical grid span {used_height}px exceeds frame_edge_px ({}px)",
                    self.frame_edge_px
                ),
            });
        }

        let max_capacity = self
            .cols
            .checked_mul(self.rows)
            .and_then(|cells| cells.checked_mul(u32::from(self.columns)))
            .ok_or(ContractError::InvalidParameter {
                field: "snapcompact.geometry.capacity_chars",
                reason: "capacity calculation overflowed".to_owned(),
            })?;
        if self.capacity_chars == 0 || self.capacity_chars > max_capacity {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.geometry.capacity_chars",
                reason: format!(
                    "capacity_chars ({}) must be in 1..={max_capacity}",
                    self.capacity_chars
                ),
            });
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for SnapcompactGeometryDto {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawSnapcompactGeometryDto::deserialize(deserializer)?;
        let geometry = Self {
            cell_width_px: raw.cell_width_px,
            cell_height_px: raw.cell_height_px,
            frame_edge_px: raw.frame_edge_px,
            cols: raw.cols,
            rows: raw.rows,
            capacity_chars: raw.capacity_chars,
            ink_variant: raw.ink_variant,
            columns: raw.columns,
            line_repeat: raw.line_repeat,
            stopword_dim: raw.stopword_dim,
            wide_cells: raw.wide_cells,
        };
        geometry.validate().map_err(de::Error::custom)?;
        Ok(geometry)
    }
}

/// Content-addressed descriptor for one rendered snapcompact archive frame.
///
/// References the rendered bitmap image via an opaque [`BlobRef`] and SHA-256
/// [`ContentDigest`] rather than embedding raw image bytes or filesystem paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapcompactFrameDescriptor {
    /// Zero-based sequential index of this frame within its archive (`< MAX_SNAPCOMPACT_FRAMES_PER_ARCHIVE`).
    pub frame_index: u32,
    /// Opaque blob reference pointing to the immutable rendered image bytes.
    pub blob_ref: BlobRef,
    /// SHA-256 digest of the rendered image bytes for integrity verification (`CS-34`).
    pub content_digest: ContentDigest,
    /// Image MIME type (e.g. `"image/png"`).
    pub media_type: String,
    /// Rendered image width in pixels (`64..=geometry.frame_edge_px`).
    pub width_px: u32,
    /// Rendered image height in pixels (`64..=geometry.frame_edge_px`; hugs printed rows down to 64px).
    pub height_px: u32,
    /// Number of text characters printed onto this frame (`<= geometry.capacity_chars`).
    pub printed_chars: u32,
    /// Number of unique text rows rendered onto this frame (`1..=geometry.rows`).
    pub rendered_rows: u32,
    /// Estimated billed vision tokens for this frame.
    pub estimated_tokens: u32,
    /// Grid and pixel geometry used to rasterize this frame.
    pub geometry: SnapcompactGeometryDto,
    /// Optional provider vision detail hint forwarded alongside the frame.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_detail: Option<SnapcompactImageDetail>,
    /// Optional font identifier label recorded when the frame was rendered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub font_label: Option<String>,
    /// Whether `estimated_tokens` derives from a verified provider billing rule.
    #[serde(default)]
    pub tokens_verified: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSnapcompactFrameDescriptor {
    frame_index: u32,
    blob_ref: BlobRef,
    content_digest: ContentDigest,
    media_type: String,
    width_px: u32,
    height_px: u32,
    printed_chars: u32,
    rendered_rows: u32,
    estimated_tokens: u32,
    geometry: SnapcompactGeometryDto,
    #[serde(default)]
    image_detail: Option<SnapcompactImageDetail>,
    #[serde(default)]
    font_label: Option<String>,
    #[serde(default)]
    tokens_verified: bool,
}

/// Input fields required to build a validated [`SnapcompactFrameDescriptor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapcompactFrameParams {
    /// Zero-based sequential index of this frame within its archive.
    pub frame_index: u32,
    /// Opaque blob reference pointing to the immutable rendered image bytes.
    pub blob_ref: BlobRef,
    /// SHA-256 digest of the rendered image bytes.
    pub content_digest: ContentDigest,
    /// Image MIME type (e.g. `"image/png"`).
    pub media_type: String,
    /// Rendered image width in pixels.
    pub width_px: u32,
    /// Rendered image height in pixels.
    pub height_px: u32,
    /// Number of text characters printed onto this frame.
    pub printed_chars: u32,
    /// Number of unique text rows rendered onto this frame.
    pub rendered_rows: u32,
    /// Estimated billed vision tokens for this frame.
    pub estimated_tokens: u32,
    /// Grid and pixel geometry used to rasterize this frame.
    pub geometry: SnapcompactGeometryDto,
}

impl SnapcompactFrameDescriptor {
    /// Construct and validate a [`SnapcompactFrameDescriptor`].
    pub fn new(params: SnapcompactFrameParams) -> Result<Self, ContractError> {
        let descriptor = Self {
            frame_index: params.frame_index,
            blob_ref: params.blob_ref,
            content_digest: params.content_digest,
            media_type: params.media_type,
            width_px: params.width_px,
            height_px: params.height_px,
            printed_chars: params.printed_chars,
            rendered_rows: params.rendered_rows,
            estimated_tokens: params.estimated_tokens,
            geometry: params.geometry,
            image_detail: None,
            font_label: None,
            tokens_verified: false,
        };
        descriptor.validate()?;
        Ok(descriptor)
    }

    /// Attach an optional provider vision detail hint.
    pub const fn with_image_detail(mut self, detail: SnapcompactImageDetail) -> Self {
        self.image_detail = Some(detail);
        self
    }

    /// Attach a validated font label.
    pub fn with_font_label(mut self, label: impl Into<String>) -> Result<Self, ContractError> {
        let text = label.into();
        validate_font_label(&text)?;
        self.font_label = Some(text);
        Ok(self)
    }

    /// Mark whether `estimated_tokens` comes from a verified billing rule.
    pub const fn with_tokens_verified(mut self, verified: bool) -> Self {
        self.tokens_verified = verified;
        self
    }

    /// Re-validate all frame geometry, dimension, digest-binding, and text bounds fail-closed.
    pub fn validate(&self) -> Result<(), ContractError> {
        self.geometry.validate()?;
        let frame_index_usize = usize::try_from(self.frame_index).unwrap_or(usize::MAX);
        if frame_index_usize >= MAX_SNAPCOMPACT_FRAMES_PER_ARCHIVE {
            return Err(ContractError::SchemaLimitExceeded {
                field: "snapcompact.frame.frame_index",
                max: MAX_SNAPCOMPACT_FRAMES_PER_ARCHIVE.saturating_sub(1),
                actual: frame_index_usize,
            });
        }
        if let Some(embedded_digest) = self.blob_ref.sha256_digest()? {
            if embedded_digest != self.content_digest {
                return Err(ContractError::InvalidParameter {
                    field: "snapcompact.frame.blob_ref",
                    reason: "blob_ref embedded SHA-256 digest does not match content_digest"
                        .to_owned(),
                });
            }
        }
        validate_image_media_type(&self.media_type)?;
        validate_frame_edge("snapcompact.frame.width_px", self.width_px)?;
        validate_frame_edge("snapcompact.frame.height_px", self.height_px)?;
        if self.width_px > self.geometry.frame_edge_px {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.frame.width_px",
                reason: format!(
                    "width_px ({}) exceeds geometry.frame_edge_px ({})",
                    self.width_px, self.geometry.frame_edge_px
                ),
            });
        }
        if self.height_px > self.geometry.frame_edge_px {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.frame.height_px",
                reason: format!(
                    "height_px ({}) exceeds geometry.frame_edge_px ({})",
                    self.height_px, self.geometry.frame_edge_px
                ),
            });
        }
        if self.rendered_rows == 0 || self.rendered_rows > self.geometry.rows {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.frame.rendered_rows",
                reason: format!(
                    "rendered_rows ({}) must be in 1..={}",
                    self.rendered_rows, self.geometry.rows
                ),
            });
        }
        if self.printed_chars > self.geometry.capacity_chars {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.frame.printed_chars",
                reason: format!(
                    "printed_chars ({}) exceeds geometry.capacity_chars ({})",
                    self.printed_chars, self.geometry.capacity_chars
                ),
            });
        }
        if self.estimated_tokens == 0 {
            return Err(ContractError::InvalidParameter {
                field: "snapcompact.frame.estimated_tokens",
                reason: "estimated_tokens must be strictly positive".to_owned(),
            });
        }
        if let Some(label) = &self.font_label {
            validate_font_label(label)?;
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for SnapcompactFrameDescriptor {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawSnapcompactFrameDescriptor::deserialize(deserializer)?;
        let descriptor = Self {
            frame_index: raw.frame_index,
            blob_ref: raw.blob_ref,
            content_digest: raw.content_digest,
            media_type: raw.media_type,
            width_px: raw.width_px,
            height_px: raw.height_px,
            printed_chars: raw.printed_chars,
            rendered_rows: raw.rendered_rows,
            estimated_tokens: raw.estimated_tokens,
            geometry: raw.geometry,
            image_detail: raw.image_detail,
            font_label: raw.font_label,
            tokens_verified: raw.tokens_verified,
        };
        descriptor.validate().map_err(de::Error::custom)?;
        Ok(descriptor)
    }
}

const fn default_one_u8() -> u8 {
    1
}

const fn default_true() -> bool {
    true
}

fn validate_frame_edge(field: &'static str, edge_px: u32) -> Result<(), ContractError> {
    if !(MIN_SNAPCOMPACT_FRAME_EDGE_PX..=MAX_SNAPCOMPACT_FRAME_EDGE_PX).contains(&edge_px) {
        return Err(ContractError::InvalidParameter {
            field,
            reason: format!(
                "frame edge {edge_px}px must be in {MIN_SNAPCOMPACT_FRAME_EDGE_PX}..={MAX_SNAPCOMPACT_FRAME_EDGE_PX}"
            ),
        });
    }
    Ok(())
}

fn validate_image_media_type(media_type: &str) -> Result<(), ContractError> {
    if media_type.len() > MAX_SNAPCOMPACT_MEDIA_TYPE_BYTES {
        return Err(ContractError::SchemaLimitExceeded {
            field: "snapcompact.frame.media_type",
            max: MAX_SNAPCOMPACT_MEDIA_TYPE_BYTES,
            actual: media_type.len(),
        });
    }
    if !media_type.starts_with("image/") || media_type.len() <= "image/".len() {
        return Err(ContractError::InvalidParameter {
            field: "snapcompact.frame.media_type",
            reason: format!("expected an `image/*` MIME type, got `{media_type}`"),
        });
    }
    if media_type.bytes().any(|byte| byte <= 0x20 || byte >= 0x7F) {
        return Err(ContractError::InvalidParameter {
            field: "snapcompact.frame.media_type",
            reason: "media_type must contain only visible ASCII characters".to_owned(),
        });
    }
    Ok(())
}

fn validate_font_label(label: &str) -> Result<(), ContractError> {
    if label.trim().is_empty() {
        return Err(ContractError::InvalidParameter {
            field: "snapcompact.frame.font_label",
            reason: "font_label must not be empty or whitespace-only".to_owned(),
        });
    }
    if label.len() > MAX_SNAPCOMPACT_FONT_LABEL_BYTES {
        return Err(ContractError::SchemaLimitExceeded {
            field: "snapcompact.frame.font_label",
            max: MAX_SNAPCOMPACT_FONT_LABEL_BYTES,
            actual: label.len(),
        });
    }
    if label.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(ContractError::InvalidParameter {
            field: "snapcompact.frame.font_label",
            reason: "font_label must not contain NUL or ASCII control characters".to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapcompact_geometry_and_frame_descriptor_roundtrip_json() {
        let geometry =
            SnapcompactGeometryDto::from_layout(SnapcompactLayoutParams::new(8, 22, 1_568))
                .unwrap();
        assert_eq!(geometry.cols, 196);
        assert_eq!(geometry.rows, 71);
        assert_eq!(geometry.capacity_chars, 196 * 71);

        let digest = ContentDigest::sha256_of(b"fake-png-frame-bytes");
        let blob_ref = BlobRef::from_sha256_digest(&digest);
        let descriptor = SnapcompactFrameDescriptor::new(SnapcompactFrameParams {
            frame_index: 0,
            blob_ref,
            content_digest: digest,
            media_type: "image/png".to_owned(),
            width_px: 1_568,
            height_px: 1_562,
            printed_chars: 10_420,
            rendered_rows: 71,
            estimated_tokens: 2_882,
            geometry,
        })
        .unwrap()
        .with_image_detail(SnapcompactImageDetail::Original)
        .with_font_label("DejaVu Sans Mono")
        .unwrap()
        .with_tokens_verified(true);

        let encoded = serde_json::to_string(&descriptor).unwrap();
        let decoded: SnapcompactFrameDescriptor = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, descriptor);
    }

    #[test]
    fn snapcompact_dtos_reject_out_of_bounds_dimensions_and_mismatched_digests() {
        assert!(
            SnapcompactGeometryDto::from_layout(SnapcompactLayoutParams::new(8, 16, 32)).is_err()
        );
        assert!(
            SnapcompactGeometryDto::from_layout(SnapcompactLayoutParams::new(8, 16, 4_096))
                .is_err()
        );
        let mut invalid_columns = SnapcompactLayoutParams::new(8, 16, 1_568);
        invalid_columns.columns = 3;
        assert!(SnapcompactGeometryDto::from_layout(invalid_columns).is_err());

        let geometry =
            SnapcompactGeometryDto::from_layout(SnapcompactLayoutParams::new(11, 16, 1_932))
                .unwrap();

        let digest_a = ContentDigest::sha256_of(b"frame-a");
        let digest_b = ContentDigest::sha256_of(b"frame-b");
        let mismatched_ref = BlobRef::from_sha256_digest(&digest_a);
        assert!(
            SnapcompactFrameDescriptor::new(SnapcompactFrameParams {
                frame_index: 0,
                blob_ref: mismatched_ref,
                content_digest: digest_b.clone(),
                media_type: "image/png".to_owned(),
                width_px: 1_932,
                height_px: 1_920,
                printed_chars: 1_000,
                rendered_rows: 10,
                estimated_tokens: 4_761,
                geometry,
            })
            .is_err()
        );

        let matching_ref = BlobRef::from_sha256_digest(&digest_b);
        assert!(
            SnapcompactFrameDescriptor::new(SnapcompactFrameParams {
                frame_index: u32::try_from(MAX_SNAPCOMPACT_FRAMES_PER_ARCHIVE).unwrap(),
                blob_ref: matching_ref.clone(),
                content_digest: digest_b.clone(),
                media_type: "image/png".to_owned(),
                width_px: 1_932,
                height_px: 1_920,
                printed_chars: 1_000,
                rendered_rows: 10,
                estimated_tokens: 4_761,
                geometry,
            })
            .is_err()
        );

        assert!(
            SnapcompactFrameDescriptor::new(SnapcompactFrameParams {
                frame_index: 0,
                blob_ref: matching_ref.clone(),
                content_digest: digest_b.clone(),
                media_type: "text/plain".to_owned(),
                width_px: 1_932,
                height_px: 1_920,
                printed_chars: 1_000,
                rendered_rows: 10,
                estimated_tokens: 4_761,
                geometry,
            })
            .is_err()
        );

        assert!(
            SnapcompactFrameDescriptor::new(SnapcompactFrameParams {
                frame_index: 0,
                blob_ref: matching_ref,
                content_digest: digest_b,
                media_type: "image/png".to_owned(),
                width_px: 1_932,
                height_px: 1_920,
                printed_chars: geometry.capacity_chars + 1,
                rendered_rows: 10,
                estimated_tokens: 4_761,
                geometry,
            })
            .is_err()
        );
    }
}
