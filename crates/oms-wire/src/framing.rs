//! Length-prefixed Protobuf wire framing (`uint32_be frame_length` + Protobuf bytes).
//!
//! Enforces `frame_length <= max_frame_bytes` **BEFORE allocating** any payload buffer,
//! and validates all security-sensitive enums fail-closed upon decoding.

use prost::Message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    decode_limits::check_repeated_fields,
    error::WireError,
    proto::{self, Envelope},
    validation::validate_envelope,
};

/// Compute the deterministic byte charge for a `Data` frame used by byte-based
/// `WindowUpdate` flow control.
///
/// Minimum charge is `1` byte so empty `Data` frames cannot flood infinitely
/// without consuming flow-control credits. A stream can demand a higher minimum with
/// `Open::min_data_charge_bytes`.
pub fn data_charge_bytes(data: &proto::Data) -> usize {
    data.encoded_len().max(1)
}

/// Read a single length-prefixed Protobuf [`Envelope`] from `reader`.
///
/// - Returns `Ok(None)` on clean EOF at a frame boundary (0 bytes read).
/// - Checks `frame_length <= max_frame_bytes` **BEFORE allocating** the payload buffer.
/// - Checks the length of repeated fields before decoding them.
/// - Fails closed via [`validate_envelope`] if any security-sensitive enum is `UNSPECIFIED` or unknown.
pub async fn read_frame<R>(
    reader: &mut R,
    max_frame_bytes: u32,
) -> Result<Option<(Envelope, usize)>, WireError>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    let first = match reader.read(&mut len_buf[..1]).await {
        Ok(0) => return Ok(None), // Clean EOF at frame boundary.
        Ok(n) => n,
        Err(error) => return Err(WireError::Io(error.to_string())),
    };
    debug_assert_eq!(first, 1);

    if let Err(error) = reader.read_exact(&mut len_buf[1..]).await {
        return if error.kind() == std::io::ErrorKind::UnexpectedEof {
            Err(WireError::UnexpectedEof)
        } else {
            Err(WireError::Io(error.to_string()))
        };
    }

    let frame_len = u32::from_be_bytes(len_buf);
    if frame_len == 0 {
        return Err(WireError::EmptyFrame);
    }

    // CRITICAL SECURITY INVARIANT: Reject oversized frames BEFORE allocating any heap buffer!
    if frame_len > max_frame_bytes {
        return Err(WireError::FrameTooLarge {
            frame_bytes: frame_len,
            max_frame_bytes,
        });
    }

    let mut payload = vec![0u8; frame_len as usize];
    if let Err(error) = reader.read_exact(&mut payload).await {
        return if error.kind() == std::io::ErrorKind::UnexpectedEof {
            Err(WireError::UnexpectedEof)
        } else {
            Err(WireError::Io(error.to_string()))
        };
    }

    // Repeated messages can be many times larger in memory than in the frame.
    check_repeated_fields(&payload)?;
    let envelope = Envelope::decode(payload.as_slice())
        .map_err(|error| WireError::Decode(error.to_string()))?;

    // Fail closed on unknown or UNSPECIFIED security-sensitive enums.
    validate_envelope(&envelope)?;

    Ok(Some((envelope, frame_len as usize)))
}

/// Write a single validated length-prefixed Protobuf [`Envelope`] to `writer`.
///
/// Rejects frames whose encoded size exceeds `max_frame_bytes` before allocating
/// the output buffer.
pub async fn write_frame<W>(
    writer: &mut W,
    envelope: &Envelope,
    max_frame_bytes: u32,
) -> Result<usize, WireError>
where
    W: AsyncWrite + Unpin,
{
    validate_envelope(envelope)?;

    let encoded_len = envelope.encoded_len();
    if encoded_len == 0 {
        return Err(WireError::EmptyFrame);
    }
    let frame_len = u32::try_from(encoded_len).map_err(|_| WireError::FrameTooLarge {
        frame_bytes: u32::MAX,
        max_frame_bytes,
    })?;
    if frame_len > max_frame_bytes {
        return Err(WireError::FrameTooLarge {
            frame_bytes: frame_len,
            max_frame_bytes,
        });
    }

    let mut buf = Vec::with_capacity(4 + encoded_len);
    buf.extend_from_slice(&frame_len.to_be_bytes());
    envelope
        .encode(&mut buf)
        .map_err(|error| WireError::Decode(error.to_string()))?;

    writer
        .write_all(&buf)
        .await
        .map_err(|error| WireError::Io(error.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|error| WireError::Io(error.to_string()))?;

    Ok(encoded_len)
}

/// Encode raw bytes with a 4-byte big-endian length prefix (low-level helper for wire tests).
pub async fn write_raw_framed_bytes<W>(writer: &mut W, payload: &[u8]) -> Result<(), WireError>
where
    W: AsyncWrite + Unpin,
{
    let len = u32::try_from(payload.len()).map_err(|_| WireError::FrameTooLarge {
        frame_bytes: u32::MAX,
        max_frame_bytes: u32::MAX,
    })?;
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|error| WireError::Io(error.to_string()))?;
    writer
        .write_all(payload)
        .await
        .map_err(|error| WireError::Io(error.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|error| WireError::Io(error.to_string()))?;
    Ok(())
}
