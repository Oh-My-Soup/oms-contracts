//! Limits on what a received frame may expand to in memory (RFC-0001 §4.2).
//!
//! `max_frame_bytes` limits the encoded size. Two parts of a frame can grow a lot when they are
//! decoded: repeated messages, where two bytes become a whole struct, and JSON texts, where a
//! few bytes become a tree node. Both are checked before anything is allocated for them.

use oms_contracts::{MAX_DIR_ENTRIES_PER_REPLY, MAX_TOOLS_PER_MODULE};
use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};
use serde::de::DeserializeOwned;

use crate::error::WireError;

/// Deepest nesting of arrays and objects in a JSON payload.
pub const MAX_JSON_DEPTH: usize = 64;

/// Largest estimated memory size of the JSON payloads of one frame.
pub const MAX_DECODED_JSON_BYTES: usize = 32 * 1024 * 1024;

/// A JSON object allocates a whole map node even when it has only one entry.
const JSON_OBJECT_BYTES: usize = 640;

/// An array element or object entry, with the spare room of a growing collection.
const JSON_VALUE_BYTES: usize = 128;

/// Room for slot names that this release does not know yet.
const MAX_SUPPORTED_SLOTS: usize = 64;

/// A repeated field, named by the tags that lead to it from the `Envelope`.
struct RepeatedField {
    name: &'static str,
    path: &'static [u32],
    max: usize,
}

const REPEATED_FIELDS: [RepeatedField; 3] = [
    RepeatedField {
        name: "supported slots",
        path: &[10, 1, 6],
        max: MAX_SUPPORTED_SLOTS,
    },
    RepeatedField {
        name: "tools",
        path: &[14, 10, 1],
        max: MAX_TOOLS_PER_MODULE,
    },
    RepeatedField {
        name: "directory entries",
        path: &[18, 11, 1],
        max: MAX_DIR_ENTRIES_PER_REPLY,
    },
];

/// Check the length of every repeated field in an encoded `Envelope` without decoding it.
pub(crate) fn check_repeated_fields(frame: &[u8]) -> Result<(), WireError> {
    for field in &REPEATED_FIELDS {
        check_count(field.name, count_occurrences(frame, field.path)?, field.max)?;
    }
    Ok(())
}

pub(crate) fn check_count(name: &'static str, count: usize, max: usize) -> Result<(), WireError> {
    if count > max {
        return Err(WireError::ProtocolViolation(format!(
            "frame carries {count} {name}, the limit is {max}"
        )));
    }
    Ok(())
}

/// Count the messages at `path`. A field that occurs more than once is counted each time, because
/// the decoder merges the occurrences.
fn count_occurrences(mut message: &[u8], path: &[u32]) -> Result<usize, WireError> {
    let Some((tag, nested)) = path.split_first() else {
        return Ok(1);
    };
    let decode_error = |error: prost::DecodeError| WireError::Decode(error.to_string());
    let mut count = 0usize;
    while !message.is_empty() {
        let (field, wire_type) = decode_key(&mut message).map_err(decode_error)?;
        if field == *tag && wire_type == WireType::LengthDelimited {
            let len = decode_varint(&mut message).map_err(decode_error)?;
            let (value, rest) = usize::try_from(len)
                .ok()
                .and_then(|len| message.split_at_checked(len))
                .ok_or_else(|| WireError::Decode("field is longer than its message".into()))?;
            count = count.saturating_add(count_occurrences(value, nested)?);
            message = rest;
        } else {
            skip_field(wire_type, field, &mut message, DecodeContext::default())
                .map_err(decode_error)?;
        }
    }
    Ok(count)
}

/// Memory that the JSON payloads of one frame may still use.
pub(crate) struct JsonBudget {
    remaining: usize,
}

impl JsonBudget {
    pub(crate) fn new() -> Self {
        Self {
            remaining: MAX_DECODED_JSON_BYTES,
        }
    }

    /// Decode a JSON payload, or `None` for an empty one.
    pub(crate) fn decode<T: DeserializeOwned>(
        &mut self,
        text: &str,
    ) -> Result<Option<T>, WireError> {
        if text.is_empty() {
            return Ok(None);
        }
        self.remaining = self
            .remaining
            .checked_sub(decoded_json_bytes(text)?)
            .ok_or_else(|| {
                WireError::PayloadConversion(format!(
                    "JSON payload would need more than {MAX_DECODED_JSON_BYTES} bytes of memory"
                ))
            })?;
        serde_json::from_str(text)
            .map(Some)
            .map_err(|error| WireError::PayloadConversion(error.to_string()))
    }
}

/// Estimate the memory that `text` needs as a JSON tree, and check its nesting. Syntax errors
/// are left to the parser.
fn decoded_json_bytes(text: &str) -> Result<usize, WireError> {
    let mut bytes = text.len();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for byte in text.bytes() {
        if in_string {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > MAX_JSON_DEPTH {
                    return Err(WireError::PayloadConversion(format!(
                        "JSON payload is nested deeper than {MAX_JSON_DEPTH} levels"
                    )));
                }
                bytes = bytes.saturating_add(if byte == b'{' {
                    JSON_OBJECT_BYTES
                } else {
                    JSON_VALUE_BYTES
                });
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            b',' => bytes = bytes.saturating_add(JSON_VALUE_BYTES),
            _ => {}
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use prost::Message;

    use super::*;
    use crate::proto::{self, Envelope, envelope::Body, finish};

    fn tool_list_frame(tools: usize) -> Vec<u8> {
        Envelope {
            connection_epoch: 1,
            request_id: 1,
            parent_request_id: 0,
            stream_id: 1,
            sequence: 0,
            body: Some(Body::Finish(proto::Finish {
                payload: Some(finish::Payload::ToolList(proto::ToolListResponse {
                    tools: vec![proto::WireToolDescriptor::default(); tools],
                })),
            })),
        }
        .encode_to_vec()
    }

    #[test]
    fn repeated_fields_are_counted_before_decoding() {
        assert_eq!(
            check_repeated_fields(&tool_list_frame(MAX_TOOLS_PER_MODULE)),
            Ok(())
        );
        assert!(check_repeated_fields(&tool_list_frame(MAX_TOOLS_PER_MODULE + 1)).is_err());

        // Protobuf merges repeated occurrences of the same message, so splitting the list does
        // not get around the limit.
        let mut split = tool_list_frame(MAX_TOOLS_PER_MODULE);
        split.extend(tool_list_frame(1));
        assert!(check_repeated_fields(&split).is_err());
    }

    #[test]
    fn truncated_fields_are_a_decode_error() {
        let mut frame = tool_list_frame(3);
        frame.pop();
        assert!(matches!(
            check_repeated_fields(&frame),
            Err(WireError::Decode(_))
        ));
    }

    #[test]
    fn json_payloads_are_limited_in_depth_and_decoded_size() {
        let nested = |levels: usize| format!("{}{}", "[".repeat(levels), "]".repeat(levels));
        let decode = |text: &str| JsonBudget::new().decode::<serde_json::Value>(text);
        assert!(decode(&nested(MAX_JSON_DEPTH)).is_ok());
        assert!(decode(&nested(MAX_JSON_DEPTH + 1)).is_err());

        // 800 KB of text that would need more than 60 MB as a tree.
        let objects = format!("[{}{{}}]", "{\"a\":0},".repeat(100_000));
        assert!(decode(&objects).is_err());

        // The same characters inside a string cost only their length.
        let text = serde_json::Value::String(objects.repeat(2));
        assert_eq!(decode(&text.to_string()), Ok(Some(text)));
    }

    #[test]
    fn json_payloads_of_one_frame_share_the_budget() {
        let text = format!("[{}0]", "0,".repeat(150_000));
        let mut budget = JsonBudget::new();
        assert!(budget.decode::<Vec<u8>>(&text).is_ok());
        assert!(budget.decode::<Vec<u8>>(&text).is_err());
        assert_eq!(budget.decode::<Vec<u8>>(""), Ok(None));
    }
}
