//! Error code and message of a JSON error response, scrubbed for error text.

use serde_json::Value;

use crate::scrub::{scrub_error_label, scrub_error_message, scrub_raw_body_excerpt};

const MAX_JSON_ERROR_BYTES: usize = 256 * 1024;

/// Parse an HTTP error body, or return `None` when it is not JSON or is larger than 256 KiB.
pub fn parse_error_json(body: &[u8]) -> Option<Value> {
    if body.len() > MAX_JSON_ERROR_BYTES {
        return None;
    }
    serde_json::from_slice(body).ok()
}

/// Fields of an error object that carry its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCodeField {
    /// `code`, as text.
    Code,
    /// `code`, as text or an integer.
    CodeOrNumber,
    /// `type`, or `code` when there is no `type`.
    TypeOrCode,
    /// `status`, or `code` as an integer when `status` is not text.
    StatusOrNumber,
}

/// Scrubbing functions for the parts of an error.
///
/// A provider whose credentials the shared patterns cannot recognize supplies its own.
#[derive(Debug, Clone, Copy)]
pub struct ErrorScrub {
    pub label: fn(&str) -> String,
    pub message: fn(&str) -> String,
    pub raw_body: fn(&[u8]) -> String,
}

impl ErrorScrub {
    /// The functions of [`crate::scrub`].
    pub const SHARED: Self = Self {
        label: scrub_error_label,
        message: scrub_error_message,
        raw_body: scrub_raw_body_excerpt,
    };
}

/// How an API reports errors in the `error` value of a JSON response or stream frame.
#[derive(Debug, Clone, Copy)]
pub struct JsonErrorFormat {
    code_field: ErrorCodeField,
    accepts_text: bool,
    metadata_error_type: bool,
    scrub: ErrorScrub,
}

impl JsonErrorFormat {
    /// Format with error objects only, scrubbed with [`ErrorScrub::SHARED`].
    pub const fn new(code_field: ErrorCodeField) -> Self {
        Self {
            code_field,
            accepts_text: false,
            metadata_error_type: false,
            scrub: ErrorScrub::SHARED,
        }
    }

    /// Also accept a plain string as `error`. It becomes the message.
    pub const fn with_text_errors(mut self) -> Self {
        self.accepts_text = true;
        self
    }

    /// Prefer a non-empty `error.metadata.error_type` string (used by typed gateway errors such as
    /// `OpenRouter`'s `context_length_exceeded`) before falling back to [`ErrorCodeField`].
    pub const fn with_metadata_error_type(mut self) -> Self {
        self.metadata_error_type = true;
        self
    }

    /// Replace the scrubbing functions.
    pub const fn with_scrub(mut self, scrub: ErrorScrub) -> Self {
        self.scrub = scrub;
        self
    }

    /// Code and message of an `error` value. The message is `default_message` when the value has
    /// none or only a blank one.
    pub fn read_error(
        &self,
        error: Option<&Value>,
        default_message: &str,
    ) -> (Option<String>, String) {
        let Some(error) = error else {
            return (None, default_message.to_owned());
        };
        if let Some(text) = self.text_error(error) {
            return (None, (self.scrub.message)(text));
        }
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .filter(|text| !text.trim().is_empty())
            .map_or_else(|| default_message.to_owned(), self.scrub.message);
        (self.read_code(error), message)
    }

    /// Code and message of an HTTP error body.
    ///
    /// The message is an excerpt of the body when the JSON has no usable message, and there is no
    /// code when the `message` field is missing.
    pub fn read_http_error(&self, body: &[u8]) -> (Option<String>, String) {
        if let Some(payload) = parse_error_json(body) {
            if let Some(error) = payload.get("error").filter(|error| self.has_message(error)) {
                let (code, message) = self.read_error(Some(error), "");
                if !message.is_empty() {
                    return (code, message);
                }
                return (code, (self.scrub.raw_body)(body));
            }
        }
        (None, (self.scrub.raw_body)(body))
    }

    fn has_message(&self, error: &Value) -> bool {
        self.text_error(error).is_some() || error.get("message").is_some_and(Value::is_string)
    }

    fn text_error<'a>(&self, error: &'a Value) -> Option<&'a str> {
        if self.accepts_text {
            error.as_str()
        } else {
            None
        }
    }

    fn read_code(&self, error: &Value) -> Option<String> {
        if self.metadata_error_type {
            if let Some(meta_type) = error
                .get("metadata")
                .and_then(|meta| meta.get("error_type"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                return Some((self.scrub.label)(meta_type));
            }
        }
        let text = |field: &str| {
            error
                .get(field)
                .and_then(Value::as_str)
                .map(self.scrub.label)
        };
        match self.code_field {
            ErrorCodeField::Code => text("code"),
            ErrorCodeField::CodeOrNumber => text("code").or_else(|| integer_code(error)),
            ErrorCodeField::TypeOrCode => {
                let has_type = error.get("type").is_some();
                text(if has_type { "type" } else { "code" })
            }
            ErrorCodeField::StatusOrNumber => text("status").or_else(|| integer_code(error)),
        }
    }
}

fn integer_code(error: &Value) -> Option<String> {
    error
        .get("code")
        .and_then(Value::as_number)
        .filter(|number| number.is_i64() || number.is_u64())
        .map(ToString::to_string)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn http_error(format: JsonErrorFormat, body: &Value) -> (Option<String>, String) {
        format.read_http_error(body.to_string().as_bytes())
    }

    #[test]
    fn the_code_comes_from_the_fields_of_the_api() {
        use ErrorCodeField::{Code, CodeOrNumber, StatusOrNumber, TypeOrCode};

        for (field, error, code) in [
            (Code, json!({"code": "a"}), Some("a")),
            (Code, json!({"code": 402}), None),
            (CodeOrNumber, json!({"code": 402}), Some("402")),
            (CodeOrNumber, json!({"code": 4.5}), None),
            (TypeOrCode, json!({"type": "t", "code": "a"}), Some("t")),
            (TypeOrCode, json!({"code": "a"}), Some("a")),
            (TypeOrCode, json!({"type": null, "code": "a"}), None),
            (StatusOrNumber, json!({"status": "s", "code": 7}), Some("s")),
            (StatusOrNumber, json!({"code": 7}), Some("7")),
            (StatusOrNumber, json!({"code": "a"}), None),
        ] {
            assert_eq!(
                JsonErrorFormat::new(field).read_error(Some(&error), "default"),
                (code.map(ToOwned::to_owned), "default".to_owned()),
                "{field:?} {error}"
            );
        }
    }

    #[test]
    fn http_errors_without_a_usable_message_show_the_body() {
        let format = JsonErrorFormat::new(ErrorCodeField::Code);

        assert_eq!(
            http_error(format, &json!({"error": {"code": "c", "message": "m"}})),
            (Some("c".to_owned()), "m".to_owned())
        );
        assert_eq!(
            http_error(format, &json!({"error": {"code": "c", "message": ""}})),
            (
                Some("c".to_owned()),
                r#"{"error":{"code":"c","message":""}}"#.to_owned()
            )
        );
        for body in [json!({"error": {"code": "c"}}), json!({"error": "text"})] {
            assert_eq!(http_error(format, &body), (None, body.to_string()));
        }
        assert_eq!(
            http_error(format.with_text_errors(), &json!({"error": "text"})),
            (None, "text".to_owned())
        );
        assert_eq!(
            format.read_http_error(b" <html>bad gateway</html>"),
            (None, "<html>bad gateway</html>".to_owned())
        );
    }

    #[test]
    fn error_text_is_scrubbed() {
        let format = JsonErrorFormat::new(ErrorCodeField::Code);
        assert_eq!(
            http_error(
                format,
                &json!({"error": {"code": "sk-code1", "message": "key sk-message1 is invalid"}})
            ),
            (
                Some("[REDACTED]".to_owned()),
                "key [REDACTED] is invalid".to_owned()
            )
        );
        assert_eq!(
            format.read_http_error(b"key sk-body1 is invalid"),
            (None, "key [REDACTED] is invalid".to_owned())
        );

        let custom = format.with_scrub(ErrorScrub {
            message: |_| "custom".to_owned(),
            ..ErrorScrub::SHARED
        });
        assert_eq!(
            custom.read_error(Some(&json!({"message": "m"})), ""),
            (None, "custom".to_owned())
        );
    }

    #[test]
    fn a_large_body_is_not_parsed() {
        let mut body = json!({"error": {"message": "m"}}).to_string();
        assert!(parse_error_json(body.as_bytes()).is_some());
        body.push_str(&" ".repeat(MAX_JSON_ERROR_BYTES));
        assert!(parse_error_json(body.as_bytes()).is_none());
    }

    #[test]
    fn metadata_error_type_overrides_numeric_code_and_falls_back_when_absent_or_blank() {
        let format = JsonErrorFormat::new(ErrorCodeField::CodeOrNumber)
            .with_metadata_error_type()
            .with_text_errors();

        assert_eq!(
            http_error(
                format,
                &json!({
                    "error": {
                        "code": 400,
                        "message": "Prompt exceeds model context window",
                        "metadata": { "error_type": "context_length_exceeded" }
                    }
                })
            ),
            (
                Some("context_length_exceeded".to_owned()),
                "Prompt exceeds model context window".to_owned(),
            )
        );
        assert_eq!(
            format.read_error(
                Some(&json!({
                    "code": 400,
                    "message": "m",
                    "metadata": { "error_type": "sk-secret123" }
                })),
                "default"
            ),
            (Some("[REDACTED]".to_owned()), "m".to_owned())
        );
        for fallback_error in [
            json!({"code": 429, "message": "rate limited", "metadata": {"error_type": "   "}}),
            json!({"code": 402, "message": "quota", "metadata": {}}),
            json!({"code": 503, "message": "unavailable"}),
        ] {
            let expected_code = fallback_error["code"].to_string();
            let expected_msg = fallback_error["message"].as_str().unwrap().to_owned();
            assert_eq!(
                format.read_error(Some(&fallback_error), "default"),
                (Some(expected_code), expected_msg)
            );
        }
    }
}
