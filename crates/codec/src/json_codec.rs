//! Pluggable JSON codec hook: decode/encode strategies for the JSON
//! media type, selectable at the application level.

use alloc::string::String;

use crate::error::CodecError;
use crate::json::JsonValue;

/// Strategy for decoding and encoding JSON documents.
///
/// The default implementation delegates to the built-in parser and
/// serializer ([`crate::parse_json`] / [`crate::to_json_string`]).
pub trait JsonCodec: Send + Sync {
    /// Decodes ONE JSON document from `text`.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the text is not a valid document.
    fn decode(&self, text: &str) -> Result<JsonValue, CodecError>;

    /// Encodes `value` as JSON text.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the value cannot be serialized
    /// (for example a non-finite float).
    fn encode(&self, value: &JsonValue) -> Result<String, CodecError>;

    /// Stable codec name for diagnostics.
    fn name(&self) -> &'static str {
        "custom"
    }
}

/// Built-in codec backed by the sovereign JSON parser/serializer.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultJsonCodec;

impl JsonCodec for DefaultJsonCodec {
    fn decode(&self, text: &str) -> Result<JsonValue, CodecError> {
        crate::parse_json(text)
    }

    fn encode(&self, value: &JsonValue) -> Result<String, CodecError> {
        crate::to_json_string(value)
    }

    fn name(&self) -> &'static str {
        "default"
    }
}
