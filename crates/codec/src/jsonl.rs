//! Progressive `application/jsonl` batch framing (`#![no_std]` + `alloc`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::CodecError;
use crate::json::{JsonValue, parse_json, to_json_string};

/// Finite bounds enforced by [`JsonlBatchDecoder`] on progressive JSONL batches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct JsonlBatchLimits {
    /// Maximum byte length of a single JSONL line.
    pub max_line_bytes: usize,
    /// Maximum number of top-level items declared in a `head` frame.
    pub max_items: usize,
    /// Maximum number of simultaneously open deferred streams.
    pub max_open_streams: usize,
}

impl Default for JsonlBatchLimits {
    fn default() -> Self {
        Self {
            max_line_bytes: 64 * 1024,
            max_items: 256,
            max_open_streams: 64,
        }
    }
}

/// One slot in a progressive JSONL batch `head` frame.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum JsonlBatchSlot {
    /// Immediate resolved JSON value.
    Value(JsonValue),
    /// Placeholder referring to a deferred stream resolved by later frames.
    Deferred {
        /// Stream identifier referenced by subsequent `chunk`/`end`/`error` frames.
        stream_id: u32,
    },
}

/// Progressive JSONL batch wire frame (one JSON object per newline).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum JsonlBatchFrame {
    /// Initial frame declaring immediate values and deferred stream placeholders.
    Head {
        /// Ordered slots corresponding to the submitted batch items.
        items: Vec<JsonlBatchSlot>,
    },
    /// Incremental data chunk for an open deferred stream.
    Chunk {
        /// Target deferred stream identifier.
        stream_id: u32,
        /// Payload emitted for this stream.
        value: JsonValue,
    },
    /// Normal completion marker for an open deferred stream.
    End {
        /// Target deferred stream identifier.
        stream_id: u32,
    },
    /// Late-stream terminal error marker emitted after the HTTP head was flushed.
    Error {
        /// Target deferred stream identifier.
        stream_id: u32,
        /// HTTP-aligned status code (e.g. `500` for internal fallback).
        status: u16,
        /// Stable machine-readable error code.
        code: String,
        /// Sanitized error message.
        message: String,
    },
}

/// Stateless encoder for [`JsonlBatchFrame`] lines.
#[derive(Debug, Clone, Copy, Default)]
pub struct JsonlBatchEncoder;

impl JsonlBatchEncoder {
    /// Encodes `frame` as a single newline-terminated JSONL record.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] if any nested [`JsonValue`] cannot be serialized as strict RFC 8259 JSON.
    pub fn encode_frame(frame: &JsonlBatchFrame) -> Result<String, CodecError> {
        let mut obj = BTreeMap::new();
        match frame {
            JsonlBatchFrame::Head { items } => {
                obj.insert(String::from("kind"), JsonValue::String(String::from("head")));
                let encoded_items = items
                    .iter()
                    .map(|slot| match slot {
                        JsonlBatchSlot::Value(val) => {
                            let mut m = BTreeMap::new();
                            m.insert(String::from("value"), val.clone());
                            JsonValue::Object(m)
                        }
                        JsonlBatchSlot::Deferred { stream_id } => {
                            let mut m = BTreeMap::new();
                            m.insert(String::from("stream"), JsonValue::Integer(i64::from(*stream_id)));
                            JsonValue::Object(m)
                        }
                    })
                    .collect();
                obj.insert(String::from("items"), JsonValue::Array(encoded_items));
            }
            JsonlBatchFrame::Chunk { stream_id, value } => {
                obj.insert(String::from("kind"), JsonValue::String(String::from("chunk")));
                obj.insert(String::from("stream"), JsonValue::Integer(i64::from(*stream_id)));
                obj.insert(String::from("value"), value.clone());
            }
            JsonlBatchFrame::End { stream_id } => {
                obj.insert(String::from("kind"), JsonValue::String(String::from("end")));
                obj.insert(String::from("stream"), JsonValue::Integer(i64::from(*stream_id)));
            }
            JsonlBatchFrame::Error {
                stream_id,
                status,
                code,
                message,
            } => {
                obj.insert(String::from("kind"), JsonValue::String(String::from("error")));
                obj.insert(String::from("stream"), JsonValue::Integer(i64::from(*stream_id)));
                obj.insert(String::from("status"), JsonValue::Integer(i64::from(*status)));
                obj.insert(String::from("code"), JsonValue::String(code.clone()));
                obj.insert(String::from("message"), JsonValue::String(message.clone()));
            }
        }
        let mut line = to_json_string(&JsonValue::Object(obj))?;
        line.push('\n');
        Ok(line)
    }
}

/// Incremental bounded `#![no_std]` decoder for progressive `application/jsonl` batches.
#[derive(Debug, Clone)]
pub struct JsonlBatchDecoder {
    limits: JsonlBatchLimits,
    buf: Vec<u8>,
    open_streams: BTreeSet<u32>,
}

impl JsonlBatchDecoder {
    /// Creates a decoder bounded by `limits`.
    #[must_use]
    pub const fn new(limits: JsonlBatchLimits) -> Self {
        Self {
            limits,
            buf: Vec::new(),
            open_streams: BTreeSet::new(),
        }
    }

    /// Returns the number of currently open deferred streams.
    #[must_use]
    pub fn open_stream_count(&self) -> usize {
        self.open_streams.len()
    }

    /// Feeds raw wire bytes and decodes any complete newline-delimited frames.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError::InvalidJson`] if line/item/stream limits are exceeded or framing is invalid.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<JsonlBatchFrame>, CodecError> {
        let mut out = Vec::new();
        for &byte in chunk {
            if byte == b'\n' {
                let raw = core::mem::take(&mut self.buf);
                let trimmed = raw.strip_suffix(b"\r").unwrap_or(&raw);
                if trimmed.is_empty() {
                    continue;
                }
                let text = core::str::from_utf8(trimmed).map_err(|_utf| CodecError::InvalidJson)?;
                out.push(self.decode_line(text)?);
            } else {
                if self.buf.len() >= self.limits.max_line_bytes {
                    self.buf.clear();
                    return Err(CodecError::InvalidJson);
                }
                self.buf.push(byte);
            }
        }
        Ok(out)
    }

    fn decode_line(&mut self, line: &str) -> Result<JsonlBatchFrame, CodecError> {
        let JsonValue::Object(mut obj) = parse_json(line)? else {
            return Err(CodecError::InvalidJson);
        };
        let Some(JsonValue::String(kind)) = obj.remove("kind") else {
            return Err(CodecError::InvalidJson);
        };
        match kind.as_str() {
            "head" => self.decode_head(&mut obj),
            "chunk" => {
                let stream_id = extract_u32(&obj, "stream")?;
                if !self.open_streams.contains(&stream_id) {
                    return Err(CodecError::InvalidJson);
                }
                let value = obj.remove("value").ok_or(CodecError::InvalidJson)?;
                Ok(JsonlBatchFrame::Chunk { stream_id, value })
            }
            "end" => {
                let stream_id = extract_u32(&obj, "stream")?;
                if !self.open_streams.remove(&stream_id) {
                    return Err(CodecError::InvalidJson);
                }
                Ok(JsonlBatchFrame::End { stream_id })
            }
            "error" => {
                let stream_id = extract_u32(&obj, "stream")?;
                if !self.open_streams.remove(&stream_id) {
                    return Err(CodecError::InvalidJson);
                }
                let status = u16::try_from(extract_u32(&obj, "status")?).map_err(|_conv| CodecError::InvalidJson)?;
                let Some(JsonValue::String(code)) = obj.remove("code") else {
                    return Err(CodecError::InvalidJson);
                };
                let Some(JsonValue::String(message)) = obj.remove("message") else {
                    return Err(CodecError::InvalidJson);
                };
                Ok(JsonlBatchFrame::Error {
                    stream_id,
                    status,
                    code,
                    message,
                })
            }
            _ => Err(CodecError::InvalidJson),
        }
    }

    fn decode_head(
        &mut self,
        obj: &mut BTreeMap<String, JsonValue>,
    ) -> Result<JsonlBatchFrame, CodecError> {
        let Some(JsonValue::Array(raw_items)) = obj.remove("items") else {
            return Err(CodecError::InvalidJson);
        };
        if raw_items.len() > self.limits.max_items {
            return Err(CodecError::InvalidJson);
        }
        let mut items = Vec::with_capacity(raw_items.len());
        let mut staged_streams = BTreeSet::new();
        for entry in raw_items {
            let JsonValue::Object(mut slot_obj) = entry else {
                return Err(CodecError::InvalidJson);
            };
            if let Some(val) = slot_obj.remove("value") {
                items.push(JsonlBatchSlot::Value(val));
            } else {
                let stream_id = extract_u32(&slot_obj, "stream")?;
                if self.open_streams.contains(&stream_id)
                    || !staged_streams.insert(stream_id)
                    || self.open_streams.len().saturating_add(staged_streams.len())
                        > self.limits.max_open_streams
                {
                    return Err(CodecError::InvalidJson);
                }
                items.push(JsonlBatchSlot::Deferred { stream_id });
            }
        }
        self.open_streams.extend(staged_streams);
        Ok(JsonlBatchFrame::Head { items })
    }
}

fn extract_u32(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<u32, CodecError> {
    match obj.get(key) {
        Some(JsonValue::Integer(n)) => u32::try_from(*n).map_err(|_conv| CodecError::InvalidJson),
        _ => Err(CodecError::InvalidJson),
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::{
        JsonlBatchDecoder, JsonlBatchEncoder, JsonlBatchFrame, JsonlBatchLimits, JsonlBatchSlot,
    };
    use crate::json::JsonValue;

    #[test]
    fn roundtrips_head_chunk_end_and_late_error_with_stream_bounds() {
        let frames = [
            JsonlBatchFrame::Head {
                items: alloc::vec![
                    JsonlBatchSlot::Value(JsonValue::Integer(1)),
                    JsonlBatchSlot::Deferred { stream_id: 7 },
                    JsonlBatchSlot::Deferred { stream_id: 8 },
                ],
            },
            JsonlBatchFrame::Chunk {
                stream_id: 7,
                value: JsonValue::String(String::from("part-a")),
            },
            JsonlBatchFrame::End { stream_id: 7 },
            JsonlBatchFrame::Error {
                stream_id: 8,
                status: 500,
                code: String::from("INTERNAL_ERROR"),
                message: String::from("internal error"),
            },
        ];
        let mut wire = String::new();
        for f in &frames {
            wire.push_str(&JsonlBatchEncoder::encode_frame(f).expect("encode"));
        }

        let mut dec = JsonlBatchDecoder::new(JsonlBatchLimits::default());
        let mut decoded = Vec::new();
        for chunk in wire.as_bytes().chunks(11) {
            decoded.extend(dec.push(chunk).expect("valid frame"));
        }
        assert_eq!(decoded, frames);
        assert_eq!(dec.open_stream_count(), 0);

        let mut capped = JsonlBatchDecoder::new(JsonlBatchLimits {
            max_line_bytes: 1024,
            max_items: 8,
            max_open_streams: 1,
        });
        assert!(capped.push(JsonlBatchEncoder::encode_frame(&frames[0]).expect("encode").as_bytes()).is_err());
    }
}
