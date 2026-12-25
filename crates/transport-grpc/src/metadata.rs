//! Typed gRPC call metadata with binary (`-bin`) header support.

use std::collections::BTreeMap;

use crate::frame::{MAX_BIN_METADATA_BYTES, validate_grpc_metadata_with_limit};
use crate::status::GrpcStatus;

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
}

/// Call metadata split by wire kind: text headers and binary (`-bin`) headers.
///
/// Binary values travel base64-encoded on the wire (HTTP/2 metadata rules)
/// and size-checked against the frame layer limit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrpcMetadata {
    text: BTreeMap<String, String>,
    binary: BTreeMap<String, Vec<u8>>, max_bin_metadata_bytes: usize,
}

impl GrpcMetadata {
    /// Creates empty metadata.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the accepted binary-value ceiling (`0` = the 8192-byte default).
    #[must_use]
    pub fn with_max_bin_metadata_bytes(mut self, max: usize) -> Self {
        self.max_bin_metadata_bytes = max;
        self
    }

    /// Inserts a text entry; keys must be valid tokens without the `-bin` suffix.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::InvalidArgument`] for malformed or `-bin` keys.
    pub fn insert_text(&mut self, key: &str, value: impl Into<String>) -> Result<(), GrpcStatus> {
        let key = normalize_key(key)?;
        if key.ends_with("-bin") {
            return Err(GrpcStatus::InvalidArgument);
        }
        self.text.insert(key, value.into());
        Ok(())
    }

    /// Inserts a binary entry; keys must be valid tokens ending in `-bin`.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::InvalidArgument`] for malformed keys and
    /// [`GrpcStatus::ResourceExhausted`] when the value exceeds the frame limit.
    pub fn insert_binary(&mut self, key: &str, value: Vec<u8>) -> Result<(), GrpcStatus> {
        let key = normalize_key(key)?;
        if !key.ends_with("-bin") {
            return Err(GrpcStatus::InvalidArgument);
        }
        let cap = if self.max_bin_metadata_bytes == 0 { MAX_BIN_METADATA_BYTES } else { self.max_bin_metadata_bytes };
        if value.len() > cap.saturating_mul(3) / 4 {
            return Err(GrpcStatus::ResourceExhausted);
        }
        self.binary.insert(key, value);
        Ok(())
    }

    /// Returns the text value for `key`, if present.
    #[must_use]
    pub fn get_text(&self, key: &str) -> Option<&str> {
        let key = normalize_key(key).ok()?;
        self.text.get(key.as_str()).map(String::as_str)
    }

    /// Returns the binary value for `key`, if present.
    #[must_use]
    pub fn get_binary(&self, key: &str) -> Option<&[u8]> {
        let key = normalize_key(key).ok()?;
        self.binary.get(key.as_str()).map(Vec::as_slice)
    }

    /// Returns `true` when no binary entries are present.
    #[must_use]
    pub fn binary_is_empty(&self) -> bool {
        self.binary.is_empty()
    }

    /// Returns the text entries as a plain map for the operation port.
    #[must_use]
    pub fn text_map(&self) -> BTreeMap<String, String> {
        self.text.clone()
    }

    /// Encodes all entries as header pairs (binary values base64-encoded).
    #[must_use]
    pub fn encode_headers(&self) -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<(String, Vec<u8>)> = self
            .text
            .iter()
            .map(|(key, value)| (key.clone(), value.as_bytes().to_vec()))
            .collect();
        for (key, value) in &self.binary {
            out.push((key.clone(), base64_encode(value).into_bytes()));
        }
        out
    }

    /// Decodes header pairs back into typed metadata.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::InvalidArgument`] for malformed keys, invalid
    /// UTF-8 text values, or invalid base64, and
    /// [`GrpcStatus::ResourceExhausted`] when a `-bin` value is oversized.
    pub fn decode_headers(headers: &[(&str, &[u8])]) -> Result<Self, GrpcStatus> {
        validate_grpc_metadata_with_limit(headers, MAX_BIN_METADATA_BYTES)?;
        let mut out = Self::new();
        for &(name, value) in headers {
            let key = normalize_key(name)?;
            if key.ends_with("-bin") {
                let text = core::str::from_utf8(value).map_err(|_error| GrpcStatus::InvalidArgument)?;
                let decoded = base64_decode(text.trim()).ok_or(GrpcStatus::InvalidArgument)?;
                out.binary.insert(key, decoded);
            } else {
                let text = core::str::from_utf8(value).map_err(|_error| GrpcStatus::InvalidArgument)?;
                out.text.insert(key, String::from(text));
            }
        }
        Ok(out)
    }
}

fn normalize_key(key: &str) -> Result<String, GrpcStatus> {
    let lowered = key.trim().to_ascii_lowercase();
    if valid_key(&lowered) {
        Ok(lowered)
    } else {
        Err(GrpcStatus::InvalidArgument)
    }
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(B64_ALPHABET[usize::try_from((triple >> 18) & 63).unwrap_or(0)]));
        out.push(char::from(B64_ALPHABET[usize::try_from((triple >> 12) & 63).unwrap_or(0)]));
        out.push(if chunk.len() > 1 {
            char::from(B64_ALPHABET[usize::try_from((triple >> 6) & 63).unwrap_or(0)])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(B64_ALPHABET[usize::try_from(triple & 63).unwrap_or(0)])
        } else {
            '='
        });
    }
    out
}

fn base64_value(byte: u8) -> Option<u32> {
    match byte {
        b'A'..=b'Z' => Some(u32::from(byte - b'A')),
        b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let chunk_count = bytes.len() / 4;
    for (chunk_index, chunk) in bytes.chunks(4).enumerate() {
        let mut values = [0_u32; 4];
        let mut padding = 0_usize;
        for (i, &byte) in chunk.iter().enumerate() {
            if byte == b'=' {
                if i < 2 {
                    return None;
                }
                padding += 1;
                values[i] = 0;
            } else {
                if padding > 0 {
                    return None;
                }
                values[i] = base64_value(byte)?;
            }
        }
        if padding > 2 || (padding > 0 && chunk_index + 1 != chunk_count) {
            return None;
        }
        if padding == 2 && values[1] & 0x0F != 0 {
            return None;
        }
        if padding == 1 && values[2] & 0x03 != 0 {
            return None;
        }
        let triple = (values[0] << 18) | (values[1] << 12) | (values[2] << 6) | values[3];
        out.push(u8::try_from((triple >> 16) & 0xFF).ok()?);
        if padding < 2 {
            out.push(u8::try_from((triple >> 8) & 0xFF).ok()?);
        }
        if padding < 1 {
            out.push(u8::try_from(triple & 0xFF).ok()?);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::GrpcMetadata;
    use crate::frame::MAX_BIN_METADATA_BYTES;
    use crate::status::GrpcStatus;

    #[test]
    fn binary_round_trips_and_text_stays_plain() {
        let mut meta = GrpcMetadata::new();
        meta.insert_text("X-Custom-Header", "value").expect("text");
        meta.insert_binary("trace-bin", vec![0_u8, 1, 2, 250, 251, 252]).expect("binary");
        assert_eq!(meta.get_text("x-custom-header"), Some("value"));
        let headers = meta.encode_headers();
        let refs: Vec<(&str, &[u8])> = headers.iter().map(|(k, v)| (k.as_str(), v.as_slice())).collect();
        let decoded = GrpcMetadata::decode_headers(&refs).expect("decode");
        assert_eq!(decoded.get_binary("trace-bin"), Some(&[0_u8, 1, 2, 250, 251, 252][..]));
        assert_eq!(decoded.get_text("x-custom-header"), Some("value"));
    }

    #[test]
    fn oversized_binary_is_rejected_at_insert_and_lookup_normalizes_case() {
        let mut meta = GrpcMetadata::new();
        let oversized = vec![7_u8; MAX_BIN_METADATA_BYTES];
        assert_eq!(meta.insert_binary("blob-bin", oversized), Err(GrpcStatus::ResourceExhausted));
        let at_cap = vec![9_u8; MAX_BIN_METADATA_BYTES * 3 / 4];
        meta.insert_binary("blob-bin", at_cap.clone()).expect("at-cap value admitted");
        let encoded = meta.encode_headers();
        let refs: Vec<(&str, &[u8])> = encoded.iter().map(|(k, v)| (k.as_str(), v.as_slice())).collect();
        let decoded = GrpcMetadata::decode_headers(&refs).expect("encoded form decodes");
        assert_eq!(decoded.get_binary("BLOB-BIN").map(<[u8]>::to_vec), Some(at_cap));
        assert_eq!(decoded.get_binary("bad key"), None);
    }

    #[test]
    fn kind_suffixes_are_enforced() {
        let mut meta = GrpcMetadata::new();
        assert_eq!(meta.insert_text("data-bin", "x"), Err(GrpcStatus::InvalidArgument));
        assert_eq!(meta.insert_binary("data", vec![1]), Err(GrpcStatus::InvalidArgument));
        assert_eq!(meta.insert_text("bad key", "x"), Err(GrpcStatus::InvalidArgument));
        assert_eq!(
            meta.insert_binary("big-bin", vec![0_u8; crate::frame::MAX_BIN_METADATA_BYTES + 1]),
            Err(GrpcStatus::ResourceExhausted)
        );
        assert_eq!(
            GrpcMetadata::decode_headers(&[("x-bin", b"!!!not-base64!!!")]),
            Err(GrpcStatus::InvalidArgument)
        );
    }
}
