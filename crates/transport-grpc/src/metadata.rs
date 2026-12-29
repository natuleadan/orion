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

/// Reserved HTTP/2 or gRPC transport header names forbidden in custom user metadata.
fn is_reserved_metadata_key(key: &str) -> bool {
    key.starts_with("grpc-")
        || key.starts_with(':')
        || matches!(
            key,
            "te" | "host"
                | "connection"
                | "content-type"
                | "content-length"
                | "transfer-encoding"
                | "upgrade"
                | "keep-alive"
                | "proxy-connection"
        )
}

fn valid_ascii_text_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.first().is_some_and(|&b| b == b' ' || b == b'\t')
        || bytes.last().is_some_and(|&b| b == b' ' || b == b'\t')
    {
        return false;
    }
    bytes.iter().all(|&b| (0x20..=0x7e).contains(&b))
}

/// Ordered multi-value entry stored in [`GrpcMetadata`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MetadataEntry {
    /// ASCII text metadata pair.
    Text(String, String),
    /// Binary (`-bin`) metadata pair.
    Binary(String, Vec<u8>),
}

/// Call metadata split by wire kind: text headers and binary (`-bin`) headers.
///
/// Preserves ordered multi-value entries alongside fast single-key accessors.
/// Binary values travel unpadded Base64-encoded on the wire (tolerant of padded input)
/// and size-checked against the frame layer limit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrpcMetadata {
    text: BTreeMap<String, String>,
    binary: BTreeMap<String, Vec<u8>>,
    ordered: Vec<MetadataEntry>,
    max_bin_metadata_bytes: usize,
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

    /// Appends a text entry preserving wire order and multi-value duplicates.
    ///
    /// Rejects reserved transport headers (`grpc-*`, `:pseudo`, `te`, `host`, etc.),
    /// leading/trailing OWS, and non-printable ASCII bytes.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::InvalidArgument`] on invalid key or value.
    pub fn append_text(&mut self, key: &str, value: impl Into<String>) -> Result<(), GrpcStatus> {
        let key = normalize_key(key)?;
        if key.ends_with("-bin") || is_reserved_metadata_key(&key) {
            return Err(GrpcStatus::InvalidArgument);
        }
        let val = value.into();
        if !valid_ascii_text_value(&val) {
            return Err(GrpcStatus::InvalidArgument);
        }
        self.text.insert(key.clone(), val.clone());
        self.ordered.push(MetadataEntry::Text(key, val));
        Ok(())
    }

    /// Appends a binary (`-bin`) entry preserving wire order and multi-value duplicates.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::InvalidArgument`] for invalid keys or
    /// [`GrpcStatus::ResourceExhausted`] when the value exceeds the binary metadata cap.
    pub fn append_binary(&mut self, key: &str, value: Vec<u8>) -> Result<(), GrpcStatus> {
        let key = normalize_key(key)?;
        if !key.ends_with("-bin") || is_reserved_metadata_key(&key) {
            return Err(GrpcStatus::InvalidArgument);
        }
        let cap = if self.max_bin_metadata_bytes == 0 {
            MAX_BIN_METADATA_BYTES
        } else {
            self.max_bin_metadata_bytes
        };
        if value.len() > cap.saturating_mul(3) / 4 {
            return Err(GrpcStatus::ResourceExhausted);
        }
        self.binary.insert(key.clone(), value.clone());
        self.ordered.push(MetadataEntry::Binary(key, value));
        Ok(())
    }

    /// Returns all text values recorded for `key` in insertion order.
    #[must_use]
    pub fn get_all_text(&self, key: &str) -> Vec<&str> {
        let Ok(norm) = normalize_key(key) else {
            return Vec::new();
        };
        self.ordered
            .iter()
            .filter_map(|entry| match entry {
                MetadataEntry::Text(k, v) if k == &norm => Some(v.as_str()),
                _ => None,
            })
            .collect()
    }

    /// Returns all binary values recorded for `key` in insertion order.
    #[must_use]
    pub fn get_all_binary(&self, key: &str) -> Vec<&[u8]> {
        let Ok(norm) = normalize_key(key) else {
            return Vec::new();
        };
        self.ordered
            .iter()
            .filter_map(|entry| match entry {
                MetadataEntry::Binary(k, v) if k == &norm => Some(v.as_slice()),
                _ => None,
            })
            .collect()
    }

    /// Returns the ordered slice of appended metadata entries.
    #[must_use]
    pub fn ordered_entries(&self) -> &[MetadataEntry] {
        &self.ordered
    }

    /// Inserts a text entry; keys must be valid tokens without the `-bin` suffix.
    ///
    /// Replaces any prior entries for `key` in both the map view and ordered log.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::InvalidArgument`] for malformed or `-bin` keys.
    pub fn insert_text(&mut self, key: &str, value: impl Into<String>) -> Result<(), GrpcStatus> {
        let key = normalize_key(key)?;
        if key.ends_with("-bin") {
            return Err(GrpcStatus::InvalidArgument);
        }
        let val = value.into();
        self.ordered
            .retain(|entry| !matches!(entry, MetadataEntry::Text(k, _) if k == &key));
        self.ordered
            .push(MetadataEntry::Text(key.clone(), val.clone()));
        self.text.insert(key, val);
        Ok(())
    }

    /// Inserts a binary entry; keys must be valid tokens ending in `-bin`.
    ///
    /// Replaces any prior entries for `key` in both the map view and ordered log.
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
        self.ordered
            .retain(|entry| !matches!(entry, MetadataEntry::Binary(k, _) if k == &key));
        self.ordered
            .push(MetadataEntry::Binary(key.clone(), value.clone()));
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

    /// Encodes all entries in insertion order as header pairs (binary values
    /// emitted as unpadded Base64 per the gRPC HTTP/2 wire specification).
    #[must_use]
    pub fn encode_headers(&self) -> Vec<(String, Vec<u8>)> {
        self.ordered
            .iter()
            .map(|entry| match entry {
                MetadataEntry::Text(key, value) => (key.clone(), value.as_bytes().to_vec()),
                MetadataEntry::Binary(key, value) => (key.clone(), base64_encode(value).into_bytes()),
            })
            .collect()
    }

    /// Decodes header pairs back into typed metadata preserving multi-value entries
    /// and wire order.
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
                out.ordered
                    .push(MetadataEntry::Binary(key.clone(), decoded.clone()));
                out.binary.insert(key, decoded);
            } else {
                let text = core::str::from_utf8(value).map_err(|_error| GrpcStatus::InvalidArgument)?;
                let val = String::from(text);
                out.ordered
                    .push(MetadataEntry::Text(key.clone(), val.clone()));
                out.text.insert(key, val);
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
        if chunk.len() > 1 {
            out.push(char::from(B64_ALPHABET[usize::try_from((triple >> 6) & 63).unwrap_or(0)]));
        }
        if chunk.len() > 2 {
            out.push(char::from(B64_ALPHABET[usize::try_from(triple & 63).unwrap_or(0)]));
        }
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
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    // Strip at most two valid trailing `=` pad bytes; reject len % 4 == 1.
    let unpadded = if let Some(stripped) = bytes.strip_suffix(b"==") {
        if !bytes.len().is_multiple_of(4) {
            return None;
        }
        stripped
    } else if let Some(stripped) = bytes.strip_suffix(b"=") {
        if !bytes.len().is_multiple_of(4) {
            return None;
        }
        stripped
    } else {
        bytes
    };
    let rem = unpadded.len() % 4;
    if rem == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((unpadded.len() * 3) / 4);
    let full_len = unpadded.len() - rem;
    for chunk in unpadded[..full_len].as_chunks::<4>().0 {
        let v0 = base64_value(chunk[0])?;
        let v1 = base64_value(chunk[1])?;
        let v2 = base64_value(chunk[2])?;
        let v3 = base64_value(chunk[3])?;
        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(u8::try_from((triple >> 16) & 0xFF).ok()?);
        out.push(u8::try_from((triple >> 8) & 0xFF).ok()?);
        out.push(u8::try_from(triple & 0xFF).ok()?);
    }
    let tail = &unpadded[full_len..];
    if rem == 2 {
        let v0 = base64_value(tail[0])?;
        let v1 = base64_value(tail[1])?;
        if (v1 & 0x0F) != 0 {
            return None;
        }
        out.push(u8::try_from(((v0 << 2) | (v1 >> 4)) & 0xFF).ok()?);
    } else if rem == 3 {
        let v0 = base64_value(tail[0])?;
        let v1 = base64_value(tail[1])?;
        let v2 = base64_value(tail[2])?;
        if (v2 & 0x03) != 0 {
            return None;
        }
        let triple = (v0 << 12) | (v1 << 6) | v2;
        out.push(u8::try_from((triple >> 10) & 0xFF).ok()?);
        out.push(u8::try_from((triple >> 2) & 0xFF).ok()?);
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

    #[test]
    fn multi_value_round_trip_reserved_keys_ows_and_unpadded_base64() {
        let mut meta = GrpcMetadata::new();
        meta.append_text("x-tag", "one").expect("append 1");
        meta.append_text("x-tag", "two").expect("append 2");
        meta.append_binary("x-blob-bin", vec![1]).expect("bin 1");
        meta.append_binary("x-blob-bin", vec![2, 3]).expect("bin 2");

        let wire = meta.encode_headers();
        assert_eq!(wire.len(), 4);
        assert_eq!(wire[0].0, "x-tag");
        assert_eq!(wire[1].0, "x-tag");
        // Unpadded base64 must not end with '='
        assert!(!wire[2].1.ends_with(b"="));
        assert!(!wire[3].1.ends_with(b"="));

        let refs: Vec<(&str, &[u8])> = wire.iter().map(|(k, v)| (k.as_str(), v.as_slice())).collect();
        let decoded = GrpcMetadata::decode_headers(&refs).expect("round-trip");
        assert_eq!(decoded.get_all_text("x-tag"), vec!["one", "two"]);
        assert_eq!(decoded.get_all_binary("x-blob-bin"), vec![&[1_u8][..], &[2_u8, 3][..]]);
        assert_eq!(decoded.ordered_entries().len(), 4);

        // Reserved keys & leading/trailing OWS rejected
        assert_eq!(meta.append_text("grpc-timeout", "1S"), Err(GrpcStatus::InvalidArgument));
        assert_eq!(meta.append_text(":status", "200"), Err(GrpcStatus::InvalidArgument));
        assert_eq!(meta.append_text("te", "trailers"), Err(GrpcStatus::InvalidArgument));
        assert_eq!(meta.append_text("x-ows", " leading"), Err(GrpcStatus::InvalidArgument));
        assert_eq!(meta.append_text("x-ows", "trailing "), Err(GrpcStatus::InvalidArgument));
    }
}
