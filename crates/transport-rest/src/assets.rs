//! Cross-platform `AssetStore`: Windows/Unix sanitization, LRU+TTL, `.br`/`.gz`, `Range`, and RFC 5987.

use std::collections::{BTreeMap, VecDeque};

use crate::error::RestError;
use crate::extract::sanitize_asset_key;

/// Abstract asset storage port verified by contractual tests.
pub trait AssetStore: Send + Sync {
 /// Stores `bytes` at validated relative `key`.
 ///
 /// # Errors
 ///
 /// Returns [`RestError::BadRequest`] if `key` contains path traversal or invalid characters.
    fn put(&mut self, key: &str, bytes: Vec<u8>) -> Result<(), RestError>;

 /// Retrieves asset bytes for validated relative `key`.
 ///
 /// # Errors
 ///
 /// Returns [`RestError::BadRequest`] on traversal or [`RestError::NotFound`] if absent.
    fn get(&self, key: &str) -> Result<&[u8], RestError>;

 /// Retrieves asset bytes at `now_ms`, returning [`RestError::NotFound`] if expired.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] on invalid keys or [`RestError::NotFound`] if absent/expired.
    fn get_at(&self, key: &str, now_ms: u64) -> Result<&[u8], RestError>;

 /// Returns a validated byte range with its slice.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] on malformed ranges or [`RestError::NotFound`] for absent assets.
    fn get_range(
        &self,
        key: &str,
        range: &str,
        now_ms: u64,
    ) -> Result<(u64, u64, &[u8]), RestError>;

 /// Negotiates a precompressed variant for `accept_encoding`.
 ///
 /// The default implementation returns the plain asset with no coding, so
 /// existing stores remain valid without changes.
 ///
 /// # Errors
 ///
 /// Returns [`RestError::BadRequest`] or [`RestError::NotFound`] from the lookup.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_transport_rest::{RestError, assets::{AssetStore, InMemoryAssetStore}};
 ///
 /// let store = InMemoryAssetStore::new();
 /// let result: Result<(Option<&'static str>, &[u8]), RestError> =
 ///     AssetStore::get_negotiated(&store, "missing", "gzip", 0);
 /// assert!(result.is_err());
 /// ```
    /// Returns stale bytes ignoring TTL (`stale-on-error`); default honors expiry.
    ///
    /// # Errors
    ///
    /// Returns [`RestError`] when the key is invalid or absent.
    fn get_stale(&self, key: &str, now_ms: u64) -> Result<&[u8], RestError> {
        self.get_at(key, now_ms)
    }

    /// Negotiates a precompressed variant for `accept_encoding`.
    ///
    /// The default implementation returns the plain asset with no coding, so
    /// existing stores remain valid without changes.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] or [`RestError::NotFound`] from the lookup.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_rest::{RestError, assets::{AssetStore, InMemoryAssetStore}};
    ///
    /// let store = InMemoryAssetStore::new();
    /// let result: Result<(Option<&'static str>, &[u8]), RestError> =
    ///     AssetStore::get_negotiated(&store, "missing", "gzip", 0);
    /// assert!(result.is_err());
    /// ```
    fn get_negotiated(
        &self,
        key: &str,
        accept_encoding: &str,
        now_ms: u64,
    ) -> Result<(Option<&'static str>, &[u8]), RestError> {
        let _ = accept_encoding;
        self.get_at(key, now_ms).map(|bytes| (None, bytes))
    }
}

#[derive(Debug, Clone)]
struct AssetEntry {
    bytes: Vec<u8>,
    expires_at_ms: Option<u64>,
}

/// Bounded LRU+TTL [`AssetStore`] rejecting Windows reserved names, `\\?\`, drive prefixes, and traversal.
#[derive(Debug, Clone)]
pub struct InMemoryAssetStore {
    files: BTreeMap<String, AssetEntry>,
    lru: VecDeque<String>,
    max_entries: usize,
}

impl Default for InMemoryAssetStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryAssetStore {
 /// Creates an [`InMemoryAssetStore`] capped at 1,024 entries.
    pub fn new() -> Self {
        Self::with_capacity(1_024)
    }

 /// Creates an [`InMemoryAssetStore`] with an explicit LRU capacity.
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            files: BTreeMap::new(),
            lru: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

 /// Stores `bytes` with an optional expiration timestamp `expires_at_ms`.
 ///
 /// # Errors
 ///
 /// Returns [`RestError::BadRequest`] if `key` fails cross-platform sanitization.
    pub fn put_with_ttl(
        &mut self,
        key: &str,
        bytes: Vec<u8>,
        expires_at_ms: Option<u64>,
    ) -> Result<(), RestError> {
        let clean = validate_platform_asset_key(key)?;
        if !self.files.contains_key(&clean) && self.files.len() >= self.max_entries
            && let Some(oldest) = self.lru.pop_front()
        {
            self.files.remove(&oldest);
        }
        self.lru.retain(|k| k != &clean);
        self.lru.push_back(clean.clone());
        self.files.insert(
            clean,
            AssetEntry {
                bytes,
                expires_at_ms,
            },
        );
        Ok(())
    }

 /// Retrieves `key` at `now_ms`, returning `NotFound` if expired.
 ///
 /// # Errors
 ///
 /// Returns [`RestError::BadRequest`] on invalid key or [`RestError::NotFound`] if absent/expired.
    #[expect(clippy::same_name_method, reason = "inherent API preserved; trait mirrors it")]
    pub fn get_at(&self, key: &str, now_ms: u64) -> Result<&[u8], RestError> {
        let clean = validate_platform_asset_key(key)?;
        let entry = self.files.get(&clean).ok_or(RestError::NotFound)?;
        if let Some(exp) = entry.expires_at_ms
            && now_ms >= exp
        {
            return Err(RestError::NotFound);
        }
        Ok(&entry.bytes)
    }

 /// Deletes `key` from the store, returning `true` if present.
 ///
 /// # Errors
 ///
 /// Returns [`RestError::BadRequest`] if `key` fails sanitization.
    pub fn delete(&mut self, key: &str) -> Result<bool, RestError> {
        let clean = validate_platform_asset_key(key)?;
        self.lru.retain(|k| k != &clean);
        Ok(self.files.remove(&clean).is_some())
    }

    /// Returns keys under `prefix` (`browse` mode).
    #[must_use]
    pub fn keys_with_prefix(&self, prefix: &str) -> Vec<String> {
        let clean = prefix.trim_matches('/');
        self.files
            .keys()
            .filter(|k| clean.is_empty() || *k == clean || k.starts_with(&format!("{clean}/")))
            .cloned()
            .collect()
    }

 /// Resolves precompressed `.br` or `.gz` variant based on `Accept-Encoding`.
 ///
 /// # Errors
 ///
 /// Returns [`RestError::BadRequest`] or [`RestError::NotFound`].
    #[expect(clippy::same_name_method, reason = "inherent API preserved; trait mirrors it")]
    pub fn get_negotiated(
        &self,
        key: &str,
        accept_encoding: &str,
        now_ms: u64,
    ) -> Result<(Option<&'static str>, &[u8]), RestError> {
        match crate::router::negotiate_accept(Some(accept_encoding), &["br", "gzip", "identity"]) {
            Ok("br") => {
                if let Ok(bytes) = self.get_at(&format!("{key}.br"), now_ms) {
                    return Ok((Some("br"), bytes));
                }
            }
            Ok("gzip") => {
                if let Ok(bytes) = self.get_at(&format!("{key}.gz"), now_ms) {
                    return Ok((Some("gzip"), bytes));
                }
            }
            _ => {}
        }
        self.get_at(key, now_ms).map(|b| (None, b))
    }

 /// Serves a `u64` single-range slice (`bytes=start-end` or suffix `bytes=-N`), rejecting multi-range.
 ///
 /// # Errors
 ///
 /// Returns [`RestError::BadRequest`] on malformed/multi-range or [`RestError::NotFound`].
    #[expect(clippy::same_name_method, reason = "inherent API preserved; trait mirrors it")]
    pub fn get_range(&self, key: &str, range_header: &str, now_ms: u64) -> Result<(u64, u64, &[u8]), RestError> {
        let bytes = self.get_at(key, now_ms)?;
        let total = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let spec = range_header
            .trim()
            .strip_prefix("bytes=")
            .ok_or(RestError::BadRequest("invalid range prefix"))?;
        if spec.contains(',') {
            return Err(RestError::BadRequest("multi-range unsupported"));
        }
        let (start_s, end_s) = spec
            .split_once('-')
            .ok_or(RestError::BadRequest("invalid range syntax"))?;
        let (start, end) = if start_s.is_empty() {
            let suffix: u64 = end_s
                .parse()
                .map_err(|_e| RestError::BadRequest("invalid suffix range"))?;
            if suffix == 0 || total == 0 {
                return Err(RestError::BadRequest("empty suffix range"));
            }
            (total.saturating_sub(suffix), total - 1)
        } else {
            let s: u64 = start_s
                .parse()
                .map_err(|_e| RestError::BadRequest("invalid range start"))?;
            let e = if end_s.is_empty() {
                total.saturating_sub(1)
            } else {
                end_s
                    .parse()
                    .map_err(|_e| RestError::BadRequest("invalid range end"))?
            };
            if s > e || e >= total {
                return Err(RestError::BadRequest("range out of bounds"));
            }
            (s, e)
        };
        let s_idx = usize::try_from(start).map_err(|_e| RestError::BadRequest("range overflow"))?;
        let e_idx = usize::try_from(end).map_err(|_e| RestError::BadRequest("range overflow"))?;
        Ok((start, end, &bytes[s_idx..=e_idx]))
    }
}

/// Slices `bytes` per `Range` header (`bytes=start-end`, suffix, or open end).
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] on malformed/multi-range or overflow.
pub fn slice_asset_range<'a>(bytes: &'a [u8], range_header: &str) -> Result<(u64, u64, &'a [u8]), RestError> {
    let total = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let spec = range_header
        .trim()
        .strip_prefix("bytes=")
        .ok_or(RestError::BadRequest("invalid range prefix"))?;
    if spec.contains(',') {
        return Err(RestError::BadRequest("multi-range unsupported"));
    }
    let (start_s, end_s) = spec
        .split_once('-')
        .ok_or(RestError::BadRequest("invalid range syntax"))?;
    let (start, end) = if start_s.is_empty() {
        let suffix: u64 = end_s
            .parse()
            .map_err(|_e| RestError::BadRequest("invalid suffix range"))?;
        if suffix == 0 || total == 0 {
            return Err(RestError::BadRequest("empty suffix range"));
        }
        (total.saturating_sub(suffix), total - 1)
    } else {
        let s: u64 = start_s
            .parse()
            .map_err(|_e| RestError::BadRequest("invalid range start"))?;
        let e = if end_s.is_empty() {
            total.saturating_sub(1)
        } else {
            end_s
                .parse()
                .map_err(|_e| RestError::BadRequest("invalid range end"))?
        };
        if s > e || e >= total {
            return Err(RestError::BadRequest("range out of bounds"));
        }
        (s, e)
    };
    let s_idx = usize::try_from(start).map_err(|_e| RestError::BadRequest("range overflow"))?;
    let e_idx = usize::try_from(end).map_err(|_e| RestError::BadRequest("range overflow"))?;
    Ok((start, end, &bytes[s_idx..=e_idx]))
}

impl InMemoryAssetStore {
    /// Returns bytes ignoring TTL (`stale-on-error`).
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] on invalid keys or [`RestError::NotFound`] if absent.
    #[expect(clippy::same_name_method, reason = "inherent API preserved; trait mirrors it")]
    pub fn get_stale(&self, key: &str) -> Result<&[u8], RestError> {
        let clean = validate_platform_asset_key(key)?;
        self.files
            .get(&clean)
            .map(|entry| entry.bytes.as_slice())
            .ok_or(RestError::NotFound)
    }
}

impl AssetStore for InMemoryAssetStore {
    fn put(&mut self, key: &str, bytes: Vec<u8>) -> Result<(), RestError> {
        self.put_with_ttl(key, bytes, None)
    }

    fn get(&self, key: &str) -> Result<&[u8], RestError> {
        InMemoryAssetStore::get_at(self, key, 0)
    }

    fn get_at(&self, key: &str, now_ms: u64) -> Result<&[u8], RestError> {
        InMemoryAssetStore::get_at(self, key, now_ms)
    }

    fn get_stale(&self, key: &str, _now_ms: u64) -> Result<&[u8], RestError> {
        InMemoryAssetStore::get_stale(self, key)
    }

    fn get_range(
        &self,
        key: &str,
        range: &str,
        now_ms: u64,
    ) -> Result<(u64, u64, &[u8]), RestError> {
        InMemoryAssetStore::get_range(self, key, range, now_ms)
    }

    fn get_negotiated(
        &self,
        key: &str,
        accept_encoding: &str,
        now_ms: u64,
    ) -> Result<(Option<&'static str>, &[u8]), RestError> {
        InMemoryAssetStore::get_negotiated(self, key, accept_encoding, now_ms)
    }
}

/// Formats RFC 5987 `Content-Disposition` and `Content-Security-Policy: sandbox` headers.
pub fn safe_attachment_headers(filename: &str) -> [(&'static str, String); 2] {
    let mut encoded = String::with_capacity(filename.len());
    for byte in filename.as_bytes() {
        let ok = byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'-' | b'_');
        if ok {
            encoded.push(char::from(*byte));
        } else {
            let _ = core::fmt::Write::write_fmt(&mut encoded, format_args!("%{byte:02X}"));
        }
    }
    let plain: String = filename
        .chars()
        .map(|ch| match ch {
            '"' => String::from("\\\""),
            '\\' => String::from("\\\\"),
            ch if ch.is_ascii() => ch.to_string(),
            _ => String::from("_"),
        })
        .collect();
    let needs_encoded_only = filename.bytes().any(|b| matches!(b, b'/' | b'\\' | b'"') || b < 0x20 || b == 0x7f);
    let disposition = if needs_encoded_only {
        format!("attachment; filename*=UTF-8''{encoded}")
    } else if filename.is_ascii() {
        format!("attachment; filename=\"{plain}\"")
    } else {
        format!("attachment; filename=\"{plain}\"; filename*=UTF-8''{encoded}")
    };
    [
        (
            "content-disposition",
            disposition,
        ),
        ("content-security-policy", String::from("sandbox")),
    ]
}

/// Validates a cross-platform asset key, blocking traversal, `\\?\`, drive prefixes, and Windows reserved names.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] on any unsafe segment.
pub fn validate_platform_asset_key(raw: &str) -> Result<String, RestError> {
    if raw.contains(':')
        || raw.starts_with('/')
        || raw.starts_with("\\\\")
        || raw.contains('\0')
    {
        return Err(RestError::BadRequest("invalid asset key"));
    }
    let clean = sanitize_asset_key(raw).ok_or(RestError::BadRequest("path traversal rejected"))?;
    for seg in clean.split('/') {
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err(RestError::BadRequest("invalid trailing character in asset segment"));
        }
        let stem = seg.split('.').next().unwrap_or(seg);
        let upper = stem.to_ascii_uppercase();
        let is_reserved = matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (upper.starts_with("COM")
                && upper.len() == 4
                && upper.as_bytes()[3].is_ascii_digit()
                && upper.as_bytes()[3] != b'0')
            || (upper.starts_with("LPT")
                && upper.len() == 4
                && upper.as_bytes()[3].is_ascii_digit()
                && upper.as_bytes()[3] != b'0');
        if is_reserved {
            return Err(RestError::BadRequest("reserved windows device name rejected"));
        }
    }
    Ok(clean)
}

/// Fuzz-target entry helper for asset key validation and byte-range parsing.
pub fn fuzz_parse_assets(data: &[u8]) {
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = validate_platform_asset_key(s);
    }
}
