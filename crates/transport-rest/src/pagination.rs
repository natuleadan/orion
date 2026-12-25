//! Policy-driven pagination extraction: offset, page, and signed-cursor
//! modes over a strict validated window, plus whitelist sort parsing.
//!
//! The default [`PaginationQuery`]
//! extractor keeps the historical offset-only behaviour. Handlers that
//! opt into a [`PaginationPolicy`] call
//! [`extract_pagination_with_policy`] explicitly.

use std::collections::BTreeMap;

use orion_contracts::PageRequest;
use orion_crypto::{hmac_sha256, verify_hmac_sha256};

use crate::error::RestError;
use crate::request_extractor::PaginationQuery;
use crate::http_types::HttpRequest;
use crate::router::parse_query_strict;

/// How the pagination window is derived from query parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum PaginationMode {
    /// `offset` + `limit` only (default, unchanged).
    #[default]
    OffsetOnly,
    /// `page` + `limit` (offset derived); a present `cursor` wins.
    Page,
    /// Signed cursor token carries the offset; absent cursor is page one.
    SignedCursor,
}

/// Handler-supplied pagination configuration for
/// [`extract_pagination_with_policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PaginationPolicy {
    /// Window derivation mode.
    pub mode: PaginationMode,
    /// Client-facing sort fields allowed in the `sort` parameter. An
    /// empty whitelist rejects any `sort` parameter (fail-closed).
    pub sort_whitelist: Vec<String>,
    /// HMAC key for signed cursors (required by `SignedCursor` mode and
    /// by a present cursor in `Page` mode; never optional there).
    pub cursor_key: Option<[u8; 32]>,
    /// Maximum accepted `limit` value.
    pub max_limit: u64,
    /// Maximum accepted `offset` value.
    pub max_offset: u64,
}

impl Default for PaginationPolicy {
    fn default() -> Self {
        Self {
            mode: PaginationMode::OffsetOnly,
            sort_whitelist: Vec::new(),
            cursor_key: None,
            max_limit: PaginationQuery::MAX_LIMIT,
            max_offset: orion_contracts::MAX_OFFSET,
        }
    }
}

impl PaginationPolicy {
    /// Replaces the maximum accepted pagination limit.
    #[must_use]
    pub const fn with_max_limit(mut self, max_limit: u64) -> Self {
        self.max_limit = max_limit;
        self
    }

    /// Replaces the maximum accepted pagination offset.
    #[must_use]
    pub const fn with_max_offset(mut self, max_offset: u64) -> Self {
        self.max_offset = max_offset;
        self
    }

    /// Offset-only policy (the historical default window).
    #[must_use]
    pub fn offset_only() -> Self {
        Self::default()
    }

    /// Page-number policy.
    #[must_use]
    pub fn page() -> Self {
        Self {
            mode: PaginationMode::Page,
            ..Self::default()
        }
    }

    /// Signed-cursor policy with the HMAC `key`.
    #[must_use]
    pub fn signed_cursor(key: [u8; 32]) -> Self {
        Self {
            mode: PaginationMode::SignedCursor,
            sort_whitelist: Vec::new(),
            cursor_key: Some(key),
            max_limit: PaginationQuery::MAX_LIMIT,
            max_offset: orion_contracts::MAX_OFFSET,
        }
    }

    /// Restricts the `sort` parameter to `fields` (client-facing names).
    #[must_use]
    pub fn with_sort_whitelist(mut self, fields: &[&str]) -> Self {
        self.sort_whitelist = fields.iter().map(|field| String::from(*field)).collect();
        self
    }
}

const CURSOR_MAC_DOMAIN: &[u8] = b"orion:cursor:v1\0";
const MAX_CURSOR_TOKEN_BYTES: usize = 4_096;

fn bad_request(message: &'static str) -> RestError {
    RestError::BadRequest(message)
}

fn parse_u64_param(params: &BTreeMap<String, String>, name: &str) -> Result<Option<u64>, RestError> {
    match params.get(name) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<u64>()
            .map(Some)
            .map_err(|_err| bad_request("invalid pagination parameter")),
    }
}

enum DecodedCursor {
    Offset(u64),
    Keyset(orion_contracts::KeysetCursor),
}

fn cursor_offset(key: &[u8; 32], token: &str) -> Result<DecodedCursor, RestError> {
    if token.len() > MAX_CURSOR_TOKEN_BYTES {
        return Err(bad_request("invalid cursor"));
    }
    let (payload_hex, tag_hex) = token.split_once('.').ok_or_else(|| bad_request("invalid cursor"))?;
    let canonical = |part: &str| {
        part.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    if !canonical(payload_hex) || !canonical(tag_hex) {
        return Err(bad_request("invalid cursor"));
    }
    let payload = decode_hex(payload_hex).ok_or_else(|| bad_request("invalid cursor"))?;
    let tag_bytes = decode_hex(tag_hex).ok_or_else(|| bad_request("invalid cursor"))?;
    let tag: [u8; 32] = tag_bytes
        .try_into()
        .map_err(|_err| bad_request("invalid cursor"))?;
    let mut message = Vec::with_capacity(CURSOR_MAC_DOMAIN.len() + payload.len());
    message.extend_from_slice(CURSOR_MAC_DOMAIN);
    message.extend_from_slice(&payload);
    if !verify_hmac_sha256(key, &message, &tag) {
        return Err(bad_request("invalid cursor"));
    }
    if payload.len() == 17 && payload[0] == KEYSET_CURSOR_VERSION {
        let created: [u8; 8] = payload[1..9]
            .try_into()
            .map_err(|_err| bad_request("invalid cursor"))?;
        let id: [u8; 8] = payload[9..17]
            .try_into()
            .map_err(|_err| bad_request("invalid cursor"))?;
        return Ok(DecodedCursor::Keyset(orion_contracts::KeysetCursor::new(
            u64::from_le_bytes(created),
            u64::from_le_bytes(id),
        )));
    }
    let raw: [u8; 8] = payload
        .try_into()
        .map_err(|_err| bad_request("invalid cursor"))?;
    Ok(DecodedCursor::Offset(u64::from_le_bytes(raw)))
}

/// Payload version byte for keyset cursors (v2); v1 payloads are the bare
/// eight offset bytes with no version prefix.
pub(crate) const KEYSET_CURSOR_VERSION: u8 = 2;

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let high = hex_value(bytes[index])?;
        let low = hex_value(bytes[index + 1])?;
        out.push(high * 16 + low);
        index += 2;
    }
    Some(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn parse_sorts(
    params: &BTreeMap<String, String>,
    whitelist: &[String],
) -> Result<Vec<(String, bool)>, RestError> {
    let Some(raw) = params.get("sort") else {
        return Ok(Vec::new());
    };
    if whitelist.is_empty() {
        return Err(bad_request("sort is not allowed by this policy"));
    }
    let mut sorts: Vec<(String, bool)> = Vec::new();
    for token in raw.split(',') {
        let token = token.trim();
        if token.is_empty() {
            return Err(bad_request("invalid sort parameter"));
        }
        let (descending, field) = match token.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, token),
        };
        if field.is_empty() || !whitelist.iter().any(|allowed| allowed == field) {
            return Err(bad_request("sort field is not allowed by this policy"));
        }
        if !sorts.iter().any(|(existing, _)| existing == field) {
            sorts.push((String::from(field), descending));
        }
    }
    Ok(sorts)
}

/// Signs a cursor payload exactly like the data layer
/// (`orion:cursor:v1` domain, `<payload_hex>.<tag_hex>`); kept next to
/// verification so both halves drift together or not at all.
#[must_use]
pub fn sign_cursor_payload(key: &[u8], payload: &[u8]) -> String {
    let mut message = Vec::with_capacity(CURSOR_MAC_DOMAIN.len() + payload.len());
    message.extend_from_slice(CURSOR_MAC_DOMAIN);
    message.extend_from_slice(payload);
    let tag = hmac_sha256(key, &message);
    let encode = |bytes: &[u8]| {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            let _ = write!(out, "{byte:02x}");
        }
        out
    };
    format!("{}.{}", encode(payload), encode(&tag))
}

/// Extracts a validated pagination window under `policy`.
///
/// Precedence: a present `cursor` wins over `page`, which wins over
/// `offset`. Limits and offsets obey the shared strict bounds
/// (`limit` 1..=1000 by default window rules, offset capped by
/// [`orion_contracts::MAX_OFFSET`]).
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] for malformed parameters, a sort
/// field outside the whitelist, an unsigned/invalid cursor, or a
/// signed-cursor mode without a configured key.
pub fn extract_pagination_with_policy(
    request: &HttpRequest,
    policy: &PaginationPolicy,
) -> Result<PaginationQuery, RestError> {
    let params = parse_query_strict(request.query())?;
    let limit = parse_u64_param(&params, "limit")?.unwrap_or(PaginationQuery::DEFAULT_LIMIT);
    if limit == 0 {
        return Err(bad_request("pagination limit must be at least 1"));
    }
    if limit > policy.max_limit {
        return Err(bad_request("pagination limit exceeds maximum page size"));
    }
    let sorts = parse_sorts(&params, &policy.sort_whitelist)?;
    let cursor_present = params.get("cursor").is_some_and(|value| !value.is_empty());
    let mut keyset: Option<orion_contracts::KeysetCursor> = None;
    let offset = if cursor_present || policy.mode == PaginationMode::SignedCursor {
        if cursor_present {
            let key = policy
                .cursor_key
                .as_ref()
                .ok_or_else(|| bad_request("signed cursor is not configured"))?;
            match cursor_offset(key, params.get("cursor").map_or("", String::as_str))? {
                DecodedCursor::Offset(offset) => offset,
                DecodedCursor::Keyset(cursor) => {
                    keyset = Some(cursor);
                    0
                }
            }
        } else {
            0
        }
    } else if policy.mode == PaginationMode::Page && params.contains_key("page") {
        let page = parse_u64_param(&params, "page")?.unwrap_or(1);
        if page == 0 {
            return Err(bad_request("invalid pagination page"));
        }
        page.checked_sub(1)
            .and_then(|index| index.checked_mul(limit))
            .ok_or_else(|| bad_request("invalid pagination page"))?
    } else {
        parse_u64_param(&params, "offset")?.unwrap_or(PaginationQuery::DEFAULT_OFFSET)
    };
    let page_number = if policy.mode == PaginationMode::Page && !cursor_present {
        parse_u64_param(&params, "page")?.filter(|page| *page > 0)
    } else {
        None
    };
    if offset > policy.max_offset {
        return Err(bad_request("pagination offset exceeds maximum"));
    }
    let window = PageRequest::new(offset, limit, policy.max_limit)
        .map_err(|_err| bad_request("invalid pagination parameters"))?;
    Ok(PaginationQuery::from_parts(window, page_number, sorts, keyset))
}

/// Signs a keyset cursor payload (version byte + the two `u64` fields,
/// little-endian) with the same domain separation as offset cursors.
#[must_use]
pub fn sign_keyset_payload(key: &[u8], cursor: orion_contracts::KeysetCursor) -> String {
    let mut payload = Vec::with_capacity(17);
    payload.push(KEYSET_CURSOR_VERSION);
    payload.extend_from_slice(&cursor.created_at.to_le_bytes());
    payload.extend_from_slice(&cursor.id.to_le_bytes());
    sign_cursor_payload(key, &payload)
}

#[cfg(test)]
mod tests {
    use super::{
        PaginationMode, PaginationPolicy, extract_pagination_with_policy, sign_cursor_payload,
    };
    use crate::request_extractor::run_extractor;

    fn request(query: &str) -> crate::http_types::HttpRequest {
        crate::http_types::HttpRequest::new(crate::method::HttpMethod::Get, "/items", query, &[], b"", 0)
    }

    #[test]
    fn page_mode_derives_offset_and_rejects_overflow() {
        let policy = PaginationPolicy::page();
        let page = extract_pagination_with_policy(&request("page=2&limit=20"), &policy).expect("page window");
        assert_eq!(page.offset(), 20);
        assert_eq!(page.page(), Some(2));
        assert!(extract_pagination_with_policy(&request("page=0"), &policy).is_err());
        assert!(extract_pagination_with_policy(&request("page=abc"), &policy).is_err());
        assert!(extract_pagination_with_policy(&request("page=18446744073709551615&limit=20"), &policy).is_err(), "overflow rejected, not wrapped");
        assert!(extract_pagination_with_policy(&request("page=922337203685477582&limit=20"), &policy).is_err(), "wrapping would land on offset 4 under the cap; checked math must still reject");
        assert!(extract_pagination_with_policy(&request("offset=100001"), &policy).is_err(), "offset cap enforced");
        // Default extractor keeps offset-only behaviour.
        let legacy = run_extractor::<crate::request_extractor::PaginationQuery>(&request("offset=5&limit=10")).expect("legacy");
        assert_eq!(legacy.offset(), 5);
    }

    #[test]
    fn sort_parsing_enforces_whitelist_and_dedups() {
        let policy = PaginationPolicy::page().with_sort_whitelist(&["name", "created_at"]);
        let parsed = extract_pagination_with_policy(&request("sort=name,-created_at,name"), &policy).expect("sorts");
        assert_eq!(
            parsed.sorts(),
            &[("name".to_owned(), false), ("created_at".to_owned(), true)],
            "order kept, duplicates dropped"
        );
        assert!(extract_pagination_with_policy(&request("sort=-password"), &policy).is_err());
        assert!(extract_pagination_with_policy(&request("sort=name"), &PaginationPolicy::page()).is_err(), "empty whitelist rejects sort");
    }

    #[test]
    fn signed_cursor_roundtrips_offsets_and_rejects_tampering() {
        let key = [7u8; 32];
        let policy = PaginationPolicy::signed_cursor(key);
        let token = sign_cursor_payload(&key, &40u64.to_le_bytes());
        let parsed = extract_pagination_with_policy(&request(&format!("cursor={token}&limit=5")), &policy).expect("cursor window");
        assert_eq!(parsed.offset(), 40);
        let first_page = extract_pagination_with_policy(&request("limit=5"), &policy).expect("absent cursor is page one");
        assert_eq!(first_page.offset(), 0);
        let mut tampered = token.clone();
        tampered.replace_range(0..1, "f");
        assert!(extract_pagination_with_policy(&request(&format!("cursor={tampered}")), &policy).is_err(), "tampered cursor rejected");
        let keyless = PaginationPolicy { mode: PaginationMode::SignedCursor, ..Default::default() };
        assert!(extract_pagination_with_policy(&request(&format!("cursor={token}")), &keyless).is_err(), "keyless signed mode rejected");
        // Cursor wins over page when both are present.
        let mut page_policy = PaginationPolicy::page();
        page_policy.cursor_key = Some(key);
        let both = extract_pagination_with_policy(&request(&format!("cursor={token}&page=3&limit=5")), &page_policy).expect("cursor precedence");
        assert_eq!(both.offset(), 40);
    }

    #[test]
    fn keyset_cursor_roundtrips_through_extraction() {
        use super::sign_keyset_payload;
        let key = [3u8; 32];
        let policy = PaginationPolicy::signed_cursor(key);
        let token = sign_keyset_payload(&key, orion_contracts::KeysetCursor::new(100, 7));
        let parsed = extract_pagination_with_policy(&request(&format!("cursor={token}&limit=5")), &policy).expect("keyset window");
        assert_eq!(parsed.keyset(), Some(orion_contracts::KeysetCursor::new(100, 7)));
        assert_eq!(parsed.offset(), 0);
        let mut tampered = token;
        tampered.replace_range(0..1, "f");
        assert!(extract_pagination_with_policy(&request(&format!("cursor={tampered}")), &policy).is_err());
    }

    #[test]
    fn policy_caps_replace_the_fixed_window_bounds() {
        let tight_limit = PaginationPolicy::default().with_max_limit(5);
        assert!(extract_pagination_with_policy(&request("limit=10"), &tight_limit).is_err(), "limit above policy cap rejected");
        assert!(extract_pagination_with_policy(&request("limit=5"), &tight_limit).is_ok(), "limit at cap accepted");
        let tight_offset = PaginationPolicy::default().with_max_offset(5);
        assert!(extract_pagination_with_policy(&request("offset=10"), &tight_offset).is_err(), "offset above policy cap rejected");
        assert!(extract_pagination_with_policy(&request("offset=100001"), &PaginationPolicy::default()).is_err(), "default offset cap still enforced");
    }
}
