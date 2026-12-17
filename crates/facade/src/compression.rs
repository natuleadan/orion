//! Response compression negotiation (`Accept-Encoding`) and `Vary` maintenance.

use std::collections::BTreeMap;

use crate::route_policies::RoutePolicies;

/// Minimum response size worth compressing (smaller bodies stay identity).
const MIN_COMPRESS_BYTES: usize = 512;

/// Parses an RFC 9110 qvalue into thousandths (`0..=1000`).
fn parse_q_milli(raw: &str) -> Option<u16> {
    let raw = raw.trim();
    if raw == "1" {
        return Some(1_000);
    }
    if raw == "0" {
        return Some(0);
    }
    if raw == "1." {
        return Some(1_000);
    }
    if let Some(fractional) = raw.strip_prefix("1.")
        && fraction_is_zero(fractional)
    {
        return Some(1_000);
    }
    let (whole, fraction) = raw.split_once('.').unwrap_or((raw, ""));
    let mut millis = match whole {
        "0" => 0_u16,
        "1" => 1_000_u16,
        _ => return None,
    };
    if fraction.len() > 3 || (whole == "1" && !fraction_is_zero(fraction)) {
        return None;
    }
    for (index, byte) in fraction.bytes().enumerate() {
        if !byte.is_ascii_digit() {
            return None;
        }
        let shift = 2_u32.saturating_sub(u32::try_from(index).unwrap_or(u32::MAX));
        millis = millis.checked_add(u16::from(byte - b'0') * 10_u16.pow(shift))?;
    }
    (millis <= 1_000).then_some(millis)
}

fn fraction_is_zero(fraction: &str) -> bool {
    !fraction.is_empty() && fraction.len() <= 3 && fraction.bytes().all(|byte| byte == b'0')
}

/// Extracts the `q` parameter of one `Accept-Encoding` item.
fn item_q_milli<'a>(params: impl Iterator<Item = &'a str>) -> Option<u16> {
    let mut quality: Option<u16> = None;
    for param in params {
        if let Some((name, value)) = param.trim().split_once('=')
            && name.trim().eq_ignore_ascii_case("q")
            && quality.is_none()
        {
            quality = Some(parse_q_milli(value)?);
        }
    }
    Some(quality.unwrap_or(1_000))
}

/// Negotiates the response coding for an `Accept-Encoding` header.
///
/// Evaluates `br`, `gzip`, `zstd` and `identity` by quality value with `*`
/// as fallback; `q=0` excludes a coding even under `*`. Only `gzip` has an
/// available encoder, so any other acceptable coding falls back to identity.
fn negotiated_coding(header: Option<&str>) -> Option<&'static str> {
    let header = header?;
    let mut gzip: Option<u16> = None;
    let mut star: Option<u16> = None;
    let mut identity: Option<u16> = None;
    for item in header.split(',').map(str::trim).filter(|part| !part.is_empty()) {
        let mut pieces = item.split(';');
        let coding = pieces.next().unwrap_or("").trim().to_ascii_lowercase();
        let q = item_q_milli(pieces).unwrap_or(0);
        match coding.as_str() {
            "gzip" | "x-gzip" if gzip.is_none() => gzip = Some(q),
            "*" if star.is_none() => star = Some(q),
            "identity" if identity.is_none() => identity = Some(q),
            _ => {}
        }
    }
    let fallback = star.unwrap_or(0);
    let gzip_q = gzip.unwrap_or(fallback);
    let identity_q = identity.unwrap_or(fallback);
    if gzip_q == 0 || gzip_q < identity_q {
        return None;
    }
    Some("gzip")
}

fn ensure_vary_accept_encoding(extra: &mut BTreeMap<String, String>) {
    let existing_key = extra
        .keys()
        .find(|name| name.eq_ignore_ascii_case("vary"))
        .cloned();
    match existing_key {
        Some(key) => {
            if let Some(val) = extra.get_mut(&key)
                && !val
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("accept-encoding"))
            {
                if !val.trim().is_empty() {
                    val.push_str(", ");
                }
                val.push_str("Accept-Encoding");
            }
        }
        None => {
            extra.insert(String::from("vary"), String::from("Accept-Encoding"));
        }
    }
}

/// Compresses `body` with gzip when enabled, negotiated (`q > 0`), and worthwhile.
pub(crate) fn maybe_compress_response(
    policies: Option<&RoutePolicies>,
    status: u16,
    accept_encoding: Option<&str>,
    extra: &mut BTreeMap<String, String>,
    body: Vec<u8>,
) -> Vec<u8> {
    if !policies.is_some_and(|policies| policies.response_compression)
        || !(200..300).contains(&status)
    {
        return body;
    }
    ensure_vary_accept_encoding(extra);
    if body.len() < MIN_COMPRESS_BYTES || negotiated_coding(accept_encoding).is_none() {
        return body;
    }
    if extra.keys().any(|name| name.eq_ignore_ascii_case("content-encoding")) {
        return body;
    }
    extra.insert(String::from("content-encoding"), String::from("gzip"));
    let level = policies.map_or(orion_codec::CompressionLevel::Default, |p| p.compression_level);
    orion_codec::gzip_compress_with_level(&body, level)
}

#[cfg(feature = "resilience")]
impl crate::builder::AppBuilder {
    /// Enables gzip response compression at an explicit effort level.
    #[must_use]
    pub fn with_response_compression_level(
        mut self,
        level: orion_codec::CompressionLevel,
    ) -> Self {
        self.response_compression = true;
        self.compression_level = level;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_encoding_negotiates_by_quality_and_excludes_zero() {
        assert_eq!(negotiated_coding(Some("gzip")), Some("gzip"), "gzip");
        let q1 = negotiated_coding(Some("br, gzip;q=0.8"));
        assert_eq!(q1, Some("gzip"), "q1={q1:?}");
        assert_eq!(negotiated_coding(Some("br;q=0.9, gzip;q=0.5")), Some("gzip"));
        assert_eq!(negotiated_coding(Some("*;q=0.5")), Some("gzip"));
        assert_eq!(negotiated_coding(Some("gzip;q=0")), None);
        assert_eq!(negotiated_coding(Some("gzip;q=0.000")), None);
        assert_eq!(negotiated_coding(Some("*, gzip;q=0")), None);
        assert_eq!(negotiated_coding(Some("xgzip")), None);
        assert_eq!(negotiated_coding(Some("identity")), None);
        assert_eq!(negotiated_coding(Some("zstd")), None);
        assert_eq!(negotiated_coding(Some("br")), None);
        assert_eq!(negotiated_coding(Some("gzip;q=1.000")), Some("gzip"));
        assert_eq!(negotiated_coding(Some("gzip;q=1.5")), None);
        assert_eq!(negotiated_coding(Some("gzip;q=0.1234")), None);
        assert_eq!(negotiated_coding(None), None);
    }

    #[test]
    fn q_value_parser_handles_rfc9110_bounds() {
        assert_eq!(parse_q_milli("1"), Some(1_000));
        assert_eq!(parse_q_milli("0"), Some(0));
        assert_eq!(parse_q_milli("0.5"), Some(500));
        assert_eq!(parse_q_milli("0.75"), Some(750));
        assert_eq!(parse_q_milli("0.125"), Some(125));
        assert_eq!(parse_q_milli("1.000"), Some(1_000));
        assert_eq!(parse_q_milli("1.0000"), None);
        assert_eq!(parse_q_milli("1.001"), None);
        assert_eq!(parse_q_milli("2"), None);
        assert_eq!(parse_q_milli(""), None);
    }

    #[test]
    fn compression_applies_threshold_policy_and_vary() {
        let policies = RoutePolicies { response_compression: true, ..RoutePolicies::default() };
        let small = vec![b'a'; MIN_COMPRESS_BYTES - 1];
        let mut headers = BTreeMap::new();
        let out = maybe_compress_response(Some(&policies), 200, Some("gzip"), &mut headers, small);
        assert_eq!(out.len(), MIN_COMPRESS_BYTES - 1, "small body stays identity");
        assert_eq!(headers.get("vary").map(String::as_str), Some("Accept-Encoding"));
        assert!(!headers.contains_key("content-encoding"), "no encoding on small body");
        let mut headers = BTreeMap::from([(String::from("vary"), String::from("Origin"))]);
        let body = vec![b'a'; MIN_COMPRESS_BYTES + 64];
        let out = maybe_compress_response(Some(&policies), 200, Some("gzip"), &mut headers, body);
        assert_eq!(headers.get("vary").map(String::as_str), Some("Origin, Accept-Encoding"));
        assert_eq!(headers.get("content-encoding").map(String::as_str), Some("gzip"));
        assert!(out.len() < MIN_COMPRESS_BYTES, "compressed body is smaller");
    }

    #[test]
    fn disabled_policy_or_non_success_status_skips_compression() {
        let policies = RoutePolicies { response_compression: true, ..RoutePolicies::default() };
        let body = vec![b'a'; MIN_COMPRESS_BYTES + 64];
        let mut headers = BTreeMap::new();
        let out = maybe_compress_response(None, 200, Some("gzip"), &mut headers, body.clone());
        assert_eq!(out.len(), body.len(), "no policy keeps identity");
        assert!(headers.is_empty(), "no vary without policy");
        let mut headers = BTreeMap::new();
        let out = maybe_compress_response(Some(&policies), 404, Some("gzip"), &mut headers, body);
        assert!(!headers.contains_key("content-encoding"), "non-2xx not compressed: {out:?}");
    }


    #[test]
    fn response_compression_respects_configured_level() {
        let policies = RoutePolicies { response_compression: true, compression_level: orion_codec::CompressionLevel::Best, ..RoutePolicies::default() };
        let payload = b"orion-compression-level-check-".repeat(40);
        let mut extra = BTreeMap::new();
        let compressed = maybe_compress_response(Some(&policies), 200, Some("gzip"), &mut extra, payload.clone());
        assert_eq!(extra.get("content-encoding").map(String::as_str), Some("gzip"), "level still negotiates gzip");
        assert!(compressed.len() < payload.len(), "best effort output stays compact");
        let decoded = orion_codec::gzip_decompress_bounded(&compressed, payload.len() + 1).expect("roundtrip");
        assert_eq!(decoded, payload, "configured level round-trips the payload");
    }

    #[test]
    fn item_q_milli_parses_gzip() {
        assert_eq!(item_q_milli("gzip;q=0.8".split(';').skip(1)), Some(800));
        assert_eq!(item_q_milli("gzip".split(';').skip(1)), Some(1_000));
    }
}
