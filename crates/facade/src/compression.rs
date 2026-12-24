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
/// Evaluates the `available` codings (consumer-registered plus builtin
/// `gzip`) and `identity` by quality value with `*` as fallback; `q=0`
/// excludes a coding even under `*`, and identity wins when its q is higher.
fn negotiated_coding(header: Option<&str>, available: &[String]) -> Option<String> {
    let header = header?;
    let mut explicit: Vec<(String, u16)> = Vec::new();
    let mut star: Option<u16> = None;
    let mut identity: Option<u16> = None;
    for item in header.split(',').map(str::trim).filter(|part| !part.is_empty()) {
        let mut pieces = item.split(';');
        let coding = pieces.next().unwrap_or("").trim().to_ascii_lowercase();
        let q = item_q_milli(pieces).unwrap_or(0);
        match coding.as_str() {
            "*" if star.is_none() => star = Some(q),
            "identity" if identity.is_none() => identity = Some(q),
            "x-gzip" if available.iter().any(|token| token == "gzip") && !explicit.iter().any(|(t, _)| t == "gzip") => explicit.push((String::from("gzip"), q)),
            _ if !coding.is_empty() && !explicit.iter().any(|(t, _)| t == &coding) => explicit.push((coding, q)),
            _ => {}
        }
    }
    let fallback = star.unwrap_or(0);
    let identity_q = identity.unwrap_or(fallback);
    let mut best: Option<(u16, String)> = None;
    for token in available {
        let q = explicit.iter().find(|(t, _)| t == token).map_or(fallback, |(_, q)| *q);
        if q > 0 && best.as_ref().is_none_or(|(best_q, _)| q > *best_q) {
            best = Some((q, token.clone()));
        }
    }
    let (best_q, token) = best?;
    if best_q < identity_q { None } else { Some(token) }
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

/// Whether a `Cache-Control` value carries the `no-transform` directive.
fn cache_control_has_token(value: Option<&str>, token: &str) -> bool {
    value.is_some_and(|v| {
        v.split(',')
            .any(|part| part.trim().split('=').next().unwrap_or("").trim().eq_ignore_ascii_case(token))
    })
}

/// Whether the response media type is already compressed or not worth it.
fn content_type_denied(extra: &BTreeMap<String, String>) -> bool {
    let Some(content_type) = extra
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.as_str())
    else {
        return false;
    };
    let mime = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    mime == "text/event-stream"
        || mime.starts_with("image/png")
        || mime.starts_with("image/jpeg")
        || mime.starts_with("image/gif")
        || mime.starts_with("image/webp")
        || mime.starts_with("image/avif")
        || mime.starts_with("video/")
        || mime.starts_with("audio/")
        || mime == "application/zip"
        || mime == "application/gzip"
        || mime == "application/x-gzip"
        || mime == "application/zstd"
        || mime == "application/x-bzip2"
}

/// Compresses `body` with the negotiated coding when enabled and worthwhile.
///
/// Skips `Range` requests, `no-transform` directives, already-encoded
/// bodies, denied media types, and bodies at or below the configured
/// threshold; the `Content-Encoding` header is inserted only when the
/// compressed form is strictly smaller.
pub(crate) fn maybe_compress_response(
    policies: Option<&RoutePolicies>,
    status: u16,
    accept_encoding: Option<&str>,
    request_cache_control: Option<&str>,
    request_range: Option<&str>,
    extra: &mut BTreeMap<String, String>,
    body: Vec<u8>,
) -> Vec<u8> {
    if !policies.is_some_and(|policies| policies.response_compression)
        || !(200..300).contains(&status)
        || (204..=206).contains(&status)
    {
        return body;
    }
    ensure_vary_accept_encoding(extra);
    if request_range.is_some()
        || cache_control_has_token(request_cache_control, "no-transform")
        || cache_control_has_token(extra.get("cache-control").map(String::as_str), "no-transform")
    {
        return body;
    }
    let threshold = policies
        .and_then(|policies| policies.gzip_threshold_bytes)
        .unwrap_or(MIN_COMPRESS_BYTES);
    if body.len() < threshold {
        return body;
    }
    if extra.keys().any(|name| name.eq_ignore_ascii_case("content-encoding")) {
        return body;
    }
    if content_type_denied(extra) {
        return body;
    }
    let mut available: Vec<String> = policies.map_or_else(Vec::new, |p| p.response_encoders.0.iter().map(|(token, _)| token.clone()).collect());
    available.push(String::from("gzip"));
    available.push(String::from("deflate"));
    let Some(coding) = negotiated_coding(accept_encoding, &available) else {
        return body;
    };
    let compressed = if coding == "gzip" || coding == "deflate" {
        let level = policies.map_or(orion_codec::CompressionLevel::Default, |p| p.compression_level);
        if coding == "gzip" {
            orion_codec::gzip_compress_with_level(&body, level)
        } else {
            orion_codec::deflate_compress_with_level(&body, level)
        }
    } else {
        let encoder = policies.and_then(|p| p.response_encoders.0.iter().find(|(token, _)| token == &coding).map(|(_, f)| std::sync::Arc::clone(f)));
        let Some(encoder) = encoder else { return body };
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| encoder(&body))) {
            Ok(Some(bytes)) => bytes,
            _ => return body,
        }
    };
    if compressed.is_empty() || compressed.len() >= body.len() {
        return body;
    }
    extra.insert(String::from("content-encoding"), coding.clone());
    // A strong validator minted for the plain body no longer
    // describes the compressed representation: replace it with a
    // weak validator derived from the compressed bytes.
    if let Some((key, _old)) = extra.iter().find(|(name, _)| name.eq_ignore_ascii_case("etag")).map(|(k, v)| (k.clone(), v.clone())) {
        let digest = orion_crypto::sha256(&compressed);
        let mut tag = String::with_capacity(20);
        tag.push_str("W/\"");
        for byte in digest.iter().take(8) {
            let _ = core::fmt::Write::write_fmt(&mut tag, format_args!("{byte:02x}"));
        }
        let _ = core::fmt::Write::write_fmt(&mut tag, format_args!("-{coding}\""));
        extra.insert(key, tag);
    }
    compressed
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
        let gzip_only = [String::from("gzip")];
        let neg = |header: Option<&str>| negotiated_coding(header, &gzip_only).is_some_and(|s| s == "gzip");
        assert!(neg(Some("gzip")), "gzip");
        assert!(neg(Some("br, gzip;q=0.8")), "q1");
        assert!(neg(Some("br;q=0.9, gzip;q=0.5")), "unavailable br ignored");
        assert!(neg(Some("*;q=0.5")), "star fallback");
        assert!(!neg(Some("gzip;q=0")), "zero excluded");
        assert!(!neg(Some("gzip;q=0.000")), "zero excluded");
        assert!(!neg(Some("*, gzip;q=0")), "explicit zero beats star");
        assert!(!neg(Some("xgzip")), "unknown token");
        assert!(!neg(Some("identity")), "identity only");
        assert!(!neg(Some("zstd")), "unregistered coding");
        assert!(!neg(Some("br")), "unregistered coding");
        assert!(neg(Some("gzip;q=1.000")), "full quality");
        assert!(!neg(Some("gzip;q=1.5")), "invalid quality");
        assert!(!neg(Some("gzip;q=0.1234")), "invalid quality");
        assert!(!neg(None), "no header");
        // Registered codings participate by q-value, in order on ties.
        let with_br = [String::from("br"), String::from("gzip")];
        assert_eq!(negotiated_coding(Some("br, gzip;q=0.8"), &with_br).as_deref(), Some("br"));
        assert_eq!(negotiated_coding(Some("br;q=0.2, gzip;q=0.9"), &with_br).as_deref(), Some("gzip"));
        assert_eq!(negotiated_coding(Some("*;q=0.5"), &with_br).as_deref(), Some("br"), "first registered wins star tie");
        assert_eq!(negotiated_coding(Some("br;q=0, gzip"), &with_br).as_deref(), Some("gzip"), "registered zero excluded");
        assert_eq!(negotiated_coding(Some("identity;q=0.9, br;q=0.1"), &with_br), None, "identity wins when higher");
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
        let out = maybe_compress_response(Some(&policies), 200, Some("gzip"), None, None, &mut headers, small);
        assert_eq!(out.len(), MIN_COMPRESS_BYTES - 1, "small body stays identity");
        assert_eq!(headers.get("vary").map(String::as_str), Some("Accept-Encoding"));
        assert!(!headers.contains_key("content-encoding"), "no encoding on small body");
        let mut headers = BTreeMap::from([(String::from("vary"), String::from("Origin"))]);
        let body = vec![b'a'; MIN_COMPRESS_BYTES + 64];
        let out = maybe_compress_response(Some(&policies), 200, Some("gzip"), None, None, &mut headers, body);
        assert_eq!(headers.get("vary").map(String::as_str), Some("Origin, Accept-Encoding"));
        assert_eq!(headers.get("content-encoding").map(String::as_str), Some("gzip"));
        assert!(out.len() < MIN_COMPRESS_BYTES, "compressed body is smaller");
    }

    #[test]
    fn deflate_is_a_builtin_coding() {
        let policies = RoutePolicies { response_compression: true, ..RoutePolicies::default() };
        let body = vec![b'a'; MIN_COMPRESS_BYTES + 64];
        let mut headers = BTreeMap::new();
        let out = maybe_compress_response(Some(&policies), 200, Some("deflate"), None, None, &mut headers, body.clone());
        assert_eq!(headers.get("content-encoding").map(String::as_str), Some("deflate"));
        assert!(out.len() < body.len(), "deflate output is smaller");
        assert_eq!(out[0], 0x78, "zlib header byte for the deflate coding");
        // gzip still wins when the client prefers it.
        let mut headers = BTreeMap::new();
        let _ = maybe_compress_response(Some(&policies), 200, Some("deflate;q=0.4, gzip;q=0.9"), None, None, &mut headers, body);
        assert_eq!(headers.get("content-encoding").map(String::as_str), Some("gzip"));
    }

    #[test]
    fn disabled_policy_or_non_success_status_skips_compression() {
        let policies = RoutePolicies { response_compression: true, ..RoutePolicies::default() };
        let body = vec![b'a'; MIN_COMPRESS_BYTES + 64];
        let mut headers = BTreeMap::new();
        let out = maybe_compress_response(None, 200, Some("gzip"), None, None, &mut headers, body.clone());
        assert_eq!(out.len(), body.len(), "no policy keeps identity");
        assert!(headers.is_empty(), "no vary without policy");
        let mut headers = BTreeMap::new();
        let out = maybe_compress_response(Some(&policies), 404, Some("gzip"), None, None, &mut headers, body);
        assert!(!headers.contains_key("content-encoding"), "non-2xx not compressed: {out:?}");
    }


    #[test]
    fn response_compression_respects_configured_level() {
        let policies = RoutePolicies { response_compression: true, compression_level: orion_codec::CompressionLevel::Best, ..RoutePolicies::default() };
        let payload = b"orion-compression-level-check-".repeat(40);
        let mut extra = BTreeMap::new();
        let compressed = maybe_compress_response(Some(&policies), 200, Some("gzip"), None, None, &mut extra, payload.clone());
        assert_eq!(extra.get("content-encoding").map(String::as_str), Some("gzip"), "level still negotiates gzip");
        assert!(compressed.len() < payload.len(), "best effort output stays compact");
        let decoded = orion_codec::gzip_decompress_bounded(&compressed, payload.len() + 1).expect("roundtrip");
        assert_eq!(decoded, payload, "configured level round-trips the payload");
    }

    #[test]
    fn range_no_transform_partial_denied_type_and_ratio_guard_skip() {
        let policies = RoutePolicies { response_compression: true, ..RoutePolicies::default() };
        let body = vec![b'a'; 1024];
        let mut headers = BTreeMap::new();
        let out = maybe_compress_response(Some(&policies), 200, Some("gzip"), None, Some("bytes=0-1"), &mut headers, body.clone());
        assert_eq!(out, body, "Range requests stay identity");
        assert!(!headers.contains_key("content-encoding"));
        let mut headers = BTreeMap::new();
        let out = maybe_compress_response(Some(&policies), 200, Some("gzip"), Some("public, no-transform"), None, &mut headers, body.clone());
        assert_eq!(out, body, "request no-transform stays identity");
        let mut headers = BTreeMap::from([(String::from("cache-control"), String::from("no-transform"))]);
        let out = maybe_compress_response(Some(&policies), 200, Some("gzip"), None, None, &mut headers, body.clone());
        assert_eq!(out, body, "response no-transform stays identity");
        let mut headers = BTreeMap::new();
        let out = maybe_compress_response(Some(&policies), 206, Some("gzip"), None, Some("bytes=0-1"), &mut headers, body.clone());
        assert_eq!(out, body, "206 partial content is never gzipped");
        let mut headers = BTreeMap::from([(String::from("content-type"), String::from("image/png"))]);
        let out = maybe_compress_response(Some(&policies), 200, Some("gzip"), None, None, &mut headers, body);
        assert_eq!(out.len(), 1024, "already-compressed media stays identity");
        assert!(!headers.contains_key("content-encoding"));
        let mut state = 0x2545_F491_u32;
        let noise: Vec<u8> = (0..1024).map(|_| { state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223); u8::try_from((state >> 24) & 0xff).expect("masked byte") }).collect();
        let mut headers = BTreeMap::new();
        let out = maybe_compress_response(Some(&policies), 200, Some("gzip"), None, None, &mut headers, noise.clone());
        assert_eq!(out, noise, "ratio guard serves identity when gzip would grow the body");
        assert!(!headers.contains_key("content-encoding"), "no encoding header on identity");
    }

    #[test]
    fn compression_replaces_strong_etag_with_weak_gzip_tag() {
        let policies = RoutePolicies { response_compression: true, ..RoutePolicies::default() };
        let body = vec![b'a'; MIN_COMPRESS_BYTES + 64];
        let mut headers = BTreeMap::from([(String::from("etag"), String::from("\"plain-tag\""))]);
        let _out = maybe_compress_response(Some(&policies), 200, Some("gzip"), None, None, &mut headers, body);
        let etag = headers.get("etag").expect("etag kept");
        assert!(etag.starts_with("W/\""), "strong etag weakened on compression: {etag}");
        assert!(etag.ends_with("-gzip\""), "gzip suffix marks the coding: {etag}");
        assert!(!etag.contains("plain-tag"), "plain validator replaced");
    }

    #[test]
    fn registered_consumer_encoder_negotiates_and_declines_safely() {
        use std::sync::Arc;
        let shrink = |body: &[u8]| -> Option<Vec<u8>> { if body.len() > 512 { Some(vec![0x62, 0x72]) } else { None } };
        let policies = RoutePolicies {
            response_compression: true,
            response_encoders: crate::route_policies::CodingEncoders::from_vec(vec![(
                String::from("br"),
                Arc::new(shrink),
            )]),
            ..RoutePolicies::default()
        };
        let body = vec![b'a'; MIN_COMPRESS_BYTES + 64];
        let mut headers = BTreeMap::from([(String::from("etag"), String::from("\"plain\""))]);
        let out = maybe_compress_response(Some(&policies), 200, Some("br"), None, None, &mut headers, body.clone());
        assert_eq!(headers.get("content-encoding").map(String::as_str), Some("br"), "registered coding applied");
        assert_eq!(out, vec![0x62, 0x72], "consumer encoder bytes served");
        assert!(headers.get("etag").expect("etag").ends_with("-br\""), "etag suffix follows coding");
        // Declining encoder and panicking encoder both fall back to identity.
        let decline = RoutePolicies {
            response_compression: true,
            response_encoders: crate::route_policies::CodingEncoders::from_vec(vec![(
                String::from("br"),
                Arc::new(|_body: &[u8]| -> Option<Vec<u8>> { None }),
            )]),
            ..RoutePolicies::default()
        };
        let mut headers = BTreeMap::new();
        let out = maybe_compress_response(Some(&decline), 200, Some("br"), None, None, &mut headers, body.clone());
        assert_eq!(out, body, "declined encoding stays identity");
        assert!(!headers.contains_key("content-encoding"));
        let empty = RoutePolicies {
            response_compression: true,
            response_encoders: crate::route_policies::CodingEncoders::from_vec(vec![(
                String::from("br"),
                Arc::new(|_body: &[u8]| -> Option<Vec<u8>> { Some(Vec::new()) }),
            )]),
            ..RoutePolicies::default()
        };
        let mut headers = BTreeMap::new();
        let out = maybe_compress_response(Some(&empty), 200, Some("br"), None, None, &mut headers, body.clone());
        assert_eq!(out, body, "empty encoder output degrades to identity");
        assert!(!headers.contains_key("content-encoding"));
        let panics = RoutePolicies {
            response_compression: true,
            response_encoders: crate::route_policies::CodingEncoders::from_vec(vec![(
                String::from("br"),
                Arc::new(|_body: &[u8]| -> Option<Vec<u8>> { panic!("consumer encoder fault") }),
            )]),
            ..RoutePolicies::default()
        };
        let mut headers = BTreeMap::new();
        let out = maybe_compress_response(Some(&panics), 200, Some("br"), None, None, &mut headers, body);
        assert_eq!(out.len(), MIN_COMPRESS_BYTES + 64, "panicking encoder degrades to identity");
        assert!(!headers.contains_key("content-encoding"));
    }

    #[test]
    fn item_q_milli_parses_gzip() {
        assert_eq!(item_q_milli("gzip;q=0.8".split(';').skip(1)), Some(800));
        assert_eq!(item_q_milli("gzip".split(';').skip(1)), Some(1_000));
    }
}
