//! Response compression negotiation (`Accept-Encoding`) and `Vary` maintenance.

use std::collections::BTreeMap;

use crate::route_policies::RoutePolicies;

/// Minimum response size worth compressing (smaller bodies stay identity).
const MIN_COMPRESS_BYTES: usize = 512;

fn parse_q_milli(raw: &str) -> Option<u16> {
    let (whole, fraction) = raw.split_once('.').unwrap_or((raw, ""));
    let mut millis = match whole {
        "0" => 0_u16,
        "1" => 1_000_u16,
        _ => return None,
    };
    for (index, byte) in fraction.bytes().take(3).enumerate() {
        if !byte.is_ascii_digit() {
            return None;
        }
        let shift = 2_u32.saturating_sub(u32::try_from(index).unwrap_or(u32::MAX));
        millis = millis.checked_add(u16::from(byte - b'0') * 10_u16.pow(shift))?;
    }
    (millis <= 1_000).then_some(millis)
}

fn item_q_milli<'a>(params: impl Iterator<Item = &'a str>) -> Option<u16> {
    for param in params {
        if let Some(raw) = param.trim().strip_prefix("q=").or_else(|| param.trim().strip_prefix("Q=")) {
            return parse_q_milli(raw.trim());
        }
    }
    Some(1_000)
}

fn accepts_gzip(header: Option<&str>) -> bool {
    let Some(header) = header else {
        return false;
    };
    let mut gzip_q: Option<u16> = None;
    let mut star_q: Option<u16> = None;
    for item in header.split(',').map(str::trim).filter(|part| !part.is_empty()) {
        let mut pieces = item.split(';');
        let coding = pieces.next().unwrap_or("").trim();
        let Some(q) = item_q_milli(pieces) else {
            continue;
        };
        if coding.eq_ignore_ascii_case("gzip") {
            gzip_q = Some(q);
        } else if coding == "*" {
            star_q = Some(q);
        }
    }
    gzip_q.or(star_q).unwrap_or(0) > 0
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
    if body.len() < MIN_COMPRESS_BYTES || !accepts_gzip(accept_encoding) {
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
    fn accept_encoding_respects_q_zero_and_exact_coding() {
        assert!(accepts_gzip(Some("gzip")));
        assert!(accepts_gzip(Some("br, gzip;q=0.8")));
        assert!(accepts_gzip(Some("*;q=0.5")));
        assert!(!accepts_gzip(Some("gzip;q=0")));
        assert!(!accepts_gzip(Some("gzip;q=0.000")));
        assert!(!accepts_gzip(Some("*, gzip;q=0")));
        assert!(!accepts_gzip(Some("xgzip")));
        assert!(!accepts_gzip(None));
    }

    #[test]
    fn vary_header_merges_without_duplicates() {
        let mut extra = BTreeMap::from([(String::from("vary"), String::from("Origin"))]);
        ensure_vary_accept_encoding(&mut extra);
        assert_eq!(extra.get("vary").map(String::as_str), Some("Origin, Accept-Encoding"));
        ensure_vary_accept_encoding(&mut extra);
        assert_eq!(extra.get("vary").map(String::as_str), Some("Origin, Accept-Encoding"));
    }

    #[test]
    fn response_compression_respects_configured_level() {
        let mut policies = RoutePolicies::new();
        policies.response_compression = true;
        policies.compression_level = orion_codec::CompressionLevel::Best;
        let payload = b"orion-compression-level-check-".repeat(40);
        let mut extra = BTreeMap::new();
        let compressed = maybe_compress_response(
            Some(&policies),
            200,
            Some("gzip"),
            &mut extra,
            payload.clone(),
        );
        assert_eq!(extra.get("content-encoding").map(String::as_str), Some("gzip"));
        assert_eq!(
            orion_codec::gzip_decompress_bounded(&compressed, 4096).expect("decompress"),
            payload
        );
    }
}
