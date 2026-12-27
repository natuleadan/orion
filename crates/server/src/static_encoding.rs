//! `Accept-Encoding` negotiation for precompressed static variants.

/// Returns acceptable precompressed codings ordered by client preference.
///
/// Ties preserve the server preference order `br`, `gzip`, `zstd`. Honors
/// quality values, `q=0` exclusions and the `*` wildcard; an empty result
/// means no compressed variant is acceptable (serve the original file).
pub(super) fn negotiate_encodings(header: Option<&str>) -> Vec<&'static str> {
    let Some(header) = header.map(str::trim).filter(|value| !value.is_empty()) else {
        return Vec::new();
    };
    let mut br_q: Option<u16> = None;
    let mut gzip_q: Option<u16> = None;
    let mut zstd_q: Option<u16> = None;
    let mut star_q: Option<u16> = None;
    for part in header.split(',') {
        let mut segments = part.split(';');
        let coding = segments.next().unwrap_or("").trim().to_ascii_lowercase();
        if coding.is_empty() {
            continue;
        }
        let mut quality: Option<u16> = Some(1000);
        for param in segments {
            if let Some((name, value)) = param.split_once('=')
                && name.trim().eq_ignore_ascii_case("q")
            {
                quality = parse_quality(value);
            }
        }
        let Some(quality) = quality else {
            continue;
        };
        match coding.as_str() {
            "br" => br_q = Some(quality),
            "gzip" => gzip_q = Some(quality),
            "zstd" => zstd_q = Some(quality),
            "*" => star_q = Some(quality),
            _ => {}
        }
    }
    let wildcard = star_q.unwrap_or(0);
    let effective = [
        ("br", br_q.unwrap_or(wildcard)),
        ("gzip", gzip_q.unwrap_or(wildcard)),
        ("zstd", zstd_q.unwrap_or(wildcard)),
    ];
    let mut candidates: Vec<(&'static str, u16)> = effective
        .into_iter()
        .filter(|(_, quality)| *quality > 0)
        .collect();
    candidates.sort_by_key(|(_, quality)| std::cmp::Reverse(*quality));
    candidates.into_iter().map(|(coding, _)| coding).collect()
}

/// Parses an RFC 9110 qvalue into thousandths (`0..=1000`).
fn parse_quality(raw: &str) -> Option<u16> {
    let raw = raw.trim();
    if raw == "1" {
        return Some(1000);
    }
    if raw == "0" {
        return Some(0);
    }
    if let Some(fractional) = raw.strip_prefix("1.")
        && !fractional.is_empty()
        && fractional.len() <= 3
        && fractional.bytes().all(|byte| byte == b'0')
    {
        return Some(1000);
    }
    let fractional = raw.strip_prefix("0.")?;
    if fractional.is_empty() || fractional.len() > 3 || !fractional.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let mut value = 0_u16;
    for byte in fractional.bytes() {
        value = value * 10 + u16::from(byte - b'0');
    }
    for _ in fractional.len()..3 {
        value *= 10;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::negotiate_encodings;

    #[test]
    fn negotiates_preference_and_honors_qvalues() {
        assert!(negotiate_encodings(None).is_empty(), "no header serves original");
        assert_eq!(negotiate_encodings(Some("gzip")), vec!["gzip"], "gzip accepted");
        assert_eq!(negotiate_encodings(Some("br, gzip")), vec!["br", "gzip"], "br preferred on ties");
        assert_eq!(negotiate_encodings(Some("gzip;q=0.9, br;q=0.1")), vec!["gzip", "br"], "higher q wins");
        assert_eq!(negotiate_encodings(Some("br;q=0, gzip")), vec!["gzip"], "q=0 excludes br");
        assert!(negotiate_encodings(Some("br;q=0, gzip;q=0")).is_empty(), "both excluded");
        assert_eq!(negotiate_encodings(Some("*")), vec!["br", "gzip", "zstd"], "wildcard enables all");
        assert_eq!(negotiate_encodings(Some("br;q=0, *")), vec!["gzip", "zstd"], "wildcard skips excluded br");
        assert!(negotiate_encodings(Some("identity")).is_empty(), "identity only");
        assert!(negotiate_encodings(Some("br;q=bogus")).is_empty(), "invalid q ignored");
        assert_eq!(negotiate_encodings(Some("gzip;q=1.000, zstd;q=0.5")), vec!["gzip", "zstd"], "q=1.000 valid");
        assert_eq!(negotiate_encodings(Some("zstd, gzip")), vec!["gzip", "zstd"], "tie keeps server order");
    }
}
