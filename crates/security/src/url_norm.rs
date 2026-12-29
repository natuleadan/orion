//! RFC 3986 URL path dot-segment normalization and RFC 3492 / UTS #46 IDNA host
//! normalization for SSRF defense (`#![no_std]` + `alloc`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::SecurityError;
use crate::headers::{contains_bidi_control, has_crlf_or_nul};

const MAX_DNS_LABEL_LEN: usize = 63;
const MAX_DNS_HOST_LEN: usize = 253;

const PUNY_BASE: u32 = 36;
const PUNY_TMIN: u32 = 1;
const PUNY_TMAX: u32 = 26;
const PUNY_SKEW: u32 = 38;
const PUNY_DAMP: u32 = 700;
const PUNY_INITIAL_BIAS: u32 = 72;
const PUNY_INITIAL_N: u32 = 128;

/// Normalizes a hostname to lowercase ASCII for SSRF and allowlist checks.
///
/// Maps IDNA label separators (`U+3002`, `U+FF0E`, `U+FF61`) to `.`, rejects
/// forbidden characters, percent-encoded octets, bidi/control characters,
/// malformed `xn--` Punycode labels, and non-LDH DNS labels.
///
/// # Errors
///
/// Returns [`SecurityError::InvalidUrl`] or [`SecurityError::BidiForbidden`] on
/// malformed, overlong, or obfuscated hostnames.
pub fn normalize_host_ascii(raw_host: &str) -> Result<String, SecurityError> {
    if raw_host.is_empty() || has_crlf_or_nul(raw_host) {
        return Err(SecurityError::InvalidUrl);
    }
    if contains_bidi_control(raw_host) {
        return Err(SecurityError::BidiForbidden);
    }
    // IPv6 bracketed literal or bare IPv6 address passes through lowercased if pure ASCII.
    if raw_host.contains(':') {
        if !raw_host.is_ascii()
            || raw_host
                .bytes()
                .any(|b| !(b.is_ascii_hexdigit() || matches!(b, b':' | b'.')))
        {
            return Err(SecurityError::InvalidUrl);
        }
        return Ok(raw_host.to_ascii_lowercase());
    }

    // Map RFC 3490 / UTS #46 ideographic/fullwidth label separators to ASCII '.'.
    let mut mapped = String::with_capacity(raw_host.len());
    for ch in raw_host.chars() {
        match ch {
            '\u{3002}' | '\u{FF0E}' | '\u{FF61}' => mapped.push('.'),
            '\u{0000}'..='\u{0020}' | '\u{007F}' | '%' | '@' | '/' | '\\' | '?' | '#' => {
                return Err(SecurityError::InvalidUrl);
            }
            other => mapped.push(other),
        }
    }

    let trimmed = mapped.strip_suffix('.').unwrap_or(&mapped);
    if trimmed.is_empty() || trimmed.len() > MAX_DNS_HOST_LEN || trimmed.ends_with('.') {
        return Err(SecurityError::InvalidUrl);
    }

    let mut out_labels = Vec::new();
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err(SecurityError::InvalidUrl);
        }
        let ascii_label = normalize_label(label)?;
        if ascii_label.len() > MAX_DNS_LABEL_LEN {
            return Err(SecurityError::InvalidUrl);
        }
        out_labels.push(ascii_label);
    }
    let normalized = out_labels.join(".");
    if normalized.len() > MAX_DNS_HOST_LEN {
        return Err(SecurityError::InvalidUrl);
    }
    Ok(normalized)
}

fn normalize_label(label: &str) -> Result<String, SecurityError> {
    if label.is_ascii() {
        let lower = label.to_ascii_lowercase();
        if let Some(encoded) = lower.strip_prefix("xn--") {
            let decoded = punycode_decode_label(encoded)?;
            if decoded.is_empty()
                || decoded.is_ascii()
                || decoded.chars().any(is_forbidden_decoded_char)
                || punycode_encode_label(&decoded)? != encoded
            {
                return Err(SecurityError::InvalidUrl);
            }
        }
        validate_ldh_label(&lower)?;
        return Ok(lower);
    }

    // Non-ASCII U-label: Unicode-lowercase chars, reject forbidden Unicode chars, encode as `xn--`.
    let mut u_label = String::with_capacity(label.len());
    for ch in label.chars() {
        for folded in ch.to_lowercase() {
            if is_forbidden_decoded_char(folded) {
                return Err(SecurityError::InvalidUrl);
            }
            u_label.push(folded);
        }
    }
    let encoded = punycode_encode_label(&u_label)?;
    let mut a_label = String::with_capacity(4 + encoded.len());
    a_label.push_str("xn--");
    a_label.push_str(&encoded);
    validate_ldh_label(&a_label)?;
    Ok(a_label)
}

fn validate_ldh_label(label: &str) -> Result<(), SecurityError> {
    if label.is_empty()
        || label.len() > MAX_DNS_LABEL_LEN
        || label.starts_with('-')
        || label.ends_with('-')
    {
        return Err(SecurityError::InvalidUrl);
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(SecurityError::InvalidUrl);
    }
    Ok(())
}

fn is_forbidden_decoded_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            ' ' | '\t' | '\n' | '\r' | '/' | '\\' | '?' | '#' | '@' | ':' | '%' | '.' | '\u{3002}'
                | '\u{FF0E}'
                | '\u{FF61}'
        )
        || contains_bidi_control(ch.encode_utf8(&mut [0_u8; 4]))
}

/// Decodes an RFC 3492 Punycode label payload (after stripping the `xn--` prefix).
///
/// # Errors
///
/// Returns [`SecurityError::InvalidUrl`] on invalid digits, overflow, or overlong output.
pub fn punycode_decode_label(input: &str) -> Result<String, SecurityError> {
    if input.is_empty() || input.len() > MAX_DNS_LABEL_LEN || !input.is_ascii() {
        return Err(SecurityError::InvalidUrl);
    }
    let mut output: Vec<char> = Vec::new();
    let (basic, rest) = match input.rfind('-') {
        Some(pos) => (&input[..pos], &input[pos + 1..]),
        None => ("", input),
    };
    if basic.len() > MAX_DNS_LABEL_LEN {
        return Err(SecurityError::InvalidUrl);
    }
    for b in basic.bytes() {
        if !b.is_ascii() {
            return Err(SecurityError::InvalidUrl);
        }
        output.push(char::from(b));
    }

    let mut n = PUNY_INITIAL_N;
    let mut i = 0_u32;
    let mut bias = PUNY_INITIAL_BIAS;
    let bytes = rest.as_bytes();
    let mut idx = 0_usize;

    while idx < bytes.len() {
        let old_i = i;
        let mut weight = 1_u32;
        let mut k = PUNY_BASE;
        loop {
            let Some(&b) = bytes.get(idx) else {
                return Err(SecurityError::InvalidUrl);
            };
            idx += 1;
            let digit = decode_puny_digit(b).ok_or(SecurityError::InvalidUrl)?;
            i = digit
                .checked_mul(weight)
                .and_then(|v| i.checked_add(v))
                .ok_or(SecurityError::InvalidUrl)?;
            let threshold = if k <= bias {
                PUNY_TMIN
            } else if k >= bias + PUNY_TMAX {
                PUNY_TMAX
            } else {
                k - bias
            };
            if digit < threshold {
                break;
            }
            weight = weight
                .checked_mul(PUNY_BASE - threshold)
                .ok_or(SecurityError::InvalidUrl)?;
            k = k.checked_add(PUNY_BASE).ok_or(SecurityError::InvalidUrl)?;
        }
        let next_len = u32::try_from(output.len() + 1).map_err(|_e| SecurityError::InvalidUrl)?;
        let pass = if old_i == 0 {
            BiasPass::Initial
        } else {
            BiasPass::Subsequent
        };
        bias = adapt_bias(i - old_i, next_len, pass);
        n = n.checked_add(i / next_len).ok_or(SecurityError::InvalidUrl)?;
        i %= next_len;
        let ch = char::from_u32(n).ok_or(SecurityError::InvalidUrl)?;
        let insert_at = usize::try_from(i).map_err(|_e| SecurityError::InvalidUrl)?;
        if insert_at > output.len() || output.len() >= MAX_DNS_LABEL_LEN {
            return Err(SecurityError::InvalidUrl);
        }
        output.insert(insert_at, ch);
        i = i.checked_add(1).ok_or(SecurityError::InvalidUrl)?;
    }

    Ok(output.into_iter().collect())
}

/// Encodes a Unicode label into RFC 3492 Punycode (without the `xn--` prefix).
///
/// # Errors
///
/// Returns [`SecurityError::InvalidUrl`] on overflow or overlong label.
pub fn punycode_encode_label(input: &str) -> Result<String, SecurityError> {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::new();
    for &ch in &chars {
        if ch.is_ascii() {
            out.push(ch);
        }
    }
    let basic_len = u32::try_from(out.len()).map_err(|_e| SecurityError::InvalidUrl)?;
    let mut handled = basic_len;
    if basic_len > 0 {
        out.push('-');
    }

    let total_len = u32::try_from(chars.len()).map_err(|_e| SecurityError::InvalidUrl)?;
    let mut n = PUNY_INITIAL_N;
    let mut delta = 0_u32;
    let mut bias = PUNY_INITIAL_BIAS;

    while handled < total_len {
        let min_cp = chars
            .iter()
            .map(|&c| u32::from(c))
            .filter(|&cp| cp >= n)
            .min()
            .ok_or(SecurityError::InvalidUrl)?;
        delta = (min_cp - n)
            .checked_mul(handled + 1)
            .and_then(|v| delta.checked_add(v))
            .ok_or(SecurityError::InvalidUrl)?;
        n = min_cp;

        for &ch in &chars {
            let cp = u32::from(ch);
            if cp < n {
                delta = delta.checked_add(1).ok_or(SecurityError::InvalidUrl)?;
            } else if cp == n {
                let mut q = delta;
                let mut k = PUNY_BASE;
                loop {
                    let threshold = if k <= bias {
                        PUNY_TMIN
                    } else if k >= bias + PUNY_TMAX {
                        PUNY_TMAX
                    } else {
                        k - bias
                    };
                    if q < threshold {
                        break;
                    }
                    let digit = threshold + ((q - threshold) % (PUNY_BASE - threshold));
                    out.push(encode_puny_digit(digit)?);
                    q = (q - threshold) / (PUNY_BASE - threshold);
                    k = k.checked_add(PUNY_BASE).ok_or(SecurityError::InvalidUrl)?;
                }
                out.push(encode_puny_digit(q)?);
                let pass = if handled == basic_len {
                    BiasPass::Initial
                } else {
                    BiasPass::Subsequent
                };
                bias = adapt_bias(delta, handled + 1, pass);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1).ok_or(SecurityError::InvalidUrl)?;
        n = n.checked_add(1).ok_or(SecurityError::InvalidUrl)?;
    }

    if out.len() > MAX_DNS_LABEL_LEN {
        return Err(SecurityError::InvalidUrl);
    }
    Ok(out)
}

/// Resolves RFC 3986 §5.2.4 dot-segments (`.` and `..`) in a URL path.
#[must_use]
pub fn remove_dot_segments(path: &str) -> String {
    let trailing_slash = path.ends_with('/')
        || path.ends_with("/.")
        || path.ends_with("/..")
        || path == "."
        || path == "..";
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = stack.pop();
            }
            other => stack.push(other),
        }
    }
    let mut out = String::from("/");
    out.push_str(&stack.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    out
}

fn decode_puny_digit(b: u8) -> Option<u32> {
    match b {
        b'a'..=b'z' => Some(u32::from(b - b'a')),
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'0'..=b'9' => Some(u32::from(b - b'0') + 26),
        _ => None,
    }
}

fn encode_puny_digit(d: u32) -> Result<char, SecurityError> {
    let byte = match d {
        0..=25 => b'a' + u8::try_from(d).map_err(|_e| SecurityError::InvalidUrl)?,
        26..=35 => b'0' + u8::try_from(d - 26).map_err(|_e| SecurityError::InvalidUrl)?,
        _ => return Err(SecurityError::InvalidUrl),
    };
    Ok(char::from(byte))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BiasPass {
    Initial,
    Subsequent,
}

const fn adapt_bias(mut delta: u32, num_points: u32, pass: BiasPass) -> u32 {
    delta = match pass {
        BiasPass::Initial => delta / PUNY_DAMP,
        BiasPass::Subsequent => delta / 2,
    };
    delta += delta / num_points;
    let mut k = 0_u32;
    while delta > ((PUNY_BASE - PUNY_TMIN) * PUNY_TMAX) / 2 {
        delta /= PUNY_BASE - PUNY_TMIN;
        k += PUNY_BASE;
    }
    k + (((PUNY_BASE - PUNY_TMIN + 1) * delta) / (delta + PUNY_SKEW))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_idna_punycode_fullwidth_dots_and_dot_segments() {
        assert_eq!(punycode_encode_label("münchen").expect("enc"), "mnchen-3ya");
        assert_eq!(punycode_decode_label("mnchen-3ya").expect("dec"), "münchen");
        assert_eq!(
            normalize_host_ascii("MÜNCHEN.Example").expect("idna upper"),
            "xn--mnchen-3ya.example"
        );
        assert_eq!(
            normalize_host_ascii("127\u{3002}0\u{FF0E}0\u{FF61}1").expect("fullwidth dots"),
            "127.0.0.1"
        );
        assert!(normalize_host_ascii("bad%20host.example").is_err());
        assert!(normalize_host_ascii("xn--localhost-").is_err());
        assert!(normalize_host_ascii("xn--bad_puny!").is_err());
        assert_eq!(remove_dot_segments("/a/b/../c/./d"), "/a/c/d");

        let ssrf = crate::ssrf::SsrfPolicy::default();
        assert!(ssrf.validate_url("https://127\u{3002}0\u{FF0E}0\u{FF61}1/").is_err());
        assert!(ssrf.validate_url("https://localhost\u{3002}/").is_err());
        assert!(ssrf.validate_url("https://xn--localhost-/").is_err());
    }
}
