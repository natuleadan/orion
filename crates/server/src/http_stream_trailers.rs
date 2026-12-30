//! RFC 9110 HTTP response trailer validation and chunked wire formatting.

use std::collections::{BTreeMap, BTreeSet};

use orion_contracts::{DomainError, ErrorKind};

use crate::http_chunked::is_forbidden_trailer_name;

/// Parses the declared `Trailer:` response header into a validated lowercase allowlist.
///
/// # Errors
///
/// Returns [`DomainError`] (`InvalidInput`) when any declared trailer token is forbidden
/// by RFC 9110 or syntactically invalid.
pub(crate) fn parse_declared_trailers(
    headers: &BTreeMap<String, String>,
    max_trailers: usize,
) -> Result<BTreeSet<String>, DomainError> {
    let mut allowed = BTreeSet::new();
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("trailer") {
            continue;
        }
        for raw_token in value.split(',') {
            let token = raw_token.trim().to_ascii_lowercase();
            if token.is_empty() {
                continue;
            }
            if is_forbidden_trailer_name(&token)
                || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "TRAILER_FORBIDDEN",
                    "forbidden or invalid trailer header name",
                ));
            }
            allowed.insert(token);
            if allowed.len() > max_trailers {
                return Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "TRAILER_LIMIT_EXCEEDED",
                    "declared trailer count exceeds limit",
                ));
            }
        }
    }
    Ok(allowed)
}

/// Validates and formats a chunked trailer block (`0\r\n<k>: <v>\r\n...\r\n`).
///
/// # Errors
///
/// Returns [`DomainError`] (`InvalidInput`) if any trailer was not declared in `Trailer:`,
/// is forbidden by RFC 9110, contains control characters, or exceeds `max_bytes`.
pub(crate) fn format_chunked_trailers(
    declared: &BTreeSet<String>,
    trailers: &BTreeMap<String, String>,
    max_trailers: usize,
    max_bytes: usize,
) -> Result<Vec<u8>, DomainError> {
    if trailers.len() > max_trailers {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "TRAILER_LIMIT_EXCEEDED",
            "trailer count exceeds limit",
        ));
    }
    let mut out = String::from("0\r\n");
    for (raw_name, value) in trailers {
        let name = raw_name.trim().to_ascii_lowercase();
        if !declared.contains(&name) || is_forbidden_trailer_name(&name) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "TRAILER_UNDECLARED",
                "trailer header was not declared or is forbidden",
            ));
        }
        if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "TRAILER_VALUE_INVALID",
                "trailer value contains control characters",
            ));
        }
        out.push_str(&name);
        out.push_str(": ");
        out.push_str(value.trim());
        out.push_str("\r\n");
        if out.len().saturating_add(2) > max_bytes {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "TRAILER_BYTES_EXCEEDED",
                "trailer block exceeds maximum byte budget",
            ));
        }
    }
    out.push_str("\r\n");
    Ok(out.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::{format_chunked_trailers, parse_declared_trailers};
    use std::collections::BTreeMap;

    #[test]
    fn validates_declared_trailers_and_rejects_forbidden_or_undeclared() {
        let mut head = BTreeMap::new();
        head.insert(String::from("Trailer"), String::from("X-Checksum, Server-Timing"));
        let declared = parse_declared_trailers(&head, 8).expect("valid Trailer header");
        let mut trailers = BTreeMap::new();
        trailers.insert(String::from("X-Checksum"), String::from("sha256=abc"));
        let wire = format_chunked_trailers(&declared, &trailers, 8, 1024).expect("format ok");
        assert_eq!(wire, b"0\r\nx-checksum: sha256=abc\r\n\r\n");

        let mut undeclared = BTreeMap::new();
        undeclared.insert(String::from("X-Other"), String::from("1"));
        assert!(format_chunked_trailers(&declared, &undeclared, 8, 1024).is_err());

        let mut bad_head = BTreeMap::new();
        bad_head.insert(String::from("Trailer"), String::from("Set-Cookie"));
        assert!(parse_declared_trailers(&bad_head, 8).is_err());
    }
}
