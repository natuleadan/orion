//! CSP nonces generated from an injected entropy source (no wall clock, no `std`).

use alloc::format;
use alloc::string::String;

use orion_contracts::EntropySource;
use orion_crypto::encode_base64url;

const NONCE_BYTES: usize = 16;

/// Generates a 16-byte base64url nonce from `source`.
///
/// # Examples
///
/// ```
/// use orion_contracts::test_util::Xoshiro256StarStar;
/// use orion_security::nonce_from_entropy;
///
/// let mut source = Xoshiro256StarStar::from_seed(7);
/// let first = nonce_from_entropy(&mut source);
/// let second = nonce_from_entropy(&mut source);
/// assert_ne!(first, second);
/// ```
#[must_use]
pub fn nonce_from_entropy(source: &mut impl EntropySource) -> String {
    let mut bytes = [0_u8; NONCE_BYTES];
    source.fill_bytes(&mut bytes);
    encode_base64url(&bytes)
}

/// Inserts a nonce into a `script-src` directive of a base CSP string.
///
/// # Examples
///
/// ```
/// use orion_security::render_with_nonce;
///
/// let csp = render_with_nonce("default-src 'self'; script-src 'self'", "abc");
/// assert!(csp.contains("'nonce-abc'"));
/// ```
#[must_use]
pub fn render_with_nonce(base: &str, nonce: &str) -> String {
    if let Some((prefix, rest)) = base.split_once("script-src") {
        let (directive, tail) = rest.split_once(';').unwrap_or((rest, ""));
        let joined = if tail.is_empty() {
            format!("{directive} 'nonce-{nonce}'")
        } else {
            format!("{directive} 'nonce-{nonce}';{tail}")
        };
        format!("{prefix}script-src{joined}")
    } else {
        format!("{base}; script-src 'nonce-{nonce}'")
    }
}

#[cfg(test)]
mod tests {
    use orion_contracts::test_util::Xoshiro256StarStar;

    use super::*;

    #[test]
    fn nonce_golden_is_base64url_and_unique() {
        let mut source = Xoshiro256StarStar::from_seed(9);
        let first = nonce_from_entropy(&mut source);
        let second = nonce_from_entropy(&mut source);
        assert_eq!(first.len(), 22);
        assert_ne!(first, second);
        assert!(!first.contains('+'));
        assert!(!first.contains('/'));
        assert!(!first.contains('='));
    }

    #[test]
    fn nonce_is_inserted_into_script_src() {
        let csp = render_with_nonce("default-src 'self'; script-src 'self'; object-src 'none'", "n");
        assert!(csp.contains("script-src 'self' 'nonce-n'; object-src 'none'"));
    }
}
