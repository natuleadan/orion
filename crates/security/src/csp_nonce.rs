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
    let token = format!("'nonce-{nonce}'");
    let mut directives: alloc::vec::Vec<String> = base
        .split(';')
        .map(str::trim)
        .filter(|directive| !directive.is_empty())
        .map(String::from)
        .collect();
    let mut found = false;
    for directive in &mut directives {
        let Some((name, _)) = directive.split_once(char::is_whitespace) else {
            if directive.eq_ignore_ascii_case("script-src") {
                directive.push(' ');
                directive.push_str(&token);
                found = true;
            }
            continue;
        };
        if name.eq_ignore_ascii_case("script-src") {
            if !directive.split_whitespace().any(|part| part == token) {
                directive.push(' ');
                directive.push_str(&token);
            }
            found = true;
        }
    }
    if !found {
        directives.push(format!("script-src {token}"));
    }
    directives.join("; ")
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

    #[test]
    fn nonce_respects_exact_directive_boundaries_and_is_not_duplicated() {
        let csp = render_with_nonce(
            "default-src 'self'; script-src-elem 'self'; script-src-attr 'none'; script-src 'self'",
            "abc",
        );
        assert!(csp.contains("script-src-elem 'self'"), "suffix directive untouched: {csp}");
        assert!(csp.contains("script-src-attr 'none'"), "attr directive untouched: {csp}");
        assert!(csp.contains("script-src 'self' 'nonce-abc'"), "exact directive gets nonce: {csp}");
        let again = render_with_nonce(&csp, "abc");
        assert_eq!(again.matches("'nonce-abc'").count(), 1, "nonce not duplicated: {again}");
        let missing = render_with_nonce("default-src 'self'", "xyz");
        assert_eq!(missing, "default-src 'self'; script-src 'nonce-xyz'");
        let empty = render_with_nonce("script-src", "q");
        assert_eq!(empty, "script-src 'nonce-q'");
    }
}
