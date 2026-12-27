//! Outbound header sanitization shared by redirect emitters and HTTP clients.

use alloc::borrow::Cow;
use alloc::string::String;

use crate::error::SecurityError;
use crate::headers::{reject_bidi, reject_crlf};

/// Validates and neutralizes values written to outbound response headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(clippy::exhaustive_structs, reason = "stateless sanitization policy")]
pub struct HeaderSanitize;

impl HeaderSanitize {
    /// Rejects values unsafe for a `Location` response header.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError`] on control bytes, Bidi overrides, encoded CRLF
    /// sequences, or a scheme-relative target.
    pub fn validate_location(value: &str) -> Result<&str, SecurityError> {
        reject_crlf(value)?;
        reject_bidi(value)?;
        let lowered = value.to_ascii_lowercase();
        if value.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
            || lowered.contains("%0d")
            || lowered.contains("%0a")
            || lowered.starts_with("//")
            || !lowered.starts_with("http://")
                && !lowered.starts_with("https://")
                && !lowered.starts_with('/')
        {
            return Err(SecurityError::InvalidUrl);
        }
        Ok(value)
    }

    /// Borrowing variant of [`Self::sanitize_component`]: returns the input
    /// untouched when no character needs removal, otherwise sanitizes.
    #[must_use]
    pub fn sanitize_component_cow(value: &str) -> Cow<'_, str> {
        let needs_filter = value.chars().any(|character| character.is_control() || is_bidi(character));
        let needs_encoded = ["%0d", "%0D", "%0a", "%0A"].iter().any(|encoded| value.contains(encoded));
        if needs_filter || needs_encoded {
            Cow::Owned(Self::sanitize_component(value))
        } else {
            Cow::Borrowed(value)
        }
    }

    /// Removes control bytes, Bidi overrides and encoded CRLF from a component.
    #[must_use]
    pub fn sanitize_component(value: &str) -> String {
        let filtered: String = value
            .chars()
            .filter(|character| !character.is_control() && !is_bidi(*character))
            .collect();
        let mut out = filtered;
        for encoded in ["%0d", "%0D", "%0a", "%0A"] {
            out = out.replace(encoded, "");
        }
        out
    }
}

fn is_bidi(character: char) -> bool {
    matches!(
        character,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

#[cfg(test)]
mod tests {
    use super::HeaderSanitize;

    #[test]
    fn location_rejects_injection_and_sanitizes_components() {
        assert!(HeaderSanitize::validate_location("https://ok.example/a").is_ok());
        assert!(HeaderSanitize::validate_location("https://ok.example/%0d%0aX:1").is_err());
        assert!(HeaderSanitize::validate_location("//evil.example").is_err());
        assert!(HeaderSanitize::validate_location("https://ok.example/\u{202e}").is_err());
        assert!(HeaderSanitize::validate_location("https://ok.example/\u{061c}").is_err());
        let clean = HeaderSanitize::sanitize_component("ok\r\nexample%0d%0a\u{202e}");
        assert_eq!(clean, "okexample");
    }

    #[test]
    fn cow_sanitize_borrows_clean_values_and_matches_owned_output() {
        use alloc::borrow::Cow;
        let clean = HeaderSanitize::sanitize_component_cow("application/json");
        assert!(matches!(clean, Cow::Borrowed("application/json")), "clean value borrows without allocating");
        for dirty in ["ok\r\nexample%0d%0a\u{202e}", "a%0Ab", "x\u{200e}y", "tab\tinside"] {
            let cow = HeaderSanitize::sanitize_component_cow(dirty);
            assert_eq!(cow.as_ref(), HeaderSanitize::sanitize_component(dirty).as_str(), "cow matches owned for {dirty:?}");
        }
    }
}
