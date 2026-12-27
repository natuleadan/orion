//! Unverified JWT shape detection for bearer routing precedence.

use orion_codec::{JsonValue, parse_json};

use crate::jwt::b64url_decode;

/// Returns `true` when `token` is a three-segment JWT whose header decodes to a JSON object.
pub(crate) fn looks_like_jwt(token: &str) -> bool {
    let mut segments = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (segments.next(), segments.next(), segments.next(), segments.next())
    else {
        return false;
    };
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return false;
    }
    let Ok(bytes) = b64url_decode(header) else {
        return false;
    };
    let Ok(text) = core::str::from_utf8(&bytes) else {
        return false;
    };
    matches!(parse_json(text), Ok(JsonValue::Object(_)))
}
