//! Canonical HTTP-to-HTTPS redirect response shared by every transport layer.

use crate::router::https_redirect_location;

/// Builds the canonical HTTP-to-HTTPS redirect once for every transport layer.
#[must_use]
pub fn https_redirect_response(
    host: &str,
    path_and_query: &str,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let target = https_redirect_location(host, path_and_query);
    (
        308,
        vec![
            (String::from("Location"), target),
            (
                String::from("Strict-Transport-Security"),
                String::from("max-age=31536000"),
            ),
            (String::from("Cache-Control"), String::from("no-store")),
        ],
        Vec::new(),
    )
}
