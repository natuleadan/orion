//! Small connection helpers: close-token detection and rejection version.

use std::collections::BTreeMap;

use crate::http_io::ResponseVersion;
use crate::pipeline::HttpKeepAliveBuffer;

pub(crate) fn header_requests_close(headers: &BTreeMap<String, String>) -> bool {
    // Header names are lower-cased during parsing, so the direct lookup is exact.
    headers.get("connection").is_some_and(|value| value.split(',').any(|token| token.trim().eq_ignore_ascii_case("close")))
}

/// Chooses the response version for a parse-time rejection (`HTTP/1.0` only when the buffer marked it).
pub(crate) fn rejection_version_for(
    buffer: &HttpKeepAliveBuffer,
    err: &orion_contracts::DomainError,
) -> ResponseVersion {
    let _ = err;
    buffer.last_http10()
}
