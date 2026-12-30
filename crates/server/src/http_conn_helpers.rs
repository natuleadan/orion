//! Small connection helpers: close-token detection and rejection version.

use std::collections::BTreeMap;

use crate::http_io::ResponseVersion;
use crate::pipeline::HttpKeepAliveBuffer;

pub(crate) fn header_requests_close(headers: &BTreeMap<String, String>) -> bool {
    // Header names are lower-cased during parsing, so the direct lookup is exact.
    headers.get("connection").is_some_and(|value| value.split(',').any(|token| token.trim().eq_ignore_ascii_case("close")))
}

/// Number of keep-alive requests processed before yielding cooperatively.
pub(crate) const COOP_YIELD_INTERVAL: usize = 16;

/// Maximum retained capacity of the per-connection response-head scratch buffer.
const HEAD_SCRATCH_RETAIN_CAP: usize = 4 * 1024;

/// High-water mark above which `head_scratch` is trimmed back to `HEAD_SCRATCH_RETAIN_CAP`.
const HEAD_SCRATCH_HIGH_WATER: usize = 16 * 1024;

/// Chooses the response version for a parse-time rejection (`HTTP/1.0` only when the buffer marked it).
pub(crate) fn rejection_version_for(
    buffer: &HttpKeepAliveBuffer,
    err: &orion_contracts::DomainError,
) -> ResponseVersion {
    let _ = err;
    buffer.last_http10()
}

/// Trims an oversized response-head scratch buffer after serving a large head.
pub(crate) fn trim_head_scratch(scratch: &mut String) {
    scratch.clear();
    if scratch.capacity() > HEAD_SCRATCH_HIGH_WATER {
        scratch.shrink_to(HEAD_SCRATCH_RETAIN_CAP);
    }
}

/// Yields cooperatively every `COOP_YIELD_INTERVAL` requests on a persistent connection.
pub(crate) async fn maybe_yield_keepalive(request_count: usize) {
    if (request_count + 1).is_multiple_of(COOP_YIELD_INTERVAL) {
        tokio::task::yield_now().await;
    }
}

/// Rejects a new request on an open keep-alive socket with `503` when `ClosingBehavior::Reject503` is active.
pub(crate) async fn maybe_reject_closing_503<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    targets: &crate::http_targets::ConnectionTargets,
    log_capture: Option<&crate::access_log::LogCapture>,
    started: std::time::Instant,
    response_version: ResponseVersion,
) -> Option<crate::http_io::ConnectionDisposition> {
    if !(targets.cancellation.is_cancelled()
        && targets.policies.closing_behavior == crate::server_config::ClosingBehavior::Reject503)
    {
        return None;
    }
    let err = orion_contracts::DomainError::new(
        orion_contracts::ErrorKind::Unavailable,
        "SERVER_CLOSING",
        "server is shutting down",
    );
    crate::request_hooks::emit_pre_dispatch_rejection(targets.hooks.as_ref(), None, 503, &err);
    crate::access_log::reject_observed_with_version(
        stream,
        targets.policies.access_log.as_ref(),
        log_capture,
        started,
        503,
        &err,
        targets.transport_security,
        response_version,
        targets.policies.telemetry_gate,
    )
    .await;
    Some(crate::http_io::ConnectionDisposition::Close)
}
