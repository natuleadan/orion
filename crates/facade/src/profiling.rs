//! On-demand profiling diagnostics. The backtrace text endpoint
//! (`/_profile`) stays behind the `profiling` feature; the
//! consumer-supplied capture port ([`ProfileCapturePort`]) is
//! always available and its `debug/pprof` routes activate only
//! when a port is configured on the application.
//!
//! Served only by the admin listener at `GET /_profile`: captures one
//! backtrace snapshot of the current task/thread on request and renders it
//! as plain text. Nothing is sampled continuously, and no profiling
//! dependency is pulled in — the snapshot comes from `std::backtrace`.
//! Enabling the feature is an explicit operational decision because symbol
//! names in a backtrace describe the host binary. The admin listener has
//! no authentication of its own: only enable this behind a private bind
//! or equivalent network control.

use orion_contracts::DomainError;

/// Output format requested from a [`ProfileCapturePort`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProfileFormat {
    /// Flame-graph SVG rendering.
    Flamegraph,
    /// `google-pprof` protobuf profile bytes.
    Protobuf,
}

/// Consumer-supplied profile capture wired into the admin listener.
///
/// The framework serves the results at `GET /debug/pprof/profile`
/// (protobuf) and `GET /debug/pprof/flamegraph` (SVG) on the admin
/// listener only when a port is configured via
/// `AppBuilder::with_profiler` (or an `AdminRuntimeConfig`
/// carrying one). Captures are bounded by the framework
/// (`seconds` is validated to `1..=30`) and share the admin
/// profile cooldown.
pub trait ProfileCapturePort: Send + Sync {
    /// Captures one profile of the running process.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the capture cannot be produced;
    /// the admin listener maps it to a generic `500` without
    /// leaking the detail.
    fn capture_profile(&self, format: ProfileFormat, seconds: u32) -> Result<Vec<u8>, DomainError>;
}

/// Maximum rendered profile body size in bytes (truncated at a char boundary).
pub const PROFILE_MAX_BYTES: usize = 16 * 1024;

/// Captures one backtrace snapshot and renders it as bounded plain text.
#[must_use]
pub fn capture_backtrace_text() -> String {
    let rendered = std::backtrace::Backtrace::force_capture().to_string();
    truncate_text(&rendered, PROFILE_MAX_BYTES)
}

fn truncate_text(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return String::from(text);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 32);
    out.push_str(&text[..end]);
    out.push_str("\n... (truncated)\n");
    out
}

/// Renders the admin `/_profile` response for one request.
///
/// `GET` captures a snapshot (`200`); any other method is refused (`405`).
#[must_use]
pub fn render_profile_response(method: &str) -> (u16, Vec<u8>) {
    if !method.eq_ignore_ascii_case("GET") {
        return (405, b"{\"error\":\"method not allowed\"}".to_vec());
    }
    (200, capture_backtrace_text().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::{PROFILE_MAX_BYTES, capture_backtrace_text, render_profile_response, truncate_text};

    #[test]
    fn profile_response_captures_for_get_and_refuses_other_methods() {
        let (status, body) = render_profile_response("GET");
        assert_eq!(status, 200);
        assert!(!body.is_empty(), "snapshot rendered");
        assert!(body.len() <= PROFILE_MAX_BYTES + 32, "bounded body: {}", body.len());
        let (status, _) = render_profile_response("POST");
        assert_eq!(status, 405, "only GET captures a profile");
    }

    #[test]
    fn backtrace_text_is_bounded_and_truncates_on_char_boundary() {
        let text = capture_backtrace_text();
        assert!(!text.is_empty(), "force-captured snapshot is non-empty");
        let mut long = "\u{e9}".repeat(100);
        long.push_str("tail");
        let truncated = truncate_text(&long, 51);
        assert!(truncated.len() <= 51 + 32, "truncated near the cap: {}", truncated.len());
        assert!(truncated.ends_with("... (truncated)\n"), "truncation marked");
        assert_eq!(truncate_text("short", 64), "short", "short text untouched");
    }
}
