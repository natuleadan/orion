//! Code-first sovereign server configuration (no YAML/TOML wiring).
//!
//! `HostSettings` is built 100% in Rust; the TOML loader only fills
//! deployment parameters with precedence `CLI > ORION_* > profile > base`.

use std::net::SocketAddr;
#[cfg(unix)]
use std::path::PathBuf;

use orion_contracts::{DomainError, ErrorKind};
#[cfg(feature = "rest")]
use orion_transport_rest::server::ReadPhaseTimeout;

fn config_failure(code: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, code, "invalid server configuration")
}

/// Transport listener selected at composition time.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerListener {
    /// TCP socket address (e.g. `127.0.0.1:8080`).
    Tcp(String),
    /// Unix domain socket path.
    Unix(String),
    /// UDP socket address (HTTP/3 opt-in).
    Udp(String),
}

/// Converts a millisecond timeout field into a deadline budget: `0` means no deadline.
#[must_use]
pub(crate) const fn deadline_budget(ms: u64) -> std::time::Duration { if ms == 0 { std::time::Duration::MAX } else { std::time::Duration::from_millis(ms) } }

/// Millisecond timeout set for serve paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerTimeouts {
    /// Header read ceiling.
    pub read_header_ms: u64,
    /// Body read ceiling.
    pub read_body_ms: u64,
    /// Chunk write ceiling (slow-drain cut).
    pub write_chunk_ms: u64,
    /// Full request ceiling.
    pub request_ms: u64,
    /// Idle keep-alive ceiling.
    pub idle_keepalive_ms: u64,
    /// Drain ceiling on shutdown.
    pub shutdown_drain_ms: u64,
    /// Progressive header extension per progress-making read in ms (`0` disables).
    pub header_progress_step_ms: u64,
    /// Total header-read ceiling under progressive extension in ms (`0` falls back to `read_header_ms`).
    pub header_progress_max_ms: u64,
}

impl Default for ServerTimeouts {
    fn default() -> Self {
        Self {
            read_header_ms: 5_000,
            read_body_ms: 30_000,
            write_chunk_ms: 5_000,
            request_ms: 5_000,
            idle_keepalive_ms: 60_000,
            shutdown_drain_ms: 2_000,
            header_progress_step_ms: 0,
            header_progress_max_ms: 0,
        }
    }
}

impl ServerTimeouts {
    /// Enables progressive header reads: each progress-making read extends
    /// the deadline by `step_ms`, never past `max_ms` from the first byte.
    #[must_use]
    pub const fn with_header_progress(mut self, step_ms: u64, max_ms: u64) -> Self {
        self.header_progress_step_ms = step_ms;
        self.header_progress_max_ms = max_ms;
        self
    }

    /// Resolves the progressive window `(step, total cap)` when opted in.
    pub(crate) const fn header_progress_window(&self) -> Option<(std::time::Duration, std::time::Duration)> {
        if self.header_progress_step_ms == 0 { return None; }
        let cap = if self.header_progress_max_ms == 0 || self.header_progress_max_ms < self.read_header_ms { self.read_header_ms } else { self.header_progress_max_ms };
        Some((std::time::Duration::from_millis(self.header_progress_step_ms), std::time::Duration::from_millis(cap)))
    }

    /// Maps the declared header and body ceilings to the REST read guard.
    #[cfg(feature = "rest")]
    #[must_use]
    pub const fn read_phase_timeout(&self) -> ReadPhaseTimeout {
        ReadPhaseTimeout::new(self.read_header_ms, self.read_body_ms)
    }
}

/// Which HTTP minor version the HTTP/1.1 reader accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum HttpVersionPolicy {
    /// Only `HTTP/1.1` request lines are accepted (default).
    #[default]
    Require11,
    /// `HTTP/1.0` is accepted too and answered as 1.0 with close-default.
    Allow10,
}

/// Whether an `Expect: 100-continue` request receives an interim `100 Continue` before its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub(crate) enum ContinueMode {
    /// Ignore `Expect` and read the body without an interim response (default).
    #[default]
    Disabled,
    /// Emit `HTTP/1.1 100 Continue` before reading the body when asked.
    Enabled,
}

/// Dispatch isolation profile for HTTP requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum DispatchProfile {
    /// Requests run on their own task, so a panic becomes an internal-error response (default).
    #[default]
    Isolated,
    /// Requests run on the connection task; no spawn per request, timeout race kept,
    /// but a panicking handler is not isolated from the connection.
    Inline,
}

/// Response header name casing policy on the HTTP/1 writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum HeaderCasePolicy {
    /// Lower-case header names (default).
    #[default]
    Lowercase,
    /// Title-Case header names (`Content-Type`).
    Title,
}

/// Opt-in lifetime cap for a persistent HTTP/1.x connection.
///
/// # Examples
///
/// ```
/// use orion_facade::ConnectionLifetime;
/// let lifetime = ConnectionLifetime::new().with_max_age_ms(60_000);
/// assert_eq!(lifetime.max_age_ms, Some(60_000), "max age stored");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[non_exhaustive]
pub struct ConnectionLifetime {
    /// Maximum connection age in milliseconds; `None` disables the cap.
    pub max_age_ms: Option<u64>,
}

impl ConnectionLifetime {
    /// Creates a disabled lifetime cap.
    #[must_use]
    pub const fn new() -> Self {
        Self { max_age_ms: None }
    }

    /// Enables the cap; zero closes the connection after its first response.
    #[must_use]
    pub const fn with_max_age_ms(mut self, max_age_ms: u64) -> Self {
        self.max_age_ms = Some(max_age_ms);
        self
    }

    /// Returns whether `elapsed` has reached the configured maximum age.
    #[must_use]
    pub fn is_expired(&self, elapsed: std::time::Duration) -> bool {
        self.max_age_ms
            .is_some_and(|max_age_ms| elapsed >= std::time::Duration::from_millis(max_age_ms))
    }
}

/// HTTP/1 wire limits applied while reading requests (opt-in; defaults match the current bounds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpLimits {
    /// Maximum size in bytes of the request head block (default 8 KiB).
    pub max_header_bytes: usize,
    /// Optional cap on the number of header lines; `None` leaves the count unbounded.
    pub max_headers: Option<usize>,
    /// Accepted request-line version policy (default `Require11`).
    pub http_version: HttpVersionPolicy,
    /// Maximum chunk-size line bytes in chunked bodies (default 1024).
    pub max_chunk_size_line_bytes: usize,
    /// Maximum chunked-trailer lines after the final chunk (default 32).
    pub max_trailers: usize,
    /// Maximum sequential requests served on one persistent connection (default 1000).
    pub max_keepalive_requests: usize,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            max_header_bytes: 8 * 1024,
            max_headers: None, max_chunk_size_line_bytes: 1_024, max_trailers: 32, max_keepalive_requests: 1_000, http_version: HttpVersionPolicy::Require11,
        }
    }
}

impl HttpLimits {
    /// Creates limits with default values.
    #[must_use]
    pub const fn new() -> Self {
        Self { max_header_bytes: 8 * 1024, max_headers: None, max_chunk_size_line_bytes: 1_024, max_trailers: 32, max_keepalive_requests: 1_000, http_version: HttpVersionPolicy::Require11 }
    }

    /// Sets the header block byte cap.
    #[must_use] pub const fn with_max_header_bytes(mut self, bytes: usize) -> Self { self.max_header_bytes = bytes; self }
    /// Sets the chunk-size line byte cap (default 1024).
    #[must_use] pub const fn with_max_chunk_size_line_bytes(mut self, bytes: usize) -> Self { self.max_chunk_size_line_bytes = bytes; self }
    /// Sets the chunked-trailer line count cap (default 32).
    #[must_use] pub const fn with_max_trailers(mut self, count: usize) -> Self { self.max_trailers = count; self }
    /// Sets the persistent-connection request cap (default 1000, minimum 1).
    #[must_use] pub const fn with_max_keepalive_requests(mut self, count: usize) -> Self { self.max_keepalive_requests = if count == 0 { 1 } else { count }; self }

    /// Sets the header line count cap.
    #[must_use] pub const fn with_max_headers(mut self, count: usize) -> Self { self.max_headers = Some(count); self }

    /// Allows `HTTP/1.0` requests in addition to `HTTP/1.1`.
    #[must_use] pub const fn with_allow_http10(mut self) -> Self { self.http_version = HttpVersionPolicy::Allow10; self }
}

/// PEM paths for TLS termination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsPaths {
    /// Certificate chain PEM path.
    pub cert_pem_path: String,
    /// Private key PEM path.
    pub private_key_pem_path: String,
    /// Optional client CA PEM path (mTLS).
    pub client_ca_pem_path: Option<String>,
}

/// Sovereign code-first server configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostSettings {
    listeners: Vec<ServerListener>,
    timeouts: ServerTimeouts,
    max_connections: usize,
    max_concurrent_requests: usize,
    rate_limit_per_minute: u32,
    tls: Option<TlsPaths>,
    trusted_proxies: Vec<String>,
    cors_origins: Vec<String>,
    log_level: String,
}

impl HostSettings {
    /// Builds a validated code-first configuration.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when limits are zero, no listener is given,
    /// or a PEM path is empty.
    #[expect(clippy::too_many_arguments, reason = "code-first constructor keeps every axis explicit")]
    pub fn try_new(
        listeners: Vec<ServerListener>,
        timeouts: ServerTimeouts,
        max_connections: usize,
        max_concurrent_requests: usize,
        rate_limit_per_minute: u32,
        tls: Option<TlsPaths>,
        trusted_proxies: Vec<String>,
        cors_origins: Vec<String>,
        log_level: String,
    ) -> Result<Self, DomainError> {
        if listeners.is_empty() {
            return Err(config_failure("SERVER_NO_LISTENERS"));
        }
        if max_connections == 0 || max_concurrent_requests == 0 || rate_limit_per_minute == 0 {
            return Err(config_failure("SERVER_NON_POSITIVE_LIMIT"));
        }
        if let Some(ref paths) = tls
            && (paths.cert_pem_path.is_empty() || paths.private_key_pem_path.is_empty())
        {
            return Err(config_failure("SERVER_EMPTY_PEM_PATH"));
        }
        Ok(Self {
            listeners,
            timeouts,
            max_connections,
            max_concurrent_requests,
            rate_limit_per_minute,
            tls,
            trusted_proxies,
            cors_origins,
            log_level,
        })
    }

    /// Returns the configured listeners.
    #[must_use]
    pub fn listeners(&self) -> &[ServerListener] {
        &self.listeners
    }

    /// Returns the timeout set.
    #[must_use]
    pub const fn timeouts(&self) -> ServerTimeouts {
        self.timeouts
    }

    /// Returns the socket ceiling.
    #[must_use]
    pub const fn max_connections(&self) -> usize {
        self.max_connections
    }

    /// Returns the in-flight request ceiling.
    #[must_use]
    pub const fn max_concurrent_requests(&self) -> usize {
        self.max_concurrent_requests
    }

    /// Returns the per-minute rate limit.
    #[must_use]
    pub const fn rate_limit_per_minute(&self) -> u32 {
        self.rate_limit_per_minute
    }

    /// Returns TLS paths when termination is enabled.
    #[must_use]
    pub fn tls(&self) -> Option<&TlsPaths> {
        self.tls.as_ref()
    }

    /// Returns trusted proxy CIDRs.
    pub fn trusted_proxies(&self) -> &[String] {
        &self.trusted_proxies
    }

    /// Returns allowed CORS origins.
    pub fn cors_origins(&self) -> &[String] {
        &self.cors_origins
    }

    /// Returns the log level.
    #[must_use]
    pub fn log_level(&self) -> &str {
        &self.log_level
    }
}


/// Listener address selected at composition time.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(unix), derive(Copy))]
#[expect(clippy::exhaustive_enums, reason = "fixed listener address set")]
pub enum BindAddress {
    /// TCP socket for HTTP/1.1 and HTTP/2 cleartext.
    Tcp(SocketAddr),
    /// UDP socket reserved for datagram adapters.
    Udp(SocketAddr),
    /// Unix domain socket (`#[cfg(unix)]`).
    #[cfg(unix)]
    Unix(PathBuf),
}

/// Runtime start mode selected at composition time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(clippy::exhaustive_enums, reason = "fixed start mode set")]
pub enum StartMode {
    /// HTTP listener only.
    Serve,
    /// HTTP listener plus background worker loop.
    ServeAndWork,
    /// Background worker loop only.
    WorkOnly,
    /// Library embedding with no owned listener.
    Embedded,
    /// Alias for [`StartMode::ServeAndWork`] with all adapters enabled.
    All,
}

impl StartMode {
    /// Returns whether this mode owns a network listener.
    pub const fn serves(self) -> bool {
        matches!(self, Self::Serve | Self::ServeAndWork | Self::All)
    }

    /// Returns whether this mode runs the background worker loop.
    pub const fn works(self) -> bool {
        matches!(self, Self::WorkOnly | Self::ServeAndWork | Self::All)
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_budget_zero_means_no_deadline() {
        assert_eq!(deadline_budget(0), std::time::Duration::MAX);
        assert_eq!(deadline_budget(5), std::time::Duration::from_millis(5));
    }

    fn sample() -> HostSettings {
        HostSettings::try_new(
            vec![ServerListener::Tcp(String::from("127.0.0.1:8080"))],
            ServerTimeouts::default(),
            1024,
            256,
            600,
            None,
            vec![String::from("10.0.0.0/8")],
            vec![String::from("https://example.com")],
            String::from("info"),
        )
        .expect("sample")
    }

    #[cfg(feature = "rest")]
    #[test]
    fn progressive_header_window_is_opt_in_and_capped() {
        let off = ServerTimeouts::default();
        assert!(off.header_progress_window().is_none(), "progressive reads stay off by default");
        let on = ServerTimeouts::default().with_header_progress(250, 9_000);
        let (step, cap) = on.header_progress_window().expect("opted in");
        assert_eq!(step, std::time::Duration::from_millis(250), "step carried verbatim");
        assert_eq!(cap, std::time::Duration::from_millis(9_000), "total cap carried verbatim");
        let floored = ServerTimeouts::default().with_header_progress(10, 100);
        let (_, cap) = floored.header_progress_window().expect("opted in");
        assert_eq!(cap, std::time::Duration::from_millis(5_000), "cap never below the plain header ceiling");
    }

    #[test]
    fn declared_read_ceilings_reach_the_slowloris_guard() {
        use orion_transport_rest::server::ReadPhase;

        let timeouts = ServerTimeouts {
            read_header_ms: 1_500,
            read_body_ms: 9_000,
            ..ServerTimeouts::default()
        };
        let guard = timeouts.read_phase_timeout();
        assert_eq!(guard.ceiling_ms(ReadPhase::Header), 1_500);
        assert_eq!(guard.ceiling_ms(ReadPhase::Body), 9_000);
    }

    #[test]
    fn code_first_config_is_valid_and_exposes_axes() {
        let cfg = sample();
        assert_eq!(cfg.listeners().len(), 1);
        assert_eq!(cfg.timeouts().request_ms, 5_000);
        assert_eq!(cfg.max_connections(), 1024);
        assert!(cfg.tls().is_none());
        assert_eq!(cfg.log_level(), "info");
    }

    #[test]
    fn rejects_empty_listeners_limits_and_pem_paths() {
        assert!(HostSettings::try_new(
            vec![],
            ServerTimeouts::default(),
            1024,
            256,
            600,
            None,
            vec![],
            vec![],
            String::from("info"),
        )
        .is_err());
        assert!(HostSettings::try_new(
            vec![ServerListener::Tcp(String::from("127.0.0.1:8080"))],
            ServerTimeouts::default(),
            0,
            256,
            600,
            None,
            vec![],
            vec![],
            String::from("info"),
        )
        .is_err());
        assert!(HostSettings::try_new(
            vec![ServerListener::Tcp(String::from("127.0.0.1:8080"))],
            ServerTimeouts::default(),
            1024,
            256,
            600,
            Some(TlsPaths {
                cert_pem_path: String::new(),
                private_key_pem_path: String::from("k.pem"),
                client_ca_pem_path: None,
            }),
            vec![],
            vec![],
            String::from("info"),
        )
        .is_err());
    }
}
