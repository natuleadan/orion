//! Code-first sovereign server configuration (no YAML/TOML wiring).
//!
//! `HostSettings` is built 100% in Rust; the TOML loader only fills
//! deployment parameters with precedence `CLI > ORION_* > profile > base`.

use std::net::SocketAddr;
#[cfg(unix)]
use std::path::PathBuf;

use orion_contracts::{DomainError, ErrorKind};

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
        }
    }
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
        if let Some(ref paths) = tls {
            if paths.cert_pem_path.is_empty() || paths.private_key_pem_path.is_empty() {
                return Err(config_failure("SERVER_EMPTY_PEM_PATH"));
            }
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

#[cfg(test)]
mod tests {
    use super::*;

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

/// Listener address selected at composition time.
#[derive(Debug, Clone, PartialEq, Eq)]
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
