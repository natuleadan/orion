//! `AppBuilder` timeout-exemption wiring.

use super::AppBuilder;

impl AppBuilder {
    /// Exempts one path prefix from the transport request timeout.
    ///
    /// WebSocket upgrades and `text/event-stream` requests are exempt by
    /// shape; this prefix list covers other long-lived routes declared by
    /// the consumer (pair with a per-route `timeout_ms(0)` policy).
    #[must_use]
    pub fn with_timeout_exempt_path(mut self, prefix: impl Into<String>) -> Self {
        self.timeout_exempt_paths.push(prefix.into());
        self
    }

    /// Sets the per-evaluation timeout in milliseconds for registered health
    /// indicators on `/_live`, `/_ready`, `/_health`, and `/readyz` (`0` uses
    /// [`crate::http_probe::DEFAULT_HEALTH_PROBE_TIMEOUT_MS`]).
    #[must_use]
    pub const fn with_health_probe_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.health_probe_timeout_ms = timeout_ms;
        self
    }
}
