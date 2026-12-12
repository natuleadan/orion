//! Explicit HTTP/2 frame, window and keep-alive settings for `AppBuilder`.

/// Transport-level HTTP/2 settings applied to `h2c` and TLS ALPN `h2` listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct H2Settings {
    /// Maximum concurrent streams per connection (`SETTINGS_MAX_CONCURRENT_STREAMS`).
    pub max_concurrent_streams: u32,
    /// Per-stream initial flow-control window size in octets.
    pub initial_stream_window_size: u32,
    /// Connection-level initial flow-control window size in octets.
    pub initial_connection_window_size: u32,
    /// Maximum frame payload size in octets (clamped to RFC 9113 `16_384..=16_777_215`).
    pub max_frame_size: u32,
    /// Maximum encoded header list size in octets.
    pub max_header_list_size: u32,
    /// Optional interval in milliseconds between HTTP/2 `PING` probes.
    pub keep_alive_interval_ms: Option<u64>,
    /// Timeout in milliseconds waiting for a keep-alive `PING` acknowledgement.
    pub keep_alive_timeout_ms: u64,
}

impl Default for H2Settings {
    fn default() -> Self {
        Self {
            max_concurrent_streams: 128,
            initial_stream_window_size: 65_535,
            initial_connection_window_size: 1_048_576,
            max_frame_size: 16_384,
            max_header_list_size: 16_384,
            keep_alive_interval_ms: None,
            keep_alive_timeout_ms: 20_000,
        }
    }
}

impl H2Settings {
    /// Creates settings with canonical HTTP/2 defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the maximum concurrent streams per connection.
    #[must_use]
    pub const fn with_max_concurrent_streams(mut self, max: u32) -> Self {
        self.max_concurrent_streams = max;
        self
    }

    /// Sets the per-stream initial flow-control window size.
    #[must_use]
    pub const fn with_initial_stream_window_size(mut self, size: u32) -> Self {
        self.initial_stream_window_size = size;
        self
    }

    /// Sets the connection-level initial flow-control window size.
    #[must_use]
    pub const fn with_initial_connection_window_size(mut self, size: u32) -> Self {
        self.initial_connection_window_size = size;
        self
    }

    /// Sets the maximum HTTP/2 frame payload size (RFC 9113 `16_384..=16_777_215`).
    #[must_use]
    pub const fn with_max_frame_size(mut self, size: u32) -> Self {
        self.max_frame_size = size;
        self
    }

    /// Sets the maximum encoded header list size.
    #[must_use]
    pub const fn with_max_header_list_size(mut self, size: u32) -> Self {
        self.max_header_list_size = size;
        self
    }

    /// Enables HTTP/2 `PING` keep-alive checks with `interval_ms` and `timeout_ms`.
    #[must_use]
    pub const fn with_keep_alive(mut self, interval_ms: u64, timeout_ms: u64) -> Self {
        self.keep_alive_interval_ms = Some(interval_ms);
        self.keep_alive_timeout_ms = timeout_ms;
        self
    }

    /// Clamps `max_frame_size` to the valid RFC 9113 range `16_384..=16_777_215`.
    #[must_use]
    pub const fn clamped_max_frame_size(&self) -> u32 {
        if self.max_frame_size < 16_384 {
            16_384
        } else if self.max_frame_size > 16_777_215 {
            16_777_215
        } else {
            self.max_frame_size
        }
    }
}
