//! Traffic policy configuration for [`super::PqSession`].

/// Traffic policy fixed when a session is constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqSessionConfig {
    /// Hard rejection deadline in monotonic milliseconds.
    pub reject_after_ms: Option<u64>,
    /// Optional per-epoch sent-record ceiling triggering [`crate::WireError::RotationRequired`]
    /// before sequence exhaustion.
    pub rekey_after_records: Option<u64>,
}

impl PqSessionConfig {
    /// Creates a config without a hard rejection deadline or record-count ceiling.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            reject_after_ms: None,
            rekey_after_records: None,
        }
    }

    /// Sets the hard rejection deadline.
    #[must_use]
    pub const fn with_reject_after(mut self, at_ms: u64) -> Self {
        self.reject_after_ms = Some(at_ms);
        self
    }

    /// Sets the maximum number of outbound records permitted per epoch before
    /// [`crate::WireError::RotationRequired`] is returned by `send`.
    #[must_use]
    pub const fn with_rekey_after_records(mut self, max_records: u64) -> Self {
        self.rekey_after_records = Some(max_records);
        self
    }
}

impl Default for PqSessionConfig {
    fn default() -> Self {
        Self::new()
    }
}
