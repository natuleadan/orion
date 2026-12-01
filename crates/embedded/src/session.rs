//! Minimal deterministic session state for `no_std` embedded nodes.

/// Bound embedded session with a monotonic last-seen timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedSession {
    subject_id: u64,
    last_seen_ms: u64,
}

impl EmbeddedSession {
    /// Binds `subject_id` at `now_ms`.
    pub const fn bind(subject_id: u64, now_ms: u64) -> Self {
        Self {
            subject_id,
            last_seen_ms: now_ms,
        }
    }

    /// Refreshes the session at `now_ms` without moving time backwards.
    pub fn touch(&mut self, now_ms: u64) {
        self.last_seen_ms = self.last_seen_ms.max(now_ms);
    }

    /// Returns elapsed milliseconds since the last observed activity.
    pub const fn age_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.last_seen_ms)
    }

    /// Returns the bound subject identifier.
    pub const fn subject_id(&self) -> u64 {
        self.subject_id
    }
}
