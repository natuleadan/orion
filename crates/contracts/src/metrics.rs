//! Zero-dependency operational counters exposed to inspection surfaces.

use crate::context::PortableAtomicU64;

/// Stable metric name consumed by the CLI and diagnostics.
pub const HTTP_ERRORS_TOTAL: &str = "orion_http_errors_total";

static HTTP_ERRORS: HttpErrorCounter = HttpErrorCounter::new();

/// Monotonic counter of translated HTTP errors.
#[derive(Debug)]
pub struct HttpErrorCounter {
    total: PortableAtomicU64,
}

impl HttpErrorCounter {
    /// Creates a fresh counter.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            total: PortableAtomicU64::new(0),
        }
    }

    /// Records one error and returns the new total.
    pub fn record(&self) -> u64 {
        self.total.fetch_add(1).saturating_add(1)
    }

    /// Returns the current total without mutating it.
    pub fn snapshot(&self) -> u64 {
        self.total.load()
    }
}

impl Default for HttpErrorCounter {
    fn default() -> Self {
        Self::new()
    }
}

/// Records one translated HTTP error in the process-wide counter.
pub fn record_http_error() -> u64 {
    HTTP_ERRORS.record()
}

/// Returns the process-wide HTTP error total.
#[must_use]
pub fn http_errors_total() -> u64 {
    HTTP_ERRORS.snapshot()
}

#[cfg(test)]
mod tests {
    use super::{HTTP_ERRORS_TOTAL, HttpErrorCounter};

    #[test]
    fn counter_is_monotonic_and_named() {
        let counter = HttpErrorCounter::new();
        assert_eq!(counter.record(), 1);
        assert_eq!(counter.record(), 2);
        assert_eq!(counter.snapshot(), 2);
        assert_eq!(HTTP_ERRORS_TOTAL, "orion_http_errors_total");
    }
}
