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

/// Stable metric name for bounded status-class observations.
pub const HTTP_ENDPOINT_STATUS_TOTAL: &str = "orion_http_endpoint_status_total";

/// Bounded status class for cardinality-safe RED metrics.
///
/// # Examples
///
/// ```
/// use orion_contracts::{AccessLogMode, StatusClass};
/// assert_eq!(StatusClass::from_status(503).as_str(), "5xx");
/// assert!(!AccessLogMode::Skip2xx.should_log(200));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StatusClass {
    /// Successful response.
    Success,
    /// Client error response.
    ClientError,
    /// Server error response.
    ServerError,
    /// Any other status code.
    Other,
}

impl StatusClass {
    /// Maps an HTTP status code to its bounded class.
    #[must_use]
    pub fn from_status(status: u16) -> Self {
        match status {
            200..=299 => Self::Success,
            400..=499 => Self::ClientError,
            500..=599 => Self::ServerError,
            _ => Self::Other,
        }
    }

    /// Stable label used by inspection surfaces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "2xx",
            Self::ClientError => "4xx",
            Self::ServerError => "5xx",
            Self::Other => "other",
        }
    }
}

/// Immutable view of rate, errors, and accumulated duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RedSnapshot {
    /// Observed requests.
    pub requests: u64,
    /// Observed server errors.
    pub errors: u64,
    /// Accumulated duration in milliseconds.
    pub duration_ms: u64,
}

/// Cardinality-safe rate, errors, and duration counters.
#[derive(Debug)]
pub struct RedMetrics {
    requests: PortableAtomicU64,
    errors: PortableAtomicU64,
    duration_ms: PortableAtomicU64,
}

impl RedMetrics {
    /// Creates a fresh counter set.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            requests: PortableAtomicU64::new(0),
            errors: PortableAtomicU64::new(0),
            duration_ms: PortableAtomicU64::new(0),
        }
    }

    /// Records one observation and returns its status class.
    pub fn record(&self, status: u16, duration_ms: u64) -> StatusClass {
        let class = StatusClass::from_status(status);
        self.requests.fetch_add(1);
        if matches!(class, StatusClass::ServerError) {
            self.errors.fetch_add(1);
        }
        self.duration_ms.fetch_add(duration_ms);
        class
    }

    /// Returns an immutable snapshot of the counters.
    #[must_use]
    pub fn snapshot(&self) -> RedSnapshot {
        RedSnapshot {
            requests: self.requests.load(),
            errors: self.errors.load(),
            duration_ms: self.duration_ms.load(),
        }
    }
}

impl Default for RedMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Cardinality cap for status-class counters: `2xx`, `4xx`, and `5xx` only.
pub const MAX_STATUS_CLASSES: usize = 3;

/// Immutable view of the bounded status-class counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct StatusClassSnapshot {
    /// Successful (`2xx`) observations.
    pub success: u64,
    /// Client-error (`4xx`) observations.
    pub client_error: u64,
    /// Server-error (`5xx`) observations.
    pub server_error: u64,
}

/// Fixed-cardinality counters for `2xx`, `4xx`, and `5xx` observations.
#[derive(Debug)]
pub struct StatusClassCounts {
    success: PortableAtomicU64,
    client_error: PortableAtomicU64,
    server_error: PortableAtomicU64,
}

impl StatusClassCounts {
    /// Creates three zeroed class counters.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            success: PortableAtomicU64::new(0),
            client_error: PortableAtomicU64::new(0),
            server_error: PortableAtomicU64::new(0),
        }
    }

    /// Records one class and returns it unchanged.
    ///
    /// [`StatusClass::Other`] is deliberately ignored so no unbounded label
    /// can enter the counter set.
    pub fn record(&self, class: StatusClass) -> StatusClass {
        match class {
            StatusClass::Success => {
                self.success.fetch_add(1);
            }
            StatusClass::ClientError => {
                self.client_error.fetch_add(1);
            }
            StatusClass::ServerError => {
                self.server_error.fetch_add(1);
            }
            StatusClass::Other => {}
        }
        class
    }

    /// Returns an immutable snapshot of the three bounded counters.
    #[must_use]
    pub fn snapshot(&self) -> StatusClassSnapshot {
        StatusClassSnapshot {
            success: self.success.load(),
            client_error: self.client_error.load(),
            server_error: self.server_error.load(),
        }
    }
}

impl Default for StatusClassCounts {
    fn default() -> Self {
        Self::new()
    }
}

static RED: RedMetrics = RedMetrics::new();

static STATUS_CLASSES: StatusClassCounts = StatusClassCounts::new();

/// Records one process-wide RED observation.
///
/// # Examples
///
/// ```
/// use orion_contracts::{red_snapshot, record_red};
/// let _ = record_red(200, 1);
/// let _ = red_snapshot();
/// ```
#[must_use]
pub fn record_red(status: u16, duration_ms: u64) -> StatusClass {
    let class = RED.record(status, duration_ms);
    STATUS_CLASSES.record(class);
    class
}

/// Returns the process-wide status-class counters snapshot.
#[must_use]
pub fn status_class_snapshot() -> StatusClassSnapshot {
    STATUS_CLASSES.snapshot()
}

/// Returns a process-wide RED snapshot.
#[must_use]
pub fn red_snapshot() -> RedSnapshot {
    RED.snapshot()
}

/// Access-log policy for successful responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AccessLogMode {
    /// Log every response.
    All,
    /// Skip successful (2xx) responses.
    Skip2xx,
}

impl AccessLogMode {
    /// Returns whether a response of `status` should be logged.
    #[must_use]
    pub fn should_log(self, status: u16) -> bool {
        match self {
            Self::All => true,
            Self::Skip2xx => !matches!(status, 200..=299),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AccessLogMode, HTTP_ENDPOINT_STATUS_TOTAL, HTTP_ERRORS_TOTAL, HttpErrorCounter,
        MAX_STATUS_CLASSES, RedMetrics, StatusClass, StatusClassCounts, StatusClassSnapshot,
    };

    #[test]
    fn counter_is_monotonic_and_named() {
        let counter = HttpErrorCounter::new();
        assert_eq!(counter.record(), 1);
        assert_eq!(counter.record(), 2);
        assert_eq!(counter.snapshot(), 2);
        assert_eq!(HTTP_ERRORS_TOTAL, "orion_http_errors_total");
    }

    #[test]
    fn status_classes_are_stable() {
        assert_eq!(StatusClass::from_status(200), StatusClass::Success);
        assert_eq!(StatusClass::from_status(404), StatusClass::ClientError);
        assert_eq!(StatusClass::from_status(503), StatusClass::ServerError);
        assert_eq!(StatusClass::from_status(302), StatusClass::Other);
        assert_eq!(StatusClass::ServerError.as_str(), "5xx");
        assert_eq!(HTTP_ENDPOINT_STATUS_TOTAL, "orion_http_endpoint_status_total");
    }

    #[test]
    fn red_metrics_are_monotonic_and_bounded() {
        let metrics = RedMetrics::new();
        assert_eq!(metrics.record(200, 7), StatusClass::Success);
        assert_eq!(metrics.record(503, 11), StatusClass::ServerError);
        assert_eq!(
            metrics.snapshot(),
            super::RedSnapshot {
                requests: 2,
                errors: 1,
                duration_ms: 18,
            }
        );
    }

    #[test]
    fn status_class_counts_are_bounded_and_ignore_other() {
        let counts = StatusClassCounts::new();
        assert_eq!(MAX_STATUS_CLASSES, 3, "cardinality cap");
        assert_eq!(counts.record(StatusClass::from_status(204)), StatusClass::Success);
        assert_eq!(counts.record(StatusClass::from_status(404)), StatusClass::ClientError);
        assert_eq!(counts.record(StatusClass::from_status(503)), StatusClass::ServerError);
        assert_eq!(counts.record(StatusClass::from_status(302)), StatusClass::Other);
        assert_eq!(
            counts.snapshot(),
            StatusClassSnapshot {
                success: 1,
                client_error: 1,
                server_error: 1,
            },
            "only three bounded labels exist"
        );
    }

    #[test]
    fn skip_2xx_logs_only_non_successful_responses() {
        assert!(!AccessLogMode::Skip2xx.should_log(200));
        assert!(!AccessLogMode::Skip2xx.should_log(299));
        assert!(AccessLogMode::Skip2xx.should_log(302));
        assert!(AccessLogMode::Skip2xx.should_log(404));
        assert!(AccessLogMode::Skip2xx.should_log(503));
        assert!(AccessLogMode::All.should_log(200));
    }
}
