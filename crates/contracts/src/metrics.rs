//! Zero-dependency operational counters exposed to inspection surfaces.

use crate::context::PortableAtomicU64;
use crate::observe::{DurationBuckets, MAX_DURATION_BUCKETS};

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

/// Stable metric name for the request duration histogram.
pub const HTTP_REQUEST_DURATION_SECONDS: &str = "orion_http_request_duration_seconds";

/// Stable metric name for the in-flight requests gauge.
pub const HTTP_REQUESTS_IN_FLIGHT: &str = "orion_http_requests_in_flight";

/// Immutable view of one duration histogram: per-bucket counts (the last
/// slot holds overflow above every bound), accumulated sum, and count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DurationHistogramSnapshot {
    /// Validated bucket upper bounds in milliseconds, in configured order.
    pub bounds_ms: [u64; MAX_DURATION_BUCKETS],
    /// Number of configured buckets (overflow lives at this index).
    pub bucket_len: usize,
    /// Counts per bucket plus one overflow slot at `bucket_len`.
    pub counts: [u64; MAX_DURATION_BUCKETS + 1],
    /// Accumulated observed duration in milliseconds.
    pub sum_ms: u64,
    /// Total observations recorded.
    pub count: u64,
}

/// Lock-free duration histogram over validated millisecond bounds.
#[derive(Debug)]
pub struct DurationHistogram {
    buckets: DurationBuckets,
    counts: [PortableAtomicU64; MAX_DURATION_BUCKETS + 1],
    sum_ms: PortableAtomicU64,
    count: PortableAtomicU64,
}

impl DurationHistogram {
    /// Creates a histogram over `buckets` with zeroed counters.
    #[must_use]
    pub const fn new(buckets: DurationBuckets) -> Self {
        Self {
            buckets,
            counts: [
                PortableAtomicU64::new(0), PortableAtomicU64::new(0), PortableAtomicU64::new(0), PortableAtomicU64::new(0), PortableAtomicU64::new(0), PortableAtomicU64::new(0),
                PortableAtomicU64::new(0), PortableAtomicU64::new(0), PortableAtomicU64::new(0), PortableAtomicU64::new(0), PortableAtomicU64::new(0), PortableAtomicU64::new(0), PortableAtomicU64::new(0),
            ],
            sum_ms: PortableAtomicU64::new(0),
            count: PortableAtomicU64::new(0),
        }
    }

    /// Records one duration observation in milliseconds.
    pub fn record(&self, duration_ms: u64) {
        self.count.fetch_add(1);
        self.sum_ms.fetch_add(duration_ms);
        let index = self.buckets.bucket_for(duration_ms).unwrap_or(self.buckets.len());
        self.counts[index].fetch_add(1);
    }

    /// Returns an immutable snapshot of the histogram.
    #[must_use]
    pub fn snapshot(&self) -> DurationHistogramSnapshot {
        let mut bounds_ms = [0_u64; MAX_DURATION_BUCKETS];
        bounds_ms[..self.buckets.len()].copy_from_slice(self.buckets.as_slice());
        DurationHistogramSnapshot {
            bounds_ms,
            bucket_len: self.buckets.len(),
            counts: core::array::from_fn(|index| self.counts[index].load()),
            sum_ms: self.sum_ms.load(),
            count: self.count.load(),
        }
    }
}

impl Default for DurationHistogram {
    fn default() -> Self {
        Self::new(DurationBuckets::standard())
    }
}

static DURATION_HISTOGRAM: DurationHistogram = DurationHistogram::new(DurationBuckets::standard());

static CLASS_HISTOGRAMS: [DurationHistogram; 3] = [DurationHistogram::new(DurationBuckets::standard()), DurationHistogram::new(DurationBuckets::standard()), DurationHistogram::new(DurationBuckets::standard())];

static RED: RedMetrics = RedMetrics::new();

static REQUESTS_IN_FLIGHT: PortableAtomicU64 = PortableAtomicU64::new(0);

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
    DURATION_HISTOGRAM.record(duration_ms);
    match class {
        StatusClass::Success => CLASS_HISTOGRAMS[0].record(duration_ms),
        StatusClass::ClientError => CLASS_HISTOGRAMS[1].record(duration_ms),
        StatusClass::ServerError => CLASS_HISTOGRAMS[2].record(duration_ms),
        StatusClass::Other => {}
    }
    class
}

/// Returns the process-wide duration histograms by class, in
/// `2xx`, `4xx`, `5xx` order.
#[must_use]
pub fn duration_histograms_by_class() -> [DurationHistogramSnapshot; 3] {
    core::array::from_fn(|index| CLASS_HISTOGRAMS[index].snapshot())
}

/// Returns the process-wide duration histogram snapshot.
#[must_use]
pub fn duration_histogram_snapshot() -> DurationHistogramSnapshot {
    DURATION_HISTOGRAM.snapshot()
}

/// Marks one dispatched request as in flight and returns the new total.
pub fn requests_in_flight_enter() -> u64 { REQUESTS_IN_FLIGHT.fetch_add(1).saturating_add(1) }

/// Marks one in-flight dispatched request as finished.
pub fn requests_in_flight_exit() { REQUESTS_IN_FLIGHT.fetch_sub(1); }

/// Returns the current in-flight dispatched request total.
#[must_use]
pub fn requests_in_flight() -> u64 { REQUESTS_IN_FLIGHT.load() }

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
        AccessLogMode, DurationHistogram, HTTP_ENDPOINT_STATUS_TOTAL, HTTP_ERRORS_TOTAL,
        HttpErrorCounter, MAX_STATUS_CLASSES, RedMetrics, StatusClass, StatusClassCounts,
        StatusClassSnapshot, requests_in_flight, requests_in_flight_enter, requests_in_flight_exit,
    };
    use crate::observe::DurationBuckets;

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
    fn duration_histogram_buckets_and_gauge_balances() {
        let histogram = DurationHistogram::new(DurationBuckets::standard());
        histogram.record(3);
        histogram.record(7);
        histogram.record(1000);
        histogram.record(9999);
        histogram.record(30001);
        let snapshot = histogram.snapshot();
        assert_eq!(
            snapshot.bounds_ms,
            [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000],
            "standard bounds reach thirty seconds"
        );
        assert_eq!(snapshot.bucket_len, 12, "twelve configured buckets");
        assert_eq!(snapshot.counts[0], 1, "3ms lands in the first bucket");
        assert_eq!(snapshot.counts[1], 1, "7ms lands in the second bucket");
        assert_eq!(snapshot.counts[7], 1, "1000ms lands in its bucket (inclusive)");
        assert_eq!(snapshot.counts[10], 1, "9999ms lands in the ten-second bucket");
        assert_eq!(snapshot.counts[12], 1, "30001ms overflows above every bound");
        assert_eq!(snapshot.sum_ms, 41_010, "sum accumulates every observation");
        assert_eq!(snapshot.count, 5, "count tracks observations");

        let before = requests_in_flight();
        assert_eq!(requests_in_flight_enter(), before.saturating_add(1), "enter returns the new total");
        assert_eq!(requests_in_flight(), before.saturating_add(1), "gauge reads entered");
        requests_in_flight_exit();
        assert_eq!(requests_in_flight(), before, "exit balances the gauge");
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
