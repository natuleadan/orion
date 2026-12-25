//! Consumer-owned custom metrics with validated names and bounded rendering.
//!
//! A registry creates or retrieves counters, gauges, and histograms
//! by name, optionally with validated label sets. Names must match the Prometheus grammar, so
//! rendered text never needs caller escaping and cardinality stays
//! bounded by construction. The registry renders to the same text
//! exposition families as the process-wide counters.
//!
//! # Examples
//!
//! ```
//! use orion_contracts::metrics_registry::InstrumentCatalog;
//!
//! let registry = InstrumentCatalog::new();
//! let counter = registry
//!     .counter("orders_placed_total", "Total orders placed")
//!     .expect("valid metric name");
//! counter.inc();
//! assert_eq!(counter.value(), 1);
//! ```

use alloc::string::String;
use alloc::vec::Vec;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::error::{DomainError, ErrorKind};
use crate::observe::{DurationBuckets, MAX_DURATION_BUCKETS};

#[cfg(all(feature = "alloc", feature = "std"))]
#[path = "metrics_registry_render.rs"]
mod render;

use render::{validate_labels, validate_name};

/// Maximum label series retained per metric name.
pub const MAX_SERIES_PER_METRIC: usize = 128;

/// Default hard cap on total series retained across all metrics in one registry.
pub const MAX_TOTAL_SERIES: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SeriesKey {
    name: String,
    labels: Vec<(String, String)>,
}

fn kind_tag(kind: &MetricKind) -> &'static str {
    match kind {
        MetricKind::Counter(_) => "counter",
        MetricKind::Gauge(_) => "gauge",
        MetricKind::Histogram(_) => "histogram",
    }
}

fn conflict() -> DomainError {
    DomainError::new(ErrorKind::Conflict, "METRICS_NAME_CONFLICT", "metric name already registered with another kind")
}

/// Monotonically increasing custom counter.
pub struct MetricCounter {
    name: String,
    help: String,
    labels: Vec<(String, String)>,
    value: AtomicU64,
}

impl MetricCounter {
    fn new(name: String, help: String, labels: Vec<(String, String)>) -> Self {
        Self { name, help, labels, value: AtomicU64::new(0) }
    }

    /// Increments the counter by one.
    pub fn inc(&self) {
        self.value.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the counter by `amount`.
    pub fn inc_by(&self, amount: u64) {
        self.value.fetch_add(amount, Ordering::Relaxed);
    }

    /// Returns the current counter value.
    #[must_use]
    pub fn value(&self) -> u64 {
        self.value.load(Ordering::Relaxed)
    }

    /// Returns the metric name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the canonical label set of this series, sorted by name.
    #[must_use]
    pub fn labels(&self) -> &[(String, String)] {
        &self.labels
    }
}

impl core::fmt::Debug for MetricCounter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MetricCounter").field("name", &self.name).field("value", &self.value()).finish_non_exhaustive()
    }
}

/// Custom gauge that can rise and fall.
pub struct MetricGauge {
    name: String,
    help: String,
    labels: Vec<(String, String)>,
    value: AtomicI64,
}

impl MetricGauge {
    fn new(name: String, help: String, labels: Vec<(String, String)>) -> Self {
        Self { name, help, labels, value: AtomicI64::new(0) }
    }

    /// Sets the gauge to `value`.
    pub fn set(&self, value: i64) {
        self.value.store(value, Ordering::Relaxed);
    }

    /// Increments the gauge by one.
    pub fn inc(&self) {
        self.value.fetch_add(1, Ordering::Relaxed);
    }

    /// Decrements the gauge by one.
    pub fn dec(&self) {
        self.value.fetch_sub(1, Ordering::Relaxed);
    }

    /// Returns the current gauge value.
    #[must_use]
    pub fn value(&self) -> i64 {
        self.value.load(Ordering::Relaxed)
    }

    /// Returns the metric name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the canonical label set of this series, sorted by name.
    #[must_use]
    pub fn labels(&self) -> &[(String, String)] {
        &self.labels
    }
}

impl core::fmt::Debug for MetricGauge {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MetricGauge").field("name", &self.name).field("value", &self.value()).finish_non_exhaustive()
    }
}

/// Custom duration histogram over validated millisecond bounds.
pub struct MetricHistogram {
    name: String,
    help: String,
    labels: Vec<(String, String)>,
    buckets: DurationBuckets,
    counts: [AtomicU64; MAX_DURATION_BUCKETS + 1],
    sum_ms: AtomicU64,
    sum_us: AtomicU64,
    count: AtomicU64,
}

impl MetricHistogram {
    fn new(name: String, help: String, labels: Vec<(String, String)>, buckets: DurationBuckets) -> Self {
        Self {
            name,
            help,
            labels,
            buckets,
            counts: core::array::from_fn(|_| AtomicU64::new(0)),
            sum_ms: AtomicU64::new(0),
            sum_us: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    /// Records one duration observation in milliseconds.
    pub fn record_ms(&self, duration_ms: u64) {
        self.record_us(duration_ms.saturating_mul(1_000));
    }

    /// Records one duration observation in microseconds without truncating sub-millisecond sums.
    pub fn record_us(&self, duration_us: u64) {
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(duration_us, Ordering::Relaxed);
        self.sum_ms.fetch_add(duration_us / 1_000, Ordering::Relaxed);
        let index = self.buckets.bucket_for_us(duration_us).unwrap_or(self.buckets.len());
        self.counts[index].fetch_add(1, Ordering::Relaxed);
    }

    /// Records one duration observation from a [`core::time::Duration`].
    pub fn record_duration(&self, duration: core::time::Duration) {
        self.record_us(u64::try_from(duration.as_micros()).unwrap_or(u64::MAX));
    }

    /// Returns the total observation count.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    /// Returns the metric name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the canonical label set of this series, sorted by name.
    #[must_use]
    pub fn labels(&self) -> &[(String, String)] {
        &self.labels
    }
}

impl core::fmt::Debug for MetricHistogram {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MetricHistogram").field("name", &self.name).field("count", &self.count()).finish_non_exhaustive()
    }
}

enum MetricKind {
    Counter(Arc<MetricCounter>),
    Gauge(Arc<MetricGauge>),
    Histogram(Arc<MetricHistogram>),
}

/// Registry of consumer-owned custom metrics, keyed by validated name.
pub struct InstrumentCatalog {
    inner: Mutex<BTreeMap<SeriesKey, MetricKind>>,
    max_total_series: usize, max_series_per_metric: usize,
}

impl InstrumentCatalog {
    /// Creates an empty registry bounded by [`MAX_TOTAL_SERIES`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_total_series(MAX_TOTAL_SERIES)
    }

    /// Creates an empty registry capped at `max_total_series` distinct series.
    #[must_use]
    pub fn with_max_total_series(max_total_series: usize) -> Self {
        Self { inner: Mutex::new(BTreeMap::new()), max_total_series, max_series_per_metric: MAX_SERIES_PER_METRIC }
    }

    /// Sets the per-metric series cap (default [`MAX_SERIES_PER_METRIC`], minimum 1).
    #[must_use]
    pub fn with_max_series_per_metric(mut self, max_series_per_metric: usize) -> Self {
        self.max_series_per_metric = max_series_per_metric.max(1);
        self
    }

    /// Returns the number of registered series across all metrics.
    #[must_use]
    pub fn total_series(&self) -> usize {
        self.inner.lock().map_or(0, |inner| inner.len())
    }

    /// Creates or retrieves the counter named `name` with no labels.
    ///
    /// Retrieval by name returns the existing handle and ignores the
    /// new `help` when the name is already registered with this kind.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when `name` is invalid or reserved, or
    /// already registered with another kind.
    pub fn counter(&self, name: &str, help: &str) -> Result<Arc<MetricCounter>, DomainError> {
        self.counter_labeled(name, help, &[])
    }

    /// Creates or retrieves the counter series `name` with `labels`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when `name` or a label is invalid, when
    /// the name is reserved or registered with another kind, or when
    /// the per-metric series cap is reached.
    pub fn counter_labeled(
        &self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
    ) -> Result<Arc<MetricCounter>, DomainError> {
        let key = Self::prepare(name, labels)?;
        let mut inner = self.lock()?;
        if let Some(existing) = inner.get(&key) {
            return match existing {
                MetricKind::Counter(counter) => Ok(Arc::clone(counter)),
                _ => Err(conflict()),
            };
        }
        self.ensure_insertable(&inner, &key, "counter")?;
        let created = Arc::new(MetricCounter::new(String::from(name), String::from(help), key.labels.clone()));
        inner.insert(key, MetricKind::Counter(Arc::clone(&created)));
        Ok(created)
    }

    /// Creates or retrieves the gauge named `name` with no labels.
    ///
    /// Retrieval by name returns the existing handle and ignores the
    /// new `help` when the name is already registered with this kind.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when `name` is invalid or reserved, or
    /// already registered with another kind.
    pub fn gauge(&self, name: &str, help: &str) -> Result<Arc<MetricGauge>, DomainError> {
        self.gauge_labeled(name, help, &[])
    }

    /// Creates or retrieves the gauge series `name` with `labels`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when `name` or a label is invalid, when
    /// the name is reserved or registered with another kind, or when
    /// the per-metric series cap is reached.
    pub fn gauge_labeled(
        &self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
    ) -> Result<Arc<MetricGauge>, DomainError> {
        let key = Self::prepare(name, labels)?;
        let mut inner = self.lock()?;
        if let Some(existing) = inner.get(&key) {
            return match existing {
                MetricKind::Gauge(gauge) => Ok(Arc::clone(gauge)),
                _ => Err(conflict()),
            };
        }
        self.ensure_insertable(&inner, &key, "gauge")?;
        let created = Arc::new(MetricGauge::new(String::from(name), String::from(help), key.labels.clone()));
        inner.insert(key, MetricKind::Gauge(Arc::clone(&created)));
        Ok(created)
    }

    /// Creates or retrieves the histogram named `name` over `buckets`, with no labels.
    ///
    /// Retrieval by name returns the existing handle and ignores the
    /// new `help` and `buckets` when the name is already registered
    /// with this kind.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when `name` is invalid or reserved, or
    /// already registered with another kind.
    pub fn histogram(
        &self,
        name: &str,
        help: &str,
        buckets: DurationBuckets,
    ) -> Result<Arc<MetricHistogram>, DomainError> {
        self.histogram_labeled(name, help, &[], buckets)
    }

    /// Creates or retrieves the histogram series `name` with `labels` over `buckets`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when `name` or a label is invalid, when
    /// the name is reserved or registered with another kind, or when
    /// the per-metric series cap is reached.
    pub fn histogram_labeled(
        &self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
        buckets: DurationBuckets,
    ) -> Result<Arc<MetricHistogram>, DomainError> {
        let key = Self::prepare(name, labels)?;
        let mut inner = self.lock()?;
        if let Some(existing) = inner.get(&key) {
            return match existing {
                MetricKind::Histogram(histogram) => Ok(Arc::clone(histogram)),
                _ => Err(conflict()),
            };
        }
        self.ensure_insertable(&inner, &key, "histogram")?;
        let created = Arc::new(MetricHistogram::new(String::from(name), String::from(help), key.labels.clone(), buckets));
        inner.insert(key, MetricKind::Histogram(Arc::clone(&created)));
        Ok(created)
    }

    fn prepare(name: &str, labels: &[(&str, &str)]) -> Result<SeriesKey, DomainError> {
        validate_name(name)?;
        Ok(SeriesKey { name: String::from(name), labels: validate_labels(labels)? })
    }

    fn ensure_insertable(
        &self,
        inner: &BTreeMap<SeriesKey, MetricKind>,
        key: &SeriesKey,
        kind: &str,
    ) -> Result<(), DomainError> {
        let mut series = 0_usize;
        for (existing_key, existing) in inner {
            if existing_key.name == key.name {
                if kind_tag(existing) != kind {
                    return Err(conflict());
                }
                series += 1;
            }
        }
        if series >= self.max_series_per_metric {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "METRICS_SERIES_CARDINALITY",
                "too many label series for metric",
            ));
        }
        if inner.len() >= self.max_total_series {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "METRICS_REGISTRY_CAPACITY",
                "metrics registry total series limit reached",
            ));
        }
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, BTreeMap<SeriesKey, MetricKind>>, DomainError> {
        self.inner.lock().map_err(|_poisoned| {
            DomainError::new(ErrorKind::Internal, "METRICS_REGISTRY_LOCK", "metrics registry lock poisoned")
        })
    }
}

impl Default for InstrumentCatalog {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for InstrumentCatalog {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InstrumentCatalog").finish_non_exhaustive()
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<InstrumentCatalog>();
    assert_send_sync::<MetricCounter>();
    assert_send_sync::<MetricGauge>();
    assert_send_sync::<MetricHistogram>();
};

#[cfg(test)]
mod catalog_cap_tests {
    use super::InstrumentCatalog;

    #[test]
    fn per_metric_series_cap_is_caller_supplied() {
        let catalog = InstrumentCatalog::new().with_max_series_per_metric(2);
        catalog.counter_labeled("jobs_total", "jobs", &[("state", "open")]).expect("first series");
        catalog.counter_labeled("jobs_total", "jobs", &[("state", "done")]).expect("second series");
        let rejected = catalog.counter_labeled("jobs_total", "jobs", &[("state", "failed")]);
        assert!(rejected.is_err(), "third series exceeds the chosen per-metric cap");
        let roomy = InstrumentCatalog::new().with_max_series_per_metric(3);
        roomy.counter_labeled("jobs_total", "jobs", &[("state", "open")]).expect("first");
        roomy.counter_labeled("jobs_total", "jobs", &[("state", "done")]).expect("second");
        roomy.counter_labeled("jobs_total", "jobs", &[("state", "failed")]).expect("third within raised cap");
    }
}
