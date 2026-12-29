//! Floating-point counter and gauge instruments backed by lock-free `AtomicU64` CAS.

use alloc::string::String;
use alloc::vec::Vec;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{DomainError, ErrorKind};

/// Monotonically increasing `f64` counter (rejects negative and `NaN` deltas).
pub struct MetricFloatCounter {
    pub(super) name: String,
    pub(super) help: String,
    labels: Vec<(String, String)>,
    bits: AtomicU64,
}

impl MetricFloatCounter {
    pub(super) fn new(name: String, help: String, labels: Vec<(String, String)>) -> Self {
        Self {
            name,
            help,
            labels,
            bits: AtomicU64::new(0.0_f64.to_bits()),
        }
    }

    /// Adds a non-negative finite `delta` to the counter.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if `delta` is `NaN`, negative, or infinite.
    pub fn add(&self, delta: f64) -> Result<(), DomainError> {
        if delta.is_nan() || delta < 0.0 || delta.is_infinite() {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "METRICS_INVALID_FLOAT_DELTA",
                "float counter delta must be finite and non-negative",
            ));
        }
        if delta == 0.0 {
            return Ok(());
        }
        let mut current = self.bits.load(Ordering::Relaxed);
        loop {
            let next = (f64::from_bits(current) + delta).to_bits();
            match self.bits.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => current = actual,
            }
        }
    }

    /// Returns the current counter value.
    #[must_use]
    pub fn value(&self) -> f64 {
        f64::from_bits(self.bits.load(Ordering::Acquire))
    }

    /// Returns the metric name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the canonical label set of this series.
    #[must_use]
    pub fn labels(&self) -> &[(String, String)] {
        &self.labels
    }
}

impl core::fmt::Debug for MetricFloatCounter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MetricFloatCounter")
            .field("name", &self.name)
            .field("value", &self.value())
            .finish_non_exhaustive()
    }
}

/// Floating-point gauge that can rise, fall, or be set directly.
pub struct MetricFloatGauge {
    pub(super) name: String,
    pub(super) help: String,
    labels: Vec<(String, String)>,
    bits: AtomicU64,
}

impl MetricFloatGauge {
    pub(super) fn new(name: String, help: String, labels: Vec<(String, String)>) -> Self {
        Self {
            name,
            help,
            labels,
            bits: AtomicU64::new(0.0_f64.to_bits()),
        }
    }

    /// Sets the gauge to `value`.
    pub fn set(&self, value: f64) {
        self.bits.store(value.to_bits(), Ordering::Release);
    }

    /// Adds `delta` atomically using a CAS loop.
    pub fn add(&self, delta: f64) {
        let mut current = self.bits.load(Ordering::Relaxed);
        loop {
            let next = (f64::from_bits(current) + delta).to_bits();
            match self.bits.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }

    /// Subtracts `delta` atomically.
    pub fn sub(&self, delta: f64) {
        self.add(-delta);
    }

    /// Returns the current gauge value.
    #[must_use]
    pub fn value(&self) -> f64 {
        f64::from_bits(self.bits.load(Ordering::Acquire))
    }

    /// Returns the metric name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the canonical label set of this series.
    #[must_use]
    pub fn labels(&self) -> &[(String, String)] {
        &self.labels
    }
}

impl core::fmt::Debug for MetricFloatGauge {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MetricFloatGauge")
            .field("name", &self.name)
            .field("value", &self.value())
            .finish_non_exhaustive()
    }
}

/// Formats an `f64` for Prometheus / `OpenMetrics` text exposition.
pub(super) fn format_exposition_f64(val: f64) -> String {
    if val.is_nan() {
        return String::from("NaN");
    }
    if val.is_infinite() {
        return if val.is_sign_negative() {
            String::from("-Inf")
        } else {
            String::from("+Inf")
        };
    }
    alloc::format!("{val}")
}

impl super::InstrumentCatalog {
    /// Creates or retrieves the floating-point counter named `name` with no labels.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when `name` is invalid, reserved, or collides.
    pub fn float_counter(
        &self,
        name: &str,
        help: &str,
    ) -> Result<std::sync::Arc<MetricFloatCounter>, DomainError> {
        self.float_counter_labeled(name, help, &[])
    }

    /// Creates or retrieves the floating-point counter series `name` with `labels`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on invalid name/labels, kind/suffix collision, or cap exceeded.
    pub fn float_counter_labeled(
        &self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
    ) -> Result<std::sync::Arc<MetricFloatCounter>, DomainError> {
        let key = Self::prepare(name, labels)?;
        let mut inner = self.lock()?;
        if let Some(existing) = inner.get(&key) {
            return match existing {
                super::MetricKind::FloatCounter(c) => Ok(std::sync::Arc::clone(c)),
                _ => Err(super::conflict()),
            };
        }
        self.ensure_insertable(&inner, &key, "float_counter", "counter")?;
        let created = std::sync::Arc::new(MetricFloatCounter::new(
            String::from(name),
            String::from(help),
            key.labels.clone(),
        ));
        inner.insert(key, super::MetricKind::FloatCounter(std::sync::Arc::clone(&created)));
        Ok(created)
    }

    /// Creates or retrieves the floating-point gauge named `name` with no labels.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when `name` is invalid, reserved, or collides.
    pub fn float_gauge(
        &self,
        name: &str,
        help: &str,
    ) -> Result<std::sync::Arc<MetricFloatGauge>, DomainError> {
        self.float_gauge_labeled(name, help, &[])
    }

    /// Creates or retrieves the floating-point gauge series `name` with `labels`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on invalid name/labels, kind/suffix collision, or cap exceeded.
    pub fn float_gauge_labeled(
        &self,
        name: &str,
        help: &str,
        labels: &[(&str, &str)],
    ) -> Result<std::sync::Arc<MetricFloatGauge>, DomainError> {
        let key = Self::prepare(name, labels)?;
        let mut inner = self.lock()?;
        if let Some(existing) = inner.get(&key) {
            return match existing {
                super::MetricKind::FloatGauge(g) => Ok(std::sync::Arc::clone(g)),
                _ => Err(super::conflict()),
            };
        }
        self.ensure_insertable(&inner, &key, "float_gauge", "gauge")?;
        let created = std::sync::Arc::new(MetricFloatGauge::new(
            String::from(name),
            String::from(help),
            key.labels.clone(),
        ));
        inner.insert(key, super::MetricKind::FloatGauge(std::sync::Arc::clone(&created)));
        Ok(created)
    }
}
