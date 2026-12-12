//! Prometheus rendering for [`InstrumentCatalog`](super::InstrumentCatalog).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use std::sync::atomic::Ordering;

use super::{MetricKind, InstrumentCatalog};
use crate::error::{DomainError, ErrorKind};
use crate::metrics_text::{format_seconds_ms, format_seconds_us};

/// Built-in exposition families a custom metric must never shadow.
const RESERVED_NAMES: &[&str] = &[
    "orion_http_requests_total",
    "orion_http_server_errors_total",
    "orion_http_errors_total",
    "orion_http_duration_milliseconds_total",
    "orion_http_endpoint_status_total",
    "orion_http_route_status_total",
    "orion_http_requests_in_flight",
    "orion_http_request_duration_seconds",
    "orion_slo_window_requests",
    "orion_slo_window_errors",
    "orion_slo_allowed_errors",
    "orion_slo_remaining_errors",
    "orion_slo_budget_exhausted",
    "orion_span_channel_dropped_total",
    "orion_span_export_failures_total",
    "orion_unmatched_total",
];

pub(super) fn validate_name(name: &str) -> Result<(), DomainError> {
    if RESERVED_NAMES.contains(&name)
        || name.starts_with("orion_http_request_duration_seconds_")
    {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "METRICS_NAME_RESERVED",
            "metric name is reserved by the exposition",
        ));
    }
    let valid = !name.is_empty()
        && name.len() <= 128
        && name.bytes().enumerate().all(|(index, byte)| {
            if index == 0 {
                byte.is_ascii_alphabetic() || byte == b'_' || byte == b':'
            } else {
                byte.is_ascii_alphanumeric() || byte == b'_' || byte == b':'
            }
        });
    if valid {
        Ok(())
    } else {
        Err(DomainError::new(ErrorKind::InvalidInput, "METRICS_INVALID_NAME", "invalid metric name"))
    }
}

fn invalid_label() -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, "METRICS_INVALID_LABEL", "invalid metric label")
}

pub(super) fn validate_labels(labels: &[(&str, &str)]) -> Result<Vec<(String, String)>, DomainError> {
    let mut validated: Vec<(String, String)> = Vec::with_capacity(labels.len());
    for (name, value) in labels {
        let name_ok = !name.is_empty()
            && name.len() <= 128
            && name.bytes().enumerate().all(|(index, byte)| {
                if index == 0 {
                    byte.is_ascii_alphabetic() || byte == b'_'
                } else {
                    byte.is_ascii_alphanumeric() || byte == b'_'
                }
            });
        if !name_ok
            || value.len() > 256
            || value.contains('"')
            || value.contains('\\')
            || value.contains('\n')
            || value.contains('\r')
        {
            return Err(invalid_label());
        }
        validated.push((String::from(*name), String::from(*value)));
    }
    validated.sort();
    if validated.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(invalid_label());
    }
    Ok(validated)
}

impl InstrumentCatalog {
    /// Renders every registered series in Prometheus text exposition format.
    ///
    /// # Panics
    ///
    /// Panics when the registry lock is poisoned.
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let inner = self.inner.lock().expect("metrics registry lock");
        let mut out = String::new();
        let mut emitted: Vec<String> = Vec::new();
        for (key, kind) in inner.iter() {
            let (name, help, tag) = match kind {
                MetricKind::Counter(counter) => (&counter.name, &counter.help, "counter"),
                MetricKind::Gauge(gauge) => (&gauge.name, &gauge.help, "gauge"),
                MetricKind::Histogram(histogram) => (&histogram.name, &histogram.help, "histogram"),
            };
            let family = format!("{tag}:{name}");
            if !emitted.contains(&family) {
                push_help_type(&mut out, name, help, tag);
                emitted.push(family);
            }
            match kind {
                MetricKind::Counter(counter) => {
                    let _ = writeln!(out, "{name}{} {}", render_labels(&key.labels), counter.value());
                }
                MetricKind::Gauge(gauge) => {
                    let _ = writeln!(out, "{name}{} {}", render_labels(&key.labels), gauge.value());
                }
                MetricKind::Histogram(histogram) => {
                    let mut cumulative = 0_u64;
                    for (index, bound) in histogram.buckets.as_slice().iter().enumerate() {
                        cumulative = cumulative
                            .saturating_add(histogram.counts[index].load(Ordering::Relaxed));
                        let _ = writeln!(
                            out,
                            "{}_bucket{} {cumulative}",
                            histogram.name,
                            render_bucket_labels(Some(*bound), &key.labels)
                        );
                    }
                    let _ = writeln!(
                        out,
                        "{}_bucket{} {}",
                        histogram.name,
                        render_bucket_labels(None, &key.labels),
                        histogram.count()
                    );
                    let _ = writeln!(
                        out,
                        "{}_sum{} {}",
                        histogram.name,
                        render_labels(&key.labels),
                        format_seconds_us(histogram.sum_us.load(Ordering::Relaxed))
                    );
                    let _ = writeln!(out, "{}_count{} {}", histogram.name, render_labels(&key.labels), histogram.count());
                }
            }
        }
        out
    }
}

fn render_labels(labels: &[(String, String)]) -> String {
    if labels.is_empty() {
        return String::new();
    }
    let mut rendered = String::from("{");
    for (index, (name, value)) in labels.iter().enumerate() {
        if index > 0 {
            rendered.push(',');
        }
        rendered.push_str(name);
        rendered.push_str("=\"");
        rendered.push_str(value);
        rendered.push('"');
    }
    rendered.push('}');
    rendered
}

fn render_bucket_labels(bound_ms: Option<u64>, labels: &[(String, String)]) -> String {
    let le = match bound_ms {
        Some(bound) => format!("le=\"{}\"", format_seconds_ms(bound)),
        None => String::from("le=\"+Inf\""),
    };
    if labels.is_empty() {
        return format!("{{{le}}}");
    }
    let mut rendered = format!("{{{le}");
    for (name, value) in labels {
        rendered.push(',');
        rendered.push_str(name);
        rendered.push_str("=\"");
        rendered.push_str(value);
        rendered.push('"');
    }
    rendered.push('}');
    rendered
}

fn push_help_type(out: &mut String, name: &str, help: &str, kind: &str) {
    let escaped = help.replace('\\', "\\\\").replace('\n', "\\n");
    let _ = writeln!(out, "# HELP {name} {escaped}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

