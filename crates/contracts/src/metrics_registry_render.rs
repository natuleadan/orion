//! Prometheus rendering for [`InstrumentCatalog`](super::InstrumentCatalog).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use std::sync::atomic::Ordering;

use super::{MetricKind, InstrumentCatalog};
use crate::metrics_text::format_seconds_ms;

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
                        format_seconds_ms(histogram.sum_ms.load(Ordering::Relaxed))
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

