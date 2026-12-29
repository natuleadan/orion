//! `OpenMetrics` 1.0.0 text exposition renderer and metric suffix/label hygiene.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use std::collections::BTreeMap;

use super::float::format_exposition_f64;
use super::render::{render_bucket_labels, render_labels};
use super::{InstrumentCatalog, MetricKind, SeriesKey};
use crate::error::{DomainError, ErrorKind};
use crate::metrics_text::format_seconds_us;

/// Standard `OpenMetrics` 1.0.0 text exposition `Content-Type` header value.
pub const CONTENT_TYPE_OPENMETRICS: &str =
    "application/openmetrics-text; version=1.0.0; charset=utf-8";

/// Checks that registering `name` as `kind` does not collide with an existing
/// metric family's generated sample suffixes (`_total`, `_bucket`, `_sum`, `_count`).
pub(super) fn check_suffix_collision(
    inner: &BTreeMap<SeriesKey, MetricKind>,
    name: &str,
    kind: &str,
) -> Result<(), DomainError> {
    let candidate_names = generated_sample_names(name, kind);
    for (existing_key, existing_kind) in inner {
        if existing_key.name == name {
            continue;
        }
        let existing_tag = super::kind_tag(existing_kind);
        let existing_names = generated_sample_names(&existing_key.name, existing_tag);
        if candidate_names.iter().any(|c| existing_names.contains(c)) {
            return Err(DomainError::new(
                ErrorKind::Conflict,
                "METRICS_SUFFIX_COLLISION",
                "metric sample suffix collides with an already registered metric family",
            ));
        }
    }
    Ok(())
}

fn generated_sample_names(name: &str, kind: &str) -> Vec<String> {
    let mut names = Vec::with_capacity(4);
    names.push(String::from(name));
    match kind {
        "counter" => {
            if let Some(stem) = name.strip_suffix("_total").filter(|s| !s.is_empty()) {
                names.push(String::from(stem));
            } else if !name.ends_with("_total") {
                names.push(format!("{name}_total"));
            }
        }
        "histogram" => {
            names.push(format!("{name}_bucket"));
            names.push(format!("{name}_sum"));
            names.push(format!("{name}_count"));
        }
        _ => {}
    }
    names
}

fn push_openmetrics_help_type(out: &mut String, family: &str, help: &str, kind: &str) {
    let escaped = help
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\r', "")
        .replace('\n', "\\n");
    let _ = writeln!(out, "# HELP {family} {escaped}");
    let _ = writeln!(out, "# TYPE {family} {kind}");
}

impl InstrumentCatalog {
    /// Formats all registered series using the `OpenMetrics` 1.0.0 text grammar,
    /// ensuring counter families omit a trailing `_total`, counter samples carry `_total`,
    /// and the payload ends with `# EOF\n`.
    #[must_use]
    pub fn render_openmetrics(&self) -> String {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = String::new();
        let mut emitted: Vec<String> = Vec::new();
        for (key, kind) in inner.iter() {
            let (raw_name, help, tag) = match kind {
                MetricKind::Counter(c) => (c.name(), c.help.as_str(), "counter"),
                MetricKind::FloatCounter(c) => (c.name(), c.help.as_str(), "counter"),
                MetricKind::Gauge(g) => (g.name(), g.help.as_str(), "gauge"),
                MetricKind::FloatGauge(g) => (g.name(), g.help.as_str(), "gauge"),
                MetricKind::Histogram(h) => (h.name(), h.help.as_str(), "histogram"),
            };
            let family = if tag == "counter" {
                raw_name
                    .strip_suffix("_total")
                    .filter(|s| !s.is_empty())
                    .unwrap_or(raw_name)
            } else {
                raw_name
            };
            let header_key = format!("{tag}:{family}");
            if !emitted.contains(&header_key) {
                push_openmetrics_help_type(&mut out, family, help, tag);
                emitted.push(header_key);
            }
            match kind {
                MetricKind::Counter(c) => {
                    let _ = writeln!(
                        out,
                        "{family}_total{} {}",
                        render_labels(&key.labels),
                        c.value()
                    );
                }
                MetricKind::FloatCounter(c) => {
                    let _ = writeln!(
                        out,
                        "{family}_total{} {}",
                        render_labels(&key.labels),
                        format_exposition_f64(c.value())
                    );
                }
                MetricKind::Gauge(g) => {
                    let _ = writeln!(out, "{family}{} {}", render_labels(&key.labels), g.value());
                }
                MetricKind::FloatGauge(g) => {
                    let _ = writeln!(
                        out,
                        "{family}{} {}",
                        render_labels(&key.labels),
                        format_exposition_f64(g.value())
                    );
                }
                MetricKind::Histogram(h) => {
                    let (bucket_counts, total_count, sum_us) = h.monotonic_snapshot();
                    let mut cumulative = 0_u64;
                    for (index, bound) in h.buckets.as_slice().iter().enumerate() {
                        cumulative = cumulative.saturating_add(bucket_counts[index]);
                        let _ = writeln!(
                            out,
                            "{family}_bucket{} {cumulative}",
                            render_bucket_labels(Some(*bound), &key.labels)
                        );
                    }
                    let _ = writeln!(
                        out,
                        "{family}_bucket{} {total_count}",
                        render_bucket_labels(None, &key.labels)
                    );
                    let _ = writeln!(
                        out,
                        "{family}_sum{} {}",
                        render_labels(&key.labels),
                        format_seconds_us(sum_us)
                    );
                    let _ = writeln!(
                        out,
                        "{family}_count{} {total_count}",
                        render_labels(&key.labels)
                    );
                }
            }
        }
        out.push_str("# EOF\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{CONTENT_TYPE_OPENMETRICS, InstrumentCatalog};
    use crate::observe::DurationBuckets;

    #[test]
    fn openmetrics_normalizes_total_suffix_rejects_collisions_and_reserved_labels() {
        assert!(CONTENT_TYPE_OPENMETRICS.contains("version=1.0.0"));
        let cat = InstrumentCatalog::new();
        let c1 = cat.counter("hits", "Total \"hits\"").expect("hits");
        c1.inc_by(3);
        let fc = cat.float_counter("cost_total", "Total cost").expect("cost_total");
        fc.add(1.5).expect("add");
        assert!(fc.add(-0.1).is_err());
        assert!(fc.add(f64::NAN).is_err());

        let fg = cat.float_gauge("temp_c", "Temperature").expect("temp_c");
        fg.set(21.5);
        fg.sub(1.0);

        // Suffix collisions rejected in both directions.
        assert!(cat.gauge("hits_total", "clash").is_err());
        assert!(cat.counter("cost", "clash").is_err());
        let h = cat
            .histogram("req_dur", "Latency", DurationBuckets::linear(10, 10, 2).expect("b"))
            .expect("hist");
        h.record_us(5_000);
        assert!(cat.counter("req_dur_bucket", "clash").is_err());
        assert!(cat.counter("req_dur_sum", "clash").is_err());
        assert!(cat.counter("req_dur_count", "clash").is_err());

        // Int/float mixing under the same metric family must be rejected even with different labels.
        cat.counter_labeled("mixed_c", "h", &[("a", "1")]).expect("int c");
        assert!(cat.float_counter_labeled("mixed_c", "h", &[("a", "2")]).is_err());

        // Counter named "_total" must not emit an empty family name.
        let bare = cat.counter("_total", "bare").expect("bare total");
        bare.inc();
        assert!(cat.render_openmetrics().contains("# TYPE _total counter\n"));

        // Reserved label names rejected.
        assert!(cat.counter_labeled("ok_c", "h", &[("__name__", "x")]).is_err());
        assert!(
            cat.histogram_labeled(
                "ok_h",
                "h",
                &[("le", "1")],
                DurationBuckets::linear(10, 10, 1).expect("b")
            )
            .is_err()
        );

        let text = cat.render_openmetrics();
        assert!(text.ends_with("# EOF\n"));
        assert!(text.contains("# HELP hits Total \\\"hits\\\"\n# TYPE hits counter\nhits_total 3\n"));
        assert!(text.contains("# TYPE cost counter\ncost_total 1.5\n"));
        assert!(text.contains("temp_c 20.5\n"));
        assert!(text.contains("req_dur_count 1\n"));
    }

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
