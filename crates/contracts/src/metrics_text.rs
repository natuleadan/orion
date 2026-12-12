//! Prometheus text exposition rendering for RED counters.
//!
//! Renders the existing process counters in the Prometheus text
//! exposition format (version 0.0.4): `HELP` and `TYPE` lines per
//! metric family followed by plain integer samples. Label values are
//! the closed status-class set from `metrics`, so no escaping of
//! caller input is ever needed and cardinality stays bounded by
//! construction. Rendering builds a single `String` by successive
//! pushes; counting on the hot path never allocates.

use alloc::string::String;
use core::fmt::Write as _;

use crate::metrics::{
    HTTP_ENDPOINT_STATUS_TOTAL, HTTP_ERRORS_TOTAL, HTTP_REQUEST_DURATION_SECONDS,
    HTTP_REQUESTS_IN_FLIGHT, RedSnapshot, StatusClassSnapshot, duration_histogram_snapshot,
    duration_histograms_by_class, http_errors_total, requests_in_flight,
};
use crate::observe::{UNMATCHED_TOTAL, unmatched_total};
use crate::metrics_slo::SloReport;

/// Metric name for total observed requests.
pub const HTTP_REQUESTS_TOTAL: &str = "orion_http_requests_total";

/// Metric name for RED server errors rendered from a snapshot.
///
/// Distinct from `HTTP_ERRORS_TOTAL`, which names the process-wide
/// translated-error counter, so one name always measures one thing.
pub const HTTP_SERVER_ERRORS_TOTAL: &str = "orion_http_server_errors_total";

/// Metric name for accumulated observed duration.
pub const HTTP_DURATION_MS_TOTAL: &str = "orion_http_duration_milliseconds_total";

/// Formats microseconds as a Prometheus seconds decimal without floats.
pub(crate) fn format_seconds_us(us: u64) -> String {
    let whole = us / 1_000_000;
    let frac = us % 1_000_000;
    if frac == 0 {
        return alloc::format!("{whole}");
    }
    let mut digits = alloc::format!("{frac:06}");
    while digits.ends_with('0') {
        digits.pop();
    }
    alloc::format!("{whole}.{digits}")
}

/// Formats milliseconds as a Prometheus seconds decimal without floats.
pub(crate) fn format_seconds_ms(ms: u64) -> String {
    format_seconds_us(ms.saturating_mul(1_000))
}

fn push_family(out: &mut String, name: &str, help: &str, value: u64) {
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push_str("\n# TYPE ");
    out.push_str(name);
    out.push_str(" counter\n");
    out.push_str(name);
    out.push(' ');
    let _ = write!(out, "{value}");
    out.push('\n');
}

/// Renders one RED snapshot in Prometheus text exposition format.
///
/// ```
/// use orion_contracts::metrics_text::render_prometheus_text;
/// use orion_contracts::RedMetrics;
///
/// let metrics = RedMetrics::new();
/// metrics.record(200, 5);
/// let text = render_prometheus_text(&metrics.snapshot());
/// assert!(text.contains("orion_http_requests_total 1\n"));
/// ```
#[must_use]
pub fn render_prometheus_text(snapshot: &RedSnapshot) -> String {
    let mut out = String::new();
    push_family(
        &mut out,
        HTTP_REQUESTS_TOTAL,
        "Total observed HTTP requests.",
        snapshot.requests,
    );
    push_family(&mut out, HTTP_SERVER_ERRORS_TOTAL, "Total observed HTTP server errors.", snapshot.errors);
    push_family(
        &mut out,
        HTTP_DURATION_MS_TOTAL,
        "Accumulated observed HTTP duration in milliseconds.",
        snapshot.duration_ms,
    );
    out
}

/// Renders a RED snapshot plus bounded status-class counters.
///
/// ```
/// use orion_contracts::metrics_text::render_prometheus_text_with_status_classes;
/// use orion_contracts::metrics::StatusClassCounts;
/// use orion_contracts::{RedMetrics, StatusClass};
///
/// let metrics = RedMetrics::new();
/// let classes = StatusClassCounts::new();
/// metrics.record(503, 7);
/// classes.record(StatusClass::ServerError);
/// let text = render_prometheus_text_with_status_classes(&metrics.snapshot(), &classes.snapshot());
/// assert!(text.contains("orion_http_endpoint_status_total{class=\"5xx\"} 1\n"));
/// ```
#[must_use]
pub fn render_prometheus_text_with_status_classes(
    snapshot: &RedSnapshot,
    classes: &StatusClassSnapshot,
) -> String {
    let mut out = render_prometheus_text(snapshot);
    out.push_str("# HELP ");
    out.push_str(HTTP_ENDPOINT_STATUS_TOTAL);
    out.push_str(" Total observed HTTP responses by status class.\n# TYPE ");
    out.push_str(HTTP_ENDPOINT_STATUS_TOTAL);
    out.push_str(" counter\n");
    for (label, value) in
        [("2xx", classes.success), ("4xx", classes.client_error), ("5xx", classes.server_error)]
    {
        let _ = writeln!(out, "{HTTP_ENDPOINT_STATUS_TOTAL}{{class=\"{label}\"}} {value}");
    }
    let histogram = duration_histogram_snapshot();
    let _ = writeln!(out, "# HELP {HTTP_REQUEST_DURATION_SECONDS} Request duration in seconds.");
    let _ = writeln!(out, "# TYPE {HTTP_REQUEST_DURATION_SECONDS} histogram");
    let mut cumulative = 0_u64;
    for index in 0..histogram.bucket_len {
        cumulative = cumulative.saturating_add(histogram.counts[index]);
        let bound = format_seconds_ms(histogram.bounds_ms[index]);
        let _ = writeln!(out, "{HTTP_REQUEST_DURATION_SECONDS}_bucket{{le=\"{bound}\"}} {cumulative}");
    }
    let _ = writeln!(out, "{HTTP_REQUEST_DURATION_SECONDS}_bucket{{le=\"+Inf\"}} {}", histogram.count);
    let _ = writeln!(out, "{HTTP_REQUEST_DURATION_SECONDS}_sum {}", format_seconds_us(histogram.sum_us));
    let _ = writeln!(out, "{HTTP_REQUEST_DURATION_SECONDS}_count {}", histogram.count);
    for (label, snapshot) in ["2xx", "4xx", "5xx"].into_iter().zip(duration_histograms_by_class()) {
        let mut cumulative = 0_u64;
        for index in 0..snapshot.bucket_len {
            cumulative = cumulative.saturating_add(snapshot.counts[index]);
            let bound = format_seconds_ms(snapshot.bounds_ms[index]);
            let _ = writeln!(out, "{HTTP_REQUEST_DURATION_SECONDS}_bucket{{le=\"{bound}\",class=\"{label}\"}} {cumulative}");
        }
        let _ = writeln!(out, "{HTTP_REQUEST_DURATION_SECONDS}_bucket{{le=\"+Inf\",class=\"{label}\"}} {}", snapshot.count);
        let _ = writeln!(out, "{HTTP_REQUEST_DURATION_SECONDS}_sum{{class=\"{label}\"}} {}", format_seconds_us(snapshot.sum_us));
        let _ = writeln!(out, "{HTTP_REQUEST_DURATION_SECONDS}_count{{class=\"{label}\"}} {}", snapshot.count);
    }
    let _ = writeln!(out, "# HELP {HTTP_ERRORS_TOTAL} Total translated HTTP errors.");
    let _ = writeln!(out, "# TYPE {HTTP_ERRORS_TOTAL} counter");
    let _ = writeln!(out, "{HTTP_ERRORS_TOTAL} {}", http_errors_total());
    let _ = writeln!(out, "# HELP {UNMATCHED_TOTAL} Total unmatched HTTP requests (404 without a route template).");
    let _ = writeln!(out, "# TYPE {UNMATCHED_TOTAL} counter");
    let _ = writeln!(out, "{UNMATCHED_TOTAL} {}", unmatched_total());
    let _ = writeln!(out, "# HELP {HTTP_REQUESTS_IN_FLIGHT} Requests currently in flight.");
    let _ = writeln!(out, "# TYPE {HTTP_REQUESTS_IN_FLIGHT} gauge");
    let _ = writeln!(out, "{HTTP_REQUESTS_IN_FLIGHT} {}", requests_in_flight());
    out
}

/// Renders one error-budget report as Prometheus gauges.
///
/// The window and target are the caller's composition (see
/// `error_budget`): this renderer only exposes a computed report,
/// so no SLO policy is invented by the exposition path. Append the
/// returned text to a scrape body directly after
/// [`render_prometheus_text_with_status_classes`].
///
/// # Examples
///
/// ```
/// use orion_contracts::metrics_slo::error_budget;
/// use orion_contracts::metrics_text::render_slo_text;
/// use orion_contracts::RedMetrics;
///
/// let metrics = RedMetrics::new();
/// for _ in 0..99 {
///     metrics.record(200, 1);
/// }
/// metrics.record(503, 1);
/// let report = error_budget(&RedMetrics::new().snapshot(), &metrics.snapshot(), 20)
///     .expect("valid window");
/// let text = render_slo_text(&report);
/// assert!(text.contains("orion_slo_remaining_errors 1\n"), "{text}");
/// assert!(text.contains("orion_slo_budget_exhausted 0\n"), "{text}");
/// ```
#[must_use]
pub fn render_slo_text(report: &SloReport) -> String {
    let mut out = String::new();
    let families: [(&str, &str, i128); 5] = [
        ("orion_slo_window_requests", "Requests observed in the SLO window.", i128::from(report.window_requests)),
        ("orion_slo_window_errors", "Server errors observed in the SLO window.", i128::from(report.window_errors)),
        ("orion_slo_allowed_errors", "Errors allowed by the target in the SLO window.", i128::from(report.allowed_errors)),
        ("orion_slo_remaining_errors", "Error budget remaining in the SLO window (negative when exhausted).", i128::from(report.remaining_errors)),
        ("orion_slo_budget_exhausted", "Whether the SLO window budget is exhausted (1) or not (0).", i128::from(report.exhausted)),
    ];
    for (name, help, value) in families {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} gauge");
        let _ = writeln!(out, "{name} {value}");
    }
    out
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::{render_prometheus_text, render_prometheus_text_with_status_classes};
    use crate::metrics::{RedMetrics, StatusClass, StatusClassCounts};

    #[test]
    fn zero_snapshot_still_emits_every_family() {
        let metrics = RedMetrics::new();
        let text = render_prometheus_text(&metrics.snapshot());
        assert!(text.contains("# TYPE orion_http_requests_total counter\n"), "{text}");
        assert!(text.contains("orion_http_requests_total 0\n"), "{text}");
        assert!(text.contains("orion_http_server_errors_total 0\n"), "{text}");
        assert!(text.contains("orion_http_duration_milliseconds_total 0\n"), "{text}");
        for family in [
            "orion_http_requests_total",
            "orion_http_server_errors_total",
            "orion_http_duration_milliseconds_total",
        ] {
            let help = format!("# HELP {family} ");
            assert_eq!(text.matches(&help).count(), 1, "HELP once for {family}: {text}");
            let sample = format!("{family} 0\n");
            assert_eq!(text.matches(&sample).count(), 1, "sample once for {family}: {text}");
        }
    }

    #[test]
    fn snapshot_values_render_verbatim() {
        let metrics = RedMetrics::new();
        metrics.record(200, 5);
        metrics.record(503, 7);
        let text = render_prometheus_text(&metrics.snapshot());
        assert!(text.contains("orion_http_requests_total 2\n"), "{text}");
        assert!(text.contains("orion_http_server_errors_total 1\n"), "{text}");
        assert!(text.contains("orion_http_duration_milliseconds_total 12\n"), "{text}");
    }

    #[test]
    fn status_classes_render_only_the_closed_label_set() {
        let metrics = RedMetrics::new();
        let classes = StatusClassCounts::new();
        metrics.record(200, 1);
        classes.record(StatusClass::Success);
        classes.record(StatusClass::Other);
        let text = render_prometheus_text_with_status_classes(&metrics.snapshot(), &classes.snapshot());
        assert!(text.contains("orion_http_endpoint_status_total{class=\"2xx\"} 1\n"), "{text}");
        assert!(text.contains("orion_http_endpoint_status_total{class=\"4xx\"} 0\n"), "{text}");
        assert!(text.contains("orion_http_endpoint_status_total{class=\"5xx\"} 0\n"), "{text}");
        assert!(!text.contains("other"), "unbounded label must never render: {text}");
    }

    #[test]
    fn histogram_and_gauge_render_with_bounded_families() {
        assert_eq!(super::format_seconds_ms(0), "0");
        assert_eq!(super::format_seconds_ms(5), "0.005");
        assert_eq!(super::format_seconds_ms(10), "0.01");
        assert_eq!(super::format_seconds_ms(250), "0.25");
        assert_eq!(super::format_seconds_ms(1000), "1");
        assert_eq!(super::format_seconds_ms(1500), "1.5");
        let metrics = RedMetrics::new();
        let classes = StatusClassCounts::new();
        let text = render_prometheus_text_with_status_classes(&metrics.snapshot(), &classes.snapshot());
        assert!(text.contains("# TYPE orion_http_request_duration_seconds histogram"), "{text}");
        assert!(text.contains("orion_http_request_duration_seconds_bucket{le=\"0.005\"}"), "{text}");
        assert!(text.contains("orion_http_request_duration_seconds_bucket{le=\"+Inf\"}"), "{text}");
        assert!(text.contains("orion_http_request_duration_seconds_sum "), "{text}");
        assert!(text.contains("orion_http_request_duration_seconds_count "), "{text}");
        assert_eq!(text.matches("# HELP orion_http_requests_in_flight ").count(), 1, "gauge help once: {text}");
        assert!(text.contains("# TYPE orion_http_requests_in_flight gauge"), "{text}");
        assert!(text.contains("orion_http_request_duration_seconds_bucket{le=\"0.005\",class=\"2xx\"}"), "per-class buckets render: {text}");
        assert!(text.contains("# TYPE orion_http_errors_total counter"), "errors family rendered: {text}");
        assert!(text.contains("# TYPE orion_unmatched_total counter"), "unmatched family rendered: {text}");
    }

    #[test]
    fn slo_report_renders_signed_remaining_and_exhaustion() {
        use crate::metrics_slo::SloReport;

        let report = SloReport {
            window_requests: 100,
            window_errors: 5,
            allowed_errors: 2,
            remaining_errors: -3,
            exhausted: true,
        };
        let text = super::render_slo_text(&report);
        assert!(text.contains("orion_slo_window_requests 100\n"), "{text}");
        assert!(text.contains("orion_slo_allowed_errors 2\n"), "{text}");
        assert!(text.contains("orion_slo_remaining_errors -3\n"), "{text}");
        assert!(text.contains("orion_slo_budget_exhausted 1\n"), "{text}");
        for family in [
            "orion_slo_window_requests",
            "orion_slo_window_errors",
            "orion_slo_allowed_errors",
            "orion_slo_remaining_errors",
            "orion_slo_budget_exhausted",
        ] {
            assert_eq!(text.matches(&format!("# HELP {family} ")).count(), 1, "HELP once: {text}");
            assert_eq!(text.matches(&format!("# TYPE {family} gauge")).count(), 1, "TYPE once: {text}");
        }
    }
}
