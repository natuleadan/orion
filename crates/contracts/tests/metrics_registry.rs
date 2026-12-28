//! Integration tests for the consumer metrics registry.

use std::sync::Arc;

use orion_contracts::metrics_registry::InstrumentCatalog;
use orion_contracts::observe::DurationBuckets;

#[test]
fn names_are_validated_and_kinds_do_not_conflict() {
    let registry = InstrumentCatalog::new();
    assert_eq!(
        registry.counter("9bad", "x").expect_err("digit first").code(),
        "METRICS_INVALID_NAME",
        "names must not start with a digit"
    );
    assert!(registry.counter("has-dash", "x").is_err(), "dashes are rejected");
    assert!(registry.counter("", "x").is_err(), "empty names are rejected");
    let counter = registry.counter("orders_placed_total", "Total orders").expect("valid name");
    let same = registry.counter("orders_placed_total", "Other help").expect("same kind retrieved");
    assert!(Arc::ptr_eq(&counter, &same), "same name and kind returns the same handle");
    assert_eq!(
        registry.gauge("orders_placed_total", "x").expect_err("kind conflict").code(),
        "METRICS_NAME_CONFLICT",
        "a name keeps a single kind"
    );
}

#[test]
fn reserved_builtin_names_are_rejected() {
    let registry = InstrumentCatalog::new();
    for reserved in [
        "orion_http_requests_total",
        "orion_http_request_duration_seconds_bucket",
        "orion_slo_window_requests",
        "orion_unmatched_total",
    ] {
        assert_eq!(
            registry.counter(reserved, "x").expect_err("reserved").code(),
            "METRICS_NAME_RESERVED",
            "built-in family cannot be shadowed: {reserved}"
        );
    }
}

#[test]
fn counter_gauge_and_histogram_render() {
    let registry = InstrumentCatalog::new();
    let counter = registry.counter("orders_placed_total", "Total orders placed").expect("counter");
    counter.inc();
    counter.inc_by(4);
    let gauge = registry.gauge("active_connections", "Active connections").expect("gauge");
    gauge.set(40);
    gauge.inc();
    gauge.dec();
    gauge.dec();
    let histogram = registry
        .histogram("payment_ms", "Payment duration", DurationBuckets::standard())
        .expect("histogram");
    histogram.record_ms(3);
    histogram.record_ms(9999);

    let rendered = registry.render_prometheus();
    assert!(rendered.contains("# HELP orders_placed_total Total orders placed"), "{rendered}");
    assert!(rendered.contains("# TYPE orders_placed_total counter"), "{rendered}");
    assert!(rendered.contains("orders_placed_total 5\n"), "{rendered}");
    assert!(rendered.contains("active_connections 39\n"), "gauge arithmetic: {rendered}");
    assert!(rendered.contains("payment_ms_bucket{le=\"0.005\"} 1\n"), "first bucket: {rendered}");
    assert!(rendered.contains("payment_ms_bucket{le=\"+Inf\"} 2\n"), "overflow in +Inf: {rendered}");
    assert!(rendered.contains("payment_ms_sum 10.002\n"), "sum in seconds: {rendered}");
    assert!(rendered.contains("payment_ms_count 2\n"), "{rendered}");
}

#[test]
fn labeled_series_render_with_help_once_and_reserved_names_stay_reserved() {
    let registry = InstrumentCatalog::new();
    let get = registry
        .counter_labeled("bench_requests_total", "Bench requests", &[("route", "/orders/{id}"), ("method", "GET")])
        .expect("labeled counter");
    get.inc_by(2);
    let post = registry
        .counter_labeled("bench_requests_total", "Other help ignored", &[("method", "POST"), ("route", "/orders/{id}")])
        .expect("second series");
    post.inc();
    assert_eq!(get.labels().len(), 2, "labels kept sorted by name");

    assert_eq!(
        registry.counter_labeled("bench_requests_total", "x", &[("route", "a\rb")])
            .expect_err("carriage return in value")
            .code(),
        "METRICS_INVALID_LABEL",
        "values with carriage returns are rejected"
    );
    assert_eq!(
        registry.counter_labeled("bench_requests_total", "x", &[("route", &"v".repeat(257))])
            .expect_err("oversized value")
            .code(),
        "METRICS_INVALID_LABEL",
        "values over 256 bytes are rejected"
    );
    assert_eq!(
        registry.counter_labeled("bench_requests_total", "x", &[("method", "GET"), ("method", "POST")])
            .expect_err("duplicate label name")
            .code(),
        "METRICS_INVALID_LABEL",
        "duplicate label names are rejected"
    );
    assert_eq!(
        registry.counter_labeled("bench_requests_total", "x", &[("9bad", "v")])
            .expect_err("digit label name")
            .code(),
        "METRICS_INVALID_LABEL",
        "label names follow the Prometheus grammar"
    );
    assert_eq!(
        registry.counter_labeled("orion_http_requests_total", "x", &[("route", "/x")])
            .expect_err("reserved even labeled")
            .code(),
        "METRICS_NAME_RESERVED",
        "reserved names stay reserved with labels"
    );

    let rendered = registry.render_prometheus();
    assert_eq!(rendered.matches("# HELP bench_requests_total").count(), 1, "help once per family: {rendered}");
    assert!(rendered.contains("bench_requests_total{method=\"GET\",route=\"/orders/{id}\"} 2\n"), "get series: {rendered}");
    assert!(rendered.contains("bench_requests_total{method=\"POST\",route=\"/orders/{id}\"} 1\n"), "post series: {rendered}");
}

#[test]
fn series_cap_and_record_duration() {
    let registry = InstrumentCatalog::new();
    for index in 0..128 {
        let value = format!("v{index}");
        registry
            .counter_labeled("capped_total", "Capped", &[("slot", &value)])
            .expect("series within cap");
    }
    assert_eq!(
        registry.counter_labeled("capped_total", "Capped", &[("slot", "overflow")])
            .expect_err("series cap")
            .code(),
        "METRICS_SERIES_CARDINALITY",
        "the 129th series is rejected"
    );

    let histogram = registry
        .histogram("timed_ms", "Timed", orion_contracts::observe::DurationBuckets::standard())
        .expect("histogram");
    histogram.record_duration(std::time::Duration::from_millis(1500));
    let rendered = registry.render_prometheus();
    assert!(rendered.contains("timed_ms_bucket{le=\"2.5\"} 1\n"), "duration lands by milliseconds: {rendered}");
    assert!(rendered.contains("timed_ms_sum 1.5\n"), "sum renders seconds: {rendered}");
}


#[test]
fn exposition_parses_with_hostile_help_and_rejects_hostile_labels() {
    let registry = InstrumentCatalog::new();
    let counter = registry
        .counter("parseable_total", "Line one\nLine two \\ \"quoted\"")
        .expect("valid metric");
    counter.inc();
    assert!(registry
        .counter_labeled("parseable_total", "bad", &[("route", "bad\nvalue")])
        .is_err());
    let rendered = registry.render_prometheus();
    let mut help_lines = 0_usize;
    for line in rendered.lines() {
        if let Some(help) = line.strip_prefix("# HELP parseable_total ") {
            help_lines += 1;
            assert!(!help.contains('\n'), "newline escaped in HELP");
            assert!(help.contains("\\n") && help.contains("\\\\"), "escape present: {help}");
        }
        if line.starts_with("# TYPE parseable_total ") {
            assert!(line.ends_with("counter"));
        }
    }
    assert_eq!(help_lines, 1, "one HELP line per family");
    assert!(rendered.contains("parseable_total 1\n"));
}
