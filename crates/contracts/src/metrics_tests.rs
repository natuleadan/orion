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
fn red_recording_gate_flips_and_restores() {
    assert!(super::red_recording_enabled(), "recording starts enabled");
    super::disable_red_recording();
    assert!(!super::red_recording_enabled(), "gate reports disabled");
    assert_eq!(
        super::record_red_micros(404, 10),
        super::StatusClass::ClientError,
        "disabled recording still classifies the status"
    );
    let returned = super::record_http_error();
    assert!(returned <= super::http_errors_total(), "disabled recording returns the current total without counting");
    super::enable_red_recording();
    assert!(super::red_recording_enabled(), "gate restores enabled");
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
