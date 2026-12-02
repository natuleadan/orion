//! Public surface required for RED and access-log policy.

use orion_runtime::{
    AccessLogMode, HTTP_ENDPOINT_STATUS_TOTAL, RedMetrics, RedSnapshot, StatusClass,
};

#[test]
fn red_surface_is_reexported() {
    fn assert_type<T>() {}
    assert_type::<RedMetrics>();
    assert_type::<RedSnapshot>();
    assert_type::<StatusClass>();
    assert_type::<AccessLogMode>();
    assert_eq!(HTTP_ENDPOINT_STATUS_TOTAL, "orion_http_endpoint_status_total");
}

#[test]
fn access_log_policy_skips_only_2xx() {
    assert!(!AccessLogMode::Skip2xx.should_log(200));
    assert!(AccessLogMode::Skip2xx.should_log(404));
}
