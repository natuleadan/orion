//! Admission control and provider health scenarios.

use orion_contracts::{HealthProbe, PoolHealthState};
use orion_facade::{ConnectionAdmission, ProviderVitals};

#[test]
fn socket_limit_is_independent_from_request_limit() {
    let admission = ConnectionAdmission::new(1, 2);
    let socket = admission.accept().expect("first socket");
    assert!(admission.accept().is_err());
    let first = admission.start_request().expect("first request");
    let second = admission.start_request().expect("second request");
    assert!(admission.start_request().is_err());
    assert_eq!(admission.active_connections(), 1);
    assert_eq!(admission.active_requests(), 2);
    drop(socket);
    drop(first);
    drop(second);
    assert_eq!(admission.active_connections(), 0);
    assert_eq!(admission.active_requests(), 0);
}

#[test]
fn released_slots_can_be_reused() {
    let admission = ConnectionAdmission::new(1, 1);
    {
        let _guard = admission.accept().expect("accepted");
        assert!(admission.accept().is_err());
    }
    let _guard = admission.accept().expect("reused");
}

#[test]
fn provider_health_starts_healthy() {
    let rt = tokio::runtime::Builder::new_current_thread().build().expect("rt");
    let health = ProviderVitals::new();
    let snapshot = rt.block_on(health.health()).expect("health");
    assert_eq!(snapshot.state, PoolHealthState::Healthy);
    assert_eq!(snapshot.utilization_pct, 0);
}

#[test]
fn provider_health_degrades_with_errors() {
    let rt = tokio::runtime::Builder::new_current_thread().build().expect("rt");
    let health = ProviderVitals::new();
    for _ in 0..10 {
        health.record_construct();
    }
    health.record_error("db timeout");
    let snapshot = rt.block_on(health.health()).expect("health");
    assert_eq!(snapshot.state, PoolHealthState::Degraded);
    assert_eq!(snapshot.utilization_pct, 10);
    assert_eq!(health.recorded_failures(), 1);
    assert_eq!(health.last_error().as_deref(), Some("db timeout"));
}

#[test]
fn provider_health_saturates_at_high_error_ratio() {
    let rt = tokio::runtime::Builder::new_current_thread().build().expect("rt");
    let health = ProviderVitals::new();
    health.record_construct();
    for _ in 0..3 {
        health.record_error("down");
    }
    let snapshot = rt.block_on(health.health()).expect("health");
    assert_eq!(snapshot.state, PoolHealthState::Saturated);
}
