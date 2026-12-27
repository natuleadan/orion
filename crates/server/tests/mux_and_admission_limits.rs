#![cfg(feature = "resilience")]
#![allow(missing_docs, reason = "integration test")]

use orion_mux::{DetectedProtocol, GoAwayFrame, IncrementalSniffer, RapidResetGuard}; use orion_server::ConnectionAdmission;

#[test]
fn mux_incremental_sniffer_handles_partial_http2_preface_under_24_bytes() {
    let mut sniffer = IncrementalSniffer::new();
    assert_eq!(
        sniffer.feed(b"PRI * HTTP/2.0"),
        DetectedProtocol::NeedMore
    );
    assert_eq!(
        sniffer.feed(b"\r\n\r\nSM\r\n\r\n"),
        DetectedProtocol::Http2Cleartext
    );

    let mut h1 = IncrementalSniffer::new();
    assert_eq!(
        h1.feed(b"GET /health HTTP/1.1\r\n\r\n"),
        DetectedProtocol::Http1
    );
}

#[test]
fn connection_admission_enforces_tcp_and_concurrent_request_caps_cleanly() {
    let admission = ConnectionAdmission::new(1, 2);
    let conn1 = admission.accept().expect("first conn");
    assert!(admission.accept().is_err(), "second conn must be rejected at cap");
    drop(conn1);
    let _conn2 = admission.accept().expect("slot freed after drop");

    let req1 = admission.start_request().expect("req 1");
    let _req2 = admission.start_request().expect("req 2");
    assert!(admission.start_request().is_err(), "3rd concurrent req rejected");
    drop(req1);
    let _req3 = admission.start_request().expect("request slot freed after drop");
}

#[test]
fn rapid_reset_guard_emits_enhance_your_calm_goaway_and_resets_across_windows() {
    let mut guard = RapidResetGuard::new(3, 1_000);
    assert!(guard.record_reset_or_goaway(100, 1).is_ok());
    assert!(guard.record_reset_or_goaway(200, 3).is_ok());
    assert!(guard.record_reset_or_goaway(300, 5).is_ok());
    assert_eq!(
        guard.record_reset_or_goaway(400, 7),
        Err(GoAwayFrame {
            last_stream_id: 7,
            error_code: 0x0b,
        })
    );
    assert!(guard.record_reset_or_goaway(1_500, 9).is_ok());
}
