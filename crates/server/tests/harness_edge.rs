//! Adversarial edge tests for the in-memory `TestHarness`.

use std::collections::BTreeMap;

use orion_contracts::ErrorKind;
use orion_harness::{HarnessResponse, PolicyMatrix, TestHarness, TestMesh};

fn response(status: u16, location: Option<&str>) -> HarnessResponse {
    let mut headers = BTreeMap::new();
    if let Some(location) = location {
        headers.insert(String::from("location"), String::from(location));
    }
    HarnessResponse {
        status,
        headers,
        body: Vec::new(),
    }
}

#[test]
fn following_redirects_reaches_200_and_detects_loops_and_limits() {
    let harness = TestHarness::new();
    let final_response = harness
        .request_rest_following("GET", "/a", b"", |_method, path, _body| {
            if path == "/b" {
                response(200, None)
            } else {
                response(302, Some("/b"))
            }
        })
        .expect("followed");
    assert_eq!(final_response.status, 200);

    let loop_err = harness
        .request_rest_following("GET", "/a", b"", |_method, path, _body| {
            if path == "/a" {
                response(302, Some("/b"))
            } else {
                response(302, Some("/a"))
            }
        })
        .expect_err("loop");
    assert_eq!(loop_err.code(), "HARNESS_REDIRECT_LOOP");

    let mut hops = 0_u32;
    let limit_err = harness
        .request_rest_following("GET", "/a", b"", |_method, _path, _body| {
            hops += 1;
            response(302, Some(&format!("/hop-{hops}")))
        })
        .expect_err("limit");
    assert_eq!(limit_err.code(), "HARNESS_REDIRECT_LIMIT");

    let unsafe_err = harness
        .request_rest_following("GET", "/a", b"", |_method, path, _body| {
            if path == "/a" {
                response(302, Some(""))
            } else {
                response(200, None)
            }
        })
        .expect_err("unsafe location");
    assert_eq!(unsafe_err.code(), "HARNESS_REDIRECT_UNSAFE");
}

#[test]
fn policy_matrix_and_header_assertions_report_failures() {
    let mut matrix = PolicyMatrix::default();
    let missing = matrix.verify("admin", "/orders", 200).expect_err("missing");
    assert_eq!(missing.code(), "MATRIX_RULE_MISSING");
    matrix.expect("admin", "/orders", 200);
    let mismatch = matrix.verify("admin", "/orders", 403).expect_err("mismatch");
    assert_eq!(mismatch.code(), "MATRIX_STATUS_MISMATCH");

    let resp = HarnessResponse {
        status: 200,
        headers: BTreeMap::from([(
            String::from("set-cookie"),
            String::from("sid=secret"),
        )]),
        body: Vec::new(),
    };
    let present = resp.assert_header_absent("set-cookie").expect_err("present");
    assert_eq!(present.code(), "HARNESS_HEADER_PRESENT");
    let leak = resp
        .assert_header_not_contains("set-cookie", "secret")
        .expect_err("leak");
    assert_eq!(leak.code(), "HARNESS_HEADER_LEAK");
}

#[test]
fn barrier_checked_exposes_failed_tasks_and_mesh_is_bounded() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let results = runtime.block_on(async {
        TestHarness::run_with_barrier_checked(2, |idx| async move {
            assert!(idx != 0, "boom");
            7_u32
        })
        .await
    });
    assert_eq!(results.len(), 2);
    assert_eq!(
        results[0].as_ref().expect_err("panicked").code(),
        "HARNESS_BARRIER_TASK_FAILED"
    );
    assert_eq!(results[0].as_ref().expect_err("panicked").kind(), ErrorKind::Unavailable);
    assert_eq!(*results[1].as_ref().expect("ok"), 7);

    let mut mesh = TestMesh::default();
    for _ in 0..1_024 {
        mesh.try_send("a", "b", b"tick".to_vec()).expect("within cap");
    }
    let overflow = mesh.try_send("a", "b", b"tick".to_vec()).expect_err("overflow");
    assert_eq!(overflow.code(), "HARNESS_MESH_OVERFLOW");
    assert_eq!(mesh.recv("a", "b").len(), 1_024);
}

#[test]
fn drain_with_zero_timeout_reports_leak_and_aborts() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let err = runtime.block_on(async {
        let mut harness = TestHarness::new();
        harness.spawn_tracked(std::future::pending());
        harness.drain(0).await.expect_err("leak")
    });
    assert_eq!(err.code(), "FACADE_HARNESS_TASK_LEAK");
}
