//! Harness response assertions and the recording stub invoker.

use std::collections::BTreeMap;

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, OperationCall, OperationInvoker,
    OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_harness::{HarnessResponse, StubInvoker};

fn run<F>(f: F)
where
    F: std::future::Future<Output = ()>,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(f);
}

fn sample_response() -> HarnessResponse {
    HarnessResponse {
        status: 201,
        headers: BTreeMap::from([(
            String::from("content-type"),
            String::from("application/json"),
        )]),
        body: br#"{"code":"ORDER_CREATED","items":[1,2],"total":42}"#.to_vec(),
    }
}

#[test]
fn status_and_header_assertions_match_and_report() {
    let response = sample_response();
    assert!(response.status_matches(201).is_ok());
    let wrong_status = response.status_matches(200).expect_err("status mismatch");
    assert_eq!(wrong_status.code(), "HARNESS_STATUS_MISMATCH");
    assert_eq!(wrong_status.kind(), orion_contracts::ErrorKind::InvalidInput);

    assert!(response.header_matches("Content-Type", "application/json").is_ok());
    let wrong_header = response
        .header_matches("content-type", "text/plain")
        .expect_err("header mismatch");
    assert_eq!(wrong_header.code(), "HARNESS_HEADER_MISMATCH");
    let missing = response.header_matches("x-absent", "v").expect_err("missing header");
    assert_eq!(missing.code(), "HARNESS_HEADER_MISMATCH");
}

#[test]
fn body_and_json_assertions_compare_structurally() {
    let response = sample_response();
    assert!(response.body_has_fragment("ORDER_CREATED").is_ok());
    let missing = response.body_has_fragment("nope").expect_err("body mismatch");
    assert_eq!(missing.code(), "HARNESS_BODY_MISSING");

    // Key order differs, parsed structure is identical.
    assert!(response
        .json_body_matches(r#"{"total":42,"code":"ORDER_CREATED","items":[1,2]}"#)
        .is_ok());
    let different = response
        .json_body_matches(r#"{"code":"ORDER_CREATED","items":[1,2],"total":43}"#)
        .expect_err("json mismatch");
    assert_eq!(different.code(), "HARNESS_JSON_MISMATCH");
    let invalid_expected =
        response.json_body_matches("{not json").expect_err("invalid expected json");
    assert_eq!(invalid_expected.code(), "HARNESS_JSON_INVALID");

    let garbage = HarnessResponse { status: 500, headers: BTreeMap::new(), body: b"oops".to_vec() };
    let invalid_body = garbage.json_body_matches("{}").expect_err("invalid body json");
    assert_eq!(invalid_body.code(), "HARNESS_JSON_INVALID");
}

#[test]
fn error_code_assertion_reads_the_structured_envelope() {
    let response = sample_response();
    assert!(response.error_code_matches("ORDER_CREATED").is_ok());
    let wrong = response.error_code_matches("OTHER").expect_err("code mismatch");
    assert_eq!(wrong.code(), "HARNESS_ERROR_CODE_MISMATCH");

    let no_code = HarnessResponse {
        status: 400,
        headers: BTreeMap::new(),
        body: br#"{"detail":"nope"}"#.to_vec(),
    };
    let missing = no_code.error_code_matches("ANY").expect_err("missing code field");
    assert_eq!(missing.code(), "HARNESS_ERROR_CODE_MISMATCH");
}

fn context(subject: Option<&str>) -> CallContext {
    let base = CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([3; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    );
    match subject {
        Some(subject) => base.with_authenticated_subject(subject),
        None => base,
    }
}

fn operation_call(operation: &str, payload: &[u8]) -> OperationCall {
    OperationCall {
        operation: String::from(operation),
        payload: payload.to_vec(),
        metadata: BTreeMap::new(),
    }
}

#[test]
fn stub_invoker_records_calls_and_responds_fixed_output() {
    run(async {
        let fixed = OperationOutput {
            status: 200,
            payload: b"fixed".to_vec(),
            metadata: BTreeMap::new(),
        };
        let stub = StubInvoker::new(fixed.clone());
        let ctx = context(Some("user-7"));

        let output = stub
            .invoke(&ctx, operation_call("orders.list", b"page=1"))
            .await
            .expect("stub invocation");
        assert_eq!(output, fixed);

        let calls = stub.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].operation, "orders.list");
        assert_eq!(calls[0].subject.as_deref(), Some("user-7"));
        assert_eq!(calls[0].payload, b"page=1");
        assert_eq!(stub.call_count(), 1);
        assert_eq!(stub.last_subject().as_deref(), Some("user-7"));

        stub.clear_calls();
        assert_eq!(stub.call_count(), 0);
        assert_eq!(stub.last_subject(), None);
    });
}

#[test]
fn stub_invoker_responder_closure_computes_output_per_call() {
    run(async {
        let stub = StubInvoker::with_responder(|_ctx, call| OperationOutput {
            status: 200,
            payload: call.operation.clone().into_bytes(),
            metadata: BTreeMap::new(),
        });
        let anonymous = context(None);

        let output = stub
            .invoke(&anonymous, operation_call("users.get", b""))
            .await
            .expect("responder invocation");
        assert_eq!(output.payload, b"users.get");

        let calls = stub.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].subject, None, "anonymous calls record no subject");
    });
}

#[test]
fn headers_variant_reaches_the_handler_closure() {
    let harness = orion_harness::TestHarness::new();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = std::sync::Arc::clone(&seen);
    let headers = BTreeMap::from([
        (String::from("authorization"), String::from("Bearer tok")),
        (String::from("x-mode"), String::from("strict")),
    ]);
    let response = harness
        .request_rest_with_headers("GET", "/items", b"", &headers, |method, path, _body, seen_headers| {
            captured
                .lock()
                .expect("seen lock")
                .push(format!("{method} {path} auth={}", seen_headers.get("authorization").map_or("<none>", String::as_str)));
            HarnessResponse { status: 200, headers: BTreeMap::new(), body: Vec::new() }
        })
        .expect("variant dispatch");
    assert_eq!(response.status, 200);
    assert_eq!(
        *seen.lock().expect("seen lock"),
        vec![String::from("GET /items auth=Bearer tok")]
    );
}

#[test]
fn builder_send_carries_bearer_query_and_custom_headers() {
    let harness = orion_harness::TestHarness::new();
    let client = orion_harness::TestClient::new(&harness).with_bearer("preset-token");
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = std::sync::Arc::clone(&seen);

    let response = client
        .request("POST", "/items")
        .header("X-Mode", "strict")
        .query_param("q", "a b&c")
        .body(b"payload".to_vec())
        .send(|method, path, body, headers| {
            captured.lock().expect("seen lock").push(format!(
                "{method} {path} body={} auth={} mode={}",
                String::from_utf8_lossy(body),
                headers.get("authorization").map_or("<none>", String::as_str),
                headers.get("x-mode").map_or("<none>", String::as_str),
            ));
            HarnessResponse { status: 201, headers: BTreeMap::new(), body: Vec::new() }
        })
        .expect("builder dispatch");
    assert_eq!(response.status, 201);
    assert_eq!(
        *seen.lock().expect("seen lock"),
        vec![String::from("POST /items?q=a%20b%26c body=payload auth=Bearer preset-token mode=strict")]
    );

    // An explicit bearer on the builder replaces the client preset.
    let seen2 = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured2 = std::sync::Arc::clone(&seen2);
    let _ = client
        .request("GET", "/items")
        .bearer("override-token")
        .send(|_method, _path, _body, headers| {
            captured2.lock().expect("seen lock").push(
                headers.get("authorization").cloned().unwrap_or_default(),
            );
            HarnessResponse { status: 200, headers: BTreeMap::new(), body: Vec::new() }
        })
        .expect("builder override dispatch");
    assert_eq!(*seen2.lock().expect("seen lock"), vec![String::from("Bearer override-token")]);
}

#[test]
fn harness_redirect_and_mesh_caps_are_caller_supplied() {
    use std::cell::Cell;

    use orion_harness::{HarnessRedirectPolicy, HarnessResponse, TestHarness, TestMesh};

    let hops = Cell::new(0_usize);
    let harness = TestHarness::new().with_redirect_policy(HarnessRedirectPolicy::Follow).with_max_redirects(1);
    let looped = harness.request_rest_following("GET", "/loop", &[], |_, _, _| {
        hops.set(hops.get() + 1);
        HarnessResponse { status: 302, headers: BTreeMap::from([(String::from("location"), String::from("/loop"))]), body: Vec::new() }
    });
    assert!(looped.is_err(), "redirect loop stops at the chosen cap of one: {looped:?}");

    let default_harness = TestHarness::new().with_redirect_policy(HarnessRedirectPolicy::Follow);
    let settled = Cell::new(0_usize);
    let ok = default_harness.request_rest_following("GET", "/start", &[], |_, _, _| {
        let n = settled.get();
        settled.set(n + 1);
        if n < 2 {
            let next = if n == 0 { "/next" } else { "/final" };
            HarnessResponse { status: 302, headers: BTreeMap::from([(String::from("location"), String::from(next))]), body: Vec::new() }
        } else {
            HarnessResponse { status: 200, headers: BTreeMap::new(), body: b"done".to_vec() }
        }
    });
    assert_eq!(ok.expect("default cap follows two redirects").status, 200);

    let mut mesh = TestMesh::default().with_max_events(1);
    mesh.try_send("a", "b", b"one".to_vec()).expect("first event within chosen cap");
    assert!(mesh.try_send("a", "b", b"two".to_vec()).is_err(), "second event exceeds the chosen mesh cap");
}
