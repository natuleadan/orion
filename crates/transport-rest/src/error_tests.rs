//! Unit tests for REST error taxonomy, Problem Details serialization, and `DomainError` mapping.

use orion_contracts::{DomainError, ErrorKind};

use super::{DiagnosticTrace, ProblemContext, RestError, TimeoutStatus};
use crate::http_types::HttpRequest;
use crate::method::HttpMethod;
use crate::pipeline::{CachePolicy, HttpPipeline, PipelinePolicy, RedirectPolicy};

#[test]
fn route_timeout_status_maps_to_distinct_problem_codes() {
    let request = TimeoutStatus::RequestTimeout;
    let gateway = TimeoutStatus::GatewayTimeout;
    assert_eq!(request.status_code(), 408);
    assert_eq!(gateway.status_code(), 504);
    assert_eq!(request.to_rest_error().status_code(), 408);
    assert_eq!(gateway.to_rest_error().status_code(), 504);
    let body = request.to_rest_error().to_problem_json();
    assert!(body.contains("\"status\":408"), "body {body}");
    assert!(body.contains("Request Timeout"), "body {body}");
    let body = gateway.to_rest_error().to_problem_json();
    assert!(body.contains("\"status\":504"), "body {body}");
    assert!(body.contains("Gateway Timeout"), "body {body}");
    assert_eq!(TimeoutStatus::default(), gateway);
    assert_eq!(RestError::GatewayTimeout.status_code(), 504);
}

#[test]
fn server_failure_keeps_private_trace_out_of_serialization() {
    let hostile = "/home/bad/src/orion::handler backtrace at 0xdeadbeef";
    let error = RestError::Domain(DomainError::with_owned_message(
        ErrorKind::Internal,
        "LEAK_CODE",
        hostile,
    ));
    let plain = error.to_problem_json();
    let context = ProblemContext::from_seed(9, 11);
    let correlated = error.to_problem_json_with(&context);
    let trace = DiagnosticTrace::capture(&error);
    let private = trace.private_render();
    for rendered in [&plain, &correlated, &private] {
        for leaked in ["backtrace", "/home/bad", "orion::", "0xdeadbeef", "LEAK_CODE"] {
            assert!(!rendered.contains(leaked), "leaked {leaked} in {rendered}");
        }
    }
    assert!(trace.is_redacted());
    assert_eq!(trace.status(), 500);
    assert_eq!(trace.code(), "internal_error");
}

#[test]
fn problem_json_escapes_hostile_detail() {
    let error = RestError::Domain(DomainError::with_owned_message(
        ErrorKind::InvalidInput,
        "BAD_INPUT",
        "bad \"quote\" \\ slash\nnewline",
    ));
    let body = error.to_problem_json_with(&ProblemContext::from_seed(3, 5));
    assert!(body.contains("\\\"quote\\\""), "quote escaped: {body}");
    assert!(body.contains("\\\\ slash"), "backslash escaped: {body}");
    assert!(body.contains("\\nnewline"), "newline escaped: {body}");
    assert!(!body.contains('\n'), "no raw newline in json: {body}");
}

#[test]
fn early_rejection_emits_correlated_request_id_and_timestamp() {
    let mut pipeline = HttpPipeline::new(
        PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::Public),
    );
    let request = HttpRequest::new(HttpMethod::Get, "/early", "", &[], b"", 4_321);
    let response = pipeline.handle(&request);
    assert_eq!(response.status(), 400, "missing Host rejects before routing");
    let header = response.header("x-request-id").expect("request id header");
    assert_eq!(
        ProblemContext::from_request(&request).request_id_header(),
        header,
        "header correlates with the request fingerprint"
    );
    assert_eq!(response.header("x-request-timestamp"), Some("4321"));
    let body = String::from_utf8_lossy(response.body());
    assert!(body.contains(&format!("\"request_id\":\"{header}\"")));
    assert!(body.contains("\"timestamp_ms\":4321"), "body {body}");
    assert_eq!(
        ProblemContext::from_request(&request),
        ProblemContext::from_request(&request),
        "correlation is deterministic"
    );
}

#[test]
fn rest_error_converts_into_domain_error_preserving_semantics() {
    assert_eq!(DomainError::from(RestError::NotFound).kind(), ErrorKind::NotFound);
    assert_eq!(DomainError::from(RestError::BadRequest("bad")).code(), "REST_BAD_REQUEST");
    assert_eq!(DomainError::from(RestError::PayloadLimitExceeded).kind(), ErrorKind::PayloadTooLarge);
    assert_eq!(DomainError::from(RestError::RateLimited).kind(), ErrorKind::RateLimited);
    assert_eq!(DomainError::from(RestError::RequestTimeout).kind(), ErrorKind::RequestTimeout);
    assert_eq!(DomainError::from(RestError::GatewayTimeout).kind(), ErrorKind::Timeout);
    let inner = DomainError::new(ErrorKind::Forbidden, "OWN_CODE", "denied");
    assert_eq!(DomainError::from(RestError::Domain(inner.clone())), inner);
}
