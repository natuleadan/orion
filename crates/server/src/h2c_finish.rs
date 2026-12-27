//! H2C response finishing: compression, security headers, and body framing.

use std::sync::Arc;

use hyper::header::{HeaderName, HeaderValue};

use super::{H2Service, OwnedBody, apply_h2c_security_headers, problem_response};
use crate::http_dispatch::{correlation_headers, error_body_correlated};
use crate::http_io::ResponseBodyMode;

impl H2Service {
    #[expect(clippy::too_many_arguments, reason = "h2c finish wires outcome, headers and started instant")]
    pub(super) fn finish_h2c_response(
        &self,
        outcome: crate::http_dispatch::DispatchResult,
        accept_encoding: Option<&str>,
        request_headers: &std::collections::BTreeMap<String, String>,
        req_id: &str,
        ts_ms: u64,
        body_mode: ResponseBodyMode,
        started: std::time::Instant,
        query_credential_slot: Option<&Arc<std::sync::atomic::AtomicBool>>,
    ) -> (hyper::Response<OwnedBody>, u16, u64, Option<String>) {
        let is_head = matches!(body_mode, ResponseBodyMode::HeadOnly);
        match outcome {
            Ok((status, body, mut response_headers)) => {
                crate::http_dispatch::take_early_hints(&mut response_headers);
                for (k, v) in correlation_headers(req_id, ts_ms) {
                    response_headers.entry(k).or_insert(v);
                }
                if let Some((name, value)) = crate::http_dispatch::response_time_header(self.policies.response_time_header_mode, started) {
                    crate::http_dispatch::join_list_header(&mut response_headers, name, &value);
                }
                if query_credential_slot.as_ref().is_some_and(|slot| slot.load(std::sync::atomic::Ordering::SeqCst)) {
                    crate::http_dispatch::mark_cache_control_private(&mut response_headers);
                }
                for (name, value) in self.policies.security_headers_for(if matches!(self.transport_security, crate::http_version::TransportSecurity::Tls) { orion_security::TransportPosture::Tls } else { orion_security::TransportPosture::Plain }) {
                    response_headers.entry(name.clone()).or_insert_with(|| value.clone());
                }
                let status_forbids = crate::http_io::status_forbids_body(status);
                let forbids_body = status_forbids || is_head;
                let body = if status_forbids {
                    Vec::new()
                } else {
                    crate::http_server::maybe_compress_response(
                        Some(&self.policies),
                        status,
                        accept_encoding,
                        request_headers.get("cache-control").map(String::as_str),
                        request_headers.get("range").map(String::as_str),
                        &mut response_headers,
                        body,
                    )
                };
                let bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
                let body = if is_head { Vec::new() } else { body };
                let status_code = hyper::StatusCode::from_u16(status)
                    .unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
                let mut builder = apply_h2c_security_headers(
                    hyper::Response::builder().status(status_code),
                    &response_headers,
                    self.transport_security,
                );
                for (name, value) in &response_headers {
                    if status_forbids
                        && (name.eq_ignore_ascii_case("content-type") || name.eq_ignore_ascii_case("transfer-encoding"))
                    {
                        continue;
                    }
                    if name.eq_ignore_ascii_case("content-length")
                        && (forbids_body || !body.is_empty() || value.trim().parse::<usize>().is_err())
                    {
                        continue;
                    }
                    if name.eq_ignore_ascii_case("set-cookie") {
                        for cookie in value.split('\n').filter(|part| !part.is_empty()) {
                            if let Ok(hval) = HeaderValue::from_str(cookie) {
                                builder = builder.header(HeaderName::from_static("set-cookie"), hval);
                            }
                        }
                        continue;
                    }
                    if let (Ok(name), Ok(value)) =
                        (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(value))
                    {
                        builder = builder.header(name, value);
                    }
                }
                // The computed length wins; a declared one only fills in when an
                // upstream stage already stripped the HEAD body.
                let declared_len = response_headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("content-length")).and_then(|(_, value)| value.trim().parse::<u64>().ok());
                let head_len = if bytes > 0 { bytes } else { declared_len.unwrap_or(bytes) };
                let builder = if is_head && !status_forbids {
                    builder.header(hyper::header::CONTENT_LENGTH, head_len)
                } else {
                    builder
                };
                (
                    match builder.body(OwnedBody::new(body)) {
                        Ok(response) => response,
                        Err(_err) => match hyper::Response::builder()
                            .status(status_code)
                            .body(OwnedBody::new(Vec::new()))
                        {
                            Ok(response) => response,
                            Err(_fallback_err) => hyper::Response::new(OwnedBody::new(Vec::new())),
                        },
                    },
                    status,
                    bytes,
                    None,
                )
            }
            Err(error) => {
                let status = error.kind().http_status();
                let resp_body = error_body_correlated(&error, req_id, ts_ms);
                let bytes = u64::try_from(resp_body.len()).unwrap_or(u64::MAX);
                (problem_response(status, &error, req_id, ts_ms, self.transport_security, body_mode), status, bytes, Some(error.code().to_owned()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use hyper::body::Body;
    use orion_contracts::{BoxFuture, CallContext, DomainError, ErrorKind, OperationCall, OperationInvoker, OperationOutput};

    use super::{H2Service, OwnedBody, problem_response};
    use crate::http_dispatch::error_body_correlated;
    use crate::http_targets::ConnectionTargets;
    use orion_mux::mux::ProtocolMux;
    use crate::pipeline::Pipeline;
    use crate::route_policies::RoutePolicies;

    #[derive(Debug)]
    struct DummyInvoker;
    impl OperationInvoker for DummyInvoker {
        fn invoke<'a>(&'a self, _ctx: &'a CallContext, _call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async { Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() }) })
        }
    }

    fn service() -> H2Service {
        let targets = ConnectionTargets {
            mux: Arc::new(ProtocolMux::new()),
            invoker: Arc::new(DummyInvoker),
            factory: Arc::new(Pipeline::new),
            admission: None,
            policies: RoutePolicies::default(),
            cancellation: orion_contracts::CancellationToken::new(),
            hooks: None,
            transport_security: crate::http_version::TransportSecurity::Plain,
            peer_credentials: None,
        };
        H2Service::new("127.0.0.1:443".parse().expect("peer"), targets)
    }

    fn collect_body(body: OwnedBody) -> Vec<u8> {
        let mut body = core::pin::pin!(body);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut out = Vec::new();
        while let Poll::Ready(Some(Ok(frame))) = body.as_mut().poll_frame(&mut cx) {
            if let Ok(data) = frame.into_data() {
                out.extend_from_slice(&data);
            }
        }
        out
    }

    #[test]
    fn finish_head_suppresses_body_but_keeps_content_length() {
        let svc = service();
        let outcome: crate::http_dispatch::DispatchResult = Ok((200, b"hello world".to_vec(), BTreeMap::new()));
        let (response, status, bytes, _) = svc.finish_h2c_response(outcome, None, &std::collections::BTreeMap::new(), "req", 0, crate::http_io::ResponseBodyMode::HeadOnly, std::time::Instant::now(), None);
        assert_eq!(status, 200);
        assert_eq!(bytes, 11, "logged bytes stay the GET length");
        assert_eq!(
            response.headers().get(hyper::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()),
            Some("11"),
            "HEAD keeps the original content-length"
        );
        assert!(collect_body(response.into_body()).is_empty(), "HEAD emits no DATA");
    }

    #[test]
    fn empty_data_run_cuts_after_ten_consecutive_and_resets_on_data() {
        let mut run = super::super::EmptyDataRun::new();
        for _ in 0..super::super::MAX_CONSECUTIVE_EMPTY_DATA {
            assert!(!run.note(0), "at-cap empties still tolerated");
        }
        assert!(!run.note(3), "non-empty frame resets the run");
        for _ in 0..super::super::MAX_CONSECUTIVE_EMPTY_DATA {
            assert!(!run.note(0), "second at-cap run tolerated after reset");
        }
        assert!(run.note(0), "eleventh consecutive empty frame cuts the sequence");
    }

    #[cfg(feature = "http3")]
    #[test]
    fn h3_head_suppression_keeps_computed_or_declared_length() {
        use std::collections::BTreeMap;
        // Success path: computed length wins over a stale declared one.
        let mut headers = BTreeMap::from([(String::from("content-length"), String::from("999"))]);
        let wire = crate::h3_server::head_suppressed_body(b"hello", &mut headers, crate::http_io::ResponseBodyMode::HeadOnly);
        assert!(wire.is_empty(), "HEAD wire body empty");
        assert_eq!(headers.get("content-length").map(String::as_str), Some("5"), "computed length wins");
        // Error path / upstream-stripped: declared length survives an empty body.
        let mut headers = BTreeMap::from([(String::from("content-length"), String::from("13"))]);
        let wire = crate::h3_server::head_suppressed_body(b"", &mut headers, crate::http_io::ResponseBodyMode::HeadOnly);
        assert!(wire.is_empty(), "stripped HEAD wire body empty");
        assert_eq!(headers.get("content-length").map(String::as_str), Some("13"), "declared length kept when body already stripped");
        // Non-HEAD untouched.
        let mut headers = BTreeMap::new();
        assert_eq!(crate::h3_server::head_suppressed_body(b"data", &mut headers, crate::http_io::ResponseBodyMode::Normal), b"data", "GET body intact");
        assert!(!headers.contains_key("content-length"), "GET gains no synthetic length");
    }

    #[test]
    fn finish_get_keeps_the_body() {
        let svc = service();
        let outcome: crate::http_dispatch::DispatchResult = Ok((200, b"hello world".to_vec(), BTreeMap::new()));
        let (response, _, _, _) = svc.finish_h2c_response(outcome, None, &std::collections::BTreeMap::new(), "req", 0, crate::http_io::ResponseBodyMode::Normal, std::time::Instant::now(), None);
        assert_eq!(collect_body(response.into_body()), b"hello world".to_vec(), "GET body intact");
    }

    #[test]
    fn head_problem_response_is_empty_with_content_length() {
        let err = DomainError::new(ErrorKind::Internal, "PROBLEM_X", "boom");
        let expected = error_body_correlated(&err, "req", 0);
        let response = problem_response(500, &err, "req", 0, crate::http_version::TransportSecurity::Plain, crate::http_io::ResponseBodyMode::HeadOnly);
        assert_eq!(
            response.headers().get(hyper::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()),
            Some(expected.len().to_string().as_str()),
            "HEAD problem keeps the would-be length"
        );
        assert!(collect_body(response.into_body()).is_empty(), "HEAD problem emits no DATA");
        let response = problem_response(500, &err, "req", 0, crate::http_version::TransportSecurity::Plain, crate::http_io::ResponseBodyMode::Normal);
        assert_eq!(collect_body(response.into_body()), expected, "non-HEAD problem keeps its body");
    }
}
