//! Finish-path access-log tests: threaded capture, generated request ids, subject fill.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{AccessLogMode, CancellationToken};

use crate::access_log::AccessLogRuntime;
use crate::access_log_tests::{Echo, VecSink};
use crate::http_targets::ConnectionTargets;
use orion_mux::mux::ProtocolMux;
use crate::pipeline::Pipeline;
use crate::route_policies::RoutePolicies;

#[test]
fn dispatch_populates_subject_and_builder_order_is_independent() {
    use orion_contracts::{AccessLogMode, LogSink};
    use std::sync::{Arc, Mutex};

    struct Collect(Arc<Mutex<Vec<String>>>);
    impl LogSink for Collect {
        fn emit(&self, line: &str) {
            self.0.lock().expect("lock").push(line.to_owned());
        }
    }
    struct FixedAuth;
    impl crate::pipeline::AuthHook for FixedAuth {
        fn authenticate(&self, _headers: &std::collections::BTreeMap<String, String>) -> Result<Option<String>, orion_contracts::DomainError> {
            Ok(Some(String::from("svc-99")))
        }
    }

    let lines = Arc::new(Mutex::new(Vec::new()));
    let builder = crate::builder::AppBuilder::new().with_access_log_subject_mode(super::access_log::AccessLogSubjectMode::Include).with_access_log(Arc::new(Collect(Arc::clone(&lines))), AccessLogMode::All);
    assert!(builder.access_log.as_ref().is_some_and(super::access_log::AccessLogRuntime::includes_subject));
    let runtime = builder.access_log.expect("access_log configured");
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let targets = crate::http_targets::ConnectionTargets { mux: Arc::new(ProtocolMux::new()), invoker: Arc::new(Echo), factory: Arc::new(|| crate::pipeline::Pipeline::new().with_auth(Box::new(FixedAuth))), admission: None, policies: std::sync::Arc::new(crate::route_policies::RoutePolicies { access_log: Some(runtime), ..crate::route_policies::RoutePolicies::default() }), cancellation: CancellationToken::new(), hooks: None, transport_security: crate::http_version::TransportSecurity::Plain, peer_credentials: None };
        let (mut client_side, mut server_side) = tokio::io::duplex(4_096);
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 12345));
        let req = crate::http_server::HttpRequest { method: String::from("GET"), path: String::from("/ok"), headers: std::collections::BTreeMap::new(), body: Vec::new(), is_http2: false };
        let capture = crate::access_log::capture_log_fields(&req);
        let _ = Box::pin(crate::http_dispatch::finish_connection(&mut server_side, targets, crate::request_hooks::request_id_from(&req), req, peer, crate::http_io::ConnectionDisposition::Close, crate::http_io::ResponseVersion::Http11, Some(capture), &mut String::new())).await;
        drop(server_side);
        let mut sink_buf = Vec::new();
        let _ = tokio::io::AsyncReadExt::read_to_end(&mut client_side, &mut sink_buf).await;
    });
    let logged = lines.lock().expect("lock");
    assert_eq!(logged.len(), 1);
    assert!(logged[0].contains("subject=svc-99"), "real dispatch emitted subject: {}", logged[0]);
}



#[test]
fn finish_connection_logs_the_caller_request_id() {
    let sink = Arc::new(VecSink::default());
    let lines = Arc::clone(&sink.lines);
    let runtime = AccessLogRuntime::new(sink, AccessLogMode::All, 1_000);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let targets = ConnectionTargets {
            mux: Arc::new(ProtocolMux::new()),
            invoker: Arc::new(Echo),
            factory: Arc::new(Pipeline::new),
            admission: None,
            policies: std::sync::Arc::new(RoutePolicies { access_log: Some(runtime), ..RoutePolicies::default() }),
            cancellation: CancellationToken::new(),
            hooks: None,
            transport_security: crate::http_version::TransportSecurity::Plain,
            peer_credentials: None,
        };
        let (mut client_side, mut server_side) = tokio::io::duplex(4_096);
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 12345));
        let req = crate::http_server::HttpRequest { method: String::from("GET"), path: String::from("/ok"), headers: BTreeMap::new(), body: Vec::new(), is_http2: false };
        let capture = crate::access_log::capture_log_fields(&req);
        let _ = Box::pin(crate::http_dispatch::finish_connection(&mut server_side, targets, String::from("req-custom-platinum"), req, peer, crate::http_io::ConnectionDisposition::Close, crate::http_io::ResponseVersion::Http11, Some(capture), &mut String::new())).await;
        drop(server_side);
        let mut sink_buf = Vec::new(); let _ = tokio::io::AsyncReadExt::read_to_end(&mut client_side, &mut sink_buf).await;
    });
    let logged = lines.lock().expect("lock");
    assert_eq!(logged.len(), 1, "one access log line: {logged:?}");
    assert!(logged[0].contains("request_id=req-custom-platinum"), "access log carries the threaded id: {}", logged[0]);
}

#[test]
fn finish_connection_logs_the_generated_id_when_header_absent() {
    let sink = Arc::new(VecSink::default());
    let lines = Arc::clone(&sink.lines);
    let runtime = AccessLogRuntime::new(sink, AccessLogMode::All, 1_000);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    let mut response_text = String::new();
    rt.block_on(async {
        let targets = ConnectionTargets { mux: Arc::new(ProtocolMux::new()), invoker: Arc::new(Echo), factory: Arc::new(Pipeline::new), admission: None, policies: std::sync::Arc::new(RoutePolicies { access_log: Some(runtime), ..RoutePolicies::default() }), cancellation: CancellationToken::new(), hooks: None, transport_security: crate::http_version::TransportSecurity::Plain, peer_credentials: None };
        let (mut client_side, mut server_side) = tokio::io::duplex(4_096);
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 12345));
        let req = crate::http_server::HttpRequest { method: String::from("GET"), path: String::from("/ok"), headers: BTreeMap::new(), body: Vec::new(), is_http2: false };
        let generated = crate::request_hooks::request_id_from(&req);
        let capture = crate::access_log::capture_log_fields(&req);
        assert_eq!(capture.request_id, "", "raw capture holds no header token");
        let _ = Box::pin(crate::http_dispatch::finish_connection(&mut server_side, targets, generated, req, peer, crate::http_io::ConnectionDisposition::Close, crate::http_io::ResponseVersion::Http11, Some(capture), &mut String::new())).await;
        drop(server_side);
        let mut sink_buf = Vec::new(); let _ = tokio::io::AsyncReadExt::read_to_end(&mut client_side, &mut sink_buf).await;
        response_text = String::from_utf8_lossy(&sink_buf).into_owned();
    });
    let logged = lines.lock().expect("lock");
    assert_eq!(logged.len(), 1, "one access log line: {logged:?}");
    let header_id = response_text.split("x-request-id: ").nth(1).and_then(|rest| rest.split("\r\n").next()).expect("response carries x-request-id");
    assert!(header_id.starts_with("req-"), "generated id shape: {header_id}");
    assert!(logged[0].contains(&format!("request_id={header_id}")), "access log carries the generated id not the empty capture: {}", logged[0]);
}

#[test]
fn styled_head_scratch_is_cleared_between_responses() {
    use crate::http_io::write::format_response_head_styled_into;
    use crate::http_io::{ConnectionDisposition, ResponseBodyMode, ResponseVersion};
    use crate::server_config::HeaderCasePolicy;

    fn render(scratch: &mut String, extra: &BTreeMap<String, String>) {
        format_response_head_styled_into(
            scratch,
            200,
            Some(0),
            extra,
            crate::http_version::TransportSecurity::Plain,
            ConnectionDisposition::KeepAlive,
            ResponseVersion::Http11,
            HeaderCasePolicy::Lowercase,
            ResponseBodyMode::Normal,
            crate::http_io::write::SecurityHeaderDefaults::Enabled,
        );
    }
    fn without_date(head: &str) -> String {
        head.lines().filter(|line| !line.starts_with("date:")).collect::<Vec<_>>().join("\n")
    }

    let mut scratch = String::new();
    let with_once = BTreeMap::from([(String::from("x-once"), String::from("1"))]);
    render(&mut scratch, &with_once);
    assert!(scratch.contains("x-once: 1\r\n"), "first render carries the header: {scratch}");
    render(&mut scratch, &BTreeMap::new());
    assert!(!scratch.contains("x-once"), "second render must not bleed the first: {scratch}");
    let mut fresh = String::new();
    render(&mut fresh, &BTreeMap::new());
    assert_eq!(without_date(&scratch), without_date(&fresh), "scratch render equals fresh render (date excluded)");

    // The title-case branch appends to the same scratch: it must clear too.
    let render_title = |scratch: &mut String, extra: &BTreeMap<String, String>| {
        format_response_head_styled_into(
            scratch,
            200,
            Some(0),
            extra,
            crate::http_version::TransportSecurity::Plain,
            ConnectionDisposition::KeepAlive,
            ResponseVersion::Http11,
            HeaderCasePolicy::Title,
            ResponseBodyMode::Normal,
            crate::http_io::write::SecurityHeaderDefaults::Enabled,
        );
    };
    render_title(&mut scratch, &with_once);
    assert!(scratch.contains("X-Once: 1\r\n"), "title-case first render carries the header: {scratch}");
    render_title(&mut scratch, &BTreeMap::new());
    assert!(!scratch.contains("X-Once"), "title-case second render must not bleed: {scratch}");
    let mut fresh_title = String::new();
    render_title(&mut fresh_title, &BTreeMap::new());
    assert_eq!(without_date(&scratch), without_date(&fresh_title), "title-case scratch equals fresh render (date excluded)");
}
