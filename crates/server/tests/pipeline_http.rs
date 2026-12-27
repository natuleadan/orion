//! HTTP pipeline stages, routing, uploads, redirects, and protocol adapters.

use std::collections::BTreeMap;
use orion_contracts::{CapabilityManifest, CancellationToken, ProtocolVersion, BoxFuture, CallContext, CorrelationId, DomainError, OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, PageRequest as ContractPage, Offset64};
use orion_adapters::BidiSession; use orion_harness::{TestHarness, HarnessResponse}; use orion_mux::{ProtocolMux, MatchPriority, DetectedProtocol, sniff_preface, RapidResetGuard, GoAwayFrame, HttpAdapterResponse, HttpProtocolAdapter, StreamProtocolAdapter, StreamResponse}; use orion_server::{Pipeline, PipelineRequest};
use orion_resilience::RateLimiter;
use orion_runtime::{RuntimeError, StageChain, CANONICAL_STAGES, ChainDecision};
use orion_transport_wss::WssClient;
use std::future::Future;
use orion_transport_rest::router::{RoutePolicy, RouteResolution, Router};
use orion_transport_rest::redirect::{api_first_match, is_api_path, normalize_spa_path};
use orion_transport_rest::{CachePolicy, ChunkSink, DuplicateParamPolicy as RestDuplicateParamPolicy, HttpMethod, HttpPipeline, HttpRequest, PipelinePolicy, RedirectPolicy, WriteChunkTimeout, parse_form_urlencoded};
use orion_transport_rest::error::RestError;
use orion_transport_rest::multipart::{MultipartLimits, parse_multipart, fuzz_parse_multipart};
use orion_transport_rest::extract::{cookie_value, fuzz_parse_rest};

fn req(method: HttpMethod, path: &str, headers: &[(String, String)]) -> HttpRequest { HttpRequest::new(method, path, "", headers, b"", 0) }

#[derive(Default)] struct CountingSink { bytes: u64, chunks: usize }

impl ChunkSink for CountingSink { fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), RestError> { self.bytes += u64::try_from(chunk.len()).unwrap_or(u64::MAX); self.chunks += 1; Ok(()) } }

#[derive(Debug)] struct Echo;

impl OperationInvoker for Echo { fn invoke<'a>(&'a self, _: &'a CallContext, c: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> { Box::pin(async move { Ok(OperationOutput { status: 200, payload: c.payload, metadata: BTreeMap::new() }) }) } }

fn run<F: Future<Output = ()>>(f: F) { tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(f) }

fn ctx() -> CallContext { CallContext::new(TenantScope::Global, CorrelationId::default(), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Authenticated) }

fn call(op: &str, body: &[u8]) -> OperationCall { OperationCall { operation: String::from(op), payload: body.to_vec(), metadata: BTreeMap::new() } }

fn multipart_body() -> Vec<u8> {
    b"--b\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nvalue\r\n--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b--\r\n".to_vec()
}

#[derive(Debug)] struct PingHttp;

impl HttpProtocolAdapter for PingHttp {
 fn name(&self) -> &'static str { "ping" }
 fn matches_http(&self, m: &str, p: &str, _: Option<&str>) -> MatchPriority { if m == "GET" && p.starts_with("/ping") { MatchPriority::Dedicated } else { MatchPriority::NoMatch } }
 fn handle_http(&self, _: &str, _: &str, body: &[u8], _: &BTreeMap<String, String>, _: Option<&dyn OperationInvoker>) -> Option<Result<HttpAdapterResponse, DomainError>> { Some(Ok(HttpAdapterResponse { status: 200, body: body.to_vec(), headers: BTreeMap::new() })) }
}

#[derive(Debug)] struct MagicStream;

impl StreamProtocolAdapter for MagicStream {
 fn name(&self) -> &'static str { "magic" }
 fn sniff(&self, p: &[u8]) -> orion_mux::SniffDecision { if p.starts_with(b"MAGIC") { orion_mux::SniffDecision::Matched } else if b"MAGIC".starts_with(p) { orion_mux::SniffDecision::NeedMore } else { orion_mux::SniffDecision::NoMatch } }
 fn handle_stream(&self, _: &[u8]) -> Option<Result<StreamResponse, DomainError>> { Some(Ok(StreamResponse { adapter: "magic", consumed: 5, payload: b"ok".to_vec() })) }
}

fn manifest(version: ProtocolVersion) -> CapabilityManifest {
    CapabilityManifest { protocol_version: version, min_supported_version: ProtocolVersion::new(1, 0, 0), max_frame_bytes: 4_096, max_concurrent_streams: 8, features: [String::from("delta"), String::from("theme")].into_iter().collect() }
}

#[test]
fn capability_version_tolerates_unknown_schema() {
    let local = manifest(ProtocolVersion::new(1, 2, 0)); let mut peer = manifest(ProtocolVersion::new(1, 2, 0));
    peer.features.insert(String::from("schema-future")); let negotiated = local.intersect(&peer).expect("negotiate");
    assert!(negotiated.protocol_version.is_compatible_with(peer.protocol_version), "compatible version"); assert_eq!(negotiated.features.len(), 2, "known features retained");
    assert!(!negotiated.features.contains("schema-future"), "future schema dropped");
}

#[test]
fn form_and_multipart_limits_are_enforced() {
    let form = parse_form_urlencoded("name=alice&role=admin", RestDuplicateParamPolicy::Reject).expect("form"); assert_eq!(form.get("name").map(|v| v[0].as_str()), Some("alice"));
    assert!(parse_form_urlencoded("role=user&role=admin", RestDuplicateParamPolicy::Reject).is_err());
    let body = b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--b--\r\n";
    let parts = parse_multipart(body, "multipart/form-data; boundary=b", MultipartLimits::default()).expect("multipart"); assert_eq!(parts.len(), 1); assert_eq!(parts[0].name, "f");
    assert!(parse_multipart(&vec![b'x'; 1_048_576], "multipart/form-data; boundary=b", MultipartLimits::default()).is_err());
}

#[test]
fn stream_budget_and_explicit_timeout() {
    assert!(!WriteChunkTimeout::new(250).should_abort(249)); assert!(WriteChunkTimeout::new(250).should_abort(250));
    let mut p = HttpPipeline::new(PipelinePolicy::new().with_max_response_bytes(2_048).with_posture(RedirectPolicy::None, CachePolicy::Public));
    let request = req(HttpMethod::Get, "/stream", &[(String::from("host"), String::from("a.example.test"))]);
    let mut sink = CountingSink::default(); let response = p.stream_to(&request, (0..1_000).map(|_| vec![b'x'; 1_024]), &mut sink);
    assert_eq!(response.status(), 413); assert_eq!(sink.bytes, 2_048); assert!(sink.chunks < 1_000);
    let mut ok = CountingSink::default(); assert_eq!(p.stream_to(&request, [vec![b'x'; 8], vec![b'y'; 8]], &mut ok).status(), 200); assert_eq!(ok.bytes, 16);
    assert_eq!(HttpPipeline::new(PipelinePolicy::new()).stream_to(&request, [vec![b'x'; 8]], &mut CountingSink::default()).status(), 308);
}

#[test]
fn stage_chain_order_and_short_circuit() {
    let mut chain = StageChain::new();
    assert_eq!(chain.names(), CANONICAL_STAGES);
    chain.insert_before("handler", "metrics").expect("insert");
    assert_eq!(chain.names()[5], "metrics");
    assert!(chain.with_skip_paths(["/_ping"]).should_skip("/_ping"));
    assert_eq!(ChainDecision::try_short_circuit(429).expect("valid"), ChainDecision::ShortCircuit(429));
    assert_eq!(ChainDecision::try_short_circuit(700), Err(RuntimeError::InvalidPipelineStatus)); }

#[test]
fn mux_preface_sniffing_and_rapid_reset() {
    assert_eq!(sniff_preface(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), DetectedProtocol::Http2Cleartext);
    assert_eq!(sniff_preface(b"GET /health HTTP/1.1\r\n"), DetectedProtocol::Http1);
    let mux = ProtocolMux::new();
    let frame = [0_u8, 0, 4, 0x03, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    for t in 0..3 { assert!(mux.observe_h2_frame(&frame, t).is_none()); }
    assert_eq!(mux.observe_h2_frame(&frame, 3).expect("guard").code(), "H2_RAPID_RESET"); }

#[test]
fn control_frames_drain_before_bulk() {
    let mut session = BidiSession::<&str, _>::new(4, WssClient::new(4_096, 50, 400, 3));
    session.send_data("bulk", 0).expect("bulk"); session.send_control("control", 0).expect("control");
    let drained = session.drain();
    let first_bulk = drained.iter().position(|item| *item == "bulk");
    let last_control = drained.iter().rposition(|item| *item == "control");
    if let (Some(first), Some(last)) = (first_bulk, last_control) { assert!(last < first, "control precedes bulk"); }
    session.cancel(); assert_eq!(session.drain(), Vec::<&str>::new()); }

#[test]
fn streaming_upload_beyond_the_cap_is_rejected() {
    use orion_transport_rest::server::upload::{SpoolError, BodyStorageMode, SpoolStorage, UploadSpool};
    let mut spool = UploadSpool::new(BodyStorageMode::Memory, 8).expect("memory spool"); spool.push(b"orion").expect("chunk within cap");
    assert_eq!(spool.push(b"-stream"), Err(SpoolError::LimitExceeded { limit: 8 }), "oversized chunk is rejected");
    assert_eq!(spool.len(), 5, "rejected chunk is not recorded");
    assert_eq!(spool.storage(), SpoolStorage::Memory { bytes: 5 }, "accepted bytes remain in memory");
    let mut disk = UploadSpool::new(BodyStorageMode::Disk, 16).expect("disk spool"); let temp = disk.path().expect("temp path").to_path_buf();
    assert!(temp.exists(), "temp file exists while spooling");
    disk.push(b"short").expect("short chunk");
    let error = disk.finish(10).expect_err("incomplete upload");
    assert_eq!(error, SpoolError::UnexpectedEof { expected: 10, received: 5 }, "declared length is enforced");
    assert!(!temp.exists(), "RAII removes the temp file on EOF failure");
}

#[test]
fn upload_validator_never_rejects_a_read_method() {
    use orion_transport_rest::{require_content_type, CachePolicy, HttpMethod, HttpPipeline, HttpRequest, PipelinePolicy, RedirectPolicy, RestError};
    assert_eq!(require_content_type(None, "application/json"), Err(RestError::UnsupportedMediaType));
    assert!(require_content_type(Some("application/json"), "application/json").is_ok());
    assert_eq!(require_content_type(Some("text/plain"), "application/json"), Err(RestError::UnsupportedMediaType));
    let mut p = HttpPipeline::new(PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::NoStore));
    p.add_route("GET", "/orders", b"ok".to_vec()); p.add_route("POST", "/orders", b"ok".to_vec());
    let headers = [(String::from("host"), String::from("api.example.test"))];
    let read = HttpRequest::new(HttpMethod::Get, "/orders", "", &headers, b"", 0);
    let write = HttpRequest::new(HttpMethod::Post, "/orders", "", &headers, b"", 1);
    assert_eq!(p.handle(&read).status(), 200, "read needs no content type");
    assert_eq!(p.handle(&write).status(), 415, "mutation requires content type");
}

#[test]
fn keepalive_requests_keep_exact_method_path_and_body() {
    use orion_server::pipeline::HttpKeepAliveBuffer;
    let mut buffer = HttpKeepAliveBuffer::new();
    assert!(buffer.push(b"POST /orders/42 HTTP/1.1\r\nhost: one.example\r\nx-token: Bearer AbC==\r\ncontent-length: 5\r\n\r\nhello"), "first request buffered"); assert!(buffer.parse("/orders/:id"), "first request parsed");
    let first = buffer.view();
    assert_eq!(first.method, "POST", "method is verbatim"); assert_eq!(first.path, "/orders/42", "path is verbatim"); assert_eq!(first.params.get("id").map(String::as_str), Some("42"), ":param is verbatim");
    assert_eq!(first.headers.get("x-token").map(String::as_str), Some("Bearer AbC=="), "header value is verbatim"); assert_eq!(first.body, b"hello", "body is verbatim");
    let capacity = buffer.capacity(); buffer.reset(); assert!(buffer.is_view_empty(), "reset clears every per-request value");
    assert!(buffer.push(b"GET /users/7 HTTP/1.1\r\nhost: two.example\r\ncontent-length: 0\r\n\r\n"), "second request buffered"); assert!(buffer.parse("/users/:user"), "second request parsed");
    let second = buffer.view();
    assert_eq!(second.method, "GET", "method must not survive the boundary"); assert_eq!(second.path, "/users/7", "path must not survive the boundary"); assert_eq!(second.params.get("user").map(String::as_str), Some("7"), "new :param captured");
    assert!(second.params.get("id").is_none(), "stale :param key removed"); assert!(second.headers.get("x-token").is_none(), "stale header removed"); assert_eq!(second.headers.get("host").map(String::as_str), Some("two.example"), "new header captured");
    assert!(second.body.is_empty(), "stale body removed"); assert!(buffer.capacity() >= capacity, "scratch capacity is reused");
}

#[test]
fn redirects_echo_params_and_nofollow_stays_explicit() {
    let mut r = orion_transport_rest::Router::new(); r.add_route("GET", "/old/*rest", "redirect");
    assert_eq!(r.match_route("GET", "/old/a/b").expect("wild").params.get("rest").map(String::as_str), Some("a/b"));
    let h = TestHarness::new().with_redirect_policy(orion_harness::HarnessRedirectPolicy::NoFollow);
    let resp = h.request_rest("GET", "/old/a/b", b"", |_, _, _| HarnessResponse { status: 308, headers: BTreeMap::from([(String::from("location"), String::from("/new/a/b"))]), body: Vec::new() }).expect("redirect");
    assert_eq!(resp.status, 308); assert_eq!(resp.headers.get("location").map(String::as_str), Some("/new/a/b"));
}

#[test]
fn shared_guard_bundle_coordinates_replicas() {
    use orion_server::shared::SharedGuards;
    run(async {
        let b = SharedGuards::new().with_pre_rate_limiter(RateLimiter::new(1, 60_000));
        let mut first = Pipeline::new().with_shared_bundle(&b);
        first.invoke(PipelineRequest::new(&ctx(), &call("op", b""), &Echo, &BTreeMap::new(), "POST", "/o")).await.expect("first permit");
        let mut second = Pipeline::new().with_shared_bundle(&b);
        assert_eq!(second.invoke(PipelineRequest::new(&ctx(), &call("op", b""), &Echo, &BTreeMap::new(), "POST", "/o")).await.expect("terminal 429 output").status, 429);
    });
}

#[test] fn page_request_rejects_zero_limit_and_offset_overflow() {
    assert!(ContractPage::new(0, 0, 100).is_err(), "zero limit rejected"); assert!(ContractPage::new(0, 101, 100).is_err(), "oversized limit rejected");
    let p = ContractPage::new(u64::MAX, 100, 100).expect("max offset"); assert_eq!((p.offset(), p.limit()), (u64::MAX, 100), "offset kept exactly");
    assert_eq!(Offset64::new(u64::MAX).checked_advance(1).expect_err("overflow").code(), "OFFSET_OVERFLOW", "stable overflow code"); }

#[test] fn independent_multipart_limits_are_enforced() {
    let ct = "multipart/form-data; boundary=b"; let body = multipart_body();
    assert_eq!(parse_multipart(&body, ct, MultipartLimits { max_field_bytes: 4, ..MultipartLimits::default() }), Err(RestError::PayloadLimitExceeded), "field cap independent");
    let file = b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n\r\n12345\r\n--b--\r\n";
    assert_eq!(parse_multipart(file, ct, MultipartLimits { max_file_bytes: 4, ..MultipartLimits::default() }), Err(RestError::PayloadLimitExceeded), "file cap independent");
    assert_eq!(parse_multipart(file, ct, MultipartLimits { max_files: 0, ..MultipartLimits::default() }), Err(RestError::PayloadLimitExceeded), "file count independent");
    let parts = parse_multipart(file, ct, MultipartLimits { max_field_bytes: 1, max_file_bytes: 5, max_files: 1, ..MultipartLimits::default() }).expect("file allowed");
    assert_eq!((parts[0].filename.as_deref(), parts[0].bytes.as_slice()), (Some("a.bin"), &b"12345"[..]), "file decoded"); }

#[test] fn api_routes_beat_spa_fallback_and_trailing_slash_is_stable() {
    let mut router = Router::new(); router.add_route("GET", "/api/health", "api"); let fallback = "spa"; let policy = RoutePolicy::new();
    assert_eq!(api_first_match(&router, "GET", "/api/health", &fallback, &policy).map(|m| *m.handler), Some("api"), "api route wins");
    assert!(api_first_match(&router, "GET", "/api/missing", &fallback, &policy).is_none(), "api miss has no fallback");
    assert_eq!(api_first_match(&router, "GET", "//dashboard///", &fallback, &policy).map(|m| *m.handler), Some("spa"), "spa fallback for pages");
    assert_eq!((normalize_spa_path("//a//b/"), normalize_spa_path("/")), (String::from("/a/b"), String::from("/")), "slashes collapsed once");
    assert!(is_api_path("/api/health") && !is_api_path("/apifoo"), "api namespace exact"); }

#[test] fn router_prefers_exact_over_param_over_rest() {
    let mut router = Router::new(); router.add_route("GET", "/users/:id", "param"); router.add_route("GET", "/users/new", "exact"); router.add_route("GET", "/users/*rest", "rest");
    assert_eq!(*router.match_route("GET", "/users/new").expect("exact").handler, "exact", "exact wins"); assert_eq!(*router.match_route("GET", "/users/42").expect("param").handler, "param", "param beats rest");
    assert_eq!(*router.match_route("GET", "/users/a/b").expect("rest").handler, "rest", "rest catches remainder");
    assert!(matches!(router.resolve("GET", "/missing"), RouteResolution::NotFound), "miss reported"); }

#[test] fn stage_chain_insert_before_and_without_preserve_canonical_order() {
    let mut chain = StageChain::new(); assert_eq!(chain.names().as_slice(), CANONICAL_STAGES.as_slice(), "canonical start"); chain.insert_before("resilience", "custom").expect("insert");
    let names = chain.names(); let c = names.iter().position(|n| *n == "custom").expect("custom"); assert_eq!(c + 1, names.iter().position(|n| *n == "resilience").expect("resilience"), "inserted before target");
    chain.without("custom").expect("remove"); assert!(!chain.contains("custom"), "stage removed"); chain.validate().expect("pipeline valid");
    assert!(StageChain::new().with_skip_paths(["/health"]).should_skip("/health/ready"), "skip prefix applied"); }

#[test] fn rest_and_multipart_fuzz_survive_truncation() {
    let body = multipart_body();
    for cut in 1..=3 { fuzz_parse_rest(&body[..body.len() - cut]); fuzz_parse_multipart(&body[..cut]); }
    assert_eq!(parse_multipart(&body, "multipart/form-data; boundary=b", MultipartLimits::default()).expect("parts").len(), 2, "full body parses after fuzz");
    assert_eq!(cookie_value(&[(String::from("cookie"), String::from("a=1"))], "a"), Some("1"), "cookie parser exact"); }

#[test] fn http_adapter_registration_and_dispatch() {
 let mut mux = ProtocolMux::new(); mux.register_http(Box::new(PingHttp)); assert_eq!(mux.route_http("GET", "/ping/x", None), Some("ping"), "highest-priority adapter wins");
 let r = mux.dispatch_http("GET", "/ping/x", b"hi", &BTreeMap::new()).expect("dispatch").expect("ok"); assert_eq!((r.status, r.body), (200, b"hi".to_vec()), "adapter owns http body");
}

#[test] fn stream_sniff_matched_needmore_nomatch() {
 let s = MagicStream; assert_eq!(s.sniff(b"MAGIC frame"), orion_mux::SniffDecision::Matched, "full preface matched"); assert_eq!(s.sniff(b"MAG"), orion_mux::SniffDecision::NeedMore, "partial prefix waits");
 assert_eq!(s.sniff(b"NOPE"), orion_mux::SniffDecision::NoMatch, "foreign preface rejected"); let mut mux = ProtocolMux::new(); mux.register_stream(Box::new(s)); assert_eq!(mux.route_stream(b"MAGIC"), Some("magic"), "stream adapter routed");
}

#[test] fn rapid_reset_goaway_frame_is_exact() {
 let mut guard = RapidResetGuard::new(1, 1_000); assert!(guard.record_reset_or_goaway(0, 7).is_ok(), "first reset accepted");
 assert_eq!(guard.record_reset_or_goaway(1, 7).expect_err("burst"), GoAwayFrame { last_stream_id: 7, error_code: 0x0b }, "ENHANCE_YOUR_CALM frame");
 assert_eq!(guard.record_reset(1).expect_err("domain").code(), "H2_RAPID_RESET", "stable domain code");
}
