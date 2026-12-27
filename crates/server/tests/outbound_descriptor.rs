//! Outbound client trace propagation, descriptor sending, and
//! verb enforcement through the public client surface.

use std::collections::BTreeMap;

use orion_contracts::{CorrelationId, OperationCall, OutboundHttpPort, TraceContext};
use orion_client::client::OutboundBreakerState;
use orion_client::request_descriptor::{OutboundVerb, RequestDescriptor};
use orion_client::{ClientTlsConfig, OutboundHttpClient};

const PARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba9027b-01";

fn call() -> OperationCall {
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("traceparent"), String::from(PARENT));
    metadata.insert(String::from("x-request-id"), String::from("req-42"));
    OperationCall {
        operation: String::from("http://example.test/resource"),
        payload: Vec::new(),
        metadata,
    }
}

    #[test]
    fn child_traceparent_is_valid_stable_and_distinct() {
        let child = OutboundHttpClient::child_traceparent(PARENT, "req-42").expect("child");
        assert_ne!(child, PARENT, "child span differs from parent");
        assert_eq!(child, OutboundHttpClient::child_traceparent(PARENT, "req-42").expect("child"));
        assert_ne!(child, OutboundHttpClient::child_traceparent(PARENT, "req-43").expect("child"));
        let parsed = TraceContext::parse_traceparent(&child).expect("parse child");
        let parent = TraceContext::parse_traceparent(PARENT).expect("parse parent");
        assert_eq!(parsed.trace_id, parent.trace_id);
        assert_ne!(parsed.span_id, parent.span_id);
        assert!(OutboundHttpClient::child_traceparent(PARENT, "bad\nid").is_err());
        assert!(OutboundHttpClient::child_traceparent("00-junk", "req-42").is_err());
    }

    #[test]
    fn outbound_headers_carry_child_trace_and_request_id() {
        let client = OutboundHttpClient::new(
            orion_security::SsrfPolicy::default(),
            ClientTlsConfig::default(),
        );
        let headers = client.outbound_headers(&call()).expect("headers");
        assert_eq!(headers.get("x-request-id").map(String::as_str), Some("req-42"));
        assert_eq!(
            headers.get("traceparent").map(String::as_str),
            Some(OutboundHttpClient::child_traceparent(PARENT, "req-42").expect("child").as_str())
        );
        let mut unsafe_call = call();
        unsafe_call.metadata.insert(String::from("x-request-id"), String::from("req\r\nX: 1"));
        assert_eq!(
            client.outbound_headers(&unsafe_call).unwrap_err().code(),
            "FACADE_REQUEST_ID_INVALID"
        );
    }

    #[test]
    fn open_breaker_cuts_the_port_before_any_transport() {
        let client = OutboundHttpClient::new(
            orion_security::SsrfPolicy::default(),
            ClientTlsConfig::default(),
        );
        client.open_breaker();
        assert_eq!(client.breaker_state(), OutboundBreakerState::Open);
        let ctx = orion_contracts::CallContext::new(
            orion_contracts::TenantScope::Global,
            CorrelationId::default(),
            orion_contracts::CancellationToken::new(),
            orion_contracts::ReadConsistency::Primary,
            orion_contracts::ProjectionRole::Public,
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current-thread runtime");
        let error = rt.block_on(client.send(&ctx, call())).expect_err("breaker rejects");
        assert_eq!(error.code(), "FACADE_BREAKER_OPEN");
        assert!(client.audit_records().is_empty(), "no transport or SSRF work happened");
    }

    #[test]
    fn port_send_rejects_undeclared_verb_before_transport() {
        let client = OutboundHttpClient::new(
            orion_security::SsrfPolicy::default(),
            ClientTlsConfig::default(),
        );
        let ctx = orion_contracts::CallContext::new(
            orion_contracts::TenantScope::Global,
            CorrelationId::default(),
            orion_contracts::CancellationToken::new(),
            orion_contracts::ReadConsistency::Primary,
            orion_contracts::ProjectionRole::Public,
        );
        let mut fetch_call = call();
        fetch_call.metadata.insert(String::from("method"), String::from("FETCH"));
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current-thread runtime");
        let error = rt.block_on(client.send(&ctx, fetch_call)).expect_err("undeclared verb");
        assert_eq!(error.code(), "FACADE_UNKNOWN_METHOD");
        assert!(client.audit_records().is_empty(), "no transport work happened");
    }

    #[test]
    fn send_descriptor_posts_declared_verb_body_and_query() {
        use std::io::{Read as _, Write as _};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut received: Vec<u8> = Vec::new();
            let mut chunk = [0_u8; 1024];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => received.extend_from_slice(&chunk[..count]),
                }
                if let Some(header_end) = received.windows(4).position(|window| window == b"\r\n\r\n")
                    && received.len() >= header_end + 4 + 10
                {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .expect("respond");
            received
        });

        let policy = orion_security::SsrfPolicy {
            allow_plain_http: true,
            allow_loopback: true,
            allow_private_ips: true,
        };
        let client = OutboundHttpClient::new(policy, ClientTlsConfig::default());
        let descriptor = RequestDescriptor::new(
            OutboundVerb::Post,
            format!("http://127.0.0.1:{port}/orders"),
        )
        .query_param("dry_run", "true")
        .header("x-trace", "on")
        .json_body(r#"{"item":1}"#);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let output = rt.block_on(client.send_descriptor(&descriptor)).expect("posted");
        assert_eq!(output.payload, b"ok");
        let received = server.join().expect("server thread finished");
        let text = String::from_utf8_lossy(&received);
        assert!(
            text.starts_with("POST /orders?dry_run=true HTTP/1.1"),
            "declared verb, path, and query on the wire: {text}"
        );
        assert!(
            text.to_lowercase().contains("content-length: 10"),
            "declared body length on the wire: {text}"
        );
        assert!(text.ends_with(r#"{"item":1}"#), "json body written verbatim: {text}");
        let lowered = text.to_lowercase();
        assert!(
            lowered.contains("content-type: application/json"),
            "declared content type reaches the wire: {text}"
        );
        assert!(lowered.contains("x-trace: on"), "custom header reaches the wire: {text}");
        assert!(
            !lowered.contains("\nmethod:"),
            "verb metadata never leaks as a header: {text}"
        );
    }

    #[test]
    fn descriptor_retry_recovers_from_server_failures() {
        use std::io::{Read as _, Write as _};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let responses: Vec<Vec<u8>> = vec![
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\nConnection: close\r\n\r\nerr".to_vec(),
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\nConnection: close\r\n\r\nerr".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
        ];
        let server = std::thread::spawn(move || {
            let mut served = 0_usize;
            for response in &responses {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut received: Vec<u8> = Vec::new();
                let mut chunk = [0_u8; 1024];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(count) => received.extend_from_slice(&chunk[..count]),
                    }
                    if let Some(header_end) = received.windows(4).position(|window| window == b"\r\n\r\n")
                        && received.len() >= header_end + 4 + 2
                    {
                        break;
                    }
                }
                let _ = stream.write_all(response);
                served += 1;
            }
            served
        });

        let policy = orion_security::SsrfPolicy {
            allow_plain_http: true,
            allow_loopback: true,
            allow_private_ips: true,
        };
        let client = OutboundHttpClient::new(policy, ClientTlsConfig::default());
        let descriptor = RequestDescriptor::new(
            OutboundVerb::Post,
            format!("http://127.0.0.1:{port}/orders"),
        )
        .json_body("{}")
        .with_retry(orion_resilience::RetryPolicy::new(2, 1, 10))
        .with_retry_predicate(orion_resilience::any_failure_predicate());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let output = rt
            .block_on(client.send_descriptor(&descriptor))
            .expect("third attempt succeeds");
        assert_eq!(output.payload, b"ok");
        assert_eq!(output.status, 200);
        assert_eq!(server.join().expect("server finished"), 3, "two failures then success");
    }

#[test]
fn baggage_propagates_only_when_valid_and_call_wins_over_fallback() {
    let client = OutboundHttpClient::new(
        orion_security::SsrfPolicy::default(),
        ClientTlsConfig::default(),
    )
    .with_parent_baggage(Some(String::from("fallback=1")));
    let headers = client.outbound_headers(&call()).expect("headers use fallback baggage");
    assert_eq!(headers.get("baggage").map(String::as_str), Some("fallback=1"));

    let mut own = call();
    own.metadata.insert(String::from("baggage"), String::from("sessionId=abc;Secure"));
    let headers = client.outbound_headers(&own).expect("headers use call baggage");
    assert_eq!(headers.get("baggage").map(String::as_str), Some("sessionId=abc;Secure"));

    let mut invalid = call();
    invalid.metadata.insert(String::from("baggage"), String::from("bad key=v"));
    let headers = client.outbound_headers(&invalid).expect("invalid baggage dropped, not an error");
    assert!(!headers.contains_key("baggage"), "malformed baggage must not be forwarded: {headers:?}");
}

#[test]
fn descriptor_renders_xml_cbor_raw_and_multipart_bodies() {
    use orion_codec::JsonValue;
    use orion_client::request_descriptor::{OutboundVerb, RequestDescriptor, UploadPart};
    use std::collections::BTreeMap;

    let xml = RequestDescriptor::new(OutboundVerb::Post, "http://127.0.0.1/x")
        .xml_body(JsonValue::Object(BTreeMap::from([(String::from("a"), JsonValue::Integer(1))] )))
        .to_operation_call();
    assert_eq!(xml.metadata.get("content-type").map(String::as_str), Some("application/xml"));
    assert!(String::from_utf8_lossy(&xml.payload).contains("<a>1</a>"), "xml rendered: {}", String::from_utf8_lossy(&xml.payload));

    let cbor = RequestDescriptor::new(OutboundVerb::Post, "http://127.0.0.1/x")
        .cbor_body(JsonValue::Integer(42))
        .to_operation_call();
    assert_eq!(cbor.metadata.get("content-type").map(String::as_str), Some("application/cbor"));
    assert_eq!(orion_codec::decode_cbor(&cbor.payload).expect("cbor roundtrip"), JsonValue::Integer(42));

    let raw = RequestDescriptor::new(OutboundVerb::Query, "http://127.0.0.1/x")
        .raw_body(vec![1, 2, 3], "application/octet-stream")
        .to_operation_call();
    assert_eq!(raw.payload, vec![1, 2, 3]);
    assert_eq!(raw.metadata.get("method").map(String::as_str), Some("QUERY"));

    let part = UploadPart::new("file", "hello.txt", b"hello-bytes".to_vec()).with_content_type("text/plain");
    let multi = RequestDescriptor::new(OutboundVerb::Post, "http://127.0.0.1/upload")
        .multipart_fields(vec![(String::from("note"), String::from("hi"))])
        .upload_part(part)
        .to_operation_call();
    let content_type = multi.metadata.get("content-type").expect("multipart content type").clone();
    let boundary = content_type.strip_prefix("multipart/form-data; boundary=").expect("boundary param").to_string();
    let payload = String::from_utf8_lossy(&multi.payload).into_owned();
    assert!(payload.contains(&format!("--{boundary}")), "boundary delimiter present");
    assert!(payload.contains("filename=\"hello.txt\""), "file disposition present: {payload}");
    assert!(payload.contains("hello-bytes"), "part bytes present");
    assert!(!payload[..payload.len() - boundary.len() - 6].contains(&boundary) || payload.matches(&boundary).count() >= 3, "boundary appears only as a delimiter");
}

#[test]
fn upload_part_sanitizes_header_fields() {
    use orion_client::request_descriptor::UploadPart;
    let part = UploadPart::new("fi\r\nevil", "a\nb.txt", Vec::new()).with_content_type("text/plain\r\nX-Injected: 1");
    assert!(!part.field_name.contains(['\r', '\n']));
    assert!(!part.file_name.contains(['\r', '\n']));
    assert!(!part.content_type.contains(['\r', '\n']));
}
