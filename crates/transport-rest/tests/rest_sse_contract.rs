//! SSE contract tests: ping cadence, cursor tracking and authorized POST-SSE ingest.

use orion_contracts::CancellationToken;
use orion_transport_rest::{
    PostSseStream, SSE_PING, SseEvent, EventFanout, is_ping_due, parse_post_sse_authorized,
    sse_response,
};

#[test]
fn sse_stream_pings_tracks_cursor_and_cancels() {
    assert!(is_ping_due(23_000));
    assert!(!is_ping_due(22_999));
    let token = CancellationToken::new();
    let mut stream = EventFanout::new(vec![SseEvent::data("one").with_id("7")], token.clone());
    assert_eq!(stream.next_frame(0).expect("frame"), "id: 7\ndata: one\n\n");
    assert_eq!(stream.next_frame(23_000).expect("ping"), SSE_PING);
    token.cancel();
    assert_eq!(stream.next_frame(46_000), None);
    let hostile = SseEvent::data("x").with_id("a\r\nb").encode();
    assert!(!hostile.contains("a\r\nb"));
    let response = sse_response(hostile.into_bytes());
    assert_eq!(response.header("content-type"), Some("text/event-stream"));
    assert_eq!(response.header("content-encoding"), None);
    assert_eq!(response.header("x-accel-buffering"), Some("no"));
}
#[test]
fn post_sse_authorization_and_content_codec_registry() {
    let authorized = parse_post_sse_authorized(b"{}", "application/json", Some("7"), 64, || Ok(()))
        .expect("authorized");
    assert_eq!(authorized.last_event_id.as_deref(), Some("7"));
    let denied = parse_post_sse_authorized(b"{}", "application/json", None, 64, || {
        Err(orion_contracts::DomainError::new(orion_contracts::ErrorKind::Unauthorized, "AUTH", "denied"))
    });
    assert!(denied.is_err());
    let mut stream = PostSseStream::new(authorized, CancellationToken::new());
    assert!(stream.next_frame().is_some());
    assert_eq!(stream.next_frame(), None);
    let codec = orion_codec::select_content_codec("text/csv").expect("csv codec");
    let expected = orion_codec::CodecValue::Csv(vec![vec![String::from("a"), String::from("b")]]);
    assert_eq!((codec.decode)(b"a,b").ok(), Some(expected));
    assert!(orion_codec::select_content_codec("application/xml").is_some());
}
