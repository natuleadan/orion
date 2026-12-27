//! Single-write tests for `http_io` response writing.

use super::*;
use std::collections::BTreeMap;
use std::io::IoSlice;
use crate::http_version::TransportSecurity;
use crate::server_config::ServerTimeouts;
use crate::http_io::HeaderTimer;
use crate::http_io::read::{read_fixed_body, read_header_end, wait_first_byte_or_eof};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

#[derive(Default)]
struct CountingWriter {
    buf: Vec<u8>,
    vectored_calls: usize,
    write_calls: usize,
}

impl tokio::io::AsyncWrite for CountingWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.write_calls += 1;
        this.buf.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.vectored_calls += 1;
        let mut total = 0_usize;
        for slice in slices {
            total += slice.len();
            this.buf.extend_from_slice(slice);
        }
        Poll::Ready(Ok(total))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn run<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime")
        .block_on(future)
}

#[test]
fn small_response_uses_one_vectored_write_large_response_stays_segmented() {
    let extra = BTreeMap::from([(String::from("content-type"), String::from("application/json"))]);
    let mut small = CountingWriter::default();
    run(write_response_with_disposition(
        &mut small,
        200,
        b"{\"status\":\"ok\"}",
        &extra,
        TransportSecurity::Plain,
        ServerTimeouts::default(),
        ConnectionDisposition::KeepAlive,
    ))
    .expect("small write");
    assert_eq!(small.vectored_calls, 1, "small responses take one vectored write");
    assert_eq!(small.write_calls, 0, "small responses skip segmented writes");
    let text = String::from_utf8_lossy(&small.buf).into_owned();
    assert!(text.contains("HTTP/1.1 200"), "status line written: {text}");
    assert!(text.ends_with("{\"status\":\"ok\"}"), "body follows the head: {text}");

    let big = vec![b'x'; WRITE_CHUNK_SIZE + 1];
    let mut large = CountingWriter::default();
    run(write_response_with_disposition(
        &mut large,
        200,
        &big,
        &extra,
        TransportSecurity::Plain,
        ServerTimeouts::default(),
        ConnectionDisposition::KeepAlive,
    ))
    .expect("large write");
    assert_eq!(large.vectored_calls, 0, "large responses keep segmented writes");
    assert!(large.write_calls >= 2, "large responses write head and chunks: {}", large.write_calls);

    let mut short = ShortWriter::default();
    run(write_response_with_disposition(
        &mut short,
        200,
        b"{\"status\":\"ok\"}",
        &extra,
        TransportSecurity::Plain,
        ServerTimeouts::default(),
        ConnectionDisposition::KeepAlive,
    ))
    .expect("short write");
    assert!(short.vectored_calls > 1, "partial writes loop: {}", short.vectored_calls);
    let text = String::from_utf8_lossy(&short.buf).into_owned();
    assert!(text.ends_with("{\"status\":\"ok\"}"), "partial writes reassemble the body: {text}");
}

/// Writer that accepts at most three bytes per `poll_write_vectored` call.
#[derive(Default)]
struct ShortWriter {
    buf: Vec<u8>,
    vectored_calls: usize,
}

impl tokio::io::AsyncWrite for ShortWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let n = data.len().min(3);
        this.buf.extend_from_slice(&data[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.vectored_calls += 1;
        let mut remaining = 3_usize;
        let mut total = 0_usize;
        for slice in slices {
            if remaining == 0 {
                break;
            }
            let n = slice.len().min(remaining);
            this.buf.extend_from_slice(&slice[..n]);
            remaining -= n;
            total += n;
        }
        Poll::Ready(Ok(total))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn header_end_scan_resumes_from_tail_offset() {
    let mut scanned = 0_usize;
    let first = b"GET / HTTP/1.1\r\nhost: a\r\nx: 1\r\n";
    assert!(find_header_end(first, &mut scanned).is_none(), "incomplete head has no terminator");
    assert_eq!(scanned, first.len(), "scan cursor advances to the bytes inspected");
    let second = b"y: 2\r\n\r\nBODY";
    let all = [&first[..], &second[..]].concat();
    let end = find_header_end(&all, &mut scanned).expect("terminator found after append");
    assert_eq!(end, first.len() + b"y: 2\r\n\r\n".len(), "terminator position spans chunk boundary");
    assert!(all[end..].starts_with(b"BODY"), "body stays after the head");
}

#[test]
fn header_end_resume_uses_already_scanned_prefix() {
    // Mutual check for the offset: the scan restarted from `scanned - 3` finds a
    // terminator that starts inside the overlap window of the previous chunk.
    let prefix = b"GET /x HTTP/1.1\r\nh: ";
    let mut scanned = 0_usize;
    assert!(find_header_end(prefix, &mut scanned).is_none(), "prefix incomplete");
    let rest = b"v\r\n\r\n";
    let all = [&prefix[..], &rest[..]].concat();
    let end = find_header_end(&all, &mut scanned).expect("terminator across boundary");
    assert_eq!(end, all.len(), "header ends exactly at terminator");
    assert_eq!(scanned, all.len(), "scan cursor covers the whole buffer");
}

#[test]
fn read_into_buffer_reads_directly_into_spare_capacity() {
    use tokio::io::AsyncWriteExt;
    let (mut client, mut server) = tokio::io::duplex(4_096);
    run(async {
        client.write_all(b"hello").await.expect("write");
        drop(client);
        let mut buffer = crate::pipeline::HttpKeepAliveBuffer::new();
        let n = read_into_buffer(&mut server, &mut buffer).await.expect("read");
        assert_eq!(n, 5, "five bytes read");
        assert_eq!(buffer.raw_buf(), b"hello", "bytes land in the reusable buffer verbatim");
        let n2 = read_into_buffer(&mut server, &mut buffer).await.expect("eof read");
        assert_eq!(n2, 0, "second read observes EOF");
        assert_eq!(buffer.raw_buf(), b"hello", "EOF leaves buffered bytes untouched");
    });
}

#[test]
fn head_larger_than_the_old_window_parses_within_the_default_limit() {
    use tokio::io::AsyncWriteExt;
    run(async {
        let (mut client, mut server) = tokio::io::duplex(16_384);
        let big = "a".repeat(4_096);
        let raw = format!("GET / HTTP/1.1\r\nhost: example.test\r\nx-big: {big}\r\n\r\n");
        client.write_all(raw.as_bytes()).await.expect("write head");
        drop(client);
        let req = read_request_default(&mut server, |_| 1024).await.expect("head under the default limit parses");
        assert_eq!(req.headers.get("x-big").map(String::len), Some(4_096), "big header value intact");
    });
}

#[test]
fn header_timer_reuses_one_sleep_slot_across_reads() {
    run(async {
        let mut timer = HeaderTimer::new();
        assert!(timer.sleep.is_none(), "timer starts unarmed");
        // A silent stream must hit HTTP_READ_HEADER_TIMEOUT through the reusable timer.
        let (_client, mut server) = tokio::io::duplex(64);
        let mut buffer = crate::pipeline::HttpKeepAliveBuffer::new();
        let err = read_header_end(
            &mut server,
            &mut buffer,
            std::time::Duration::from_millis(20),
            None,
            Some(&mut timer),
            crate::server_config::HttpLimits::new(),
        )
        .await
        .expect_err("silent peer times out");
        assert_eq!(err.kind(), orion_contracts::ErrorKind::RequestTimeout, "header timeout error kind");
        assert_eq!(err.code(), "HTTP_READ_HEADER_TIMEOUT", "stable timeout code");
        assert!(timer.sleep.is_some(), "the sleep slot is kept for the next read");
        let first_ptr = timer.sleep.as_ref().map(|s| std::ptr::from_ref(&**s));
        // Re-arm the same slot for a second read and time out again; the allocation is reused.
        let (_client2, mut server2) = tokio::io::duplex(64);
        let mut buffer2 = crate::pipeline::HttpKeepAliveBuffer::new();
        let err2 = read_header_end(
            &mut server2,
            &mut buffer2,
            std::time::Duration::from_millis(20),
            None,
            Some(&mut timer),
            crate::server_config::HttpLimits::new(),
        )
        .await
        .expect_err("second silent peer also times out through the reused timer");
        assert_eq!(err2.code(), "HTTP_READ_HEADER_TIMEOUT", "same timeout code on the reused slot");
        let second_ptr = timer.sleep.as_ref().map(|s| std::ptr::from_ref(&**s));
        assert_eq!(first_ptr, second_ptr, "same Sleep allocation reused across header reads");
    });
}

#[test]
fn fixed_body_with_zero_length_returns_empty_without_timer() {
    run(async {
        let (_client, mut server) = tokio::io::duplex(64);
        let mut buffer = crate::pipeline::HttpKeepAliveBuffer::new();
        let body = read_fixed_body(&mut server, &mut buffer, 0, std::time::Duration::from_millis(1), None)
            .await
            .expect("zero body");
        assert!(body.is_empty(), "zero-length body is empty");
    });
}

#[test]
fn fixed_body_read_of_already_buffered_bytes_skips_timer() {
    run(async {
        // The deadline is 1 ms and the stream is never read: if the timer were awaited
        // the call would fail; buffered bytes complete before any deadline.
        let (_client, mut server) = tokio::io::duplex(64);
        let mut buffer = crate::pipeline::HttpKeepAliveBuffer::new();
        assert!(buffer.push(b"abc"));
        let body = read_fixed_body(&mut server, &mut buffer, 3, std::time::Duration::from_millis(1), None)
            .await
            .expect("buffered body");
        assert_eq!(body, b"abc", "buffered bytes returned without waiting");
    });
}

#[test]
fn http_date_formats_rfc7231_imf_fixdate() {
    assert_eq!(format_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT", "epoch weekday and date");
    assert_eq!(format_http_date(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT", "classic sample date");
    assert_eq!(format_http_date(1_700_000_000), "Tue, 14 Nov 2023 22:13:20 GMT", "2023 sample date");
    assert_eq!(format_http_date(1_709_164_800), "Thu, 29 Feb 2024 00:00:00 GMT", "leap day 2024");
    assert_eq!(format_http_date(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT", "leap day 2000 century rule");
    assert_eq!(format_http_date(4_107_542_400), "Mon, 01 Mar 2100 00:00:00 GMT", "2100 non-leap century");
}

#[test]
fn response_head_carries_one_date_header_and_respects_extra() {
    let extra = BTreeMap::from([(String::from("content-type"), String::from("application/json"))]);
    let head = format_response_head(
        200,
        Some(2),
        &extra,
        TransportSecurity::Plain,
        ConnectionDisposition::KeepAlive,
    );
    assert_eq!(head.matches("date: ").count(), 1, "exactly one date header: {head}");
    assert!(head.contains("\r\ndate: "), "date header present: {head}");
    let overridden = BTreeMap::from([(String::from("date"), String::from("Tue, 14 Nov 2023 22:13:20 GMT"))]);
    let custom = format_response_head(
        200,
        Some(2),
        &overridden,
        TransportSecurity::Plain,
        ConnectionDisposition::KeepAlive,
    );
    assert!(custom.contains("date: Tue, 14 Nov 2023 22:13:20 GMT"), "explicit date preserved: {custom}");
    assert_eq!(custom.matches("date: ").count(), 1, "no duplicate date header: {custom}");
}

#[test]
fn connection_timer_is_reused_for_first_byte_and_fixed_body() {
    run(async {
        use tokio::io::AsyncWriteExt as _;
        let mut timer = HeaderTimer::new();
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(b"a").await.expect("write first byte");
        let mut buffer = crate::pipeline::HttpKeepAliveBuffer::new();
        let got = wait_first_byte_or_eof(
            &mut server,
            &mut buffer,
            ServerTimeouts::default(),
            RequestSlot::Initial,
            Some(&mut timer),
        )
        .await
        .expect("first byte wait");
        assert!(got, "first byte arrives");
        let first_ptr = timer.sleep.as_ref().map(|sleep| std::ptr::from_ref(&**sleep));
        assert!(first_ptr.is_some(), "timer armed for the first-byte wait");
        client.write_all(b"bc").await.expect("write rest of body");
        let body = read_fixed_body(
            &mut server,
            &mut buffer,
            3,
            std::time::Duration::from_secs(1),
            Some(&mut timer),
        )
        .await
        .expect("fixed body read");
        assert_eq!(body, b"abc", "body bytes read");
        let second_ptr = timer.sleep.as_ref().map(|sleep| std::ptr::from_ref(&**sleep));
        assert_eq!(first_ptr, second_ptr, "same Sleep allocation reused for the body read");
        assert_eq!(timer.allocations, 1, "only one Sleep is allocated across first-byte and body phases");
        assert_eq!(timer.armed_calls, 2, "both the first-byte and the body phase arm the timer");
    });
}

#[test]
fn progressive_header_read_extends_on_progress_but_keeps_the_total_cap() {
    use tokio::io::AsyncWriteExt as _;
    run(async {
        let mut timer = HeaderTimer::new();
        let limits = crate::server_config::HttpLimits::new();
        // Drip-feed: two halves 60ms apart. Initial window 25ms, step 200ms, cap 400ms => completes.
        let (mut client, mut server) = tokio::io::duplex(1_024);
        let writer = tokio::spawn(async move {
            let _ = client.write_all(b"GET / HTTP/1.1\r\nHost: x").await;
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            let _ = client.write_all(b"\r\n\r\n").await;
        });
        let mut buffer = crate::pipeline::HttpKeepAliveBuffer::new();
        let window = Some((std::time::Duration::from_millis(200), std::time::Duration::from_millis(400)));
        let end = read_header_end(&mut server, &mut buffer, std::time::Duration::from_millis(25), window, Some(&mut timer), limits).await.expect("progress extends the deadline");
        assert_eq!(end, 27, "full head buffered");
        writer.await.expect("writer done");
        // Silent peer still times out at the initial window, and a slow drip past the cap is cut.
        let (mut client2, mut server2) = tokio::io::duplex(1_024);
        let drip = tokio::spawn(async move {
            for _ in 0..20 {
                if client2.write_all(b"x").await.is_err() { break; }
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            }
        });
        let mut buffer2 = crate::pipeline::HttpKeepAliveBuffer::new();
        let cap = Some((std::time::Duration::from_millis(200), std::time::Duration::from_millis(120)));
        let err = read_header_end(&mut server2, &mut buffer2, std::time::Duration::from_millis(25), cap, Some(&mut timer), limits).await.expect_err("total cap cuts the drip");
        assert_eq!(err.code(), "HTTP_READ_HEADER_TIMEOUT", "cap expiry is a header timeout");
        drip.abort();
    });
}

#[tokio::test]
async fn writer_omits_default_date_and_content_type_when_configured() {
    use crate::http_io::{ConnectionDisposition, ResponseVersion, ResponseWriteOptions, write_response_with_version_scratch};
    use crate::http_version::TransportSecurity;
    use crate::server_config::ServerTimeouts;
    use std::collections::BTreeMap;
    use tokio::io::AsyncReadExt as _;

    let (mut client, mut server) = tokio::io::duplex(4096);
    let options = ResponseWriteOptions {
        security: TransportSecurity::Plain,
        timeouts: ServerTimeouts::default(),
        disposition: ConnectionDisposition::Close,
        version: ResponseVersion::Http11,
        header_case: crate::server_config::HeaderCasePolicy::Lowercase,
        body_mode: crate::http_io::ResponseBodyMode::Normal,
        omit_date: true,
        omit_default_content_type: true,
        suppress_default_security_headers: crate::http_io::write::SecurityHeaderDefaults::Enabled,
    };
    let extra: BTreeMap<String, String> = BTreeMap::new();
    let mut scratch = String::new();
    let writer = tokio::spawn(async move {
        write_response_with_version_scratch(&mut server, 200, b"x", &extra, options, &mut scratch).await
    });
    let mut received = Vec::new();
    let _ = client.read_to_end(&mut received).await;
    writer.await.expect("writer task").expect("write ok");
    let head = String::from_utf8_lossy(&received).into_owned();
    assert!(!head.to_ascii_lowercase().contains("\r\ndate:"), "date omitted: {head}");
    assert!(!head.to_ascii_lowercase().contains("content-type:"), "default content-type omitted: {head}");
    assert!(head.contains("content-length: 1"), "framing kept: {head}");
}

#[tokio::test]
async fn writer_suppresses_default_security_headers_when_configured() {
    use crate::http_io::{ConnectionDisposition, ResponseVersion, ResponseWriteOptions, write_response_with_version_scratch};
    use crate::http_version::TransportSecurity;
    use crate::server_config::ServerTimeouts;
    use std::collections::BTreeMap;
    use tokio::io::AsyncReadExt as _;

    let (mut client, mut server) = tokio::io::duplex(4096);
    let options = ResponseWriteOptions {
        security: TransportSecurity::Plain,
        timeouts: ServerTimeouts::default(),
        disposition: ConnectionDisposition::Close,
        version: ResponseVersion::Http11,
        header_case: crate::server_config::HeaderCasePolicy::Lowercase,
        body_mode: crate::http_io::ResponseBodyMode::Normal,
        omit_date: false,
        omit_default_content_type: false,
        suppress_default_security_headers: crate::http_io::write::SecurityHeaderDefaults::Suppressed,
    };
    let extra: BTreeMap<String, String> = BTreeMap::new();
    let mut scratch = String::new();
    let writer = tokio::spawn(async move {
        write_response_with_version_scratch(&mut server, 200, b"x", &extra, options, &mut scratch).await
    });
    let mut received = Vec::new();
    let _ = client.read_to_end(&mut received).await;
    writer.await.expect("writer task").expect("write ok");
    let head = String::from_utf8_lossy(&received).into_owned();
    assert!(!head.to_ascii_lowercase().contains("nosniff"), "default security headers suppressed: {head}");
    assert!(head.contains("content-length: 1"), "framing kept: {head}");
}
