//! Single-write tests for `http_io` response writing.

use super::*;
use std::collections::BTreeMap;
use std::io::IoSlice;
use crate::http_version::TransportSecurity;
use crate::server_config::ServerTimeouts;
use crate::http_io::read::{HeaderTimer, read_fixed_body, read_header_end};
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
        let body = read_fixed_body(&mut server, &mut buffer, 0, std::time::Duration::from_millis(1))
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
        let body = read_fixed_body(&mut server, &mut buffer, 3, std::time::Duration::from_millis(1))
            .await
            .expect("buffered body");
        assert_eq!(body, b"abc", "buffered bytes returned without waiting");
    });
}
