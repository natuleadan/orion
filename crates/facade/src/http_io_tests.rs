//! Single-write tests for `http_io` response writing.

use super::*;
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
