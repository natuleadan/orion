//! Shared HTTP/2 connection driver (`h2c` and TLS ALPN `h2`) with settings and `GOAWAY` drain.

use std::future::Future;
use std::io::IoSlice;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use hyper::rt::{Executor, Read, ReadBufCursor, Sleep, Timer, Write};

use crate::admission::ConnectionGuard;
use crate::http_server::h2c::H2Service;
use crate::http_targets::ConnectionTargets;

/// Spawn-on-tokio executor for hyper HTTP/2 connections and streams.
#[derive(Clone, Default)]
pub(crate) struct TokioExecutor;

impl<Fut> Executor<Fut> for TokioExecutor
where
    Fut: Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    fn execute(&self, future: Fut) {
        tokio::spawn(future);
    }
}

/// Tokio IO adapter for hyper connections (`TCP` and `TLS`).
pub(crate) struct TokioIo<T>(pub(crate) T);

impl<T> Read for TokioIo<T>
where
    T: tokio::io::AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        // Safe copy-out: cursor advance is unsafe (forbidden in workspace),
        // so stage through a bounded stack buffer and commit via put_slice.
        let limit = buf.remaining().min(4096);
        let mut tmp = [0u8; 4096];
        let mut read_buf = tokio::io::ReadBuf::new(&mut tmp[..limit]);
        match Pin::new(&mut self.0).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled().len();
                buf.put_slice(&tmp[..filled]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T> Write for TokioIo<T>
where
    T: tokio::io::AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        Pin::new(&self.0).is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, &bufs[..bufs.len().min(1024)])
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct TokioSleep(Pin<Box<tokio::time::Sleep>>);

impl Future for TokioSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.0.as_mut().poll(cx)
    }
}

impl Sleep for TokioSleep {}

#[derive(Clone, Default)]
struct TokioTimer;

impl Timer for TokioTimer {
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Sleep>> {
        Box::pin(TokioSleep(Box::pin(tokio::time::sleep(duration))))
    }

    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Sleep>> {
        Box::pin(TokioSleep(Box::pin(tokio::time::sleep_until(
            tokio::time::Instant::from_std(deadline),
        ))))
    }
}

/// Serves one HTTP/2 stream (`h2c` or TLS ALPN `h2`) with explicit settings and graceful `GOAWAY` drain.
pub(crate) async fn serve_h2_stream<S>(
    stream: S,
    peer: SocketAddr,
    targets: ConnectionTargets,
    conn_guard: Option<ConnectionGuard>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let _count_guard = crate::http_metrics::ConnectionCountGuard::new();
    let _socket_guard = conn_guard;
    let settings = targets.policies.h2_settings;
    let drain_ms = targets.policies.timeouts.shutdown_drain_ms.max(1);
    let cancellation = targets.cancellation.clone();

    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor);
    builder
        .timer(TokioTimer)
        .max_concurrent_streams(settings.max_concurrent_streams)
        .initial_stream_window_size(settings.initial_stream_window_size)
        .initial_connection_window_size(settings.initial_connection_window_size)
        .max_frame_size(settings.clamped_max_frame_size())
        .max_header_list_size(settings.max_header_list_size);
    if let Some(interval_ms) = settings.keep_alive_interval_ms {
        builder
            .keep_alive_interval(Some(Duration::from_millis(interval_ms.max(1))))
            .keep_alive_timeout(Duration::from_millis(settings.keep_alive_timeout_ms.max(1)));
    }

    let service = H2Service::new(peer, targets);
    let mut conn = Box::pin(builder.serve_connection(TokioIo(stream), service));
    tokio::select! {
        _ = &mut conn => {}
        () = super::wait_cancelled(&cancellation) => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(Duration::from_millis(drain_ms), &mut conn).await;
        }
    }
}
