//! Tokio IO adapter for `hyper::rt` traits, including vectored writes.

use std::io::IoSlice;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Sovereign `hyper::rt` IO adapter wrapping `tokio::io:{AsyncRead, AsyncWrite}` without `hyper-util`.
#[derive(Debug)]
pub struct TokioIo<T>(pub T);

impl<T: AsyncRead + Unpin> hyper::rt::Read for TokioIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let mut tmp = [0_u8; 4096];
        let max = buf.remaining().min(tmp.len());
        let mut rbuf = ReadBuf::new(&mut tmp[..max]);
        match Pin::new(&mut self.0).poll_read(cx, &mut rbuf) {
            Poll::Ready(Ok(())) => {
                let filled = rbuf.filled();
                if !filled.is_empty() {
                    buf.put_slice(filled);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncWrite + Unpin> hyper::rt::Write for TokioIo<T> {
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

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::io::IoSlice;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    use hyper::rt::Write as _;
    use tokio::io::AsyncRead as _;

    use super::TokioIo;

    #[test]
    fn vectored_write_forwards_all_slices_in_one_call() {
        let (mut write_half, mut read_half) = tokio::io::duplex(64);
        {
            let mut io = TokioIo(&mut write_half);
            assert!(hyper::rt::Write::is_write_vectored(&io), "duplex is vectored-capable");
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let slices = [IoSlice::new(b"head-"), IoSlice::new(b"body")];
            match Pin::new(&mut io).poll_write_vectored(&mut cx, &slices) {
                Poll::Ready(Ok(written)) => assert_eq!(written, 9),
                other => panic!("expected ready write, got {other:?}"),
            }
        }
        drop(write_half);
        assert_eq!(read_all(&mut read_half), b"head-body");
    }

    fn read_all(read_half: &mut tokio::io::DuplexStream) -> Vec<u8> {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut out = Vec::new();
        let mut buf = [0_u8; 64];
        loop {
            let mut rbuf = tokio::io::ReadBuf::new(&mut buf);
            match Pin::new(&mut *read_half).poll_read(&mut cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        break;
                    }
                    out.extend_from_slice(filled);
                }
                Poll::Ready(Err(_)) | Poll::Pending => break,
            }
        }
        out
    }
}
