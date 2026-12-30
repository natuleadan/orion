//! Streaming operation invocation port and `O(1)` byte-ceiling sink (`#![no_std]` + `alloc`).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;

use crate::context::CallContext;
use crate::error::{DomainError, ErrorKind};
use crate::ports::{BoxFuture, OperationCall, OperationInvoker};

/// Metadata and status returned at the end (or start) of a streamed operation response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamedOperationHead {
    /// Canonical HTTP/transport status code.
    pub status: u16,
    /// Transport-neutral response metadata headers.
    pub metadata: BTreeMap<String, String>,
}

/// Asynchronous byte-chunk sink for streaming operation responses without full buffering.
pub trait ResponseChunkSink: Send {
    /// Begins the response stream with status and metadata before the first body chunk.
    ///
    /// Implementations that defer header emission until the first chunk may store `head`.
    fn begin(&mut self, head: StreamedOperationHead) -> BoxFuture<'_, Result<(), DomainError>>;

    /// Emits a single response payload chunk.
    fn write_chunk<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), DomainError>>;

    /// Emits validated HTTP response trailers before the terminal empty line (chunked HTTP/1.1).
    fn write_trailers(
        &mut self,
        _trailers: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<(), DomainError>> {
        Box::pin(async { Ok(()) })
    }

    /// Signals end-of-stream and flushes any terminal framing.
    fn finish(&mut self) -> BoxFuture<'_, Result<(), DomainError>>;
}

/// Additive streaming extension over [`OperationInvoker`].
pub trait StreamingOperationInvoker: OperationInvoker {
    /// Invokes an operation, writing response chunks directly into `sink`.
    fn invoke_stream<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
        sink: &'a mut dyn ResponseChunkSink,
    ) -> BoxFuture<'a, Result<StreamedOperationHead, DomainError>>;
}

/// Enforces a strict `u64` `MaxResponseBytes` ceiling in `O(1)` memory before forwarding chunks.
pub struct BoundedChunkSink<'a> {
    inner: &'a mut dyn ResponseChunkSink,
    max_bytes: Option<u64>,
    written: u64,
    begun: bool,
}

impl<'a> BoundedChunkSink<'a> {
    /// Wraps `inner` with an optional `u64` maximum response payload byte cap.
    #[must_use]
    pub fn new(inner: &'a mut dyn ResponseChunkSink, max_bytes: Option<u64>) -> Self {
        Self {
            inner,
            max_bytes,
            written: 0,
            begun: false,
        }
    }

    /// Returns total payload bytes forwarded so far.
    #[must_use]
    pub const fn bytes_written(&self) -> u64 {
        self.written
    }

    /// Reports whether [`ResponseChunkSink::begin`] has already been forwarded.
    #[must_use]
    pub const fn has_begun(&self) -> bool {
        self.begun
    }
}

impl core::fmt::Debug for BoundedChunkSink<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BoundedChunkSink")
            .field("max_bytes", &self.max_bytes)
            .field("written", &self.written)
            .field("begun", &self.begun)
            .finish_non_exhaustive()
    }
}

impl ResponseChunkSink for BoundedChunkSink<'_> {
    fn begin(&mut self, head: StreamedOperationHead) -> BoxFuture<'_, Result<(), DomainError>> {
        Box::pin(async move {
            let result = self.inner.begin(head).await;
            if result.is_ok() {
                self.begun = true;
            }
            result
        })
    }

    fn write_chunk<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
            let next = self.written.saturating_add(chunk_len);
            if let Some(cap) = self.max_bytes
                && next > cap
            {
                return Err(DomainError::new(
                    ErrorKind::PayloadTooLarge,
                    "RESPONSE_CEILING_EXCEEDED",
                    "response exceeded MaxResponseBytes",
                ));
            }
            self.written = next;
            self.inner.write_chunk(chunk).await
        })
    }

    fn write_trailers(
        &mut self,
        trailers: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<(), DomainError>> {
        self.inner.write_trailers(trailers)
    }

    fn finish(&mut self) -> BoxFuture<'_, Result<(), DomainError>> {
        self.inner.finish()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    use super::*;

    #[derive(Default)]
    struct VecSink {
        head: Option<StreamedOperationHead>,
        bytes: Vec<u8>,
        finished: bool,
    }

    impl ResponseChunkSink for VecSink {
        fn begin(&mut self, head: StreamedOperationHead) -> BoxFuture<'_, Result<(), DomainError>> {
            self.head = Some(head);
            Box::pin(async { Ok(()) })
        }

        fn write_chunk<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), DomainError>> {
            self.bytes.extend_from_slice(chunk);
            Box::pin(async { Ok(()) })
        }

        fn finish(&mut self) -> BoxFuture<'_, Result<(), DomainError>> {
            self.finished = true;
            Box::pin(async { Ok(()) })
        }
    }

    fn block_on_noop<F: core::future::Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = pin!(fut);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => val,
            Poll::Pending => panic!("sync test future unexpectedly pending"),
        }
    }

    #[test]
    fn bounded_chunk_sink_cuts_before_exceeding_max_response_bytes() {
        let mut inner = VecSink::default();
        let mut bounded = BoundedChunkSink::new(&mut inner, Some(5));
        block_on_noop(bounded.begin(StreamedOperationHead {
            status: 200,
            metadata: BTreeMap::new(),
        }))
        .expect("begin ok");
        block_on_noop(bounded.write_chunk(b"abc")).expect("3 <= 5");
        let err = block_on_noop(bounded.write_chunk(b"def")).expect_err("6 > 5 must fail");
        assert_eq!(err.kind(), ErrorKind::PayloadTooLarge, "expected 413 kind");
        assert_eq!(err.code(), "RESPONSE_CEILING_EXCEEDED", "expected ceiling code");
        assert_eq!(bounded.bytes_written(), 3, "exceeding chunk must not be counted");
        assert_eq!(inner.bytes, b"abc", "exceeding chunk must not be forwarded");
    }

    struct PendingBeginSink;

    impl ResponseChunkSink for PendingBeginSink {
        fn begin(&mut self, _head: StreamedOperationHead) -> BoxFuture<'_, Result<(), DomainError>> {
            Box::pin(crate::test_util::CancelAtPoll::new(Ok(()), 1))
        }

        fn write_chunk<'a>(&'a mut self, _chunk: &'a [u8]) -> BoxFuture<'a, Result<(), DomainError>> {
            Box::pin(async { Ok(()) })
        }

        fn finish(&mut self) -> BoxFuture<'_, Result<(), DomainError>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn bounded_chunk_sink_marks_begun_only_after_inner_begin_completes() {
        let mut inner = PendingBeginSink;
        let mut bounded = BoundedChunkSink::new(&mut inner, None);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let head = StreamedOperationHead {
            status: 200,
            metadata: BTreeMap::new(),
        };
        {
            let mut dropped = pin!(bounded.begin(head));
            assert!(
                dropped.as_mut().poll(&mut cx).is_pending(),
                "inner begin stays pending on its first poll"
            );
        }
        assert!(!bounded.has_begun(), "dropped pending begin must not mark begun");
        let completed = {
            let mut second = pin!(bounded.begin(StreamedOperationHead {
                status: 200,
                metadata: BTreeMap::new(),
            }));
            loop {
                match second.as_mut().poll(&mut cx) {
                    Poll::Ready(result) => break result,
                    Poll::Pending => {}
                }
            }
        };
        completed.expect("second begin completes");
        assert!(bounded.has_begun(), "completed begin marks begun");
    }
}
