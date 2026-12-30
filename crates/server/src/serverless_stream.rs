//! Streaming response path for [`crate::serverless::ServerlessApp`] (`serverless` feature).

use std::collections::BTreeMap;

use orion_contracts::{
    BoundedChunkSink, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, ProjectionRole, ReadConsistency, ResponseChunkSink, StreamedOperationHead,
    TenantScope, Uuid,
};
use tokio::sync::{mpsc, oneshot};

use crate::serverless::{ServerlessApp, ServerlessRequest};

/// Streaming outbound response returned by [`ServerlessApp::handle_stream`].
#[derive(Debug)]
#[non_exhaustive]
pub struct ServerlessStreamResponse {
    /// HTTP status code declared in the streamed head.
    pub status: u16,
    /// Response headers declared in the streamed head.
    pub headers: BTreeMap<String, String>,
    /// Bounded stream of body chunks (backpressured by channel capacity).
    pub chunks: mpsc::Receiver<Result<Vec<u8>, DomainError>>,
}

struct ChannelChunkSink {
    head_tx: Option<oneshot::Sender<Result<StreamedOperationHead, DomainError>>>,
    tx: mpsc::Sender<Result<Vec<u8>, DomainError>>,
    max_chunk_bytes: usize,
}

impl ResponseChunkSink for ChannelChunkSink {
    fn begin(
        &mut self,
        head: StreamedOperationHead,
    ) -> orion_contracts::BoxFuture<'_, Result<(), DomainError>> {
        if let Some(tx) = self.head_tx.take() {
            let _ = tx.send(Ok(head));
        }
        Box::pin(async { Ok(()) })
    }

    fn write_chunk<'a>(
        &'a mut self,
        chunk: &'a [u8],
    ) -> orion_contracts::BoxFuture<'a, Result<(), DomainError>> {
        if chunk.len() > self.max_chunk_bytes {
            return Box::pin(async {
                Err(DomainError::new(
                    ErrorKind::PayloadTooLarge,
                    "SERVERLESS_STREAM_CHUNK_TOO_LARGE",
                    "stream chunk exceeds configured max_chunk_bytes",
                ))
            });
        }
        let owned = chunk.to_vec();
        Box::pin(async move {
            self.tx.send(Ok(owned)).await.map_err(|_closed| {
                DomainError::new(
                    ErrorKind::Cancelled,
                    "SERVERLESS_STREAM_CLOSED",
                    "serverless stream consumer dropped",
                )
            })
        })
    }

    fn finish(&mut self) -> orion_contracts::BoxFuture<'_, Result<(), DomainError>> {
        if let Some(tx) = self.head_tx.take() {
            let _ = tx.send(Ok(StreamedOperationHead {
                status: 200,
                metadata: BTreeMap::new(),
            }));
        }
        Box::pin(async { Ok(()) })
    }
}

impl ServerlessApp {
    /// Dispatches `request` through the configured `StreamingOperationInvoker` (falling back
    /// to buffered [`Self::handle`] when no streaming invoker is installed).
    ///
    /// Runs the producer concurrently so streams exceeding `channel_capacity` apply
    /// backpressure without deadlocking.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if boot or streaming head negotiation fails.
    pub async fn handle_stream(
        &self,
        request: ServerlessRequest,
        channel_capacity: usize,
        max_chunk_bytes: usize,
    ) -> Result<ServerlessStreamResponse, DomainError> {
        let cap = channel_capacity.max(1);
        let chunk_cap = max_chunk_bytes.max(1);
        let Some(streaming) = self.streaming_invoker() else {
            let buffered = self.handle(request).await;
            let (tx, rx) = mpsc::channel(1);
            if !buffered.body.is_empty() {
                let _ = tx.send(Ok(buffered.body)).await;
            }
            return Ok(ServerlessStreamResponse {
                status: buffered.status,
                headers: buffered.headers,
                chunks: rx,
            });
        };

        self.boot_services_once().await.map_err(|msg| {
            DomainError::with_owned_message(ErrorKind::Internal, "SERVERLESS_BOOT_FAILED", msg)
        })?;
        let (tx, rx) = mpsc::channel(cap);
        let (head_tx, head_rx) = oneshot::channel();
        let ctx = CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([0; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Public,
        )
        .with_transport_kind(orion_contracts::TransportKind::Serverless);
        let call = OperationCall {
            operation: format!("{} {}", request.method.to_ascii_uppercase(), request.path),
            payload: request.body,
            metadata: request.headers,
        };
        tokio::spawn(async move {
            let mut inner_sink = ChannelChunkSink {
                head_tx: Some(head_tx),
                tx: tx.clone(),
                max_chunk_bytes: chunk_cap,
            };
            let mut bounded = BoundedChunkSink::new(&mut inner_sink, None);
            if let Err(err) = streaming.invoke_stream(&ctx, call, &mut bounded).await {
                if let Some(h_tx) = inner_sink.head_tx.take() {
                    let _ = h_tx.send(Err(err));
                } else {
                    let _ = tx.send(Err(err)).await;
                }
            } else if let Some(h_tx) = inner_sink.head_tx.take() {
                let _ = h_tx.send(Ok(StreamedOperationHead {
                    status: 200,
                    metadata: BTreeMap::new(),
                }));
            }
        });
        let head = head_rx.await.map_err(|_closed| {
            DomainError::new(
                ErrorKind::Internal,
                "SERVERLESS_STREAM_ABORTED",
                "serverless stream task exited before sending head",
            )
        })??;
        Ok(ServerlessStreamResponse {
            status: head.status,
            headers: head.metadata,
            chunks: rx,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::pipeline::Pipeline;
    use crate::route_policies::RoutePolicies;
    use crate::serverless::{ServerlessApp, ServerlessRequest};
    use orion_contracts::{
        BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
        ResponseChunkSink, StreamedOperationHead, StreamingOperationInvoker,
    };
    use orion_mux::mux::ProtocolMux;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    struct DummyInvoker;
    impl OperationInvoker for DummyInvoker {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async {
                Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() })
            })
        }
    }

    struct MultiChunkStreamer;
    impl OperationInvoker for MultiChunkStreamer {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async {
                Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() })
            })
        }
    }

    impl StreamingOperationInvoker for MultiChunkStreamer {
        fn invoke_stream<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
            sink: &'a mut dyn ResponseChunkSink,
        ) -> BoxFuture<'a, Result<StreamedOperationHead, DomainError>> {
            Box::pin(async move {
                let head = StreamedOperationHead { status: 200, metadata: BTreeMap::new() };
                sink.begin(head.clone()).await?;
                for i in 0..4_u8 {
                    sink.write_chunk(&[b'a' + i]).await?;
                }
                sink.finish().await?;
                Ok(head)
            })
        }
    }

    #[test]
    fn handle_stream_streams_more_chunks_than_channel_capacity_without_deadlock() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let mut policies = RoutePolicies::new();
            policies.streaming_invoker =
                Some(crate::route_policies::StreamingInvokerSlot(Arc::new(MultiChunkStreamer)));
            let app = ServerlessApp::new(ProtocolMux::new(), Arc::new(DummyInvoker), Arc::new(Pipeline::new))
                .with_policies(policies);
            let mut resp = app
                .handle_stream(ServerlessRequest::new("GET", "/stream"), 1, 64)
                .await
                .expect("stream head");
            assert_eq!(resp.status, 200);
            let mut collected = Vec::new();
            while let Some(chunk) = resp.chunks.recv().await {
                collected.extend(chunk.expect("chunk ok"));
            }
            assert_eq!(collected, b"abcd");
        });
    }
}
