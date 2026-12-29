//! Streaming sink tests (chunk prefix, HEAD suppression, HTTP/1.0 raw streaming).

    use super::write_chunk_prefix;

    #[test]
    fn head_only_streaming_suppresses_chunks_and_terminator() {
        use orion_contracts::{ResponseChunkSink, StreamedOperationHead};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(async {
                let (mut client, mut server) = tokio::io::duplex(2_048);
                let head_sent = Arc::new(AtomicBool::new(false));
                let mut sink = super::ChunkedSocketSink::new(
                    &mut server,
                    crate::http_version::TransportSecurity::Plain,
                    crate::server_config::ServerTimeouts::default(),
                    crate::http_io::ConnectionDisposition::Close,
                    "req",
                    0,
                    Arc::clone(&head_sent),
                    crate::http_io::ResponseBodyMode::HeadOnly,
                    crate::http_io::ResponseVersion::Http11,
                    crate::server_config::HeaderCasePolicy::Title,
                    std::time::Instant::now(),
                    crate::observability::ResponseTimeHeaderMode::Off,
                    std::sync::Arc::from(Vec::<(String, String)>::new()),
                    crate::route_policies::WriterPolicy::default(),
                );
                sink.begin(StreamedOperationHead {
                    status: 200,
                    metadata: std::collections::BTreeMap::new(),
                })
                .await
                .expect("begin");
                sink.write_chunk(b"secret-bytes").await.expect("write chunk");
                sink.finish().await.expect("finish");
                drop(server);
                let mut wire = Vec::new();
                tokio::io::AsyncReadExt::read_to_end(&mut client, &mut wire)
                    .await
                    .expect("read wire");
                let text = String::from_utf8(wire).expect("utf8");
                assert!(text.starts_with("HTTP/1.1 200"), "status line: {text}");
                assert!(text.ends_with("\r\n\r\n"), "head only without terminator: {text}");
                assert!(!text.contains("secret-bytes"), "chunks suppressed: {text}");
                assert!(!text.contains("chunked"), "no chunked framing on HEAD: {text}");
                assert!(head_sent.load(Ordering::Acquire), "head marked sent");
            });
    }

    #[test]
    fn http10_streaming_writes_raw_close_delimited_body() {
        use orion_contracts::{ResponseChunkSink, StreamedOperationHead};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(async {
                let (mut client, mut server) = tokio::io::duplex(2_048);
                let head_sent = Arc::new(AtomicBool::new(false));
                let mut sink = super::ChunkedSocketSink::new(
                    &mut server,
                    crate::http_version::TransportSecurity::Plain,
                    crate::server_config::ServerTimeouts::default(),
                    crate::http_io::ConnectionDisposition::Close,
                    "req",
                    0,
                    Arc::clone(&head_sent),
                    crate::http_io::ResponseBodyMode::Normal,
                    crate::http_io::ResponseVersion::Http10,
                    crate::server_config::HeaderCasePolicy::Title,
                    std::time::Instant::now(),
                    crate::observability::ResponseTimeHeaderMode::Off,
                    std::sync::Arc::from(Vec::<(String, String)>::new()),
                    crate::route_policies::WriterPolicy::default(),
                );
                sink.begin(StreamedOperationHead {
                    status: 200,
                    metadata: std::collections::BTreeMap::new(),
                })
                .await
                .expect("begin");
                sink.write_chunk(b"hello").await.expect("write chunk");
                sink.finish().await.expect("finish");
                drop(server);
                let mut wire = Vec::new();
                tokio::io::AsyncReadExt::read_to_end(&mut client, &mut wire)
                    .await
                    .expect("read wire");
                let text = String::from_utf8(wire).expect("utf8");
                assert!(text.starts_with("HTTP/1.0 200"), "1.0 status line: {text}");
                assert!(text.contains("Content-Type:"), "title-case policy applied: {text}");
                assert!(!text.to_ascii_lowercase().contains("transfer-encoding"), "no chunked framing on 1.0: {text}");
                assert!(text.ends_with("hello"), "raw close-delimited body without chunk framing: {text}");
                assert!(head_sent.load(Ordering::Acquire), "head marked sent");
            });
    }

    #[test]
    fn chunk_prefix_is_stack_formatted_lower_hex_with_crlf() {
        let mut out = [0_u8; 20];
        let n = write_chunk_prefix(&mut out, 0);
        assert_eq!(&out[..n], b"0\r\n", "zero chunk terminator");
        let n = write_chunk_prefix(&mut out, 16);
        assert_eq!(&out[..n], b"10\r\n", "lower-case hex size plus crlf");
        let n = write_chunk_prefix(&mut out, 0xabcd);
        assert_eq!(&out[..n], b"abcd\r\n", "multi-digit hex size");
        let n = write_chunk_prefix(&mut out, 1);
        assert_eq!(&out[..n], b"1\r\n", "single digit");
    }

    struct DummyInvoker;
    impl orion_contracts::OperationInvoker for DummyInvoker {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a orion_contracts::CallContext,
            _call: orion_contracts::OperationCall,
        ) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::OperationOutput, orion_contracts::DomainError>> {
            Box::pin(async { Ok(orion_contracts::OperationOutput { status: 200, payload: Vec::new(), metadata: std::collections::BTreeMap::new() }) })
        }
    }

    #[tokio::test]
    async fn streaming_timeout_after_head_counts_slow_drain_close() {
        use super::{handle_streaming_failure, StreamFailureStage};
        use crate::http_metrics::slow_drain_closes;
        use crate::http_targets::ConnectionTargets;
        use std::sync::Arc;
        let (mut client, mut server) = tokio::io::duplex(16);
        let targets = ConnectionTargets {
            mux: Arc::new(orion_mux::mux::ProtocolMux::new()),
            invoker: Arc::new(DummyInvoker),
            factory: Arc::new(crate::pipeline::Pipeline::new),
            admission: None,
            policies: std::sync::Arc::new(crate::route_policies::RoutePolicies::default()),
            cancellation: orion_contracts::CancellationToken::new(),
            hooks: None,
            transport_security: crate::http_version::TransportSecurity::Plain,
            peer_credentials: None,
        };
        let _ = &mut client;
        let error = orion_contracts::DomainError::new(
            orion_contracts::ErrorKind::Timeout,
            "HTTP_WRITE_TIMEOUT",
            "write chunk timeout",
        );
        let before = slow_drain_closes();
        handle_streaming_failure(
            &mut server,
            &error,
            StreamFailureStage::AfterHead(64),
            "req-1",
            None,
            std::time::Instant::now(),
            &targets,
            crate::http_io::ResponseBodyMode::Normal,
            crate::http_io::ResponseVersion::Http11,
        )
        .await;
        assert!(slow_drain_closes() > before, "slow drain close counter advances");
    }
    #[tokio::test]
    async fn streaming_failure_before_head_honors_http10_version() {
        use super::{handle_streaming_failure, StreamFailureStage};
        use crate::http_targets::ConnectionTargets;
        use std::sync::Arc;
        let (mut client, mut server) = tokio::io::duplex(4_096);
        let targets = ConnectionTargets {
            mux: Arc::new(orion_mux::mux::ProtocolMux::new()),
            invoker: Arc::new(DummyInvoker),
            factory: Arc::new(crate::pipeline::Pipeline::new),
            admission: None,
            policies: std::sync::Arc::new(crate::route_policies::RoutePolicies::default()),
            cancellation: orion_contracts::CancellationToken::new(),
            hooks: None,
            transport_security: crate::http_version::TransportSecurity::Plain,
            peer_credentials: None,
        };
        let error = orion_contracts::DomainError::new(orion_contracts::ErrorKind::Unavailable, "STREAM_BOOM", "stream failed early");
        handle_streaming_failure(&mut server, &error, StreamFailureStage::BeforeHead, "req-10", None, std::time::Instant::now(), &targets, crate::http_io::ResponseBodyMode::Normal, crate::http_io::ResponseVersion::Http10).await;
        drop(server);
        let mut wire = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut wire).await.expect("read failure wire");
        let text = String::from_utf8(wire).expect("utf8");
        assert!(text.starts_with("HTTP/1.0 "), "failure head speaks the request version: {text}");
        assert!(!text.contains("chunked"), "HTTP/1.0 failure never chunks: {text}");
        assert!(text.contains("\"status\":503"), "error body present raw (close-delimited): {text}");
    }

    #[tokio::test]
    async fn peer_close_mid_stream_stops_chunk_writes() {
        use orion_contracts::{ResponseChunkSink, StreamedOperationHead};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let (client, mut server) = tokio::io::duplex(1_024);
        let head_sent = Arc::new(AtomicBool::new(false));
        let mut sink = super::ChunkedSocketSink::new(
            &mut server,
            crate::http_version::TransportSecurity::Plain,
            crate::server_config::ServerTimeouts::default(),
            crate::http_io::ConnectionDisposition::Close,
            "req-cancel",
            0,
            Arc::clone(&head_sent),
            crate::http_io::ResponseBodyMode::Normal,
            crate::http_io::ResponseVersion::Http11,
            crate::server_config::HeaderCasePolicy::Title,
            std::time::Instant::now(),
            crate::observability::ResponseTimeHeaderMode::Off,
            Arc::from(Vec::<(String, String)>::new()),
            crate::route_policies::WriterPolicy::default(),
        );
        sink.begin(StreamedOperationHead { status: 200, metadata: std::collections::BTreeMap::new() })
            .await
            .expect("begin");
        sink.write_chunk(b"first").await.expect("first chunk buffered");
        assert!(head_sent.load(Ordering::Acquire), "head emitted with first chunk");
        drop(client);
        let error = sink.write_chunk(b"second").await.expect_err("closed peer stops chunk writes");
        assert!(matches!(error.code(), "HTTP_WRITE_FAILED" | "HTTP_WRITE_TIMEOUT"), "write failure code: {}", error.code());
    }
