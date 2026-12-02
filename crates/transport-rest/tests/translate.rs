//! External engine error translation at the transport boundary.

#[test]
fn external_engine_errors_translate_with_stable_taxonomy() {
    use http_body::Body;
    use orion_contracts::ErrorTranslator;
    use orion_transport_rest::{RestError, RestErrorTranslator};
    struct TimeoutBody;
    impl Body for TimeoutBody {
        type Data = bytes::Bytes;
        type Error = TimeoutError;
        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(Some(Err(TimeoutError)))
        }
    }
    #[derive(Debug)]
    struct TimeoutError;
    impl std::fmt::Display for TimeoutError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("timeout elapsed")
        }
    }
    let translator = RestErrorTranslator::default();
    assert_eq!(
        translator.translate_code("hyper timeout elapsed").kind(),
        orion_contracts::ErrorKind::Timeout
    );
    assert_eq!(
        translator.translate_code("engine ok").kind(),
        orion_contracts::ErrorKind::Internal
    );
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt")
        .block_on(async {
            let err = orion_transport_rest::collect_limited(TimeoutBody, 16)
                .await
                .expect_err("timeout body");
            assert!(matches!(err, RestError::Domain(_)));
        });
}

