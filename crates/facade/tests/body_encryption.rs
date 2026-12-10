//! Whole-body response encryption: sealing, staleness guards, filter decorator.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, EntropySource, OperationCall,
    OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_crypto::{AeadCipher, BODY_ENCRYPTION_RESPONSE_AAD, SecretBytes};
use orion_facade::{
    BodyEncryption, InvocationInterceptor, ErrorRecoverer, SealingErrorRecoverer,
};

struct CounterEntropy(u8);

impl EntropySource for CounterEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0 = self.0.wrapping_add(1);
        dest.fill(self.0);
    }
}

fn cipher() -> Arc<AeadCipher> {
    Arc::new(AeadCipher::new(1, SecretBytes::new([7_u8; 32])))
}

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([2; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

fn call() -> OperationCall {
    OperationCall {
        operation: String::from("orders.create"),
        payload: Vec::new(),
        metadata: BTreeMap::new(),
    }
}

fn run<F>(f: F)
where
    F: std::future::Future<Output = ()>,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(f);
}

#[test]
fn opted_in_responses_are_sealed_and_recoverable() {
    run(async {
        let cipher = cipher();
        let interceptor = BodyEncryption::new(
            Arc::clone(&cipher),
            Box::new(CounterEntropy(0)),
        );
        let ctx = context();
        let call = call();
        let headers =
            BTreeMap::from([(String::from("x-body-encryption"), String::from("aead-v1"))]);
        let mut outcome = Ok(OperationOutput {
            status: 200,
            payload: b"secret-payload".to_vec(),
            metadata: BTreeMap::new(),
        });
        interceptor.after(&ctx, &call, &headers, &mut outcome).await.expect("seals");
        let sealed = outcome.expect("sealed output");
        assert_ne!(sealed.payload, b"secret-payload", "plaintext never on the wire");
        assert_eq!(
            sealed.metadata.get("x-body-encryption").map(String::as_str),
            Some("aead-v1")
        );
        let recovered = cipher
            .open(BODY_ENCRYPTION_RESPONSE_AAD, &sealed.payload)
            .expect("opens with the shared AAD");
        assert_eq!(recovered, b"secret-payload");
    });
}

#[test]
fn without_opt_in_header_payload_passes_through() {
    run(async {
        let interceptor =
            BodyEncryption::new(cipher(), Box::new(CounterEntropy(0)));
        let ctx = context();
        let call = call();
        let mut outcome = Ok(OperationOutput {
            status: 200,
            payload: b"plain".to_vec(),
            metadata: BTreeMap::new(),
        });
        interceptor
            .after(&ctx, &call, &BTreeMap::new(), &mut outcome)
            .await
            .expect("pass-through");
        let out = outcome.expect("unchanged");
        assert_eq!(out.payload, b"plain");
        assert!(!out.metadata.contains_key("x-body-encryption"));
    });
}

#[test]
fn oversized_payload_fails_closed() {
    run(async {
        let interceptor =
            BodyEncryption::new(cipher(), Box::new(CounterEntropy(0)))
                .with_max_body_bytes(4);
        let ctx = context();
        let call = call();
        let headers =
            BTreeMap::from([(String::from("x-body-encryption"), String::from("aead-v1"))]);
        let mut outcome = Ok(OperationOutput {
            status: 200,
            payload: b"12345".to_vec(),
            metadata: BTreeMap::new(),
        });
        let err = interceptor
            .after(&ctx, &call, &headers, &mut outcome)
            .await
            .expect_err("oversized must fail closed");
        assert_eq!(err.code(), "BODY_ENCRYPTION_TOO_LARGE");
    });
}

#[test]
fn successive_seals_use_fresh_nonces() {
    run(async {
        let interceptor =
            BodyEncryption::new(cipher(), Box::new(CounterEntropy(0)));
        let ctx = context();
        let call = call();
        let headers =
            BTreeMap::from([(String::from("x-body-encryption"), String::from("aead-v1"))]);
        let mut first = Ok(OperationOutput {
            status: 200,
            payload: b"same".to_vec(),
            metadata: BTreeMap::new(),
        });
        interceptor.after(&ctx, &call, &headers, &mut first).await.expect("first seal");
        let mut second = Ok(OperationOutput {
            status: 200,
            payload: b"same".to_vec(),
            metadata: BTreeMap::new(),
        });
        interceptor.after(&ctx, &call, &headers, &mut second).await.expect("second seal");
        assert_ne!(
            first.expect("first").payload,
            second.expect("second").payload,
            "per-message randomness produces distinct envelopes"
        );
    });
}

#[test]
fn stale_length_and_validator_metadata_is_stripped_on_seal() {
    run(async {
        let interceptor =
            BodyEncryption::new(cipher(), Box::new(CounterEntropy(0)));
        let ctx = context();
        let call = call();
        let headers =
            BTreeMap::from([(String::from("x-body-encryption"), String::from("aead-v1"))]);
        let mut outcome = Ok(OperationOutput {
            status: 200,
            payload: b"data".to_vec(),
            metadata: BTreeMap::from([
                (String::from("Content-Length"), String::from("4")),
                (String::from("ETag"), String::from("\"v1\"")),
                (String::from("content-encoding"), String::from("gzip")),
                (String::from("x-keep"), String::from("yes")),
            ]),
        });
        interceptor.after(&ctx, &call, &headers, &mut outcome).await.expect("seals");
        let sealed = outcome.expect("sealed");
        assert!(
            !sealed.metadata.keys().any(|k| k.eq_ignore_ascii_case("content-length")),
            "stale content-length removed: {:?}",
            sealed.metadata
        );
        assert!(!sealed.metadata.keys().any(|k| k.eq_ignore_ascii_case("etag")));
        assert!(
            !sealed.metadata.keys().any(|k| k.eq_ignore_ascii_case("content-encoding"))
        );
        assert_eq!(sealed.metadata.get("x-keep").map(String::as_str), Some("yes"));
    });
}

#[test]
fn error_outcomes_pass_through_untouched() {
    run(async {
        let interceptor =
            BodyEncryption::new(cipher(), Box::new(CounterEntropy(0)));
        let ctx = context();
        let call = call();
        let headers =
            BTreeMap::from([(String::from("x-body-encryption"), String::from("aead-v1"))]);
        let mut outcome = Err(orion_contracts::DomainError::new(
            orion_contracts::ErrorKind::NotFound,
            "MISSING",
            "gone",
        ));
        interceptor.after(&ctx, &call, &headers, &mut outcome).await.expect("passes through");
        assert_eq!(outcome.expect_err("still error").code(), "MISSING");
    });
}

#[test]
fn opt_in_case_variants_and_duplicate_keys_seal() {
    run(async {
        let interceptor =
            BodyEncryption::new(cipher(), Box::new(CounterEntropy(0)));
        let ctx = context();
        let call = call();
        // Case-variant duplicate keys: any() must find the opt-in.
        let mut headers = BTreeMap::from([
            (String::from("X-Body-Encryption"), String::from("none")),
            (String::from("x-body-encryption"), String::from(" AEAD-V1 ")),
        ]);
        let mut outcome = Ok(OperationOutput {
            status: 200,
            payload: b"plain".to_vec(),
            metadata: BTreeMap::new(),
        });
        interceptor.after(&ctx, &call, &headers, &mut outcome).await.expect("seals");
        assert_ne!(outcome.expect("sealed").payload, b"plain");
        headers.clear();
    });
}

struct RecoverOk;

impl ErrorRecoverer for RecoverOk {
    fn try_recover<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _error: &'a orion_contracts::DomainError,
    ) -> orion_contracts::BoxFuture<'a, Option<OperationOutput>> {
        Box::pin(async {
            Some(OperationOutput {
                status: 200,
                payload: b"recovered-plain".to_vec(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

#[test]
fn sealing_filter_seals_recoveries_and_drops_unsealable_ones() {
    run(async {
        let cipher = cipher();
        let sealer =
            BodyEncryption::new(Arc::clone(&cipher), Box::new(CounterEntropy(0)));
        let decorator = SealingErrorRecoverer::new(RecoverOk, sealer);
        let ctx = context();
        let error = orion_contracts::DomainError::new(
            orion_contracts::ErrorKind::Internal,
            "BOOM",
            "boom",
        );
        let opted =
            BTreeMap::from([(String::from("x-body-encryption"), String::from("aead-v1"))]);
        let recovered = decorator
            .try_recover_with_headers(&ctx, &opted, &error)
            .await
            .expect("recovery kept");
        assert_ne!(recovered.payload, b"recovered-plain", "recovery is sealed");
        assert_eq!(
            cipher
                .open(BODY_ENCRYPTION_RESPONSE_AAD, &recovered.payload)
                .expect("opens"),
            b"recovered-plain"
        );

        let plain = decorator
            .try_recover_with_headers(&ctx, &BTreeMap::new(), &error)
            .await
            .expect("recovery kept");
        assert_eq!(plain.payload, b"recovered-plain", "no opt-in: recovery untouched");

        let tiny_sealer =
            BodyEncryption::new(Arc::clone(&cipher), Box::new(CounterEntropy(0)))
                .with_max_body_bytes(4);
        let tiny = SealingErrorRecoverer::new(RecoverOk, tiny_sealer);
        let dropped = tiny.try_recover_with_headers(&ctx, &opted, &error).await;
        assert!(dropped.is_none(), "oversized recovery is dropped, never shipped plain");
    });
}

#[test]
fn poisoned_entropy_lock_fails_closed() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll, Waker};

    struct PanicOnceEntropy(Arc<AtomicBool>);

    impl EntropySource for PanicOnceEntropy {
        fn fill_bytes(&mut self, _dest: &mut [u8]) {
            assert!(
                !self.0.swap(false, Ordering::Relaxed),
                "explode mid-fill"
            );
        }
    }

    run(async {
        let armed = Arc::new(AtomicBool::new(true));
        let interceptor = BodyEncryption::new(
            cipher(),
            Box::new(PanicOnceEntropy(Arc::clone(&armed))),
        );
        let ctx = context();
        let call = call();
        let headers =
            BTreeMap::from([(String::from("x-body-encryption"), String::from("aead-v1"))]);
        let attempted = || {
            let mut outcome = Ok(OperationOutput {
                status: 200,
                payload: b"data".to_vec(),
                metadata: BTreeMap::new(),
            });
            let mut future =
                Box::pin(interceptor.after(&ctx, &call, &headers, &mut outcome));
            let waker = Waker::noop();
            let mut context = Context::from_waker(waker);
            match future.as_mut().poll(&mut context) {
                Poll::Ready(_) | Poll::Pending => {}
            }
            drop(future);
            outcome
        };
        let blew_up = catch_unwind(AssertUnwindSafe(attempted));
        assert!(blew_up.is_err(), "mid-fill panic poisons the entropy lock");

        let mut outcome = Ok(OperationOutput {
            status: 200,
            payload: b"data".to_vec(),
            metadata: BTreeMap::new(),
        });
        let err = interceptor
            .after(&ctx, &call, &headers, &mut outcome)
            .await
            .expect_err("poisoned entropy must fail closed");
        assert_eq!(err.code(), "BODY_ENCRYPT_FAILED");
    });
}
