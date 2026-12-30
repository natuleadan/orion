use super::{
    DedupeLink, LinkChain, OutboundCall, OutboundCallKind, RetryLink, RetryLinkConfig, SplitLink,
};
use crate::client::OutboundResponse;
use crate::request_descriptor::OutboundVerb;
use orion_contracts::{CancellationToken, DomainError, ErrorKind};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn sample_call(kind: OutboundCallKind, auth: Option<&str>) -> OutboundCall {
    let mut headers = BTreeMap::new();
    if let Some(a) = auth {
        headers.insert(String::from("Authorization"), String::from(a));
    }
    OutboundCall {
        verb: OutboundVerb::Get,
        target: String::from("https://api.example.test/v1/items"),
        headers,
        body: Vec::new(),
        kind,
        last_event_id: None,
        cancellation: CancellationToken::new(),
    }
}

#[test]
fn retry_preserves_last_event_id_and_stops_on_non_retryable_or_mutation() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let attempts = Arc::new(AtomicUsize::new(0));
        let a_c = Arc::clone(&attempts);
        let chain = LinkChain::new(
            vec![Arc::new(RetryLink::new(RetryLinkConfig {
                max_attempts: 3,
                base_delay_ms: 1,
                max_delay_ms: 5,
                retry_mutations: false,
            }))],
            Arc::new(move |call: OutboundCall| {
                let c = Arc::clone(&a_c);
                Box::pin(async move {
                    let n = c.fetch_add(1, Ordering::Relaxed) + 1;
                    assert_eq!(call.headers.get("last-event-id").map(String::as_str), Some("ev-9"));
                    if n == 1 {
                        return Err(DomainError::new(ErrorKind::Unavailable, "DOWN", "down"));
                    }
                    Ok(OutboundResponse { status: 200, headers: Vec::new(), body: b"ok".to_vec() })
                })
            }),
        );
        let mut call = sample_call(OutboundCallKind::Stream, None);
        call.last_event_id = Some(String::from("ev-9"));
        let resp = chain.execute(call).await.expect("recovered");
        assert_eq!(resp.status, 200);
        assert_eq!(attempts.load(Ordering::Relaxed), 2);

        let mut_attempts = Arc::new(AtomicUsize::new(0));
        let ma_c = Arc::clone(&mut_attempts);
        let mut_chain = LinkChain::new(
            vec![Arc::new(RetryLink::new(RetryLinkConfig::default()))],
            Arc::new(move |_call| {
                let c = Arc::clone(&ma_c);
                Box::pin(async move {
                    c.fetch_add(1, Ordering::Relaxed);
                    Err(DomainError::new(ErrorKind::Unavailable, "DOWN", "down"))
                })
            }),
        );
        assert!(mut_chain.execute(sample_call(OutboundCallKind::Mutation, None)).await.is_err());
        assert_eq!(mut_attempts.load(Ordering::Relaxed), 1, "mutations not retried by default");
    });
}

#[test]
fn dedupe_coalesces_same_principal_and_isolates_auth_headers_with_split() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let split = Arc::new(SplitLink::new(
            |c: &OutboundCall| matches!(c.kind, OutboundCallKind::Query),
            Arc::new(DedupeLink::new(64)),
            Arc::new(RetryLink::new(RetryLinkConfig {
                max_attempts: 1,
                ..RetryLinkConfig::default()
            })),
        ));
        let chain = Arc::new(LinkChain::new(
            vec![split],
            Arc::new(move |_call| {
                let h = Arc::clone(&hits_c);
                Box::pin(async move {
                    let id = h.fetch_add(1, Ordering::Relaxed) + 1;
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    Ok(OutboundResponse {
                        status: 200,
                        headers: Vec::new(),
                        body: format!("r{id}").into_bytes(),
                    })
                })
            }),
        ));
        let c1 = Arc::clone(&chain);
        let c2 = Arc::clone(&chain);
        let c3 = Arc::clone(&chain);
        let (r1, r2, r3) = tokio::join!(
            c1.execute(sample_call(OutboundCallKind::Query, Some("Bearer alice"))),
            c2.execute(sample_call(OutboundCallKind::Query, Some("Bearer alice"))),
            c3.execute(sample_call(OutboundCallKind::Query, Some("Bearer bob"))),
        );
        assert_eq!(r1.expect("r1").body, r2.expect("r2").body, "same principal deduped");
        assert_eq!(hits.load(Ordering::Relaxed), 2, "distinct principals never share response");
        assert!(r3.is_ok());
    });
}
