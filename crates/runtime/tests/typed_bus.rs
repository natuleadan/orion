//! Typed bus layer over the pub/sub port.

use std::sync::{Arc, Mutex};

use orion_contracts::{CancellationToken, DomainError, PubSubPort};
use orion_runtime::{
    BytesCodec, TopicBus, EventCodec, InMemoryCacheStore, InMemoryPubSub, TypedConsumer,
    TypedKv, TypedProducer, TypedPushWorker, TypedRequestReply,
};

fn run<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

struct StringCodec;

impl EventCodec<String> for StringCodec {
    fn encode(&self, value: &String) -> Result<Vec<u8>, DomainError> {
        Ok(value.clone().into_bytes())
    }

    fn decode(&self, bytes: &[u8]) -> Result<String, DomainError> {
        String::from_utf8(bytes.to_vec()).map_err(|_err| {
            DomainError::new(
                orion_contracts::ErrorKind::InvalidInput,
                "DECODE_UTF8",
                "payload is not utf8",
            )
        })
    }
}

fn string_producer(
    port: Arc<InMemoryPubSub>,
    topic: &str,
) -> TypedProducer<String> {
    TypedProducer::<String>::new(port, topic, Arc::new(StringCodec))
}

fn string_consumer(
    port: Arc<InMemoryPubSub>,
    topic: &str,
) -> TypedConsumer<String> {
    TypedConsumer::<String>::new(port, topic, Arc::new(StringCodec))
}

#[test]
fn typed_roundtrip_ack_dedup_and_nack_redelivery() {
    run(async {
        let port = Arc::new(InMemoryPubSub::new());
        let producer = string_producer(Arc::clone(&port), "orders");
        let consumer = string_consumer(Arc::clone(&port), "orders");
        producer.publish(&String::from("one")).await.expect("publish one");
        producer.publish(&String::from("two")).await.expect("publish two");

        let batch = consumer.pull(2, 0).await.expect("pull");
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].value, "one");
        assert_eq!(batch[1].value, "two");

        consumer.ack(&batch[0]).await.expect("ack one");
        consumer.nack(&batch[1]).await.expect("nack two");

        let again = consumer.pull(2, 0).await.expect("pull again");
        assert_eq!(again.len(), 1, "acked never redelivers; nacked does");
        assert_eq!(again[0].value, "two");
        assert_eq!(again[0].id, batch[1].id, "same message id on redelivery");

        consumer.ack(&again[0]).await.expect("ack two");
        // Idempotent ack: acking again changes nothing and emits no error.
        consumer.ack(&again[0]).await.expect("ack again is idempotent");
        assert_eq!(consumer.pull(2, 0).await.expect("pull empty").len(), 0);
        assert_eq!(port.inflight_len(), 0);
    });
}

#[test]
fn unacked_message_redelivers_after_visibility_timeout() {
    run(async {
        let port = Arc::new(InMemoryPubSub::new().with_visibility_ms(20));
        let producer = string_producer(Arc::clone(&port), "jobs");
        let consumer = string_consumer(Arc::clone(&port), "jobs");
        producer.publish(&String::from("slow")).await.expect("publish");

        let first = consumer.pull(1, 0).await.expect("first pull");
        assert_eq!(first.len(), 1);
        assert!(consumer.pull(1, 0).await.expect("second pull").is_empty(), "in flight");
        tokio::time::sleep(std::time::Duration::from_millis(35)).await;
        let redelivered = consumer.pull(1, 0).await.expect("redelivery pull");
        assert_eq!(redelivered.len(), 1, "visibility expiry makes it available again");
        assert_eq!(redelivered[0].id, first[0].id);
    });
}

#[test]
fn poison_messages_drop_counted_instead_of_looping() {
    run(async {
        let port = Arc::new(InMemoryPubSub::new());
        let producer = string_producer(Arc::clone(&port), "orders");
        let consumer = string_consumer(Arc::clone(&port), "orders");
        port.publish("orders", b"\xff\xfe invalid").await.expect("raw publish");
        producer.publish(&String::from("good")).await.expect("publish good");

        let batch = consumer.pull(4, 0).await.expect("pull");
        assert_eq!(batch.len(), 1, "only the valid message decodes");
        assert_eq!(batch[0].value, "good");
        assert_eq!(consumer.poisoned_count(), 1);
        assert!(consumer.pull(4, 0).await.expect("pull").len() <= 1, "no poison loop");
    });
}

#[test]
fn producer_validator_and_dlq_on_broker_failure() {
    run(async {
        let port = Arc::new(InMemoryPubSub::new());
        let guarded = string_producer(Arc::clone(&port), "orders").with_validator(Arc::new(
            |bytes: &[u8]| {
                if bytes.starts_with(b"bad") {
                    Err(DomainError::new(
                        orion_contracts::ErrorKind::InvalidInput,
                        "SCHEMA_REJECT",
                        "payload rejected",
                    ))
                } else {
                    Ok(())
                }
            },
        ));
        let rejected = guarded.publish(&String::from("bad thing")).await.expect_err("validator");
        assert_eq!(rejected.code(), "SCHEMA_REJECT");
        assert_eq!(port.pending_len("orders"), 0, "rejected payload never published");

        // Broker down: typed error propagates and the DLQ records it.
        port.deny_publishes();
        let bus = Arc::new(Mutex::new(TopicBus::new(8)));
        let producer = string_producer(Arc::clone(&port), "orders").with_dlq(Arc::clone(&bus));
        let down = producer.publish(&String::from("payload-1")).await.expect_err("broker down");
        assert_eq!(down.code(), "PUBSUB_DOWN");
        let bus = bus.lock().expect("bus");
        assert_eq!(bus.dlq().len(), 1, "failure recorded in DLQ");
        assert_eq!(bus.dlq()[0].0, "orders");
        assert_eq!(bus.dlq()[0].1, b"payload-1");
    });
}

#[test]
fn push_worker_acks_success_and_nacks_failures() {
    run(async {
        let port = Arc::new(InMemoryPubSub::new());
        let producer = string_producer(Arc::clone(&port), "work");
        producer.publish(&String::from("ok-1")).await.expect("publish");
        producer.publish(&String::from("flaky")).await.expect("publish");
        producer.publish(&String::from("ok-2")).await.expect("publish");

        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let attempts: Arc<Mutex<Vec<String>>> = Arc::clone(&seen);
        let worker = TypedPushWorker::new(string_consumer(Arc::clone(&port), "work"), 3);
        let token = CancellationToken::new();
        let handled = worker
            .run_polls(&token, 1, &move |message: &orion_runtime::TypedMessage<String>| {
                attempts.lock().expect("seen").push(message.value.clone());
                if message.value == "flaky" {
                    Err(DomainError::new(
                        orion_contracts::ErrorKind::Internal,
                        "HANDLER_FAIL",
                        "handler failed",
                    ))
                } else {
                    Ok(())
                }
            })
            .await
            .expect("run polls");
        assert_eq!(handled, 3);
        assert_eq!(port.pending_len("work"), 1, "only the nacked message remains");

        // Second pass with an accepting handler drains the redelivery.
        let worker = TypedPushWorker::new(string_consumer(Arc::clone(&port), "work"), 3);
        let handled = worker
            .run_polls(&token, 2, &|_: &orion_runtime::TypedMessage<String>| Ok(()))
            .await
            .expect("second pass");
        assert_eq!(handled, 1);
        assert_eq!(port.pending_len("work"), 0);
    });
}

#[test]
fn request_reply_correlates_and_times_out() {
    // Manual interleaving scheduler: the reference port's futures
    // are immediately ready, and the request loop yields Pending
    // between polls, so polling request and serve_once futures
    // alternately drives the exchange deterministically.
    use std::task::{Context, Poll, Waker};

    let port = Arc::new(InMemoryPubSub::new());
    let port_dyn: Arc<dyn PubSubPort> = Arc::<InMemoryPubSub>::clone(&port);
    let pair = TypedRequestReply::<String, String>::new(
        Arc::clone(&port_dyn),
        "rpc",
        Arc::new(StringCodec),
        Arc::new(StringCodec),
    );
    let server = TypedRequestReply::<String, String>::new(
        Arc::clone(&port_dyn),
        "rpc",
        Arc::new(StringCodec),
        Arc::new(StringCodec),
    );
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);

    // No server serving: bounded timeout, typed.
    let ping = String::from("ping");
    let mut impatient = core::pin::pin!(pair.request(&ping, 40));
    let timed_out = loop {
        match impatient.as_mut().poll(&mut cx) {
            Poll::Ready(result) => break result.expect_err("timeout"),
            Poll::Pending => {}
        }
    };
    assert_eq!(timed_out.code(), "PUBSUB_REPLY_TIMEOUT");

    // The timed-out first request is still queued ahead of the live
    // one; serve_once drains it first (at-least-once), and reply
    // topics keep correlations from crossing.
    let mut live = core::pin::pin!(pair.request(&ping, 2_000));
    let reply = loop {
        match live.as_mut().poll(&mut cx) {
            Poll::Ready(result) => break result.expect("reply"),
            Poll::Pending => {
                let mut serve = core::pin::pin!(
                    server.serve_once(&|request: &String| Ok(format!("echo:{request}"))),
                );
                match serve.as_mut().poll(&mut cx) {
                    Poll::Ready(_) => {}
                    Poll::Pending => panic!("serve_once must complete in one poll"),
                }
            }
        }
    };
    assert_eq!(reply, "echo:ping");

    // Second exchange on the same pair: fresh correlation, own reply.
    let second = String::from("second");
    let mut live2 = core::pin::pin!(pair.request(&second, 2_000));
    let reply2 = loop {
        match live2.as_mut().poll(&mut cx) {
            Poll::Ready(result) => break result.expect("reply 2"),
            Poll::Pending => {
                let mut serve = core::pin::pin!(
                    server.serve_once(&|request: &String| Ok(format!("re:{request}"))),
                );
                match serve.as_mut().poll(&mut cx) {
                    Poll::Ready(_) => {}
                    Poll::Pending => panic!("serve_once must complete in one poll"),
                }
            }
        }
    };
    assert_eq!(reply2, "re:second");
}

#[test]
fn typed_kv_roundtrips_and_clears_its_prefix() {
    run(async {
        let store: Arc<dyn orion_contracts::CacheStore> = Arc::new(InMemoryCacheStore::new());
        let kv = TypedKv::<String>::new(store, "profiles", Arc::new(StringCodec));
        assert_eq!(kv.get("alice").await.expect("miss"), None);
        kv.set("alice", &String::from("admin"), 60_000).await.expect("set");
        kv.set("bob", &String::from("user"), 60_000).await.expect("set");
        assert_eq!(kv.get("alice").await.expect("hit"), Some(String::from("admin")));
        assert_eq!(kv.clear_prefix().await.expect("clear"), 2);
        assert_eq!(kv.get("bob").await.expect("miss"), None);
    });
}

#[test]
fn bytes_codec_is_identity_for_envelopes() {
    let codec = BytesCodec;
    let value = vec![0_u8, 159, 255];
    assert_eq!(codec.encode(&value).expect("encode"), value);
    assert_eq!(codec.decode(&value).expect("decode"), value);
}

#[test]
fn request_reply_concurrent_spawned_server_loop() {
    // Real concurrency shape: a spawned serve loop racing the
    // client future on a current-thread runtime (the yield in
    // `request` must let the server task run).
    run(async {
        let port = Arc::new(InMemoryPubSub::new());
        let client = TypedRequestReply::<String, String>::new(
            Arc::<InMemoryPubSub>::clone(&port),
            "rpc2",
            Arc::new(StringCodec),
            Arc::new(StringCodec),
        );
        let server = TypedRequestReply::<String, String>::new(
            Arc::<InMemoryPubSub>::clone(&port),
            "rpc2",
            Arc::new(StringCodec),
            Arc::new(StringCodec),
        );
        let server_task = tokio::spawn(async move {
            for _ in 0..200 {
                let did_serve = server
                    .serve_once(&|request: &String| Ok(format!("pong:{request}")))
                    .await
                    .expect("serve once");
                if did_serve {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            panic!("server never saw the request");
        });

        let reply = client.request(&String::from("ping"), 5_000).await.expect("concurrent reply");
        assert_eq!(reply, "pong:ping");
        server_task.await.expect("server task completes");
    });
}
