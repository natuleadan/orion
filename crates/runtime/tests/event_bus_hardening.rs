//! Permanent hardening tests for topic `TopicBus` atomicity, handles, DLQ and retention.

use orion_runtime::{TopicBus, RuntimeError, SlowConsumerPolicy, SubscriptionId};

#[test]
fn block_policy_rejects_atomically_without_partial_delivery_or_retention() {
    let mut bus = TopicBus::new(16).with_max_retained(8);
    let _drop_id = bus.subscribe_with_handle("dropper", "orders", 4, SlowConsumerPolicy::DropOldest);
    let _block_id = bus.subscribe_with_handle("blocker", "orders", 1, SlowConsumerPolicy::Block);

    bus.publish("orders", b"first").expect("first publish fits");
    assert_eq!(bus.retained_events().len(), 1);

    let err = bus.publish("orders", b"second").expect_err("full Block subscriber rejects");
    assert_eq!(err, RuntimeError::QueueFull);

    assert_eq!(
        bus.retained_events().len(),
        1,
        "blocked publish must not append to retained history"
    );
    let drop_msgs = bus.poll_subscriber("dropper");
    assert_eq!(drop_msgs.len(), 1, "DropOldest sibling must not observe partial delivery");
    assert_eq!(drop_msgs[0].payload, b"first");

    let block_msgs = bus.poll_subscriber("blocker");
    assert_eq!(block_msgs.len(), 1);
    bus.publish("orders", b"second-after-drain")
        .expect("publish succeeds once blocker drains");
    assert_eq!(bus.poll_subscriber("blocker")[0].payload, b"second-after-drain");
}

#[test]
fn subscription_handle_unsubscribes_and_dlq_drains_and_retention_filters() {
    let mut bus = TopicBus::new(4).with_max_retained(3);
    let sub_a: SubscriptionId = bus.subscribe_with_handle("a", "orders", 8, SlowConsumerPolicy::DropOldest);
    let _sub_panic = bus.subscribe_handler_with_handle("panicker", "orders", |_event| {
        panic!("boom");
    });
    assert_ne!(sub_a.as_u64(), 0);
    assert_eq!(bus.subscriber_count(), 2);

    bus.publish("orders", b"o1").expect("publish o1");
    bus.publish("payments", b"p1").expect("publish p1");
    assert_eq!(bus.poll_subscriber("a").len(), 1);
    assert_eq!(bus.dlq().len(), 1);

    let drained = bus.drain_failed();
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].0, "orders");
    assert_eq!(drained[0].1, b"o1");
    assert!(bus.dlq().is_empty(), "drain_failed must empty DLQ");

    assert!(bus.unsubscribe(sub_a), "unsubscribe existing handle returns true");
    assert!(!bus.unsubscribe(sub_a), "second unsubscribe is idempotent false");
    assert_eq!(bus.subscriber_count(), 1);

    bus.publish("orders", b"o2").expect("publish o2");
    assert!(bus.poll_subscriber("a").is_empty(), "unsubscribed handle receives no new events");

    bus.publish("payments", b"p2").expect("publish p2");
    let orders = bus.retained_for_topic("orders");
    assert_eq!(orders.len(), 1);
    assert_eq!(orders[0].payload, b"o2");
    assert_eq!(bus.retained_events().len(), 3, "with_max_retained bounds retained history");
}
