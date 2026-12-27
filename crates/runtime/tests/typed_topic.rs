//! Typed fan-out topic bus behavior: bounds, policies, DLQ, and dropped subscribers.

use orion_runtime::events::SlowConsumerPolicy;
use orion_runtime::typed_topic::TypedTopicBus;

#[test]
fn fan_out_bounds_queue_and_replaces_when_drop_oldest() {
    let bus = TypedTopicBus::new(1, SlowConsumerPolicy::DropOldest);
    let first = bus.subscribe();
    let second = bus.subscribe();
    assert_eq!(bus.publish(7_u32), 2);
    assert_eq!(bus.publish(8_u32), 2);
    assert_eq!(first.drain(), vec![8]);
    assert_eq!(second.drain(), vec![8]);
    assert!(first.is_empty());
}

#[test]
fn drop_newest_keeps_first_and_does_not_block_emitter() {
    let bus = TypedTopicBus::new(1, SlowConsumerPolicy::DropNewest);
    let sub = bus.subscribe();
    assert_eq!(bus.publish(String::from("a")), 1);
    assert_eq!(bus.publish(String::from("b")), 0);
    assert_eq!(sub.len(), 1);
    assert_eq!(sub.drain(), vec![String::from("a")]);
}

#[test]
fn block_policy_dead_letters_bounded_without_blocking() {
    let bus = TypedTopicBus::new(1, SlowConsumerPolicy::Block);
    let _slow = bus.subscribe();
    assert_eq!(bus.publish(String::from("a")), 1);
    assert_eq!(bus.publish(String::from("b")), 0);
    assert_eq!(bus.drain_dlq(), vec![String::from("b")]);
    for index in 0..300 {
        let _ = bus.publish(format!("overflow-{index}"));
    }
    let dlq = bus.drain_dlq();
    assert!(dlq.len() <= 256, "DLQ is bounded");
    assert!(bus.drain_dlq().is_empty(), "DLQ drains once");
}

#[test]
fn dropped_subscriber_is_detached_from_fan_out() {
    let bus = TypedTopicBus::new(4, SlowConsumerPolicy::DropNewest);
    let live = bus.subscribe();
    let gone = bus.subscribe();
    assert_eq!(bus.publish(1_u8), 2);
    drop(gone);
    assert_eq!(bus.publish(2_u8), 1, "dropped subscriber no longer receives");
    assert_eq!(live.drain(), vec![1, 2]);
}
