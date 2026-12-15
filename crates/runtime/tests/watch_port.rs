//! Watch port: bounded receivers, removal, overflow, and `LiveConfig` pump.

#![allow(missing_docs, reason = "integration test")]

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU32, Ordering},
};

use orion_runtime::{
    LiveConfig, InMemoryWatchSource, WatchEvent, WatchSourcePort, pump_watch_to_live_config,
};

#[test]
fn subscribers_receive_updates_in_publication_order() {
    let source = InMemoryWatchSource::<String>::new();
    let first = source.subscribe("config").expect("subscribe first");
    let second = source.subscribe("config").expect("subscribe second");
    assert_eq!(source.subscriber_count("config").expect("count"), 2);
    assert_eq!(source.publish("config", &String::from("v1")).expect("publish v1"), 2);
    assert_eq!(source.publish("config", &String::from("v2")).expect("publish v2"), 2);
    assert_eq!(source.publish("other", &String::from("x")).expect("other topic"), 0);
    for receiver in [&first, &second] {
        assert_eq!(receiver.try_recv().expect("recv"), Some(WatchEvent::Updated(String::from("v1"))));
        assert_eq!(receiver.try_recv().expect("recv"), Some(WatchEvent::Updated(String::from("v2"))));
        assert_eq!(receiver.try_recv().expect("drained"), None);
    }
    assert_eq!(source.topics().expect("topics"), ["config"]);
}

#[test]
fn removal_is_delivered_and_overflow_drops_oldest() {
    let source = InMemoryWatchSource::<u32>::with_capacity(2);
    let receiver = source.subscribe("feed").expect("subscribe");
    source.publish("feed", &1).expect("publish 1");
    source.publish("feed", &2).expect("publish 2");
    source.publish("feed", &3).expect("publish 3 saturates");
    assert_eq!(receiver.pending_count().expect("pending"), 2);
    assert_eq!(receiver.try_recv().expect("recv"), Some(WatchEvent::Updated(2)));
    assert_eq!(source.remove("feed").expect("remove"), 1);
    assert_eq!(receiver.try_recv().expect("recv"), Some(WatchEvent::Updated(3)));
    assert_eq!(receiver.try_recv().expect("recv"), Some(WatchEvent::Removed));
    assert!(receiver.is_empty().expect("empty"));
}

#[test]
fn pump_applies_updates_to_live_config_in_order() {
    let source = InMemoryWatchSource::<String>::new();
    let receiver = source.subscribe("settings").expect("subscribe");
    let handle = LiveConfig::new(String::from("initial"));
    let hits = Arc::new(AtomicU32::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let hits_writer = Arc::clone(&hits);
    let seen_writer = Arc::clone(&seen);
    handle
        .add_listener(Arc::new(move |value: &String| {
            hits_writer.fetch_add(1, Ordering::SeqCst);
            seen_writer.lock().expect("seen lock").push(value.clone());
        }))
        .expect("listener");
    source.publish("settings", &String::from("a")).expect("publish a");
    source.remove("settings").expect("remove");
    source.publish("settings", &String::from("b")).expect("publish b");
    assert_eq!(pump_watch_to_live_config(&receiver, &handle).expect("pump"), 2);
    assert_eq!(handle.snapshot().expect("snapshot").as_str(), "b");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(
        seen.lock().expect("seen lock").as_slice(),
        [String::from("a"), String::from("b")]
    );
    assert_eq!(pump_watch_to_live_config(&receiver, &handle).expect("pump drained"), 0);
}
