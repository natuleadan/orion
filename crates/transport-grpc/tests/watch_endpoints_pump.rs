//! Watch port feeding the dynamic endpoint watcher.

#![allow(missing_docs, reason = "integration test")]

use orion_runtime::{InMemoryWatchSource, WatchSourcePort};
use orion_transport_grpc::discovery_watch::DynamicEndpointWatcher;
use orion_transport_grpc::{EndpointResolver, GrpcStatus};

#[test]
fn watch_updates_replace_endpoints_and_removal_clears_them() {
    let source = InMemoryWatchSource::<Vec<String>>::new();
    let receiver = source.subscribe("orders").expect("subscribe");
    let watcher = DynamicEndpointWatcher::new(vec![String::from("127.0.0.1:5001")]);
    assert_eq!(watcher.pump_watch_to_endpoints(&receiver).expect("pump empty"), 0);
    source
        .publish("orders", &vec![String::from("10.0.0.1:5001"), String::from("10.0.0.2:5001")])
        .expect("publish endpoints");
    assert_eq!(watcher.pump_watch_to_endpoints(&receiver).expect("pump update"), 1);
    assert_eq!(
        watcher.resolve("orders").expect("resolve updated"),
        [String::from("10.0.0.1:5001"), String::from("10.0.0.2:5001")]
    );
    source.remove("orders").expect("remove");
    assert_eq!(watcher.pump_watch_to_endpoints(&receiver).expect("pump removal"), 1);
    assert_eq!(watcher.resolve("orders"), Err(GrpcStatus::Unavailable));
}
