//! Dynamic gRPC health overrides and watcher notification.

use orion_transport_grpc::{GrpcHealthService, ServicingStatus};

#[test]
fn health_watcher_receives_published_transitions() {
    let service = GrpcHealthService::new();
    let watcher = service.watch_status("orders");
    assert_eq!(watcher.current(), ServicingStatus::UnknownService);
    let publisher = service.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(20));
        publisher.set_status("orders", ServicingStatus::Serving);
    });
    assert_eq!(watcher.recv(), ServicingStatus::Serving);
    assert_eq!(service.override_status("orders"), Some(ServicingStatus::Serving));
    service.set_status("orders", ServicingStatus::NotServing);
    assert_eq!(watcher.current(), ServicingStatus::NotServing);
}

#[test]
fn publication_before_recv_is_not_lost() {
    let service = GrpcHealthService::new();
    let watcher = service.watch_status("orders");
    // Publish twice before consuming: recv must return the latest status
    // immediately instead of blocking on a missed wakeup.
    service.set_status("orders", ServicingStatus::Serving);
    service.set_status("orders", ServicingStatus::NotServing);
    assert_eq!(watcher.recv(), ServicingStatus::NotServing);
    assert_eq!(watcher.current(), ServicingStatus::NotServing);
}
