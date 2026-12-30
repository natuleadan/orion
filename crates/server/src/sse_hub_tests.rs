use super::{HeartbeatPolicy, SlowSubscriberPolicy, SseHub, SseHubConfig};

#[test]
fn heartbeat_policy_mapping_and_normalization() {
    assert_eq!(SseHubConfig::default().heartbeat, HeartbeatPolicy::Enabled(23_000));
    assert_eq!(SseHubConfig::default().keepalive_ms, 23_000);
    let disabled = SseHubConfig::default().with_keepalive_ms(0);
    assert_eq!(disabled.heartbeat, HeartbeatPolicy::Disabled, "zero interval disables instead of busy-looping");
    let zero = SseHubConfig::default().with_heartbeat_policy(HeartbeatPolicy::Enabled(0));
    assert_eq!(zero.heartbeat, HeartbeatPolicy::Disabled);
    assert_eq!(zero.keepalive_ms, 0);
    let short = SseHubConfig::default().with_heartbeat_policy(HeartbeatPolicy::Enabled(10));
    assert_eq!(short.keepalive_ms, 10);
    let legacy = SseHubConfig::default().with_keepalive_ms(250);
    assert_eq!(legacy.heartbeat, HeartbeatPolicy::Enabled(250));
}

#[test]
fn subscription_carries_heartbeat_retry_and_max_duration_contract() {
    let cfg = SseHubConfig::default()
        .with_heartbeat_policy(HeartbeatPolicy::Enabled(5_000))
        .with_retry_ms(1_500)
        .with_max_stream_duration_ms(60_000);
    assert!(cfg.validate_against_stale_timeout(15_000).is_ok());
    assert!(cfg.validate_against_stale_timeout(5_000).is_err());
    assert!(SseHubConfig::default().with_heartbeat_policy(HeartbeatPolicy::Disabled).validate_against_stale_timeout(30_000).is_err());
    assert_eq!(SseHubConfig::default().with_max_stream_duration_ms(0).max_stream_duration_ms, None);

    let hub = SseHub::new(cfg);
    hub.register_channel("/events/orders", "tenant-a");
    let subscription = hub.subscribe("/events/orders", None).expect("subscribe");
    assert_eq!(subscription.heartbeat, HeartbeatPolicy::Enabled(5_000));
    assert_eq!(subscription.retry_ms, Some(1_500));
    assert_eq!(subscription.max_stream_duration_ms, Some(60_000));
    assert!(!subscription.stream_cancel.is_cancelled());
}

#[test]
fn slow_subscriber_byte_budget_enforces_drop_newest_and_disconnect() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let drop_hub = SseHub::new(
            SseHubConfig::default()
                .with_max_pending_bytes(40)
                .with_slow_subscriber_policy(SlowSubscriberPolicy::DropNewest),
        );
        drop_hub.register_channel("/events", "t1");
        let mut sub = drop_hub.subscribe("/events", None).expect("sub");
        drop_hub.publish("/events", orion_transport_rest::sse::SseEvent::data("first")).expect("pub1");
        drop_hub.publish("/events", orion_transport_rest::sse::SseEvent::data("second-oversize-payload")).expect("pub2");
        assert!(sub.recv_frame().await.expect("first").contains("first"));
        assert!(sub.receiver.try_recv().is_err(), "second dropped under byte budget");

        let disc_hub = SseHub::new(
            SseHubConfig::default()
                .with_max_pending_bytes(40)
                .with_slow_subscriber_policy(SlowSubscriberPolicy::Disconnect),
        );
        disc_hub.register_channel("/events", "t1");
        let mut sub2 = disc_hub.subscribe("/events", None).expect("sub2");
        disc_hub.publish("/events", orion_transport_rest::sse::SseEvent::data("one")).expect("pub1");
        disc_hub.publish("/events", orion_transport_rest::sse::SseEvent::data("two-exceeds-pending-byte-budget")).expect("pub2");
        let _ = sub2.recv_frame().await.expect("first arrives");
        assert!(sub2.recv_frame().await.is_none(), "slow subscriber disconnected on overflow");
    });
}
