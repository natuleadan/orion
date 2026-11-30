//! Anti-duplication tripwire for stream backpressure policy ownership.

const QUOTA: &str = include_str!("../../resilience/src/quota.rs");
const RUNTIME_LIB: &str = include_str!("../../runtime/src/lib.rs");
const CHANNELS: &str = include_str!("../../runtime/src/channels.rs");

#[test]
fn stream_backpressure_lives_only_in_resilience() {
    assert!(
        QUOTA.contains("StreamBackpressure"),
        "resilience must own StreamBackpressure"
    );
    assert!(
        !RUNTIME_LIB.contains("StreamBackpressure"),
        "runtime must not re-export StreamBackpressure"
    );
    assert!(
        !CHANNELS.contains("StreamBackpressure"),
        "runtime queue policy must stay distinct from stream backpressure"
    );
    assert!(
        CHANNELS.contains("QueuePolicy"),
        "runtime must keep its own QueuePolicy"
    );
}
