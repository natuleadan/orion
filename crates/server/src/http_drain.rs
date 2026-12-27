//! Bounded graceful drain of every registered protocol adapter.

use std::time::Duration;

use orion_mux::mux::ProtocolMux;

/// Drains all adapters once, bounded by `timeout_ms`, then drains the WSS gateway.
pub(crate) async fn drain(
    mux: &ProtocolMux,
    #[cfg(feature = "wss")] wss: Option<&crate::wss_gateway::WssGateway>,
    timeout_ms: u64,
) {
    let _ = tokio::time::timeout(Duration::from_millis(timeout_ms), mux.drain_all(timeout_ms)).await;
    #[cfg(feature = "wss")]
    if let Some(gateway) = wss {
        gateway.shutdown_drain();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use orion_contracts::BoxFuture;

    use super::*;
    use orion_mux::mux::{HttpProtocolAdapter, MatchPriority, StreamProtocolAdapter, SniffDecision};

    #[derive(Debug)]
    struct SlowAdapter;

    impl StreamProtocolAdapter for SlowAdapter {
        fn name(&self) -> &'static str {
            "slow"
        }
        fn sniff(&self, _prefix: &[u8]) -> SniffDecision {
            SniffDecision::NoMatch
        }
        fn drain(&self, _timeout_ms: u64) -> BoxFuture<'_, ()> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(300)).await;
            })
        }
    }

    #[derive(Debug)]
    struct HttpProbe;

    impl HttpProtocolAdapter for HttpProbe {
        fn name(&self) -> &'static str {
            "probe"
        }
        fn matches_http(&self, _method: &str, _path: &str, _upgrade: Option<&str>) -> MatchPriority {
            MatchPriority::NoMatch
        }
    }

    #[test]
    fn drain_is_bounded_by_the_wall_clock() {
        let mut mux = ProtocolMux::new();
        mux.register_stream(Box::new(SlowAdapter));
        mux.register_http(Box::new(HttpProbe));
        let started = Instant::now();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(drain(&mux, #[cfg(feature = "wss")] None, 20_u64));
        assert!(started.elapsed() < Duration::from_millis(150));
        let _ = Arc::new(1_u8);
    }
}
