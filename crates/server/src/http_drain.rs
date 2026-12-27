//! Bounded graceful drain of every registered protocol adapter.

use std::time::Duration;

use orion_contracts::LogSink;
use orion_mux::mux::ProtocolMux;
use orion_runtime::InFlightTracker;

/// Drains all adapters once, bounded by `timeout_ms`, then drains the WSS gateway.
#[cfg(any(test, feature = "http3"))]
pub(crate) async fn drain(
    mux: &ProtocolMux,
    #[cfg(feature = "wss")] wss: Option<&crate::wss_gateway::WssGateway>,
    timeout_ms: u64,
) {
    drain_with_diagnostics(
        mux,
        #[cfg(feature = "wss")]
        wss,
        timeout_ms,
        None,
        None,
    )
    .await;
}

/// Drains all adapters bounded by `timeout_ms`, emitting sanitized diagnostics
/// for any operations still active in `tracker` if the deadline elapses.
pub(crate) async fn drain_with_diagnostics(
    mux: &ProtocolMux,
    #[cfg(feature = "wss")] wss: Option<&crate::wss_gateway::WssGateway>,
    timeout_ms: u64,
    tracker: Option<&InFlightTracker>,
    sink: Option<&dyn LogSink>,
) {
    let timed_out = tokio::time::timeout(Duration::from_millis(timeout_ms), mux.drain_all(timeout_ms))
        .await
        .is_err();
    if let Some(tracker) = tracker
        && (timed_out || tracker.active_count() > 0)
    {
        let _ = report_stuck_operations(tracker, sink);
    }
    #[cfg(feature = "wss")]
    if let Some(gateway) = wss {
        gateway.shutdown_drain();
    }
}

/// Logs every operation currently active in `tracker` through `sink` with
/// escaped fields and returns the number of active entries observed.
pub(crate) fn report_stuck_operations(
    tracker: &InFlightTracker,
    sink: Option<&dyn LogSink>,
) -> usize {
    let stuck = tracker.snapshot();
    if let Some(sink) = sink {
        for op in &stuck {
            let elapsed_ms = op.elapsed.as_millis().to_string();
            let bounded_label = orion_security::escape_log_value_bounded(&op.label, 256);
            let line = orion_security::format_structured_log(&[
                ("event", "drain_in_flight"),
                ("operation", &bounded_label),
                ("elapsed_ms", &elapsed_ms),
            ]);
            sink.emit(&line);
        }
    }
    stuck.len()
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

    #[test]
    fn drain_with_diagnostics_reports_stuck_in_flight_operations() {
        use std::sync::Mutex;

        #[derive(Debug, Default)]
        struct CaptureSink(Mutex<Vec<String>>);
        impl LogSink for CaptureSink {
            fn emit(&self, line: &str) {
                self.0.lock().expect("sink lock").push(String::from(line));
            }
            fn flush(&self) {}
            fn close(&self) {}
        }

        let tracker = InFlightTracker::new();
        let _held = tracker.enter("http:127.0.0.1:4242\r\ninjected");
        let long_label = "x".repeat(400);
        let _held_long = tracker.enter(long_label);
        let sink = CaptureSink::default();
        let count = report_stuck_operations(&tracker, Some(&sink));
        assert_eq!(count, 2);
        let lines = sink.0.lock().expect("sink lock");
        assert_eq!(lines.len(), 2);
        assert!(lines.iter().any(|l| l.contains("event=drain_in_flight") && l.contains("http:127.0.0.1:4242\\r\\ninjected")));
        assert!(lines.iter().any(|l| l.contains("...") && l.len() < 340), "long label must be bounded");
    }
}
