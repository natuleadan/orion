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

/// Drains adapters and accepted connection tasks under one shared deadline.
///
/// Connection tasks are reaped from `tasks` until empty or the deadline
/// expires; on expiry every remaining task is aborted so a blocked handler
/// cannot outlive shutdown. Stuck tracker entries are reported to `sink`.
pub(crate) async fn drain_with_connections(
    mux: &ProtocolMux,
    #[cfg(feature = "wss")] wss: Option<&crate::wss_gateway::WssGateway>,
    tasks: &mut tokio::task::JoinSet<()>,
    timeout_ms: u64,
    tracker: Option<&InFlightTracker>,
    sink: Option<&dyn LogSink>,
) {
    let started = std::time::Instant::now();
    let deadline = Duration::from_millis(timeout_ms);
    let mux_timed_out = tokio::time::timeout(deadline, mux.drain_all(timeout_ms))
        .await
        .is_err();
    let remaining = deadline.saturating_sub(started.elapsed());
    let tasks_timed_out = if tasks.is_empty() {
        false
    } else if remaining.is_zero() {
        true
    } else {
        tokio::time::timeout(remaining, async {
            while tasks.join_next().await.is_some() {}
        })
        .await
        .is_err()
    };
    if let Some(tracker) = tracker
        && (mux_timed_out || tasks_timed_out || tracker.active_count() > 0)
    {
        let _ = report_stuck_operations(tracker, sink);
    }
    if tasks_timed_out {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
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

    #[test]
    fn connection_drain_reports_stuck_operations_before_aborting_tasks() {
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

        let mux = ProtocolMux::new();
        let tracker = InFlightTracker::new();
        let sink = CaptureSink::default();
        let task_tracker = tracker.clone();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(async {
                let mut tasks = tokio::task::JoinSet::new();
                tasks.spawn(async move {
                    let _guard = task_tracker.enter("http:connection");
                    std::future::pending::<()>().await;
                });
                drain_with_connections(
                    &mux,
                    #[cfg(feature = "wss")]
                    None,
                    &mut tasks,
                    10,
                    Some(&tracker),
                    Some(&sink),
                )
                .await;
                assert!(tasks.is_empty(), "timed out tasks are aborted and reaped");
            });
        assert_eq!(tracker.active_count(), 0, "guards dropped with aborted tasks");
        let lines = sink.0.lock().expect("sink lock");
        assert!(
            lines.iter().any(|l| l.contains("event=drain_in_flight") && l.contains("http:connection")),
            "stuck connection diagnostics must be captured before abort empties the tracker"
        );
    }
}
