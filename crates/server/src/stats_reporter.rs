//! Opt-in statistical reporter: process gauges plus duration quantiles.
//!
//! The consumer feeds durations with [`StatsReporter::record_duration_ms`]
//! (or wraps an existing recording point) and renders snapshots on demand;
//! nothing samples or spawns while the reporter is not installed.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};

use orion_contracts::{BoundedSummary, LogSink};

use crate::load_shedder::{CpuSampler, system_cpu_sampler};

/// Memory usage sampler returning current resident bytes when known.
pub type MemorySampler = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

/// One sampled view of process gauges and duration quantiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct StatsSnapshot {
    /// Process CPU usage in milli-units (1000 = one full core).
    pub cpu_milli: u32,
    /// Process memory usage in bytes, when the platform reports it.
    pub memory_bytes: Option<u64>,
    /// Number of recorded duration observations behind the quantiles.
    pub observations: u64,
    /// Median duration in milliseconds (p50 bucket bound), if sampled.
    pub p50_ms: Option<u64>,
    /// 95th-percentile duration in milliseconds (bucket bound), if sampled.
    pub p95_ms: Option<u64>,
    /// 99th-percentile duration in milliseconds (bucket bound), if sampled.
    pub p99_ms: Option<u64>,
}

/// Statistical reporter over a CPU sampler, a memory sampler, and a bounded
/// duration summary.
#[derive(Clone)]
pub struct StatsReporter {
    cpu: CpuSampler,
    memory: MemorySampler,
    summary: Arc<Mutex<BoundedSummary>>,
}

impl core::fmt::Debug for StatsReporter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let observations = self.summary.lock().map_or(0, |guard| guard.count());
        f.debug_struct("StatsReporter")
            .field("observations", &observations)
            .finish_non_exhaustive()
    }
}

impl Default for StatsReporter {
    fn default() -> Self {
        Self::new(system_cpu_sampler())
    }
}

/// Default memory sampler over the discovered cgroup effective usage.
#[must_use]
pub fn cgroup_memory_sampler() -> MemorySampler {
    Arc::new(|| {
        orion_runtime::discover_memory(Path::new("/proc/self/cgroup"), Path::new("/sys/fs/cgroup"))
            .map(|snapshot| snapshot.effective_bytes())
            .or_else(|| orion_runtime::read_cgroup_limit(Path::new("/sys/fs/cgroup/memory.current")))
            .or_else(|| orion_runtime::vm_rss_bytes(Path::new("/proc/self/status")))
    })
}

impl StatsReporter {
    /// Creates a reporter with `cpu` and the default cgroup memory sampler.
    #[must_use]
    pub fn new(cpu: CpuSampler) -> Self {
        Self {
            cpu,
            memory: cgroup_memory_sampler(),
            summary: Arc::new(Mutex::new(BoundedSummary::new())),
        }
    }

    /// Replaces the memory sampler (tests and non-cgroup platforms).
    #[must_use]
    pub fn with_memory_sampler(mut self, memory: MemorySampler) -> Self {
        self.memory = memory;
        self
    }

    /// Records one duration observation in milliseconds.
    pub fn record_duration_ms(&self, duration_ms: u64) {
        if let Ok(mut guard) = self.summary.lock() {
            guard.observe(duration_ms);
        }
    }

    /// Samples the gauges and duration quantiles right now.
    #[must_use]
    pub fn sample(&self) -> StatsSnapshot {
        // Consumer samplers run before the summary lock is taken, so a
        // sampler that records durations cannot deadlock against itself.
        let cpu_milli = (self.cpu)();
        let memory_bytes = (self.memory)();
        let summary = self.summary.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        StatsSnapshot {
            cpu_milli,
            memory_bytes,
            observations: summary.count(),
            p50_ms: summary.quantile_permille(500),
            p95_ms: summary.quantile_permille(950),
            p99_ms: summary.quantile_permille(990),
        }
    }

    /// Renders the current snapshot as Prometheus-style gauge lines.
    #[must_use]
    pub fn render(&self) -> String {
        Self::render_snapshot(&self.sample())
    }

    fn render_snapshot(snapshot: &StatsSnapshot) -> String {
        let mut out = format!("orion_process_cpu_milli {}\n", snapshot.cpu_milli);
        if let Some(memory_bytes) = snapshot.memory_bytes {
            let _ignored = writeln!(out, "orion_process_memory_bytes {memory_bytes}");
        }
        if let Some(p50_ms) = snapshot.p50_ms {
            let _ignored = writeln!(out, "orion_request_duration_ms{{quantile=\"0.50\"}} {p50_ms}");
        }
        if let Some(p95_ms) = snapshot.p95_ms {
            let _ignored = writeln!(out, "orion_request_duration_ms{{quantile=\"0.95\"}} {p95_ms}");
        }
        if let Some(p99_ms) = snapshot.p99_ms {
            let _ignored = writeln!(out, "orion_request_duration_ms{{quantile=\"0.99\"}} {p99_ms}");
        }
        let _ignored = writeln!(out, "orion_request_duration_count {}", snapshot.observations);
        out
    }

    /// Emits the current render to `sink`, one line per record, and returns
    /// the sampled snapshot.
    pub fn report_to(&self, sink: &dyn LogSink) -> StatsSnapshot {
        let snapshot = self.sample();
        for line in Self::render_snapshot(&snapshot).lines() {
            sink.emit(line);
        }
        snapshot
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use orion_contracts::LogSink;

    use super::{MemorySampler, StatsReporter};

    #[derive(Default)]
    struct RecordingSink {
        lines: Mutex<Vec<String>>,
    }

    impl LogSink for RecordingSink {
        fn emit(&self, line: &str) {
            self.lines.lock().expect("sink lock").push(String::from(line));
        }
    }

    #[test]
    fn reporter_renders_gauges_and_quantiles_from_fed_durations() {
        let memory: MemorySampler = Arc::new(|| Some(4_194_304));
        let reporter = StatsReporter::new(Arc::new(|| 250)).with_memory_sampler(memory);
        let empty = reporter.sample();
        assert_eq!(empty.cpu_milli, 250);
        assert_eq!(empty.memory_bytes, Some(4_194_304));
        assert_eq!(empty.observations, 0);
        assert_eq!(empty.p95_ms, None, "no samples yet");
        let rendered = reporter.render();
        assert!(rendered.contains("orion_process_cpu_milli 250"), "cpu gauge: {rendered}");
        assert!(rendered.contains("orion_process_memory_bytes 4194304"), "memory gauge: {rendered}");
        assert!(!rendered.contains("quantile"), "no quantiles without samples: {rendered}");

        for duration in [1_u64, 2, 3, 4, 5, 6, 7, 8, 9, 500] {
            reporter.record_duration_ms(duration);
        }
        let sampled = reporter.sample();
        assert_eq!(sampled.observations, 10);
        assert!(sampled.p50_ms.is_some(), "median present after feeding");
        assert!(sampled.p95_ms.is_some(), "p95 present after feeding");
        assert!(
            sampled.p99_ms.unwrap_or(0) >= sampled.p95_ms.unwrap_or(0),
            "quantiles are monotone: {sampled:?}"
        );

        let sink = RecordingSink::default();
        let via_sink = reporter.report_to(&sink);
        assert_eq!(via_sink.observations, 10);
        let lines = sink.lines.lock().expect("sink lock");
        assert!(lines.iter().any(|line| line.starts_with("orion_process_cpu_milli")), "sink got gauges");
        assert!(lines.iter().any(|line| line.contains("orion_request_duration_count 10")), "sink got count");
        assert!(
            lines.iter().any(|line| line.contains("orion_request_duration_ms{quantile=\"0.95\"}")),
            "sink got the p95 quantile line: {lines:?}"
        );
        assert!(
            reporter.render().contains("orion_request_duration_ms{quantile=\"0.50\"}"),
            "render includes the median line"
        );
    }
}
