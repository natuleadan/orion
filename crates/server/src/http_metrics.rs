//! Administrative health probe and Prometheus exposition rendering for the HTTP server.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Mutex, OnceLock};

use orion_contracts::metrics::StatusClassCounts;
use orion_contracts::metrics_registry::InstrumentCatalog;
use orion_contracts::{HealthProbe, PoolHealthState, StatusClass};

/// Renders the process-wide RED counters in Prometheus text format,
/// including the bounded status-class family.
pub(crate) fn prometheus_body() -> (u16, Vec<u8>) {
    let snapshot = orion_contracts::red_snapshot();
    let classes = orion_contracts::status_class_snapshot();
    let text = orion_contracts::render_prometheus_text_with_status_classes(&snapshot, &classes);
    (200, text.into_bytes())
}

/// SLO window configuration: `(window_requests, target_permille)`.
pub(crate) type SloWindow = (u64, u32);

static SLO_BASELINE: OnceLock<Mutex<Option<orion_contracts::RedSnapshot>>> = OnceLock::new();

/// Computes the SLO report when the window between snapshots is complete.
pub(crate) fn slo_report_if_ready(
    baseline: &orion_contracts::RedSnapshot,
    current: &orion_contracts::RedSnapshot,
    window_requests: u64,
    target_permille: u32,
) -> Option<orion_contracts::metrics_slo::SloReport> {
    let observed = current.requests.checked_sub(baseline.requests)?;
    if observed < window_requests {
        return None;
    }
    orion_contracts::metrics_slo::error_budget(baseline, current, target_permille)
}

/// Renders the SLO section for a completed window, rotating the baseline.
pub(crate) fn render_slo_section(window_requests: u64, target_permille: u32) -> String {
    if window_requests == 0 {
        return String::new();
    }
    let current = orion_contracts::red_snapshot();
    let slot = SLO_BASELINE.get_or_init(|| Mutex::new(None));
    let mut guard = slot.lock().expect("slo baseline lock");
    let Some(baseline) = *guard else {
        *guard = Some(current);
        return String::new();
    };
    let Some(report) = slo_report_if_ready(&baseline, &current, window_requests, target_permille) else {
        return String::new();
    };
    let text = orion_contracts::metrics_text::render_slo_text(&report);
    *guard = Some(current);
    text
}

/// Renders the slow-drain close counter as a Prometheus text family.
fn slow_drain_metric_line() -> String {
    format!(
        "# TYPE orion_http_slow_drain_closes counter\norion_http_slow_drain_closes {}\n# TYPE orion_http_connections_opened_total counter\norion_http_connections_opened_total {}\n# TYPE orion_http_connections_closed_total counter\norion_http_connections_closed_total {}\n",
        slow_drain_closes(),
        connections_opened(),
        connections_closed()
    )
}

/// Renders the process counters plus, when configured, the consumer
/// registry families, any recorded per-template route counters, and
/// the SLO section for a completed window.
pub(crate) fn prometheus_body_with(
    registry: Option<&InstrumentCatalog>,
    slo: Option<SloWindow>,
    app_start: Option<std::time::Instant>,
) -> (u16, Vec<u8>) {
    let (status, mut body) = prometheus_body();
    if let Some(registry) = registry {
        body.extend_from_slice(registry.render_prometheus().as_bytes());
    }
    body.extend_from_slice(render_route_status().as_bytes());
    if let Some((window, target)) = slo {
        body.extend_from_slice(render_slo_section(window, target).as_bytes());
    }
    body.extend_from_slice(render_route_duration().as_bytes());
    body.extend_from_slice(slow_drain_metric_line().as_bytes());
    body.extend_from_slice(runtime_gauges_line(app_start).as_bytes());
    (status, body)
}

static FIRST_RENDER_START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// Runtime gauges: application uptime (since app build, falling back to
/// the first metrics render when no build instant was threaded) and the
/// std-reported available parallelism.
fn runtime_gauges_line(app_start: Option<std::time::Instant>) -> String {
    let start = app_start.unwrap_or_else(|| *FIRST_RENDER_START.get_or_init(std::time::Instant::now));
    let elapsed = start.elapsed();
    let parallelism = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    format!(
        "# HELP orion_process_uptime_seconds Seconds since application build (fallback: first metrics render).\n# TYPE orion_process_uptime_seconds gauge\norion_process_uptime_seconds {}.{:03}\n# HELP orion_runtime_available_parallelism Available CPU parallelism reported by std.\n# TYPE orion_runtime_available_parallelism gauge\norion_runtime_available_parallelism {}\n",
        elapsed.as_secs(),
        elapsed.subsec_millis(),
        parallelism
    )
}

static SLOW_DRAIN_CLOSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static CONNECTIONS_OPENED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static CONNECTIONS_CLOSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Records a newly accepted socket entering the connection loop.
pub(crate) fn record_connection_opened() {
    CONNECTIONS_OPENED.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
}

/// Records a connection loop leaving its socket.
pub(crate) fn record_connection_closed() {
    CONNECTIONS_CLOSED.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
}

/// RAII guard counting one connection: opened on creation, closed on drop
/// (including panic unwinds), so the pair never drifts apart.
#[derive(Debug)]
pub(crate) struct ConnectionCountGuard;

impl ConnectionCountGuard {
    /// Opens one counted connection.
    pub(crate) fn new() -> Self {
        record_connection_opened();
        Self
    }
}

impl Drop for ConnectionCountGuard {
    fn drop(&mut self) {
        record_connection_closed();
    }
}

/// Returns how many connection loops have opened.
pub(crate) fn connections_opened() -> u64 {
    CONNECTIONS_OPENED.load(std::sync::atomic::Ordering::Acquire)
}

/// Returns how many connection loops have closed.
pub(crate) fn connections_closed() -> u64 {
    CONNECTIONS_CLOSED.load(std::sync::atomic::Ordering::Acquire)
}

/// Records a streaming response closed after exhausting its inactivity budget.
pub(crate) fn record_slow_drain_close() {
    SLOW_DRAIN_CLOSES.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
}

#[cfg(test)]
mod drain_tests {
    use super::{connections_opened, prometheus_body_with, record_connection_closed, record_connection_opened, record_slow_drain_close, slow_drain_closes};

    #[test]
    fn slow_drain_close_counter_advances() {
        let before = slow_drain_closes();
        record_slow_drain_close();
        assert!(slow_drain_closes() > before, "counter advances after a slow-drain close");
    }

    #[test]
    fn connection_counters_render_in_prometheus_body() {
        let opened_before = connections_opened();
        record_connection_opened();
        record_connection_closed();
        let (_, body) = prometheus_body_with(None, None, None);
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("orion_http_connections_opened_total"), "opened family rendered: {text}");
        assert!(connections_opened() > opened_before, "opened counter advances");
        assert!(text.contains("orion_http_connections_closed_total"), "closed family rendered: {text}");
    }
}

/// Returns how many streaming responses were closed for slow draining.
pub(crate) fn slow_drain_closes() -> u64 {
    SLOW_DRAIN_CLOSES.load(std::sync::atomic::Ordering::Acquire)
}

static ROUTE_DURATION: OnceLock<Mutex<BTreeMap<(String, String), orion_contracts::BoundedSummary>>> =
    OnceLock::new();

/// Records one observed request duration under its method and route template.
pub(crate) fn record_route_duration(template: &str, method: &str, duration_ms: u64) {
    let summaries = ROUTE_DURATION.get_or_init(|| Mutex::new(BTreeMap::new()));
    summaries
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry((String::from(method), String::from(template)))
        .or_default()
        .observe(duration_ms);
}

/// Renders recorded per-template route duration histograms, or nothing when empty.
pub(crate) fn render_route_duration() -> String {
    let Some(summaries) = ROUTE_DURATION.get() else { return String::new() };
    let summaries = summaries.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if summaries.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "# HELP orion_http_route_duration_ms Observed HTTP request duration in milliseconds by route template and method.\n# TYPE orion_http_route_duration_ms histogram\n# TYPE orion_http_route_duration_ms_summary summary\n",
    );
    for ((method, template), summary) in summaries.iter() {
        let escaped = template.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
        let labels = format!("route=\"{escaped}\",method=\"{method}\"");
        out.push_str(&summary.render_prometheus("orion_http_route_duration_ms", &labels));
        out.push_str(&summary.render_prometheus_quantiles("orion_http_route_duration_ms_summary", &labels));
    }
    out
}

static ROUTE_STATUS: OnceLock<Mutex<BTreeMap<(String, String), StatusClassCounts>>> = OnceLock::new();

/// Records one dispatched outcome under its method and route template.
pub(crate) fn record_route_status(template: &str, method: &str, status: u16) {
    let counts = ROUTE_STATUS.get_or_init(|| Mutex::new(BTreeMap::new()));
    counts
        .lock()
        .expect("route status lock")
        .entry((String::from(method), String::from(template)))
        .or_default()
        .record(StatusClass::from_status(status));
}

/// Renders recorded per-template counters, or nothing when none exist.
pub(crate) fn render_route_status() -> String {
    let Some(counts) = ROUTE_STATUS.get() else { return String::new() };
    let counts = counts.lock().expect("route status lock");
    if counts.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "# HELP orion_http_route_status_total Observed HTTP responses by route template and status class.\n# TYPE orion_http_route_status_total counter\n",
    );
    for ((method, template), classes) in counts.iter() {
        let template = template.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
        let snapshot = classes.snapshot();
        for (label, value) in
            [("2xx", snapshot.success), ("4xx", snapshot.client_error), ("5xx", snapshot.server_error)]
        {
            let _ = writeln!(out, "orion_http_route_status_total{{route=\"{template}\",method=\"{method}\",class=\"{label}\"}} {value}");
        }
    }
    out
}

/// Scope guard holding one dispatched request in the in-flight gauge when enabled.
pub(crate) struct InFlightGuard {
    active: bool,
}

impl InFlightGuard {
    /// Enters one dispatched request into the gauge only when `gate` is on.
    pub(crate) fn new(gate: crate::route_policies::TelemetryGate) -> Self {
        if gate.is_on() {
            orion_contracts::requests_in_flight_enter();
            Self { active: true }
        } else {
            Self { active: false }
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.active {
            orion_contracts::requests_in_flight_exit();
        }
    }
}

pub(crate) async fn metrics_body(
    health: &crate::admission::ProviderVitals,
    container: Option<&std::sync::Mutex<orion_runtime::ProviderCatalog>>,
) -> (u16, Vec<u8>) {
    let providers = container
        .and_then(|lock| lock.lock().ok())
        .map(|catalog| render_provider_vitals(&catalog.provider_vitals()))
        .unwrap_or_default();
    match health.health().await {
        Ok(snapshot) => {
            let state = match snapshot.state {
                PoolHealthState::Healthy => "healthy",
                PoolHealthState::Degraded => "degraded",
                PoolHealthState::Saturated => "saturated",
                _ => "unknown",
            };
            (
                200,
                format!(
                    "{{\"state\":\"{state}\",\"utilization_pct\":{},\"errors\":{},\"providers\":[{providers}]}}",
                    snapshot.utilization_pct,
                    health.recorded_failures()
                )
                .into_bytes(),
            )
        }
        Err(_) => (503, b"{\"error\":\"health unavailable\"}".to_vec()),
    }
}

fn render_provider_vitals(entries: &[orion_runtime::ProviderVitalEntry]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for (index, entry) in entries.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let name = orion_security::log::escape_json_string(&entry.name);
        let failure = entry
            .latest_failure
            .as_deref()
            .map(|reason| {
                let redacted = orion_security::log::redact_pii(reason);
                let escaped = orion_security::log::escape_json_string(&redacted);
                format!(",\"latest_failure\":\"{escaped}\"")
            })
            .unwrap_or_default();
        let _ = write!(
            out,
            "{{\"name\":\"{name}\",\"constructs\":{},\"errors\":{}{failure}}}",
            entry.constructs, entry.errors
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use orion_contracts::metrics_registry::InstrumentCatalog;

    use super::{
        prometheus_body_with, record_route_duration, record_route_status, render_route_duration,
        render_route_status,
    };

    #[test]
    fn registry_families_append_to_the_admin_exposition() {
        let registry = Arc::new(InstrumentCatalog::new());
        let counter = registry.counter("orders_placed_total", "Orders placed").expect("valid name");
        counter.inc_by(3);
        let (status, body) = prometheus_body_with(Some(&registry), None, None);
        assert_eq!(status, 200, "admin exposition status");
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("orion_http_requests_total"), "base families kept: {text}");
        assert!(text.contains("orders_placed_total 3\n"), "custom family appended: {text}");

        let (_, bare) = prometheus_body_with(None, None, None);
        let bare_text = String::from_utf8_lossy(&bare);
        assert!(!bare_text.contains("orders_placed_total"), "no registry, no custom family: {bare_text}");
    }

    #[test]
    fn slo_report_waits_for_a_complete_window() {
        use super::slo_report_if_ready;
        use orion_contracts::RedMetrics;

        let metrics = RedMetrics::new();
        for _ in 0..100 {
            metrics.record(200, 0);
        }
        let baseline = metrics.snapshot();
        for _ in 0..48 {
            metrics.record(200, 0);
        }
        metrics.record(503, 0);
        let partial = metrics.snapshot();
        assert!(slo_report_if_ready(&baseline, &partial, 50, 20).is_none(), "partial window yields no report");
        metrics.record(200, 0);
        let complete = metrics.snapshot();
        let report = slo_report_if_ready(&baseline, &complete, 50, 20).expect("complete window reports");
        assert_eq!(report.window_requests, 50, "window observed");
        assert_eq!(report.allowed_errors, 1, "two percent of fifty allows one error");
        assert_eq!(report.remaining_errors, 0, "budget exactly consumed");
        assert!(!report.exhausted, "equal to allowance is not exhausted");
    }

    #[test]
    fn route_template_counters_render_per_class() {
        record_route_status("/items/{id}", "GET", 201);
        record_route_status("/items/{id}", "GET", 503);
        let rendered = render_route_status();
        assert!(rendered.contains("# TYPE orion_http_route_status_total counter"), "{rendered}");
        assert!(
            rendered.contains("orion_http_route_status_total{route=\"/items/{id}\",method=\"GET\",class=\"2xx\"} 1\n"),
            "template success counted: {rendered}"
        );
        assert!(
            rendered.contains("orion_http_route_status_total{route=\"/items/{id}\",method=\"GET\",class=\"5xx\"} 1\n"),
            "template server error counted: {rendered}"
        );
    }

    #[test]
    fn route_duration_histograms_render_bounded_buckets() {
        record_route_duration("/orders/{id}", "POST", 12);
        record_route_duration("/orders/{id}", "POST", 420);
        let rendered = render_route_duration();
        assert!(rendered.contains("# TYPE orion_http_route_duration_ms histogram"), "{rendered}");
        assert!(
            rendered.contains("orion_http_route_duration_ms_bucket{route=\"/orders/{id}\",method=\"POST\",le=\"25\"} 1\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("orion_http_route_duration_ms_count{route=\"/orders/{id}\",method=\"POST\"} 2\n"),
            "{rendered}"
        );
    }

    #[test]
    fn runtime_gauges_report_uptime_since_build_and_parallelism() {
        let start = std::time::Instant::now().checked_sub(std::time::Duration::from_secs(2)).expect("instant arithmetic");
        let (_, body) = prometheus_body_with(None, None, Some(start));
        let text = String::from_utf8_lossy(&body);
        let uptime = text
            .lines()
            .find(|line| line.starts_with("orion_process_uptime_seconds "))
            .expect("uptime gauge present");
        let value: f64 = uptime
            .strip_prefix("orion_process_uptime_seconds ")
            .expect("prefix")
            .trim()
            .parse()
            .expect("uptime parses");
        assert!(value >= 2.0, "uptime since build >= 2s: {value}");
        let parallelism = text
            .lines()
            .find(|line| line.starts_with("orion_runtime_available_parallelism "))
            .expect("parallelism gauge present");
        let level: usize = parallelism
            .strip_prefix("orion_runtime_available_parallelism ")
            .expect("prefix")
            .trim()
            .parse()
            .expect("parallelism parses");
        assert!(level >= 1, "parallelism at least 1: {level}");
    }

    #[test]
    fn provider_vitals_json_escapes_hostile_names_and_failures() {
        let entry = orion_runtime::ProviderVitalEntry {
            name: String::from("bad\"name\\path"),
            constructs: 0,
            errors: 2,
            latest_failure: Some(String::from("error \"quoted\" \\ path\n")),
        };
        let rendered = format!("[{}]", super::render_provider_vitals(&[entry]));
        assert!(rendered.contains("bad\\\"name\\\\path"), "name escapes cleanly: {rendered}");
        assert!(
            rendered.contains("\\\"quoted\\\" \\\\ path\\n"),
            "failure escapes cleanly: {rendered}"
        );
    }
}
