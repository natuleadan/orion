//! Immutable per-application telemetry recording gate.

/// Immutable per-application telemetry recording gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum TelemetryGate {
    /// No metric or gauge recording on request paths (default).
    #[default]
    Off,
    /// Recording enabled by composition (metrics registry, routes, RED, or SLO).
    On,
}

impl TelemetryGate {
    /// Returns whether recording is enabled.
    #[must_use]
    pub const fn is_on(self) -> bool {
        matches!(self, Self::On)
    }

    /// Records one HTTP outcome only when this gate is on.
    #[cfg(feature = "resilience")]
    pub(crate) fn record_http_outcome(self, status: u16, started: std::time::Instant) {
        if self.is_on() {
            crate::access_log::record_http_outcome(status, started);
        }
    }
}

/// Telemetry surfaces present in an assembled application.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TelemetryOptIns {
    /// Built-in metric opt-ins.
    pub(crate) metrics: crate::route_policies::MetricsOptIns,
    /// Whether a custom instrument registry is configured.
    pub(crate) registry: bool,
    /// Whether an SLO window is configured.
    pub(crate) slo: bool,
    /// Whether provider vitals are configured.
    pub(crate) vitals: bool,
}

impl TelemetryOptIns {
    /// Returns whether assembled telemetry configuration enables outcome recording.
    pub(crate) const fn enabled(self) -> bool {
        let opt = self.metrics;
        opt.red || opt.status || opt.duration || self.registry || self.slo || self.vitals
    }
}

#[cfg(test)]
mod tests {
    use super::TelemetryGate;
    use crate::route_policies::RoutePolicies;

    #[test]
    fn telemetry_gate_is_immutable_per_policy_and_defaults_off() {
        let defaulted = RoutePolicies::default();
        assert!(!defaulted.telemetry_gate.is_on());
        let enabled = RoutePolicies { telemetry_gate: TelemetryGate::On, ..RoutePolicies::default() };
        assert!(enabled.telemetry_gate.is_on());
        assert!(!defaulted.telemetry_gate.is_on(), "one app enabling telemetry does not mutate another");
    }
}
