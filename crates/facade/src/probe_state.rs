//! Cloud-native Kubernetes probe state (`/startupz`, `/livez`, `/readyz`) with drain support.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use orion_contracts::OperationOutput;

/// Shared lock-free lifecycle flags for Kubernetes startup, liveness, and readiness probes.
#[derive(Debug, Clone)]
pub struct KubeProbeState {
    started: Arc<AtomicBool>,
    live: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    format_json: Arc<AtomicBool>,
}

impl Default for KubeProbeState {
    fn default() -> Self {
        Self::new()
    }
}

impl KubeProbeState {
    /// Creates a probe state initially live (`true`), not yet started (`false`), and not draining (`false`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            started: Arc::new(AtomicBool::new(false)),
            live: Arc::new(AtomicBool::new(true)),
            draining: Arc::new(AtomicBool::new(false)),
            format_json: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Switches probe payloads between plain words (default) and
    /// `{"status":"<word>"}` JSON documents.
    pub fn enable_format_json(&self) {
        self.format_json.store(true, Ordering::Release);
    }

    /// Returns `true` when probe payloads are JSON-formatted.
    #[must_use]
    pub fn format_json(&self) -> bool {
        self.format_json.load(Ordering::Acquire)
    }

    fn probe_payload(&self, word: &[u8]) -> (Vec<u8>, &'static str) {
        if self.format_json.load(Ordering::Acquire) {
            let text = String::from_utf8_lossy(word);
            let mut escaped = String::with_capacity(text.len());
            for ch in text.chars() {
                match ch {
                    '"' => escaped.push_str("\\\""),
                    '\\' => escaped.push_str("\\\\"),
                    _ => escaped.push(ch),
                }
            }
            (format!("{{\"status\":\"{escaped}\"}}").into_bytes(), "application/json")
        } else {
            (word.to_vec(), "text/plain")
        }
    }

    /// Marks startup initialization complete (`/startupz` and `/readyz` become `200`).
    pub fn mark_started(&self) {
        self.started.store(true, Ordering::Release);
    }

    /// Marks the process as shutting down (`/readyz` immediately flips to `503`).
    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::Release);
    }

    /// Marks the internal loop as dead (for example on unrecoverable deadlock).
    pub fn mark_dead(&self) {
        self.live.store(false, Ordering::Release);
    }

    /// Marks the internal loop as live again after [`Self::mark_dead`].
    pub fn mark_live(&self) {
        self.live.store(true, Ordering::Release);
    }

    /// Returns `200 OK` once startup completed, otherwise `503 Service Unavailable`.
    #[must_use]
    pub fn startup_response(&self) -> OperationOutput {
        if self.started.load(Ordering::Acquire) {
            self.probe_response(200, b"started")
        } else {
            self.probe_response(503, b"starting")
        }
    }

    fn probe_response(&self, status: u16, word: &[u8]) -> OperationOutput {
        let (payload, content_type) = self.probe_payload(word);
        OperationOutput {
            status,
            payload,
            metadata: BTreeMap::from([(String::from("content-type"), String::from(content_type))]),
        }
    }

    /// Returns `200 OK` while internal loop is live, otherwise `503 Service Unavailable`.
    #[must_use]
    pub fn live_response(&self) -> OperationOutput {
        if self.live.load(Ordering::Acquire) {
            self.probe_response(200, b"alive")
        } else {
            self.probe_response(503, b"unhealthy")
        }
    }

    /// Static `(status, body)` for a probe path without building an owned
    /// output — the hot fast-path borrows these constants directly.
    #[must_use]
    pub fn fast_probe_parts(&self, path: &str) -> Option<(u16, &'static [u8])> {
        match path {
            "/startupz" => Some(if self.started.load(Ordering::Acquire) { (200, b"started".as_slice()) } else { (503, b"starting".as_slice()) }),
            "/livez" | "/healthz" => Some(if self.live.load(Ordering::Acquire) { (200, b"alive".as_slice()) } else { (503, b"unhealthy".as_slice()) }),
            "/readyz" => {
                let ready = self.started.load(Ordering::Acquire)
                    && self.live.load(Ordering::Acquire)
                    && !self.draining.load(Ordering::Acquire);
                Some(if ready { (200, b"ready".as_slice()) } else { (503, b"not_ready".as_slice()) })
            }
            _ => None,
        }
    }

    /// Returns `200 OK` only when started, live, and not draining; otherwise `503 Service Unavailable`.
    #[must_use]
    pub fn ready_response(&self) -> OperationOutput {
        let ready = self.started.load(Ordering::Acquire)
            && self.live.load(Ordering::Acquire)
            && !self.draining.load(Ordering::Acquire);
        if ready {
            self.probe_response(200, b"ready")
        } else {
            self.probe_response(503, b"not_ready")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::KubeProbeState;

    #[test]
    fn probe_state_transitions_startup_ready_and_drain_to_503() {
        let probes = KubeProbeState::new();
        assert_eq!(probes.startup_response().status, 503);
        assert_eq!(probes.live_response().status, 200);
        assert_eq!(probes.ready_response().status, 503);

        probes.mark_started();
        assert_eq!(probes.startup_response().status, 200);
        assert_eq!(probes.ready_response().status, 200);

        probes.begin_drain();
        assert_eq!(probes.ready_response().status, 503);
        assert_eq!(probes.live_response().status, 200);
        probes.mark_dead();
        assert_eq!(probes.live_response().status, 503);
        assert_eq!(probes.ready_response().status, 503);
        probes.mark_live();
        assert_eq!(probes.live_response().status, 200);
    }
    #[test]
    fn json_format_wraps_probe_words() {
        let probes = KubeProbeState::new();
        probes.mark_started();
        assert_eq!(probes.ready_response().payload, b"ready");
        probes.enable_format_json();
        let ready = probes.ready_response();
        assert_eq!(ready.payload, br#"{"status":"ready"}"#);
        assert_eq!(ready.metadata.get("content-type").map(String::as_str), Some("application/json"));
        let starting = KubeProbeState::new();
        starting.enable_format_json();
        assert_eq!(starting.startup_response().payload, br#"{"status":"starting"}"#);
    }

}
