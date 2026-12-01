//! Production bridge from outbound rejections to the zero-PII audit log.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::{CorrelationId, SecurityAuditEvent, SecurityAuditKind, Timestamp};
use orion_crypto::sha256;
use orion_runtime::{TopicBus, SecurityAuditLog};

/// Owns the event bus and digest chain used by outbound security rejections.
#[derive(Debug, Clone)]
pub struct AuditBridge {
    bus: Arc<Mutex<TopicBus>>,
    log: Arc<Mutex<SecurityAuditLog>>,
}

impl AuditBridge {
    /// Creates a bridge with a bounded dead-letter queue.
    #[must_use]
    pub fn new() -> Self {
        Self {
            bus: Arc::new(Mutex::new(TopicBus::new(64))),
            log: Arc::new(Mutex::new(SecurityAuditLog::new())),
        }
    }

    /// Records a neutral event with an explicit reason code and kind.
    pub(crate) fn record(
        &self,
        kind: SecurityAuditKind,
        subject: &str,
        reason_code: &'static str,
        detail: &str,
    ) {
        let (Ok(mut bus), Ok(mut log)) = (self.bus.lock(), self.log.lock()) else {
            return;
        };
        let event = SecurityAuditEvent::new(
            kind,
            Timestamp::from_unix_millis(now_millis()),
            CorrelationId::default(),
            sha256(subject.as_bytes()),
            reason_code,
        );
        let _ = log.record(&mut bus, &event, detail);
    }

    /// Records a neutral audit event for a rejected outbound subject.
    pub fn record_ssrf_block(&self, subject: &str, detail: &str) {
        self.record(SecurityAuditKind::SsrfBlocked, subject, "SSRF_BLOCKED", detail);
    }

    /// Returns the exact bytes emitted and chained so far.
    #[must_use]
    pub fn records(&self) -> Vec<Vec<u8>> {
        self.log
            .lock()
            .map(|log| log.records().to_vec())
            .unwrap_or_default()
    }

    /// Returns the current digest-chain head.
    #[must_use]
    pub fn head(&self) -> Option<[u8; 32]> {
        self.log.lock().ok().map(|log| log.head())
    }
}

impl Default for AuditBridge {
    fn default() -> Self {
        Self::new()
    }
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::AuditBridge;

    #[test]
    fn ssrf_rejection_is_chained_without_raw_subject() {
        let bridge = AuditBridge::new();
        bridge.record_ssrf_block("http://203.0.113.9/admin", "ssrf_target_rejected");
        let records = bridge.records();
        assert_eq!(records.len(), 1);
        assert!(bridge.head().is_some());
        let line = String::from_utf8_lossy(&records[0]);
        assert!(!line.contains("203.0.113.9"));
    }
}
