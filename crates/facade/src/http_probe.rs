//! Readiness derivation for public and administrative HTTP probes.

use orion_contracts::CancellationToken;
use orion_security::HeaderSanitize;

use crate::mux::ProbeState;

/// Reports draining while the application cancellation token is signalled.
pub(crate) fn probe_state(cancellation: &CancellationToken) -> ProbeState {
    if cancellation.is_cancelled() {
        ProbeState::Draining
    } else {
        ProbeState::Ready
    }
}

/// Rejects a `Host` that cannot safely produce an HTTPS redirect target.
pub(crate) fn host_is_valid(host: &str) -> bool {
    !host.is_empty()
        && !host.contains('/')
        && !host.contains('\\')
        && HeaderSanitize::sanitize_component(host) == host
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_state_follows_cancellation() {
        let token = CancellationToken::new();
        assert_eq!(probe_state(&token), ProbeState::Ready);
        token.cancel();
        assert_eq!(probe_state(&token), ProbeState::Draining);
    }

    #[test]
    fn invalid_hosts_are_rejected() {
        assert!(host_is_valid("api.example.test:8443"));
        assert!(!host_is_valid(""));
        assert!(!host_is_valid("invalid/redirect"));
        assert!(!host_is_valid("evil\u{202e}.test"));
    }
}
