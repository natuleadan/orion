//! HTTPS upstream exchange for the proxy adapter: validated addresses
//! are dialed through the pinned TLS roundtrip (the whole resolved set
//! was already SSRF-validated by the caller).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use orion_contracts::DomainError;

use crate::http_proxy::HttpProxyAdapter;
use crate::http_proxy::parse_impl::{build_wire_request, parse_response};
use crate::http_proxy::upstream_unavailable;
use orion_mux::mux::HttpAdapterResponse;

/// Derives the TLS server name from an authority: the normalized host
/// (port and brackets stripped) from the shared authority parser.
fn sni_for(upstream: &str) -> String {
    orion_security::parse_host_authority(upstream).map_or_else(
        |_err| {
            let host = upstream.rsplit_once(':').map_or(upstream, |(host, _)| host);
            host.trim_matches(|c| c == '[' || c == ']').to_owned()
        },
        |(host, _port)| host,
    )
}

impl HttpProxyAdapter {
    /// Executes one HTTPS exchange against the validated addresses.
    ///
    /// Failover across addresses happens only for idempotent methods
    /// (the pinned roundtrip is single-phase, so a failure after the
    /// request was sent may already have executed server-side);
    /// non-idempotent methods get exactly one attempt.
    pub(super) fn forward_tls(
        &self,
        upstream: &str,
        addresses: &[SocketAddr],
        method: &str,
        target_path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
    ) -> Result<HttpAdapterResponse, DomainError> {
        let Some(ca_pem) = self.tls_ca.as_deref() else {
            return Err(upstream_unavailable());
        };
        let wire = build_wire_request(method, target_path, upstream, headers, body);
        let sni = sni_for(upstream);
        let cap = self.max_response_bytes.saturating_add(64 * 1024);
        let timeout = Duration::from_millis(self.timeout_ms);
        let idempotent = matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE" | "QUERY" | "PUT" | "DELETE");
        let mut last_err = upstream_unavailable();
        for addr in addresses {
            match orion_client::client_fetch_io::https_roundtrip_pinned(
                *addr,
                &sni,
                Some(ca_pem),
                None,
                timeout,
                &wire,
                cap,
            ) {
                Ok(raw) => return parse_response(&raw),
                Err(err) => {
                    last_err = err;
                    if !idempotent {
                        break;
                    }
                }
            }
        }
        Err(last_err)
    }
}

#[cfg(test)]
mod tests {
    use super::sni_for;

    #[test]
    fn sni_strips_port_brackets_and_trailing_details() {
        assert_eq!(sni_for("127.0.0.1:8443"), "127.0.0.1");
        assert_eq!(sni_for("[::1]:8443"), "::1");
        assert_eq!(sni_for("localhost:443"), "localhost");
        assert_eq!(sni_for("Example.COM:443"), "example.com");
    }
}
