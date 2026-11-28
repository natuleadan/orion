//! HTTP/2 gRPC TLS and mTLS configuration and peer certificate verification.

use crate::status::GrpcStatus;

/// Verified mTLS peer certificate identity extracted from a client certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcPeerIdentity {
    /// Subject distinguished name or SPIFFE URI of the peer certificate.
    pub subject: String,
    /// Lowercase hex SHA-256 fingerprint of the leaf certificate.
    pub fingerprint_sha256: String,
}

/// Server-side TLS/mTLS configuration for HTTP/2 gRPC (`alpn = "h2"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcTlsConfig {
    /// PEM-encoded server certificate chain.
    pub server_cert_pem: Vec<u8>,
    /// PEM-encoded server private key.
    pub server_key_pem: Vec<u8>,
    /// Optional PEM-encoded client CA bundle for mTLS verification.
    pub client_ca_pem: Option<Vec<u8>>,
    /// Whether a verified client certificate is mandatory (`mTLS`).
    pub require_client_cert: bool,
    /// Required ALPN protocol identifier (`"h2"`).
    pub alpn: &'static str,
}

impl GrpcTlsConfig {
    /// Creates a new [`GrpcTlsConfig`] enforcing HTTP/2 ALPN (`"h2"`).
    pub fn new(server_cert_pem: Vec<u8>, server_key_pem: Vec<u8>) -> Self {
        Self {
            server_cert_pem,
            server_key_pem,
            client_ca_pem: None,
            require_client_cert: false,
            alpn: "h2",
        }
    }

    /// Enables mandatory mTLS client certificate verification against `client_ca_pem`.
    #[must_use]
    pub fn with_client_ca(mut self, client_ca_pem: Vec<u8>) -> Self {
        self.client_ca_pem = Some(client_ca_pem);
        self.require_client_cert = true;
        self
    }

    /// Validates TLS/mTLS material and ALPN requirements.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::FailedPrecondition`] if server material, client CA, or ALPN is invalid.
    pub fn validate(&self) -> Result<(), GrpcStatus> {
        if self.server_cert_pem.is_empty() || self.server_key_pem.is_empty() {
            return Err(GrpcStatus::FailedPrecondition);
        }
        if self.alpn != "h2" {
            return Err(GrpcStatus::FailedPrecondition);
        }
        if self.require_client_cert
            && self
                .client_ca_pem
                .as_deref()
                .is_none_or(<[u8]>::is_empty)
        {
            return Err(GrpcStatus::FailedPrecondition);
        }
        Ok(())
    }

    /// Verifies negotiated ALPN and optional/mandatory mTLS client certificate identity.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::FailedPrecondition`] on invalid config/ALPN, or
    /// [`GrpcStatus::Unauthenticated`] when mTLS is required and client identity is missing.
    pub fn verify_peer(
        &self,
        negotiated_alpn: Option<&str>,
        peer_subject: Option<&str>,
        peer_fingerprint_sha256: Option<&str>,
    ) -> Result<Option<GrpcPeerIdentity>, GrpcStatus> {
        self.validate()?;
        if negotiated_alpn != Some(self.alpn) {
            return Err(GrpcStatus::FailedPrecondition);
        }
        if !self.require_client_cert {
            return Ok(None);
        }
        let subject = peer_subject
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(GrpcStatus::Unauthenticated)?;
        let fp = peer_fingerprint_sha256
            .map(str::trim)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or(GrpcStatus::Unauthenticated)?;
        Ok(Some(GrpcPeerIdentity {
            subject: String::from(subject),
            fingerprint_sha256: fp.to_ascii_lowercase(),
        }))
    }
}
