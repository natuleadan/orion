//! Pinned HTTP/3 client helper for loopback and opt-in QUIC verification (`feature = "http3"`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::{Buf, Bytes};
use orion_contracts::{DomainError, ErrorKind};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

/// HTTP/3 response collected from [`roundtrip_h3_pinned`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H3ClientResponse {
    /// HTTP status code.
    pub status: u16,
    /// Lowercased response headers.
    pub headers: BTreeMap<String, String>,
    /// Collected response body bytes.
    pub body: Vec<u8>,
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_der: Vec<u8>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.expected_der.as_slice() {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Sends one HTTP/3 request over QUIC pinning the server certificate PEM.
///
/// # Errors
/// Returns [`DomainError`] if certificate parsing, QUIC handshake, or stream I/O fails.
pub async fn roundtrip_h3_pinned(
    addr: SocketAddr,
    server_name: &str,
    cert_pem: &[u8],
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<H3ClientResponse, DomainError> {
    let cert_der = CertificateDer::from_pem_slice(cert_pem)
        .map_err(|_e| DomainError::new(ErrorKind::InvalidInput, "ORION_H3_CLIENT_CERT", "invalid pinned cert PEM"))?
        .as_ref()
        .to_vec();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedCertVerifier {
        expected_der: cert_der,
        provider: Arc::clone(&provider),
    });
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_e| DomainError::new(ErrorKind::InvalidInput, "ORION_H3_CLIENT_TLS", "tls13 config failed"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)
        .map_err(|_e| DomainError::new(ErrorKind::InvalidInput, "ORION_H3_CLIENT_QUIC", "quic client tls failed"))?;
    let mut endpoint = quinn::Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "ORION_H3_CLIENT_BIND", "client endpoint bind failed"))?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_cfg)));
    let quic_conn = endpoint
        .connect(addr, server_name)
        .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "ORION_H3_CLIENT_CONNECT", "quic connect setup failed"))?
        .await
        .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "ORION_H3_CLIENT_HANDSHAKE", "quic handshake failed"))?;
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(quic_conn))
        .await
        .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "ORION_H3_CLIENT_INIT", "h3 client init failed"))?;
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let mut req_builder = http::Request::builder()
        .method(method)
        .uri(format!("https://{server_name}{path}"));
    for (name, value) in headers {
        req_builder = req_builder.header(name.as_str(), value.as_str());
    }
    let req = req_builder
        .body(())
        .map_err(|_e| DomainError::new(ErrorKind::InvalidInput, "ORION_H3_CLIENT_REQ", "invalid h3 request"))?;
    let mut stream = send_req
        .send_request(req)
        .await
        .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "ORION_H3_CLIENT_SEND", "send_request failed"))?;
    if !body.is_empty() {
        stream
            .send_data(Bytes::copy_from_slice(body))
            .await
            .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "ORION_H3_CLIENT_BODY", "send_data failed"))?;
    }
    stream
        .finish()
        .await
        .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "ORION_H3_CLIENT_FINISH", "finish request failed"))?;

    let resp = stream
        .recv_response()
        .await
        .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "ORION_H3_CLIENT_RECV", "recv_response failed"))?;
    let status = resp.status().as_u16();
    let (resp_headers, _) = crate::wire::decode_h3_headers(resp.headers());
    let mut resp_body = Vec::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "ORION_H3_CLIENT_RECV_BODY", "recv_data failed"))?
    {
        while chunk.has_remaining() {
            let slice = chunk.chunk();
            resp_body.extend_from_slice(slice);
            chunk.advance(slice.len());
        }
    }
    endpoint.close(quinn::VarInt::from_u32(0), b"done");
    let _ = driver_task.await;
    Ok(H3ClientResponse {
        status,
        headers: resp_headers,
        body: resp_body,
    })
}
