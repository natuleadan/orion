//! Bounded HTTP body helpers, HTTP/1+2 `hyper` adapter, and opt-in `rustls` TLS/mTLS config.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use orion_contracts::ErrorKind;
use crate::error::RestError;

#[path = "upload.rs"]
pub mod upload;

pub use upload::{SpoolError, BodyStorageMode, SpoolStorage, UploadSpool};

/// Minimal zero-copy full body implementing `http_body::Body`.
#[derive(Debug, Clone, Default)]
pub struct FullBody {
    data: Option<Bytes>,
}

impl FullBody {
 /// Creates an empty [`FullBody`].
    pub const fn empty() -> Self {
        Self { data: None }
    }

 /// Creates a [`FullBody`] from [`Bytes`].
    pub fn from_bytes(bytes: Bytes) -> Self {
        if bytes.is_empty() {
            Self { data: None }
        } else {
            Self { data: Some(bytes) }
        }
    }
}

impl Body for FullBody {
    type Data = Bytes;
    type Error = RestError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.data.take() {
            Some(b) => Poll::Ready(Some(Ok(Frame::data(b)))),
            None => Poll::Ready(None),
        }
    }
}

/// Collects an `http_body::Body` up to `max_bytes`, rejecting oversized payloads.
///
/// # Errors
///
/// Returns [`RestError::PayloadLimitExceeded`] if body exceeds `max_bytes`.
pub async fn collect_limited<B>(mut body: B, max_bytes: usize) -> Result<Bytes, RestError>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: core::fmt::Debug,
{
    use orion_contracts::ErrorTranslator;
    let translator = crate::error::RestErrorTranslator;
    let mut out = Vec::new();
    while let Some(frame_res) = poll_next_frame(&mut body).await {
        let Ok(frame) = frame_res else {
            let detail = match &frame_res {
                Err(error) => std::format!("{error:?}"),
                Ok(_) => String::new(),
            };
            let translated = translator.translate_code(&detail);
            if translated.kind() == ErrorKind::Internal {
                return Err(RestError::BadRequest("malformed request body"));
            }
            return Err(RestError::Domain(translated));
        };
        if let Ok(chunk) = frame.into_data() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(RestError::PayloadLimitExceeded);
            }
            out.extend_from_slice(&chunk);
        }
    }
    Ok(Bytes::from(out))
}

/// Collects a bounded ingress body, transparently inflating `gzip` content.
///
/// Bodies are collected with the same byte cap first, then inflated with a
/// bounded decoder when `content_encoding` names `gzip`, so a compression
/// bomb can never exceed `max_bytes` in flight.
///
/// # Errors
///
/// Returns [`RestError::PayloadLimitExceeded`] if the collected body exceeds
/// `max_bytes` or inflation exceeds the cap (bomb).
#[cfg(feature = "compression")]
pub async fn collect_gunzipped_limited<B>(
    body: B,
    content_encoding: Option<&str>,
    max_bytes: usize,
) -> Result<Bytes, RestError>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: core::fmt::Debug,
{
    let raw = collect_limited(body, max_bytes).await?;
    let is_gzip = content_encoding.is_some_and(|enc| {
        enc.split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("gzip"))
    });
    if !is_gzip {
        return Ok(raw);
    }
    orion_codec::gzip_decompress_bounded(&raw, max_bytes)
        .map(Bytes::from)
        .map_err(|_bomb| RestError::PayloadLimitExceeded)
}

async fn poll_next_frame<B>(body: &mut B) -> Option<Result<Frame<Bytes>, B::Error>>
where
    B: Body<Data = Bytes> + Unpin,
{
    struct NextFrame<'a, B>(&'a mut B);
    impl<B: Body<Data = Bytes> + Unpin> Future for NextFrame<'_, B> {
        type Output = Option<Result<Frame<Bytes>, B::Error>>;
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            Pin::new(&mut *self.0).poll_frame(cx)
        }
    }
    NextFrame(body).await
}

/// Sovereign `hyper::rt` IO adapter wrapping `tokio::io:{AsyncRead, AsyncWrite}` without `hyper-util`.
#[derive(Debug)]
pub struct TokioIo<T>(pub T);

impl<T: AsyncRead + Unpin> hyper::rt::Read for TokioIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let mut tmp = [0_u8; 4096];
        let max = buf.remaining().min(tmp.len());
        let mut rbuf = ReadBuf::new(&mut tmp[..max]);
        match Pin::new(&mut self.0).poll_read(cx, &mut rbuf) {
            Poll::Ready(Ok(())) => {
                let filled = rbuf.filled();
                if !filled.is_empty() {
                    buf.put_slice(filled);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncWrite + Unpin> hyper::rt::Write for TokioIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Sovereign server TLS/mTLS configuration (never leaks `rustls` types).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerTlsConfig {
 /// PEM-encoded certificate chain bytes.
    pub cert_chain_pem: Vec<u8>,
 /// PEM-encoded server private key bytes.
    pub private_key_pem: Vec<u8>,
 /// Optional PEM-encoded client CA bundle enabling mTLS verification.
    pub client_ca_pem: Option<Vec<u8>>,
 /// Minimum TLS protocol version accepted by the server.
    pub min_tls_version: TlsMinVersion,
 /// Opt-in: accept TLS early data (0-RTT) when clients offer it.
    pub enable_early_data: bool,
}

/// Minimum TLS protocol version accepted by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum TlsMinVersion {
 /// Accept TLS 1.2 and above (preserves rustls default behavior).
    #[default]
    Tls12,
 /// Accept TLS 1.3 only.
    Tls13,
}

/// Slow-read / slow-drain guard for long-lived streams.
///
/// `timeout_ms == 0` disables the guard. Otherwise a chunk or drain step
/// taking `elapsed_ms >= timeout_ms` must abort the stream and free the
/// socket, `Bulkhead` slot, and cursor, including steps exempt from the
/// global `request_timeout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteChunkTimeout {
 /// Per-chunk ceiling in milliseconds (`0` disables).
    pub timeout_ms: u64,
}

impl WriteChunkTimeout {
 /// Creates a [`WriteChunkTimeout`].
    pub const fn new(timeout_ms: u64) -> Self {
        Self { timeout_ms }
    }

 /// Returns `true` when `elapsed_ms` exceeds the per-chunk ceiling.
    pub const fn should_abort(&self, elapsed_ms: u64) -> bool {
        self.timeout_ms != 0 && elapsed_ms >= self.timeout_ms
    }
}

/// Read phase guarded against slow-read abuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadPhase {
    /// Incomplete request headers.
    Header,
    /// Incomplete request body.
    Body,
}

/// Socket admission pressure reported by the connection gate.
///
/// The guard never takes or releases admission slots itself; the caller keeps
/// its existing admission guard and reports pressure from that same gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum AdmissionPressure {
    /// A socket slot is available for the stalled reader.
    #[default]
    Available,
    /// The socket budget is saturated and must be shed.
    Saturated,
}

/// Fail-closed outcome of a read-phase deadline check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadDeadlineOutcome {
    /// The phase is still within budget.
    Continue,
    /// Drop the incomplete request as a client timeout (`408`).
    AbortRequestTimeout,
    /// Shed the connection because admission is saturated (`503`).
    AbortServiceUnavailable,
}

/// Configurable header and body read ceilings for Slowloris defense.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadPhaseTimeout {
    /// Header read ceiling in milliseconds (`0` disables).
    pub read_header_timeout_ms: u64,
    /// Body read ceiling in milliseconds (`0` disables).
    pub read_body_timeout_ms: u64,
}

impl ReadPhaseTimeout {
    /// Creates a guard from independent header and body ceilings.
    #[must_use]
    pub const fn new(read_header_timeout_ms: u64, read_body_timeout_ms: u64) -> Self {
        Self {
            read_header_timeout_ms,
            read_body_timeout_ms,
        }
    }

    /// Returns the ceiling configured for `phase`.
    #[must_use]
    pub const fn ceiling_ms(&self, phase: ReadPhase) -> u64 {
        match phase {
            ReadPhase::Header => self.read_header_timeout_ms,
            ReadPhase::Body => self.read_body_timeout_ms,
        }
    }

    /// Evaluates `elapsed_ms` against the ceiling and admission pressure.
    ///
    /// A disabled ceiling never aborts. Reaching the ceiling aborts the
    /// stalled request as `408`, or sheds it as `503` when the socket budget
    /// is saturated, so a slow reader cannot retain an admission slot.
    #[must_use]
    pub const fn evaluate(
        &self,
        phase: ReadPhase,
        elapsed_ms: u64,
        pressure: AdmissionPressure,
    ) -> ReadDeadlineOutcome {
        let ceiling = self.ceiling_ms(phase);
        if ceiling == 0 || elapsed_ms < ceiling {
            return ReadDeadlineOutcome::Continue;
        }
        match pressure {
            AdmissionPressure::Available => ReadDeadlineOutcome::AbortRequestTimeout,
            AdmissionPressure::Saturated => ReadDeadlineOutcome::AbortServiceUnavailable,
        }
    }

    /// Maps a timed-out phase to the REST error the caller must emit.
    #[must_use]
    pub const fn abort_error(
        &self,
        phase: ReadPhase,
        elapsed_ms: u64,
        pressure: AdmissionPressure,
    ) -> Option<RestError> {
        match self.evaluate(phase, elapsed_ms, pressure) {
            ReadDeadlineOutcome::Continue => None,
            ReadDeadlineOutcome::AbortRequestTimeout => Some(RestError::RequestTimeout),
            ReadDeadlineOutcome::AbortServiceUnavailable => Some(RestError::ServiceUnavailable),
        }
    }
}

/// Validates and builds an internal TLS acceptor under `feature = "tls"`.
///
/// A `Tls13` minimum pins the acceptor to TLS 1.3; the default keeps rustls
/// behavior byte-for-byte.
///
/// # Errors
///
/// Returns [`RestError::TlsConfigError`] if PEM certificates, keys, or client CA fail to parse.
#[cfg(feature = "tls")]
pub fn build_tls_acceptor(cfg: &ServerTlsConfig) -> Result<tokio_rustls::TlsAcceptor, RestError> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::sync::Arc;

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cfg.cert_chain_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_e| RestError::TlsConfigError)?;
    let key = PrivateKeyDer::from_pem_slice(&cfg.private_key_pem)
        .map_err(|_e| RestError::TlsConfigError)?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let wants_verifier = match cfg.min_tls_version {
        TlsMinVersion::Tls12 => rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(tls_protocol_versions(TlsMinVersion::Tls12))
            .map_err(|_err| RestError::TlsConfigError)?,
        TlsMinVersion::Tls13 => rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(tls_protocol_versions(TlsMinVersion::Tls13))
            .map_err(|_err| RestError::TlsConfigError)?,
    };
    let mut server_cfg = if let Some(ref ca_pem) = cfg.client_ca_pem {
        let mut roots = rustls::RootCertStore::empty();
        for ca in CertificateDer::pem_slice_iter(ca_pem) {
            let der = ca.map_err(|_e| RestError::TlsConfigError)?;
            roots.add(der).map_err(|_e| RestError::TlsConfigError)?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|_e| RestError::TlsConfigError)?;
        wants_verifier
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|_e| RestError::TlsConfigError)?
    } else {
        wants_verifier
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|_e| RestError::TlsConfigError)?
    };
    // Early data stays off unless the configuration opted in
    // explicitly (replayable by construction, never a default drift).
    server_cfg.max_early_data_size = if cfg.enable_early_data { 64 * 1024 } else { 0 };
    server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg)))
}

#[cfg(feature = "tls")]
#[path = "server_pkcs12.rs"]
pub mod pkcs12_source;
#[cfg(feature = "tls")]
pub use pkcs12_source::server_tls_config_from_pkcs12;

/// Maps a sovereign minimum to rustls protocol versions.
#[cfg(feature = "tls")]
fn tls_protocol_versions(min: TlsMinVersion) -> &'static [&'static rustls::SupportedProtocolVersion] {
    static TLS12_UP: [&rustls::SupportedProtocolVersion; 2] =
        [&rustls::version::TLS12, &rustls::version::TLS13];
    static TLS13_ONLY: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS13];
    match min {
        TlsMinVersion::Tls12 => &TLS12_UP,
        TlsMinVersion::Tls13 => &TLS13_ONLY,
    }
}

#[cfg(all(test, feature = "tls"))]
mod tests {
    use super::tls_protocol_versions;
    use super::TlsMinVersion;

    #[test]
    fn minimum_version_maps_to_pinned_suites() {
        assert_eq!(
            tls_protocol_versions(TlsMinVersion::Tls12).len(),
            2,
            "default keeps both versions"
        );
        assert_eq!(
            tls_protocol_versions(TlsMinVersion::Tls13).len(),
            1,
            "strict pins TLS 1.3 only"
        );
        assert_eq!(
            TlsMinVersion::default(),
            TlsMinVersion::Tls12,
            "default preserves rustls behavior"
        );
    }

    #[test]
    fn strict_minimum_builds_acceptor() {
        use super::{ServerTlsConfig, build_tls_acceptor};

        let (cert, key) = crate::test_support::ephemeral_server_identity();
        let strict = ServerTlsConfig {
            cert_chain_pem: cert,
            private_key_pem: key,
            client_ca_pem: None,
            min_tls_version: TlsMinVersion::Tls13,
            enable_early_data: false,
        };
        assert!(
            build_tls_acceptor(&strict).is_ok(),
            "TLS 1.3-only acceptor must build"
        );
    }
}

#[cfg(test)]
mod read_timeout_tests {
    use super::{AdmissionPressure, ReadDeadlineOutcome, ReadPhase, ReadPhaseTimeout};
    use crate::error::RestError;

    #[test]
    fn slowloris_guard_fails_closed_per_phase_and_admission() {
        let guard = ReadPhaseTimeout::new(1_000, 5_000);
        assert_eq!(guard.ceiling_ms(ReadPhase::Header), 1_000);
        assert_eq!(guard.ceiling_ms(ReadPhase::Body), 5_000);
        assert_eq!(
            guard.evaluate(ReadPhase::Header, 999, AdmissionPressure::Saturated),
            ReadDeadlineOutcome::Continue,
            "within ceiling keeps reading"
        );
        assert_eq!(
            guard.abort_error(ReadPhase::Header, 1_000, AdmissionPressure::Available),
            Some(RestError::RequestTimeout),
            "slow header with free slot is a client timeout"
        );
        assert_eq!(
            guard.abort_error(ReadPhase::Body, 5_500, AdmissionPressure::Saturated),
            Some(RestError::ServiceUnavailable),
            "slow body under pressure is shed"
        );
        assert_eq!(
            guard.abort_error(ReadPhase::Body, 5_500, AdmissionPressure::Available),
            Some(RestError::RequestTimeout),
            "same slow body without pressure is a client timeout"
        );
        assert_eq!(
            guard.evaluate(ReadPhase::Body, 5_000, AdmissionPressure::Available),
            ReadDeadlineOutcome::AbortRequestTimeout,
            "exact ceiling aborts"
        );
        let disabled = ReadPhaseTimeout::new(0, 0);
        assert_eq!(
            disabled.abort_error(ReadPhase::Header, u64::MAX, AdmissionPressure::Saturated),
            None,
            "disabled ceiling never aborts"
        );
    }
}
