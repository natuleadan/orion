//! TLS, HTTP/2 settings and streaming-hub extensions on [`AppBuilder`].

#[cfg(all(feature = "rest", feature = "tls"))]
use orion_contracts::{DomainError, ErrorKind};

use crate::builder::AppBuilder;
use crate::h2_settings::H2Settings;

impl AppBuilder {
    /// Installs the opt-in identity HTTP routes (`/register`, `/login`, `/refresh`, `/logout`, `/me`).
    #[cfg(feature = "auth")]
    #[must_use]
    pub fn with_identity_service(
        mut self,
        service: std::sync::Arc<crate::identity_routes::IdentityService>,
    ) -> Self {
        self.extra_http
            .push(Box::new(crate::identity_routes::IdentityAdapter::new(service)));
        self
    }

    /// Configures explicit HTTP/2 frame, flow-control and keep-alive settings
    /// for both cleartext `h2c` and TLS ALPN `h2` connections.
    #[must_use]
    pub const fn with_h2_settings(mut self, settings: H2Settings) -> Self {
        self.h2_settings = settings;
        self
    }

    /// Attaches an additive `O(1)` streaming operation invoker for chunked HTTP/1.1 responses.
    #[must_use]
    pub fn with_streaming_invoker<T>(mut self, invoker: std::sync::Arc<T>) -> Self
    where
        T: orion_contracts::StreamingOperationInvoker + 'static,
    {
        if self.invoker.is_none() {
            self.invoker = Some(std::sync::Arc::<T>::clone(&invoker));
        }
        self.streaming_invoker = Some(crate::route_policies::StreamingInvokerSlot(invoker));
        self
    }

    /// Attaches PEM certificate and private key material for `BindAddress::Udp` HTTP/3 serving.
    #[cfg(feature = "http3")]
    #[must_use]
    pub fn with_h3_tls_pem(mut self, cert_pem: Vec<u8>, key_pem: Vec<u8>) -> Self {
        self.h3_tls = Some((cert_pem, key_pem));
        self
    }

    /// Attaches a live-reloadable TLS acceptor so `BindAddress::Tcp` terminates TLS
    /// and dispatches ALPN `h2` or HTTP/1.1 accordingly.
    #[cfg(all(feature = "rest", feature = "tls"))]
    #[must_use]
    pub fn with_tls_acceptor(
        mut self,
        acceptor: orion_transport_rest::ReloadableTlsAcceptor,
    ) -> Self {
        self.tls = Some(acceptor);
        self
    }

    /// Installs a live [`crate::sse_hub::SseHub`] serving `GET` event streams, replay and channel limits.
    #[cfg(feature = "rest-formats")]
    #[must_use]
    pub fn with_sse_hub(mut self, hub: std::sync::Arc<crate::sse_hub::SseHub>) -> Self {
        self.sse_hub = Some(hub);
        self
    }

    /// Validates `config` and attaches a TLS acceptor to the composition root.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`) when certificate or key PEM parsing fails.
    #[cfg(all(feature = "rest", feature = "tls"))]
    pub fn with_tls_config(
        mut self,
        config: &orion_transport_rest::ServerTlsConfig,
    ) -> Result<Self, DomainError> {
        let acceptor = orion_transport_rest::ReloadableTlsAcceptor::new(config).map_err(|_err| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "TLS_CONFIG_INVALID",
                "invalid TLS server configuration",
            )
        })?;
        self.tls = Some(acceptor);
        Ok(self)
    }
}
