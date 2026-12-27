//! Blocking OAuth authorization-code token exchange over the guarded HTTP client.
//!
//! The sans-io flow state lives in [`orion_auth::PendingGrantStore`]; this
//! adapter performs only the bounded `POST` to the configured token endpoint.
//! Redirects are never followed: the client rejects any non-200 response,
//! including `3xx`, and every transport or provider error collapses to
//! [`AccessFailure::Unauthorized`] so response bodies, `error_description`,
//! and `Authorization` headers never leak through the anti-oracle surface.

use std::sync::Arc;

use orion_auth::{AccessFailure, GrantExchange, GrantTokenSet};
use orion_client::client::{ClientTarget, OutboundHttpClient};
use orion_client::request_descriptor::percent_encode;

const MAX_RESPONSE_BYTES: u64 = 65_536;
const EXCHANGE_TIMEOUT_MS: u64 = 10_000;

/// Performs the OAuth token-endpoint exchange through a guarded blocking client.
#[derive(Clone)]
pub struct RemoteGrantExchanger {
    client: Arc<OutboundHttpClient>,
    authorization: Option<String>,
    max_response_bytes: u64,
    timeout_ms: u64,
}

impl std::fmt::Debug for RemoteGrantExchanger {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RemoteGrantExchanger")
            .field("authorization", &self.authorization.is_some())
            .field("max_response_bytes", &self.max_response_bytes)
            .field("timeout_ms", &self.timeout_ms)
            .finish_non_exhaustive()
    }
}

impl RemoteGrantExchanger {
    /// Creates an exchanger with a 64 KiB response cap and 10 s timeout.
    #[must_use]
    pub fn new(client: Arc<OutboundHttpClient>) -> Self {
        Self {
            client,
            authorization: None,
            max_response_bytes: MAX_RESPONSE_BYTES,
            timeout_ms: EXCHANGE_TIMEOUT_MS,
        }
    }

    /// Sets the provider `Authorization` header value (client credentials).
    #[must_use]
    pub fn with_authorization(mut self, authorization: impl Into<String>) -> Self {
        self.authorization = Some(authorization.into());
        self
    }

    /// Overrides the response byte cap and request timeout.
    #[must_use]
    pub const fn with_limits(mut self, max_response_bytes: u64, timeout_ms: u64) -> Self {
        self.max_response_bytes = max_response_bytes;
        self.timeout_ms = timeout_ms;
        self
    }

    /// Posts the authorization-code grant to the provider token endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Unauthorized`] for malformed exchange inputs,
    /// transport failures, non-200 responses (including redirects), or invalid
    /// token payloads. Provider error details are never surfaced.
    pub fn exchange(&self, exchange: &GrantExchange) -> Result<GrantTokenSet, AccessFailure> {
        let fields = [
            ("grant_type", "authorization_code"),
            ("code", exchange.code()),
            ("redirect_uri", exchange.redirect_uri()),
            ("client_id", exchange.client_id()),
            ("code_verifier", exchange.code_verifier()),
        ];
        if fields.iter().any(|(_, value)| {
            value.is_empty() || value.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
        }) || exchange.token_endpoint().is_empty()
            || exchange.token_endpoint().bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
        {
            return Err(AccessFailure::Unauthorized);
        }
        let mut body = String::new();
        for (index, (name, value)) in fields.iter().enumerate() {
            if index > 0 {
                body.push('&');
            }
            body.push_str(name);
            body.push('=');
            body.push_str(&percent_encode(value));
        }
        let mut headers = vec![(
            String::from("content-type"),
            String::from("application/x-www-form-urlencoded"),
        )];
        if let Some(authorization) = &self.authorization {
            headers.push((String::from("authorization"), authorization.clone()));
        }
        let target = ClientTarget::Url(String::from(exchange.token_endpoint()));
        let bytes = self
            .client
            .fetch_method(
                &target,
                "POST",
                body.as_bytes(),
                &headers,
                self.max_response_bytes,
                self.timeout_ms,
            )
            .map_err(|_err| AccessFailure::Unauthorized)?;
        GrantTokenSet::from_json(&bytes).map_err(|_err| AccessFailure::Unauthorized)
    }
}
