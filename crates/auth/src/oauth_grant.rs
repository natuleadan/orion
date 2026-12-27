//! Sans-io OAuth authorization-code flow state and token response parsing.
//!
//! The caller owns the HTTP exchange; this module builds the authorization URL,
//! keeps a bounded single-use `state` + PKCE pending store, consumes callbacks
//! atomically, and parses the provider token response with strict limits.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use orion_codec::{JsonLimits, JsonValue, parse_json_with_limits};
use orion_contracts::EntropySource;
use orion_crypto::ct_eq;

use crate::error::AccessFailure;
use crate::pkce::{PkceChallenge, validate_oauth_state};

const MAX_PENDING_GRANTS: usize = 1_024;
const MAX_TOKEN_RESPONSE_BYTES: usize = 65_536;
const MAX_TOKEN_FIELD_BYTES: usize = 8_192;
const MAX_SCOPE_BYTES: usize = 4_096;

/// OAuth provider endpoints and fixed redirect configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthGrantConfig {
    /// Authorization endpoint URL.
    pub authorization_endpoint: String,
    /// Token endpoint URL used by the HTTP exchange adapter.
    pub token_endpoint: String,
    /// Registered client identifier.
    pub client_id: String,
    /// Exact registered redirect URI (never overridden by callbacks).
    pub redirect_uri: String,
    /// Optional space-delimited scopes.
    pub scopes: Vec<String>,
}

impl OAuthGrantConfig {
    /// Creates a grant configuration.
    #[must_use]
    pub fn new(
        authorization_endpoint: impl Into<String>,
        token_endpoint: impl Into<String>,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            authorization_endpoint: authorization_endpoint.into(),
            token_endpoint: token_endpoint.into(),
            client_id: client_id.into(),
            redirect_uri: redirect_uri.into(),
            scopes: Vec::new(),
        }
    }

    /// Sets the requested scopes.
    #[must_use]
    pub fn with_scopes(mut self, scopes: &[&str]) -> Self {
        self.scopes = scopes.iter().map(|scope| (*scope).to_string()).collect();
        self
    }

    fn validate(&self) -> Result<(), AccessFailure> {
        if self.authorization_endpoint.is_empty()
            || self.token_endpoint.is_empty()
            || self.client_id.is_empty()
            || self.redirect_uri.is_empty()
            || [
                &self.authorization_endpoint,
                &self.redirect_uri,
                &self.token_endpoint,
                &self.client_id,
            ]
            .iter()
            .any(|value| value.bytes().any(|byte| byte <= 0x20 || byte == 0x7f))
            || self.scopes.iter().any(|scope| scope.bytes().any(|byte| byte <= 0x20 || byte == 0x7f))
        {
            return Err(AccessFailure::InvalidInput);
        }
        Ok(())
    }
}

/// Parameters needed to exchange an authorization code for tokens.
pub struct GrantExchange {
    code: String,
    redirect_uri: String,
    client_id: String,
    token_endpoint: String,
    code_verifier: String,
}

impl GrantExchange {
    /// Authorization code returned to the callback.
    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }
    /// Exact redirect URI registered in the provider.
    #[must_use]
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }
    /// Client identifier for the token request.
    #[must_use]
    pub fn client_id(&self) -> &str {
        &self.client_id
    }
    /// Provider token endpoint.
    #[must_use]
    pub fn token_endpoint(&self) -> &str {
        &self.token_endpoint
    }
    /// PKCE verifier kept client-side for this exchange.
    #[must_use]
    pub fn code_verifier(&self) -> &str {
        &self.code_verifier
    }
}

impl core::fmt::Debug for GrantExchange {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("GrantExchange")
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("code", &"[REDACTED]")
            .field("code_verifier", &"[REDACTED]")
            .finish()
    }
}

/// Parsed token endpoint response with bounded fields and redacted formatting.
#[derive(Clone, PartialEq, Eq)]
pub struct GrantTokenSet {
    access_token: String,
    refresh_token: Option<String>,
    token_type: String,
    expires_in: Option<u64>,
    scope: Option<String>,
}

impl GrantTokenSet {
    /// Parses a token response with byte, field, and type limits.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Unauthorized`] when the payload is oversized,
    /// malformed, or lacks a non-empty `access_token`/`token_type`.
    pub fn from_json(bytes: &[u8]) -> Result<Self, AccessFailure> {
        if bytes.is_empty() || bytes.len() > MAX_TOKEN_RESPONSE_BYTES {
            return Err(AccessFailure::Unauthorized);
        }
        let text = core::str::from_utf8(bytes).map_err(|_err| AccessFailure::Unauthorized)?;
        let root = parse_json_with_limits(
            text,
            JsonLimits {
                max_depth: 8,
                max_bytes: MAX_TOKEN_RESPONSE_BYTES,
                reject_duplicate_keys: true,
            },
        )
        .map_err(|_err| AccessFailure::Unauthorized)?;
        let JsonValue::Object(map) = &root else {
            return Err(AccessFailure::Unauthorized);
        };
        let access_token = required_token(map, "access_token")?;
        let token_type = required_field(map, "token_type", 64)?;
        let refresh_token = match map.get("refresh_token") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(value)) if !value.is_empty() && value.len() <= MAX_TOKEN_FIELD_BYTES => Some(value.clone()),
            _ => return Err(AccessFailure::Unauthorized),
        };
        let expires_in = match map.get("expires_in") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Integer(value)) if *value >= 0 => Some(u64::try_from(*value).map_err(|_err| AccessFailure::Unauthorized)?),
            _ => return Err(AccessFailure::Unauthorized),
        };
        let scope = match map.get("scope") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(value)) if value.len() <= MAX_SCOPE_BYTES => Some(value.clone()),
            _ => return Err(AccessFailure::Unauthorized),
        };
        Ok(Self { access_token, refresh_token, token_type, expires_in, scope })
    }

    /// Returns the access token.
    #[must_use]
    pub fn access_token(&self) -> &str {
        &self.access_token
    }
    /// Returns the optional refresh token.
    #[must_use]
    pub fn refresh_token(&self) -> Option<&str> {
        self.refresh_token.as_deref()
    }
    /// Returns the token type.
    #[must_use]
    pub fn token_type(&self) -> &str {
        &self.token_type
    }
    /// Returns the optional expiration in seconds.
    #[must_use]
    pub const fn expires_in(&self) -> Option<u64> {
        self.expires_in
    }
    /// Returns the optional granted scope.
    #[must_use]
    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }
}

impl core::fmt::Debug for GrantTokenSet {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("GrantTokenSet")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &self.refresh_token.as_ref().map(|_| "[REDACTED]"))
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

fn required_field(
    map: &BTreeMap<String, JsonValue>,
    name: &str,
    max_len: usize,
) -> Result<String, AccessFailure> {
    match map.get(name) {
        Some(JsonValue::String(value)) if !value.is_empty() && value.len() <= max_len => Ok(value.clone()),
        _ => Err(AccessFailure::Unauthorized),
    }
}

fn required_token(
    map: &BTreeMap<String, JsonValue>,
    name: &str,
) -> Result<String, AccessFailure> {
    let value = required_field(map, name, MAX_TOKEN_FIELD_BYTES)?;
    if value.bytes().any(|byte| byte < 0x21 || byte == 0x7f) {
        return Err(AccessFailure::Unauthorized);
    }
    Ok(value)
}

struct PendingGrant {
    redirect_uri: String,
    token_endpoint: String,
    client_id: String,
    pkce: PkceChallenge,
    expires_at_ms: u64,
}

/// Bounded pending authorization store with single-use `state` values.
pub struct PendingGrantStore {
    pending: BTreeMap<String, PendingGrant>,
    consumed: BTreeMap<String, u64>,
    max_entries: usize,
}

impl core::fmt::Debug for PendingGrantStore {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PendingGrantStore")
            .field("pending", &self.pending.len())
            .field("consumed", &self.consumed.len())
            .field("max_entries", &self.max_entries)
            .finish()
    }
}

impl Default for PendingGrantStore {
    fn default() -> Self {
        Self::new(MAX_PENDING_GRANTS)
    }
}

impl PendingGrantStore {
    /// Creates an empty store with a bounded capacity (`0` clamps to `1`).
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            pending: BTreeMap::new(),
            consumed: BTreeMap::new(),
            max_entries: max_entries.max(1),
        }
    }

    /// Returns the number of pending grants and consumed state markers.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.pending.len() + self.consumed.len()
    }

    /// Starts a flow, returning the authorization URL to redirect the user to.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::InvalidInput`] for an invalid configuration and
    /// [`AccessFailure::Unauthorized`] if entropy or state generation fails.
    pub fn begin(
        &mut self,
        config: &OAuthGrantConfig,
        entropy: &mut impl EntropySource,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<String, AccessFailure> {
        config.validate()?;
        self.prune(now_ms);
        while self.tracked() >= self.max_entries {
            let victim = self
                .pending
                .iter()
                .min_by_key(|(state, grant)| (grant.expires_at_ms, state.as_str()))
                .map(|(state, _)| state.clone())
                .or_else(|| {
                    self.consumed
                        .iter()
                        .min_by_key(|(state, expiry)| (**expiry, state.as_str()))
                        .map(|(state, _)| state.clone())
                });
            let Some(victim) = victim else {
                break;
            };
            if self.pending.remove(&victim).is_none() {
                self.consumed.remove(&victim);
            }
        }
        let mut state_bytes = [0_u8; 32];
        entropy.fill_bytes(&mut state_bytes);
        let state = crate::b64url_encode(&state_bytes);
        let mut seed = [0_u8; 32];
        entropy.fill_bytes(&mut seed);
        let pkce = PkceChallenge::from_seed(&seed);
        let challenge = String::from(pkce.challenge());
        let expires_at_ms = now_ms.saturating_add(ttl_ms.max(1));
        self.pending.insert(
            state.clone(),
            PendingGrant {
                redirect_uri: config.redirect_uri.clone(),
                token_endpoint: config.token_endpoint.clone(),
                client_id: config.client_id.clone(),
                pkce,
                expires_at_ms,
            },
        );
        Ok(authorization_url(config, &state, &challenge))
    }

    /// Consumes a callback atomically and returns the exchange parameters.
    ///
    /// The state is consumed before redirect/code validation so a state can
    /// never be replayed after any callback attempt. Unknown state is
    /// [`AccessFailure::Unauthorized`], a reused state is
    /// [`AccessFailure::ReplayDetected`], and an expired pending grant is
    /// [`AccessFailure::TokenExpired`].
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Unauthorized`], [`AccessFailure::ReplayDetected`],
    /// [`AccessFailure::TokenExpired`], or [`AccessFailure::InvalidInput`].
    pub fn complete_callback(
        &mut self,
        config: &OAuthGrantConfig,
        state: Option<&str>,
        redirect_uri: Option<&str>,
        code: Option<&str>,
        error: Option<&str>,
        now_ms: u64,
    ) -> Result<GrantExchange, AccessFailure> {
        config.validate()?;
        let presented = state.filter(|value| !value.is_empty()).ok_or(AccessFailure::Unauthorized)?;
        if self
            .consumed
            .keys()
            .any(|known| known.len() == presented.len() && ct_eq(known.as_bytes(), presented.as_bytes()))
        {
            return Err(AccessFailure::ReplayDetected);
        }
        let matched = self
            .pending
            .keys()
            .find(|known| validate_oauth_state(known, presented))
            .cloned()
            .ok_or(AccessFailure::Unauthorized)?;
        let grant = self.pending.remove(&matched).ok_or(AccessFailure::Unauthorized)?;
        self.consumed.insert(matched, grant.expires_at_ms);
        if now_ms >= grant.expires_at_ms {
            return Err(AccessFailure::TokenExpired);
        }
        let presented_redirect = redirect_uri.ok_or(AccessFailure::InvalidInput)?;
        if presented_redirect.len() != grant.redirect_uri.len()
            || !ct_eq(presented_redirect.as_bytes(), grant.redirect_uri.as_bytes())
            || presented_redirect.len() != config.redirect_uri.len()
            || !ct_eq(presented_redirect.as_bytes(), config.redirect_uri.as_bytes())
        {
            return Err(AccessFailure::InvalidInput);
        }
        if error.is_some_and(|value| !value.is_empty()) {
            return Err(AccessFailure::Unauthorized);
        }
        let code = code.filter(|value| !value.is_empty()).ok_or(AccessFailure::InvalidInput)?;
        Ok(GrantExchange {
            code: code.to_string(),
            redirect_uri: grant.redirect_uri,
            client_id: grant.client_id,
            token_endpoint: grant.token_endpoint,
            code_verifier: grant.pkce.verifier().to_string(),
        })
    }

    fn prune(&mut self, now_ms: u64) {
        self.pending.retain(|_, grant| now_ms < grant.expires_at_ms);
        self.consumed.retain(|_, expiry| now_ms < *expiry);
    }
}

fn percent_encode_component(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

fn authorization_url(config: &OAuthGrantConfig, state: &str, challenge: &str) -> String {
    let separator = if config.authorization_endpoint.contains('?') { '&' } else { '?' };
    let mut url = format!(
        "{}{}response_type=code&client_id={}&redirect_uri={}&state={}&code_challenge={}&code_challenge_method=S256",
        config.authorization_endpoint,
        separator,
        percent_encode_component(&config.client_id),
        percent_encode_component(&config.redirect_uri),
        percent_encode_component(state),
        percent_encode_component(challenge),
    );
    if !config.scopes.is_empty() {
        url.push_str("&scope=");
        url.push_str(&percent_encode_component(&config.scopes.join(" ")));
    }
    url
}
