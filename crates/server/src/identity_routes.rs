//! Opt-in identity HTTP adapter serving register, login, refresh, logout and profile endpoints.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use orion_auth::{AccessFailure, LoginAttemptPort, LoginLockout, TokenIssuer};
use orion_codec::JsonValue;
use orion_contracts::{DomainError, ErrorKind, OperationInvoker};
use orion_crypto::{ct_eq, sha256};

#[path = "identity_codec.rs"]
mod codec;

use codec::{
    ACTION_LOGIN, ACTION_LOGOUT, ACTION_ME, ACTION_REFRESH, ACTION_REGISTER, IdentityState,
    error_reply, extract_bearer, json_reply, now_pair, opt_roles, parse_object, req_str,
    resolve_action,
};

pub use crate::identity_store::{IdentityConfig, RegistrationClaimsPolicy};
use crate::identity_store::{IdentityStore, IdentityUser, PasswordHashGenerator, normalize_prefix};
use orion_mux::mux::{HttpAdapterResponse, HttpProtocolAdapter, MatchPriority};

/// Coordinates user registration, login lockout, session issuance and refresh rotation.
pub struct IdentityService {
    store: Arc<dyn IdentityStore>,
    hasher: Arc<dyn PasswordHashGenerator>,
    issuer: TokenIssuer,
    state: Mutex<IdentityState>,
    config: IdentityConfig,
}

impl std::fmt::Debug for IdentityService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityService")
            .field("route_prefix", &self.config.route_prefix)
            .field("access_ttl_secs", &self.config.access_ttl_secs)
            .finish_non_exhaustive()
    }
}

impl IdentityService {
    /// Creates an identity service backed by `store`, `hasher`, `issuer` and `config`.
    #[must_use]
    pub fn new(
        store: Arc<dyn IdentityStore>,
        hasher: Arc<dyn PasswordHashGenerator>,
        issuer: TokenIssuer,
        config: IdentityConfig,
    ) -> Self {
        let mut config = config;
        config.route_prefix = normalize_prefix(&config.route_prefix);
        let lockout = LoginLockout::new(
            config.max_login_attempts,
            config.lockout_window_ms,
            config.lockout_duration_ms,
        );
        Self::with_lockout_port(store, hasher, issuer, config, Box::new(lockout))
    }

    /// Creates an identity service injecting a custom [`LoginAttemptPort`].
    #[must_use]
    pub fn with_lockout_port(
        store: Arc<dyn IdentityStore>,
        hasher: Arc<dyn PasswordHashGenerator>,
        issuer: TokenIssuer,
        mut config: IdentityConfig,
        lockout: Box<dyn LoginAttemptPort>,
    ) -> Self {
        config.route_prefix = normalize_prefix(&config.route_prefix);
        Self {
            store,
            hasher,
            issuer,
            state: Mutex::new(IdentityState::new(&config, lockout)),
            config,
        }
    }

    /// Injects the entropy source used for session, family, and token identifiers.
    ///
    /// When installed, every identifier is derived exclusively from this
    /// source (no system clock or RNG is consulted). Without it, the service
    /// falls back to its documented process-seeded HMAC chain.
    #[must_use]
    pub fn with_entropy(self, entropy: Box<dyn orion_contracts::EntropySource + Send>) -> Self {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entropy = Some(entropy);
        self
    }

    /// Handles an incoming HTTP request if `(method, path)` matches a mounted identity endpoint.
    pub fn handle_http(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
    ) -> Option<HttpAdapterResponse> {
        let action = resolve_action(&self.config.route_prefix, method, path)?;
        let reply = match action {
            ACTION_REGISTER => self.handle_register(body),
            ACTION_LOGIN => self.handle_login(body),
            ACTION_REFRESH => self.handle_refresh(body),
            ACTION_LOGOUT => self.handle_logout(body, headers),
            ACTION_ME => self.handle_me(headers),
            _ => return None,
        };
        Some(reply)
    }

    fn handle_register(&self, body: &[u8]) -> HttpAdapterResponse {
        let Ok(map) = parse_object(body) else {
            return error_reply(400, "IDENTITY_INVALID_INPUT", "invalid registration payload");
        };
        let (Some(username), Some(password)) =
            (req_str(&map, "username"), req_str(&map, "password"))
        else {
            return error_reply(
                400,
                "IDENTITY_INVALID_INPUT",
                "username and password are required",
            );
        };
        let (roles, tenant_id) = match self.config.registration_claims {
            RegistrationClaimsPolicy::ServerDefaults => (self.config.default_roles.clone(), None),
            RegistrationClaimsPolicy::AllowClientClaims => {
                let Ok(roles) = opt_roles(&map) else {
                    return error_reply(400, "IDENTITY_INVALID_INPUT", "invalid roles list");
                };
                let tenant_id = match map.get("tenant_id") {
                    None | Some(JsonValue::Null) => None,
                    Some(JsonValue::String(s)) if !s.is_empty() => Some(s.clone()),
                    _ => return error_reply(400, "IDENTITY_INVALID_INPUT", "invalid tenant_id"),
                };
                (roles, tenant_id)
            }
        };
        let Ok(password_hash) = self.hasher.hash_password(password) else {
            return error_reply(500, "IDENTITY_INTERNAL", "password hashing failed");
        };
        let subject_id = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .next_id("usr");
        let user = IdentityUser {
            subject_id: subject_id.clone(),
            username: String::from(username),
            password_hash,
            roles,
            tenant_id,
        };
        match self.store.create_user(user) {
            Ok(()) => json_reply(
                201,
                BTreeMap::from([
                    (String::from("subject_id"), JsonValue::String(subject_id)),
                    (
                        String::from("username"),
                        JsonValue::String(String::from(username)),
                    ),
                ]),
            ),
            Err(err) if err.kind() == ErrorKind::Conflict => error_reply(
                409,
                "IDENTITY_USERNAME_TAKEN",
                "username already registered",
            ),
            Err(_) => error_reply(500, "IDENTITY_STORE_ERROR", "registration failed"),
        }
    }

    fn handle_login(&self, body: &[u8]) -> HttpAdapterResponse {
        let Ok(map) = parse_object(body) else {
            return error_reply(400, "IDENTITY_INVALID_INPUT", "invalid login payload");
        };
        let (Some(username), Some(password)) =
            (req_str(&map, "username"), req_str(&map, "password"))
        else {
            return error_reply(
                400,
                "IDENTITY_INVALID_INPUT",
                "username and password are required",
            );
        };
        let (now_secs, now_ms) = now_pair();
        if self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .lockout
            .check(username, now_ms)
            .is_err()
        {
            return error_reply(429, "IDENTITY_ACCOUNT_LOCKED", "account temporarily locked");
        }
        let Ok(user_opt) = self.store.find_by_username(username) else {
            return error_reply(500, "IDENTITY_STORE_ERROR", "identity lookup failed");
        };
        let Some(user) = user_opt else {
            self.hasher.dummy_verify(password);
            self.state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .lockout
                .record_failure(username, now_ms);
            return error_reply(401, "IDENTITY_INVALID_CREDENTIALS", "invalid credentials");
        };
        let (valid, _) = self.hasher.verify(password, &user.password_hash);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !valid {
            state.lockout.record_failure(username, now_ms);
            return error_reply(401, "IDENTITY_INVALID_CREDENTIALS", "invalid credentials");
        }
        state.lockout.record_success(username);
        state.prune_expired_tokens(now_secs);
        let session_id = state.next_id("ses");
        let family_id = state.next_id("fam");
        let jti = state.next_id("rt");
        if state
            .sessions
            .create(&session_id, &user.subject_id, now_secs)
            .is_err()
        {
            return error_reply(500, "IDENTITY_INTERNAL", "session creation failed");
        }
        state
            .families
            .create_family(&family_id, &user.subject_id, &jti);
        state
            .family_sessions
            .insert(family_id.clone(), session_id.clone());
        state.family_active_jti.insert(family_id.clone(), jti.clone());
        state
            .session_families
            .insert(session_id.clone(), family_id.clone());
        state.issue_tokens_reply(
            &self.issuer,
            self.config.access_ttl_secs,
            &user,
            &session_id,
            &format!("{family_id}.{jti}"),
            now_secs,
        )
    }

    fn handle_refresh(&self, body: &[u8]) -> HttpAdapterResponse {
        let Ok(map) = parse_object(body) else {
            return error_reply(400, "IDENTITY_INVALID_INPUT", "invalid refresh payload");
        };
        let Some((family_id, presented_jti)) = req_str(&map, "refresh_token")
            .and_then(|t| t.split_once('.'))
            .filter(|(f, j)| !f.is_empty() && !j.is_empty())
        else {
            return error_reply(400, "IDENTITY_INVALID_INPUT", "refresh_token is required");
        };
        let now_secs = now_pair().0;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.prune_expired_tokens(now_secs);
        let Some(session_id) = state.family_sessions.get(family_id).cloned() else {
            return error_reply(401, "IDENTITY_INVALID_REFRESH", "invalid refresh token");
        };
        let next_jti = state.next_id("rt");
        let subject_id = match state.families.rotate(family_id, presented_jti, &next_jti) {
            Ok(sub) => sub,
            Err(AccessFailure::ReplayDetected) => {
                state.revoke_session_and_family(&session_id);
                return error_reply(401, "IDENTITY_REFRESH_REUSE", "refresh token reuse detected");
            }
            Err(_) => {
                return error_reply(401, "IDENTITY_INVALID_REFRESH", "invalid refresh token");
            }
        };
        if state.sessions.touch(&session_id, now_secs).is_err() {
            state.revoke_session_and_family(&session_id);
            return error_reply(401, "IDENTITY_SESSION_EXPIRED", "session expired");
        }
        state.family_active_jti.insert(String::from(family_id), next_jti.clone());
        let Ok(Some(user)) = self.store.find_by_subject(&subject_id) else {
            state.revoke_session_and_family(&session_id);
            return error_reply(401, "IDENTITY_INVALID_REFRESH", "unknown subject");
        };
        state.issue_tokens_reply(
            &self.issuer,
            self.config.access_ttl_secs,
            &user,
            &session_id,
            &format!("{family_id}.{next_jti}"),
            now_secs,
        )
    }

    fn handle_logout(&self, body: &[u8], headers: &BTreeMap<String, String>) -> HttpAdapterResponse {
        let now_secs = now_pair().0;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.prune_expired_tokens(now_secs);
        if let Some(bearer) = extract_bearer(headers)
            && self.issuer.verify(bearer, "access", now_secs).is_ok()
            && let Some((session_id, _)) = state.token_sessions.get(&sha256(bearer.as_bytes())).cloned()
        {
            state.revoke_session_and_family(&session_id);
            return json_reply(
                200,
                BTreeMap::from([(String::from("revoked"), JsonValue::Bool(true))]),
            );
        }
        if !body.is_empty()
            && let Ok(map) = parse_object(body)
            && let Some((family_id, presented_jti)) = req_str(&map, "refresh_token")
                .and_then(|t| t.split_once('.'))
                .filter(|(f, j)| !f.is_empty() && !j.is_empty())
            && let Some(session_id) = state.family_sessions.get(family_id).cloned()
            && let Some(active_jti) = state.family_active_jti.get(family_id)
            && ct_eq(active_jti.as_bytes(), presented_jti.as_bytes())
        {
            state.revoke_session_and_family(&session_id);
            return json_reply(
                200,
                BTreeMap::from([(String::from("revoked"), JsonValue::Bool(true))]),
            );
        }
        error_reply(401, "IDENTITY_UNAUTHORIZED", "active bearer or valid refresh token required")
    }

    fn handle_me(&self, headers: &BTreeMap<String, String>) -> HttpAdapterResponse {
        let Some(bearer) = extract_bearer(headers) else {
            return error_reply(401, "IDENTITY_UNAUTHORIZED", "missing bearer token");
        };
        let now_secs = now_pair().0;
        let Ok(claims) = self.issuer.verify(bearer, "access", now_secs) else {
            return error_reply(401, "IDENTITY_UNAUTHORIZED", "invalid access token");
        };
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.prune_expired_tokens(now_secs);
            let Some((session_id, _)) = state
                .token_sessions
                .get(&sha256(bearer.as_bytes()))
                .cloned()
            else {
                return error_reply(
                    401,
                    "IDENTITY_SESSION_REVOKED",
                    "session is no longer active",
                );
            };
            if state.sessions.touch(&session_id, now_secs).is_err() {
                state.revoke_session_and_family(&session_id);
                return error_reply(
                    401,
                    "IDENTITY_SESSION_REVOKED",
                    "session is no longer active",
                );
            }
        }
        let Ok(Some(user)) = self.store.find_by_subject(&claims.sub) else {
            return error_reply(401, "IDENTITY_UNAUTHORIZED", "unknown subject");
        };
        let mut out = BTreeMap::from([
            (
                String::from("subject_id"),
                JsonValue::String(user.subject_id),
            ),
            (String::from("username"), JsonValue::String(user.username)),
            (
                String::from("roles"),
                JsonValue::Array(user.roles.into_iter().map(JsonValue::String).collect()),
            ),
        ]);
        if let Some(tenant) = user.tenant_id {
            out.insert(String::from("tenant_id"), JsonValue::String(tenant));
        }
        json_reply(200, out)
    }
}

/// Mounts [`IdentityService`] as an [`HttpProtocolAdapter`] on [`crate::ProtocolMux`].
#[derive(Debug, Clone)]
pub struct IdentityAdapter {
    service: Arc<IdentityService>,
}

impl IdentityAdapter {
    /// Wraps `service` as an HTTP mux adapter.
    #[must_use]
    pub const fn new(service: Arc<IdentityService>) -> Self {
        Self { service }
    }
}

static DEFAULT_ROUTES: [(&str, &str); 5] = [
    ("POST", "/auth/register"),
    ("POST", "/auth/login"),
    ("POST", "/auth/refresh"),
    ("POST", "/auth/logout"),
    ("GET", "/auth/me"),
];

impl HttpProtocolAdapter for IdentityAdapter {
    fn name(&self) -> &'static str {
        "identity"
    }

    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
        if resolve_action(&self.service.config.route_prefix, method, path).is_some() {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }

    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        if self.service.config.route_prefix == "/auth" {
            &DEFAULT_ROUTES
        } else {
            &[]
        }
    }

    fn handle_http(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        self.service.handle_http(method, path, body, headers).map(Ok)
    }
}
