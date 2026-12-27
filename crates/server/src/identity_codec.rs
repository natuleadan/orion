//! JSON request helpers, response formatting and internal state for [`super::IdentityService`].

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_auth::{LoginAttemptPort, RefreshFamilyStore, SessionVaultPort, TokenClaims, TokenIssuer, VolatileSessionStore};
use orion_codec::{JsonValue, parse_json, to_json_string};
use orion_crypto::{encode_base64url, hmac_sha256, sha256};

use crate::identity_store::{IdentityConfig, IdentityUser};
use orion_mux::mux::HttpAdapterResponse;

pub(crate) const ACTION_REGISTER: &str = "register";
pub(crate) const ACTION_LOGIN: &str = "login";
pub(crate) const ACTION_REFRESH: &str = "refresh";
pub(crate) const ACTION_LOGOUT: &str = "logout";
pub(crate) const ACTION_ME: &str = "me";

pub(crate) struct IdentityState {
    pub(crate) sessions: VolatileSessionStore,
    pub(crate) families: RefreshFamilyStore,
    pub(crate) lockout: Box<dyn LoginAttemptPort>,
    pub(crate) family_sessions: BTreeMap<String, String>,
    pub(crate) family_active_jti: BTreeMap<String, String>,
    pub(crate) session_families: BTreeMap<String, String>,
    pub(crate) token_sessions: BTreeMap<[u8; 32], (String, u64)>,
    seed_key: [u8; 32],
    pub(crate) seq: u64,
    pub(crate) entropy: Option<Box<dyn orion_contracts::EntropySource + Send>>,
}

impl IdentityState {
    pub(crate) fn new(config: &IdentityConfig, lockout: Box<dyn LoginAttemptPort>) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |elapsed| elapsed.as_nanos());
        let mut init = Vec::with_capacity(48);
        init.extend_from_slice(&nanos.to_le_bytes());
        for lane in 0..4_u64 {
            init.extend_from_slice(&RandomState::new().hash_one(lane).to_le_bytes());
        }
        let seed_key = sha256(&init);
        let max_sessions = if config.max_sessions == 0 { 4_096 } else { config.max_sessions };
        let max_per_subject = if config.max_sessions_per_subject == 0 { 64 } else { config.max_sessions_per_subject };
        let sessions = VolatileSessionStore::new(config.refresh_ttl_secs, config.refresh_ttl_secs)
            .with_max_entries(max_sessions)
            .with_max_sessions_per_subject(max_per_subject);
        Self {
            sessions,
            families: RefreshFamilyStore::default(),
            lockout,
            family_sessions: BTreeMap::new(),
            family_active_jti: BTreeMap::new(),
            session_families: BTreeMap::new(),
            token_sessions: BTreeMap::new(),
            seed_key,
            seq: 0,
            entropy: None,
        }
    }

    pub(crate) fn next_id(&mut self, prefix: &str) -> String {
        if let Some(entropy) = self.entropy.as_mut() {
            let mut bytes = [0_u8; 24];
            entropy.fill_bytes(&mut bytes);
            return format!("{prefix}_{}", encode_base64url(&bytes));
        }
        self.seq = self.seq.saturating_add(1);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |elapsed| elapsed.as_nanos());
        let mix = RandomState::new().hash_one(self.seq);
        let mut msg = Vec::with_capacity(32);
        msg.extend_from_slice(&self.seq.to_le_bytes());
        msg.extend_from_slice(&nanos.to_le_bytes());
        msg.extend_from_slice(&mix.to_le_bytes());
        let tag = hmac_sha256(&self.seed_key, &msg);
        self.seed_key = hmac_sha256(&self.seed_key, &tag);
        format!("{prefix}_{}", encode_base64url(&tag[..24]))
    }

    pub(crate) fn prune_expired_tokens(&mut self, now_secs: u64) {
        self.token_sessions.retain(|_, (_, exp)| *exp > now_secs);
        let expired_sessions = self.sessions.prune_expired(now_secs);
        for session_id in expired_sessions {
            if let Some(family_id) = self.session_families.remove(&session_id) {
                let _ = self.families.rotate(&family_id, "", "");
                self.family_sessions.remove(&family_id);
                self.family_active_jti.remove(&family_id);
            }
        }
        self.families.prune_revoked();
        let stale_sessions: Vec<String> = self
            .session_families
            .keys()
            .filter(|session_id| {
                SessionVaultPort::get(&mut self.sessions, session_id, now_secs).is_none()
            })
            .cloned()
            .collect();
        for session_id in stale_sessions {
            if let Some(family_id) = self.session_families.remove(&session_id) {
                let _ = self.families.rotate(&family_id, "", "");
                self.family_sessions.remove(&family_id);
                self.family_active_jti.remove(&family_id);
            }
        }
        self.families.prune_revoked();
        self.family_sessions
            .retain(|family_id, _| self.families.contains_family(family_id));
        self.family_active_jti
            .retain(|family_id, _| self.families.contains_family(family_id));
        self.session_families
            .retain(|_, family_id| self.families.contains_family(family_id));
    }

    pub(crate) fn revoke_session_and_family(&mut self, session_id: &str) {
        self.sessions.revoke(session_id);
        self.token_sessions.retain(|_, (sid, _)| sid != session_id);
        if let Some(family_id) = self.session_families.remove(session_id) {
            let _ = self.families.rotate(&family_id, "", "");
            self.family_sessions.remove(&family_id);
            self.family_active_jti.remove(&family_id);
        }
    }

    pub(crate) fn issue_tokens_reply(
        &mut self,
        issuer: &TokenIssuer,
        access_ttl_secs: u64,
        user: &IdentityUser,
        session_id: &str,
        refresh_token: &str,
        now_secs: u64,
    ) -> HttpAdapterResponse {
        let exp = now_secs.saturating_add(access_ttl_secs);
        let claims = TokenClaims {
            sub: user.subject_id.clone(),
            purpose: String::from("access"),
            iat: now_secs,
            exp,
            auth_time: now_secs,
            roles: user.roles.clone(),
            tenant_id: user.tenant_id.clone(),
            ..Default::default()
        };
        let Ok(access_token) = issuer.issue(&claims) else {
            return error_reply(500, "IDENTITY_INTERNAL", "token signing failed");
        };
        self.token_sessions
            .insert(sha256(access_token.as_bytes()), (String::from(session_id), exp));
        json_reply(
            200,
            BTreeMap::from([
                (String::from("access_token"), JsonValue::String(access_token)),
                (
                    String::from("refresh_token"),
                    JsonValue::String(String::from(refresh_token)),
                ),
                (
                    String::from("token_type"),
                    JsonValue::String(String::from("Bearer")),
                ),
                (
                    String::from("expires_in"),
                    JsonValue::Integer(i64::try_from(access_ttl_secs).unwrap_or(i64::MAX)),
                ),
                (
                    String::from("session_id"),
                    JsonValue::String(String::from(session_id)),
                ),
            ]),
        )
    }
}

pub(crate) fn resolve_action<'a>(prefix: &str, method: &str, path: &'a str) -> Option<&'a str> {
    let clean = path.split_once('?').map_or(path, |(p, _)| p);
    let suffix = clean.strip_prefix(prefix)?.strip_prefix('/')?;
    match (method, suffix) {
        ("POST", ACTION_REGISTER) => Some(ACTION_REGISTER),
        ("POST", ACTION_LOGIN) => Some(ACTION_LOGIN),
        ("POST", ACTION_REFRESH) => Some(ACTION_REFRESH),
        ("POST", ACTION_LOGOUT) => Some(ACTION_LOGOUT),
        ("GET", ACTION_ME) => Some(ACTION_ME),
        _ => None,
    }
}

pub(crate) fn parse_object(body: &[u8]) -> Result<BTreeMap<String, JsonValue>, ()> {
    let text = core::str::from_utf8(body).map_err(|_e| ())?;
    match parse_json(text).map_err(|_e| ())? {
        JsonValue::Object(map) => Ok(map),
        _ => Err(()),
    }
}

pub(crate) fn req_str<'a>(map: &'a BTreeMap<String, JsonValue>, key: &str) -> Option<&'a str> {
    match map.get(key) {
        Some(JsonValue::String(s)) if !s.is_empty() => Some(s.as_str()),
        _ => None,
    }
}

pub(crate) fn opt_roles(map: &BTreeMap<String, JsonValue>) -> Result<Vec<String>, ()> {
    match map.get("roles") {
        None | Some(JsonValue::Null) => Ok(Vec::new()),
        Some(JsonValue::Array(items)) => items
            .iter()
            .map(|item| match item {
                JsonValue::String(role) if !role.is_empty() => Ok(role.clone()),
                _ => Err(()),
            })
            .collect(),
        _ => Err(()),
    }
}

pub(crate) fn extract_bearer(headers: &BTreeMap<String, String>) -> Option<&str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .and_then(|(_, v)| orion_auth::parse_bearer_token(v))
        .filter(|t| !t.is_empty())
}

pub(crate) fn now_pair() -> (u64, u64) {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (
        elapsed.as_secs(),
        u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
    )
}

pub(crate) fn json_reply(status: u16, map: BTreeMap<String, JsonValue>) -> HttpAdapterResponse {
    let body = to_json_string(&JsonValue::Object(map))
        .unwrap_or_default()
        .into_bytes();
    let headers = BTreeMap::from([(
        String::from("content-type"),
        String::from("application/json"),
    )]);
    HttpAdapterResponse {
        status,
        body,
        headers,
    }
}

pub(crate) fn error_reply(status: u16, code: &str, detail: &str) -> HttpAdapterResponse {
    let map = BTreeMap::from([
        (
            String::from("type"),
            JsonValue::String(String::from("about:blank")),
        ),
        (String::from("status"), JsonValue::Integer(i64::from(status))),
        (String::from("code"), JsonValue::String(String::from(code))),
        (
            String::from("detail"),
            JsonValue::String(String::from(detail)),
        ),
    ]);
    let body = to_json_string(&JsonValue::Object(map))
        .unwrap_or_default()
        .into_bytes();
    let headers = BTreeMap::from([(
        String::from("content-type"),
        String::from("application/problem+json"),
    )]);
    HttpAdapterResponse {
        status,
        body,
        headers,
    }
}
