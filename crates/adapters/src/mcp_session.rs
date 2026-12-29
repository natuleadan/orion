//! Bounded, TTL-expiring session store for MCP JSON-RPC adapters.
//!
//! Derives non-sequential session identifiers from per-call randomized hashes
//! mixed with a monotonic counter and wall-clock time via SHA-256.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use orion_codec::json::{JsonValue, to_json_string};
use orion_contracts::{DomainError, ErrorKind};

use crate::mcp::JsonRpcErrorCode;
use super::{EchoToolHandler, McpAdapter};
use crate::mcp::McpOriginGuard;

const DEFAULT_MAX_SESSIONS: usize = 1_024;
const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(1_800);

/// Thread-safe, capacity-bounded store tracking active MCP sessions.
pub(crate) struct McpSessionStore {
    sessions: Mutex<BTreeMap<String, Instant>>,
    ttl: Duration,
    max_sessions: usize,
    counter: AtomicU64,
}

impl McpSessionStore {
    /// Creates a store with default bounds (`1024` sessions, `30m` TTL).
    pub(crate) fn new() -> Self {
        Self {
            sessions: Mutex::new(BTreeMap::new()),
            ttl: DEFAULT_SESSION_TTL,
            max_sessions: DEFAULT_MAX_SESSIONS,
            counter: AtomicU64::new(0),
        }
    }

    pub(crate) fn set_ttl(&mut self, ttl: Duration) {
        self.ttl = ttl;
    }

    pub(crate) fn set_max_sessions(&mut self, max_sessions: usize) {
        self.max_sessions = max_sessions;
    }

    /// Issues a new non-sequential session identifier and stores its expiry,
    /// pruning any notification buckets that belonged to expired sessions.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::RateLimited`] when the active session table is full.
    pub(crate) fn issue(
        &self,
        notifications: &Mutex<BTreeMap<String, std::collections::VecDeque<String>>>,
    ) -> Result<String, DomainError> {
        let now = Instant::now();
        let (id, expired) = {
            let mut guard = self.sessions.lock().map_err(|_poisoned| {
                DomainError::new(ErrorKind::Internal, "MCP_SESSION_LOCK", "session lock poisoned")
            })?;
            let expired = retain_live(&mut guard, now);
            if guard.len() >= self.max_sessions {
                drop(guard);
                remove_buckets(notifications, &expired);
                return Err(DomainError::new(
                    ErrorKind::RateLimited,
                    "MCP_SESSION_LIMIT",
                    "maximum concurrent MCP sessions reached",
                ));
            }
            let id = self.next_unguessable_id();
            guard.insert(id.clone(), now + self.ttl);
            (id, expired)
        };
        remove_buckets(notifications, &expired);
        Ok(id)
    }

    /// Returns `true` if `id` is currently active and unexpired, pruning
    /// notification buckets of any sessions that expired.
    pub(crate) fn validate(
        &self,
        id: &str,
        notifications: &Mutex<BTreeMap<String, std::collections::VecDeque<String>>>,
    ) -> bool {
        let now = Instant::now();
        let (valid, expired) = {
            let Ok(mut guard) = self.sessions.lock() else {
                return false;
            };
            let expired = retain_live(&mut guard, now);
            (guard.contains_key(id), expired)
        };
        remove_buckets(notifications, &expired);
        valid
    }

    /// Revokes `id`, returning `true` when an active entry was removed.
    pub(crate) fn revoke(&self, id: &str) -> bool {
        let Ok(mut guard) = self.sessions.lock() else {
            return false;
        };
        guard.remove(id).is_some()
    }

    /// Evicts expired sessions and removes their notification buckets without
    /// touching pinned or stateless buckets.
    pub(crate) fn prune_buckets(
        &self,
        notifications: &Mutex<BTreeMap<String, std::collections::VecDeque<String>>>,
    ) {
        let now = Instant::now();
        let expired = {
            let Ok(mut guard) = self.sessions.lock() else {
                return;
            };
            retain_live(&mut guard, now)
        };
        remove_buckets(notifications, &expired);
    }

    fn next_unguessable_id(&self) -> String {
        let entropy_a = RandomState::new().build_hasher().finish();
        let entropy_b = RandomState::new().build_hasher().finish();
        let seq = self.counter.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |elapsed| elapsed.as_nanos());
        let mut seed = [0_u8; 40];
        seed[..8].copy_from_slice(&entropy_a.to_le_bytes());
        seed[8..16].copy_from_slice(&entropy_b.to_le_bytes());
        seed[16..24].copy_from_slice(&seq.to_le_bytes());
        seed[24..40].copy_from_slice(&nanos.to_le_bytes());
        let digest = orion_crypto::sha256(&seed);
        let mut out = String::with_capacity(12 + 32);
        out.push_str("mcp-session-");
        for byte in &digest[..16] {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

fn retain_live(sessions: &mut BTreeMap<String, Instant>, now: Instant) -> Vec<String> {
    let mut expired = Vec::new();
    sessions.retain(|sid, expires_at| {
        let live = now < *expires_at;
        if !live {
            expired.push(sid.clone());
        }
        live
    });
    expired
}

fn remove_buckets(
    notifications: &Mutex<BTreeMap<String, std::collections::VecDeque<String>>>,
    expired: &[String],
) {
    if expired.is_empty() {
        return;
    }
    if let Ok(mut buckets) = notifications.lock() {
        for sid in expired {
            buckets.remove(sid);
        }
    }
}

/// Deterministic fuzz entry for the MCP JSON-RPC parser.
pub(super) fn fuzz_parse_mcp_impl(data: &[u8]) {
    let adapter = McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]))
        .with_handler(Box::new(EchoToolHandler));
    let mut headers = BTreeMap::new();
    headers.insert(String::from("origin"), String::from("https://app.example.com"));
    headers.insert(String::from("host"), String::from("api.example.com"));
    let _ = adapter.handle(data, &headers);
}

pub(super) fn is_initialize(value: &JsonValue) -> bool {
    matches!(value, JsonValue::Object(obj) if obj.get("method").and_then(as_str) == Some("initialize"))
}

pub(super) fn ok_body(id: JsonValue, result: JsonValue) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(String::from("jsonrpc"), JsonValue::String(String::from("2.0")));
    obj.insert(String::from("id"), id);
    obj.insert(String::from("result"), result);
    JsonValue::Object(obj)
}

pub(super) fn error_value_numeric(id: JsonValue, numeric: i64, message: &str) -> JsonValue {
    let mut err = BTreeMap::new();
    err.insert(String::from("code"), JsonValue::Integer(numeric));
    err.insert(String::from("message"), JsonValue::String(String::from(message)));
    let mut obj = BTreeMap::new();
    obj.insert(String::from("jsonrpc"), JsonValue::String(String::from("2.0")));
    obj.insert(String::from("id"), id);
    obj.insert(String::from("error"), JsonValue::Object(err));
    JsonValue::Object(obj)
}

pub(super) fn error_value(id: JsonValue, code: JsonRpcErrorCode, message: &str) -> JsonValue {
    let numeric = match code {
        JsonRpcErrorCode::ParseError => -32_700,
        JsonRpcErrorCode::InvalidRequest => -32_600,
        JsonRpcErrorCode::MethodNotFound => -32_601,
        JsonRpcErrorCode::InvalidParams => -32_602,
        JsonRpcErrorCode::InternalError => -32_603,
    };
    error_value_numeric(id, numeric, message)
}

pub(super) fn error_body(id: JsonValue, code: JsonRpcErrorCode, message: &str) -> Vec<u8> {
    to_json_string(&error_value(id, code, message))
        .unwrap_or_default()
        .into_bytes()
}

pub(super) fn as_str(value: &JsonValue) -> Option<&str> {
    match value {
        JsonValue::String(s) => Some(s),
        _ => None,
    }
}

pub(super) fn codec_failure() -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, "MCP_INVALID_UTF8", "body is not utf-8")
}

pub(super) fn count_batch_entries(body: &[u8]) -> usize {
    let mut top_is_array = false;
    let mut count = 0;
    let mut depth = 0_i32;
    let mut in_string = false;
    let mut escaped = false;
    for byte in body {
        if in_string {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match *byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                if depth == 0 {
                    top_is_array = *byte == b'[';
                    count = 1;
                }
                depth += 1;
            }
            b']' | b'}' => depth -= 1,
            b',' if depth == 1 && top_is_array => count += 1,
            _ => {}
        }
    }
    count
}
