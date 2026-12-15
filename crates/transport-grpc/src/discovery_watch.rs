//! Per-method gRPC timeouts and dynamic Kubernetes/registry endpoint watcher.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

#[cfg(any(
    feature = "k8s-discovery",
    feature = "wire-gateway",
    feature = "compression"
))]
use orion_codec::json::{JsonValue, parse_json};

use crate::discovery::{EndpointResolver, ServiceRegistryPort};
use crate::status::GrpcStatus;

/// Per-method timeout overrides with fallback to a default call timeout.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MethodTimeouts {
    default_ms: u64,
    overrides: BTreeMap<String, u64>,
}

impl MethodTimeouts {
    /// Creates a timeout table with `default_ms` fallback.
    #[must_use]
    pub const fn new(default_ms: u64) -> Self {
        Self {
            default_ms,
            overrides: BTreeMap::new(),
        }
    }

    /// Registers an explicit timeout override in milliseconds for `method`.
    pub fn insert(&mut self, method: impl Into<String>, timeout_ms: u64) {
        let _prev = self.overrides.insert(method.into(), timeout_ms.max(1));
    }

    /// Returns the configured timeout for `method`, or `default_ms`.
    #[must_use]
    pub fn timeout_for(&self, method: &str) -> u64 {
        self.overrides.get(method).copied().unwrap_or(self.default_ms)
    }
}

/// Thread-safe dynamic endpoint resolver updated by external K8s/registry watchers.
#[derive(Debug, Clone, Default)]
pub struct DynamicEndpointWatcher {
    endpoints: Arc<RwLock<Vec<String>>>,
}

impl DynamicEndpointWatcher {
    /// Creates an empty watcher or seeds it with `initial` endpoints.
    #[must_use]
    pub fn new(initial: Vec<String>) -> Self {
        Self {
            endpoints: Arc::new(RwLock::new(initial)),
        }
    }

    /// Replaces the active endpoint list atomically.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::Internal`] if the lock is poisoned.
    pub fn apply_snapshot(&self, next: Vec<String>) -> Result<(), GrpcStatus> {
        let mut guard = self.endpoints.write().map_err(|_e| GrpcStatus::Internal)?;
        *guard = next;
        Ok(())
    }

    /// Parses a Kubernetes `EndpointSlice` JSON payload and updates endpoints (capped to `max_subset`).
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::InvalidArgument`] on malformed JSON or missing addresses.
    #[cfg(any(
        feature = "k8s-discovery",
        feature = "wire-gateway",
        feature = "compression"
    ))]
    pub fn apply_k8s_endpoint_slice_json(
        &self,
        json: &str,
        default_port: u16,
        max_subset: usize,
    ) -> Result<usize, GrpcStatus> {
        let parsed = parse_k8s_endpoint_slice_addresses(json, default_port)?;
        let capped = select_subset(&parsed, max_subset.max(1));
        let len = capped.len();
        self.apply_snapshot(capped)?;
        Ok(len)
    }

    /// Parses an Etcd v3 `/v3/kv/range` JSON payload (`kvs[].value` Base64) and updates endpoints.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::InvalidArgument`] on malformed JSON, invalid Base64, or empty endpoints.
    #[cfg(any(
        feature = "k8s-discovery",
        feature = "wire-gateway",
        feature = "compression"
    ))]
    pub fn apply_etcd_range_json(
        &self,
        json: &str,
        max_subset: usize,
    ) -> Result<usize, GrpcStatus> {
        let parsed = parse_etcd_range_addresses(json)?;
        let capped = select_subset(&parsed, max_subset.max(1));
        let len = capped.len();
        self.apply_snapshot(capped)?;
        Ok(len)
    }
}

impl EndpointResolver for DynamicEndpointWatcher {
    fn resolve(&self, _target: &str) -> Result<Vec<String>, GrpcStatus> {
        let guard = self.endpoints.read().map_err(|_e| GrpcStatus::Internal)?;
        if guard.is_empty() {
            return Err(GrpcStatus::Unavailable);
        }
        Ok(guard.clone())
    }
}

/// The watcher holds one service's endpoint set, so the service name is
/// informational: every name resolves to the same watched snapshot.
impl ServiceRegistryPort for DynamicEndpointWatcher {
    fn resolve_service(&self, service: &str) -> Result<Vec<String>, GrpcStatus> {
        if service.is_empty() || service.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(GrpcStatus::InvalidArgument);
        }
        self.resolve(service)
    }
}

/// Parses Kubernetes `EndpointSlice` JSON (`endpoints[].addresses[]` + `ports[0].port`) into `host:port`.
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] if JSON is invalid or yields no endpoints.
#[cfg(any(
    feature = "k8s-discovery",
    feature = "wire-gateway",
    feature = "compression"
))]
pub fn parse_k8s_endpoint_slice_addresses(
    json: &str,
    default_port: u16,
) -> Result<Vec<String>, GrpcStatus> {
    let JsonValue::Object(root) = parse_json(json).map_err(|_e| GrpcStatus::InvalidArgument)? else {
        return Err(GrpcStatus::InvalidArgument);
    };
    let port = extract_slice_port(&root).unwrap_or(default_port);
    let Some(JsonValue::Array(endpoints)) = root.get("endpoints") else {
        return Err(GrpcStatus::InvalidArgument);
    };
    let mut out = Vec::new();
    for item in endpoints {
        let JsonValue::Object(ep) = item else {
            continue;
        };
        if let Some(JsonValue::Object(conditions)) = ep.get("conditions")
            && matches!(conditions.get("ready"), Some(JsonValue::Bool(false)))
        {
            continue;
        }
        if let Some(JsonValue::Array(addrs)) = ep.get("addresses") {
            for addr in addrs {
                if let JsonValue::String(ip) = addr
                    && !ip.trim().is_empty()
                {
                    let host = if ip.contains(':') && !ip.starts_with('[') {
                        format!("[{ip}]")
                    } else {
                        String::from(ip.as_str())
                    };
                    let endpoint = format!("{host}:{port}");
                    if !out.contains(&endpoint) {
                        out.push(endpoint);
                    }
                }
            }
        }
    }
    if out.is_empty() {
        return Err(GrpcStatus::InvalidArgument);
    }
    Ok(out)
}

#[cfg(any(
    feature = "k8s-discovery",
    feature = "wire-gateway",
    feature = "compression"
))]
fn extract_slice_port(root: &BTreeMap<String, JsonValue>) -> Option<u16> {
    let JsonValue::Array(ports) = root.get("ports")? else {
        return None;
    };
    let mut fallback: Option<u16> = None;
    for entry in ports {
        let JsonValue::Object(obj) = entry else {
            continue;
        };
        if matches!(obj.get("protocol"), Some(JsonValue::String(p)) if p.eq_ignore_ascii_case("UDP")) {
            continue;
        }
        let Some(JsonValue::Integer(raw)) = obj.get("port") else {
            continue;
        };
        let Some(port) = u16::try_from(*raw).ok().filter(|v| *v > 0) else {
            continue;
        };
        if fallback.is_none() {
            fallback = Some(port);
        }
        if let Some(JsonValue::String(name)) = obj.get("name")
            && matches!(name.to_ascii_lowercase().as_str(), "grpc" | "http" | "web")
        {
            return Some(port);
        }
    }
    fallback
}

/// Parses Etcd v3 `/v3/kv/range` JSON (`kvs[].value` Base64-encoded UTF-8 `host:port`) into endpoints.
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] if JSON/Base64 is invalid or yields no endpoints.
#[cfg(any(
    feature = "k8s-discovery",
    feature = "wire-gateway",
    feature = "compression"
))]
pub fn parse_etcd_range_addresses(json: &str) -> Result<Vec<String>, GrpcStatus> {
    let JsonValue::Object(root) = parse_json(json).map_err(|_e| GrpcStatus::InvalidArgument)? else {
        return Err(GrpcStatus::InvalidArgument);
    };
    let Some(JsonValue::Array(kvs)) = root.get("kvs") else {
        return Err(GrpcStatus::InvalidArgument);
    };
    let mut out = Vec::new();
    for item in kvs {
        let JsonValue::Object(entry) = item else {
            continue;
        };
        let Some(JsonValue::String(b64)) = entry.get("value") else {
            continue;
        };
        let raw = decode_base64_bytes(b64.as_bytes()).ok_or(GrpcStatus::InvalidArgument)?;
        let addr = core::str::from_utf8(&raw)
            .map_err(|_e| GrpcStatus::InvalidArgument)?
            .trim();
        if !addr.is_empty() {
            out.push(String::from(addr));
        }
    }
    if out.is_empty() {
        return Err(GrpcStatus::InvalidArgument);
    }
    Ok(out)
}

#[cfg(any(
    feature = "k8s-discovery",
    feature = "wire-gateway",
    feature = "compression"
))]
fn decode_base64_bytes(input: &[u8]) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || clean.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = b64_val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = b64_val(chunk[3])?;
                out.push((c << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return None;
        }
    }
    Some(out)
}

#[cfg(any(
    feature = "k8s-discovery",
    feature = "wire-gateway",
    feature = "compression"
))]
const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Caps an endpoint list to `max_subset` entries deterministically.
#[must_use]
pub fn select_subset(endpoints: &[String], max_subset: usize) -> Vec<String> {
    if endpoints.len() <= max_subset {
        return endpoints.to_vec();
    }
    endpoints.iter().take(max_subset).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::{DynamicEndpointWatcher, MethodTimeouts};
    use crate::discovery::{DirectEndpointResolver, EndpointResolver, ServiceRegistryPort};
    use crate::GrpcClient;

    #[test]
    fn method_timeouts_and_snapshot_watcher() {
        let mut timeouts = MethodTimeouts::new(3_000);
        timeouts.insert("/orders.Orders/Create", 750);
        assert_eq!(timeouts.timeout_for("/orders.Orders/Create"), 750);
        assert_eq!(timeouts.timeout_for("/orders.Orders/Get"), 3_000);

        let watcher = DynamicEndpointWatcher::default();
        watcher
            .apply_snapshot(vec!["10.0.1.12:9090".into(), "10.0.1.13:9090".into()])
            .expect("snapshot");
        assert_eq!(
            watcher.resolve("k8s://orders").expect("resolved"),
            vec!["10.0.1.12:9090", "10.0.1.13:9090"]
        );
    }

    #[cfg(any(
        feature = "k8s-discovery",
        feature = "wire-gateway",
        feature = "compression"
    ))]
    #[test]
    fn method_timeouts_and_k8s_endpoint_slice_watcher() {
        let mut timeouts = MethodTimeouts::new(3_000);
        timeouts.insert("/orders.Orders/Create", 750);
        assert_eq!(timeouts.timeout_for("/orders.Orders/Create"), 750);
        assert_eq!(timeouts.timeout_for("/orders.Orders/Get"), 3_000);

        let watcher = DynamicEndpointWatcher::default();
        let slice_json = r#"{
            "ports": [{"port": 9090}],
            "endpoints": [
                {"addresses": ["10.0.1.12"]},
                {"addresses": ["10.0.1.13", "10.0.1.14"]}
            ]
        }"#;
        let count = watcher
            .apply_k8s_endpoint_slice_json(slice_json, 8080, 2)
            .expect("k8s parse");
        assert_eq!(count, 2);
        assert_eq!(
            watcher.resolve("k8s://orders").expect("resolved"),
            vec!["10.0.1.12:9090", "10.0.1.13:9090"]
        );

        let etcd_json = r#"{"kvs":[{"key":"L3NlcnZpY2Vz","value":"MTAuMC4yLjU6OTAwMA=="}]}"#;
        let etcd_count = watcher.apply_etcd_range_json(etcd_json, 4).expect("etcd parse");
        assert_eq!(etcd_count, 1);
        assert_eq!(
            watcher.resolve("etcd://orders").expect("resolved etcd"),
            vec!["10.0.2.5:9000"]
        );
    }

    #[cfg(any(
        feature = "k8s-discovery",
        feature = "wire-gateway",
        feature = "compression"
    ))]
    #[test]
    fn endpoint_slice_skips_unready_dedupes_and_brackets_ipv6() {
        let watcher = DynamicEndpointWatcher::default();
        let slice_json = r#"{
            "ports": [{"name": "metrics", "port": 8080}, {"name": "grpc", "port": 9090}],
            "endpoints": [
                {"addresses": ["10.0.1.12", "10.0.1.12"], "conditions": {"ready": true}},
                {"addresses": ["10.0.1.99"], "conditions": {"ready": false}},
                {"addresses": ["fd00::7"]}
            ]
        }"#;
        let count = watcher
            .apply_k8s_endpoint_slice_json(slice_json, 8080, 8)
            .expect("slice parse");
        assert_eq!(count, 2);
        assert_eq!(
            watcher.resolve("k8s://orders").expect("resolved"),
            vec!["10.0.1.12:9090", "[fd00::7]:9090"]
        );
        assert_eq!(
            watcher.resolve_service("").expect_err("empty service rejected"),
            crate::status::GrpcStatus::InvalidArgument
        );
    }

    #[test]
    fn service_registry_port_resolves_services_by_name() {
        let direct = DirectEndpointResolver;
        assert_eq!(
            direct.resolve_service("direct://10.0.0.9:50051").expect("direct service"),
            vec!["10.0.0.9:50051"]
        );
        let watcher = DynamicEndpointWatcher::default();
        watcher.apply_snapshot(vec!["10.0.3.1:9090".into()]).expect("snapshot");
        let registry: &dyn ServiceRegistryPort = &watcher;
        assert_eq!(
            registry.resolve_service("orders").expect("watched service"),
            vec!["10.0.3.1:9090"]
        );
        let mut client = GrpcClient::new(3, 1_000);
        client.resolve_service(registry, "orders").expect("client resolve");
        assert_eq!(client.endpoints(), ["10.0.3.1:9090"]);
    }

    #[test]
    fn grpc_client_deadline_and_p2c_pick_follow_timeouts_and_updates() {
        let mut timeouts = MethodTimeouts::new(3_000);
        timeouts.insert("/orders.Orders/Create", 750);
        let mut client = GrpcClient::new(3, 1_000)
            .with_method_timeouts(timeouts)
            .with_p2c_balancer(7);
        client.update_endpoints(vec!["10.0.4.1:9090".into(), "10.0.4.2:9090".into()]);
        assert_eq!(client.deadline_ms("/orders.Orders/Create", 10_000), Some(10_750));
        assert_eq!(client.deadline_ms("/orders.Orders/Get", 10_000), Some(13_000));
        for _ in 0..6 {
            let (idx, ep) = client.pick_endpoint(11_000).expect("seed pick");
            let elapsed = if ep == "10.0.4.1:9090" { 400 } else { 5 };
            client.complete_endpoint(idx, 11_200, elapsed, orion_resilience::EndpointOutcome::Success);
        }
        let (_, preferred) = client.pick_endpoint(12_000).expect("preferred pick");
        assert_eq!(preferred, "10.0.4.2:9090", "seeded EWMA must steer P2C to the fast endpoint");
        let (rr_idx, rr_ep) = client.pick_endpoint_round_robin().expect("rr pick");
        assert_eq!(rr_idx, 0);
        assert_eq!(rr_ep, "10.0.4.1:9090");
        client.update_endpoints(vec!["10.0.4.9:9090".into()]);
        let (_, after_update) = client.pick_endpoint(12_000).expect("pick after update");
        assert_eq!(after_update, "10.0.4.9:9090");
    }

    #[test]
    fn checked_service_resolution_enforces_ssrf_policy() {
        let watcher = DynamicEndpointWatcher::default();
        watcher.apply_snapshot(vec!["10.0.0.9:9090".into()]).expect("snapshot");
        let mut client = GrpcClient::new(3, 1_000);
        let strict = orion_security::SsrfPolicy {
            allow_plain_http: false,
            allow_private_ips: false,
            allow_loopback: false,
        };
        assert_eq!(
            client.resolve_service_checked(&watcher, "orders", &strict),
            Err(crate::status::GrpcStatus::PermissionDenied)
        );
        assert!(client.endpoints().is_empty(), "blocked resolution leaves endpoints unchanged");
        let permissive = orion_security::SsrfPolicy {
            allow_plain_http: false,
            allow_private_ips: true,
            allow_loopback: false,
        };
        client
            .resolve_service_checked(&watcher, "orders", &permissive)
            .expect("permissive policy installs endpoints");
        assert_eq!(client.endpoints(), ["10.0.0.9:9090"]);
    }
}
