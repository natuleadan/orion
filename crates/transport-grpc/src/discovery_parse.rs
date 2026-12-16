//! Kubernetes `EndpointSlice` and etcd range parsers (split from `discovery_watch`).

#[cfg(any(
    feature = "k8s-discovery",
    feature = "wire-gateway",
    feature = "compression"
))]
use orion_codec::json::{JsonValue, parse_json};

use std::collections::BTreeMap;

use crate::status::GrpcStatus;

/// Parses Kubernetes `EndpointSlice` JSON (`endpoints[].addresses[]` + `ports[0].port`) into `host:port`.
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] if JSON is invalid or yields no endpoints.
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

fn decode_base64_bytes(input: &[u8]) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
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
