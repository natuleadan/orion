//! Environment-driven OTLP/HTTP configuration, `Redacted` header parsing,
//! `Retry-After` parsing, and `partialSuccess` rejection accounting.

use std::fmt;

use orion_contracts::{DomainError, ErrorKind, Redacted};

const DEFAULT_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_MAX_RESPONSE_BYTES: u64 = 65_536;
const MAX_RETRY_AFTER_SECS: u64 = 30;

/// OTLP HTTP signal path selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OtlpSignal {
    /// Trace export (`/v1/traces`).
    Traces,
    /// Log export (`/v1/logs`).
    Logs,
}

impl OtlpSignal {
    const fn suffix(self) -> &'static str {
        match self {
            Self::Traces => "/v1/traces",
            Self::Logs => "/v1/logs",
        }
    }

    const fn specific_env_var(self) -> &'static str {
        match self {
            Self::Traces => "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            Self::Logs => "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
        }
    }
}

/// Validated OTLP/HTTP exporter configuration with [`Redacted`] header values.
#[derive(Clone)]
pub struct OtlpHttpConfig {
    /// Collector endpoint URL (validated free of URL userinfo).
    pub endpoint_url: String,
    /// Per-attempt timeout in milliseconds.
    pub timeout_ms: u64,
    /// Maximum collector response body size in bytes.
    pub max_response_bytes: u64,
    /// Maximum retries on `429`/`502`/`503`/`504` or transport errors.
    pub max_retries: u32,
    /// Base backoff delay in milliseconds (0 disables sleep in tests).
    pub base_backoff_ms: u64,
    /// Outbound headers with redacted values.
    pub headers: Vec<(String, Redacted<String>)>,
    /// Optional `OTEL_SERVICE_NAME` value.
    pub service_name: Option<String>,
}

impl fmt::Debug for OtlpHttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtlpHttpConfig")
            .field("endpoint_url", &self.endpoint_url)
            .field("timeout_ms", &self.timeout_ms)
            .field("max_retries", &self.max_retries)
            .field("headers_count", &self.headers.len())
            .field("service_name", &self.service_name)
            .finish_non_exhaustive()
    }
}

impl OtlpHttpConfig {
    /// Constructs an exporter configuration by reading `OTEL_EXPORTER_OTLP_*` env vars.
    ///
    /// Returns `Ok(None)` when neither the signal-specific nor the base endpoint is set.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the endpoint contains URL userinfo or invalid timeout syntax.
    pub fn from_env(signal: OtlpSignal) -> Result<Option<Self>, DomainError> {
        Self::from_env_map(signal, |key| std::env::var(key).ok())
    }

    /// Deterministic environment loader using a caller-provided lookup function.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the endpoint contains URL userinfo or invalid timeout syntax.
    pub fn from_env_map(
        signal: OtlpSignal,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, DomainError> {
        let specific = lookup(signal.specific_env_var())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let endpoint_url = if let Some(url) = specific {
            url
        } else if let Some(base) = lookup("OTEL_EXPORTER_OTLP_ENDPOINT")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            format!("{}{}", base.trim_end_matches('/'), signal.suffix())
        } else {
            return Ok(None);
        };

        validate_endpoint_no_userinfo(&endpoint_url)?;

        let timeout_ms = match lookup("OTEL_EXPORTER_OTLP_TIMEOUT")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let parsed = raw.parse::<u64>().map_err(|_e| {
                    DomainError::new(
                        ErrorKind::InvalidInput,
                        "OTLP_INVALID_TIMEOUT",
                        "invalid OTEL_EXPORTER_OTLP_TIMEOUT",
                    )
                })?;
                if parsed == 0 {
                    return Err(DomainError::new(
                        ErrorKind::InvalidInput,
                        "OTLP_INVALID_TIMEOUT",
                        "OTEL_EXPORTER_OTLP_TIMEOUT must be positive",
                    ));
                }
                parsed
            }
            None => DEFAULT_TIMEOUT_MS,
        };

        let headers = lookup("OTEL_EXPORTER_OTLP_HEADERS")
            .map(|raw| parse_otlp_headers(&raw))
            .unwrap_or_default();
        let service_name = lookup("OTEL_SERVICE_NAME")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        Ok(Some(Self {
            endpoint_url,
            timeout_ms,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_retries: 3,
            base_backoff_ms: 100,
            headers,
            service_name,
        }))
    }
}

pub(crate) fn validate_endpoint_no_userinfo(url: &str) -> Result<(), DomainError> {
    if let Some((_, rest)) = url.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        if authority.contains('@') {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "OTLP_ENDPOINT_USERINFO",
                "OTLP endpoint URL must not embed credentials",
            ));
        }
    }
    Ok(())
}

fn parse_otlp_headers(raw: &str) -> Vec<(String, Redacted<String>)> {
    let mut out = Vec::new();
    for pair in raw.split(',') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = percent_decode_header(v.trim());
        if !key.is_empty() && !val.is_empty() {
            out.push((String::from(key), Redacted::new(val)));
        }
    }
    out
}

fn percent_decode_header(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| String::from(raw))
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses `Retry-After` delta-seconds header capped at 30 seconds.
#[must_use]
pub(crate) fn parse_retry_after_secs(val: &str) -> Option<u64> {
    val.trim().parse::<u64>().ok().map(|s| s.min(MAX_RETRY_AFTER_SECS))
}

/// Extracts `partialSuccess.rejectedSpans` or `partialSuccess.rejectedLogRecords`
/// from a collector 2xx JSON response (supporting both integer and quoted proto3 strings).
#[must_use]
pub(crate) fn parse_partial_success_rejected(body: &[u8]) -> u64 {
    let Ok(text) = core::str::from_utf8(body) else {
        return 0;
    };
    let Some(ps_pos) = text.find("\"partialSuccess\"") else {
        return 0;
    };
    let ps_slice = &text[ps_pos + "\"partialSuccess\"".len()..];
    for key in ["\"rejectedSpans\"", "\"rejectedLogRecords\""] {
        if let Some(pos) = ps_slice.find(key) {
            let after = ps_slice[pos + key.len()..].trim_start();
            if let Some(val_raw) = after.strip_prefix(':') {
                let val_str = val_raw.trim_start();
                let digits_src = val_str.strip_prefix('"').unwrap_or(val_str);
                let num_len = digits_src
                    .bytes()
                    .take_while(u8::is_ascii_digit)
                    .count();
                if num_len > 0
                    && let Ok(n) = digits_src[..num_len].parse::<u64>()
                {
                    return n;
                }
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::{OtlpHttpConfig, OtlpSignal, parse_partial_success_rejected, parse_retry_after_secs};

    #[test]
    fn from_env_precedence_redacted_headers_userinfo_rejection_and_partial_success() {
        let cfg = OtlpHttpConfig::from_env_map(OtlpSignal::Traces, |k| match k {
            "OTEL_EXPORTER_OTLP_ENDPOINT" => Some(String::from("http://127.0.0.1:4318/")),
            "OTEL_EXPORTER_OTLP_HEADERS" => Some(String::from("authorization=Bearer%20secret_tok_99")),
            "OTEL_SERVICE_NAME" => Some(String::from("orders")),
            _ => None,
        })
        .expect("ok")
        .expect("some");
        assert_eq!(cfg.endpoint_url, "http://127.0.0.1:4318/v1/traces");
        assert_eq!(cfg.headers.len(), 1);
        assert_eq!(cfg.headers[0].1.expose(), "Bearer secret_tok_99");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("secret_tok_99"), "Debug must never leak header secret: {dbg}");

        let bad = OtlpHttpConfig::from_env_map(OtlpSignal::Logs, |k| match k {
            "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT" => Some(String::from("http://user:pass@127.0.0.1:4318/v1/logs")),
            _ => None,
        });
        assert!(bad.is_err(), "userinfo in URL must be rejected");

        assert_eq!(parse_partial_success_rejected(br#"{"partialSuccess":{"rejectedSpans":"3"}}"#), 3);
        assert_eq!(parse_partial_success_rejected(br#"{"partialSuccess":{"rejectedLogRecords":5}}"#), 5);
        assert_eq!(parse_retry_after_secs("120"), Some(30));
    }
}
