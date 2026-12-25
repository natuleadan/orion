//! Operational TOML parser, `${VAR}` resolver, byte-size parser, and plaintext-secret guard.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::CodecError;

/// Source of environment variables for `${VAR}` substitution.
pub trait EnvSource {
 /// Looks up `key` and returns its value if set.
    fn get(&self, key: &str) -> Option<String>;
}

/// In-memory deterministic [`EnvSource`] for `no_std` and unit tests.
#[derive(Debug, Clone, Default)]
pub struct MapEnvSource {
    vars: BTreeMap<String, String>,
}

impl MapEnvSource {
 /// Creates an empty [`MapEnvSource`].
    pub const fn new() -> Self {
        Self {
            vars: BTreeMap::new(),
        }
    }

 /// Inserts an environment variable binding.
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.vars.insert(key.into(), value.into());
    }
}

impl EnvSource for MapEnvSource {
    fn get(&self, key: &str) -> Option<String> {
        self.vars.get(key).cloned()
    }
}

/// Process environment [`EnvSource`] under `std`.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, Default)]
pub struct OsEnvSource;

#[cfg(feature = "std")]
impl EnvSource for OsEnvSource {
    fn get(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }
}

/// TOML configuration value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed operational TOML value set")]
pub enum TomlValue {
 /// String value.
    String(String),
 /// Signed 64-bit integer.
    Integer(i64),
 /// Boolean value.
    Boolean(bool),
 /// Homogeneous or mixed array.
    Array(Vec<Self>),
 /// Table mapping keys to values.
    Table(BTreeMap<String, Self>),
}

/// Parses operational TOML tables and key-value pairs.
///
/// # Errors
///
/// Returns [`CodecError::InvalidToml`] on syntax errors or duplicate keys.
/// Size and nesting ceilings for TOML parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TomlLimits {
    /// Maximum input byte length.
    pub max_bytes: usize,
    /// Maximum inline-array nesting depth.
    pub max_depth: usize,
}

impl Default for TomlLimits {
    fn default() -> Self {
        Self { max_bytes: 1_048_576, max_depth: 256 }
    }
}

/// Parses TOML under the default ceilings ([`TomlLimits::default`]).
///
/// # Errors
///
/// Returns [`CodecError`] on malformed TOML or past a default ceiling.
pub fn parse_toml(input: &str) -> Result<BTreeMap<String, TomlValue>, CodecError> { parse_toml_with_limits(input, &TomlLimits::default()) }

/// Parses TOML under explicit size and nesting ceilings.
///
/// # Errors
///
/// Returns [`CodecError`] like [`parse_toml`], or
/// [`CodecError::SizeLimitExceeded`] past either ceiling.
pub fn parse_toml_with_limits(input: &str, limits: &TomlLimits) -> Result<BTreeMap<String, TomlValue>, CodecError> {
    if input.len() > limits.max_bytes {
        return Err(CodecError::SizeLimitExceeded);
    }
    let mut bracket_depth = 0_usize;
    for byte in input.bytes() {
        match byte {
            b'[' => {
                bracket_depth += 1;
                if bracket_depth > limits.max_depth {
                    return Err(CodecError::SizeLimitExceeded);
                }
            }
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            _ => {}
        }
    }
    let mut root: BTreeMap<String, TomlValue> = BTreeMap::new();
    let mut current_section: Option<String> = None;

    for raw in input.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            if section.is_empty() {
                return Err(CodecError::InvalidToml);
            }
            current_section = Some(String::from(section));
            root.entry(String::from(section))
                .or_insert_with(|| TomlValue::Table(BTreeMap::new()));
            continue;
        }
        let (key, val_raw) = line.split_once('=').ok_or(CodecError::InvalidToml)?;
        let key = key.trim();
        if key.is_empty() {
            return Err(CodecError::InvalidToml);
        }
        let val = parse_toml_value(val_raw.trim())?;
        if let Some(ref sec) = current_section {
            let Some(TomlValue::Table(tbl)) = root.get_mut(sec) else {
                return Err(CodecError::InvalidToml);
            };
            if tbl.insert(String::from(key), val).is_some() {
                return Err(CodecError::DuplicateKey);
            }
        } else if root.insert(String::from(key), val).is_some() {
            return Err(CodecError::DuplicateKey);
        }
    }
    Ok(root)
}

/// Expands `${VAR}` placeholders once, failing fast on missing required variables and rejecting recursive `${...}` expansions.
///
/// Supports `${VAR:-default}`, `${VAR:default}`, and `$$` literal `$` escaping. Colons after the first belong to the default value.
///
/// # Errors
///
/// Returns [`CodecError::MissingEnvVar`] if a required variable is absent, or
/// [`CodecError::RecursiveEnvVar`] if a substituted value contains `${` or placeholders are unclosed.
pub fn expand_env_vars(input: &str, env: &dyn EnvSource) -> Result<String, CodecError> {
    let escaped = input.replace("$$", "\x00ORION_DOLLAR\x00");
    let mut out = String::with_capacity(escaped.len());
    let mut rest = escaped.as_str();
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find('}').ok_or(CodecError::RecursiveEnvVar)?;
        let expr = &after[..end];
        if expr.contains("${") || expr.is_empty() {
            return Err(CodecError::RecursiveEnvVar);
        }
        let (name, default) = match expr.split_once(":-").or_else(|| expr.split_once(':')) {
            Some((n, d)) => (n.trim(), Some(d)),
            None => (expr.trim(), None),
        };
        let resolved = match env.get(name) {
            Some(val) => val,
            None => match default {
                Some(d) => String::from(d),
                None => return Err(CodecError::MissingEnvVar),
            },
        };
        if resolved.contains("${") {
            return Err(CodecError::RecursiveEnvVar);
        }
        out.push_str(&resolved);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out.replace("\x00ORION_DOLLAR\x00", "$"))
}

/// Rejects plaintext secrets on sensitive configuration keys unless using `${ENV_VAR}`.
///
/// # Errors
///
/// Returns [`CodecError::PlaintextSecret`] if a sensitive key holds a non-empty literal secret.
pub fn check_plaintext_secrets(table: &BTreeMap<String, TomlValue>) -> Result<(), CodecError> {
    for (key, val) in table {
        match val {
            TomlValue::Table(sub) => check_plaintext_secrets(sub)?,
            TomlValue::String(s) if is_sensitive_key(key) => {
                let trimmed = s.trim();
                if !(trimmed.is_empty() || (trimmed.starts_with("${") && trimmed.ends_with('}'))) {
                    return Err(CodecError::PlaintextSecret);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Parses operational byte-size strings (`"512 B"`, `"64 KiB"`, `"16 MiB"`, `"2 GiB"`).
///
/// # Errors
///
/// Returns [`CodecError::InvalidToml`] on malformed numbers or unknown units.
pub fn parse_byte_size(input: &str) -> Result<u64, CodecError> {
    let s = input.trim();
    if s.is_empty() {
        return Err(CodecError::InvalidToml);
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(s.len());
    let num_str = &s[..split];
    let unit = s[split..].trim().to_ascii_lowercase();
    let num: u64 = num_str.parse().map_err(|_err| CodecError::InvalidToml)?;
    let mult: u64 = match unit.as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1_024,
        "m" | "mb" | "mib" => 1_024 * 1_024,
        "g" | "gb" | "gib" => 1_024 * 1_024 * 1_024,
        _ => return Err(CodecError::InvalidToml),
    };
    num.checked_mul(mult).ok_or(CodecError::SizeLimitExceeded)
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("password")
        || lower.contains("token")
        || lower.contains("api_key")
        || lower.contains("private_key")
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, b) in line.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b'#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

pub(crate) fn parse_toml_value(raw: &str) -> Result<TomlValue, CodecError> {
    if raw == "true" {
        return Ok(TomlValue::Boolean(true));
    }
    if raw == "false" {
        return Ok(TomlValue::Boolean(false));
    }
    if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
        return Ok(TomlValue::String(String::from(&raw[1..raw.len() - 1])));
    }
    if raw.starts_with('[') && raw.ends_with(']') {
        let inner = raw[1..raw.len() - 1].trim();
        let mut items = Vec::new();
        if !inner.is_empty() {
            for part in inner.split(',') {
                items.push(parse_toml_value(part.trim())?);
            }
        }
        return Ok(TomlValue::Array(items));
    }
    if let Ok(n) = raw.parse::<i64>() {
        return Ok(TomlValue::Integer(n));
    }
    Err(CodecError::InvalidToml)
}

/// Fuzz-target entry helper for `fuzz_toml_parser`.
pub fn fuzz_parse_toml(data: &[u8]) {
    let _ = crate::toml_config::replay_toml(data);
}
