//! Structural compatibility diff between two `OpenAPI` / schema endpoint maps
//! classifying changes as [`SchemaChangeKind::Breaking`] vs [`SchemaChangeKind::Additive`].

use std::collections::BTreeSet;

/// Compatibility classification of a schema change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SchemaChangeKind {
    /// Removing an endpoint, method, or required compatibility guarantee.
    Breaking,
    /// Adding a new endpoint or method without removing existing ones.
    Additive,
}

/// Single structural difference between `against` (baseline) and `current`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaChange {
    /// Breaking vs additive classification.
    pub kind: SchemaChangeKind,
    /// Endpoint or schema identifier.
    pub subject: String,
    /// Human-readable description of the change.
    pub detail: String,
}

/// Summary report returned by [`diff_openapi_paths`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemaDiffReport {
    /// Deterministic ordered list of detected changes.
    pub changes: Vec<SchemaChange>,
}

impl SchemaDiffReport {
    /// Returns `true` when at least one [`SchemaChangeKind::Breaking`] change was detected.
    #[must_use]
    pub fn has_breaking(&self) -> bool {
        self.changes
            .iter()
            .any(|c| c.kind == SchemaChangeKind::Breaking)
    }

    /// Returns `true` when both schemas expose identical path sets.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }
}

/// Extracts quoted path keys (`"/..." : {`) from an `OpenAPI` JSON document and
/// compares `against` (baseline) against `current` for breaking removals vs additive additions.
#[must_use]
pub fn diff_openapi_paths(current_json: &str, against_json: &str) -> SchemaDiffReport {
    let baseline = extract_route_keys(against_json);
    let current = extract_route_keys(current_json);
    let mut changes = Vec::new();

    for removed in baseline.difference(&current) {
        changes.push(SchemaChange {
            kind: SchemaChangeKind::Breaking,
            subject: removed.clone(),
            detail: String::from("path removed relative to baseline"),
        });
    }
    for added in current.difference(&baseline) {
        changes.push(SchemaChange {
            kind: SchemaChangeKind::Additive,
            subject: added.clone(),
            detail: String::from("path added relative to baseline"),
        });
    }
    SchemaDiffReport { changes }
}

fn extract_route_keys(json: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(paths_start) = find_paths_object_start(json) else {
        return out;
    };
    let bytes = json.as_bytes();
    let mut i = paths_start;
    let mut depth = 0_usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
                if depth == 0 {
                    break;
                }
            }
            b'"' => {
                let Some((decoded, next_i)) = read_json_string(json, i) else {
                    break;
                };
                i = next_i;
                if depth == 1 {
                    let mut look = i;
                    while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                        look += 1;
                    }
                    if decoded.starts_with('/') && bytes.get(look) == Some(&b':') {
                        out.insert(decoded);
                    }
                }
            }
            _ => i += 1,
        }
    }
    out
}

fn find_paths_object_start(json: &str) -> Option<usize> {
    let bytes = json.as_bytes();
    let mut i = 0_usize;
    let mut depth = 0_usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'"' => {
                let (key, next_i) = read_json_string(json, i)?;
                i = next_i;
                if depth == 1 && key == "paths" {
                    let mut look = i;
                    while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                        look += 1;
                    }
                    if bytes.get(look) == Some(&b':') {
                        look += 1;
                        while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                            look += 1;
                        }
                        if bytes.get(look) == Some(&b'{') {
                            return Some(look);
                        }
                    }
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn read_json_string(json: &str, quote_pos: usize) -> Option<(String, usize)> {
    let bytes = json.as_bytes();
    if bytes.get(quote_pos) != Some(&b'"') {
        return None;
    }
    let mut i = quote_pos + 1;
    let mut out = String::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some((out, i + 1));
        }
        if b == b'\\' {
            i += 1;
            let esc = *bytes.get(i)?;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                other => {
                    out.push('\\');
                    out.push(char::from(other));
                }
            }
            i += 1;
        } else {
            let ch = json[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{SchemaChangeKind, diff_openapi_paths};

    #[test]
    fn classifies_removed_paths_as_breaking_and_added_as_additive() {
        let baseline = r#"{"openapi":"3.1.0","info":{"/ignored-outside-paths":{}},"paths":{"/v1/users":{},"\/v1\/legacy":{}}}"#;
        let current = r#"{"openapi":"3.1.0","paths":{"/v1/users":{},"/v1/orders":{}}}"#;
        let report = diff_openapi_paths(current, baseline);
        assert!(report.has_breaking());
        assert!(
            report
                .changes
                .iter()
                .any(|c| c.kind == SchemaChangeKind::Breaking && c.subject == "/v1/legacy")
        );
        assert!(
            report
                .changes
                .iter()
                .any(|c| c.kind == SchemaChangeKind::Additive && c.subject == "/v1/orders")
        );
        assert!(!report.changes.iter().any(|c| c.subject == "/ignored-outside-paths"));

        let removed = diff_openapi_paths(
            r#"{"paths":{"/v1/orders":{}}}"#,
            r#"{"paths":{"/v1/users":{}}}"#,
        );
        assert!(removed.has_breaking());
        assert_eq!(removed.changes[0].kind, SchemaChangeKind::Breaking);
        assert_eq!(removed.changes[0].subject, "/v1/users");
    }
}
