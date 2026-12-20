//! Redirect pattern matching and parameter substitution.

use orion_security::HeaderSanitize;

use crate::error::RestError;
use crate::extract::query_is_safe;

pub(crate) fn match_redirect_pattern(pattern: &str, path: &str, target: &str) -> Option<String> {
    if let Some(prefix) = pattern.strip_suffix("/*") {
        let rest = path.strip_prefix(prefix)?;
        if !rest.is_empty() && !rest.starts_with('/') {
            return None;
        }
        let tail = rest.strip_prefix('/').unwrap_or(rest);
        return Some(match target.strip_suffix("/*") {
            Some(t_prefix) if tail.is_empty() => String::from(t_prefix),
            Some(t_prefix) => format!("{t_prefix}/{tail}"),
            None => String::from(target),
        });
    }
    let pattern_parts: Vec<&str> = pattern.split('/').collect();
    let path_parts: Vec<&str> = path.split('/').collect();
    if pattern_parts.len() != path_parts.len() {
        return None;
    }
    let mut params: Vec<(String, String)> = Vec::new();
    for (p, v) in pattern_parts.iter().zip(path_parts.iter()) {
        if let Some(name) = p.strip_prefix(':') {
            params.push((String::from(name), String::from(*v)));
        } else if p != v {
            return None;
        }
    }
    Some(substitute_redirect_params(target, &params))
}

pub(crate) fn substitute_redirect_params(target: &str, params: &[(String, String)]) -> String {
    let mut out = String::with_capacity(target.len());
    let mut chars = target.chars().peekable();
    while let Some(c) = chars.next() {
        if c != ':' {
            out.push(c);
            continue;
        }
        let mut name = String::new();
        while let Some(&next) = chars.peek() {
            if next.is_ascii_alphanumeric() || next == '_' {
                name.push(next);
                chars.next();
            } else {
                break;
            }
        }
        if let Some((_, value)) = params.iter().find(|(key, _)| *key == name) {
            out.push_str(value);
        } else {
            out.push(':');
            out.push_str(&name);
        }
    }
    out
}

/// Validates one redirect target against every rule the declarative table
/// enforces: safe query (no duplicates, controls, or malformed escapes),
/// location sanitization, no userinfo/fragment markers, no backslash or
/// dot-segment smuggling in the path portion, and no `:param`/`*` capture
/// placeholders inside the authority of an absolute target. This is the
/// single owner of redirect-target validation, shared by registration,
/// resolution revalidation, and handler-built redirects.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] on an unsafe query or target.
///
/// [`RestError::BadRequest`]: crate::error::RestError::BadRequest
pub fn validate_redirect_target(target: &str) -> Result<&str, RestError> {
    let (path_head, query) = target.split_once('?').unwrap_or((target, ""));
    if !query.is_empty() && !query_is_safe(query) {
        return Err(RestError::BadRequest("unsafe redirect query"));
    }
    let checked = HeaderSanitize::validate_location(target)
        .map_err(|_e| RestError::BadRequest("unsafe redirect target"))?;
    if checked.contains('@') || checked.contains('#') || checked.contains('\\') {
        return Err(RestError::BadRequest("unsafe redirect target"));
    }
    if authority_has_capture(path_head) {
        return Err(RestError::BadRequest("unsafe redirect target"));
    }
    let path_portion = path_portion_of(path_head);
    if orion_security::canonicalize_path(path_portion).is_err() {
        return Err(RestError::BadRequest("unsafe redirect target"));
    }
    Ok(checked)
}

/// Whether the authority portion of an absolute `scheme://authority/...`
/// target contains a `:param` or `*` capture placeholder. A colon followed
/// by a digit is a port separator, not a placeholder.
fn authority_has_capture(path_head: &str) -> bool {
    let Some(rest) = split_scheme_authority(path_head) else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.contains('*') {
        return true;
    }
    let bytes = authority.as_bytes();
    bytes.iter().enumerate().any(|(i, b)| {
        *b == b':'
            && bytes
                .get(i + 1)
                .is_some_and(|next| !next.is_ascii_digit())
    })
}

fn split_scheme_authority(path_head: &str) -> Option<&str> {
    let (scheme, rest) = path_head.split_once("://")?;
    if scheme.is_empty() || scheme.starts_with('/') {
        return None;
    }
    Some(rest)
}

/// Path portion of a validated target: everything after the authority for
/// absolute targets, the whole head for rooted targets.
fn path_portion_of(path_head: &str) -> &str {
    match split_scheme_authority(path_head) {
        Some(rest) => match rest.find('/') {
            Some(idx) => &rest[idx..],
            None => "/",
        },
        None => path_head,
    }
}

/// Whether adding the exact edge `source -> target` closes a cycle among
/// exact (non-pattern) rules. Only rooted targets form edges; the walk
/// is bounded by the visited set (conservative: methods are ignored, so
/// a GET-only forward edge plus a POST-only back edge still counts).
pub(crate) fn redirect_edge_creates_cycle(
    edges: &[(String, String)],
    source: &str,
    target: &str,
) -> bool {
    let target_path = target.split_once('?').map_or(target, |(head, _)| head);
    if !target_path.starts_with('/') || target_path.contains("://") {
        return false;
    }
    let mut current = target_path;
    let mut visited: Vec<&str> = Vec::with_capacity(edges.len() + 1);
    loop {
        if current == source {
            return true;
        }
        if visited.contains(&current) || visited.len() > edges.len() {
            return false;
        }
        visited.push(current);
        match edges.iter().find(|(from, _)| from.as_str() == current) {
            Some((_, next)) => {
                current = next.split_once('?').map_or(next.as_str(), |(head, _)| head);
            }
            None => return false,
        }
    }
}
