//! Redirect pattern matching and parameter substitution.

pub(super) fn match_redirect_pattern(pattern: &str, path: &str, target: &str) -> Option<String> {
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

pub(super) fn substitute_redirect_params(target: &str, params: &[(String, String)]) -> String {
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
