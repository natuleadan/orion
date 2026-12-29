//! RFC 9110 / RFC 3986 redirect evaluation and relative target resolution
//! for the pinned outbound HTTP client.

use orion_contracts::{DomainError, ErrorKind};

use super::{OutboundScheme, RawExchange};
use crate::client::OutboundHttpClient;

#[derive(Debug)]
pub(crate) enum RedirectStep {
    Follow(RedirectNext),
    Return,
}

#[derive(Debug)]
pub(crate) struct RedirectNext {
    pub(crate) url: String,
    pub(crate) verb: String,
    pub(crate) body: Vec<u8>,
    pub(crate) headers: Vec<(String, String)>,
}

pub(crate) fn redirect_next(
    current_url: &str,
    current_verb: &str,
    current_body: &[u8],
    current_headers: &[(String, String)],
    exchange: &RawExchange,
) -> Result<RedirectStep, DomainError> {
    let upper = current_verb.to_ascii_uppercase();
    let is_301_302 = matches!(exchange.status, 301 | 302);
    let is_303 = exchange.status == 303;
    let is_307_308 = matches!(exchange.status, 307 | 308);
    let known_standard = matches!(
        upper.as_str(),
        "HEAD" | "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    );
    if !((is_301_302 || is_303) && known_standard) && !is_307_308 {
        return Ok(RedirectStep::Return);
    }

    let mut locations = exchange
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("location"))
        .map(|(_, value)| value.trim());
    let Some(first_loc) = locations.next() else {
        return Ok(RedirectStep::Return);
    };
    if locations.next().is_some() {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "FACADE_REDIRECT_MULTIPLE_LOCATION",
            "response contains multiple Location headers",
        ));
    }

    let (scheme, authority, current_path) = OutboundHttpClient::split_target(current_url)?;
    let (next_url, next_scheme) = resolve_location(scheme, &authority, &current_path, first_loc)?;

    if scheme == OutboundScheme::Https && next_scheme == OutboundScheme::Http {
        return Err(DomainError::new(
            ErrorKind::Forbidden,
            "FACADE_REDIRECT_DOWNGRADE",
            "refusing https to http redirect downgrade",
        ));
    }

    let rewrite_to_get = (is_301_302 && upper == "POST")
        || (is_303 && !matches!(upper.as_str(), "GET" | "HEAD"));
    let (next_verb, next_body) = if rewrite_to_get {
        (String::from("GET"), Vec::new())
    } else {
        (upper, current_body.to_vec())
    };

    let next_auth = next_authority(&next_url);
    let cross_origin = origin_tuple(scheme, &authority) != origin_tuple(next_scheme, &next_auth);
    let headers: Vec<(String, String)> = current_headers
        .iter()
        .filter(|(name, _)| {
            let drop_framing = rewrite_to_get && is_body_framing_header(name);
            let drop_sensitive = cross_origin && is_sensitive_redirect_header(name);
            !(drop_framing || drop_sensitive)
        })
        .cloned()
        .collect();

    Ok(RedirectStep::Follow(RedirectNext {
        url: next_url,
        verb: next_verb,
        body: next_body,
        headers,
    }))
}

fn resolve_location(
    scheme: OutboundScheme,
    authority: &str,
    current_path: &str,
    raw_location: &str,
) -> Result<(String, OutboundScheme), DomainError> {
    let unsupported = || {
        DomainError::new(
            ErrorKind::InvalidInput,
            "FACADE_REDIRECT_LOCATION_UNSUPPORTED",
            "redirect location form is not followable",
        )
    };
    if raw_location.is_empty()
        || raw_location
            .bytes()
            .any(|byte| byte <= 0x20 || byte == 0x7f)
    {
        return Err(unsupported());
    }
    let without_frag = raw_location.split('#').next().unwrap_or("");
    if without_frag.is_empty() {
        return Err(unsupported());
    }
    let scheme_name = if scheme == OutboundScheme::Https {
        "https"
    } else {
        "http"
    };

    if let Some((candidate_scheme, rest)) = without_frag.split_once("://") {
        let next_scheme = if candidate_scheme.eq_ignore_ascii_case("https") {
            OutboundScheme::Https
        } else if candidate_scheme.eq_ignore_ascii_case("http") {
            OutboundScheme::Http
        } else {
            return Err(unsupported());
        };
        if rest.is_empty() {
            return Err(unsupported());
        }
        return Ok((String::from(without_frag), next_scheme));
    }
    if has_non_http_scheme(without_frag) {
        return Err(unsupported());
    }
    if let Some(scheme_rel) = without_frag.strip_prefix("//") {
        if scheme_rel.is_empty() || scheme_rel.starts_with('/') {
            return Err(unsupported());
        }
        return Ok((format!("{scheme_name}://{scheme_rel}"), scheme));
    }
    if without_frag.starts_with('/') {
        let (path_part, query_part) = split_path_query(without_frag);
        let normalized = remove_dot_segments(path_part);
        return Ok((
            format!("{scheme_name}://{authority}{normalized}{query_part}"),
            scheme,
        ));
    }
    if without_frag.starts_with('?') {
        let base_path = current_path.split('?').next().unwrap_or("/");
        let base_path = if base_path.is_empty() { "/" } else { base_path };
        return Ok((
            format!("{scheme_name}://{authority}{base_path}{without_frag}"),
            scheme,
        ));
    }

    let base_path = current_path.split('?').next().unwrap_or("/");
    let dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..=idx],
        None => "/",
    };
    let (rel_path, query_part) = split_path_query(without_frag);
    let merged = format!("{dir}{rel_path}");
    let normalized = remove_dot_segments(&merged);
    Ok((
        format!("{scheme_name}://{authority}{normalized}{query_part}"),
        scheme,
    ))
}

fn has_non_http_scheme(location: &str) -> bool {
    let Some((prefix, _)) = location.split_once(':') else {
        return false;
    };
    if prefix.is_empty() || prefix.contains('/') || prefix.contains('?') {
        return false;
    }
    let bytes = prefix.as_bytes();
    bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn split_path_query(input: &str) -> (&str, &str) {
    match input.find('?') {
        Some(idx) => (&input[..idx], &input[idx..]),
        None => (input, ""),
    }
}

fn remove_dot_segments(path: &str) -> String {
    let trailing_slash =
        path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..") || path == "." || path == "..";
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = stack.pop();
            }
            other => stack.push(other),
        }
    }
    let mut out = String::from("/");
    out.push_str(&stack.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    out
}

fn is_body_framing_header(name: &str) -> bool {
    name.as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"content-"))
        || name.eq_ignore_ascii_case("expect")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("transfer-encoding")
}

fn is_sensitive_redirect_header(name: &str) -> bool {
    [
        "authorization",
        "cookie",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
    ]
    .iter()
    .any(|sensitive| name.eq_ignore_ascii_case(sensitive))
}

fn next_authority(url: &str) -> String {
    OutboundHttpClient::split_target(url)
        .map_or_else(|_e| String::new(), |(_scheme, authority, _path)| authority)
}

fn origin_tuple(scheme: OutboundScheme, authority: &str) -> (OutboundScheme, String, u32) {
    let host = super::authority_host(authority).to_ascii_lowercase();
    let default_port = if scheme == OutboundScheme::Https {
        443
    } else {
        80
    };
    let port = authority_port(authority).unwrap_or(default_port);
    (scheme, host, port)
}

fn authority_port(authority: &str) -> Option<u32> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (_inside, tail) = rest.split_once(']')?;
        return tail.strip_prefix(':')?.parse().ok();
    }
    let (_head, tail) = authority.rsplit_once(':')?;
    tail.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(status: u16, locations: &[&str]) -> RawExchange {
        RawExchange {
            status,
            headers: locations
                .iter()
                .map(|loc| (String::from("location"), String::from(*loc)))
                .collect(),
            body: Vec::new(),
            body_cap: 4096,
        }
    }

    #[test]
    fn duplicate_location_and_downgrade_are_rejected() {
        let dup = redirect_next(
            "http://example.com/a",
            "GET",
            &[],
            &[],
            &exchange(302, &["/b", "/c"]),
        )
        .expect_err("duplicate location");
        assert_eq!(dup.code(), "FACADE_REDIRECT_MULTIPLE_LOCATION");

        let down = redirect_next(
            "https://example.com/a",
            "GET",
            &[],
            &[],
            &exchange(302, &["http://example.com/b"]),
        )
        .expect_err("downgrade");
        assert_eq!(down.code(), "FACADE_REDIRECT_DOWNGRADE");
    }

    #[test]
    fn post_302_strips_all_content_and_framing_headers_while_put_301_preserves() {
        let headers = vec![
            (String::from("content-type"), String::from("application/json")),
            (String::from("content-length"), String::from("7")),
            (String::from("content-encoding"), String::from("gzip")),
            (String::from("expect"), String::from("100-continue")),
            (String::from("trailer"), String::from("x-sig")),
            (String::from("transfer-encoding"), String::from("chunked")),
            (String::from("x-trace"), String::from("keep")),
        ];
        let RedirectStep::Follow(next) = redirect_next(
            "http://example.com/a",
            "POST",
            b"payload",
            &headers,
            &exchange(302, &["/b"]),
        )
        .expect("follow")
        else {
            panic!("expected follow");
        };
        assert_eq!(next.verb, "GET");
        assert_eq!(next.body.len(), 0);
        assert_eq!(next.headers.len(), 1);
        assert_eq!(next.headers[0].0, "x-trace");

        let RedirectStep::Follow(put_next) = redirect_next(
            "http://example.com/a",
            "PUT",
            b"payload",
            &headers,
            &exchange(301, &["/b"]),
        )
        .expect("follow put")
        else {
            panic!("expected follow");
        };
        assert_eq!(put_next.verb, "PUT");
        assert_eq!(put_next.body, b"payload");
    }

    #[test]
    fn relative_dot_segment_query_and_scheme_relative_locations_resolve() {
        let RedirectStep::Follow(rel) = redirect_next(
            "https://example.com/api/v1/items",
            "GET",
            &[],
            &[],
            &exchange(302, &["../v2/list?p=1#frag"]),
        )
        .expect("relative")
        else {
            panic!("expected follow");
        };
        assert_eq!(rel.url, "https://example.com/api/v2/list?p=1");

        let RedirectStep::Follow(q) = redirect_next(
            "https://example.com/search?old=1",
            "GET",
            &[],
            &[],
            &exchange(302, &["?page=2"]),
        )
        .expect("query")
        else {
            panic!("expected follow");
        };
        assert_eq!(q.url, "https://example.com/search?page=2");

        let RedirectStep::Follow(sr) = redirect_next(
            "https://example.com/a",
            "GET",
            &[],
            &[(String::from("authorization"), String::from("Bearer s"))],
            &exchange(302, &["//cdn.example.net/x"]),
        )
        .expect("scheme-rel")
        else {
            panic!("expected follow");
        };
        assert_eq!(sr.url, "https://cdn.example.net/x");
        assert_eq!(sr.headers.len(), 0);
    }

    #[test]
    fn scheme_upgrade_is_cross_origin_and_strips_credentials() {
        let headers = vec![(String::from("authorization"), String::from("Bearer s"))];
        let RedirectStep::Follow(next) = redirect_next(
            "http://example.com:8080/a",
            "GET",
            &[],
            &headers,
            &exchange(307, &["https://example.com:8080/a"]),
        )
        .expect("upgrade")
        else {
            panic!("expected follow");
        };
        assert_eq!(next.headers.len(), 0);
    }
}
