//! HTTP method tokens for the REST pipeline.
//!
//! The six core methods drive dispatch; the remaining standard tokens are
//! typed for completeness (the wire is parsed as raw text elsewhere and
//! CORS preflight (`OPTIONS`) is answered before reaching this pipeline).

/// HTTP methods relevant to the REST pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HttpMethod {
 /// Read-only request.
    Get,
 /// Read-only request without a response body.
    Head,
 /// Mutating request requiring an explicit `Content-Type`.
    Post,
 /// Mutating request requiring an explicit `Content-Type`.
    Put,
 /// Mutating request requiring an explicit `Content-Type`.
    Patch,
 /// Mutating request requiring an explicit `Content-Type`.
    Delete,
 /// Connection establishment (`CONNECT`); rarely routed by REST handlers.
    Connect,
 /// Capability probe (`OPTIONS`); usually answered by the CORS layer.
    Options,
 /// Safe diagnostic echo (`TRACE`).
    Trace,
 /// Safe query-by-body (`QUERY`); safe, hence idempotent, though it carries a body.
    Query,
}
impl HttpMethod {
 /// Returns the canonical uppercase method token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Connect => "CONNECT",
            Self::Options => "OPTIONS",
            Self::Trace => "TRACE",
            Self::Query => "QUERY",
        }
    }
 /// Returns `true` for methods that mutate state (`POST`, `PUT`, `PATCH`, `DELETE`).
    pub const fn is_mutation(self) -> bool {
        matches!(self, Self::Post | Self::Put | Self::Patch | Self::Delete)
    }

 /// Returns `true` for methods whose payload requires an explicit `Content-Type` (`POST`, `PUT`, `PATCH`, `DELETE`, `QUERY`).
    #[must_use]
    pub const fn requires_content_type(self) -> bool {
        matches!(
            self,
            Self::Post | Self::Put | Self::Patch | Self::Delete | Self::Query
        )
    }

 /// Returns `true` for safe methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`).
    #[must_use]
    pub const fn is_safe(self) -> bool {
        matches!(self, Self::Get | Self::Head | Self::Options | Self::Trace | Self::Query)
    }

 /// Returns `true` for idempotent methods.
    #[must_use]
    pub const fn is_idempotent(self) -> bool {
        matches!(
            self,
            Self::Get | Self::Head | Self::Options | Self::Trace | Self::Query | Self::Put | Self::Delete
        )
    }

 /// Parses a method token (ASCII case-insensitive) into a typed value.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        if token.eq_ignore_ascii_case("GET") {
            Some(Self::Get)
        } else if token.eq_ignore_ascii_case("HEAD") {
            Some(Self::Head)
        } else if token.eq_ignore_ascii_case("POST") {
            Some(Self::Post)
        } else if token.eq_ignore_ascii_case("PUT") {
            Some(Self::Put)
        } else if token.eq_ignore_ascii_case("PATCH") {
            Some(Self::Patch)
        } else if token.eq_ignore_ascii_case("DELETE") {
            Some(Self::Delete)
        } else if token.eq_ignore_ascii_case("CONNECT") {
            Some(Self::Connect)
        } else if token.eq_ignore_ascii_case("OPTIONS") {
            Some(Self::Options)
        } else if token.eq_ignore_ascii_case("TRACE") {
            Some(Self::Trace)
        } else if token.eq_ignore_ascii_case("QUERY") {
            Some(Self::Query)
        } else {
            None
        }
    }
}

/// Returns `true` when `method` (a raw token) is safe, case-insensitively.
#[must_use]
pub fn method_is_safe(method: &str) -> bool {
    HttpMethod::parse(method).is_some_and(HttpMethod::is_safe)
}

/// Returns `true` when `method` (a raw token) is idempotent, case-insensitively.
#[must_use]
pub fn method_is_idempotent(method: &str) -> bool {
    HttpMethod::parse(method).is_some_and(HttpMethod::is_idempotent)
}

#[cfg(test)]
mod tests {
    use super::{HttpMethod, method_is_idempotent, method_is_safe};

    #[test]
    fn extended_tokens_parse_and_classify() {
        assert_eq!(HttpMethod::parse("query"), Some(HttpMethod::Query));
        assert_eq!(HttpMethod::parse("CONNECT"), Some(HttpMethod::Connect));
        assert_eq!(HttpMethod::parse("WAT"), None);
        assert!(HttpMethod::Options.is_safe() && HttpMethod::Trace.is_safe());
        assert!(HttpMethod::Query.is_idempotent() && HttpMethod::Put.is_idempotent());
        assert!(!HttpMethod::Post.is_safe() && !HttpMethod::Post.is_idempotent());
        assert!(method_is_safe("head") && method_is_idempotent("delete"));
        assert!(!method_is_safe("post") && !method_is_idempotent("patch"));
    }
}
