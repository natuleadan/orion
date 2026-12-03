//! HTTP method tokens for the REST pipeline.
//!
//! Closed set on purpose: the wire is parsed as raw text elsewhere and CORS
//! preflight (`OPTIONS`) is answered before reaching this pipeline.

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
        }
    }
 /// Returns `true` for methods that require `Content-Type: application/json`.
    pub const fn is_mutation(self) -> bool {
        matches!(self, Self::Post | Self::Put | Self::Patch | Self::Delete)
    }
}
