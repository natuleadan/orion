//! Resolves an API version from an incoming facade request.

use orion_transport_rest::{ApiVersion, VersionStrategy};

use crate::http_server::HttpRequest;

/// Resolves the version using header > media type > path precedence.
pub(crate) fn resolve_version(request: &HttpRequest) -> Option<ApiVersion> {
    let header = request.headers.get("accept-version").map(String::as_str);
    let media_type = request
        .headers
        .get("accept")
        .or_else(|| request.headers.get("content-type"))
        .map(String::as_str);
    VersionStrategy::resolve(header, &request.path, media_type)
}
