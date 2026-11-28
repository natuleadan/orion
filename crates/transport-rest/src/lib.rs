//! HTTP/1.1 and HTTP/2 REST transport adapter with strict OWASP extractors and opt-in TLS.

#[cfg(feature = "assets")]
pub mod assets;
pub mod error;
pub mod extract;
pub mod pipeline;
pub mod response;
pub mod router;
pub mod server;

#[cfg(feature = "assets")]
pub use assets::{AssetStore, InMemoryAssetStore};
pub use error::RestError;
pub use extract::{
    fuzz_parse_rest, parse_byte_range, query_is_safe, reject_smuggling, require_host,
    sanitize_asset_key,
};
pub use pipeline::{
    CachePolicy, HttpMethod, HttpPipeline, HttpRequest, HttpResponse, PipelinePolicy,
    RedirectPolicy,
};
pub use response::{ChunkSink, ResponseBudget};
pub use router::{
    DuplicateParamPolicy, RouteMatch, Router, apply_rate_limit, build_pagination_link, check_header_block_limits,
    check_max_response_bytes, etag_matches, https_redirect_location, negotiate_accept,
    parse_constrained_param, parse_form_urlencoded, parse_query_strict, parse_uuid_param, require_content_type,
    sanitize_csv_cell,
};
#[cfg(feature = "tls")]
pub use server::build_tls_acceptor;
pub use server::{FullBody, ServerTlsConfig, TokioIo, WriteChunkTimeout, collect_limited};
