//! HTTP/1.1 and HTTP/2 REST transport adapter with strict OWASP extractors and opt-in TLS.

#[cfg(feature = "assets")]
pub mod adapters;
pub mod assets;
#[cfg(feature = "crypto")]
pub mod presign;
pub mod error;
pub mod http_types;
#[cfg(feature = "multipart")]
pub mod multipart;
#[cfg(feature = "sse")]
pub mod sse;
#[cfg(feature = "assets")]
pub mod asset_response;
#[cfg(feature = "assets")]
pub mod contracts_bridge;
pub mod body_signature;
pub mod ceiling;
pub mod extract;
pub mod request_extractor;
pub mod params;
pub mod method;
pub mod pipeline;
pub mod preconditions;
pub mod redirect;
pub mod range;
pub mod response;
pub mod router;
pub mod server;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(feature = "tls")]
pub mod tls_client;
#[cfg(feature = "tls")]
pub mod tls_reload;
pub mod versioning;
pub mod versioning_strategy;

#[cfg(feature = "assets")]
pub use adapters::{DiskAssetStore, EmbedAssetStore, RemoteAssetStore, browse_assets, resolve_index};
pub use assets::{AssetStore, InMemoryAssetStore, slice_asset_range};
#[cfg(feature = "assets")]
pub use asset_response::{AssetDelivery, asset_etag};
#[cfg(feature = "assets")]
pub use contracts_bridge::PortAssetStore;
pub use error::{RestError, RestErrorTranslator};
pub use extract::{
    cookie_value, fuzz_parse_rest, parse_byte_range, query_is_safe, reject_smuggling,
    require_host, sanitize_asset_key,
};
pub use body_signature::{
    BodySignatureVerifier, BodySigner, HmacBodySigner, SignedResponseHeaders,
};
pub use from_request::{
    RequestExtractor, PaginationQuery, TransformedQueryParam, RequiredCookie, SchemaValidatedBody,
    extract_from_request,
};
#[cfg(feature = "crypto")]
pub use from_request::EncryptedBody;
#[cfg(feature = "assets")]
pub use extract::{RestParserOutcome, RestReplayOutcome, replay_rest};
pub use method::HttpMethod;
pub use pipeline::{
    CachePolicy, HttpPipeline, HttpRequest, HttpResponse, PipelinePolicy, RedirectPolicy,
};
pub use redirect::https_redirect_response;
pub use response::{ChunkSink, ResponseBudget};
pub use ceiling::{MaxResponseBytes, ResponseCeiling};
pub use range::{range_response, unsatisfiable_range_response};
pub use params::{
    ValueTransformer, ValueTransformKind, parse_bool, parse_float, parse_int, parse_uuid, trim, with_default,
};
pub use router::{
    DuplicateParamPolicy, RouteGroup, RouteMatch, RoutePolicy, Router, apply_rate_limit, build_pagination_link, check_header_block_limits,
    check_max_response_bytes, etag_matches, if_match_precondition, if_range_applies,
    https_redirect_location, negotiate_accept,
    parse_constrained_param, parse_form_urlencoded, parse_query_strict, parse_uuid_param, require_content_type,
    sanitize_csv_cell,
};
#[cfg(feature = "crypto")]
pub use presign::{
    PresignedUrl, fuzz_parse_presign, presign_asset_url, verify_asset_signature,
};
#[cfg(feature = "multipart")]
pub use multipart::{
    MultipartFields, MultipartLimits, MultipartPart, fuzz_parse_multipart, parse_multipart,
};
#[cfg(feature = "sse")]
pub use sse::{
    SSE_PING, PostSseBody, PostSseStream, SseEvent, EventFanout, fuzz_parse_post_sse, is_ping_due,
    parse_post_sse, parse_post_sse_authorized, sse_response,
};
pub use versioning::{
    ApiVersion, MediaType, deprecation_headers, negotiate_version, parse_media_type,
};
pub use versioning_strategy::VersionStrategy;
#[cfg(feature = "tls")]
pub use server::build_tls_acceptor;
#[cfg(feature = "tls")]
pub use tls_client::{
    JwsAsymmetricAlg, JwsSignatureError, https_exchange_blocking, sign_jws_pkcs8, verify_jws_signature,
};
#[cfg(feature = "tls")]
pub use tls_reload::ReloadableTlsAcceptor;
pub use server::{FullBody, ServerTlsConfig, TlsMinVersion, TokioIo, WriteChunkTimeout, collect_limited};
#[cfg(feature = "compression")]
pub use server::collect_gunzipped_limited;
