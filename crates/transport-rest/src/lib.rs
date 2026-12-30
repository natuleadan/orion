#![doc = include_str!("../README.md")]

#[cfg(feature = "assets")]
pub mod adapters;
pub mod assets;
#[cfg(feature = "crypto")]
pub mod presign;
pub mod content_type_parser;
pub use content_type_parser::{ContentTypeParserEntry, ContentTypeParserFn, ContentTypeParserRegistry};
pub mod error;
pub mod h1_codec;
pub mod http_types;
pub mod media_consts;
#[cfg(feature = "multipart")]
mod multipart_header;
#[cfg(feature = "multipart")]
pub mod multipart;
pub mod templates;
pub use templates::TemplateEngine;
#[cfg(feature = "multipart")]
pub mod multipart_stream;
#[cfg(feature = "sse")]
pub mod sse;
#[cfg(feature = "assets")]
pub mod asset_response;
#[cfg(feature = "assets")]
pub mod contracts_bridge;
pub mod body_signature;
pub mod ceiling;
pub mod extract;
pub mod pagination_query_limits;
pub mod request_extractor;
pub mod validated_body;
pub mod params;
pub mod method;
pub mod pipeline;
pub mod preconditions;
pub mod pagination;
pub mod redirect;
pub mod rewrite;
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
pub use h1_codec::{H1DecodeError, H1Decoder, H1Limits, H1RequestHead, H1Step, fuzz_parse_h1_stream};
pub use extract::{
    cookie_value, fuzz_parse_rest, parse_byte_range, query_is_safe, reject_smuggling,
    require_host, sanitize_asset_key,
};
pub use body_signature::{
    BodySignatureVerifier, BodySigner, GuardedSignatureHeaders, HmacBodySigner, SignedResponseHeaders,
};
pub use request_extractor::{
    ConfiguredExtractor, RequestExtractor, PaginationQuery, Stateless, TransformedQueryParam,
    RequiredCookie, SchemaValidatedBody, run_configured_extractor, run_extractor,
};
pub use validated_body::{Validate, ValidatedBody};
#[cfg(feature = "crypto")]
pub use request_extractor::EncryptedBody;
#[cfg(feature = "assets")]
pub use extract::{RestParserOutcome, RestReplayOutcome, replay_rest};
pub use method::{HttpMethod, method_is_idempotent, method_is_safe};
pub use pipeline::{
    CachePolicy, HttpPipeline, HttpRequest, HttpResponse, PipelinePolicy, RedirectPolicy,
};
pub use redirect::https_redirect_response;
pub use response::{ChunkSink, ResponseBudget};
pub use ceiling::{MaxResponseBytes, ResponseCeiling};
pub use range::{range_response, unsatisfiable_range_response};
pub use params::{
    ChainedValueTransformers, ValueTransformer, ValueTransformKind, ValueTransform, parse_bool, parse_float, parse_int, parse_uuid, trim, with_default,
};
pub use router::{
    DuplicateParamPolicy, RouteGroup, RouteMatch, RoutePolicy, Router, apply_rate_limit, build_pagination_link, check_header_block_limits, pagination_link_header,
    check_max_response_bytes, etag_matches, if_match_precondition, if_range_applies,
    https_redirect_location, negotiate_accept,
    MAX_FORM_VALUES, parse_constrained_param, parse_form_urlencoded, parse_query_strict, parse_query_strict_with_policy, parse_form_urlencoded_with_limit, parse_uuid_param,
    require_content_type,
    sanitize_csv_cell,
};
#[cfg(feature = "crypto")]
pub use presign::{
    PresignedUrl, fuzz_parse_presign, presign_asset_url, verify_asset_signature,
};
#[cfg(feature = "multipart")]
pub use multipart::{
    MultipartFields, MultipartLimits, MultipartPart, ScriptableSniff, detect_mime_from_bytes,
    fuzz_parse_multipart, parse_multipart, sniff_mime, sniff_mime_with,
};
#[cfg(feature = "multipart")]
pub use multipart_stream::{
    SpooledMultipartPart, StreamingMultipartParser, parse_multipart_spooled_reader,
};
#[cfg(feature = "multipart")]
pub use server::upload::SpoolStorage;
#[cfg(feature = "sse")]
pub use sse::{
    SSE_PING, PostSseBody, PostSseStream, SseEvent, EventFanout, fuzz_parse_post_sse, is_ping_due,
    parse_post_sse, parse_post_sse_authorized, sse_response,
};
pub use versioning::{
    DeprecationNotice, format_http_date_utc,
    ApiVersion, MediaType, VersionRequirement, deprecation_headers, negotiate_version, parse_media_type,
};
pub use versioning_strategy::VersionStrategy;
#[cfg(feature = "tls")]
pub use server::{
    ServerTlsOptions, SniCertConfig, build_tls_acceptor, build_tls_acceptor_with_options,
    server_tls_config_from_pkcs12,
};
#[cfg(feature = "tls")]
pub use tls_client::{
    JwsAsymmetricAlg, JwsSignatureError, https_exchange_blocking, https_exchange_blocking_with_client_cert, https_exchange_blocking_with_client_cert_and_peer_check, https_exchange_blocking_with_peer_check,
    sign_jws_pkcs8, verify_jws_signature,
};
#[cfg(feature = "tls")]
pub use tls_reload::ReloadableTlsAcceptor;
pub use server::{FullBody, ServerTlsConfig, TlsMinVersion, TokioIo, WriteChunkTimeout, collect_limited};
#[cfg(feature = "compression")]
pub use server::collect_gunzipped_limited;
