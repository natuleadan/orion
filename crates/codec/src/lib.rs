#![doc = include_str!("../README.md")]

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "alloc")]
pub mod content_codec;
pub mod error;
pub mod depth_limits;
#[cfg(feature = "json")]
pub mod json;
#[cfg(feature = "json")]
pub mod json_codec;
#[cfg(feature = "json")]
pub mod cbor;
#[cfg(feature = "json")]
pub mod msgpack;
#[cfg(feature = "json")]
pub mod xml_codec;
#[cfg(feature = "json")]
pub mod json_pointer;
#[cfg(feature = "json")]
pub mod json_scan;
#[cfg(feature = "json")]
pub mod json_numeric;
#[cfg(feature = "json")]
pub mod json_write;
#[cfg(feature = "json5")]
pub mod json5;
#[cfg(feature = "json")]
pub mod validate;
#[cfg(feature = "json")]
pub mod safe;
#[cfg(feature = "openapi")]
pub mod openapi;
#[cfg(feature = "openapi")]
pub mod openapi_params;
#[cfg(feature = "json")]
pub mod projection;
#[cfg(feature = "sse-decode")]
pub mod sse;
#[cfg(feature = "jsonrpc")]
pub mod jsonrpc;
#[cfg(feature = "toml")]
pub mod toml;
#[cfg(feature = "toml")]
pub mod toml_config;
pub mod compression_level;
#[cfg(feature = "compression")]
pub mod compression;
#[cfg(feature = "compression")]
mod compression_stream;

#[cfg(feature = "alloc")]
pub use content_codec::{CodecEntry, CodecValue, sanitize_csv_cell, select as select_content_codec};
pub use error::CodecError;
#[cfg(feature = "json")]
pub use cbor::{decode_cbor, decode_cbor_with_limits, encode_cbor, encode_cbor_with_limits};
#[cfg(feature = "json")]
pub use msgpack::{decode_msgpack, decode_msgpack_with_limits, encode_msgpack, encode_msgpack_with_limits};
#[cfg(feature = "json")]
pub use xml_codec::{decode_xml, decode_xml_with_limits, encode_xml, encode_xml_with_limits};
#[cfg(feature = "json5")]
pub use json5::{parse_json5, parse_json5_with_limits};
#[cfg(feature = "json")]
pub use json_codec::{DefaultJsonCodec, JsonCodec};
pub use depth_limits::DepthLimits;
#[cfg(feature = "json")]
pub use json::{
    JsonLimits, JsonParseError, JsonValue, NdjsonDecoder, fuzz_parse_json, parse_json,
    parse_json_detailed, parse_json_with_limits, parse_json_with_limits_detailed,
    parse_json_with_limits_detailed_and_scanner, parse_json_with_scanner,
    reject_unknown_fields, to_json_string, to_json_string_with_limits,
};
#[cfg(feature = "json")]
pub use json_pointer::{
    JsonPointerSegment, get_by_json_pointer, get_by_pointer, parse_json_pointer,
};
#[cfg(feature = "json")]
pub use json_scan::{ScalarStringScanner, StringScanner, SwarStringScanner};
#[cfg(feature = "json")]
pub use json_write::to_json_string_pretty_with_indent;
#[cfg(feature = "json")]
pub use json_write::to_json_string_pretty;
#[cfg(feature = "json")]
pub use safe::{SafeStr, escape_html};
#[cfg(feature = "json")]
pub use validate::{parse_pairs_strict, validate_json, validate_str_map};
#[cfg(feature = "openapi")]
pub use openapi::{
    OpenApiDocument, OperationSpec, ResponseSpec, OAuth2Flows, SecurityScheme, project_param_kind,
};
#[cfg(feature = "openapi")]
pub use openapi_params::{
    OperationParameter, ParameterLocation, RequestBodySpec, parameters_from_schema,
};
#[cfg(all(feature = "json", feature = "alloc", target_has_atomic = "ptr"))]
pub use projection::project_for_context;
#[cfg(feature = "json")]
pub use projection::{apply_schema_defaults, project_for_role};
#[cfg(feature = "sse-decode")]
pub use sse::{SseEvent, SseFrameDecoder, fuzz_parse_sse};
#[cfg(feature = "toml")]
#[cfg(feature = "std")]
pub use toml::OsEnvSource;
#[cfg(feature = "toml")]
pub use toml::{
    EnvSource, MapEnvSource, TomlValue, check_plaintext_secrets, expand_env_vars,
    TomlLimits, fuzz_parse_toml, parse_byte_size, parse_toml, parse_toml_with_limits,
};
#[cfg(feature = "toml")]
pub use toml_config::{
    ParserOutcome, ReplayOutcome, parse_cgroup_limit, reject_unknown_keys, replay_toml,
    resolve_operational_value,
};
pub use compression_level::CompressionLevel;
#[cfg(feature = "compression")]
pub use compression::{
    GzipStreamDecoder, GzipStreamEncoder, fuzz_parse_gzip, gzip_compress,
    deflate_compress_with_level, gzip_compress_into, gzip_compress_with_level,
    gzip_decompress_bounded,
};
