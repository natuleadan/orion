#![doc = include_str!("../README.md")]

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "cbor-native")]
pub mod cbor_float16;
#[cfg(feature = "cbor-native")]
pub mod cbor_native;
#[cfg(feature = "alloc")]
pub mod content_codec;
#[cfg(feature = "alloc")]
pub mod csv_scan;
#[cfg(feature = "diff")]
pub mod diff;
#[cfg(feature = "enc")]
pub mod enc;
pub mod error;
#[cfg(feature = "lz4")]
pub mod lz4;
#[cfg(feature = "msgpack-native")]
pub mod msgpack_native;
#[cfg(feature = "protobuf")]
pub mod proto_wire;
#[cfg(feature = "snappy")]
pub mod snappy;
#[cfg(feature = "xml")]
pub mod xml_scan;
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
pub mod validate_all;
#[cfg(feature = "json")]
pub use validate_all::{BudgetStatus, ValidationBudget, ValidationIssue, ValidationReport, validate_json_all};
#[cfg(feature = "json")]
pub mod response_schema;
#[cfg(feature = "json")]
pub use response_schema::{ResponseSchemaMode, ResponseSchemaRegistry, normalize_header_schema_names};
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
pub mod config_origin;
#[cfg(feature = "toml")]
pub mod dotenv;
#[cfg(feature = "toml")]
pub mod toml;
#[cfg(feature = "toml")]
pub mod toml_config;
#[cfg(feature = "toml")]
pub mod toml_extended;
pub mod compression_level;
#[cfg(feature = "compression")]
pub mod compression;
#[cfg(feature = "compression")]
mod compression_stream;

#[cfg(feature = "cbor-native")]
pub use cbor_native::{
    CborError, CborLimits, CborStreamDecoder, CborValue, decode_cbor_native,
    encode_cbor_deterministic, encode_cbor_native,
};
#[cfg(feature = "alloc")]
pub use content_codec::{CodecEntry, CodecValue, sanitize_csv_cell, select as select_content_codec};
#[cfg(feature = "alloc")]
pub use csv_scan::{CsvEvent, CsvLimits, CsvScanError, CsvScanner};
#[cfg(feature = "diff")]
pub use diff::{DiffOp, MAX_DIFF_LINES, diff_lines, format_unified};
#[cfg(feature = "enc")]
pub use enc::{
    Base32Alphabet, EncError, UriPercentProfile, decode_base32, encode_base32, percent_decode,
    percent_encode,
};
pub use error::CodecError;
#[cfg(feature = "lz4")]
pub use lz4::{
    DEFAULT_MAX_LZ4_OUT, Lz4Error, lz4_compress_block, lz4_compress_frame, lz4_decompress_block,
    lz4_decompress_frame, xxh32,
};
#[cfg(feature = "msgpack-native")]
pub use msgpack_native::{
    MsgPackError, MsgPackFramer, MsgPackLimits, MsgPackTimestamp, MsgPackValue,
    decode_msgpack_native, encode_msgpack_native, fuzz_parse_msgpack_native,
};
#[cfg(feature = "protobuf")]
pub use proto_wire::{
    MAX_PROTO_FIELD_NUMBER, ProtoLimits, ProtoReader, ProtoWireError, ProtoWireType, ProtoWriter,
    UnknownFields, decode_varint, encode_varint, fuzz_parse_proto_wire, zigzag_decode_i32,
    zigzag_decode_i64, zigzag_encode_i32, zigzag_encode_i64,
};
#[cfg(feature = "snappy")]
pub use snappy::{
    DEFAULT_MAX_SNAPPY_OUT, SnappyError, snappy_compress_block, snappy_compress_frame,
    snappy_decompress_block, snappy_decompress_frame, snappy_masked_crc32c,
};
#[cfg(feature = "toml")]
pub use config_origin::{ConfigIssue, ConfigOrigin, ConfigReport};
#[cfg(feature = "toml")]
pub use dotenv::{DotEnvEntry, DotEnvLimits, parse_dotenv};
#[cfg(feature = "toml")]
pub use toml_extended::{TomlExtendedValue, parse_toml_extended};
#[cfg(feature = "xml")]
pub use xml_scan::{DoctypePolicy, XmlLimits, XmlScanError, XmlScanner, XmlToken};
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
pub mod json_redact;
#[cfg(feature = "json")]
pub use json_redact::JsonRedactor;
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
#[cfg(feature = "jsonl")]
pub mod jsonl;
#[cfg(feature = "jsonl")]
pub use jsonl::{
    JsonlBatchDecoder, JsonlBatchEncoder, JsonlBatchFrame, JsonlBatchLimits, JsonlBatchSlot,
};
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
