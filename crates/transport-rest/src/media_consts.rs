//! Media type and content-coding tokens as constants.

/// `application/json`.
pub const MIME_JSON: &str = "application/json";
/// `application/problem+json`.
pub const MIME_PROBLEM_JSON: &str = "application/problem+json";
/// `application/xml`.
pub const MIME_XML: &str = "application/xml";
/// `text/xml`.
pub const MIME_TEXT_XML: &str = "text/xml";
/// `text/html`.
pub const MIME_HTML: &str = "text/html";
/// `text/plain`.
pub const MIME_TEXT: &str = "text/plain";
/// `text/javascript`.
pub const MIME_JAVASCRIPT: &str = "text/javascript";
/// `application/javascript`.
pub const MIME_APP_JAVASCRIPT: &str = "application/javascript";
/// `application/x-javascript`.
pub const MIME_X_JAVASCRIPT: &str = "application/x-javascript";
/// `text/css`.
pub const MIME_CSS: &str = "text/css";
/// `text/csv`.
pub const MIME_CSV: &str = "text/csv";
/// `text/event-stream`.
pub const MIME_EVENT_STREAM: &str = "text/event-stream";
/// `application/octet-stream`.
pub const MIME_OCTET_STREAM: &str = "application/octet-stream";
/// `application/x-www-form-urlencoded`.
pub const MIME_FORM: &str = "application/x-www-form-urlencoded";
/// `multipart/form-data`.
pub const MIME_MULTIPART: &str = "multipart/form-data";
/// `application/cbor`.
pub const MIME_CBOR: &str = "application/cbor";
/// `application/msgpack`.
pub const MIME_MSGPACK: &str = "application/msgpack";
/// `application/vnd.msgpack`.
pub const MIME_VND_MSGPACK: &str = "application/vnd.msgpack";
/// `image/png`.
pub const MIME_PNG: &str = "image/png";
/// `image/jpeg`.
pub const MIME_JPEG: &str = "image/jpeg";
/// `image/gif`.
pub const MIME_GIF: &str = "image/gif";
/// `image/webp`.
pub const MIME_WEBP: &str = "image/webp";
/// `image/svg+xml`.
pub const MIME_SVG: &str = "image/svg+xml";
/// `application/pdf`.
pub const MIME_PDF: &str = "application/pdf";
/// `application/zip`.
pub const MIME_ZIP: &str = "application/zip";

/// `application/json; charset=utf-8`.
pub const MIME_JSON_UTF8: &str = "application/json; charset=utf-8";
/// `text/html; charset=utf-8`.
pub const MIME_HTML_UTF8: &str = "text/html; charset=utf-8";
/// `text/plain; charset=utf-8`.
pub const MIME_TEXT_UTF8: &str = "text/plain; charset=utf-8";
/// `application/xml; charset=utf-8`.
pub const MIME_XML_UTF8: &str = "application/xml; charset=utf-8";
/// `text/xml; charset=utf-8`.
pub const MIME_TEXT_XML_UTF8: &str = "text/xml; charset=utf-8";
/// `text/javascript; charset=utf-8`.
pub const MIME_JAVASCRIPT_UTF8: &str = "text/javascript; charset=utf-8";
/// `text/css; charset=utf-8`.
pub const MIME_CSS_UTF8: &str = "text/css; charset=utf-8";

/// `gzip` content coding.
pub const CODING_GZIP: &str = "gzip";
/// `deflate` content coding.
pub const CODING_DEFLATE: &str = "deflate";
/// `compress` content coding.
pub const CODING_COMPRESS: &str = "compress";
/// `br` content coding.
pub const CODING_BR: &str = "br";
/// `brotli` content coding (long-form token).
pub const CODING_BROTLI: &str = "brotli";
/// `zstd` content coding.
pub const CODING_ZSTD: &str = "zstd";
/// `identity` content coding.
pub const CODING_IDENTITY: &str = "identity";
