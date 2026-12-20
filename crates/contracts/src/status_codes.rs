//! Named HTTP status codes (RFC 9110 registry) as plain `u16` constants.
//!
//! The constant names follow the canonical reason phrases; no behavior is
//! attached — mapping helpers such as `ErrorKind::http_status` remain the
//! single place that chooses a code for a given error kind.

/// `100 Continue`.
pub const STATUS_CONTINUE: u16 = 100;
/// `101 Switching Protocols`.
pub const STATUS_SWITCHING_PROTOCOLS: u16 = 101;
/// `102 Processing`.
pub const STATUS_PROCESSING: u16 = 102;
/// `103 Early Hints`.
pub const STATUS_EARLY_HINTS: u16 = 103;
/// `200 OK`.
pub const STATUS_OK: u16 = 200;
/// `201 Created`.
pub const STATUS_CREATED: u16 = 201;
/// `202 Accepted`.
pub const STATUS_ACCEPTED: u16 = 202;
/// `203 Non-Authoritative Information`.
pub const STATUS_NON_AUTHORITATIVE_INFORMATION: u16 = 203;
/// `204 No Content`.
pub const STATUS_NO_CONTENT: u16 = 204;
/// `205 Reset Content`.
pub const STATUS_RESET_CONTENT: u16 = 205;
/// `206 Partial Content`.
pub const STATUS_PARTIAL_CONTENT: u16 = 206;
/// `207 Multi-Status`.
pub const STATUS_MULTI_STATUS: u16 = 207;
/// `208 Already Reported`.
pub const STATUS_ALREADY_REPORTED: u16 = 208;
/// `226 IM Used`.
pub const STATUS_IM_USED: u16 = 226;
/// `300 Multiple Choices`.
pub const STATUS_MULTIPLE_CHOICES: u16 = 300;
/// `301 Moved Permanently`.
pub const STATUS_MOVED_PERMANENTLY: u16 = 301;
/// `302 Found`.
pub const STATUS_FOUND: u16 = 302;
/// `303 See Other`.
pub const STATUS_SEE_OTHER: u16 = 303;
/// `304 Not Modified`.
pub const STATUS_NOT_MODIFIED: u16 = 304;
/// `305 Use Proxy`.
pub const STATUS_USE_PROXY: u16 = 305;
/// `306 Switch Proxy` (reserved; not used for new protocols).
pub const STATUS_SWITCH_PROXY: u16 = 306;
/// `307 Temporary Redirect`.
pub const STATUS_TEMPORARY_REDIRECT: u16 = 307;
/// `308 Permanent Redirect`.
pub const STATUS_PERMANENT_REDIRECT: u16 = 308;
/// `400 Bad Request`.
pub const STATUS_BAD_REQUEST: u16 = 400;
/// `401 Unauthorized`.
pub const STATUS_UNAUTHORIZED: u16 = 401;
/// `402 Payment Required`.
pub const STATUS_PAYMENT_REQUIRED: u16 = 402;
/// `403 Forbidden`.
pub const STATUS_FORBIDDEN: u16 = 403;
/// `404 Not Found`.
pub const STATUS_NOT_FOUND: u16 = 404;
/// `405 Method Not Allowed`.
pub const STATUS_METHOD_NOT_ALLOWED: u16 = 405;
/// `406 Not Acceptable`.
pub const STATUS_NOT_ACCEPTABLE: u16 = 406;
/// `407 Proxy Authentication Required`.
pub const STATUS_PROXY_AUTHENTICATION_REQUIRED: u16 = 407;
/// `408 Request Timeout`.
pub const STATUS_REQUEST_TIMEOUT: u16 = 408;
/// `409 Conflict`.
pub const STATUS_CONFLICT: u16 = 409;
/// `410 Gone`.
pub const STATUS_GONE: u16 = 410;
/// `411 Length Required`.
pub const STATUS_LENGTH_REQUIRED: u16 = 411;
/// `412 Precondition Failed`.
pub const STATUS_PRECONDITION_FAILED: u16 = 412;
/// `413 Content Too Large`.
pub const STATUS_CONTENT_TOO_LARGE: u16 = 413;
/// `414 URI Too Long`.
pub const STATUS_URI_TOO_LONG: u16 = 414;
/// `415 Unsupported Media Type`.
pub const STATUS_UNSUPPORTED_MEDIA_TYPE: u16 = 415;
/// `416 Range Not Satisfiable`.
pub const STATUS_RANGE_NOT_SATISFIABLE: u16 = 416;
/// `417 Expectation Failed`.
pub const STATUS_EXPECTATION_FAILED: u16 = 417;
/// `418 I'm a Teapot`.
pub const STATUS_IM_A_TEAPOT: u16 = 418;
/// `421 Misdirected Request`.
pub const STATUS_MISDIRECTED_REQUEST: u16 = 421;
/// `422 Unprocessable Content`.
pub const STATUS_UNPROCESSABLE_CONTENT: u16 = 422;
/// `423 Locked`.
pub const STATUS_LOCKED: u16 = 423;
/// `424 Failed Dependency`.
pub const STATUS_FAILED_DEPENDENCY: u16 = 424;
/// `425 Too Early`.
pub const STATUS_TOO_EARLY: u16 = 425;
/// `426 Upgrade Required`.
pub const STATUS_UPGRADE_REQUIRED: u16 = 426;
/// `428 Precondition Required`.
pub const STATUS_PRECONDITION_REQUIRED: u16 = 428;
/// `429 Too Many Requests`.
pub const STATUS_TOO_MANY_REQUESTS: u16 = 429;
/// `431 Request Header Fields Too Large`.
pub const STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE: u16 = 431;
/// `451 Unavailable For Legal Reasons`.
pub const STATUS_UNAVAILABLE_FOR_LEGAL_REASONS: u16 = 451;
/// `500 Internal Server Error`.
pub const STATUS_INTERNAL_SERVER_ERROR: u16 = 500;
/// `501 Not Implemented`.
pub const STATUS_NOT_IMPLEMENTED: u16 = 501;
/// `502 Bad Gateway`.
pub const STATUS_BAD_GATEWAY: u16 = 502;
/// `503 Service Unavailable`.
pub const STATUS_SERVICE_UNAVAILABLE: u16 = 503;
/// `504 Gateway Timeout`.
pub const STATUS_GATEWAY_TIMEOUT: u16 = 504;
/// `505 HTTP Version Not Supported`.
pub const STATUS_HTTP_VERSION_NOT_SUPPORTED: u16 = 505;
/// `506 Variant Also Negotiates`.
pub const STATUS_VARIANT_ALSO_NEGOTIATES: u16 = 506;
/// `507 Insufficient Storage`.
pub const STATUS_INSUFFICIENT_STORAGE: u16 = 507;
/// `508 Loop Detected`.
pub const STATUS_LOOP_DETECTED: u16 = 508;
/// `510 Not Extended`.
pub const STATUS_NOT_EXTENDED: u16 = 510;
/// `511 Network Authentication Required`.
pub const STATUS_NETWORK_AUTHENTICATION_REQUIRED: u16 = 511;
