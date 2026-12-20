//! Canonical lowercase HTTP header field names as constants.
//!
//! Header names on the wire are matched case-insensitively by consumers;
//! these constants carry the canonical lowercase spelling used internally.

/// `accept`.
pub const HEADER_ACCEPT: &str = "accept";
/// `accept-charset`.
pub const HEADER_ACCEPT_CHARSET: &str = "accept-charset";
/// `accept-encoding`.
pub const HEADER_ACCEPT_ENCODING: &str = "accept-encoding";
/// `accept-language`.
pub const HEADER_ACCEPT_LANGUAGE: &str = "accept-language";
/// `accept-ranges`.
pub const HEADER_ACCEPT_RANGES: &str = "accept-ranges";
/// `access-control-allow-credentials`.
pub const HEADER_ACCESS_CONTROL_ALLOW_CREDENTIALS: &str = "access-control-allow-credentials";
/// `access-control-allow-headers`.
pub const HEADER_ACCESS_CONTROL_ALLOW_HEADERS: &str = "access-control-allow-headers";
/// `access-control-allow-methods`.
pub const HEADER_ACCESS_CONTROL_ALLOW_METHODS: &str = "access-control-allow-methods";
/// `access-control-allow-origin`.
pub const HEADER_ACCESS_CONTROL_ALLOW_ORIGIN: &str = "access-control-allow-origin";
/// `access-control-expose-headers`.
pub const HEADER_ACCESS_CONTROL_EXPOSE_HEADERS: &str = "access-control-expose-headers";
/// `access-control-max-age`.
pub const HEADER_ACCESS_CONTROL_MAX_AGE: &str = "access-control-max-age";
/// `access-control-request-headers`.
pub const HEADER_ACCESS_CONTROL_REQUEST_HEADERS: &str = "access-control-request-headers";
/// `access-control-request-method`.
pub const HEADER_ACCESS_CONTROL_REQUEST_METHOD: &str = "access-control-request-method";
/// `access-control-request-private-network`.
pub const HEADER_ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK: &str = "access-control-request-private-network";
/// `age`.
pub const HEADER_AGE: &str = "age";
/// `allow`.
pub const HEADER_ALLOW: &str = "allow";
/// `authorization`.
pub const HEADER_AUTHORIZATION: &str = "authorization";
/// `cache-control`.
pub const HEADER_CACHE_CONTROL: &str = "cache-control";
/// `connection`.
pub const HEADER_CONNECTION: &str = "connection";
/// `content-disposition`.
pub const HEADER_CONTENT_DISPOSITION: &str = "content-disposition";
/// `content-encoding`.
pub const HEADER_CONTENT_ENCODING: &str = "content-encoding";
/// `content-language`.
pub const HEADER_CONTENT_LANGUAGE: &str = "content-language";
/// `content-length`.
pub const HEADER_CONTENT_LENGTH: &str = "content-length";
/// `content-location`.
pub const HEADER_CONTENT_LOCATION: &str = "content-location";
/// `content-range`.
pub const HEADER_CONTENT_RANGE: &str = "content-range";
/// `content-type`.
pub const HEADER_CONTENT_TYPE: &str = "content-type";
/// `cookie`.
pub const HEADER_COOKIE: &str = "cookie";
/// `date`.
pub const HEADER_DATE: &str = "date";
/// `dnt`.
pub const HEADER_DNT: &str = "dnt";
/// `early-data`.
pub const HEADER_EARLY_DATA: &str = "early-data";
/// `etag`.
pub const HEADER_ETAG: &str = "etag";
/// `expect`.
pub const HEADER_EXPECT: &str = "expect";
/// `expires`.
pub const HEADER_EXPIRES: &str = "expires";
/// `forwarded`.
pub const HEADER_FORWARDED: &str = "forwarded";
/// `from`.
pub const HEADER_FROM: &str = "from";
/// `host`.
pub const HEADER_HOST: &str = "host";
/// `if-match`.
pub const HEADER_IF_MATCH: &str = "if-match";
/// `if-modified-since`.
pub const HEADER_IF_MODIFIED_SINCE: &str = "if-modified-since";
/// `if-none-match`.
pub const HEADER_IF_NONE_MATCH: &str = "if-none-match";
/// `if-range`.
pub const HEADER_IF_RANGE: &str = "if-range";
/// `if-unmodified-since`.
pub const HEADER_IF_UNMODIFIED_SINCE: &str = "if-unmodified-since";
/// `last-modified`.
pub const HEADER_LAST_MODIFIED: &str = "last-modified";
/// `link`.
pub const HEADER_LINK: &str = "link";
/// `location`.
pub const HEADER_LOCATION: &str = "location";
/// `origin`.
pub const HEADER_ORIGIN: &str = "origin";
/// `pragma`.
pub const HEADER_PRAGMA: &str = "pragma";
/// `proxy-authenticate`.
pub const HEADER_PROXY_AUTHENTICATE: &str = "proxy-authenticate";
/// `proxy-authorization`.
pub const HEADER_PROXY_AUTHORIZATION: &str = "proxy-authorization";
/// `range`.
pub const HEADER_RANGE: &str = "range";
/// `referer`.
pub const HEADER_REFERER: &str = "referer";
/// `retry-after`.
pub const HEADER_RETRY_AFTER: &str = "retry-after";
/// `sec-fetch-dest`.
pub const HEADER_SEC_FETCH_DEST: &str = "sec-fetch-dest";
/// `sec-fetch-mode`.
pub const HEADER_SEC_FETCH_MODE: &str = "sec-fetch-mode";
/// `sec-fetch-site`.
pub const HEADER_SEC_FETCH_SITE: &str = "sec-fetch-site";
/// `sec-fetch-user`.
pub const HEADER_SEC_FETCH_USER: &str = "sec-fetch-user";
/// `server`.
pub const HEADER_SERVER: &str = "server";
/// `set-cookie`.
pub const HEADER_SET_COOKIE: &str = "set-cookie";
/// `strict-transport-security`.
pub const HEADER_STRICT_TRANSPORT_SECURITY: &str = "strict-transport-security";
/// `te`.
pub const HEADER_TE: &str = "te";
/// `trailer`.
pub const HEADER_TRAILER: &str = "trailer";
/// `transfer-encoding`.
pub const HEADER_TRANSFER_ENCODING: &str = "transfer-encoding";
/// `upgrade`.
pub const HEADER_UPGRADE: &str = "upgrade";
/// `user-agent`.
pub const HEADER_USER_AGENT: &str = "user-agent";
/// `vary`.
pub const HEADER_VARY: &str = "vary";
/// `via`.
pub const HEADER_VIA: &str = "via";
/// `warning`.
pub const HEADER_WARNING: &str = "warning";
/// `www-authenticate`.
pub const HEADER_WWW_AUTHENTICATE: &str = "www-authenticate";
/// `x-content-type-options`.
pub const HEADER_X_CONTENT_TYPE_OPTIONS: &str = "x-content-type-options";
/// `x-forwarded-for`.
pub const HEADER_X_FORWARDED_FOR: &str = "x-forwarded-for";
/// `x-forwarded-host`.
pub const HEADER_X_FORWARDED_HOST: &str = "x-forwarded-host";
/// `x-forwarded-port`.
pub const HEADER_X_FORWARDED_PORT: &str = "x-forwarded-port";
/// `x-forwarded-proto`.
pub const HEADER_X_FORWARDED_PROTO: &str = "x-forwarded-proto";
/// `x-frame-options`.
pub const HEADER_X_FRAME_OPTIONS: &str = "x-frame-options";
/// `x-real-ip`.
pub const HEADER_X_REAL_IP: &str = "x-real-ip";
/// `x-request-id`.
pub const HEADER_X_REQUEST_ID: &str = "x-request-id";

/// `access-control-allow-private-network`.
pub const HEADER_ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK: &str = "access-control-allow-private-network";
/// `accept-ch`.
pub const HEADER_ACCEPT_CH: &str = "accept-ch";
/// `accept-ch-lifetime`.
pub const HEADER_ACCEPT_CH_LIFETIME: &str = "accept-ch-lifetime";
/// `accept-patch`.
pub const HEADER_ACCEPT_PATCH: &str = "accept-patch";
/// `accept-push-policy`.
pub const HEADER_ACCEPT_PUSH_POLICY: &str = "accept-push-policy";
/// `accept-signature`.
pub const HEADER_ACCEPT_SIGNATURE: &str = "accept-signature";
/// `alt-svc`.
pub const HEADER_ALT_SVC: &str = "alt-svc";
/// `clear-site-data`.
pub const HEADER_CLEAR_SITE_DATA: &str = "clear-site-data";
/// `content-dpr`.
pub const HEADER_CONTENT_DPR: &str = "content-dpr";
/// `content-security-policy`.
pub const HEADER_CONTENT_SECURITY_POLICY: &str = "content-security-policy";
/// `content-security-policy-report-only`.
pub const HEADER_CONTENT_SECURITY_POLICY_REPORT_ONLY: &str = "content-security-policy-report-only";
/// `cross-origin-resource-policy`.
pub const HEADER_CROSS_ORIGIN_RESOURCE_POLICY: &str = "cross-origin-resource-policy";
/// `dpr`.
pub const HEADER_DPR: &str = "dpr";
/// `expect-ct`.
pub const HEADER_EXPECT_CT: &str = "expect-ct";
/// `index`.
pub const HEADER_INDEX: &str = "index";
/// `keep-alive`.
pub const HEADER_KEEP_ALIVE: &str = "keep-alive";
/// `large-allocation`.
pub const HEADER_LARGE_ALLOCATION: &str = "large-allocation";
/// `last-event-id`.
pub const HEADER_LAST_EVENT_ID: &str = "last-event-id";
/// `max-forwards`.
pub const HEADER_MAX_FORWARDS: &str = "max-forwards";
/// `nel`.
pub const HEADER_NEL: &str = "nel";
/// `permissions-policy`.
pub const HEADER_PERMISSIONS_POLICY: &str = "permissions-policy";
/// `ping-from`.
pub const HEADER_PING_FROM: &str = "ping-from";
/// `ping-to`.
pub const HEADER_PING_TO: &str = "ping-to";
/// `public-key-pins`.
pub const HEADER_PUBLIC_KEY_PINS: &str = "public-key-pins";
/// `public-key-pins-report-only`.
pub const HEADER_PUBLIC_KEY_PINS_REPORT_ONLY: &str = "public-key-pins-report-only";
/// `push-policy`.
pub const HEADER_PUSH_POLICY: &str = "push-policy";
/// `referrer-policy`.
pub const HEADER_REFERRER_POLICY: &str = "referrer-policy";
/// `report-to`.
pub const HEADER_REPORT_TO: &str = "report-to";
/// `save-data`.
pub const HEADER_SAVE_DATA: &str = "save-data";
/// `sec-websocket-accept`.
pub const HEADER_SEC_WEBSOCKET_ACCEPT: &str = "sec-websocket-accept";
/// `sec-websocket-extensions`.
pub const HEADER_SEC_WEBSOCKET_EXTENSIONS: &str = "sec-websocket-extensions";
/// `sec-websocket-key`.
pub const HEADER_SEC_WEBSOCKET_KEY: &str = "sec-websocket-key";
/// `sec-websocket-protocol`.
pub const HEADER_SEC_WEBSOCKET_PROTOCOL: &str = "sec-websocket-protocol";
/// `sec-websocket-version`.
pub const HEADER_SEC_WEBSOCKET_VERSION: &str = "sec-websocket-version";
/// `server-timing`.
pub const HEADER_SERVER_TIMING: &str = "server-timing";
/// `signature`.
pub const HEADER_SIGNATURE: &str = "signature";
/// `signed-headers`.
pub const HEADER_SIGNED_HEADERS: &str = "signed-headers";
/// `sourcemap`.
pub const HEADER_SOURCEMAP: &str = "sourcemap";
/// `timing-allow-origin`.
pub const HEADER_TIMING_ALLOW_ORIGIN: &str = "timing-allow-origin";
/// `tk`.
pub const HEADER_TK: &str = "tk";
/// `upgrade-insecure-requests`.
pub const HEADER_UPGRADE_INSECURE_REQUESTS: &str = "upgrade-insecure-requests";
/// `viewport-width`.
pub const HEADER_VIEWPORT_WIDTH: &str = "viewport-width";
/// `width`.
pub const HEADER_WIDTH: &str = "width";
/// `x-dns-prefetch-control`.
pub const HEADER_X_DNS_PREFETCH_CONTROL: &str = "x-dns-prefetch-control";
/// `x-download-options`.
pub const HEADER_X_DOWNLOAD_OPTIONS: &str = "x-download-options";
/// `x-forwarded-protocol`.
pub const HEADER_X_FORWARDED_PROTOCOL: &str = "x-forwarded-protocol";
/// `x-forwarded-ssl`.
pub const HEADER_X_FORWARDED_SSL: &str = "x-forwarded-ssl";
/// `x-permitted-cross-domain-policies`.
pub const HEADER_X_PERMITTED_CROSS_DOMAIN_POLICIES: &str = "x-permitted-cross-domain-policies";
/// `x-pingback`.
pub const HEADER_X_PINGBACK: &str = "x-pingback";
/// `x-powered-by`.
pub const HEADER_X_POWERED_BY: &str = "x-powered-by";
/// `x-requested-with`.
pub const HEADER_X_REQUESTED_WITH: &str = "x-requested-with";
/// `x-response-time`.
pub const HEADER_X_RESPONSE_TIME: &str = "x-response-time";
/// `x-robots-tag`.
pub const HEADER_X_ROBOTS_TAG: &str = "x-robots-tag";
/// `x-ua-compatible`.
pub const HEADER_X_UA_COMPATIBLE: &str = "x-ua-compatible";
/// `x-url-scheme`.
pub const HEADER_X_URL_SCHEME: &str = "x-url-scheme";
/// `x-xss-protection`.
pub const HEADER_X_XSS_PROTECTION: &str = "x-xss-protection";

