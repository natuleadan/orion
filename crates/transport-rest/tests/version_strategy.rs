//! Version negotiation matrix: v2 current, v1 deprecated, v0 gone via URI, header and media type.

use orion_transport_rest::{
    ApiVersion, RestError, VersionStrategy, deprecation_headers, negotiate_version,
};

const SUPPORTED: [ApiVersion; 2] = [ApiVersion::new(1), ApiVersion::new(2)];

fn assert_matrix(version: ApiVersion) {
    let negotiated = negotiate_version(Some(&version.to_string()), &SUPPORTED);
    match version.get() {
        2 => assert_eq!(
            negotiated.expect("v2 is supported"),
            ApiVersion::new(2),
            "v2 must be current"
        ),
        1 => {
            assert_eq!(
                negotiated.expect("v1 is supported"),
                ApiVersion::new(1),
                "v1 must remain negotiable"
            );
            let headers = deprecation_headers(version, 1_900_000_000);
            assert_eq!(
                headers.get("deprecation").map(String::as_str),
                Some("@0"),
                "v1 must advertise deprecation"
            );
            assert_eq!(
                headers.get("sunset").map(String::as_str),
                Some("Sun, 17 Mar 2030 17:46:40 GMT"),
                "v1 sunset must use the HTTP-date contract"
            );
            assert_eq!(
                headers.get("accept-version").map(String::as_str),
                Some("v1"),
                "v1 must advertise the replacement version"
            );
        }
        0 => {
            assert!(
                matches!(negotiated, Err(RestError::Gone)),
                "v0 must be gone"
            );
            assert_eq!(RestError::Gone.status_code(), 410, "retired version is 410");
        }
        other => panic!("unexpected version v{other}"),
    }
}

#[test]
fn uri_strategy_extracts_and_negotiates_e042() {
    for path in ["/v2/orders?x=1", "/./v2/orders", "/api/v2/orders"] {
        assert_eq!(
            VersionStrategy::from_path(path),
            Some(ApiVersion::new(2)),
            "path {path}"
        );
    }
    for (path, expected) in [
        ("/v2/orders", 2_u16),
        ("/api/v1/orders", 1),
        ("/api/V1/orders/99", 1),
        ("/v0/orders", 0),
    ] {
        let version = VersionStrategy::from_path(path).expect("uri version");
        assert_eq!(version.get(), expected);
        assert_matrix(version);
    }
    for bare in ["/orders/2", "/users/42/items/0", "/v/orders", "/orders/vabc"] {
        assert_eq!(
            VersionStrategy::from_path(bare),
            None,
            "bare numeric segment {bare} must not spoof an API version"
        );
    }
}

#[test]
fn header_and_media_type_strategies_cover_e042() {
    for header in ["v2", "V1", "0"] {
        let version = VersionStrategy::resolve(Some(header), "/v2/orders", None)
            .expect("header version");
        assert_matrix(version);
    }
    for value in [
        "application/json; version=v2",
        "application/problem+json; version=V1",
        "text/plain; charset=utf-8; version=0",
    ] {
        let version = VersionStrategy::from_media_type(value).expect("media type version");
        assert_matrix(version);
    }
    assert_eq!(
        VersionStrategy::resolve(
            Some("v3"),
            "/v2/orders",
            Some("application/json; version=v1")
        ),
        Some(ApiVersion::new(3)),
        "explicit header must win"
    );
    assert_eq!(
        VersionStrategy::resolve(None, "/v2/orders", Some("application/json; version=v1")),
        Some(ApiVersion::new(1)),
        "media type must win over path"
    );
}
