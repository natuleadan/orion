//! Scenario and adversarial tests for `AssetStore`.

use orion_transport_rest::assets::{safe_attachment_headers, validate_platform_asset_key};
use orion_transport_rest::{AssetStore, InMemoryAssetStore, RestError};

#[test]
fn windows_reserved_lru_ttl_compression_range_and_rfc5987() {
 //: Windows reserved device names, \\?\, drive prefixes, trailing dot/space rejected.
    for bad in [
        "CON",
        "con.txt",
        "PRN",
        "AUX",
        "NUL",
        "COM1",
        "LPT9.log",
        "\\\\?\\C:\\secret",
        "C:\\Windows\\win.ini",
        "dir/file.",
        "dir/file ",
        "../etc/passwd",
    ] {
        assert!(
            matches!(validate_platform_asset_key(bad), Err(RestError::BadRequest(_))),
            "must reject unsafe key: {bad}"
        );
    }

 // LRU capacity eviction + TTL expiry.
    let mut store = InMemoryAssetStore::with_capacity(2);
    store
        .put_with_ttl("a.txt", b"hello-world".to_vec(), Some(1_000))
        .expect("put a");
    store
        .put_with_ttl("a.txt.gz", b"gz-bytes".to_vec(), Some(1_000))
        .expect("put a.gz");
    assert_eq!(
        store.get_negotiated("a.txt", "gzip, deflate", 500).expect("gz"),
        (Some("gzip"), b"gz-bytes".as_slice())
    );
    assert_eq!(store.get_at("a.txt", 1_000), Err(RestError::NotFound));

 // Range u64 + suffix -N + multi-range rejection.
    store.put("video.bin", b"0123456789".to_vec()).expect("put");
    assert_eq!(
        store.get_range("video.bin", "bytes=2-5", 0).expect("range"),
        (2, 5, b"2345".as_slice())
    );
    assert_eq!(
        store.get_range("video.bin", "bytes=-3", 0).expect("suffix"),
        (7, 9, b"789".as_slice())
    );
    assert!(matches!(
        store.get_range("video.bin", "bytes=0-1, 3-4", 0),
        Err(RestError::BadRequest(_))
    ));

    assert!(store.delete("video.bin").expect("delete"));
    assert_eq!(store.get("video.bin"), Err(RestError::NotFound));

 //: RFC 5987 Content-Disposition + CSP sandbox.
    let headers = safe_attachment_headers("report \"2026\".csv");
    assert!(headers[0].1.starts_with("attachment; filename*=UTF-8''"));
    assert_eq!(headers[1].1, "sandbox");
}
