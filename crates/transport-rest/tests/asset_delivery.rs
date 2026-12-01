//! Asset delivery, portable port, and observable extractor replay.

use std::future::Future;
use std::path::Path;
use std::task::{Context, Poll, Waker};

use orion_contracts::AssetStore as _;
use orion_transport_rest::{
    AssetDelivery, AssetStore, CachePolicy, HttpMethod, HttpPipeline, HttpRequest, InMemoryAssetStore,
    PipelinePolicy, PortAssetStore, RedirectPolicy, RestParserOutcome, asset_etag, replay_rest,
};
use orion_transport_rest::presign::{MAX_PRESIGN_TTL_MS, presign_asset_url};

fn request(headers: &[(&str, &str)]) -> HttpRequest {
    let mut all = vec![("host", "api.example.com")];
    all.extend_from_slice(headers);
    let owned: Vec<(String, String)> = all
        .iter()
        .map(|(name, value)| (String::from(*name), String::from(*value)))
        .collect();
    HttpRequest::new(HttpMethod::Get, "/a.txt", "", &owned, b"{}", 0)
}

#[test]
fn precompressed_delivery_serves_the_stored_variant() {
    let mut store = InMemoryAssetStore::new();
    store.put("a.txt", b"0123456789".to_vec()).expect("put");
    store.put("a.txt.gz", b"gz-bytes".to_vec()).expect("put gzip");
    let mut pipeline = HttpPipeline::new(PipelinePolicy::new());
    let response = pipeline.serve_asset_with(
        &request(&[("accept-encoding", "gzip")]),
        "a.txt",
        &store,
        &AssetDelivery::new().with_precompressed(),
    );
    assert_eq!(response.status(), 200);
    assert_eq!(response.header("content-encoding"), Some("gzip"));
    assert_eq!(response.body(), b"gz-bytes");
    assert!(response
        .header("vary")
        .is_some_and(|value| value.contains("Accept-Encoding")));
}

#[test]
fn derived_etag_drives_strong_conditional_responses() {
    let mut store = InMemoryAssetStore::new();
    store.put("a.txt", b"abc".to_vec()).expect("put");
    let mut pipeline = HttpPipeline::new(PipelinePolicy::new());
    let fresh = pipeline.serve_asset_with(&request(&[]), "a.txt", &store, &AssetDelivery::new());
    let etag = fresh.header("etag").expect("etag").to_string();
    assert_eq!(etag, asset_etag(b"abc"));
    assert_ne!(etag, asset_etag(b"abd"));

    let conditional = pipeline.serve_asset_with(
        &request(&[("if-none-match", &etag)]),
        "a.txt",
        &store,
        &AssetDelivery::new(),
    );
    assert_eq!(conditional.status(), 304);
    assert_eq!(conditional.body(), b"");
    assert_eq!(conditional.header("etag"), Some(etag.as_str()));
    assert!(conditional.header("content-encoding").is_none());
}

#[test]
fn if_match_mismatch_returns_412_and_stale_if_range_is_ignored() {
    let mut store = InMemoryAssetStore::new();
    store.put("a.txt", b"0123456789".to_vec()).expect("put");
    let mut pipeline = HttpPipeline::new(PipelinePolicy::new());
    let mismatch = pipeline.serve_asset_with(
        &request(&[("if-match", "\"wrong\"")]),
        "a.txt",
        &store,
        &AssetDelivery::new(),
    );
    assert_eq!(mismatch.status(), 412);

    let stale = pipeline.serve_asset_with(
        &request(&[("range", "bytes=2-5"), ("if-range", "\"old\"")]),
        "a.txt",
        &store,
        &AssetDelivery::new(),
    );
    assert_eq!(stale.status(), 200);
    assert_eq!(stale.body(), b"0123456789");

    let wrapper = pipeline.serve_asset(
        &request(&[("range", "bytes=2-5"), ("if-range", "\"old\"")]),
        "a.txt",
        &store,
    );
    assert_eq!(wrapper.status(), 200);
}

#[test]
fn range_can_be_disabled() {
    let mut store = InMemoryAssetStore::new();
    store.put("a.txt", b"0123456789".to_vec()).expect("put");
    let mut pipeline = HttpPipeline::new(PipelinePolicy::new());
    let response = pipeline.serve_asset_with(
        &request(&[("range", "bytes=2-5")]),
        "a.txt",
        &store,
        &AssetDelivery::new().without_range(),
    );
    assert_eq!(response.status(), 200);
    assert_eq!(response.body(), b"0123456789");
    assert!(response.header("content-range").is_none());
}

#[test]
fn gzip_does_not_mix_entities_with_byte_ranges() {
    let mut store = InMemoryAssetStore::new();
    store.put("a.txt", b"0123456789".to_vec()).expect("put");
    let policy = PipelinePolicy::new().with_gzip_threshold(4);
    let mut pipeline = HttpPipeline::new(policy);
    let response = pipeline.serve_asset_with(
        &request(&[("accept-encoding", "gzip"), ("range", "bytes=2-5")]),
        "a.txt",
        &store,
        &AssetDelivery::new(),
    );
    assert_eq!(response.status(), 200);
    assert_eq!(response.header("content-encoding"), Some("gzip"));
    assert!(response.header("content-range").is_none());
    assert_eq!(response.body(), orion_codec::gzip_compress(b"0123456789"));
    assert!(response
        .header("vary")
        .is_some_and(|value| value.contains("Accept-Encoding")));
}

#[test]
fn download_headers_are_emitted_for_the_named_asset() {
    let mut store = InMemoryAssetStore::new();
    store.put("report.csv", b"a,b".to_vec()).expect("put");
    let mut pipeline = HttpPipeline::new(PipelinePolicy::new());
    let response = pipeline.serve_asset_with(
        &request(&[]),
        "report.csv",
        &store,
        &AssetDelivery::new().as_download(),
    );
    assert!(response
        .header("content-disposition")
        .is_some_and(|value| value.starts_with("attachment; filename*=UTF-8''")));
    assert_eq!(response.header("content-security-policy"), Some("sandbox"));
}

#[test]
fn response_ceiling_and_cache_posture_are_preserved() {
    let mut store = InMemoryAssetStore::new();
    store.put("a.txt", b"0123456789".to_vec()).expect("put");
    let mut ceiling = HttpPipeline::new(PipelinePolicy::new().with_max_response_bytes(4));
    let rejected = ceiling.serve_asset_with(&request(&[]), "a.txt", &store, &AssetDelivery::new());
    assert_eq!(rejected.status(), 413);

    let policy = PipelinePolicy::new()
        .with_gzip_threshold(4)
        .with_posture(RedirectPolicy::None, CachePolicy::NoStore);
    let mut no_store = HttpPipeline::new(policy);
    let response = no_store.serve_asset_with(
        &request(&[("accept-encoding", "gzip")]),
        "a.txt",
        &store,
        &AssetDelivery::new(),
    );
    assert_eq!(response.header("cache-control"), Some("no-store"));
    let vary = response.header("vary").expect("vary");
    assert!(vary.contains("Authorization, Cookie"));
    assert!(vary.contains("Accept-Encoding"));

    let mut public = HttpPipeline::new(PipelinePolicy::new());
    let response = public.serve_asset_with(&request(&[]), "a.txt", &store, &AssetDelivery::new());
    assert_eq!(
        response.header("cache-control"),
        Some("public, max-age=60")
    );
}

#[test]
fn portable_asset_port_returns_the_stored_payload() {
    let mut store = InMemoryAssetStore::new();
    store.put("a.txt", b"abc".to_vec()).expect("put");
    let port = PortAssetStore::from_store(store);
    let mut future = Box::pin(port.get_asset("a.txt"));
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    let result = match future.as_mut().poll(&mut context) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("port future must be immediately ready"),
    };
    assert_eq!(result.expect("port result"), Some(b"abc".to_vec()));
}

#[test]
fn replay_exposes_per_seed_extractor_outcomes() {
    let rejected = replay_rest(b"CON.txt").expect("utf-8");
    assert_eq!(rejected.asset_key, RestParserOutcome::Rejected);
    let accepted = replay_rest(b"report.txt").expect("utf-8");
    assert_eq!(accepted.asset_key, RestParserOutcome::Accepted);
    assert_eq!(replay_rest(&[0xff]), None);

    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/extractors");
    let seed = std::fs::read(corpus.join("seed_05_windows_reserved.txt")).expect("seed");
    assert_eq!(
        replay_rest(&seed).expect("utf-8 seed").asset_key,
        RestParserOutcome::Rejected
    );
}

#[test]
fn presign_lifetime_is_capped() {
    let signed = presign_asset_url("a.txt", "https://cdn", b"secret", u64::MAX, 1_000)
        .expect("signed");
    assert_eq!(signed.expires_at_ms, 1_000 + MAX_PRESIGN_TTL_MS);
    assert!(signed.url.contains("expires=86401000"));
}

#[test]
fn brotli_negotiation_and_derived_etag_are_deterministic() {
    let payloads: [&[u8]; 4] = [b"", b"a", b"abc", b"\x00\xff_binary"];
    let mut tags = Vec::new();
    for payload in payloads {
        let tag = asset_etag(payload);
        assert_eq!(tag, asset_etag(payload));
        assert!(!tags.contains(&tag));
        tags.push(tag);
    }

    let mut store = InMemoryAssetStore::new();
    store.put("a.txt", b"plain".to_vec()).expect("put");
    store.put("a.txt.br", b"br-bytes".to_vec()).expect("put br");
    let mut pipeline = HttpPipeline::new(PipelinePolicy::new());
    let fresh = pipeline.serve_asset_with(
        &request(&[("accept-encoding", "br")]),
        "a.txt",
        &store,
        &AssetDelivery::new().with_precompressed(),
    );
    assert_eq!(fresh.status(), 200);
    assert_eq!(fresh.header("content-encoding"), Some("br"));
    assert_eq!(fresh.body(), b"br-bytes");
    let etag = fresh.header("etag").expect("etag").to_string();
    assert_eq!(etag, asset_etag(b"br-bytes"));

    let conditional = pipeline.serve_asset_with(
        &request(&[("accept-encoding", "br"), ("if-none-match", &etag)]),
        "a.txt",
        &store,
        &AssetDelivery::new().with_precompressed(),
    );
    assert_eq!(conditional.status(), 304);
    assert_eq!(conditional.body(), b"");
    assert_eq!(conditional.header("etag"), Some(etag.as_str()));
    assert!(conditional
        .header("vary")
        .is_some_and(|value| value.contains("Accept-Encoding")));
    assert!(conditional.header("content-encoding").is_none());
}
