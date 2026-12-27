//! Reproducible offline layer benchmarks (`json`, `router`, `cache`, `wire`).

use std::collections::BTreeMap;
use std::time::Instant;

use orion_codec::json::{JsonValue, parse_json, to_json_string};
use orion_runtime::InMemoryCacheStore;
use orion_transport_rest::Router;
use orion_wire::{append_crc32c, cobs_decode, cobs_encode, verify_crc32c};

fn run_json_bench(iters: u32) -> f64 {
    let start = Instant::now();
    for i in 0..iters {
        let mut obj = BTreeMap::new();
        obj.insert(String::from("id"), JsonValue::Integer(i64::from(i)));
        obj.insert(String::from("ok"), JsonValue::Bool(true));
        let encoded = to_json_string(&JsonValue::Object(obj)).expect("encode");
        let _ = parse_json(&encoded).expect("decode");
    }
    f64::from(iters) / start.elapsed().as_secs_f64().max(1e-9)
}

fn run_router_bench(iters: u32) -> f64 {
    let mut router = Router::new();
    router.add_route("GET", "/v1/orders/:id", "get_order");
    router.add_route("POST", "/v1/orders", "create_order");
    let start = Instant::now();
    for _ in 0..iters {
        let _ = router.match_route("GET", "/v1/orders/42");
    }
    f64::from(iters) / start.elapsed().as_secs_f64().max(1e-9)
}

/// Pre-registered route shapes for the routing scenarios.
#[derive(Clone, Copy)]
enum RouterShape {
    /// Shared first segment (`/v1/r{i}/:id`): index cannot flatten the bucket.
    SharedPrefix,
    /// Distinct first segment (`/r{i}/:id`): index should flatten it.
    DistinctFirst,
}

/// Builds an `n`-route router in one of the two pre-registered shapes .
fn build_router_n(n: usize, shape: RouterShape) -> Router<&'static str> {
    let mut router = Router::new();
    for i in 0..n {
        let pattern = match shape {
            RouterShape::SharedPrefix => format!("/v1/r{i}/:id"),
            RouterShape::DistinctFirst => format!("/r{i}/:id"),
        };
        router.add_route("GET", Box::leak(pattern.into_boxed_str()), "hit");
    }
    router
}

/// Shape A2 (discriminating): `/v1/:x/s{i}` — losers match structurally up to
/// the exact suffix, so decoding during the structural phase is measurable.
fn build_router_a2(n: usize) -> Router<&'static str> {
    let mut router = Router::new();
    for i in 0..n {
        let pattern = format!("/v1/:x/s{i}");
        router.add_route("GET", Box::leak(pattern.into_boxed_str()), "hit");
    }
    router
}

fn run_router_n_bench(router: &Router<&'static str>, path: &str, iters: u32) -> f64 {
    let start = Instant::now();
    for _ in 0..iters {
        let _ = router.match_route_checked("GET", path).is_ok();
    }
    f64::from(iters) / start.elapsed().as_secs_f64().max(1e-9)
}

fn run_resolve_n_bench(router: &Router<&'static str>, path: &str, iters: u32) -> f64 {
    let start = Instant::now();
    for _ in 0..iters {
        let _ = router.resolve("GET", path);
    }
    f64::from(iters) / start.elapsed().as_secs_f64().max(1e-9)
}

fn run_cache_bench(iters: u32) -> f64 {
    let cache = InMemoryCacheStore::new();
    let start = Instant::now();
    for i in 0..iters {
        let key = format!("k-{}", i % 64);
        cache.set_sync(&key, b"val", 60_000).expect("set");
        let _ = cache.get_sync(&key).expect("get");
    }
    f64::from(iters) / start.elapsed().as_secs_f64().max(1e-9)
}

fn run_wire_bench(iters: u32) -> f64 {
    let payload = b"orion-wire-bench-payload";
    let mut with_crc = vec![0_u8; payload.len() + 4];
    with_crc[..payload.len()].copy_from_slice(payload);
    let crc_len = append_crc32c(&mut with_crc, payload.len()).expect("crc");
    let mut enc = vec![0_u8; crc_len + 4];
    let mut dec = vec![0_u8; crc_len + 4];
    let start = Instant::now();
    for _ in 0..iters {
        let n = cobs_encode(&with_crc[..crc_len], &mut enc).expect("enc");
        let m = cobs_decode(&enc[..n], &mut dec).expect("dec");
        let _ = verify_crc32c(&dec[..m]).expect("verify");
    }
    f64::from(iters) / start.elapsed().as_secs_f64().max(1e-9)
}

#[test]
fn layer_benchmarks_smoke() {
    assert!(run_json_bench(100) > 0.0);
    assert!(run_router_bench(100) > 0.0);
    assert!(run_cache_bench(100) > 0.0);
    assert!(run_wire_bench(100) > 0.0);
}

#[test]
#[ignore = "run via `cargo xtask bench-http` or `cargo test --release --test bench_layers -- --ignored --nocapture`"]
fn layer_benchmarks_release() {
    let json_ops = run_json_bench(20_000);
    let router_ops = run_router_bench(50_000);
    let cache_ops = run_cache_bench(50_000);
    let wire_ops = run_wire_bench(50_000);
    println!("METRIC json_ops_per_sec={json_ops:.1}");
    println!("METRIC router_ops_per_sec={router_ops:.1}");
    println!("METRIC cache_ops_per_sec={cache_ops:.1}");
    println!("METRIC wire_ops_per_sec={wire_ops:.1}");
    // Routing scenarios: A (shared prefix), A2 (near-miss losers), B (distinct first segment).
    for n in [200_usize, 2000] {
        let a = build_router_n(n, RouterShape::SharedPrefix);
        let a2 = build_router_a2(n);
        let b = build_router_n(n, RouterShape::DistinctFirst);
        let last = n - 1;
        println!(
            "METRIC routerA_match_n{n}={:.1}",
            run_router_n_bench(&a, &format!("/v1/r{last}/42"), 20_000)
        );
        println!(
            "METRIC routerA2_match_n{n}={:.1}",
            run_router_n_bench(&a2, &format!("/v1/42/s{last}"), 20_000)
        );
        println!(
            "METRIC routerB_match_n{n}={:.1}",
            run_router_n_bench(&b, &format!("/r{last}/42"), 20_000)
        );
        println!(
            "METRIC routerB_resolve_n{n}={:.1}",
            run_resolve_n_bench(&b, &format!("/r{last}/42"), 20_000)
        );
        println!(
            "METRIC routerA_miss_n{n}={:.1}",
            run_router_n_bench(&a, "/v1/nope", 20_000)
        );
        println!(
            "METRIC routerB_miss_n{n}={:.1}",
            run_router_n_bench(&b, "/nope", 20_000)
        );
    }
}
