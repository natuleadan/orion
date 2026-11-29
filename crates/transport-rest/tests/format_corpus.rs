//! Frozen corpus replay for REST format parsers (Gate 4).

use std::fs;
use std::path::Path;

use orion_transport_rest::{
    fuzz_parse_multipart, fuzz_parse_post_sse, fuzz_parse_presign, parse_multipart,
    parse_post_sse, MultipartLimits,
};

fn replay(name: &str, mut consume: impl FnMut(&[u8])) -> usize {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/corpus")
        .join(name);
    let mut count = 0_usize;
    for entry in fs::read_dir(&dir).unwrap_or_else(|_| panic!("corpus/{name}")).flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("seed");
            consume(&bytes);
            count += 1;
        }
    }
    assert!(count >= 4, "corpus/{name} must have at least 4 seeds");
    count
}

#[test]
fn replay_frozen_multipart_corpus() {
    replay("multipart", fuzz_parse_multipart);
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/multipart");
    let seed = fs::read(dir.join("seed_01_field.txt")).expect("field seed");
    let parts = parse_multipart(
        &seed,
        "multipart/form-data; boundary=b",
        MultipartLimits::default(),
    )
    .expect("valid part");
    assert_eq!(parts[0].name, "field");
}

#[test]
fn replay_frozen_post_sse_corpus() {
    replay("post_sse", fuzz_parse_post_sse);
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/post_sse");
    let seed = fs::read(dir.join("seed_01_json.txt")).expect("json seed");
    let parsed = parse_post_sse(&seed, "application/json", Some("7"), 4_096).expect("valid body");
    assert!(parsed.json.contains("order.created"));
}

#[test]
fn replay_frozen_presign_corpus() {
    replay("presign", fuzz_parse_presign);
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/presign");
    let seed = fs::read(dir.join("seed_02_query.txt")).expect("query seed");
    fuzz_parse_presign(&seed);
}
