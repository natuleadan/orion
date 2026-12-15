#![cfg(all(feature = "resilience", feature = "rest"))]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_facade::{StaticFilesConfig, StaticFilesInvoker};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp static dir");
        Self { path: dir }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn no_headers() -> BTreeMap<String, String> {
    BTreeMap::new()
}

#[test]
fn index_names_fallback_browse_listing_and_download_attachment() {
    let root = TempDirGuard::create("orion-static-modes");
    let sub = root.path.join("sub");
    let listing = root.path.join("list");
    std::fs::create_dir_all(&sub).expect("sub dir");
    std::fs::create_dir_all(&listing).expect("list dir");
    std::fs::write(sub.join("home.htm"), b"home-bytes").expect("home index");
    std::fs::write(sub.join("file.txt"), b"data-bytes").expect("text file");
    std::fs::write(listing.join("a.txt"), b"a").expect("a file");
    std::fs::write(listing.join("b.txt"), b"b").expect("b file");

    let invoker = StaticFilesInvoker::new(
        StaticFilesConfig::new(&root.path)
            .with_url_prefix("/static")
            .with_index_names(&["missing.html", "home.htm"])
            .with_browse(),
    );

    let indexed = invoker
        .serve_request("GET", "/static/sub", &no_headers())
        .expect("index fallback serves home.htm");
    assert_eq!(indexed.payload, b"home-bytes");

    let browsed = invoker
        .serve_request("GET", "/static/list", &no_headers())
        .expect("browse lists directory");
    assert_eq!(browsed.status, 200);
    assert_eq!(
        browsed.metadata.get("content-type").map(String::as_str),
        Some("text/html; charset=utf-8")
    );
    let html = String::from_utf8_lossy(&browsed.payload);
    assert!(html.contains("a.txt"), "listing contains a.txt: {html}");
    assert!(html.contains("b.txt"), "listing contains b.txt: {html}");

    let no_browse = StaticFilesInvoker::new(
        StaticFilesConfig::new(&root.path)
            .with_url_prefix("/static")
            .with_index_names(&[]),
    );
    let rejected = no_browse
        .serve_request("GET", "/static/list", &no_headers())
        .expect_err("browse disabled must reject directory");
    assert_eq!(rejected.code(), "STATIC_NOT_FOUND");

    let download = StaticFilesInvoker::new(
        StaticFilesConfig::new(&root.path)
            .with_url_prefix("/static")
            .with_download_attachment(),
    );
    let attached = download
        .serve_request("GET", "/static/sub/file.txt", &no_headers())
        .expect("download serves file");
    assert_eq!(
        attached.metadata.get("content-disposition").map(String::as_str),
        Some("attachment; filename=\"file.txt\"")
    );
    let ranged = download
        .serve_request(
            "GET",
            "/static/sub/file.txt",
            &BTreeMap::from([(String::from("range"), String::from("bytes=0-3"))]),
        )
        .expect("range serves slice");
    assert_eq!(ranged.payload, b"data");
    assert_eq!(
        ranged.metadata.get("content-disposition").map(String::as_str),
        Some("attachment; filename=\"file.txt\"")
    );
}
