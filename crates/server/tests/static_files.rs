#![cfg(all(feature = "resilience", feature = "rest"))]
#![allow(missing_docs, reason = "integration test")]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::CancellationToken;
use orion_server::{AppBuilder, BindAddress, StaticFilesConfig, StaticFilesInvoker};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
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

async fn send_raw(addr: std::net::SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    String::from_utf8_lossy(&buf).into_owned()
}

fn header_val<'a>(resp: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{}:", name.to_ascii_lowercase());
    resp.lines().find_map(|line| {
        let trimmed = line.trim_end_matches('\r');
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with(&needle) {
            Some(trimmed[needle.len()..].trim())
        } else {
            None
        }
    })
}

#[tokio::test]
async fn static_files_serves_etag_304_range_head_and_blocks_traversal() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);

    let dir = TempDirGuard::create("orion-static-test");
    std::fs::write(dir.path.join("index.html"), b"<h1>Orion Static</h1>").expect("write index");
    std::fs::write(dir.path.join("app.js"), b"console.log(42);").expect("write js");

    let invoker = Arc::new(StaticFilesInvoker::new(
        StaticFilesConfig::new(&dir.path).with_url_prefix("/static"),
    ));
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(invoker)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build app");
    let server = tokio::spawn(async move { app.run().await });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let index = send_raw(
        addr,
        b"GET /static HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(index.contains("HTTP/1.1 200 OK"), "{index}");
    assert!(index.contains("<h1>Orion Static</h1>"), "{index}");
    assert!(
        index.to_ascii_lowercase().contains("content-type: text/html; charset=utf-8"),
        "{index}"
    );
    let etag = header_val(&index, "etag").expect("etag header").to_owned();

    let cond_req = format!(
        "GET /static/index.html HTTP/1.1\r\nhost: localhost\r\nif-none-match: {etag}\r\nconnection: close\r\n\r\n"
    );
    let not_modified = send_raw(addr, cond_req.as_bytes()).await;
    assert!(not_modified.contains("HTTP/1.1 304 Not Modified"), "{not_modified}");
    assert!(!not_modified.contains("<h1>Orion Static</h1>"), "{not_modified}");

    let partial = send_raw(
        addr,
        b"GET /static/app.js HTTP/1.1\r\nhost: localhost\r\nrange: bytes=0-6\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(partial.contains("HTTP/1.1 206 Partial Content"), "{partial}");
    assert!(partial.ends_with("console"), "{partial}");
    assert!(
        partial.to_ascii_lowercase().contains("content-range: bytes 0-6/16"),
        "{partial}"
    );

    let bad_range = send_raw(
        addr,
        b"GET /static/app.js HTTP/1.1\r\nhost: localhost\r\nrange: bytes=99-120\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(bad_range.contains("HTTP/1.1 416 Range Not Satisfiable"), "{bad_range}");

    let head = send_raw(
        addr,
        b"HEAD /static/app.js HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(head.contains("HTTP/1.1 200 OK"), "{head}");
    assert!(head.to_ascii_lowercase().contains("content-length: 16"), "{head}");
    assert!(!head.contains("console.log"), "{head}");

    let traversal_http = send_raw(
        addr,
        b"GET /static/%2e%2e/secret.txt HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(traversal_http.contains("HTTP/1.1 422"), "{traversal_http}");
    assert!(traversal_http.contains("SEC_INVALID_URL"), "{traversal_http}");

    let direct = StaticFilesInvoker::new(
        StaticFilesConfig::new(&dir.path).with_url_prefix("/static"),
    );
    let direct_err = direct
        .serve_request("GET", "/static/%2e%2e/secret.txt", &std::collections::BTreeMap::new())
        .expect_err("direct traversal must fail");
    assert_eq!(direct_err.kind(), orion_contracts::ErrorKind::Forbidden);
    assert_eq!(direct_err.code(), "STATIC_PATH_TRAVERSAL");

    let suffix_range = send_raw(
        addr,
        b"GET /static/app.js HTTP/1.1\r\nhost: localhost\r\nrange: bytes=-4\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(suffix_range.contains("HTTP/1.1 206 Partial Content"), "{suffix_range}");
    assert!(suffix_range.ends_with("42);"), "{suffix_range}");

    let method_err = send_raw(
        addr,
        b"POST /static/app.js HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(method_err.contains("HTTP/1.1 405 Method Not Allowed"), "{method_err}");

    cancel.cancel();
    let _ = server.await;
}

#[test]
fn static_files_enforces_size_limit_empty_and_symlink_escape() {
    let dir = TempDirGuard::create("orion-static-bounds");
    std::fs::write(dir.path.join("app.js"), b"console.log(42);").expect("write js");
    std::fs::write(dir.path.join("empty.txt"), b"").expect("write empty");

    let direct = StaticFilesInvoker::new(
        StaticFilesConfig::new(&dir.path).with_url_prefix("/static"),
    );
    let empty = direct
        .serve_request("GET", "/static/empty.txt", &std::collections::BTreeMap::new())
        .expect("empty file");
    assert_eq!(empty.status, 200);
    assert_eq!(empty.metadata.get("content-length").map(String::as_str), Some("0"));

    let exact_cap = StaticFilesInvoker::new(
        StaticFilesConfig::new(&dir.path)
            .with_url_prefix("/static")
            .with_max_file_bytes(16),
    );
    assert_eq!(
        exact_cap
            .serve_request("GET", "/static/app.js", &std::collections::BTreeMap::new())
            .expect("exact max_file_bytes")
            .status,
        200
    );
    let over_cap = StaticFilesInvoker::new(
        StaticFilesConfig::new(&dir.path)
            .with_url_prefix("/static")
            .with_max_file_bytes(15),
    );
    let cap_err = over_cap
        .serve_request("GET", "/static/app.js", &std::collections::BTreeMap::new())
        .expect_err("over max_file_bytes");
    assert_eq!(cap_err.code(), "STATIC_FILE_TOO_LARGE");

    #[cfg(unix)]
    {
        let outside = TempDirGuard::create("orion-static-outside");
        let secret = outside.path.join("outside.txt");
        std::fs::write(&secret, b"top-secret").expect("write outside");
        let link_path = dir.path.join("escape.txt");
        std::os::unix::fs::symlink(&secret, &link_path).expect("create symlink");
        let sym_err = direct
            .serve_request("GET", "/static/escape.txt", &std::collections::BTreeMap::new())
            .expect_err("symlink escape must fail");
        assert_eq!(sym_err.kind(), orion_contracts::ErrorKind::Forbidden);
        assert_eq!(sym_err.code(), "STATIC_PATH_TRAVERSAL");
    }
}

#[test]
fn spa_fallback_serves_index_only_for_genuine_misses() {
    let dir = TempDirGuard::create("orion-static-spa");
    std::fs::write(dir.path.join("index.html"), b"<html>spa-root</html>").expect("write index");
    std::fs::write(dir.path.join("asset.txt"), b"0123456789").expect("write asset");
    std::fs::write(dir.path.join(".secret"), b"hidden-bytes").expect("write hidden");
    let empty = std::collections::BTreeMap::new();

    let invoker = StaticFilesInvoker::new(
        StaticFilesConfig::new(&dir.path)
            .with_url_prefix("/static")
            .with_spa_fallback(orion_server::StaticFallbackPolicy::SpaIndex),
    );
    let served = invoker
        .serve_request("GET", "/static/some/client/route", &empty)
        .expect("SPA fallback serves index");
    assert_eq!(served.status, 200);
    assert_eq!(served.payload, b"<html>spa-root</html>");
    assert_eq!(
        served.metadata.get("content-type").map(String::as_str),
        Some("text/html; charset=utf-8")
    );

    let asset = invoker
        .serve_request("GET", "/static/asset.txt", &empty)
        .expect("real asset still serves");
    assert_eq!(asset.payload, b"0123456789");

    // Hidden paths never fall back to the index.
    let hidden = invoker.serve_request("GET", "/static/.secret", &empty);
    assert!(hidden.is_err(), "hidden file must not be masked by the index");
    assert_eq!(hidden.expect_err("hidden denied").kind().http_status(), 404);

    // Oversize files never fall back either.
    let small = StaticFilesInvoker::new(
        StaticFilesConfig::new(&dir.path)
            .with_url_prefix("/static")
            .with_max_file_bytes(4)
            .with_spa_fallback(orion_server::StaticFallbackPolicy::SpaIndex),
    );
    let oversize = small.serve_request("GET", "/static/asset.txt", &empty);
    assert!(oversize.is_err(), "oversize must not fall back to the index");

    // Without the policy the miss stays a 404.
    let plain = StaticFilesInvoker::new(StaticFilesConfig::new(&dir.path).with_url_prefix("/static"));
    assert!(plain.serve_request("GET", "/static/some/client/route", &empty).is_err());
}

#[tokio::test]
async fn custom_security_policy_is_injected_on_the_wire() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let dir = TempDirGuard::create("orion-static-helmet");
    std::fs::write(dir.path.join("asset.txt"), b"payload").expect("write asset");
    let policy = orion_security::SecurityHeadersPolicy {
        frame_options: String::from("SAMEORIGIN"),
        hsts_include_subdomains: false,
        hsts_on_plain: true,
        origin_agent_cluster: true,
        ..orion_security::SecurityHeadersPolicy::default()
    };
    let invoker = Arc::new(StaticFilesInvoker::new(
        StaticFilesConfig::new(&dir.path).with_url_prefix("/static"),
    ));
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(invoker)
        .with_security_headers(policy)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build app");
    let server = tokio::spawn(async move { app.run().await });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let response = send_raw(
        addr,
        b"GET /static/asset.txt HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "served: {response:.120}");
    assert_eq!(header_val(&response, "x-frame-options"), Some("SAMEORIGIN"), "custom policy wins: {response}");
    let sts = header_val(&response, "strict-transport-security").expect("sts injected from custom policy");
    assert!(sts.contains("max-age=31536000"), "sts value: {sts}");
    assert!(!sts.contains("includeSubDomains"), "toggle-off retired the token: {sts}");
    assert_eq!(header_val(&response, "origin-agent-cluster"), Some("?1"));
    cancel.cancel();
    assert!(server.await.expect("join").is_ok());
}
