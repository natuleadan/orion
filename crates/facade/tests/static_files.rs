#![cfg(all(feature = "resilience", feature = "rest"))]
#![allow(missing_docs, reason = "integration test")]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::CancellationToken;
use orion_facade::{AppBuilder, BindAddress, StaticFilesConfig, StaticFilesInvoker};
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
