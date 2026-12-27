//! Static file validators, ranges, hidden policy and precompressed variant scenarios.
#![cfg(all(feature = "resilience", feature = "rest"))]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::ErrorKind;
use orion_server::{HiddenPathPolicy, StaticFilesConfig, StaticFilesInvoker};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let serial = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}-{serial}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp static dir");
        Self { path: dir }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn headers(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| (String::from(*key), String::from(*value)))
        .collect()
}

fn invoker(root: &TempDirGuard) -> StaticFilesInvoker {
    StaticFilesInvoker::new(StaticFilesConfig::new(&root.path).with_url_prefix("/static"))
}

fn meta<'a>(out: &'a orion_contracts::OperationOutput, name: &str) -> Option<&'a str> {
    out.metadata.get(name).map(String::as_str)
}

#[test]
#[expect(clippy::too_many_lines, reason = "integration test covers the validator precedence matrix")]
fn validators_and_precondition_precedence_follow_rfc9110() {
    let root = TempDirGuard::create("orion-static-cond");
    std::fs::write(root.path.join("app.txt"), b"hello world").expect("write");
    let invoker = invoker(&root);
    let empty = BTreeMap::new();
    let full = invoker.serve_request("GET", "/static/app.txt", &empty).expect("full");
    assert_eq!(full.status, 200, "baseline");
    let etag = meta(&full, "etag").expect("etag").to_owned();
    let last_modified = meta(&full, "last-modified").expect("last-modified").to_owned();
    assert!(last_modified.ends_with(" GMT"), "rfc7231 date: {last_modified}");

    for value in [etag.as_str(), &format!("W/{etag}"), &format!("\"other\", {etag}"), "*"] {
        let out = invoker
            .serve_request("GET", "/static/app.txt", &headers(&[("if-none-match", value)]))
            .expect("conditional");
        assert_eq!(out.status, 304, "if-none-match {value}");
        assert_eq!(meta(&out, "etag"), Some(etag.as_str()), "304 keeps etag");
        assert_eq!(meta(&out, "last-modified"), Some(last_modified.as_str()), "304 keeps last-modified");
        assert!(meta(&out, "cache-control").is_some(), "304 keeps cache-control");
        assert!(out.payload.is_empty(), "304 has no body");
    }
    let not_modified = invoker
        .serve_request("GET", "/static/app.txt", &headers(&[("if-modified-since", &last_modified)]))
        .expect("ims equal");
    assert_eq!(not_modified.status, 304, "if-modified-since equal mtime");
    let past = invoker
        .serve_request("GET", "/static/app.txt", &headers(&[("if-modified-since", "Sun, 06 Nov 1994 08:49:37 GMT")]))
        .expect("ims past");
    assert_eq!(past.status, 200, "if-modified-since older than mtime");
    let future_asctime = invoker
        .serve_request("GET", "/static/app.txt", &headers(&[("if-modified-since", "Wed Jan  1 00:00:00 2031")]))
        .expect("ims asctime future");
    assert_eq!(future_asctime.status, 304, "asctime date parsed");

    let inm_wins = invoker
        .serve_request(
            "GET",
            "/static/app.txt",
            &headers(&[
                ("if-none-match", "\"missing\""),
                ("if-modified-since", &last_modified),
            ]),
        )
        .expect("inm precedence");
    assert_eq!(inm_wins.status, 200, "if-none-match present overrides if-modified-since");
    let inm_match = invoker
        .serve_request(
            "GET",
            "/static/app.txt",
            &headers(&[
                ("if-none-match", &etag),
                ("if-modified-since", "Sun, 06 Nov 1994 08:49:37 GMT"),
            ]),
        )
        .expect("inm match precedence");
    assert_eq!(inm_match.status, 304, "matching if-none-match wins");

    let failed = invoker
        .serve_request("GET", "/static/app.txt", &headers(&[("if-match", "\"other\"")]))
        .expect("if-match mismatch");
    assert_eq!(failed.status, 412, "if-match mismatch fails");
    let star = invoker
        .serve_request("GET", "/static/app.txt", &headers(&[("if-match", "*")]))
        .expect("if-match star");
    assert_eq!(star.status, 200, "if-match star matches");
    let unmodified = invoker
        .serve_request("GET", "/static/app.txt", &headers(&[("if-unmodified-since", "Sun, 06 Nov 1994 08:49:37 GMT")]))
        .expect("if-unmodified-since past");
    assert_eq!(unmodified.status, 412, "if-unmodified-since older fails");
    let match_wins = invoker
        .serve_request(
            "GET",
            "/static/app.txt",
            &headers(&[
                ("if-match", &etag),
                ("if-unmodified-since", "Sun, 06 Nov 1994 08:49:37 GMT"),
            ]),
        )
        .expect("if-match precedence");
    assert_eq!(match_wins.status, 200, "if-match present overrides if-unmodified-since");

    let ranged = invoker
        .serve_request(
            "GET",
            "/static/app.txt",
            &headers(&[("range", "bytes=0-3"), ("if-range", &etag)]),
        )
        .expect("if-range etag match");
    assert_eq!(ranged.status, 206, "if-range etag applies range");
    assert_eq!(ranged.payload, b"hell", "range payload");
    let stale = invoker
        .serve_request(
            "GET",
            "/static/app.txt",
            &headers(&[("range", "bytes=0-3"), ("if-range", "\"stale\"")]),
        )
        .expect("if-range stale");
    assert_eq!(stale.status, 200, "stale if-range serves full");
    assert_eq!(stale.payload, b"hello world", "full payload");
    let stale_date = invoker
        .serve_request(
            "GET",
            "/static/app.txt",
            &headers(&[("range", "bytes=0-3"), ("if-range", "Sun, 06 Nov 1994 08:49:37 GMT")]),
        )
        .expect("if-range stale date");
    assert_eq!(stale_date.status, 200, "stale if-range date serves full");
    assert_eq!(stale_date.payload, b"hello world", "full payload for stale date");
    let date_match = invoker
        .serve_request(
            "GET",
            "/static/app.txt",
            &headers(&[("range", "bytes=0-3"), ("if-range", &last_modified)]),
        )
        .expect("if-range date match");
    assert_eq!(date_match.status, 206, "if-range date applies range");
}

#[test]
fn ranges_are_strict_and_multipart_byteranges_are_bounded() {
    let root = TempDirGuard::create("orion-static-ranges");
    std::fs::write(root.path.join("digits.txt"), b"0123456789").expect("write");
    std::fs::write(root.path.join("empty.txt"), b"").expect("write empty");
    let invoker = invoker(&root);

    let partial = invoker
        .serve_request("GET", "/static/digits.txt", &headers(&[("range", "bytes=0-6")]))
        .expect("partial");
    assert_eq!(partial.status, 206, "single range status");
    assert_eq!(partial.payload, b"0123456", "single range payload");
    assert_eq!(meta(&partial, "content-range"), Some("bytes 0-6/10"), "content-range");
    let suffix = invoker
        .serve_request("GET", "/static/digits.txt", &headers(&[("range", "bytes=-4")]))
        .expect("suffix");
    assert_eq!(suffix.payload, b"6789", "suffix range");
    let open = invoker
        .serve_request("GET", "/static/digits.txt", &headers(&[("range", "bytes=5-")]))
        .expect("open");
    assert_eq!(open.payload, b"56789", "open range");

    let multi = invoker
        .serve_request("GET", "/static/digits.txt", &headers(&[("range", "bytes=0-1, 4-5")]))
        .expect("multipart ranges");
    assert_eq!(multi.status, 206, "multipart status");
    let content_type = meta(&multi, "content-type").expect("multipart content-type");
    assert!(content_type.starts_with("multipart/byteranges; boundary="), "content-type: {content_type}");
    assert_eq!(
        meta(&multi, "content-length"),
        Some(multi.payload.len().to_string().as_str()),
        "multipart content-length matches body"
    );
    let body = String::from_utf8_lossy(&multi.payload);
    assert_eq!(body.matches("content-type: text/plain; charset=utf-8").count(), 2, "each part carries content-type: {body}");
    assert!(body.contains("content-range: bytes 0-1/10"), "first part header: {body}");
    assert!(body.contains("content-range: bytes 4-5/10"), "second part header: {body}");
    assert!(body.contains("\r\n\r\n01\r\n"), "first part bytes: {body}");
    assert!(body.contains("\r\n\r\n45\r\n"), "second part bytes: {body}");
    assert!(body.trim_end().ends_with("--"), "closing boundary: {body}");

    for bad in ["bytes=+1-2", "bytes=0 -1", "bytes=abc", "bytes=99-120", "bytes=-0", "bytes="] {
        let out = invoker
            .serve_request("GET", "/static/digits.txt", &headers(&[("range", bad)]))
            .expect("unsatisfiable response");
        assert_eq!(out.status, 416, "range {bad} is unsatisfiable");
        assert_eq!(meta(&out, "content-range"), Some("bytes */10"), "416 content-range for {bad}");
    }
    let unknown = invoker
        .serve_request("GET", "/static/digits.txt", &headers(&[("range", "items=0-1")]))
        .expect("unknown unit ignored");
    assert_eq!(unknown.status, 200, "unknown unit is ignored");
    assert_eq!(unknown.payload, b"0123456789", "full payload for unknown unit");
    let spaced_unit = invoker
        .serve_request("GET", "/static/digits.txt", &headers(&[("range", "bytes =0-1")]))
        .expect("unit with OWS ignored");
    assert_eq!(spaced_unit.status, 200, "bytes with space before equals is not bytes unit");
    assert_eq!(spaced_unit.payload, b"0123456789", "full payload for malformed unit");
    let many = (0..17).map(|_idx| String::from("0-0")).collect::<Vec<_>>().join(",");
    let over = invoker
        .serve_request("GET", "/static/digits.txt", &headers(&[("range", &format!("bytes={many}"))]))
        .expect("too many ranges");
    assert_eq!(over.status, 416, "more than sixteen ranges rejected");

    let head_range = invoker
        .serve_request("HEAD", "/static/digits.txt", &headers(&[("range", "bytes=0-1")]))
        .expect("head ignores range");
    assert_eq!(head_range.status, 200, "HEAD ignores Range per RFC 9110");
    assert!(head_range.payload.is_empty(), "HEAD has no body");
    assert_eq!(meta(&head_range, "content-length"), Some("10"), "HEAD keeps full length");
    let empty = invoker
        .serve_request("GET", "/static/empty.txt", &headers(&[("range", "bytes=0-0")]))
        .expect("zero length ignores range");
    assert_eq!(empty.status, 200, "zero-length ignores range");
}

#[test]
#[expect(clippy::too_many_lines, reason = "integration test covers hidden files, variants and disposition")]
fn hidden_path_policy_listings_precompressed_and_disposition() {
    let root = TempDirGuard::create("orion-static-hidden");
    std::fs::create_dir_all(root.path.join(".well-known/acme-challenge")).expect("well-known dir");
    std::fs::create_dir_all(root.path.join("sub/.well-known")).expect("nested dir");
    std::fs::create_dir_all(root.path.join("list")).expect("list dir");
    std::fs::write(root.path.join(".env"), b"secret").expect("write env");
    std::fs::write(root.path.join(".well-known/acme-challenge/token"), b"probe-ok").expect("write token");
    std::fs::write(root.path.join(".well-known/.secret"), b"hidden").expect("write nested secret");
    std::fs::write(root.path.join("sub/.well-known/token"), b"nested").expect("write nested");
    std::fs::write(root.path.join("list/a.txt"), b"a").expect("write visible");
    std::fs::write(root.path.join("list/.hidden"), b"h").expect("write dotfile");
    std::fs::write(root.path.join("app.js"), b"plain-js").expect("write js");
    std::fs::write(root.path.join("app.js.br"), b"br-bytes").expect("write br");
    std::fs::write(root.path.join("app.js.gz"), b"gzip-bytes").expect("write gz");
    std::fs::write(root.path.join("onlygz.js"), b"plain-gz").expect("write plain gz");
    std::fs::write(root.path.join("onlygz.js.gz"), b"gzip-only").expect("write gzip variant");
    std::fs::write(root.path.join("onlybr.js"), b"plain-br").expect("write plain br");
    std::fs::write(root.path.join("onlybr.js.br"), b"br-only").expect("write br variant");
    std::fs::write(root.path.join("onlyzst.js"), b"plain-zst").expect("write plain zst");
    std::fs::write(root.path.join("onlyzst.js.zst"), b"zstd-only").expect("write zstd variant");
    std::fs::write(root.path.join("ghost.js.gz"), b"ghost-gzip").expect("write ghost variant");
    std::fs::write(root.path.join("r\u{00e9}sum\u{00e9}.pdf"), b"pdf").expect("write unicode");

    let default = invoker(&root);
    let empty = BTreeMap::new();
    let hidden = default.serve_request("GET", "/static/.env", &empty).expect_err("hidden denied");
    assert_eq!(hidden.kind(), ErrorKind::NotFound, "hidden file maps to 404");
    assert_eq!(hidden.code(), "STATIC_NOT_FOUND", "hidden code");
    let well_known = default.serve_request("GET", "/static/.well-known/acme-challenge/token", &empty).expect("well-known allowed");
    assert_eq!(well_known.payload, b"probe-ok", "well-known file served");
    for path in ["/static/.well-known/.secret", "/static/sub/.well-known/token"] {
        let err = default.serve_request("GET", path, &empty).expect_err("nested hidden denied");
        assert_eq!(err.kind(), ErrorKind::NotFound, "nested hidden: {path}");
    }
    let allow_all = StaticFilesInvoker::new(
        StaticFilesConfig::new(&root.path)
            .with_url_prefix("/static")
            .with_hidden_path_policy(HiddenPathPolicy::AllowAll),
    );
    let env = allow_all.serve_request("GET", "/static/.env", &empty).expect("allow all");
    assert_eq!(env.payload, b"secret", "AllowAll serves dotfile");
    let deny = StaticFilesInvoker::new(
        StaticFilesConfig::new(&root.path)
            .with_url_prefix("/static")
            .with_hidden_path_policy(HiddenPathPolicy::DenyAll),
    );
    let err = deny
        .serve_request("GET", "/static/.well-known/acme-challenge/token", &empty)
        .expect_err("Deny hides well-known");
    assert_eq!(err.kind(), ErrorKind::NotFound, "Deny hides well-known");

    let browse = StaticFilesInvoker::new(
        StaticFilesConfig::new(&root.path)
            .with_url_prefix("/static")
            .with_browse(),
    );
    let listing = browse.serve_request("GET", "/static/list", &empty).expect("listing");
    let html = String::from_utf8_lossy(&listing.payload);
    assert!(html.contains("a.txt"), "visible entry listed: {html}");
    assert!(!html.contains(".hidden"), "dot entry omitted from listing: {html}");
    // A double quote is an invalid filename character on Windows, so the
    // quoted-directory fixture only exists on non-Windows platforms.
    #[cfg(not(windows))]
    {
        std::fs::create_dir_all(root.path.join("list\"q")).expect("quote dir");
        std::fs::write(root.path.join("list\"q/b.txt"), b"b").expect("write quoted dir file");
        let escaped = browse
            .serve_request("GET", "/static/list\"q", &empty)
            .expect("listing with quote in base path");
        let escaped_html = String::from_utf8_lossy(&escaped.payload);
        assert!(escaped_html.contains("href=\"/static/list&quot;q/b.txt\""), "base path escaped in href: {escaped_html}");
    }

    let br = default
        .serve_request("GET", "/static/app.js", &headers(&[("accept-encoding", "br, gzip")]))
        .expect("br variant");
    assert_eq!(br.payload, b"br-bytes", "br bytes");
    assert_eq!(meta(&br, "content-encoding"), Some("br"), "br content-encoding");
    assert_eq!(meta(&br, "vary"), Some("accept-encoding"), "vary header");
    assert_eq!(meta(&br, "content-type"), Some("application/javascript; charset=utf-8"), "type from original");
    let br_etag = meta(&br, "etag").expect("variant etag").to_owned();
    let gzip = default
        .serve_request("GET", "/static/app.js", &headers(&[("accept-encoding", "gzip")]))
        .expect("gzip variant");
    assert_eq!(gzip.payload, b"gzip-bytes", "gzip bytes");
    assert_eq!(meta(&gzip, "content-encoding"), Some("gzip"), "gzip encoding");
    let excluded = default
        .serve_request("GET", "/static/app.js", &headers(&[("accept-encoding", "br;q=0, gzip")]))
        .expect("q=0 br excluded");
    assert_eq!(excluded.payload, b"gzip-bytes", "q=0 excludes br");
    let wildcard = default
        .serve_request("GET", "/static/app.js", &headers(&[("accept-encoding", "*")]))
        .expect("wildcard");
    assert_eq!(wildcard.payload, b"br-bytes", "wildcard selects br");
    let none = default
        .serve_request("GET", "/static/app.js", &headers(&[("accept-encoding", "br;q=0, gzip;q=0")]))
        .expect("none accepted");
    assert_eq!(none.payload, b"plain-js", "falls back to original");
    assert!(meta(&none, "content-encoding").is_none(), "no encoding on original");
    let conditional = default
        .serve_request(
            "GET",
            "/static/app.js",
            &headers(&[("accept-encoding", "br, gzip"), ("if-none-match", &br_etag)]),
        )
        .expect("variant conditional");
    assert_eq!(conditional.status, 304, "variant etag drives 304");
    let encoded_multi_range = default
        .serve_request(
            "GET",
            "/static/app.js",
            &headers(&[("accept-encoding", "br"), ("range", "bytes=0-1, 3-4")]),
        )
        .expect("encoded multi-range");
    assert_eq!(encoded_multi_range.status, 200, "encoded variant ignores multi-range");
    assert_eq!(encoded_multi_range.payload, b"br-bytes", "full encoded payload");
    assert_eq!(meta(&encoded_multi_range, "content-encoding"), Some("br"), "encoding kept");
    let fallback_gzip = default
        .serve_request(
            "GET",
            "/static/onlygz.js",
            &headers(&[("accept-encoding", "br, gzip")]),
        )
        .expect("gzip fallback when br variant is missing");
    assert_eq!(fallback_gzip.payload, b"gzip-only", "tries next negotiated coding");
    assert_eq!(meta(&fallback_gzip, "content-encoding"), Some("gzip"), "gzip fallback encoding");
    let missing_variant = default
        .serve_request("GET", "/static/onlybr.js", &headers(&[("accept-encoding", "gzip")]))
        .expect("no acceptable variant serves original");
    assert_eq!(missing_variant.payload, b"plain-br", "original served when accepted variant missing");
    let zstd = default
        .serve_request("GET", "/static/onlyzst.js", &headers(&[("accept-encoding", "zstd")]))
        .expect("zstd variant");
    assert_eq!(zstd.payload, b"zstd-only", "zstd bytes");
    assert_eq!(meta(&zstd, "content-encoding"), Some("zstd"), "zstd encoding");
    let ghost = default
        .serve_request("GET", "/static/ghost.js", &headers(&[("accept-encoding", "gzip")]))
        .expect("variant served without original");
    assert_eq!(ghost.payload, b"ghost-gzip", "variant bytes without original");
    assert_eq!(meta(&ghost, "content-type"), Some("application/javascript; charset=utf-8"), "type from path");
    let ghost_missing = default
        .serve_request("GET", "/static/ghost.js", &empty)
        .expect_err("missing original and no accepted variant");
    assert_eq!(ghost_missing.kind(), ErrorKind::NotFound, "missing original is 404");

    let attachment = StaticFilesInvoker::new(
        StaticFilesConfig::new(&root.path)
            .with_url_prefix("/static")
            .with_download_attachment(),
    );
    let unicode = attachment
        .serve_request("GET", "/static/r\u{00e9}sum\u{00e9}.pdf", &empty)
        .expect("unicode attachment");
    let disposition = meta(&unicode, "content-disposition").expect("content-disposition");
    assert!(disposition.contains("filename*=UTF-8''r%C3%A9sum%C3%A9.pdf"), "rfc5987 filename: {disposition}");
    assert!(disposition.starts_with("attachment; filename=\""), "ascii fallback present: {disposition}");
}

#[test]
fn static_max_ranges_config_caps_parsed_ranges() {
    let root = TempDirGuard::create("orion-static-ranges");
    std::fs::write(root.path.join("digits.txt"), b"0123456789").expect("seed file");
    let capped = StaticFilesInvoker::new(StaticFilesConfig::new(&root.path).with_url_prefix("/static").with_max_ranges(2));
    let three = capped
        .serve_request("GET", "/static/digits.txt", &headers(&[("range", "bytes=0-0,1-1,2-2")]))
        .expect("three ranges over cap");
    assert_eq!(three.status, 416, "configured cap rejects excess ranges");
    let two = capped
        .serve_request("GET", "/static/digits.txt", &headers(&[("range", "bytes=0-0,1-1")]))
        .expect("two ranges at cap");
    assert_eq!(two.status, 206, "ranges at the cap still serve");
}

