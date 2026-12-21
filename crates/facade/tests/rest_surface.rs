//! REST surface completions: matched-route introspection, content
#![cfg(all(feature = "serverless", feature = "rest"))]
#![allow(missing_docs, reason = "integration test")]
//! negotiation accessors, multipart single-file access, and the
//! structured `Reply` cookie/header/file helpers.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_transport_rest::redirect::RedirectStatus;
use orion_facade::{
    AppBuilder, RestRouterInvoker, StartMode,
    respond::{CookieAttrs, FileDisposition, FileServeOptions, Reply, serve_file_with},
};
use orion_facade::serverless::{ServerlessApp, ServerlessRequest};

fn surface_serverless() -> ServerlessApp {
    let invoker = RestRouterInvoker::new()
        .route_named("GET", "item.show", "/items/:id", |req| {
            Box::pin(async move {
                let body = format!(
                    "pattern={}|name={}|method={}|path={}|charset={}|enc={}|lang={}|hv={}",
                    req.matched_route_pattern().unwrap_or("?"),
                    req.matched_route_name().unwrap_or("?"),
                    req.request_method(),
                    req.request_path(),
                    req.content_charset().unwrap_or_default(),
                    req.negotiated_encoding().unwrap_or_default(),
                    req.negotiated_language().unwrap_or_default(),
                    req.header_values("x-multi").join(","),
                );
                Ok(orion_facade::respond::text(200, &body))
            })
        })
        .post("/upload", |req| {
            Box::pin(async move {
                let part = req.form_file_part("doc")?;
                let rendered = part.map_or_else(
                    || String::from("none"),
                    |part| format!("{}:{}", part.filename.unwrap_or_default(), String::from_utf8_lossy(&part.bytes)),
                );
                Ok(orion_facade::respond::text(200, &rendered))
            })
        });
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(invoker))
        .build()
        .expect("embedded app builds");
    app.to_serverless().expect("bridge converts")
}

#[tokio::test]
async fn matched_route_and_negotiation_accessors() {
    let serverless = surface_serverless();
    let mut request = ServerlessRequest::new("GET", "/items/42?verbose=1");
    request.headers.insert(String::from("content-type"), String::from("application/json; charset=utf-8"));
    request.headers.insert(String::from("accept-encoding"), String::from("gzip;q=0, br;q=0.5"));
    request.headers.insert(String::from("accept-language"), String::from("fr;q=0, en;q=0.8"));
    request.headers.insert(String::from("x-multi"), String::from("a, b"));
    let response = serverless.handle(request).await;
    assert_eq!(response.status, 200);
    let body = String::from_utf8_lossy(&response.body).into_owned();
    assert_eq!(
        body,
        "pattern=/items/:id|name=item.show|method=GET|path=/items/42|charset=utf-8|enc=br|lang=en|hv=a,b",
        "accessors render dispatch facts"
    );
}

#[tokio::test]
async fn form_file_part_returns_first_matching_file() {
    let serverless = surface_serverless();
    let mut request = ServerlessRequest::new("POST", "/upload");
    request.headers.insert(
        String::from("content-type"),
        String::from("multipart/form-data; boundary=zzz"),
    );
    request.body = b"--zzz\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"hi.txt\"\r\nContent-Type: text/plain\r\n\r\nfile-bytes\r\n--zzz--\r\n".to_vec();
    let response = serverless.handle(request).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"hi.txt:file-bytes");
}

#[test]
fn reply_append_cookie_and_status_helpers() {
    let out = Reply::status(200)
        .append_header("x-multi", "a")
        .append_header("x-multi", "b")
        .append_header("set-cookie", "one=1")
        .append_header("set-cookie", "two=2")
        .cookie_with_attrs("sid", "v;evil", &CookieAttrs::default().max_age_secs(60))
        .expired_cookie("old", &CookieAttrs::default().path("/app"))
        .with_status(201)
        .build();
    assert_eq!(out.status, 201);
    assert_eq!(out.metadata.get("x-multi").map(String::as_str), Some("a, b"));
    let cookies = out.metadata.get("set-cookie").expect("cookies queued").clone();
    assert!(cookies.contains("one=1"), "first cookie kept: {cookies}");
    assert!(cookies.contains("two=2"), "appended cookie kept: {cookies}");
    assert!(cookies.contains("sid=v%3Bevil"), "cookie value encoded: {cookies}");
    assert!(cookies.contains("old=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/app"), "expired cookie matches path: {cookies}");
    let reply = Reply::status(200).header("x-one", "1");
    assert_eq!(reply.response_header("X-One"), Some("1"));
}

#[test]
fn serve_file_with_confines_and_sets_disposition() {
    let root = std::env::temp_dir().join(format!("orion-rest-surface-{}", std::process::id()));
    std::fs::create_dir_all(&root).expect("temp root");
    std::fs::write(root.join("hello.txt"), b"hello").expect("write fixture");
    let options = FileServeOptions { download_name: Some(String::from("renamed.txt")), disposition: FileDisposition::Inline };
    let out = serve_file_with(&root, std::path::Path::new("hello.txt"), &options).expect("served confined");
    assert_eq!(out.payload, b"hello");
    let disposition = out.metadata.get("content-disposition").expect("disposition").clone();
    assert!(disposition.starts_with("inline;"), "inline disposition rendered: {disposition}");
    assert!(disposition.contains("renamed.txt"), "download name applied: {disposition}");
    let escape = serve_file_with(&root, std::path::Path::new("../secret.txt"), &options);
    assert!(escape.is_err(), "escape outside root rejected");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn cookie_attrs_sanitize_injected_attributes() {
    let attrs = CookieAttrs::default().path("/ok;evil").domain("example.com;evil");
    let out = Reply::status(200).cookie_with_attrs("na;me", "v", &attrs).expired_cookie("na;me", &attrs).build();
    let cookies = out.metadata.get("set-cookie").expect("cookie").clone();
    assert!(!cookies.contains(";evil"), "injected attribute separators neutralized: {cookies}");
    assert!(cookies.contains("Path=/ok_evil"), "path sanitized: {cookies}");
    let _map: BTreeMap<String, String> = BTreeMap::new();
}

#[tokio::test]
async fn global_error_handler_renders_handler_failures() {
    use orion_contracts::{DomainError, ErrorKind};
    use orion_facade::respond;
    let invoker = RestRouterInvoker::new().get("/boom", |_req| {
        Box::pin(async { Err(DomainError::new(ErrorKind::Internal, "BOOM", "kaboom")) })
    });
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(invoker))
        .with_error_handler(Arc::new(|_ctx, error| {
            Some(respond::text(418, error.code()))
        }))
        .build()
        .expect("embedded app builds");
    let serverless = app.to_serverless().expect("bridge converts");
    let response = serverless.handle(ServerlessRequest::new("GET", "/boom")).await;
    assert_eq!(response.status, 418, "global renderer replaces the default failure rendering");
    assert_eq!(response.body, b"BOOM");
}

#[tokio::test]
async fn get_only_and_default_body_cap_from_builder() {
    use orion_facade::respond;
    let invoker = RestRouterInvoker::new().post("/submit", |_req| {
        Box::pin(async { Ok(respond::text(200, "ok")) })
    });
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(invoker))
        .with_get_only()
        .with_default_max_body_bytes(4)
        .build()
        .expect("embedded app builds");
    let serverless = app.to_serverless().expect("bridge converts");
    let mut request = ServerlessRequest::new("POST", "/submit");
    request.body = b"12345".to_vec();
    let rejected = serverless.handle(request).await;
    assert_eq!(rejected.status, 405, "GET-only rejects POST at dispatch: {}", String::from_utf8_lossy(&rejected.body));
}


#[tokio::test]
async fn default_body_cap_rejects_oversized_payload() {
    use orion_facade::respond;
    let invoker = RestRouterInvoker::new().post("/submit", |_req| {
        Box::pin(async { Ok(respond::text(200, "ok")) })
    });
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(invoker))
        .with_default_max_body_bytes(4)
        .build()
        .expect("embedded app builds");
    let serverless = app.to_serverless().expect("bridge converts");
    let mut request = ServerlessRequest::new("POST", "/submit");
    request.body = b"12345".to_vec();
    let response = serverless.handle(request).await;
    assert_eq!(response.status, 413, "global default body cap enforced by pipeline quotas: {}", String::from_utf8_lossy(&response.body));
}

#[test]
fn standard_redirect_status_includes_found() {
    assert_eq!(RedirectStatus::MovedPermanently.code(), 301);
    assert_eq!(RedirectStatus::Found.code(), 302);
    assert_eq!(RedirectStatus::SeeOther.code(), 303);
    assert_eq!(RedirectStatus::TemporaryRedirect.code(), 307);
    assert_eq!(RedirectStatus::PermanentRedirect.code(), 308);
}

#[test]
fn structured_cookie_keeps_strict_default_and_supports_partitioned() {
    let plain = CookieAttrs::default();
    let out = Reply::status(200).cookie_with_attrs("sid", "v", &plain).build();
    let cookie = out.metadata.get("set-cookie").expect("cookie header");
    assert!(cookie.contains("SameSite=Strict"), "{cookie}");
    assert!(!cookie.contains("Partitioned"), "{cookie}");

    let partitioned = Reply::status(200).cookie_with_attrs("sid", "v", &plain.partitioned()).build();
    let cookie = partitioned.metadata.get("set-cookie").expect("cookie header");
    assert!(cookie.contains("; Secure; Partitioned"), "{cookie}");
}

#[test]
fn reply_xml_encodes_with_xml_content_type() {
    let value = orion_codec::parse_json(r#"{"ok":true}"#).expect("json value");
    let out = Reply::status(200).xml(&value).expect("xml encodes").build();
    assert_eq!(out.metadata.get("content-type").map(String::as_str), Some("application/xml; charset=utf-8"));
    assert!(String::from_utf8_lossy(&out.payload).contains("ok"), "xml payload present");
}
