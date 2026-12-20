#![cfg(feature = "resilience")]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_facade::serverless::ServerlessRequest;

use orion_facade::{AppBuilder, RestRouterInvoker, StartMode, append_set_cookie, write_response};
use tokio::io::AsyncReadExt as _;

#[tokio::test]
async fn wire_emits_standard_reason_phrases_rfc_204_and_multiple_set_cookies() {
    let (mut client, mut server) = tokio::io::duplex(4_096);
    let mut headers = BTreeMap::new();
    append_set_cookie(&mut headers, "sid=abc; Path=/; HttpOnly");
    append_set_cookie(&mut headers, "csrf=xyz; Path=/; SameSite=Lax");
    write_response(&mut server, 201, b"{\"id\":1}", &headers)
        .await
        .expect("write 201");
    drop(server);
    let mut out_201 = String::new();
    client.read_to_string(&mut out_201).await.expect("read 201");
    assert!(out_201.starts_with("HTTP/1.1 201 Created\r\n"), "{out_201}");
    assert_eq!(out_201.matches("set-cookie:").count(), 2, "{out_201}");
    assert!(out_201.contains("set-cookie: sid=abc; Path=/; HttpOnly\r\n"), "{out_201}");
    assert!(out_201.contains("set-cookie: csrf=xyz; Path=/; SameSite=Lax\r\n"), "{out_201}");

    let (mut client_204, mut server_204) = tokio::io::duplex(4_096);
    write_response(&mut server_204, 204, b"ignored-body", &BTreeMap::new())
        .await
        .expect("write 204");
    drop(server_204);
    let mut out_204 = String::new();
    client_204.read_to_string(&mut out_204).await.expect("read 204");
    assert!(out_204.starts_with("HTTP/1.1 204 No Content\r\n"), "{out_204}");
    assert!(!out_204.contains("content-type:"), "204 omits content-type: {out_204}");
    assert!(!out_204.contains("content-length:"), "204 omits content-length: {out_204}");
    assert!(out_204.ends_with("\r\n\r\n"), "204 carries no body: {out_204}");
}

#[tokio::test]
async fn flash_and_old_input_roundtrip_through_cookies() {
    let invoker = RestRouterInvoker::new()
        .post("/set", |_req| {
            let input = std::collections::BTreeMap::from([(String::from("lang"), String::from("es"))]);
            let more = std::collections::BTreeMap::from([(String::from("page"), String::from("2"))]);
            Box::pin(async move {
                Ok(orion_facade::respond::Reply::status(200)
                    .flash("notice", "hola")
                    .with_input(&input)
                    .with_input(&more)
                    .text("set")
                    .build())
            })
        })
        .get("/read", |req| {
            let text = format!(
                "{}|{}|{}",
                req.flash_value("notice").unwrap_or_default(),
                req.previous_input("lang").unwrap_or_default(),
                req.previous_input("page").unwrap_or_default()
            );
            Box::pin(async move { Ok(orion_facade::respond::text(200, &text)) })
        });
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(invoker))
        .build()
        .expect("embedded app builds");
    let serverless = app.to_serverless().expect("bridge converts");

    let set = serverless.handle(ServerlessRequest::new("POST", "/set")).await;
    assert_eq!(set.status, 200);
    let cookies = set.headers.get("set-cookie").cloned().unwrap_or_default();
    assert!(cookies.contains("flash_notice=hola"), "flash cookie written at build: {cookies}");
    assert!(cookies.contains("lang=es") && cookies.contains("page=2"), "old input accumulates both calls: {cookies}");

    let mut back = ServerlessRequest::new("GET", "/read");
    back.headers
        .insert(String::from("cookie"), String::from("flash_notice=hola; old_input=lang=es&page=2"));
    let read = serverless.handle(back).await;
    assert_eq!(read.body, b"hola|es|2", "flash and old input read back from cookies");
}

#[tokio::test]
async fn custom_constraints_via_facade_constructor_gate_routes() {
    let table = std::collections::BTreeMap::from([(
        String::from("even"),
        orion_facade::ConstraintPredicate::simple(|value: &str| value.parse::<i64>().is_ok_and(|n| n % 2 == 0)),
    )]);
    let invoker = RestRouterInvoker::with_constraints(table).get("/e/:n{even}", |req| {
        let n = req.param("n").unwrap_or("?").to_string();
        Box::pin(async move { Ok(orion_facade::respond::text(200, &n)) })
    });
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(invoker))
        .build()
        .expect("embedded app builds");
    let serverless = app.to_serverless().expect("bridge converts");

    let hit = serverless.handle(ServerlessRequest::new("GET", "/e/4")).await;
    assert_eq!(hit.status, 200, "custom constraint passes even numbers");
    assert_eq!(hit.body, b"4");
    let miss = serverless.handle(ServerlessRequest::new("GET", "/e/5")).await;
    assert_eq!(miss.status, 404, "custom constraint gates odd numbers");
}
