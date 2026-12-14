#![cfg(feature = "resilience")]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;

use orion_facade::{append_set_cookie, write_response};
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
