//! Production [`OutboundHttpPort`] over [`OutboundHttpClient`] (SSRF-guarded).

use std::collections::BTreeMap;

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, ErrorKind, OperationCall, OutboundHttpPort,
    ProjectionRole, ReadConsistency, TenantScope,
};
use orion_facade::{ClientTlsConfig, OutboundHttpClient};
use orion_security::SsrfPolicy;

#[test]
fn outbound_http_port_rejects_unreachable_without_panic() {
    let policy = SsrfPolicy {
        allow_plain_http: true,
        allow_private_ips: false,
        allow_loopback: false,
    };
    let client =
        OutboundHttpClient::new(policy, ClientTlsConfig::default()).allow_unix_sockets();
    let ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::default(),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::default(),
    );
    // SPKI pin enforced when the peer presents one.
    let pinned = OutboundHttpClient::new(
        SsrfPolicy {
            allow_plain_http: true,
            allow_private_ips: true,
            allow_loopback: true,
        },
        ClientTlsConfig {
             client_cert_pem: None, client_key_pem: None, ca_pem: None,
            spki_pins: Some(orion_facade::PinConfig {
                allowed_pins: vec![String::from("sha256/allowed")],
            }),
        },
    );
    let mut meta = BTreeMap::new();
    meta.insert(String::from("spki-pin"), String::from("sha256/wrong"));
    let denied = OperationCall {
        operation: String::from("http://127.0.0.1:9/closed"),
        payload: Vec::new(),
        metadata: meta,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    for _ in 0..2 {
        let call = OperationCall {
            operation: String::from("http://127.0.0.1:9/closed"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        assert!(rt.block_on(client.send(&ctx, call)).is_err());
    }
    let err = rt
        .block_on(pinned.send(&ctx, denied))
        .expect_err("spki pin must be rejected");
    assert_eq!(err.kind(), ErrorKind::Forbidden);
}

#[test]
fn sse_fetch_streams_events_over_http_with_budget() {
    use orion_facade::SseClient;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let body = b"HTTP/1.1 200 OK\r\nevent: ping\r\ndata: hello\r\n\r\n";
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            use std::io::{Read, Write};
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while head.len() < 8192 {
                match stream.read(&mut byte) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        head.push(byte[0]);
                        if head.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let _ = stream.write_all(body);
        }
    });
    let mut client = SseClient::new(65536, 100, 1000, 3);
    let target = orion_facade::ClientTarget::Url(format!("http://{addr}/events"));
    let events = client.fetch_sse(&target, 1024 * 1024, 5_000).expect("fetch");
    assert_ne!(events.len(), 0);
}

#[cfg(all(unix, feature = "wss", feature = "uds"))]
#[test]
fn unix_websocket_upgrade_validates_accept_key() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    let dir = std::env::temp_dir().join(format!("orion-wss-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let sock = dir.join("wss.sock");
    let listener = UnixListener::bind(&sock).expect("bind");
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while head.len() < 8192 {
                match stream.read(&mut byte) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        head.extend_from_slice(&byte);
                        if head.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let accept = orion_transport_wss::compute_accept_key(key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    let stream = orion_facade::outbound::open_unix_websocket(&sock, "example.test", "/chat", key)
        .expect("upgrade");
    drop(stream);
    let sock2 = dir.join("wss2.sock");
    let listener2 = UnixListener::bind(&sock2).expect("bind2");
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener2.accept() {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while head.len() < 8192 {
                match stream.read(&mut byte) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        head.extend_from_slice(&byte);
                        if head.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let _ = stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: wrong\r\n\r\n");
        }
    });
    let bad = orion_facade::outbound::open_unix_websocket(&sock2, "example.test", "/chat", key);
    assert!(bad.is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
