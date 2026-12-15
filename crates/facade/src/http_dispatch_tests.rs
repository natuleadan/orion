//! Unit tests for `http_dispatch::effective_client_ip` proxy-chain resolution.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::effective_client_ip;
use crate::HttpRequest;

fn req_with_xff(xff: &str) -> HttpRequest {
    HttpRequest {
        method: String::from("GET"),
        path: String::from("/orders"),
        headers: BTreeMap::from([(String::from("x-forwarded-for"), String::from(xff))]),
        body: Vec::new(),
        is_http2: false,
    }
}

#[test]
fn xff_three_proxy_chain_walks_right_to_left_skipping_trusted_only() {
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)), 8080);
    let three_trusted = vec![
        String::from("10.0.0.4/32"),
        String::from("10.0.0.3/32"),
        String::from("10.0.0.2/32"),
    ];
    let req = req_with_xff("203.0.113.9, 198.51.100.7, 10.0.0.2, 10.0.0.3");
    assert_eq!(effective_client_ip(peer, &req, &three_trusted), "198.51.100.7");

    // Only the direct peer (1 of 3) is trusted -> stops at rightmost untrusted proxy 10.0.0.3.
    let one_trusted = vec![String::from("10.0.0.4/32")];
    assert_eq!(effective_client_ip(peer, &req, &one_trusted), "10.0.0.3");

    // Untrusted peer ignores X-Forwarded-For completely.
    let untrusted_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)), 8080);
    assert_eq!(effective_client_ip(untrusted_peer, &req, &three_trusted), "192.0.2.50");

    // Malformed hop fails closed to peer IP.
    let malformed = req_with_xff("not-an-ip, 10.0.0.3");
    assert_eq!(effective_client_ip(peer, &malformed, &three_trusted), "10.0.0.4");
}
