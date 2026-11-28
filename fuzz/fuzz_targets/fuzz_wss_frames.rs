//! Fuzz target for `orion-transport-wss` RFC 6455 frame codec.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_transport_wss::codec::fuzz_parse_wss(&buf);
}
