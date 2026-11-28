//! Fuzz target for `orion-transport-h3` QUIC varints, frame headers, and QPACK bounds.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_transport_h3::fuzz_parse_h3(&buf);
}
