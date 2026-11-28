//! Fuzz target for `orion-transport-grpc` length-prefixed frame decoder.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_transport_grpc::fuzz_parse_grpc(&buf);
}
