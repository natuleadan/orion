//! Fuzz target for `orion-wire` COBS/LEB128/TLV reassembler.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_wire::reassembler::fuzz_parse_wire(&buf);
}
