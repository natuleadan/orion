//! Fuzz target for `orion-codec` TOML parser.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_codec::toml::fuzz_parse_toml(&buf);
}
