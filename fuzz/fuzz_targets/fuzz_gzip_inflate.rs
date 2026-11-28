//! Fuzz target for `orion-codec` bounded gzip/DEFLATE inflater.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_codec::fuzz_parse_gzip(&buf);
}
