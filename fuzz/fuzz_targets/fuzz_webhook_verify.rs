//! Fuzz target for webhook HMAC verification and replay guards.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_security::fuzz_parse_webhook(&buf);
}
