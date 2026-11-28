//! Fuzz target for `orion-runtime` cron expression parser.

use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    let _ = io::stdin().read_to_end(&mut buf);
    orion_runtime::fuzz_parse_cron(&buf);
}
