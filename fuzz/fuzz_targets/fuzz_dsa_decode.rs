//! Fuzz target for the ML-DSA-65 public verification surface.
//!
//! Reads arbitrary bytes from stdin and drives both the signature decoder
//! (through verification) and the key decoder. The frozen corpus in
//! `crates/pq/tests/corpus/dsa_decode` is replayed deterministically
//! by `tests/dsa_corpus_replay.rs` inside the main workspace gates.

use std::io::{self, Read};

fn main() {
    let mut input = Vec::new();
    let _ = io::stdin().read_to_end(&mut input);
    orion_pq::dsa_fuzz_parse(&input);
}
