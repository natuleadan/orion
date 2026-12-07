//! Deterministic offline replay of the frozen hybrid-hello corpus.

const SEEDS: &str = include_str!("corpus/hybrid_hello/seeds.txt");

fn hex(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

fn expand(seed: &str, len: usize) -> Vec<u8> {
    let bytes = seed.as_bytes();
    (0..len)
        .map(|index| {
            let high = hex(bytes[index % bytes.len()]);
            let low = hex(bytes[(index + 1) % bytes.len()]);
            (high << 4) | low
        })
        .collect()
}

#[test]
fn frozen_hello_seeds_never_panic() {
    for seed in SEEDS.lines().filter(|line| !line.is_empty()) {
        let bytes = expand(seed, 32 + 1216);
        orion_wire::hybrid::fuzz_parse_hello(&bytes);
    }
}
