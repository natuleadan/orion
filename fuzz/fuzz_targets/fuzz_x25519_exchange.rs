//! Fuzz target for X25519 key agreement with arbitrary scalars and peer points.

use orion_pq::x25519::{X25519_KEY_LEN, X25519PublicKey, X25519SecretKey};
use std::io::{self, Read};

fn main() {
    let mut input = Vec::new();
    let _ = io::stdin().read_to_end(&mut input);
    if input.len() < X25519_KEY_LEN * 2 {
        return;
    }
    let mut secret_bytes = [0_u8; X25519_KEY_LEN];
    let mut peer_bytes = [0_u8; X25519_KEY_LEN];
    secret_bytes.copy_from_slice(&input[..X25519_KEY_LEN]);
    peer_bytes.copy_from_slice(&input[X25519_KEY_LEN..X25519_KEY_LEN * 2]);
    let secret = X25519SecretKey::from_bytes(secret_bytes);
    let peer = X25519PublicKey::from_bytes(peer_bytes);
    let _ = secret.public_key();
    let _ = secret.agree(&peer);
}
