//! Stateless address-cookie tokens for handshake rate limiting.

use orion_crypto::{ct_eq, hmac_sha256};

/// Domain separator for cookie tokens.
pub const COOKIE_DOMAIN: &[u8] = b"orion/hybrid/v2/cookie/";

/// Builds a cookie for a peer and time window.
#[must_use]
pub fn make_cookie(secret: &[u8], peer: &[u8], window: u64) -> [u8; 32] {
    let mut input = [0_u8; COOKIE_DOMAIN.len() + 8 + 64];
    input[..COOKIE_DOMAIN.len()].copy_from_slice(COOKIE_DOMAIN);
    input[COOKIE_DOMAIN.len()..COOKIE_DOMAIN.len() + 8].copy_from_slice(&window.to_be_bytes());
    let at = COOKIE_DOMAIN.len() + 8;
    let peer_len = peer.len().min(64);
    input[at..at + peer_len].copy_from_slice(&peer[..peer_len]);
    hmac_sha256(secret, &input[..at + peer_len])
}

/// Verifies a cookie in constant time.
#[must_use]
pub fn verify_cookie(secret: &[u8], peer: &[u8], window: u64, cookie: &[u8; 32]) -> bool {
    ct_eq(&make_cookie(secret, peer, window), cookie)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_bind_peer_and_window() {
        let cookie = make_cookie(b"secret", b"peer", 3);
        assert!(verify_cookie(b"secret", b"peer", 3, &cookie), "valid");
        assert!(!verify_cookie(b"secret", b"other", 3, &cookie), "peer bound");
        assert!(!verify_cookie(b"secret", b"peer", 4, &cookie), "window bound");
    }
}
