//! PSK-bound key schedule, transcript hashing, and rekey derivation.
//!
//! Every derivation here is pure and offline: no transport or clock is touched.

use orion_crypto::{hkdf_sha256_expand, hkdf_sha256_extract};
use orion_pq::shake::{Shake256, sha3_256};
use orion_pq::traits::EntropySource;
use orion_pq::wipe_bytes;

use crate::WireError;
use crate::hybrid::{
    ClientHello, DOMAIN, KEY_LEN, SESSION_ID_LEN, ServerHello, SessionKeys, map_error,
};
use crate::session::SessionRole;

/// Domain separator for PSK extraction in the hybrid handshake.
pub const PSK_DOMAIN: &[u8] = b"orion/hybrid/v2/psk/";
/// Default traffic-key rotation interval in milliseconds.
pub const DEFAULT_REKEY_INTERVAL_MS: u64 = 60_000;

/// Expands a PSK and the classical/PQ secrets into a root secret.
///
/// Returns `None` only if HKDF expansion fails, which cannot happen for the
/// fixed 32-byte output used here.
#[must_use]
pub fn psk_bound_root(
    psk: &[u8],
    classical: &[u8; 32],
    post_quantum: &[u8; 32],
    transcript: &[u8; 32],
) -> Option<[u8; 32]> {
    let mut ikm = [0_u8; 64];
    ikm[..32].copy_from_slice(classical);
    ikm[32..].copy_from_slice(post_quantum);
    let prk = hkdf_sha256_extract(psk, &ikm);
    let mut info = [0_u8; PSK_DOMAIN.len() + 32];
    info[..PSK_DOMAIN.len()].copy_from_slice(PSK_DOMAIN);
    info[PSK_DOMAIN.len()..].copy_from_slice(transcript);
    let mut out = [0_u8; 32];
    hkdf_sha256_expand(&prk, &info, &mut out).ok()?;
    Some(out)
}

const fn role_byte(role: SessionRole) -> u8 {
    match role {
        SessionRole::Client => 1,
        SessionRole::Server => 2,
    }
}

/// Hashes a transcript with explicit version and complementary roles.
#[must_use]
pub fn transcript_hash_for_roles(
    version: u8,
    hello: &ClientHello,
    reply: &ServerHello,
    initiator: SessionRole,
    responder: SessionRole,
) -> [u8; 32] {
    let mut input = [0_u8; 1 + 2 + 32 + 1216 + 32 + 1120];
    input[0] = version;
    input[1] = role_byte(initiator);
    input[2] = role_byte(responder);
    input[3..35].copy_from_slice(&hello.classical);
    input[35..1251].copy_from_slice(&hello.post_quantum);
    input[1251..1283].copy_from_slice(&reply.classical);
    input[1283..].copy_from_slice(&reply.post_quantum);
    sha3_256(&input)
}

/// Hashes a transcript for an explicit protocol version and default roles.
#[must_use]
pub fn transcript_hash_for(version: u8, hello: &ClientHello, reply: &ServerHello) -> [u8; 32] {
    transcript_hash_for_roles(version, hello, reply, SessionRole::Client, SessionRole::Server)
}

/// Hashes the ordered transcript with the hello's version and explicit roles.
#[must_use]
pub fn transcript_hash_roles(
    hello: &ClientHello,
    reply: &ServerHello,
    initiator: SessionRole,
    responder: SessionRole,
) -> [u8; 32] {
    transcript_hash_for_roles(hello.version, hello, reply, initiator, responder)
}

/// Hashes the ordered transcript of both hello messages with default roles.
#[must_use]
pub fn transcript_hash(hello: &ClientHello, reply: &ServerHello) -> [u8; 32] {
    transcript_hash_roles(hello, reply, SessionRole::Client, SessionRole::Server)
}

/// Derives the transcript-bound identifier used to separate sessions.
#[must_use]
pub fn session_id(transcript: &[u8; 32]) -> [u8; SESSION_ID_LEN] {
    let mut input = [0_u8; 8 + 32];
    input[..8].copy_from_slice(b"session/");
    input[8..].copy_from_slice(transcript);
    let digest = sha3_256(&input);
    let mut out = [0_u8; SESSION_ID_LEN];
    out.copy_from_slice(&digest[..SESSION_ID_LEN]);
    out
}

fn rekey_inner(keys: &SessionKeys, epoch: u64, fresh: Option<&[u8; 32]>) -> SessionKeys {
    let derive = |base: &[u8; KEY_LEN]| -> [u8; KEY_LEN] {
        let mut sponge = Shake256::new();
        sponge.absorb(DOMAIN);
        sponge.absorb(b"rekey/");
        sponge.absorb(&epoch.to_le_bytes());
        if let Some(seed) = fresh {
            sponge.absorb(seed);
        }
        sponge.absorb(base);
        let mut out = [0_u8; KEY_LEN];
        sponge.squeeze(&mut out);
        out
    };
    SessionKeys {
        client_to_server: derive(&keys.client_to_server),
        server_to_client: derive(&keys.server_to_client),
    }
}

/// Derives deterministic directional keys for a rekey epoch.
#[must_use]
pub fn rekey(keys: &SessionKeys, epoch: u64) -> SessionKeys {
    rekey_inner(keys, epoch, None)
}

/// Derives fresh directional keys by folding caller entropy into the epoch.
///
/// # Errors
///
/// Returns [`WireError::BufferTooSmall`] when the source cannot fill 32 bytes.
pub fn rekey_fresh(
    keys: &SessionKeys,
    epoch: u64,
    entropy: &mut dyn EntropySource,
) -> Result<SessionKeys, WireError> {
    let mut fresh = [0_u8; 32];
    if let Err(error) = entropy.fill_bytes(&mut fresh) {
        let required = fresh.len();
        wipe_bytes(&mut fresh);
        return Err(map_error(error, required));
    }
    let derived = rekey_inner(keys, epoch, Some(&fresh));
    wipe_bytes(&mut fresh);
    Ok(derived)
}

/// Reports whether a rotation is due at `now_ms` after `last_ms`.
#[must_use]
pub const fn rekey_due(now_ms: u64, last_ms: u64, interval_ms: u64) -> bool {
    now_ms.saturating_sub(last_ms) >= interval_ms
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid::PROTOCOL_VERSION;
    use orion_pq::fake::CounterEntropy;

    #[test]
    fn psk_is_bound_to_the_root() {
        let classical = [1_u8; 32];
        let post_quantum = [2_u8; 32];
        let transcript = [3_u8; 32];
        let first = psk_bound_root(b"psk-a", &classical, &post_quantum, &transcript).expect("first");
        let same = psk_bound_root(b"psk-a", &classical, &post_quantum, &transcript).expect("same");
        let other = psk_bound_root(b"psk-b", &classical, &post_quantum, &transcript).expect("other");
        assert_eq!(first, same, "deterministic");
        assert_ne!(first, other, "PSK separation");
    }

    #[test]
    fn psk_root_matches_documented_ikm_order() {
        const DOMAIN_LITERAL: &[u8] = b"orion/hybrid/v2/psk/";
        let classical = [1_u8; 32];
        let post_quantum = [2_u8; 32];
        let transcript = [3_u8; 32];
        let root = psk_bound_root(b"psk-a", &classical, &post_quantum, &transcript).expect("root");
        let mut ikm = [0_u8; 64];
        ikm[..32].copy_from_slice(&classical);
        ikm[32..].copy_from_slice(&post_quantum);
        let prk = hkdf_sha256_extract(b"psk-a", &ikm);
        assert_eq!(PSK_DOMAIN, DOMAIN_LITERAL, "domain separator pinned to the specification");
        let mut info = alloc::vec::Vec::with_capacity(DOMAIN_LITERAL.len() + 32);
        info.extend_from_slice(DOMAIN_LITERAL);
        info.extend_from_slice(&transcript);
        let mut expected = [0_u8; 32];
        hkdf_sha256_expand(&prk, &info, &mut expected).expect("expand");
        assert_eq!(root, expected, "root follows signature order classical then pq");
        let mut swapped = [0_u8; 64];
        swapped[..32].copy_from_slice(&post_quantum);
        swapped[32..].copy_from_slice(&classical);
        let swapped_prk = hkdf_sha256_extract(b"psk-a", &swapped);
        let mut inverted = [0_u8; 32];
        hkdf_sha256_expand(&swapped_prk, &info, &mut inverted).expect("expand");
        assert_ne!(root, inverted, "inverted ikm order derives a different root");
    }

    #[test]
    fn rekey_fresh_separates_entropy_from_deterministic_derivation() {
        let keys = SessionKeys {
            client_to_server: [7_u8; KEY_LEN],
            server_to_client: [9_u8; KEY_LEN],
        };
        let fixed = rekey(&keys, 3);
        let first = rekey_fresh(&keys, 3, &mut CounterEntropy::new(11)).expect("fresh first");
        let second = rekey_fresh(&keys, 3, &mut CounterEntropy::new(12)).expect("fresh second");
        let replay = rekey_fresh(&keys, 3, &mut CounterEntropy::new(11)).expect("fresh replay");
        assert!(!first.ct_eq(&fixed), "entropy changes the derived keys");
        assert!(!first.ct_eq(&second), "distinct entropy separates keys");
        assert!(first.ct_eq(&replay), "same entropy replays deterministically");
        assert!(fixed.ct_eq(&rekey(&keys, 3)), "plain rekey stays deterministic");
        assert_eq!(PROTOCOL_VERSION, 2, "transcript version floor");
    }
}
