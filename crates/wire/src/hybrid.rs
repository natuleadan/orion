//! Hybrid wire handshake binding X25519 and X-Wing into session keys.
//!
//! This module is intentionally stateless apart from the caller-owned
//! [`ClientState`]. Every transmitted field enters the transcript before
//! keys are derived, and each derived key has its own domain label so a
//! client-to-server key can never be reused as a server-to-client key.

use core::fmt;

use orion_pq::error::PqError;
use orion_pq::shake::{Shake256, sha3_256};
use orion_pq::traits::EntropySource;
use orion_pq::x25519::{X25519PublicKey, X25519SecretKey};
use orion_pq::xwing::{
    Ciphertext, DecapsulationKey, EncapsulationKey, MlKem768XWing,
};
use orion_pq::wipe_bytes;

use crate::WireError;

/// Root label for every derivation in this handshake.
pub const DOMAIN: &[u8] = b"orion/hybrid/v1/";
/// Length of each derived traffic key in bytes.
pub const KEY_LEN: usize = 32;

/// Client hello carrying the two public contributions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientHello {
    /// X25519 public key bytes.
    pub classical: [u8; 32],
    /// X-Wing encapsulation key bytes.
    pub post_quantum: [u8; 1216],
}

/// Server reply carrying the two response contributions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerHello {
    /// X25519 public key bytes.
    pub classical: [u8; 32],
    /// X-Wing ciphertext bytes.
    pub post_quantum: [u8; 1120],
}

/// Caller-owned client secrets between hello and finish.
#[derive(Debug)]
pub struct ClientState {
    classical: X25519SecretKey,
    post_quantum: DecapsulationKey,
}

/// Directional session keys.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionKeys {
    /// Key for client-to-server traffic.
    pub client_to_server: [u8; KEY_LEN],
    /// Key for server-to-client traffic.
    pub server_to_client: [u8; KEY_LEN],
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SessionKeys([REDACTED])")
    }
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        wipe_bytes(&mut self.client_to_server);
        wipe_bytes(&mut self.server_to_client);
    }
}

/// Hashes the ordered transcript of both hello messages.
#[must_use]
pub fn transcript_hash(hello: &ClientHello, reply: &ServerHello) -> [u8; 32] {
    let mut input = [0_u8; 32 + 1216 + 32 + 1120];
    input[..32].copy_from_slice(&hello.classical);
    input[32..1248].copy_from_slice(&hello.post_quantum);
    input[1248..1280].copy_from_slice(&reply.classical);
    input[1280..].copy_from_slice(&reply.post_quantum);
    sha3_256(&input)
}

/// Folds both shared secrets and the transcript into one root secret.
fn combine(post_quantum: &[u8; 32], classical: &[u8; 32], transcript: &[u8; 32]) -> [u8; 32] {
    let mut input = [0_u8; DOMAIN.len() + 4 + 96];
    input[..DOMAIN.len()].copy_from_slice(DOMAIN);
    input[DOMAIN.len()..DOMAIN.len() + 4].copy_from_slice(b"mix/");
    let at = DOMAIN.len() + 4;
    input[at..at + 32].copy_from_slice(post_quantum);
    input[at + 32..at + 64].copy_from_slice(classical);
    input[at + 64..].copy_from_slice(transcript);
    let digest = sha3_256(&input);
    wipe_bytes(&mut input);
    digest
}

/// Expands a labeled root secret into the two directional keys.
fn expand(root: &[u8; 32]) -> SessionKeys {
    let derive = |label: &[u8]| -> [u8; KEY_LEN] {
        let mut sponge = Shake256::new();
        sponge.absorb(DOMAIN);
        sponge.absorb(label);
        sponge.absorb(root);
        let mut out = [0_u8; KEY_LEN];
        sponge.squeeze(&mut out);
        out
    };
    SessionKeys {
        client_to_server: derive(b"client-to-server"),
        server_to_client: derive(b"server-to-client"),
    }
}

/// Samples a fresh client hello and keeps the matching secrets.
///
/// # Errors
///
/// Returns [`WireError::BufferTooSmall`] when entropy cannot fill a seed.
pub fn start(entropy: &mut dyn EntropySource) -> Result<(ClientHello, ClientState), WireError> {
    let mut scalar = [0_u8; 32];
    entropy.fill_bytes(&mut scalar).map_err(|error| map_error(error, 32))?;
    let mut seed = [0_u8; 32];
    entropy.fill_bytes(&mut seed).map_err(|error| map_error(error, 32))?;
    let classical = X25519SecretKey::from_bytes(scalar);
    let pair = MlKem768XWing::generate_from_seed(&seed);
    let hello = ClientHello {
        classical: *classical.public_key().as_bytes(),
        post_quantum: *pair.encapsulation.as_slice(),
    };
    wipe_bytes(&mut scalar);
    wipe_bytes(&mut seed);
    Ok((hello, ClientState { classical, post_quantum: pair.decapsulation }))
}

/// Responds to a hello and derives the same keys the client will derive.
///
/// # Errors
///
/// Returns [`WireError::Truncated`] on malformed public keys or
/// [`WireError::HmacMismatch`] when a shared secret is rejected.
pub fn respond(
    hello: &ClientHello,
    entropy: &mut dyn EntropySource,
) -> Result<(ServerHello, SessionKeys), WireError> {
    let peer = X25519PublicKey::from_bytes(hello.classical);
    let encapsulation = EncapsulationKey::from_slice(&hello.post_quantum)
        .map_err(|error| map_error(error, 32))?;
    let mut scalar = [0_u8; 32];
    entropy.fill_bytes(&mut scalar).map_err(|error| map_error(error, 32))?;
    let classical_secret = X25519SecretKey::from_bytes(scalar);
    let mut classical = classical_secret.agree(&peer).map_err(|error| map_error(error, 32))?;
    let (ciphertext, post_quantum) = MlKem768XWing::encapsulate_secret(&encapsulation, entropy)
        .map_err(|error| map_error(error, 32))?;
    let reply = ServerHello {
        classical: *classical_secret.public_key().as_bytes(),
        post_quantum: *ciphertext.as_slice(),
    };
    let mut pq_bytes = [0_u8; KEY_LEN];
    post_quantum.with_exposed(|bytes| pq_bytes.copy_from_slice(bytes));
    let transcript = transcript_hash(hello, &reply);
    let mut root = combine(&pq_bytes, &classical, &transcript);
    let keys = expand(&root);
    wipe_bytes(&mut root);
    wipe_bytes(&mut scalar);
    wipe_bytes(&mut classical);
    wipe_bytes(&mut pq_bytes);
    Ok((reply, keys))
}

/// Completes the client side of the handshake.
///
/// # Errors
///
/// Returns [`WireError::Truncated`] on malformed reply fields or
/// [`WireError::HmacMismatch`] when a shared secret is rejected.
pub fn finish(state: &ClientState, hello: &ClientHello, reply: &ServerHello) -> Result<SessionKeys, WireError> {
    let peer = X25519PublicKey::from_bytes(reply.classical);
    let mut classical = state.classical.agree(&peer).map_err(|error| map_error(error, 32))?;
    let ciphertext = Ciphertext::from_slice(&reply.post_quantum).map_err(|error| map_error(error, 32))?;
    let post_quantum = MlKem768XWing::decapsulate_ciphertext(&state.post_quantum, &ciphertext)
        .map_err(|error| map_error(error, 32))?;
    let mut pq_bytes = [0_u8; KEY_LEN];
    post_quantum.with_exposed(|bytes| pq_bytes.copy_from_slice(bytes));
    let transcript = transcript_hash(hello, reply);
    let mut root = combine(&pq_bytes, &classical, &transcript);
    let keys = expand(&root);
    wipe_bytes(&mut root);
    wipe_bytes(&mut classical);
    wipe_bytes(&mut pq_bytes);
    Ok(keys)
}

/// Derives fresh directional keys for a rekey epoch.
#[must_use]
pub fn rekey(keys: &SessionKeys, epoch: u64) -> SessionKeys {
    let derive = |base: &[u8; KEY_LEN]| -> [u8; KEY_LEN] {
        let mut sponge = Shake256::new();
        sponge.absorb(DOMAIN);
        sponge.absorb(b"rekey/");
        sponge.absorb(&epoch.to_le_bytes());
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

/// Default traffic-key rotation interval in milliseconds.
pub const DEFAULT_REKEY_INTERVAL_MS: u64 = 60_000;

/// Reports whether a rotation is due at `now_ms` after `last_ms`.
#[must_use]
pub const fn rekey_due(now_ms: u64, last_ms: u64, interval_ms: u64) -> bool {
    now_ms.saturating_sub(last_ms) >= interval_ms
}

/// Empty entropy source used only by the fuzz parser.
struct ZeroEntropy;

impl EntropySource for ZeroEntropy {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), PqError> {
        out.fill(0);
        Ok(())
    }
}

/// Drives a malformed client hello through server-side parsing.
pub fn fuzz_parse_hello(input: &[u8]) {
    if input.len() < 32 + 1216 {
        return;
    }
    let mut hello = ClientHello { classical: [0_u8; 32], post_quantum: [0_u8; 1216] };
    hello.classical.copy_from_slice(&input[..32]);
    hello.post_quantum.copy_from_slice(&input[32..32 + 1216]);
    let _ = respond(&hello, &mut ZeroEntropy);
}

/// Maps an entropy failure into the wire error surface.
fn map_error(error: PqError, required: usize) -> WireError {
    match error {
        PqError::RandomnessExhausted => WireError::BufferTooSmall { required, available: 0 },
        PqError::InvalidLength => WireError::Truncated,
        _ => WireError::HmacMismatch,
    }
}

#[cfg(test)]
mod tests {
    use super::{ClientHello, ServerHello, finish, rekey, rekey_due, respond, start, DEFAULT_REKEY_INTERVAL_MS};
    use crate::envelope::Envelope;
    use crate::{FrameClass, WireStatus};
    use orion_contracts::{Priority, ProtocolVersion};
    use orion_pq::fake::CounterEntropy;

    fn frame(payload: &[u8], class: FrameClass, correlation: u64) -> alloc::vec::Vec<u8> {
        let envelope = Envelope {
            version: Envelope::VERSION_1,
            class,
            priority: Priority::Normal,
            extra_flags: 0,
            status: WireStatus::Ok,
            correlation_id: correlation,
            service_id: 7,
            method_id: 9,
            deadline_ms: 0,
            proto_version: ProtocolVersion::CURRENT,
            payload,
        };
        let mut buffer = alloc::vec![0_u8; Envelope::HEADER_LEN + payload.len()];
        let written = envelope.encode(&mut buffer).expect("frame");
        buffer.truncate(written);
        buffer
    }

    #[test]
    fn handshake_over_wire_envelopes() {
        let mut client_entropy = CounterEntropy::new(31);
        let (hello, state) = start(&mut client_entropy).expect("client hello");
        let mut hello_bytes = alloc::vec![0_u8; 32 + 1216];
        hello_bytes[..32].copy_from_slice(&hello.classical);
        hello_bytes[32..].copy_from_slice(&hello.post_quantum);
        let framed_hello = frame(&hello_bytes, FrameClass::Request, 1);
        let decoded_hello = Envelope::decode(&framed_hello, ProtocolVersion::CURRENT).expect("decode hello");
        let mut received_hello = ClientHello { classical: [0_u8; 32], post_quantum: [0_u8; 1216] };
        received_hello.classical.copy_from_slice(&decoded_hello.payload[..32]);
        received_hello.post_quantum.copy_from_slice(&decoded_hello.payload[32..]);

        let mut server_entropy = CounterEntropy::new(32);
        let (reply, server_keys) = respond(&received_hello, &mut server_entropy).expect("server reply");
        let mut reply_bytes = alloc::vec![0_u8; 32 + 1120];
        reply_bytes[..32].copy_from_slice(&reply.classical);
        reply_bytes[32..].copy_from_slice(&reply.post_quantum);
        let framed_reply = frame(&reply_bytes, FrameClass::Response, 1);
        let decoded_reply = Envelope::decode(&framed_reply, ProtocolVersion::CURRENT).expect("decode reply");
        let mut received_reply = ServerHello { classical: [0_u8; 32], post_quantum: [0_u8; 1120] };
        received_reply.classical.copy_from_slice(&decoded_reply.payload[..32]);
        received_reply.post_quantum.copy_from_slice(&decoded_reply.payload[32..]);

        let client_keys = finish(&state, &received_hello, &received_reply).expect("client finish");
        assert_eq!(client_keys, server_keys, "end-to-end keys over real frames");
        assert!(!rekey_due(0, 0, DEFAULT_REKEY_INTERVAL_MS), "fresh epoch");
        assert!(rekey_due(DEFAULT_REKEY_INTERVAL_MS, 0, DEFAULT_REKEY_INTERVAL_MS), "due at interval");
        assert_ne!(rekey(&client_keys, 1), client_keys, "periodic refresh changes keys");
    }

    #[test]
    fn handshake_derives_matching_directional_keys() {
        let mut client_entropy = CounterEntropy::new(1);
        let (hello, state) = start(&mut client_entropy).expect("client hello");
        let mut server_entropy = CounterEntropy::new(2);
        let (reply, server_keys) = respond(&hello, &mut server_entropy).expect("server reply");
        let client_keys = finish(&state, &hello, &reply).expect("client finish");
        assert_eq!(client_keys, server_keys, "shared keys");
        assert_ne!(client_keys.client_to_server, client_keys.server_to_client, "directions");

        let rotated = rekey(&client_keys, 1);
        assert_ne!(rotated, client_keys, "epoch separation");
        assert_eq!(rekey(&client_keys, 1), rotated, "deterministic rekey");
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let mut client_entropy = CounterEntropy::new(3);
        let (hello, state) = start(&mut client_entropy).expect("client hello");
        let mut server_entropy = CounterEntropy::new(4);
        let (mut reply, server_keys) = respond(&hello, &mut server_entropy).expect("server reply");
        reply.post_quantum[0] ^= 1;
        let client_keys = finish(&state, &hello, &reply).expect("implicit rejection is silent");
        assert_ne!(client_keys, server_keys, "tampered ciphertext changes keys");
    }

    #[test]
    fn malformed_public_key_is_rejected() {
        let broken = ClientHello { classical: [0_u8; 32], post_quantum: [0xff; 1216] };
        let mut entropy = CounterEntropy::new(5);
        assert!(respond(&broken, &mut entropy).is_err(), "bad encapsulation key");
        let hello = ClientHello { classical: [9_u8; 32], post_quantum: [1_u8; 1216] };
        let bad = ServerHello { classical: [0_u8; 32], post_quantum: [0xff; 1120] };
        assert!(finish(&test_state(), &hello, &bad).is_err(), "bad ciphertext");
    }

    fn test_state() -> super::ClientState {
        let mut entropy = CounterEntropy::new(7);
        start(&mut entropy).expect("state").1
    }
}
