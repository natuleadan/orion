//! Hybrid wire handshake binding X25519 and X-Wing into session keys.
//!
//! This module is intentionally stateless apart from the caller-owned
//! [`ClientState`]. Every transmitted field enters the transcript before
//! keys are derived, and each derived key has its own domain label so a
//! client-to-server key can never be reused as a server-to-client key.

use core::fmt;
#[cfg(test)]
use core::sync::atomic::{AtomicUsize, Ordering};

#[cfg(test)]
pub(crate) static START_WIPE_CALLS: AtomicUsize = AtomicUsize::new(0);

use orion_crypto::ct_eq as crypto_ct_eq;
use orion_pq::error::PqError;
use orion_pq::shake::{Shake256, sha3_256};
use orion_pq::traits::EntropySource;
use orion_pq::x25519::{X25519PublicKey, X25519SecretKey};
use orion_pq::xwing::{Ciphertext, DecapsulationKey, EncapsulationKey, MlKem768XWing};
use orion_pq::wipe_bytes;

use crate::WireError;
use crate::confirm::{ClientConfirm, client_confirm_message, verify_client_confirm_message};
use crate::handshake_state::{HandshakePolicy, PolicyFinish, check_version};
use crate::key_schedule::{psk_bound_root, transcript_hash_roles};
use crate::session::SessionRole;

pub use crate::handshake_state::fuzz_parse_hello;
pub use crate::key_schedule::{
    DEFAULT_REKEY_INTERVAL_MS, rekey, rekey_due, rekey_fresh, session_id, transcript_hash,
    transcript_hash_for,
};

/// Root label for every derivation in this handshake.
pub const DOMAIN: &[u8] = b"orion/hybrid/v2/";
/// Version bound into the transcript before any key derivation.
pub const PROTOCOL_VERSION: u8 = 2;
/// Length of each derived traffic key in bytes.
pub const KEY_LEN: usize = 32;
/// Length of the transcript-bound session identifier.
pub const SESSION_ID_LEN: usize = 16;

/// Client hello carrying the version and the two public contributions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientHello {
    /// Protocol version offered by the client.
    pub version: u8,
    /// X25519 public key bytes.
    pub classical: [u8; 32],
    /// X-Wing encapsulation key bytes.
    pub post_quantum: [u8; 1216],
}

/// Server reply carrying the two response contributions and its key tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerHello {
    /// X25519 public key bytes.
    pub classical: [u8; 32],
    /// X-Wing ciphertext bytes.
    pub post_quantum: [u8; 1120],
    /// Tag proving the server derived the same shared secrets.
    pub confirmation: [u8; 32],
}

/// Caller-owned client secrets between hello and finish.
#[derive(Debug)]
pub struct ClientState {
    classical: X25519SecretKey,
    post_quantum: DecapsulationKey,
    initiator: SessionRole,
}

/// Directional session keys.
pub struct SessionKeys {
    /// Key for client-to-server traffic.
    pub client_to_server: [u8; KEY_LEN],
    /// Key for server-to-client traffic.
    pub server_to_client: [u8; KEY_LEN],
}

impl SessionKeys {
    /// Copies two key arrays into a separately owned session key set.
    #[must_use]
    pub(crate) fn from_parts(client_to_server: [u8; KEY_LEN], server_to_client: [u8; KEY_LEN]) -> Self {
        Self { client_to_server, server_to_client }
    }

    /// Compares both directional keys in constant time without early exit.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        let mut left = [0_u8; KEY_LEN * 2];
        let mut right = [0_u8; KEY_LEN * 2];
        left[..KEY_LEN].copy_from_slice(&self.client_to_server);
        left[KEY_LEN..].copy_from_slice(&self.server_to_client);
        right[..KEY_LEN].copy_from_slice(&other.client_to_server);
        right[KEY_LEN..].copy_from_slice(&other.server_to_client);
        let equal = crypto_ct_eq(&left, &right);
        wipe_bytes(&mut left);
        wipe_bytes(&mut right);
        equal
    }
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
const fn other_role(role: SessionRole) -> SessionRole {
    match role {
        SessionRole::Client => SessionRole::Server,
        SessionRole::Server => SessionRole::Client,
    }
}

/// Derives the server's key-confirmation tag over secrets and transcript.
fn confirmation_tag(transcript: &[u8; 32], post_quantum: &[u8; 32], classical: &[u8; 32]) -> [u8; 32] {
    let mut input = [0_u8; 8 + 32 + 32 + 32];
    input[..8].copy_from_slice(b"confirm/");
    input[8..40].copy_from_slice(transcript);
    input[40..72].copy_from_slice(post_quantum);
    input[72..].copy_from_slice(classical);
    let tag = sha3_256(&input);
    wipe_bytes(&mut input);
    tag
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

/// Expands a labeled root secret and permutes directions for a server initiator.
pub(crate) fn expand_for_role(root: &[u8; 32], initiator: SessionRole) -> SessionKeys {
    let derive = |label: &[u8]| -> [u8; KEY_LEN] {
        let mut sponge = Shake256::new();
        sponge.absorb(DOMAIN);
        sponge.absorb(label);
        sponge.absorb(root);
        let mut out = [0_u8; KEY_LEN];
        sponge.squeeze(&mut out);
        out
    };
    let mut keys = SessionKeys {
        client_to_server: derive(b"client-to-server"),
        server_to_client: derive(b"server-to-client"),
    };
    if initiator == SessionRole::Server {
        core::mem::swap(&mut keys.client_to_server, &mut keys.server_to_client);
    }
    keys
}

/// Samples a fresh client hello and keeps the matching secrets.
///
/// # Errors
/// Returns [`WireError::BufferTooSmall`] when entropy cannot fill a seed.
pub fn start(entropy: &mut dyn EntropySource) -> Result<(ClientHello, ClientState), WireError> {
    start_with_role(entropy, SessionRole::Client)
}

/// Samples a hello whose initiator role is bound into every later transcript.
///
/// # Errors
/// Returns [`WireError::BufferTooSmall`] when entropy cannot fill a seed.
pub fn start_with_role(
    entropy: &mut dyn EntropySource,
    role: SessionRole,
) -> Result<(ClientHello, ClientState), WireError> {
    let mut scalar = [0_u8; 32];
    if let Err(error) = entropy.fill_bytes(&mut scalar) {
        wipe_bytes(&mut scalar);
        #[cfg(test)]
        START_WIPE_CALLS.fetch_add(1, Ordering::SeqCst);
        return Err(map_error(error, 32));
    }
    let mut seed = [0_u8; 32];
    if let Err(error) = entropy.fill_bytes(&mut seed) {
        wipe_bytes(&mut scalar);
        wipe_bytes(&mut seed);
        #[cfg(test)]
        START_WIPE_CALLS.fetch_add(1, Ordering::SeqCst);
        return Err(map_error(error, 32));
    }
    let classical = X25519SecretKey::from_bytes(scalar);
    let pair = MlKem768XWing::generate_from_seed(&seed);
    let hello = ClientHello {
        version: PROTOCOL_VERSION,
        classical: *classical.public_key().as_bytes(),
        post_quantum: *pair.encapsulation.as_slice(),
    };
    wipe_bytes(&mut scalar);
    wipe_bytes(&mut seed);
    Ok((hello, ClientState { classical, post_quantum: pair.decapsulation, initiator: role }))
}

/// Responds to a hello under an explicit policy after validating its controls.
fn respond_inner(
    hello: &ClientHello,
    entropy: &mut dyn EntropySource,
    initiator: SessionRole,
    policy: HandshakePolicy<'_>,
) -> Result<(ServerHello, SessionKeys), WireError> {
    policy.verify_cookie(&hello.classical)?;
    check_version(hello.version)?;
    let peer = X25519PublicKey::from_bytes(hello.classical);
    let encapsulation = match EncapsulationKey::from_slice(&hello.post_quantum) {
        Ok(value) => value,
        Err(error) => return Err(map_error(error, 32)),
    };
    let mut scalar = [0_u8; 32];
    if let Err(error) = entropy.fill_bytes(&mut scalar) {
        wipe_bytes(&mut scalar);
        return Err(map_error(error, 32));
    }
    let classical_secret = X25519SecretKey::from_bytes(scalar);
    let mut classical = match classical_secret.agree(&peer) {
        Ok(value) => value,
        Err(error) => {
            wipe_bytes(&mut scalar);
            return Err(map_error(error, 32));
        }
    };
    let (ciphertext, post_quantum) = match MlKem768XWing::encapsulate_secret(&encapsulation, entropy) {
        Ok(value) => value,
        Err(error) => {
            wipe_bytes(&mut scalar);
            wipe_bytes(&mut classical);
            return Err(map_error(error, 32));
        }
    };
    let mut reply = ServerHello {
        classical: *classical_secret.public_key().as_bytes(),
        post_quantum: *ciphertext.as_slice(),
        confirmation: [0_u8; 32],
    };
    let mut pq_bytes = [0_u8; KEY_LEN];
    post_quantum.with_exposed(|bytes| pq_bytes.copy_from_slice(bytes));
    let transcript = transcript_hash_roles(hello, &reply, initiator, other_role(initiator));
    let state = crate::handshake_state::transition(
        crate::handshake_state::HandshakeState::Initial,
        crate::handshake_state::HandshakeEvent::HelloSent,
    )?;
    let _state = crate::handshake_state::transition(
        state,
        crate::handshake_state::HandshakeEvent::ReplyReceived,
    )
    .map_err(|_error| WireError::InvalidSessionState)?;
    reply.confirmation = confirmation_tag(&transcript, &pq_bytes, &classical);
    let mut root = match policy.psk {
        Some(value) => psk_bound_root(value, &pq_bytes, &classical, &transcript)
            .ok_or(WireError::HmacMismatch)?,
        None => combine(&pq_bytes, &classical, &transcript),
    };
    let keys = expand_for_role(&root, initiator);
    wipe_bytes(&mut root);
    wipe_bytes(&mut scalar);
    wipe_bytes(&mut classical);
    wipe_bytes(&mut pq_bytes);
    Ok((reply, keys))
}

/// Completes the client side under an explicit policy and close rule.
fn finish_inner(
    state: &ClientState,
    hello: &ClientHello,
    reply: &ServerHello,
    policy: HandshakePolicy<'_>,
) -> Result<PolicyFinish, WireError> {
    check_version(hello.version)?;
    let initiator = state.initiator;
    let peer = X25519PublicKey::from_bytes(reply.classical);
    let mut classical = match state.classical.agree(&peer) {
        Ok(value) => value,
        Err(error) => return Err(map_error(error, 32)),
    };
    let ciphertext = match Ciphertext::from_slice(&reply.post_quantum) {
        Ok(value) => value,
        Err(error) => {
            wipe_bytes(&mut classical);
            return Err(map_error(error, 32));
        }
    };
    let post_quantum = match MlKem768XWing::decapsulate_ciphertext(&state.post_quantum, &ciphertext) {
        Ok(value) => value,
        Err(error) => {
            wipe_bytes(&mut classical);
            return Err(map_error(error, 32));
        }
    };
    let mut pq_bytes = [0_u8; KEY_LEN];
    post_quantum.with_exposed(|bytes| pq_bytes.copy_from_slice(bytes));
    let transcript = transcript_hash_roles(hello, reply, initiator, other_role(initiator));
    let expected = confirmation_tag(&transcript, &pq_bytes, &classical);
    if !crypto_ct_eq(&expected, &reply.confirmation) {
        wipe_bytes(&mut classical);
        wipe_bytes(&mut pq_bytes);
        return Err(WireError::ConfirmationMismatch);
    }
    let mut root = match policy.psk {
        Some(value) => psk_bound_root(value, &pq_bytes, &classical, &transcript)
            .ok_or(WireError::HmacMismatch)?,
        None => combine(&pq_bytes, &classical, &transcript),
    };
    let keys = expand_for_role(&root, initiator);
    let close_state = if policy.confirm {
        crate::handshake_state::transition(
            crate::handshake_state::HandshakeState::AwaitingConfirm,
            crate::handshake_state::HandshakeEvent::Confirmed,
        )?
    } else {
        crate::handshake_state::HandshakeState::AwaitingConfirm
    };
    let confirmation = policy.confirm.then(|| client_confirm_message(&keys, &transcript));
    wipe_bytes(&mut root);
    wipe_bytes(&mut classical);
    wipe_bytes(&mut pq_bytes);
    Ok(PolicyFinish { keys, confirmation, state: close_state })
}

/// Responds to a hello using the supplied policy.
///
/// # Errors
/// Returns [`WireError`] on cookie, version, entropy, or KEM failure.
pub fn respond_with_policy(
    hello: &ClientHello,
    entropy: &mut dyn EntropySource,
    policy: HandshakePolicy<'_>,
) -> Result<(ServerHello, SessionKeys), WireError> {
    respond_inner(hello, entropy, SessionRole::Client, policy)
}

/// Responds to a hello whose initiator role is the complement of `role`.
///
/// # Errors
/// Returns [`WireError`] on role, cookie, version, entropy, or KEM failure.
pub fn respond_with_role(
    hello: &ClientHello,
    entropy: &mut dyn EntropySource,
    role: SessionRole,
    policy: HandshakePolicy<'_>,
) -> Result<(ServerHello, SessionKeys), WireError> {
    respond_inner(hello, entropy, other_role(role), policy)
}

/// Responds to a hello without a pre-shared key.
///
/// # Errors
/// Returns [`WireError`] on malformed keys or entropy failure.
pub fn respond(
    hello: &ClientHello,
    entropy: &mut dyn EntropySource,
) -> Result<(ServerHello, SessionKeys), WireError> {
    respond_with_policy(hello, entropy, HandshakePolicy::new())
}

/// Responds to a hello with a pre-shared key bound into the root secret.
///
/// # Errors
/// Returns [`WireError`] on malformed keys, entropy or HKDF failure.
pub fn respond_with_psk(
    hello: &ClientHello,
    entropy: &mut dyn EntropySource,
    psk: &[u8],
) -> Result<(ServerHello, SessionKeys), WireError> {
    respond_with_policy(hello, entropy, HandshakePolicy::new().with_psk(psk))
}

/// Responds only to a hello carrying a valid address cookie.
///
/// # Errors
/// Returns [`WireError::HmacMismatch`] before any KEM work when the cookie is
/// invalid, or [`WireError`] on later handshake failure.
pub fn respond_with_cookie(
    hello: &ClientHello,
    entropy: &mut dyn EntropySource,
    secret: &[u8],
    window: u64,
    cookie: &[u8; 32],
) -> Result<(ServerHello, SessionKeys), WireError> {
    respond_with_policy(hello, entropy, HandshakePolicy::new().with_cookie(secret, window, cookie))
}

/// Completes the client side using the supplied policy.
///
/// # Errors
/// Returns [`WireError`] on malformed reply fields or a failed confirmation.
pub fn finish_with_policy(
    state: &ClientState,
    hello: &ClientHello,
    reply: &ServerHello,
    policy: HandshakePolicy<'_>,
) -> Result<PolicyFinish, WireError> {
    finish_inner(state, hello, reply, policy)
}

/// Completes the client side with an explicit initiator role and policy.
///
/// # Errors
/// Returns [`WireError::InvalidSessionState`] if the role differs from the
/// role recorded when the hello was started, or a normal handshake error.
pub fn finish_with_role(
    state: &ClientState,
    hello: &ClientHello,
    reply: &ServerHello,
    role: SessionRole,
    policy: HandshakePolicy<'_>,
) -> Result<PolicyFinish, WireError> {
    if role != state.initiator {
        return Err(WireError::InvalidSessionState);
    }
    finish_inner(state, hello, reply, policy)
}

/// Completes the client side without a pre-shared key.
///
/// # Errors
/// Returns [`WireError`] on malformed reply fields or a failed confirmation.
pub fn finish(
    state: &ClientState,
    hello: &ClientHello,
    reply: &ServerHello,
) -> Result<SessionKeys, WireError> {
    finish_with_policy(state, hello, reply, HandshakePolicy::new()).map(|outcome| outcome.keys)
}

/// Completes the client side with a pre-shared key bound into the root secret.
///
/// # Errors
/// Returns [`WireError`] on malformed reply fields or a failed confirmation.
pub fn finish_with_psk(
    state: &ClientState,
    hello: &ClientHello,
    reply: &ServerHello,
    psk: &[u8],
) -> Result<SessionKeys, WireError> {
    finish_with_policy(state, hello, reply, HandshakePolicy::new().with_psk(psk))
        .map(|outcome| outcome.keys)
}

/// Completes the three-message handshake and emits the client confirmation.
///
/// # Errors
/// Returns [`WireError`] on malformed reply fields or a failed confirmation.
pub fn finish_with_confirm(
    state: &ClientState,
    hello: &ClientHello,
    reply: &ServerHello,
) -> Result<(SessionKeys, ClientConfirm), WireError> {
    let outcome = finish_with_policy(state, hello, reply, HandshakePolicy::new().with_confirm())?;
    let confirmation = outcome.confirmation.ok_or(WireError::InvalidSessionState)?;
    Ok((outcome.keys, confirmation))
}

/// Verifies the client confirmation that closes the three-message handshake.
///
/// # Errors
/// Returns [`WireError::ConfirmationMismatch`] when the tag is wrong.
pub fn respond_confirm(
    keys: &SessionKeys,
    transcript: &[u8; 32],
    confirmation: &ClientConfirm,
) -> Result<(), WireError> {
    if verify_client_confirm_message(keys, transcript, confirmation) {
        Ok(())
    } else {
        Err(WireError::ConfirmationMismatch)
    }
}

/// Maps an entropy failure into the wire error surface.
pub(crate) fn map_error(error: PqError, required: usize) -> WireError {
    match error {
        PqError::RandomnessExhausted => WireError::BufferTooSmall { required, available: 0 },
        PqError::InvalidLength => WireError::Truncated,
        _ => WireError::HmacMismatch,
    }
}

#[cfg(test)]
#[path = "hybrid_tests.rs"]
mod hybrid_tests;
