//! Opt-in post-quantum session state over the hybrid handshake.
//!
//! Keys come from [`super::hybrid::SessionKeys`], encryption from
//! `orion-crypto`, and anti-replay from [`crate::ReplayWindow64`].

use alloc::vec::Vec;
use core::fmt;

use orion_contracts::MonotonicClockPort;
use orion_crypto::{AeadCipher, CryptoError, SecretBytes, ct_eq as crypto_ct_eq};
use orion_pq::shake::{Shake256, sha3_256};
use orion_pq::wipe_bytes;

use crate::hybrid::{SESSION_ID_LEN, SessionKeys};
use crate::backoff::next_delay_ms;
use crate::key_schedule::rekey;
use crate::{ReplayWindow64, WireError};

pub use crate::backoff::RetransmitPolicy;

/// Domain separator for session nonces and additional authenticated data.
pub const SESSION_DOMAIN: &[u8] = b"orion/session/v1/";
/// Bytes reserved for the epoch, sequence and session identifier header.
pub const SESSION_HEADER_LEN: usize = 32;

/// Which side of the handshake owns a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionRole {
    /// Sends on `client_to_server` and receives on `server_to_client`.
    Client,
    /// Sends on `server_to_client` and receives on `client_to_server`.
    Server,
}

/// Lifecycle state of a post-quantum session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionState {
    /// Handshake in progress; traffic is not accepted yet.
    Handshaking,
    /// Traffic accepted until the deadline.
    Active,
    /// Deadline elapsed; a fresh handshake is required.
    Expired,
}

/// Traffic policy fixed when a session is constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqSessionConfig {
    /// Hard rejection deadline in monotonic milliseconds.
    pub reject_after_ms: Option<u64>,
}

impl PqSessionConfig {
    /// Creates a config without a hard rejection deadline.
    #[must_use]
    pub const fn new() -> Self {
        Self { reject_after_ms: None }
    }
    /// Sets the hard rejection deadline.
    #[must_use]
    pub const fn with_reject_after(mut self, at_ms: u64) -> Self {
        self.reject_after_ms = Some(at_ms);
        self
    }
}
impl Default for PqSessionConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// A directional, replay-protected AEAD session bound to hybrid keys.
pub struct PqSession {
    keys: SessionKeys,
    role: SessionRole,
    tx: AeadCipher,
    rx: AeadCipher,
    tx_seq: u64,
    rx_window: ReplayWindow64,
    session_id: [u8; SESSION_ID_LEN],
    epoch: u64,
    expires_at_ms: u64,
    reject_after_ms: Option<u64>,
    state: SessionState,
}

impl fmt::Debug for PqSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PqSession")
            .field("epoch", &self.epoch)
            .field("state", &self.state)
            .field("tx_seq", &self.tx_seq)
            .finish_non_exhaustive()
    }
}

fn role_byte(role: SessionRole) -> u8 {
    match role { SessionRole::Client => 1, SessionRole::Server => 2 }
}

fn nonce(epoch: u64, sequence: u64, role: SessionRole) -> [u8; 24] {
    let mut sponge = Shake256::new();
    sponge.absorb(SESSION_DOMAIN);
    sponge.absorb(b"nonce/");
    sponge.absorb(&epoch.to_be_bytes());
    sponge.absorb(&sequence.to_be_bytes());
    sponge.absorb(&[role_byte(role)]);
    let mut out = [0_u8; 24];
    sponge.squeeze(&mut out);
    out
}

fn aad(epoch: u64, sequence: u64, role: SessionRole, session_id: &[u8; SESSION_ID_LEN]) -> [u8; 50] {
    let mut out = [0_u8; 50];
    out[..17].copy_from_slice(SESSION_DOMAIN);
    out[17] = role_byte(role);
    out[18..26].copy_from_slice(&epoch.to_be_bytes());
    out[26..34].copy_from_slice(&sequence.to_be_bytes());
    out[34..].copy_from_slice(session_id);
    out
}

fn map_crypto(error: CryptoError) -> WireError {
    match error {
        CryptoError::DowngradeRejected { .. } => WireError::AntiRollbackRejected,
        CryptoError::UnsupportedVersion(_) => WireError::UnsupportedVersion(0),
        CryptoError::InvalidCiphertext | CryptoError::InvalidKeyLength
        | CryptoError::InvalidNonceLength | CryptoError::InvalidLength => WireError::Truncated,
        _ => WireError::HmacMismatch,
    }
}

impl PqSession {
    /// Creates an active session from a completed handshake with default policy.
    #[must_use]
    pub fn from_handshake(
        keys: &SessionKeys,
        role: SessionRole,
        clock: &dyn MonotonicClockPort,
        lifetime_ms: u64,
        session_id: [u8; SESSION_ID_LEN],
    ) -> Self {
        Self::from_handshake_with_config(keys, role, clock, lifetime_ms, session_id, PqSessionConfig::new())
    }

    /// Creates an active session with the rejection deadline fixed up front.
    #[must_use]
    pub fn from_handshake_with_config(
        keys: &SessionKeys,
        role: SessionRole,
        clock: &dyn MonotonicClockPort,
        lifetime_ms: u64,
        session_id: [u8; SESSION_ID_LEN],
        config: PqSessionConfig,
    ) -> Self {
        let (tx_key, rx_key) = match role {
            SessionRole::Client => (keys.client_to_server, keys.server_to_client),
            SessionRole::Server => (keys.server_to_client, keys.client_to_server),
        };
        let tx = AeadCipher::new(1, SecretBytes::new(tx_key));
        let rx = AeadCipher::new(1, SecretBytes::new(rx_key));
        Self {
            keys: SessionKeys::from_parts(keys.client_to_server, keys.server_to_client),
            role,
            tx,
            rx,
            tx_seq: 0,
            rx_window: ReplayWindow64::new(),
            session_id,
            epoch: 0,
            expires_at_ms: clock.now_ms().saturating_add(lifetime_ms),
            reject_after_ms: config.reject_after_ms,
            state: SessionState::Active,
        }
    }

    /// Sets the hard deadline after which the traffic key is rejected.
    pub fn set_reject_after(&mut self, at_ms: u64) {
        self.reject_after_ms = Some(at_ms);
    }

    /// Returns the lifecycle state.
    #[must_use]
    pub const fn state(&self) -> SessionState {
        self.state
    }
    /// Returns a deterministic retransmission delay for an attempt.
    #[must_use]
    pub fn retry_delay_ms(&self, attempt: u32) -> u64 { next_delay_ms(attempt, self.backoff_seed()) }

    /// Returns the deterministic backoff seed derived from this session.
    #[must_use]
    pub fn backoff_seed(&self) -> u64 {
        let digest = sha3_256(&self.session_id); let mut seed = [0_u8; 8]; seed.copy_from_slice(&digest[..8]); u64::from_be_bytes(seed)
    }

    /// Returns the current epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }
    /// Refreshes traffic keys, resets replay state and renews the deadline.
    ///
    /// # Errors
    /// Returns [`WireError::InvalidSessionState`] if the session is not active.
    pub fn rotate(&mut self, clock: &dyn MonotonicClockPort, lifetime_ms: u64) -> Result<(), WireError> {
        if self.state != SessionState::Active {
            return Err(WireError::InvalidSessionState);
        }
        self.epoch = self.epoch.wrapping_add(1);
        self.keys = rekey(&self.keys, self.epoch);
        let (tx_key, rx_key) = match self.role {
            SessionRole::Client => (self.keys.client_to_server, self.keys.server_to_client),
            SessionRole::Server => (self.keys.server_to_client, self.keys.client_to_server),
        };
        let key_id = u32::try_from(self.epoch).unwrap_or(0);
        self.tx = AeadCipher::new(key_id, SecretBytes::new(tx_key));
        self.rx = AeadCipher::new(key_id, SecretBytes::new(rx_key));
        self.tx_seq = 0;
        self.rx_window.reset_for_rekey();
        self.expires_at_ms = clock.now_ms().saturating_add(lifetime_ms);
        Ok(())
    }

    /// Seals `plaintext` for the peer, binding epoch, direction and sequence.
    ///
    /// # Errors
    /// Returns [`WireError::SessionExpired`], [`WireError::RotationRequired`] or [`WireError::InvalidSessionState`].
    pub fn send(&mut self, plaintext: &[u8], clock: &dyn MonotonicClockPort) -> Result<Vec<u8>, WireError> {
        self.ensure_active(clock)?;
        if self.tx_seq == u64::MAX {
            return Err(WireError::RotationRequired);
        }
        self.tx_seq = self.tx_seq.saturating_add(1);
        let role = self.role;
        let context = aad(self.epoch, self.tx_seq, role, &self.session_id);
        let sealed = self.tx.seal_v1(&nonce(self.epoch, self.tx_seq, role), &context, plaintext)
            .map_err(map_crypto)?;
        let mut frame = Vec::with_capacity(SESSION_HEADER_LEN + sealed.len());
        frame.extend_from_slice(&self.epoch.to_be_bytes());
        frame.extend_from_slice(&self.tx_seq.to_be_bytes());
        frame.extend_from_slice(&self.session_id);
        frame.extend_from_slice(&sealed);
        Ok(frame)
    }

    /// Authenticates, decrypts and replay-checks a peer frame.
    ///
    /// # Errors
    /// Returns [`WireError::Truncated`], [`WireError::InvalidSessionState`], [`WireError::ReplayDetected`] or [`WireError::HmacMismatch`].
    pub fn receive(&mut self, frame: &[u8], clock: &dyn MonotonicClockPort) -> Result<Vec<u8>, WireError> {
        self.ensure_active(clock)?;
        if frame.len() <= SESSION_HEADER_LEN {
            return Err(WireError::Truncated);
        }
        let frame_epoch = u64::from_be_bytes(frame[..8].try_into().unwrap_or([0; 8]));
        let sequence = u64::from_be_bytes(frame[8..16].try_into().unwrap_or([0; 8]));
        if frame_epoch != self.epoch {
            return Err(WireError::InvalidSessionState);
        }
        if sequence == 0 {
            return Err(WireError::ReplayDetected);
        }
        let mut peer_id = [0_u8; SESSION_ID_LEN];
        peer_id.copy_from_slice(&frame[16..SESSION_HEADER_LEN]);
        if !crypto_ct_eq(&peer_id, &self.session_id) {
            wipe_bytes(&mut peer_id);
            return Err(WireError::Truncated);
        }
        let peer = match self.role {
            SessionRole::Client => SessionRole::Server,
            SessionRole::Server => SessionRole::Client,
        };
        let context = aad(frame_epoch, sequence, peer, &self.session_id);
        let plaintext = self.rx.open(&context, &frame[SESSION_HEADER_LEN..]).map_err(map_crypto)?;
        self.rx_window.check_and_record(sequence)?;
        Ok(plaintext)
    }

    fn ensure_active(&mut self, clock: &dyn MonotonicClockPort) -> Result<(), WireError> {
        if self.state != SessionState::Active {
            return Err(WireError::InvalidSessionState);
        }
        let now = clock.now_ms();
        if self.reject_after_ms.is_some_and(|deadline| now >= deadline) {
            self.state = SessionState::Expired;
            return Err(WireError::RejectedAfterTime);
        }
        if now >= self.expires_at_ms {
            self.state = SessionState::Expired;
            return Err(WireError::SessionExpired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;
    use super::super::hybrid as h;
    use orion_pq::fake::CounterEntropy;

    struct Clock(u64);

    impl MonotonicClockPort for Clock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }

    fn pair(lifetime_ms: u64) -> (PqSession, PqSession) {
        let mut entropy = CounterEntropy::new(97);
        let (hello, state) = super::super::hybrid::start(&mut entropy).expect("hello");
        let mut server_entropy = CounterEntropy::new(98);
        let (reply, keys) = super::super::hybrid::respond(&hello, &mut server_entropy).expect("reply");
        let client_keys = super::super::hybrid::finish(&state, &hello, &reply).expect("finish");
        assert!(client_keys.ct_eq(&keys), "matching keys");
        let transcript = super::super::hybrid::transcript_hash(&hello, &reply);
        let session_id = super::super::hybrid::session_id(&transcript);
        let clock = Clock(0);
        (
            PqSession::from_handshake(&keys, SessionRole::Server, &clock, lifetime_ms, session_id),
            PqSession::from_handshake(&client_keys, SessionRole::Client, &clock, lifetime_ms, session_id),
        )
    }
    #[test]
    fn end_to_end_traffic_replay_and_reorder() {
        let (mut server, mut client) = pair(10_000);
        let clock = Clock(10);
        let first = client.send(b"first", &clock).expect("first frame");
        let second = client.send(b"second", &clock).expect("second frame");
        assert_eq!(server.receive(&second, &clock).expect("reordered"), b"second");
        assert_eq!(server.receive(&first, &clock).expect("in order"), b"first");
        assert_eq!(
            server.receive(&first, &clock),
            Err(WireError::ReplayDetected),
            "duplicate replay"
        );
        let reply = server.send(b"ack", &clock).expect("ack frame");
        assert_eq!(client.receive(&reply, &clock).expect("ack"), b"ack");
    }
    #[test]
    fn tampered_and_wrong_epoch_frames_are_rejected() {
        let (mut server, mut client) = pair(10_000);
        let clock = Clock(10);
        let mut frame = client.send(b"secret", &clock).expect("frame");
        let last = frame.len() - 1;
        frame[last] ^= 1;
        assert_eq!(server.receive(&frame, &clock), Err(WireError::HmacMismatch), "tag mismatch");
        let frame = client.send(b"secret", &clock).expect("frame");
        let mut wrong = frame;
        wrong[7] ^= 1;
        assert_eq!(
            server.receive(&wrong, &clock),
            Err(WireError::InvalidSessionState),
            "epoch bind"
        );
    }
    #[test]
    fn session_identifier_is_bound_and_checked() {
        let (mut server, mut client) = pair(10_000);
        let clock = Clock(10);
        let frame = client.send(b"bound", &clock).expect("frame");
        let mut wrong = frame.clone();
        wrong[16] ^= 1;
        assert_eq!(
            server.receive(&wrong, &clock),
            Err(WireError::Truncated),
            "foreign session id"
        );
        assert_eq!(server.receive(&frame, &clock).expect("valid id"), b"bound");

        let first = super::super::hybrid::session_id(&[1_u8; 32]);
        let second = super::super::hybrid::session_id(&[2_u8; 32]);
        assert!(!crypto_ct_eq(&first, &second), "session id tracks transcript");
    }
    #[test]
    fn wrong_epoch_and_zero_sequence_report_distinct_errors() {
        let (mut server, mut client) = pair(10_000);
        let clock = Clock(10);
        let frame = client.send(b"first", &clock).expect("frame");

        let mut zero_sequence = frame;
        zero_sequence[8..16].fill(0);
        assert_eq!(
            server.receive(&zero_sequence, &clock),
            Err(WireError::ReplayDetected),
            "zero sequence"
        );

        client.rotate(&clock, 10_000).expect("rotate sender");
        let advanced = client.send(b"next", &clock).expect("advanced frame");
        assert_eq!(
            server.receive(&advanced, &clock),
            Err(WireError::InvalidSessionState),
            "stale epoch"
        );
    }
    #[test]
    fn retry_delay_is_bound_to_the_session() {
        let (_, client) = pair(10_000);
        let first = client.retry_delay_ms(0);
        let later = client.retry_delay_ms(4);
        assert!(later >= first, "backoff grows");
        let (_other, mut other) = pair(10_000);
        let baseline: Vec<u64> = (0..8).map(|attempt| client.retry_delay_ms(attempt)).collect();
        other.session_id[0] ^= 1;
        let changed: Vec<u64> = (0..8).map(|attempt| other.retry_delay_ms(attempt)).collect();
        assert_ne!(baseline, changed, "session-bound jitter");
    }
    #[test]
    fn reject_after_deadline_invalidates_the_key() {
        let (_, mut client) = pair(10_000);
        let clock = Clock(10);
        client.set_reject_after(20);
        assert!(client.send(b"before", &clock).is_ok(), "before rejection");
        let late = Clock(20);
        assert_eq!(
            client.send(b"late", &late),
            Err(WireError::RejectedAfterTime),
            "hard deadline"
        );
        assert_eq!(client.state(), SessionState::Expired, "session closed");
    }
    #[test]
    fn sequence_exhaustion_requires_rotation() {
        let (_, mut client) = pair(10_000);
        let clock = Clock(10);
        client.tx_seq = u64::MAX - 1;
        let last = client.send(b"last", &clock).expect("last sequence");
        assert_eq!(client.tx_seq, u64::MAX, "counter reached maximum");
        assert_eq!(
            client.send(b"more", &clock),
            Err(WireError::RotationRequired),
            "no wrap without rotation"
        );
        client.rotate(&clock, 10_000).expect("rotate after exhaustion");
        assert_eq!(client.epoch(), 1, "rotation advanced epoch");
        assert_eq!(client.tx_seq, 0, "counter reset");
        assert!(client.send(b"fresh", &clock).is_ok(), "traffic resumes after rotation");
        assert!(last.len() > SESSION_HEADER_LEN, "framed payload");
    }
    #[test]
    fn lifetime_and_rotation_are_enforced() {
        let (mut server, mut client) = pair(50);
        let clock = Clock(10);
        let frame = client.send(b"early", &clock).expect("early frame");
        assert_eq!(server.receive(&frame, &clock).expect("early"), b"early");
        let boundary = Clock(50);
        assert_eq!(
            client.send(b"boundary", &boundary),
            Err(WireError::SessionExpired),
            "deadline at exact boundary"
        );
        let late = Clock(60);
        assert_eq!(
            client.send(b"late", &late),
            Err(WireError::InvalidSessionState),
            "expired session is closed"
        );
        assert_eq!(client.state(), SessionState::Expired);
        assert_eq!(client.rotate(&late, 50), Err(WireError::InvalidSessionState));

        let (mut server, mut client) = pair(10_000);
        let before = client.send(b"before", &clock).expect("before rotation");
        assert_eq!(server.receive(&before, &clock).expect("deliver before rotation"), b"before");
        client.rotate(&clock, 10_000).expect("rotate");
        assert_eq!(client.epoch(), 1, "epoch advanced");
        let frame = client.send(b"after", &clock).expect("after rotation");
        assert_eq!(
            server.receive(&frame, &clock),
            Err(WireError::InvalidSessionState),
            "old peer epoch"
        );
        server.rotate(&clock, 10_000).expect("peer rotate");
        assert_eq!(server.receive(&frame, &clock).expect("after"), b"after");
    }
    #[test]
    fn config_reject_after_is_fixed_at_construction() {
        let mut client = CounterEntropy::new(41);
        let (hello, _) = h::start(&mut client).expect("hello");
        let mut server = CounterEntropy::new(42);
        let (reply, keys) = h::respond(&hello, &mut server).expect("reply");
        let id = h::session_id(&h::transcript_hash(&hello, &reply));
        let config = PqSessionConfig::new().with_reject_after(20);
        let mut session = PqSession::from_handshake_with_config(
            &keys, SessionRole::Client, &Clock(0), 1_000, id, config,
        );
        assert!(session.send(b"early", &Clock(10)).is_ok(), "before deadline");
        assert_eq!(session.send(b"late", &Clock(20)), Err(WireError::RejectedAfterTime), "deadline");
    }
}
