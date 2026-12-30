//! Curated zero-cost opt-in post-quantum SDK surface (`pq` feature).

pub use orion_pq::kem::{MlKem1024, MlKem512};
pub use orion_pq::ml_kem::MlKem768;
pub use orion_pq::slh_dsa::{
    SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaShake128f, SlhDsaShake128s,
};
pub use orion_pq::xwing::MlKem768XWing;
pub use orion_pq::{
    Ed25519, MlDsa44, MlDsa44Ed25519, MlDsa65, MlDsa65Ed25519, MlDsa87, PqError, X25519PublicKey,
    X25519SecretKey, wipe_bytes,
};

/// Builds a traffic session only after the peer's handshake signature verifies.
///
/// # Errors
///
/// Returns [`orion_auth::AccessFailure`] when the signature or key is invalid;
/// no session is produced on failure.
#[cfg(feature = "auth")]
pub fn authenticated_session(
    peer_public_key: &[u8],
    transcript: &[u8; 32],
    signature: &[u8],
    keys: &orion_wire::SessionKeys,
    role: orion_wire::SessionRole,
    clock: &dyn orion_contracts::MonotonicClockPort,
    lifetime_ms: u64,
) -> Result<orion_wire::PqSession, orion_auth::AccessFailure> {
    orion_auth::verify_handshake(peer_public_key, transcript, signature)?;
    let session_id = orion_wire::session_id(transcript);
    Ok(orion_wire::PqSession::from_handshake(keys, role, clock, lifetime_ms, session_id))
}

/// Failure modes of the composed post-quantum conductor.
#[cfg(feature = "auth")]
#[derive(Debug)]
#[non_exhaustive]
pub enum ConductorError {
    /// The wire handshake failed before authentication.
    Handshake(orion_wire::WireError),
    /// The peer signature did not match the handshake transcript.
    Auth(orion_auth::AccessFailure),
}

#[cfg(feature = "auth")]
impl core::fmt::Display for ConductorError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Handshake(error) => write!(formatter, "wire handshake failed: {error}"),
            Self::Auth(error) => write!(formatter, "peer authentication failed: {error}"),
        }
    }
}

#[cfg(feature = "auth")]
impl std::error::Error for ConductorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Handshake(error) => Some(error),
            Self::Auth(error) => Some(error),
        }
    }
}

#[cfg(feature = "auth")]
impl From<orion_wire::WireError> for ConductorError {
    fn from(error: orion_wire::WireError) -> Self {
        Self::Handshake(error)
    }
}

#[cfg(feature = "auth")]
impl From<orion_auth::AccessFailure> for ConductorError {
    fn from(error: orion_auth::AccessFailure) -> Self {
        Self::Auth(error)
    }
}

/// Composes the wire handshake, transcript authentication and session setup.
#[cfg(feature = "auth")]
#[derive(Debug, Clone, Copy)]
pub struct PqConductor<'a> {
    policy: orion_wire::HandshakePolicy<'a>,
    config: orion_wire::PqSessionConfig,
}

#[cfg(feature = "auth")]
impl<'a> PqConductor<'a> {
    /// Creates a conductor from a handshake policy and session config.
    #[must_use]
    pub const fn new(
        policy: orion_wire::HandshakePolicy<'a>,
        config: orion_wire::PqSessionConfig,
    ) -> Self {
        Self { policy, config }
    }

    /// Returns the handshake policy used by this conductor.
    #[must_use]
    pub const fn policy(&self) -> &orion_wire::HandshakePolicy<'a> {
        &self.policy
    }

    /// Responds to a client hello after applying the policy checks.
    ///
    /// # Errors
    /// Returns [`ConductorError::Handshake`] on cookie, version or KEM failure.
    pub fn respond(
        &self,
        hello: &orion_wire::ClientHello,
        entropy: &mut dyn orion_pq::traits::EntropySource,
    ) -> Result<(orion_wire::ServerHello, orion_wire::SessionKeys), ConductorError> {
        Ok(orion_wire::respond_with_policy(hello, entropy, self.policy)?)
    }

    /// Finishes the handshake, authenticates the transcript and opens a session.
    ///
    /// # Errors
    /// Returns [`ConductorError::Handshake`] on handshake failure or
    /// [`ConductorError::Auth`] when the peer signature is invalid.
    #[expect(clippy::too_many_arguments, reason = "explicit handshake, auth and session inputs")]
    pub fn finish(
        &self,
        state: &orion_wire::ClientState,
        hello: &orion_wire::ClientHello,
        reply: &orion_wire::ServerHello,
        peer_public_key: &[u8],
        signature: &[u8],
        clock: &dyn orion_contracts::MonotonicClockPort,
        lifetime_ms: u64,
    ) -> Result<(orion_wire::PqSession, Option<orion_wire::ClientConfirm>), ConductorError> {
        let outcome = orion_wire::finish_with_policy(state, hello, reply, self.policy)?;
        let transcript = orion_wire::transcript_hash(hello, reply);
        orion_auth::verify_handshake(peer_public_key, &transcript, signature)?;
        let session = orion_wire::PqSession::from_handshake_with_config(
            &outcome.keys,
            orion_wire::SessionRole::Client,
            clock,
            lifetime_ms,
            orion_wire::session_id(&transcript),
            self.config,
        );
        Ok((session, outcome.confirmation))
    }
}

#[cfg(all(test, feature = "auth"))]
mod pq_auth_tests {
    use super::authenticated_session;
    use orion_contracts::MonotonicClockPort;
    use orion_pq::MlDsa65;
    use orion_pq::fake::CounterEntropy;
    use orion_pq::traits::PqSignature;
    use orion_wire::{SessionKeys, SessionRole, SessionState};

    struct Clock;

    impl MonotonicClockPort for Clock {
        fn now_ms(&self) -> u64 {
            10
        }
    }

    #[test]
    fn session_requires_a_valid_peer_signature() {
        let mut entropy = CounterEntropy::new(31);
        let mut secret = [0_u8; MlDsa65::SECRET_KEY_LEN];
        let mut public = [0_u8; MlDsa65::PUBLIC_KEY_LEN];
        MlDsa65::generate(&mut entropy, &mut secret, &mut public).expect("keygen");
        let transcript = [7_u8; 32];
        let mut signature = [0_u8; MlDsa65::SIGNATURE_LEN];
        orion_auth::sign_handshake(&secret, &transcript, &mut signature).expect("sign");

        let keys = SessionKeys {
            client_to_server: [1_u8; 32],
            server_to_client: [2_u8; 32],
        };
        let session = authenticated_session(
            &public,
            &transcript,
            &signature,
            &keys,
            SessionRole::Client,
            &Clock,
            1_000,
        )
        .expect("authenticated session");
        assert_eq!(session.state(), SessionState::Active, "verified peer gets a session");

        let mut forged = signature;
        forged[0] ^= 1;
        let attempt = authenticated_session(
            &public,
            &transcript,
            &forged,
            &keys,
            SessionRole::Client,
            &Clock,
            1_000,
        );
        assert!(attempt.is_err(), "spoofed peer is rejected");

        let wrong_identity = [3_u8; MlDsa65::PUBLIC_KEY_LEN];
        let attempt = authenticated_session(
            &wrong_identity,
            &transcript,
            &signature,
            &keys,
            SessionRole::Client,
            &Clock,
            1_000,
        );
        assert!(attempt.is_err(), "wrong identity is rejected");
    }
}
