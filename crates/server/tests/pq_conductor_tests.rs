//! Integration coverage for the composed post-quantum conductor.
//!
//! The KCI case presents a signature that is valid over a different handshake
//! transcript; it must never open a session for the presented transcript.

#![cfg(all(feature = "pq", feature = "auth"))]

use orion_contracts::MonotonicClockPort;
use orion_server::pq::{ConductorError, PqConductor};
use orion_pq::MlDsa65;
use orion_pq::fake::CounterEntropy;
use orion_pq::traits::PqSignature;
use orion_wire::{
    ClientHello, ClientState, HandshakePolicy, PqSessionConfig, ServerHello, SessionState,
};

struct Clock(u64);

impl MonotonicClockPort for Clock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

fn handshake(seed: u64) -> (ClientHello, ClientState, ServerHello, [u8; 32]) {
    let mut client = CounterEntropy::new(seed);
    let (hello, state) = orion_wire::start(&mut client).expect("client hello");
    let mut server = CounterEntropy::new(seed.wrapping_add(1));
    let (reply, _) = orion_wire::respond(&hello, &mut server).expect("server reply");
    let transcript = orion_wire::transcript_hash(&hello, &reply);
    (hello, state, reply, transcript)
}

fn identity(seed: u64) -> ([u8; MlDsa65::SECRET_KEY_LEN], [u8; MlDsa65::PUBLIC_KEY_LEN]) {
    let mut entropy = CounterEntropy::new(seed);
    let mut secret = [0_u8; MlDsa65::SECRET_KEY_LEN];
    let mut public = [0_u8; MlDsa65::PUBLIC_KEY_LEN];
    MlDsa65::generate(&mut entropy, &mut secret, &mut public).expect("keygen");
    (secret, public)
}

#[test]
fn valid_signature_over_a_foreign_transcript_is_rejected() {
    let (secret, public) = identity(11);
    let (hello_a, state_a, reply_a, transcript_a) = handshake(31);
    let (hello_b, state_b, reply_b, transcript_b) = handshake(32);
    assert_ne!(transcript_a, transcript_b, "distinct transcripts");
    let mut signature = [0_u8; MlDsa65::SIGNATURE_LEN];
    orion_auth::sign_handshake(&secret, &transcript_a, &mut signature).expect("sign");

    let conductor = PqConductor::new(HandshakePolicy::new(), PqSessionConfig::new());
    let (session, _) = conductor
        .finish(&state_a, &hello_a, &reply_a, &public, &signature, &Clock(0), 1_000)
        .expect("matching transcript authenticates");
    assert_eq!(session.state(), SessionState::Active, "authenticated session");

    let rejected = conductor.finish(
        &state_b,
        &hello_b,
        &reply_b,
        &public,
        &signature,
        &Clock(0),
        1_000,
    );
    assert!(
        matches!(rejected, Err(ConductorError::Auth(orion_auth::AccessFailure::SignatureMismatch))),
        "KCI signature over another transcript must fail"
    );
}

#[test]
fn conductor_applies_policy_and_session_config() {
    let (secret, public) = identity(12);
    let (hello, state, reply, transcript) = handshake(41);
    let mut signature = [0_u8; MlDsa65::SIGNATURE_LEN];
    orion_auth::sign_handshake(&secret, &transcript, &mut signature).expect("sign");

    let conductor = PqConductor::new(
        HandshakePolicy::new().with_confirm(),
        PqSessionConfig::new().with_reject_after(20),
    );
    let mut server_entropy = CounterEntropy::new(43);
    let (_, _keys) = conductor.respond(&hello, &mut server_entropy).expect("respond");
    let (mut session, confirmation) = conductor
        .finish(&state, &hello, &reply, &public, &signature, &Clock(0), 1_000)
        .expect("finish");
    assert!(confirmation.is_some(), "confirm policy emits the ack");
    assert!(session.send(b"early", &Clock(10)).is_ok(), "before config deadline");
    assert!(session.send(b"late", &Clock(20)).is_err(), "config deadline enforced");
}
