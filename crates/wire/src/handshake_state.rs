//! Handshake state machine, policy bag, and message-driven close rules.

use core::fmt;

use orion_pq::error::PqError;
use orion_pq::traits::EntropySource;

use crate::WireError;
use crate::confirm::ClientConfirm;
use crate::hybrid::{
    ClientHello, PROTOCOL_VERSION, SessionKeys, respond, respond_confirm,
};

/// Optional controls applied before and after key agreement.
///
/// The fields are passive configuration data: secrets are never printed by
/// [`Debug`] and are consumed only by the handshake functions.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HandshakePolicy<'a> {
    /// Pre-shared key folded into the root secret.
    pub psk: Option<&'a [u8]>,
    /// Address-cookie secret, time window, and expected tag.
    pub cookie: Option<(&'a [u8], u64, &'a [u8; 32])>,
    /// Whether the client emits a confirmation to close the handshake.
    pub confirm: bool,
}

impl fmt::Debug for HandshakePolicy<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HandshakePolicy")
            .field("psk", &self.psk.map(|_| "[REDACTED]"))
            .field("cookie", &self.cookie.map(|_| "[REDACTED]"))
            .field("confirm", &self.confirm)
            .finish()
    }
}

impl<'a> HandshakePolicy<'a> {
    /// Creates a policy with no PSK, cookie, or confirmation.
    #[must_use]
    pub const fn new() -> Self {
        Self { psk: None, cookie: None, confirm: false }
    }

    /// Adds a pre-shared key.
    #[must_use]
    pub const fn with_psk(mut self, psk: &'a [u8]) -> Self {
        self.psk = Some(psk);
        self
    }

    /// Adds an address-cookie check.
    #[must_use]
    pub const fn with_cookie(
        mut self,
        secret: &'a [u8],
        window: u64,
        cookie: &'a [u8; 32],
    ) -> Self {
        self.cookie = Some((secret, window, cookie));
        self
    }

    /// Enables the third handshake message.
    #[must_use]
    pub const fn with_confirm(mut self) -> Self {
        self.confirm = true;
        self
    }

    pub(crate) fn verify_cookie(&self, peer: &[u8]) -> Result<(), WireError> {
        if let Some((secret, window, cookie)) = self.cookie {
            if !crate::cookie::verify_cookie(secret, peer, window, cookie) {
                return Err(WireError::HmacMismatch);
            }
        }
        Ok(())
    }
}

impl Default for HandshakePolicy<'_> {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn check_version(version: u8) -> Result<(), WireError> {
    if version == 0 {
        return Err(WireError::AntiRollbackRejected);
    }
    if version < PROTOCOL_VERSION {
        return Err(WireError::UnsupportedVersion(version));
    }
    Ok(())
}

/// Events accepted by the handshake state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandshakeEvent {
    /// The client emitted its hello.
    HelloSent,
    /// The server reply, including its confirmation tag, was received.
    ReplyReceived,
    /// The client confirmation was received and verified.
    Confirmed,
    /// The session expired or the peer failed authentication.
    Failed,
}

/// Lifecycle state of a handshake attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandshakeState {
    /// No message has been emitted yet.
    Initial,
    /// The client hello was emitted and a reply is expected.
    AwaitingReply,
    /// The server reply was accepted and a confirmation is expected.
    AwaitingConfirm,
    /// The handshake completed and the session is usable.
    Active,
    /// The attempt was abandoned.
    Failed,
}

/// Observable result of a policy-driven client finish.
#[derive(Debug)]
#[non_exhaustive]
pub struct PolicyFinish {
    /// Directional keys agreed by both peers.
    pub keys: SessionKeys,
    /// Client confirmation emitted only when the policy enables it.
    pub confirmation: Option<ClientConfirm>,
    /// Handshake state after the close rule was applied.
    pub state: HandshakeState,
}

/// Applies an event to a state, rejecting invalid transitions.
///
/// # Errors
///
/// Returns [`WireError::InvalidSessionState`] for an event that is not legal
/// in the current state.
pub fn transition(state: HandshakeState, event: HandshakeEvent) -> Result<HandshakeState, WireError> {
    let next = match (state, event) {
        (HandshakeState::Initial, HandshakeEvent::HelloSent) => HandshakeState::AwaitingReply,
        (HandshakeState::AwaitingReply, HandshakeEvent::ReplyReceived) => HandshakeState::AwaitingConfirm,
        (HandshakeState::AwaitingConfirm, HandshakeEvent::Confirmed) => HandshakeState::Active,
        (_, HandshakeEvent::Failed) => HandshakeState::Failed,
        _ => return Err(WireError::InvalidSessionState),
    };
    Ok(next)
}

/// Closes the three-message handshake only from the awaiting-confirmation state.
///
/// # Errors
///
/// Returns [`WireError::InvalidSessionState`] in any other state or
/// [`WireError::ConfirmationMismatch`] for a bad tag.
pub fn confirm_close(
    state: HandshakeState,
    keys: &SessionKeys,
    transcript: &[u8; 32],
    confirmation: &ClientConfirm,
) -> Result<HandshakeState, WireError> {
    if state != HandshakeState::AwaitingConfirm {
        return Err(WireError::InvalidSessionState);
    }
    respond_confirm(keys, transcript, confirmation)?;
    transition(state, HandshakeEvent::Confirmed)
}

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
    let mut hello = ClientHello {
        version: PROTOCOL_VERSION,
        classical: [0_u8; 32],
        post_quantum: [0_u8; 1216],
    };
    hello.classical.copy_from_slice(&input[..32]);
    hello.post_quantum.copy_from_slice(&input[32..32 + 1216]);
    let _ = respond(&hello, &mut ZeroEntropy);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confirm::client_confirm_message;

    #[test]
    fn valid_transitions_reach_active() {
        let mut state = HandshakeState::Initial;
        state = transition(state, HandshakeEvent::HelloSent).expect("hello");
        state = transition(state, HandshakeEvent::ReplyReceived).expect("reply");
        state = transition(state, HandshakeEvent::Confirmed).expect("confirm");
        assert_eq!(state, HandshakeState::Active, "completed");
    }

    #[test]
    fn invalid_transitions_are_rejected() {
        assert_eq!(
            transition(HandshakeState::Initial, HandshakeEvent::Confirmed),
            Err(WireError::InvalidSessionState)
        );
        assert_eq!(
            transition(HandshakeState::Active, HandshakeEvent::HelloSent),
            Err(WireError::InvalidSessionState)
        );
        assert_eq!(
            transition(HandshakeState::Active, HandshakeEvent::Failed).expect("failure"),
            HandshakeState::Failed
        );
    }

    #[test]
    fn close_requires_awaiting_confirmation_state() {
        let keys = SessionKeys {
            client_to_server: [1_u8; 32],
            server_to_client: [2_u8; 32],
        };
        let transcript = [3_u8; 32];
        let confirmation = client_confirm_message(&keys, &transcript);
        assert_eq!(
            confirm_close(HandshakeState::Initial, &keys, &transcript, &confirmation),
            Err(WireError::InvalidSessionState),
            "initial state cannot close"
        );
        assert_eq!(
            confirm_close(HandshakeState::AwaitingConfirm, &keys, &transcript, &confirmation)
                .expect("close"),
            HandshakeState::Active,
            "confirmed state closes"
        );
        let mut forged = confirmation;
        forged.tag[0] ^= 1;
        assert_eq!(
            confirm_close(HandshakeState::AwaitingConfirm, &keys, &transcript, &forged),
            Err(WireError::ConfirmationMismatch),
            "forged tag cannot close"
        );
    }

    #[test]
    fn policy_redacts_secrets_and_supports_builders() {
        let cookie = [5_u8; 32];
        let policy = HandshakePolicy::new()
            .with_psk(b"secret-psk")
            .with_cookie(b"secret-cookie", 7, &cookie)
            .with_confirm();
        assert!(policy.confirm, "confirm enabled");
        assert!(policy.psk.is_some() && policy.cookie.is_some(), "controls present");
        let rendered = alloc::format!("{policy:?}");
        assert!(!rendered.contains("secret"), "no secret material in debug output");
    }
}
