#![doc = include_str!("../README.md")]

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod api_keys;
pub mod asymmetric_jwt;
pub mod basic;
pub mod error;
pub mod introspection;
pub mod jwt;
pub mod jwt_claims;
pub mod jwt_policy;
pub mod jwt_replay;
pub mod lockout;
pub mod mfa;
pub mod oauth_grant;
pub mod pkce;
#[cfg(feature = "argon2")]
pub mod password;
#[cfg(feature = "pq")]
pub mod pq;
pub mod rebac;
pub mod revocation;
pub mod roles;
pub mod router;
#[cfg(target_has_atomic = "ptr")]
mod router_asymmetric;
pub mod session;
pub mod session_cookie;
#[cfg(feature = "std")]
#[path = "session_kv.rs"]
pub mod session_kv;
pub mod session_store;
pub mod totp_store;
pub(crate) mod token_shape;

pub use asymmetric_jwt::{
    AsymmetricAlg, AsymmetricBearerVerifier, AsymmetricJwtVerifier, JwksSignatureVerifier,
    SingleFlightJwks,
};
pub use basic::{
    ChallengeExtras, auth_challenge, auth_challenge_with_extras, authenticate_basic_credentials,
    basic_challenge, is_token68, parse_basic_header,
    parse_bearer_token,
};
pub use error::AccessFailure;
pub use introspection::{
    CachingIntrospector, Introspection, JwksProvider, OAuthIntrospector, StaticJwks,
};
pub use jwt::{TokenClaims, TokenIssuer, b64url_decode, b64url_encode, fuzz_parse_jwt, require_mfa_verified, require_recent_auth};
pub use jwt_policy::{JwtLimits, min_hmac_secret_len, normalize_typ};
#[cfg(feature = "argon2")]
pub use password::Argon2idPasswordHasher;
pub use oauth_grant::{
    GrantExchange, GrantTokenSet, OAuthGrantConfig, PendingGrantStore,
};
pub use pkce::{PkceChallenge, pkce_s256_challenge, validate_oauth_state, validate_pkce_s256};
#[cfg(feature = "pq")]
pub use pq::{HANDSHAKE_LABEL, sign_handshake, verify_handshake};
pub use jwt_replay::{JwtReplay, replay_jwt};
pub use lockout::{
    DEFAULT_LOCK_MS, DEFAULT_MAX_ATTEMPTS, DEFAULT_MAX_ENTRIES, DEFAULT_WINDOW_MS, LoginLockout,
    LoginAttemptPort, MfaLockout,
};
pub use rebac::InMemoryRelationAuthz;
pub use revocation::{InMemoryRevocationList, TokenRevocationPort};
pub use roles::RoleHierarchy;
pub use router::{
    AuthPrincipal, AuthRouter, CookieAead, CredentialSource, MAX_TICKET_LIFETIME_SECS,
    OpenedCookie, PasswordHasher,
};
pub use totp_store::{InMemoryTotpReplayStore, TotpReplayStore};
pub use session_cookie::{
    CookieScriptAccess, CookieTransport, SessionId, SameSitePolicy, SessionCookieBuilder,
};
pub use session_store::{
    VolatileSessionStore, RefreshFamilyStore, SessionRecord, SessionVaultPort,
};
#[cfg(feature = "std")]
pub use session_kv::KvSessionVault;
pub use session::{
    AsymmetricSignatureVerifier, CookieFlags, RelationAuthzPort, SignatureVerifier,
    TotpVerifier, anti_oracle_guard, validate_cookie_policy,
};
pub use orion_contracts::PeerCredentials;
