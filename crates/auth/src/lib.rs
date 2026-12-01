//! Zero-dependency `#![no_std]` authentication, strict JWT, sessions, TOTP, and RBAC/ReBAC ports.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod basic;
pub mod error;
pub mod jwt;
pub mod jwt_claims;
pub mod jwt_replay;
pub mod rebac;
pub mod router;
pub mod session;

pub use basic::{authenticate_basic_credentials, parse_basic_header};
pub use error::AccessFailure;
pub use jwt::{TokenClaims, TokenIssuer, b64url_decode, b64url_encode, fuzz_parse_jwt, require_recent_auth};
pub use jwt_replay::{JwtReplay, replay_jwt};
pub use rebac::InMemoryRelationAuthz;
pub use router::{
    AuthPrincipal, AuthRouter, CredentialSource, InMemoryTotpReplayStore, PasswordHasher,
    RefreshFamilyStore, TotpReplayStore,
};
pub use session::{
    AsymmetricSignatureVerifier, CookieFlags, VolatileSessionStore, RelationAuthzPort,
    RoleHierarchy, SessionRecord, SessionVaultPort, SignatureVerifier, TotpVerifier,
    anti_oracle_guard, validate_cookie_policy,
};
