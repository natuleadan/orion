//! External tokens must carry an explicit matching `purpose` in HMAC and asymmetric paths.

use orion_auth::introspection::{JwksProvider, JwksSignatureVerifier};
use orion_auth::{
    AccessFailure, AsymmetricJwtVerifier, StaticJwks, TokenClaims, TokenIssuer, b64url_encode,
};
use orion_crypto::{ct_eq, hmac_sha256, sha256};

#[derive(Debug)]
struct CountingJwks(Vec<u8>);

impl JwksProvider for CountingJwks {
    fn key_for(&self, _kid: &str, _now_ms: u64) -> Result<Vec<u8>, AccessFailure> {
        Ok(self.0.clone())
    }
}

#[derive(Debug)]
struct ShaJws;

impl JwksSignatureVerifier for ShaJws {
    fn verify_jws(&self, alg: &str, key: &[u8], signing_input: &[u8], signature: &[u8]) -> Result<(), AccessFailure> {
        let mut data = Vec::new();
        data.extend_from_slice(alg.as_bytes());
        data.push(b'.');
        data.extend_from_slice(key);
        data.push(b'.');
        data.extend_from_slice(signing_input);
        let expected = sha256(&data);
        if signature.len() == expected.len() && ct_eq(signature, &expected) {
            Ok(())
        } else {
            Err(AccessFailure::SignatureMismatch)
        }
    }
}

fn hmac_token(secret: &[u8], payload: &str) -> String {
    let header = b64url_encode(br#"{"alg":"HS256","typ":"JWT","kid":"k1"}"#);
    let body = b64url_encode(payload.as_bytes());
    let signing = format!("{header}.{body}");
    let signature = b64url_encode(&hmac_sha256(secret, signing.as_bytes()));
    format!("{signing}.{signature}")
}

fn jws_token(payload: &str) -> String {
    let header = b64url_encode(br#"{"alg":"RS256","typ":"JWT","kid":"kid-1"}"#);
    let body = b64url_encode(payload.as_bytes());
    let signing = format!("{header}.{body}");
    let mut data = Vec::new();
    data.extend_from_slice(b"RS256.kid-1-key.");
    data.extend_from_slice(signing.as_bytes());
    let signature = b64url_encode(&sha256(&data));
    format!("{signing}.{signature}")
}

#[test]
fn hmac_and_asymmetric_paths_reject_tokens_without_purpose() {
    let secret = b"purpose-contract-signing-key-32b";
    let issuer = TokenIssuer::new("k1", secret.to_vec());
    let no_purpose = hmac_token(secret, r#"{"sub":"u1","iat":100,"exp":400,"auth_time":100}"#);
    assert_eq!(issuer.verify(&no_purpose, "access", 200), Err(AccessFailure::InvalidToken));
    assert_eq!(issuer.verify(&no_purpose, "refresh", 200), Err(AccessFailure::InvalidToken));
    let wrong_purpose = hmac_token(secret, r#"{"sub":"u1","purpose":"refresh","iat":100,"exp":400,"auth_time":100}"#);
    assert_eq!(issuer.verify(&wrong_purpose, "access", 200), Err(AccessFailure::Forbidden));
    let valid = issuer
        .issue(&TokenClaims {
            sub: String::from("u1"),
            purpose: String::from("access"),
            iat: 100,
            exp: 400,
            auth_time: 100,
            ..Default::default()
        })
        .expect("issue");
    assert_eq!(issuer.verify(&valid, "access", 200).expect("valid").sub, "u1");

    let mut jwks = StaticJwks::new();
    jwks.insert("kid-1", b"kid-1-key".to_vec(), u64::MAX);
    let mut asymmetric = AsymmetricJwtVerifier::new(CountingJwks(b"kid-1-key".to_vec()), ShaJws, 60_000);
    let no_purpose_jws = jws_token(r#"{"sub":"u1","iat":100,"exp":400,"auth_time":100}"#);
    assert_eq!(asymmetric.verify(&no_purpose_jws, "access", 200), Err(AccessFailure::InvalidToken));
    let wrong_purpose_jws = jws_token(r#"{"sub":"u1","purpose":"refresh","iat":100,"exp":400,"auth_time":100}"#);
    assert_eq!(asymmetric.verify(&wrong_purpose_jws, "access", 200), Err(AccessFailure::Forbidden));
    let valid_jws = jws_token(r#"{"sub":"u1","purpose":"access","iat":100,"exp":400,"auth_time":100}"#);
    assert_eq!(asymmetric.verify(&valid_jws, "access", 200).expect("valid").sub, "u1");
    let _ = &mut jwks;
}
