//! End-to-end asymmetric JWT chain: real `RS256`/`ES256`/`EdDSA` signatures,
//! a verified-TLS JWKS endpoint, the router hook and the failure paths.

#![cfg(all(feature = "auth", feature = "rest", feature = "tls", feature = "resilience"))]

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_auth::{
    AsymmetricJwtVerifier, AccessFailure, AuthRouter, CredentialSource, JwksProvider, b64url_encode,
};
use orion_contracts::ErrorKind;
use orion_client::{ClientTarget, ClientTlsConfig, OutboundHttpClient}; use orion_server::{CryptoJwksVerifier, RemoteJwksProvider, RouterAuthHook, ServerTlsConfig, SharedAsymmetricVerifier, TlsMinVersion};
use orion_server::pipeline::AuthHook;
use orion_transport_rest::{JwsAsymmetricAlg, build_tls_acceptor, sign_jws_pkcs8};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl").args(args).current_dir(dir).output().expect("run openssl");
    assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("orion-jwt-{tag}-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Reads one DER element, returning `(content, rest)`.
fn der_element(input: &[u8]) -> (&[u8], &[u8]) {
    let (len, header) = match input[1] {
        short if short < 0x80 => (usize::from(short), 2),
        long => {
            let count = usize::from(long & 0x7f);
            (input[2..2 + count].iter().fold(0_usize, |acc, b| (acc << 8) | usize::from(*b)), 2 + count)
        }
    };
    (&input[header..header + len], &input[header + len..])
}

struct KeyPair {
    pkcs8: Vec<u8>,
    jwk_fields: String,
}

fn rsa_key(dir: &Path) -> KeyPair {
    openssl(dir, &["genrsa", "-out", "rsa.pem", "2048"]);
    openssl(dir, &["pkcs8", "-topk8", "-nocrypt", "-in", "rsa.pem", "-outform", "DER", "-out", "rsa.der"]);
    openssl(dir, &["rsa", "-in", "rsa.pem", "-RSAPublicKey_out", "-outform", "DER", "-out", "rsa.pub"]);
    let public = std::fs::read(dir.join("rsa.pub")).expect("rsa pub");
    let (sequence, _) = der_element(&public);
    let (n, rest) = der_element(sequence);
    let (e, _) = der_element(rest);
    let n = n.strip_prefix(&[0]).unwrap_or(n);
    KeyPair {
        pkcs8: std::fs::read(dir.join("rsa.der")).expect("rsa pkcs8"),
        jwk_fields: format!(r#""kty":"RSA","n":"{}","e":"{}""#, b64url_encode(n), b64url_encode(e)),
    }
}

fn ec_key(dir: &Path) -> KeyPair {
    openssl(dir, &["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "ec.pem"]);
    openssl(dir, &["pkcs8", "-topk8", "-nocrypt", "-in", "ec.pem", "-outform", "DER", "-out", "ec.der"]);
    openssl(dir, &["ec", "-in", "ec.pem", "-pubout", "-outform", "DER", "-out", "ec.pub"]);
    let public = std::fs::read(dir.join("ec.pub")).expect("ec pub");
    let point = &public[public.len() - 65..];
    assert_eq!(point[0], 0x04, "uncompressed point");
    KeyPair {
        pkcs8: std::fs::read(dir.join("ec.der")).expect("ec pkcs8"),
        jwk_fields: format!(
            r#""kty":"EC","crv":"P-256","x":"{}","y":"{}""#,
            b64url_encode(&point[1..33]),
            b64url_encode(&point[33..])
        ),
    }
}

/// RFC 8032 test vector 1 (public, deterministic): PKCS#8 v1 seed and raw public key.
fn ed_key(_dir: &Path) -> KeyPair {
    let seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let public = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let mut pkcs8 = hex("302e020100300506032b657004220420");
    pkcs8.extend_from_slice(&seed);
    KeyPair {
        pkcs8,
        jwk_fields: format!(r#""kty":"OKP","crv":"Ed25519","x":"{}""#, b64url_encode(&public)),
    }
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Returns `(ca_pem, cert_pem, key_pem)` for `127.0.0.1`.
fn tls_identity(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    std::fs::write(
        dir.join("ca.cnf"),
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=Test CA\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
    )
    .expect("ca cnf");
    openssl(dir, &["req", "-x509", "-newkey", "rsa:2048", "-keyout", "ca.key", "-out", "ca.crt", "-days", "1", "-nodes", "-config", "ca.cnf"]);
    std::fs::write(
        dir.join("srv.cnf"),
        "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=localhost\n[v3_srv]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .expect("srv cnf");
    openssl(dir, &["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-config", "srv.cnf"]);
    openssl(dir, &["x509", "-req", "-in", "srv.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.crt", "-days", "1", "-extensions", "v3_srv", "-extfile", "srv.cnf"]);
    (
        std::fs::read(dir.join("ca.crt")).expect("ca"),
        std::fs::read(dir.join("srv.crt")).expect("cert"),
        std::fs::read(dir.join("srv.key")).expect("key"),
    )
}

/// Serves `body` over verified TLS for a bounded number of connections.
fn serve_https_jwks(cert: Vec<u8>, key: Vec<u8>, body: String) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        runtime.block_on(async move {
            let acceptor = build_tls_acceptor(&ServerTlsConfig {
                cert_chain_pem: cert,
                private_key_pem: key,
                client_ca_pem: None,
                min_tls_version: TlsMinVersion::default(), enable_early_data: false,
            })
            .expect("acceptor");
            let listener = tokio::net::TcpListener::from_std(listener).expect("listener");
            for _ in 0..8 {
                let Ok((tcp, _)) = listener.accept().await else { break };
                let Ok(mut tls) = acceptor.accept(tcp).await else { continue };
                let mut buf = [0_u8; 2_048];
                let mut got = Vec::new();
                loop {
                    let read = tls.read(&mut buf).await.unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..read]);
                    if got.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(reply.as_bytes()).await;
                let _ = tls.shutdown().await;
            }
        });
    });
    port
}

fn client(ca: Option<Vec<u8>>) -> Arc<OutboundHttpClient> {
    Arc::new(OutboundHttpClient::new(
        orion_security::SsrfPolicy { allow_plain_http: true, allow_loopback: true, allow_private_ips: true },
        ClientTlsConfig { client_cert_pem: None, client_key_pem: None, ca_pem: ca, spki_pins: None },
    ))
}

fn token(alg: &str, kid: &str, signer: JwsAsymmetricAlg, pkcs8: &[u8], exp: u64) -> String {
    let iat = now_secs().saturating_sub(10);
    let header = format!(r#"{{"alg":"{alg}","typ":"JWT","kid":"{kid}"}}"#);
    let payload = format!(
        r#"{{"sub":"user-7","purpose":"access","iat":{iat},"exp":{exp},"auth_time":{iat},"roles":["editor"],"tenant_id":"t1"}}"#
    );
    let input = format!("{}.{}", b64url_encode(header.as_bytes()), b64url_encode(payload.as_bytes()));
    let signature = sign_jws_pkcs8(signer, pkcs8, input.as_bytes()).expect("sign");
    format!("{input}.{}", b64url_encode(&signature))
}

fn router_for(url: String, ca: Option<Vec<u8>>) -> AuthRouter {
    let provider = RemoteJwksProvider::new(client(ca), url, 60_000);
    let verifier = AsymmetricJwtVerifier::new(provider, CryptoJwksVerifier, 60_000);
    AuthRouter::new(vec![CredentialSource::Bearer])
        .with_asymmetric_verifier(Arc::new(SharedAsymmetricVerifier::new(verifier)))
}

#[test]
fn asymmetric_chain_verifies_real_signatures_over_verified_tls() {
    let dir = temp_dir("chain");
    let (rsa, ec, ed) = (rsa_key(&dir), ec_key(&dir), ed_key(&dir));
    let (ca, cert, key) = tls_identity(&dir);
    let jwks = format!(
        r#"{{"keys":[{{"kid":"rs",{}}},{{"kid":"es",{}}},{{"kid":"ed",{}}}]}}"#,
        rsa.jwk_fields, ec.jwk_fields, ed.jwk_fields
    );
    let port = serve_https_jwks(cert, key, jwks);
    let url = format!("https://127.0.0.1:{port}/jwks");
    let router = router_for(url.clone(), Some(ca.clone()));
    let now = now_secs();
    let exp = now + 600;

    for (alg, kid, signer, pair) in [
        ("RS256", "rs", JwsAsymmetricAlg::Rs256, &rsa),
        ("ES256", "es", JwsAsymmetricAlg::Es256, &ec),
        ("EdDSA", "ed", JwsAsymmetricAlg::EdDsa, &ed),
    ] {
        let jwt = token(alg, kid, signer, &pair.pkcs8, exp);
        let principal = router
            .authenticate(Some(&jwt), None, None, None, None, now)
            .unwrap_or_else(|err| panic!("{alg} must verify: {err:?}"));
        assert_eq!(principal.subject_id, "user-7", "{alg} subject");
        assert_eq!(principal.roles, vec![String::from("editor")], "{alg} roles");
        assert_eq!(principal.tenant_id.as_deref(), Some("t1"), "{alg} tenant");
    }

    let hook = RouterAuthHook::new(router_for(url.clone(), Some(ca)));
    let jwt = token("ES256", "es", JwsAsymmetricAlg::Es256, &ec.pkcs8, exp);
    let headers = BTreeMap::from([(String::from("authorization"), format!("Bearer {jwt}"))]);
    let identity = hook.authenticate_identity(&headers).expect("hook").expect("identity");
    assert_eq!(identity.subject, "user-7");

    let good = token("RS256", "rs", JwsAsymmetricAlg::Rs256, &rsa.pkcs8, exp);
    let mut tampered = good.clone();
    let last = tampered.pop().expect("char");
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    assert!(router.authenticate(Some(&tampered), None, None, None, None, now).is_err(), "tampered signature");
    let expired = token("RS256", "rs", JwsAsymmetricAlg::Rs256, &rsa.pkcs8, now.saturating_sub(5));
    assert_eq!(router.authenticate(Some(&expired), None, None, None, None, now), Err(AccessFailure::TokenExpired));
    let unknown = token("RS256", "ghost", JwsAsymmetricAlg::Rs256, &rsa.pkcs8, exp);
    assert!(router.authenticate(Some(&unknown), None, None, None, None, now).is_err(), "unknown kid");
    let confused = token("RS256", "es", JwsAsymmetricAlg::Es256, &ec.pkcs8, exp);
    assert!(router.authenticate(Some(&confused), None, None, None, None, now).is_err(), "alg/key mismatch");

    let bare = AuthRouter::new(vec![CredentialSource::Bearer]);
    assert_eq!(bare.authenticate(Some(&good), None, None, None, None, now), Err(AccessFailure::Unauthorized));

    let no_ca = client(None).fetch(&ClientTarget::Url(url.clone()), 4_096, 2_000);
    assert_eq!(no_ca.expect_err("https without a ca bundle").kind(), ErrorKind::Forbidden);
    let bad_ca = RemoteJwksProvider::new(client(Some(b"not a pem".to_vec())), url, 60_000);
    assert_eq!(bad_ca.key_for("rs", 0), Err(AccessFailure::Unauthorized));
    let _ = std::fs::remove_dir_all(&dir);
}
