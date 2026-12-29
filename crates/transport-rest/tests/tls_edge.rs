//! TLS edge-case tests: SNI multi-certificate selection, configurable ALPN,
//! ALPN mismatch behavior, SAN hostname mismatch rejection, and anti-XSS MIME sniffing.
#![cfg(feature = "tls")]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use orion_transport_rest::server::{
    ServerTlsConfig, ServerTlsOptions, SniCertConfig, TlsMinVersion,
    build_tls_acceptor_with_options,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};

static CERT_SEQ: AtomicU64 = AtomicU64::new(0);

fn gen_self_signed(san: &str) -> (Vec<u8>, Vec<u8>) {
    let seq = CERT_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("orion-tls-edge-{pid}-{seq}"));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let cnf_path = dir.join("openssl.cnf");
    let cnf = format!(
        "[req]\ndistinguished_name = dn\nx509_extensions = v3_ext\nprompt = no\n\
         [dn]\nCN = {san}\n\
         [v3_ext]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always\n\
         basicConstraints = CA:false\nkeyUsage = digitalSignature, keyEncipherment\n\
         subjectAltName = DNS:{san}\n"
    );
    std::fs::write(&cnf_path, cnf).expect("write openssl.cnf");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let output = std::process::Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-keyout"])
        .arg(&key_path)
        .arg("-out")
        .arg(&cert_path)
        .args(["-days", "1", "-nodes", "-config"])
        .arg(&cnf_path)
        .output()
        .expect("run openssl");
    assert!(
        output.status.success(),
        "openssl req failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cert = std::fs::read(&cert_path).expect("read cert");
    let key = std::fs::read(&key_path).expect("read key");
    let _ = std::fs::remove_dir_all(&dir);
    (cert, key)
}

fn client_for_roots(root_pems: &[&[u8]], alpn: Vec<Vec<u8>>) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    for pem in root_pems {
        for cert in CertificateDer::pem_slice_iter(pem) {
            roots.add(cert.expect("der")).expect("add root");
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

#[test]
fn sni_multi_cert_alpn_mismatch_and_san_rejection() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");

    runtime.block_on(async {
        let (default_cert, default_key) = gen_self_signed("default.local");
        let (alpha_cert, alpha_key) = gen_self_signed("alpha.local");
        let (beta_cert, beta_key) = gen_self_signed("beta.local");

        let opts = ServerTlsOptions::new(ServerTlsConfig {
            cert_chain_pem: default_cert.clone(),
            private_key_pem: default_key,
            client_ca_pem: None,
            min_tls_version: TlsMinVersion::Tls13,
            enable_early_data: false,
        })
        .with_sni_cert(SniCertConfig {
            hostname: String::from("alpha.local"),
            cert_chain_pem: alpha_cert.clone(),
            private_key_pem: alpha_key,
        })
        .with_sni_cert(SniCertConfig {
            hostname: String::from("beta.local"),
            cert_chain_pem: beta_cert.clone(),
            private_key_pem: beta_key,
        })
        .with_alpn_protocols(vec![b"http/1.1".to_vec()]);

        let acceptor = build_tls_acceptor_with_options(&opts).expect("sni acceptor");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let (stream, _) = listener.accept().await.expect("accept");
                let _ = acceptor.accept(stream).await;
            }
        });

        // 1. SNI `alpha.local` selects `alpha_cert` and negotiates `http/1.1`.
        let alpha_client = client_for_roots(&[&alpha_cert], vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        let s1 = tokio::net::TcpStream::connect(addr).await.expect("c1");
        let tls1 = alpha_client
            .connect(ServerName::try_from(String::from("alpha.local")).expect("sni"), s1)
            .await
            .expect("alpha SNI handshake");
        assert_eq!(tls1.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));

        // 2. SNI `beta.local` selects `beta_cert`.
        let beta_client = client_for_roots(&[&beta_cert], vec![b"http/1.1".to_vec()]);
        let s2 = tokio::net::TcpStream::connect(addr).await.expect("c2");
        let tls2 = beta_client
            .connect(ServerName::try_from(String::from("beta.local")).expect("sni"), s2)
            .await
            .expect("beta SNI handshake");
        assert_eq!(tls2.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));

        // 3. ALPN mismatch (client offers only `h2`, server only `http/1.1`) fails handshake.
        let alpn_mismatch_client = client_for_roots(&[&alpha_cert], vec![b"h2".to_vec()]);
        let s3 = tokio::net::TcpStream::connect(addr).await.expect("c3");
        assert!(
            alpn_mismatch_client
                .connect(ServerName::try_from(String::from("alpha.local")).expect("sni"), s3)
                .await
                .is_err(),
            "disjoint ALPN must fail handshake"
        );

        // 4. Wrong SAN hostname (`unknown.local`) falls back to `default.local` and is rejected.
        let default_client = client_for_roots(&[&default_cert], vec![b"http/1.1".to_vec()]);
        let s4 = tokio::net::TcpStream::connect(addr).await.expect("c4");
        assert!(
            default_client
                .connect(ServerName::try_from(String::from("unknown.local")).expect("sni"), s4)
                .await
                .is_err(),
            "SAN mismatch must be rejected"
        );

        server.abort();
        let _ = server.await;
    });
}

#[cfg(feature = "multipart")]
#[test]
fn safe_mime_sniff_blocks_scriptable_promotion() {
    use orion_transport_rest::{ScriptableSniff, sniff_mime, sniff_mime_with};

    assert_eq!(sniff_mime(b"<html><script>alert(1)</script></html>"), "text/plain");
    assert_eq!(sniff_mime(b"<svg onload=alert(1)></svg>"), "text/plain");
    assert_eq!(sniff_mime(b"<?xml version=\"1.0\"?><x/>"), "text/plain");
    assert_eq!(sniff_mime(b"%!PS-Adobe-3.0"), "application/octet-stream");

    assert_eq!(
        sniff_mime_with(b"<html><body>hi</body></html>", ScriptableSniff::Allow),
        "text/html"
    );
    assert_eq!(
        sniff_mime_with(b"<svg></svg>", ScriptableSniff::Allow),
        "image/svg+xml"
    );
    assert_eq!(
        sniff_mime_with(b"<?xml version=\"1.0\"?>", ScriptableSniff::Allow),
        "text/xml"
    );
}
