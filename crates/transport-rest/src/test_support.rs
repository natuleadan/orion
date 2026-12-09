//! Ephemeral TLS identity generation shared by unit tests.

use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn ephemeral_server_identity() -> (Vec<u8>, Vec<u8>) {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let stamp = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_nanos(),
        Err(_) => 0,
    };
    let dir = std::env::temp_dir().join(format!("orion-tls-ephemeral-{}-{n}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("ephemeral tls dir");
    let config_path = dir.join("openssl.cnf");
    std::fs::write(
        &config_path,
        "[req]\ndistinguished_name = dn\nx509_extensions = v3_ext\nprompt = no\n[dn]\nCN = localhost\n[v3_ext]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always\nbasicConstraints = CA:true\nkeyUsage = digitalSignature, keyEncipherment\nsubjectAltName = DNS:localhost, IP:127.0.0.1\n",
    )
    .expect("openssl config");
    let key_path = dir.join("key.pem");
    let cert_path = dir.join("cert.pem");
    let output = std::process::Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", key_path.to_str().expect("key path utf8"),
            "-out", cert_path.to_str().expect("cert path utf8"),
            "-days", "1", "-nodes", "-config", config_path.to_str().expect("config path utf8"),
        ])
        .output()
        .expect("openssl must be available for ephemeral test identity");
    assert!(
        output.status.success(),
        "openssl identity generation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cert = std::fs::read(&cert_path).expect("ephemeral cert");
    let key = std::fs::read(&key_path).expect("ephemeral key");
    let _ = std::fs::remove_dir_all(&dir);
    (cert, key)
}
