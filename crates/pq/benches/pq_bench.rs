#![expect(clippy::print_stdout, reason = "benchmark harness prints timings")]

//! Local timing harness for the post-quantum primitives.
//!
//! No benchmark dependency is used: timings are printed for manual review and
//! the harness is exercised by `cargo xtask bench`.

use std::hint::black_box;
use std::time::Instant;

use orion_pq::fake::CounterEntropy;
use orion_pq::ml_kem::MlKem768;
use orion_pq::{MlDsa65, traits::PqSignature};

fn report(label: &str, iterations: u32, mut operation: impl FnMut()) {
    let start = Instant::now();
    for _ in 0..iterations {
        operation();
    }
    let elapsed = black_box(start.elapsed());
    let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
    println!("{label}: {iterations} ops in {elapsed:?}");
    println!("METRIC {label} {nanos}");
}

fn main() {
    let mut entropy = CounterEntropy::new(31);
    let pair = MlKem768::generate_keypair(&mut entropy).expect("mlkem keygen");
    report("mlkem768 keygen", 8, || {
        let mut source = CounterEntropy::new(32);
        let _ = black_box(MlKem768::generate_keypair(&mut source));
    });
    report("mlkem768 encaps/decaps", 16, || {
        let mut source = CounterEntropy::new(33);
        let (ct, sender) = MlKem768::encapsulate_secret(&pair.encapsulation, &mut source)
            .expect("encapsulate");
        let receiver = MlKem768::decapsulate_ciphertext(&pair.decapsulation, &ct);
        sender.with_exposed(|left| {
            receiver.with_exposed(|right| assert_eq!(left, right, "roundtrip"));
        });
    });

    let mut source = CounterEntropy::new(34);
    let mut secret = [0_u8; MlDsa65::SECRET_KEY_LEN];
    let mut public = [0_u8; MlDsa65::PUBLIC_KEY_LEN];
    MlDsa65::generate(&mut source, &mut secret, &mut public).expect("mldsa keygen");
    report("mldsa65 sign/verify", 8, || {
        let message = b"benchmark message";
        let mut signature = [0_u8; MlDsa65::SIGNATURE_LEN];
        MlDsa65::sign_deterministic(&secret, message, &mut signature).expect("sign");
        MlDsa65::verify_signature(&public, message, &signature).expect("verify");
    });
}
