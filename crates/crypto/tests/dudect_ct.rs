//! Local, dependency-free timing comparison for classical constant-time paths.
//!
//! Every result is an observation on the machine running the test. A Welch `t`
//! statistic at or above 4.0 is reported as a timing difference; a smaller value
//! is reported as no evidence, never as a formal proof of constant time.

use std::hint::black_box;
use std::time::Instant;

use orion_crypto::{
    chacha20_poly1305_open_in_place, chacha20_poly1305_seal_in_place, ct_eq, hmac_sha256,
    verify_hmac_sha256,
};

const SAMPLES: usize = 2048;
const LEAK_THRESHOLD: f64 = 4.0;

#[derive(Debug, Clone, Copy)]
struct Stats {
    count: u32,
    mean: f64,
    variance: f64,
}

fn as_f64(value: usize) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}

fn as_nanos(value: u64) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}

fn stats(values: &[u64]) -> Stats {
    let count = u32::try_from(values.len()).expect("sample count fits");
    let mean = values.iter().copied().map(as_nanos).sum::<f64>() / as_f64(values.len());
    let variance = values
        .iter()
        .copied()
        .map(|value| {
            let delta = as_nanos(value) - mean;
            delta * delta
        })
        .sum::<f64>()
        / as_f64(values.len().saturating_sub(1).max(1));
    Stats {
        count,
        mean,
        variance,
    }
}

fn welch_t(left: &Stats, right: &Stats) -> f64 {
    let scaled = left.variance / as_f64(usize::try_from(left.count).unwrap_or(usize::MAX))
        + right.variance / as_f64(usize::try_from(right.count).unwrap_or(usize::MAX));
    if scaled <= f64::EPSILON {
        return 0.0;
    }
    (left.mean - right.mean) / scaled.sqrt()
}

fn classify(t: f64) -> &'static str {
    if t.abs() >= LEAK_THRESHOLD {
        "timing difference detected"
    } else {
        "no evidence of timing difference (not a proof of constant time)"
    }
}

fn measure(mut operation: impl FnMut()) -> Vec<u64> {
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        operation();
        let elapsed = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        samples.push(elapsed);
    }
    samples
}

#[test]
fn report_classical_ct_paths() {
    let left = [0x5a_u8; 64];
    let mut early_diff = left;
    early_diff[0] ^= 0x01;
    let mut late_diff = left;
    late_diff[63] ^= 0x01;

    let eq_a = measure(|| {
        let _ = black_box(ct_eq(black_box(&left), black_box(&early_diff)));
    });
    let eq_b = measure(|| {
        let _ = black_box(ct_eq(black_box(&left), black_box(&late_diff)));
    });
    let t_eq = welch_t(&stats(&eq_a), &stats(&eq_b));
    assert!(t_eq.is_finite());
    println!("dudect ct_eq: t={t_eq:.3} ({})", classify(t_eq));

    let key = [0x11_u8; 32];
    let msg = b"orion-classical-hmac-timing-probe";
    let good_tag = hmac_sha256(&key, msg);
    let mut bad_tag = good_tag;
    bad_tag[0] ^= 0x80;
    let hmac_a = measure(|| {
        let _ = black_box(verify_hmac_sha256(black_box(&key), black_box(msg), black_box(&good_tag)));
    });
    let hmac_b = measure(|| {
        let _ = black_box(verify_hmac_sha256(black_box(&key), black_box(msg), black_box(&bad_tag)));
    });
    let t_hmac = welch_t(&stats(&hmac_a), &stats(&hmac_b));
    assert!(t_hmac.is_finite());
    println!("dudect verify_hmac_sha256: t={t_hmac:.3} ({})", classify(t_hmac));

    let nonce = [0x22_u8; 12];
    let mut ct = vec![0x33_u8; 128];
    let tag = chacha20_poly1305_seal_in_place(&key, &nonce, b"aad", &mut ct);
    let mut forged = tag;
    forged[15] ^= 0x01;
    let mut scratch_a = ct.clone();
    let mut scratch_b = ct.clone();
    let aead_a = measure(|| {
        scratch_a.copy_from_slice(&ct);
        let _ = black_box(chacha20_poly1305_open_in_place(&key, &nonce, b"aad", &mut scratch_a, &tag));
    });
    let aead_b = measure(|| {
        scratch_b.copy_from_slice(&ct);
        let _ = black_box(chacha20_poly1305_open_in_place(&key, &nonce, b"aad", &mut scratch_b, &forged));
    });
    let t_aead = welch_t(&stats(&aead_a), &stats(&aead_b));
    assert!(t_aead.is_finite());
    assert_eq!(classify(0.5), "no evidence of timing difference (not a proof of constant time)");
    assert_eq!(classify(5.0), "timing difference detected");
    println!("dudect chacha20_poly1305_open: t={t_aead:.3} ({})", classify(t_aead));
}
