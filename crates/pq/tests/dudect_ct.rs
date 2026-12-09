//! Local, dependency-free timing comparison for PQ rejection paths.
//!
//! Every result is an observation on the machine running the test. A
//! Welch `t` statistic at or above 4.0 is reported as a timing difference;
//! a smaller value is reported as no evidence, never as a proof of
//! constant time. Inputs and ordering are deterministic and offline.

#![expect(clippy::print_stdout, reason = "timing report prints local observations")]

use std::hint::black_box;
use std::time::Instant;

use orion_pq::ml_kem::{Ciphertext, MlKem768};
use orion_pq::shake::Shake128;
use orion_pq::xwing::{Ciphertext as XwingCiphertext, MlKem768XWing};

/// Number of timed calls per class.
const SAMPLES: usize = 2048;
/// Conventional Welch threshold used by the local classifier.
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
    Stats { count, mean, variance }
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
        black_box(());
        let elapsed = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        samples.push(elapsed);
    }
    samples
}

fn report(label: &str, left: &[u64], right: &[u64]) -> f64 {
    let first = stats(left);
    let second = stats(right);
    let t = welch_t(&first, &second);
    println!(
        "NOTE dudect ({label}): {} vs {} samples, means {:.1} ns / {:.1} ns, t={t:.2} -> {}",
        left.len(),
        right.len(),
        first.mean,
        second.mean,
        classify(t)
    );
    assert!(t.is_finite(), "Welch statistic must be finite");
    t
}

fn seed_bytes(seed: &mut [u8]) {
    let mut source = Shake128::new();
    source.squeeze(seed);
}

#[test]
#[ignore = "slow: local timing observation"]
fn mlkem_valid_versus_implicit_rejection_reports_statistic() {
    let mut seed = [0_u8; 64];
    seed_bytes(&mut seed);
    let pair = MlKem768::generate_from_seed(&seed);
    let message = [0x5a_u8; 32];
    let (valid, valid_secret) = MlKem768::encapsulate_deterministic(&pair.encapsulation, &message);
    let mut tampered = *valid.as_slice();
    tampered[0] ^= 1;
    let rejected_input = Ciphertext::from_slice(&tampered).expect("tampered ciphertext");
    let rejected_secret = MlKem768::decapsulate_ciphertext(&pair.decapsulation, &rejected_input);

    let mut valid_bytes = [0_u8; 32];
    let mut rejected_bytes = [0_u8; 32];
    valid_secret.with_exposed(|bytes| valid_bytes.copy_from_slice(bytes));
    rejected_secret.with_exposed(|bytes| rejected_bytes.copy_from_slice(bytes));
    assert_ne!(valid_bytes, rejected_bytes, "implicit rejection must differ");

    let valid_times = measure(|| {
        black_box(MlKem768::decapsulate_ciphertext(&pair.decapsulation, &valid));
    });
    let rejected_times = measure(|| {
        black_box(MlKem768::decapsulate_ciphertext(&pair.decapsulation, &rejected_input));
    });
    report("mlkem valid vs rejected", &valid_times, &rejected_times);
}

#[test]
#[ignore = "slow: local timing observation"]
fn xwing_zero_share_versus_nonzero_reports_statistic() {
    let mut seed = [0_u8; 32];
    seed_bytes(&mut seed);
    let pair = MlKem768XWing::generate_from_seed(&seed);
    let randomness = [0x37_u8; 64];
    let (valid, valid_secret) = MlKem768XWing::encapsulate_deterministic(
        &pair.encapsulation,
        &randomness,
    )
    .expect("valid encapsulation");
    let mut zero_share = *valid.as_slice();
    zero_share[1088..].fill(0);
    let zero_input = XwingCiphertext::from_slice(&zero_share).expect("zero-share ciphertext");
    let rejected_secret =
        MlKem768XWing::decapsulate_ciphertext(&pair.decapsulation, &zero_input)
            .expect("implicit rejection");

    let mut valid_bytes = [0_u8; 32];
    let mut rejected_bytes = [0_u8; 32];
    valid_secret.with_exposed(|bytes| valid_bytes.copy_from_slice(bytes));
    rejected_secret.with_exposed(|bytes| rejected_bytes.copy_from_slice(bytes));
    assert_ne!(valid_bytes, rejected_bytes, "zero-share rejection must differ");

    let valid_times = measure(|| {
        black_box(
            MlKem768XWing::decapsulate_ciphertext(&pair.decapsulation, &valid)
                .expect("valid decapsulation"),
        );
    });
    let zero_times = measure(|| {
        black_box(
            MlKem768XWing::decapsulate_ciphertext(&pair.decapsulation, &zero_input)
                .expect("zero-share decapsulation"),
        );
    });
    report("xwing zero vs nonzero share", &valid_times, &zero_times);
}

#[test]
fn classifier_reports_clear_and_equal_distributions_honestly() {
    let equal = Stats { count: 100, mean: 1000.0, variance: 4.0 };
    let shifted = Stats { count: 100, mean: 1200.0, variance: 4.0 };
    assert_eq!(classify(welch_t(&equal, &equal)), "no evidence of timing difference (not a proof of constant time)");
    assert_eq!(classify(welch_t(&equal, &shifted)), "timing difference detected");
}
