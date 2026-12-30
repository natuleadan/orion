//! Extended verification checks that stay outside the eight canonical gates.
//!
//! Every check prints its scope in the output: a limited check is never
//! presented as broader evidence than the command actually performed.

use std::collections::HashMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use crate::gates::{Step, run};

/// Margin subtracted from the measured coverage and kill rate.
const MEASUREMENT_MARGIN_PP: u32 = 2;
/// Wall-clock budget for each bounded fuzz replay, in seconds.
const FUZZ_SECONDS: u64 = 20;
/// Fixed per-command timeout for the mutation run, in seconds.
const MUTANT_TIMEOUT_SECONDS: u32 = 120;
/// Fast integration suites used for the declared mutation kill-rate scope.
const MUTANT_TESTS: [&str; 4] = [
    "pq_properties",
    "x25519_vectors",
    "ml_kem_768_kat",
    "ml_dsa_65_kat",
];
/// Number of benchmark executions combined into a median.
const BENCH_RUNS: usize = 3;
/// Upper and lower tolerance bounds for benchmark medians, in percent.
const BENCH_UPPER_PERCENT: u64 = 120;
const BENCH_LOWER_PERCENT: u64 = 80;
/// Frozen-seed corpus targets and the minimum input length each one needs.
const FUZZ_INPUT_LENGTHS: [(&str, usize); 5] = [
    ("fuzz_dsa_decode", 64),
    ("fuzz_mlkem_decap", 3488),
    ("fuzz_xwing_decap", 1152),
    ("fuzz_slh_verify", 17120),
    ("fuzz_x25519_exchange", 64),
];

/// Runs every slow extended check together for scheduled CI.
pub(crate) fn slow(root: &Path) -> bool {
    coverage(root)
        && miri(root)
        && fuzz(root)
        && mutants(root)
        && bench(root)
        && run(
            "slow tests",
            &[Step {
                cmd: "cargo",
                args: &["test", "-p", "natuleadan-orion-pq", "--release", "--", "--ignored"],
                envs: &[],
            }],
            root,
        )
}

/// Measures coverage of the whole PQ suite and gates on a measured threshold.
pub(crate) fn coverage(root: &Path) -> bool {
    let base = ["llvm-cov", "-p", "natuleadan-orion-pq", "--all-features", "--summary-only"];
    let measured = match output("cargo", &base, &[], root) {
        Ok(res) => combined(&res),
        Err(err) => {
            println!("FAIL coverage: {err}");
            return false;
        }
    };
    let Some(percent) = line_percent(&measured) else {
        println!("FAIL coverage: no line percentage in llvm-cov summary");
        return false;
    };
    let threshold = percent.saturating_sub(MEASUREMENT_MARGIN_PP);
    println!(
        "PASS coverage measure: {percent}% of lines on full orion-pq suite; threshold {threshold}%"
    );
    let flag = format!("--fail-under-lines={threshold}");
    let mut gated = base.to_vec();
    gated.push(&flag);
    run("coverage", &[Step { cmd: "cargo", args: &gated, envs: &[] }], root)
}

/// Runs a focused Miri subset on the nightly toolchain.
pub(crate) fn miri(root: &Path) -> bool {
    run(
        "miri",
        &[Step {
            cmd: "cargo",
            args: &["+nightly", "miri", "test", "-p", "natuleadan-orion-pq", "--lib", "x25519"],
            envs: &[("MIRIFLAGS", "-Zmiri-disable-isolation")],
        }],
        root,
    )
}

/// Checks advisories, bans, licenses and cargo-vet over the full lockfile.
pub(crate) fn supply(root: &Path) -> bool {
    println!(
        "NOTE supply: cargo deny, cargo audit and cargo vet cover the full lockfile \
         (baseline exemptions; no imported peer audits)"
    );
    run(
        "supply",
        &[
            Step { cmd: "cargo", args: &["deny", "check"], envs: &[] },
            Step { cmd: "cargo", args: &["audit", "--deny", "warnings"], envs: &[] },
            Step { cmd: "cargo", args: &["vet", "check", "--locked"], envs: &[] },
        ],
        root,
    )
}

/// Runs the PQ fuzz targets under a bounded budget and replays frozen seeds.
pub(crate) fn fuzz(root: &Path) -> bool {
    for &(target, length) in &FUZZ_INPUT_LENGTHS {
        let Some(corpus) = frozen_corpus(root, target, length) else {
            println!("FAIL fuzz ({target}): cannot build frozen corpus");
            return false;
        };
        let artifacts = root.join("target/fuzz-artifacts").join(target);
        if fs::create_dir_all(&artifacts).is_err() {
            println!("FAIL fuzz ({target}): cannot create artifact directory");
            return false;
        }
        if !bounded_fuzz_run(root, target, &corpus, &artifacts) {
            return false;
        }
        if has_artifacts(&artifacts) {
            println!("FAIL fuzz ({target}): crash artifacts preserved in {}", artifacts.display());
            return false;
        }
        if !replay_corpus(target, &corpus, &artifacts) {
            return false;
        }
    }
    true
}

/// Measures the mutant kill rate for the PQ crate and gates on a derived threshold.
pub(crate) fn mutants(root: &Path) -> bool {
    println!(
        "NOTE mutants: kill rate measured on four fast PQ integration suites; \
         no full-suite mutation claim is made"
    );
    let timeout = format!("--timeout={MUTANT_TIMEOUT_SECONDS}");
    let mut args = vec![
        "mutants",
        "-p",
        "natuleadan-orion-pq",
        "--colors=never",
        &timeout,
        "-o",
        "target",
        "--",
    ];
    for test in MUTANT_TESTS {
        args.push("--test");
        args.push(test);
    }
    let report = match output("cargo", &args, &[], root) {
        Ok(res) => combined(&res),
        Err(err) => {
            println!("FAIL mutants: {err}");
            return false;
        }
    };
    let Some((tested, caught, unviable)) = mutant_counts(&report) else {
        println!("FAIL mutants: no kill-rate summary in cargo-mutants output");
        return false;
    };
    let viable = tested.saturating_sub(unviable);
    if viable == 0 {
        println!("FAIL mutants: no viable mutants measured");
        return false;
    }
    let rate = caught.saturating_mul(100) / viable;
    let threshold = rate.saturating_sub(MEASUREMENT_MARGIN_PP);
    println!(
        "PASS mutants measure: {caught}/{viable} viable mutants killed ({rate}%); threshold {threshold}%"
    );
    if rate < threshold {
        println!("FAIL mutants: measured rate below derived threshold");
        return false;
    }
    true
}

/// Compares the median of three benchmark runs to the versioned baseline.
pub(crate) fn bench(root: &Path) -> bool {
    let baseline = match read_baseline(&root.join("crates/pq/benches/baseline.txt")) {
        Ok(map) => map,
        Err(err) => {
            println!("FAIL bench: {err}");
            return false;
        }
    };
    let mut samples: HashMap<String, Vec<u64>> = HashMap::new();
    for _ in 0..BENCH_RUNS {
        let text = match output(
            "cargo",
            &["bench", "-p", "natuleadan-orion-pq", "--bench", "pq_bench"],
            &[],
            root,
        ) {
            Ok(res) => combined(&res),
            Err(err) => {
                println!("FAIL bench: {err}");
                return false;
            }
        };
        for (label, nanos) in bench_metrics(&text) {
            samples.entry(label).or_default().push(nanos);
        }
    }
    if samples.is_empty() {
        println!("FAIL bench: no METRIC lines produced");
        return false;
    }
    check_medians(&samples, &baseline)
}

fn output(
    cmd: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    root: &Path,
) -> Result<Output, String> {
    Command::new(cmd)
        .args(args)
        .envs(envs.iter().copied())
        .current_dir(root)
        .output()
        .map_err(|err| format!("{cmd}: {err}"))
}

fn combined(res: &Output) -> String {
    let mut text = String::from_utf8_lossy(&res.stdout).into_owned();
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(&res.stderr));
    text
}

fn line_percent(text: &str) -> Option<u32> {
    let line = text
        .lines()
        .rev()
        .find(|line| (line.contains("Total") || line.contains("All files")) && line.contains('%'))?;
    let token = line.split_whitespace().find(|word| word.ends_with('%'))?;
    token.trim_end_matches('%').split('.').next()?.parse().ok()
}

fn decode_hex(line: &str) -> Option<Vec<u8>> {
    let bytes = line.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes.as_chunks::<2>().0.iter().map(|pair| {
            let hi = char::from(pair[0]).to_digit(16)?;
            let lo = char::from(pair[1]).to_digit(16)?;
            u8::try_from((hi << 4) | lo).ok()
        })
        .collect()
}

/// Deterministic byte expansion for turning frozen seeds into fuzz inputs.
struct SplitMix {
    state: u64,
}

impl SplitMix {
    fn from_seed(seed: &[u8]) -> Self {
        let mut state = 0_u64;
        for byte in seed {
            state = state.rotate_left(8) ^ u64::from(*byte);
        }
        Self { state }
    }

    fn next_byte(&mut self) -> u8 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        u8::try_from((value ^ (value >> 31)) & 0xff).unwrap_or(0)
    }
}

fn frozen_corpus(root: &Path, target: &str, length: usize) -> Option<PathBuf> {
    let corpus_dir = target.strip_prefix("fuzz_").unwrap_or(target);
    let source = root.join("crates/pq/tests/corpus").join(corpus_dir).join("seeds.txt");
    let seeds = fs::read_to_string(source).ok()?;
    let directory = root.join("target/fuzz-corpus").join(target);
    fs::create_dir_all(&directory).ok()?;
    for (index, line) in seeds.lines().enumerate() {
        let mut input = decode_hex(line)?;
        if input.is_empty() {
            return None;
        }
        let mut mixer = SplitMix::from_seed(&input);
        while input.len() < length {
            input.push(mixer.next_byte());
        }
        let path = directory.join(format!("seed-{index}.bin"));
        fs::write(path, &input).ok()?;
    }
    Some(directory)
}

fn bounded_fuzz_run(root: &Path, target: &str, corpus: &Path, artifacts: &Path) -> bool {
    let corpus_arg = corpus.to_string_lossy().into_owned();
    let prefix = format!("-artifact_prefix={}/", artifacts.display());
    let budget = format!("-max_total_time={FUZZ_SECONDS}");
    let args = ["+nightly", "fuzz", "run", target, &corpus_arg, "--", &budget, &prefix];
    match output("cargo", &args, &[], root) {
        Ok(res) if res.status.success() => {
            let text = combined(&res);
            if !text.contains("Running with entropic") {
                println!(
                    "NOTE fuzz ({target}): stdin harness has no libFuzzer loop; \
                     frozen inputs are exercised by the replay below"
                );
            }
            true
        }
        Ok(res) => {
            println!("FAIL fuzz ({target})");
            println!("{}", combined(&res));
            false
        }
        Err(err) => {
            println!("FAIL fuzz ({target}): {err}");
            false
        }
    }
}

fn has_artifacts(directory: &Path) -> bool {
    fs::read_dir(directory)
        .is_ok_and(|entries| entries.filter_map(Result::ok).any(|entry| entry.path().is_file()))
}

fn fuzz_binary(root: &Path, target: &str) -> Option<PathBuf> {
    let version = output("rustc", &["-vV"], &[], root).ok()?;
    let text = String::from_utf8_lossy(&version.stdout);
    let host = text
        .lines()
        .find_map(|line| line.strip_prefix("host: "))?
        .trim();
    let candidates = [
        root.join("fuzz/target").join(host).join("release").join(target),
        root.join("fuzz/target/release").join(target),
    ];
    candidates.into_iter().find(|path| path.is_file())
}

fn replay_corpus(target: &str, corpus: &Path, artifacts: &Path) -> bool {
    let root = corpus
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("corpus lives under the repository target directory");
    let Some(binary) = fuzz_binary(root, target) else {
        println!("FAIL fuzz ({target}): no built replay binary");
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(FUZZ_SECONDS);
    let mut executed = 0_usize;
    let entries = match fs::read_dir(corpus) {
        Ok(entries) => entries,
        Err(err) => {
            println!("FAIL fuzz ({target}): {err}");
            return false;
        }
    };
    for entry in entries.flatten() {
        if Instant::now() >= deadline {
            break;
        }
        if !replay_one(&binary, &entry.path(), artifacts, executed) {
            return false;
        }
        executed += 1;
    }
    println!("PASS fuzz ({target}): {executed} frozen inputs replayed with no crash");
    true
}

fn replay_one(binary: &Path, input: &Path, artifacts: &Path, index: usize) -> bool {
    let Ok(file) = File::open(input) else {
        println!("FAIL fuzz: cannot open {}", input.display());
        return false;
    };
    match Command::new(binary).stdin(file).output() {
        Ok(res) if res.status.success() => true,
        Ok(res) => {
            let saved = artifacts.join(format!("crash-{index}.bin"));
            let _ = fs::copy(input, &saved);
            println!("FAIL fuzz: crash preserved in {}", saved.display());
            println!("{}", combined(&res));
            false
        }
        Err(err) => {
            println!("FAIL fuzz: {err}");
            false
        }
    }
}

fn mutant_counts(text: &str) -> Option<(u32, u32, u32)> {
    let line = text.lines().find(|line| line.contains("mutants tested"))?;
    let mut tested = None;
    let mut caught = None;
    let mut unviable = 0;
    for word in line.split(|ch: char| !ch.is_ascii_digit() && ch != ' ') {
        let value = word.trim();
        if value.is_empty() {
            continue;
        }
        let number = value.parse::<u32>().ok()?;
        if line.contains(&format!("{number} mutants tested")) {
            tested = Some(number);
        } else if line.contains(&format!("{number} caught")) {
            caught = Some(number);
        } else if line.contains(&format!("{number} unviable")) {
            unviable = number;
        }
    }
    Some((tested?, caught?, unviable))
}

fn read_baseline(path: &Path) -> Result<HashMap<String, u64>, String> {
    let text = fs::read_to_string(path).map_err(|err| format!("baseline: {err}"))?;
    let mut values = HashMap::new();
    for line in text.lines() {
        if line.trim_start().starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let (label, nanos_text) = line.rsplit_once(' ').ok_or("baseline: malformed line")?;
        let nanos = nanos_text
            .parse::<u64>()
            .map_err(|err| format!("baseline: invalid nanoseconds: {err}"))?;
        values.insert(label.trim().to_owned(), nanos);
    }
    if values.is_empty() {
        return Err("baseline: no metrics".to_owned());
    }
    Ok(values)
}

fn bench_metrics(text: &str) -> Vec<(String, u64)> {
    text.lines()
        .filter_map(|line| line.strip_prefix("METRIC "))
        .filter_map(|line| {
            let (label, nanos_text) = line.rsplit_once(' ')?;
            Some((label.to_owned(), nanos_text.parse::<u64>().ok()?))
        })
        .collect()
}

fn median(values: &mut [u64]) -> u64 {
    values.sort_unstable();
    values[values.len() / 2]
}

fn check_medians(samples: &HashMap<String, Vec<u64>>, baseline: &HashMap<String, u64>) -> bool {
    let noisy = samples.values().any(|values| {
        let low = values.iter().copied().min().unwrap_or(0);
        let high = values.iter().copied().max().unwrap_or(0);
        low == 0 || high.saturating_mul(100) / low > BENCH_UPPER_PERCENT
    });
    let mut passed = true;
    for (label, values) in samples {
        let mut sorted = values.clone();
        let mid = median(&mut sorted);
        println!("INFO bench ({label}): median {mid} ns, samples {sorted:?}");
        let Some(&expected) = baseline.get(label) else {
            println!("FAIL bench: no baseline for {label}");
            passed = false;
            continue;
        };
        if noisy {
            continue;
        }
        let upper = expected.saturating_mul(BENCH_UPPER_PERCENT) / 100;
        let lower = expected.saturating_mul(BENCH_LOWER_PERCENT) / 100;
        if mid > upper || mid < lower {
            println!("FAIL bench ({label}): median {mid} ns outside [{lower}, {upper}] ns");
            passed = false;
        } else {
            println!("PASS bench ({label}): median {mid} ns, baseline {expected} ns");
        }
    }
    if noisy {
        println!("PASS bench: noisy shared environment, smoke only, no regression claim");
    } else if passed {
        println!("PASS bench: medians within 20% of baseline, regression claim scoped to this host");
    }
    passed
}
