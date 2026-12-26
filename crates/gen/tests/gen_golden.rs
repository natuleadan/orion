//! Frozen golden fixture, adversarial validation, and `rustc` compile tests for `orion-gen`.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_gen::{
    DomainSpec, GenError, MAX_GENERATED_LINES, TARGET_MAX_LINES, TARGET_MIN_LINES, WARN_MAX_LINES,
    generate_to_dir, render_domain, render_domain_with_limit,
};

const GEN_LIB: &str = include_str!("../src/lib.rs");

fn generated<'a>(files: &'a [orion_gen::GeneratedFile], name: &str) -> &'a str {
    &files
        .iter()
        .find(|file| file.file_name == name)
        .expect("generated file")
        .content
}

#[test]
fn rendered_orders_domain_matches_frozen_golden_fixtures_byte_for_byte() {
    const {
        assert!(TARGET_MIN_LINES < TARGET_MAX_LINES);
        assert!(TARGET_MAX_LINES < WARN_MAX_LINES);
        assert!(WARN_MAX_LINES < MAX_GENERATED_LINES);
    }

    let spec = DomainSpec::new("orders");
    let first = render_domain(&spec).expect("first render");
    let second = render_domain(&spec).expect("second render");
    assert_eq!(first, second, "render must be deterministic");
    assert_eq!(first.len(), 8, "must emit mod.rs + 6 domain layer files + custom.rs");

    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/orders");
    for file in &first {
        let lines = file.content.lines().count();
        assert!(lines <= MAX_GENERATED_LINES, "{} exceeds {MAX_GENERATED_LINES}", file.file_name);
        let expected = fs::read_to_string(fixture_dir.join(file.file_name)).expect("golden fixture");
        assert_eq!(file.content, expected, "golden mismatch for {}", file.file_name);
    }
}

#[test]
fn rejects_invalid_domain_names_rust_keywords_and_unsafe_route_prefixes() {
    for bad_name in ["", "1orders", "Orders", "../evil", "a-b", "type", "match", "mod"] {
        assert!(
            matches!(render_domain(&DomainSpec::new(bad_name)), Err(GenError::InvalidDomainName(_))),
            "expected InvalidDomainName for '{bad_name}'"
        );
    }
    for bad_prefix in ["no-slash", "/orders\"; panic!(); \"", "/a\nb", "/a//b", "/a/../b"] {
        let spec = DomainSpec::new("orders").with_route_prefix(bad_prefix);
        assert!(
            matches!(render_domain(&spec), Err(GenError::InvalidRoutePrefix(_))),
            "expected InvalidRoutePrefix for '{bad_prefix}'"
        );
    }
}

#[test]
fn generate_to_dir_refuses_overwrite_and_compiles_with_rustc() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base = std::env::temp_dir().join(format!("natuleadan-orion-gen-test-{stamp}"));
    let _ = fs::remove_dir_all(&base);

    let spec = DomainSpec::new("billing_items").with_route_prefix("/v1/billing-items");
    let written = generate_to_dir(&spec, &base).expect("write");
    assert_eq!(written.len(), 8);
    assert!(matches!(generate_to_dir(&spec, &base), Err(GenError::AlreadyExists(_))));

    let lib_rs = base.join("lib.rs");
    fs::write(&lib_rs, "pub mod billing_items;\n").expect("write lib.rs");
    // The generated DTO schema descriptors reference `orion_contracts`;
    // build that zero-dependency crate as an rlib for the bare-rustc check.
    let contracts_rlib = base.join("liborion_contracts.rlib");
    let entry_point = Path::new(env!("CARGO_MANIFEST_DIR")).join("../contracts/src/lib.rs");
    let contracts_status = Command::new("rustc")
        .args(["--edition", "2024", "--crate-type", "rlib", "--crate-name", "orion_contracts", "-o"])
        .arg(&contracts_rlib)
        .arg(&entry_point)
        .status()
        .expect("run rustc for contracts");
    assert!(contracts_status.success(), "natuleadan-orion-contracts rlib must build");
    let rlib = base.join("libbilling_check.rlib");
    let status = Command::new("rustc")
        .args(["--edition", "2024", "--crate-type", "lib", "-o"])
        .arg(&rlib)
        .arg(format!("--extern=orion_contracts={}", contracts_rlib.display()))
        .arg(&lib_rs)
        .status()
        .expect("run rustc");
    assert!(status.success(), "generated scaffold must compile cleanly with rustc");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn generate_to_dir_rolls_back_partial_writes_on_collision() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base = std::env::temp_dir().join(format!("natuleadan-orion-gen-rollback-{stamp}"));
    let _ = fs::remove_dir_all(&base);
    let domain_dir = base.join("billing_items");
    fs::create_dir_all(&domain_dir).expect("mkdir domain");
    let preexisting = domain_dir.join("custom.rs");
    fs::write(&preexisting, "// preexisting marker\n").expect("seed custom.rs");

    let spec = DomainSpec::new("billing_items").with_route_prefix("/v1/billing-items");
    let result = generate_to_dir(&spec, &base);
    assert!(
        matches!(result, Err(GenError::AlreadyExists(_))),
        "collision on the last rendered file must fail: {result:?}"
    );
    let remaining: Vec<String> = fs::read_dir(&domain_dir)
        .expect("read domain dir")
        .filter_map(|entry| entry.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect();
    assert_eq!(remaining, vec![String::from("custom.rs")], "partial writes rolled back");
    assert_eq!(
        fs::read_to_string(&preexisting).expect("read marker"),
        "// preexisting marker\n",
        "preexisting file untouched"
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn generator_uses_atomic_create_new_without_existence_probe() {
    let start = GEN_LIB.find("pub fn generate_to_dir").expect("generate_to_dir");
    let tail = &GEN_LIB[start..];
    let opening = tail.find('{').expect("opening brace");
    let mut depth = 0_usize;
    let mut closing = None;
    for (offset, character) in tail[opening..].char_indices() {
        match character {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    closing = Some(opening + offset);
                    break;
                }
            }
            _ => {}
        }
    }
    let gen_lib_body = &tail[..closing.expect("closing brace")];
    assert!(gen_lib_body.contains("create_new(true)") && !gen_lib_body.contains("target.exists()"));
}

#[test]
fn configurable_line_limit_rejects_with_exact_fields() {
    let error = render_domain_with_limit(&DomainSpec::new("orders"), 7)
        .expect_err("limit must fire");
    if let GenError::LineLimitExceeded { file, lines, max } = &error {
        assert_eq!((*file, *lines, *max), ("mod.rs", 10, 7));
    } else {
        panic!("unexpected error: {error:?}");
    }
    assert!(render_domain_with_limit(
        &DomainSpec::new("orders"),
        MAX_GENERATED_LINES
    )
    .is_ok());
}

#[test]
fn custom_domain_name_and_route_prefix_appear_in_generated_content() {
    let files = render_domain(
        &DomainSpec::new("billing_items").with_route_prefix("/v1/billing-items"),
    )
    .expect("render");
    let controller = generated(&files, "controller.rs");
    assert!(controller.contains("BillingItems"));
    assert!(controller.contains("/v1/billing-items"));
    assert!(!controller.contains("Orders"));
    assert!(!controller.contains("/orders"));
    assert!(generated(&files, "module.rs").contains("BillingItems"));
}

#[test]
fn invoices_domain_uses_its_own_identity_without_prefix() {
    let files = render_domain(&DomainSpec::new("invoices")).expect("render");
    let controller = generated(&files, "controller.rs");
    assert!(controller.contains("Invoices"));
    assert!(controller.contains("/invoices"));
    assert!(!controller.contains("Orders"));
    assert_eq!(files.len(), 8);
}

#[test]
fn generated_controller_does_not_import_the_repository() {
    let files = render_domain(&DomainSpec::new("billing_items")).expect("render");
    let controller = generated(&files, "controller.rs");
    assert!(!controller.lines().any(|line| line.contains("repository")));
    let service = generated(&files, "service.rs");
    assert!(service.lines().any(|line| line.contains("repository")));
}

#[test]
fn concurrent_generation_has_exactly_one_owner() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base = std::env::temp_dir().join(format!("natuleadan-orion-gen-concurrent-{stamp}"));
    let _ = fs::remove_dir_all(&base);
    let spec = DomainSpec::new("concurrent_items");
    let barrier = Arc::new(Barrier::new(4));
    let spec_ref = &spec;
    let base_ref = &base;
    let outcomes = thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..4 {
            let barrier = Arc::clone(&barrier);
            handles.push(scope.spawn(move || {
                barrier.wait();
                generate_to_dir(spec_ref, base_ref)
            }));
        }
        handles
            .into_iter()
            .map(|handle| handle.join().expect("worker"))
            .collect::<Vec<_>>()
    });
    assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|result| matches!(result, Err(GenError::AlreadyExists(_))))
            .count(),
        3
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn gen_error_source_chains_io_and_nothing_else() {
    use std::error::Error as _;
    let io_err = GenError::from(std::io::Error::other("boom"));
    assert!(io_err.source().is_some());
    assert!(GenError::InvalidDomainName("x".to_owned()).source().is_none());
}

#[test]
fn regeneration_overwrites_generated_files_and_preserves_custom() {
    use orion_gen::regenerate_to_dir;

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base = std::env::temp_dir().join(format!("natuleadan-orion-gen-regen-{stamp}"));
    let _ = fs::remove_dir_all(&base);
    let spec = DomainSpec::new("invoices");

    let first = generate_to_dir(&spec, &base).expect("first generation");
    assert_eq!(first.len(), 8, "first generation writes generated files plus custom.rs");

    let domain_dir = base.join("invoices");
    // Hand-write into the custom file and vandalize a generated file.
    let custom_path = domain_dir.join("custom.rs");
    let hand_written = "// hand-written extension\npub const HAND_MADE: u32 = 42;\n";
    fs::write(&custom_path, hand_written).expect("hand edit");
    fs::write(domain_dir.join("entity.rs"), "// vandalized\n").expect("vandalize");

    let regenerated = regenerate_to_dir(&spec, &base).expect("regeneration succeeds");
    assert_eq!(regenerated.len(), 7, "custom.rs preserved, not rewritten");
    assert!(
        !regenerated.iter().any(|path| path.ends_with("custom.rs")),
        "custom path excluded from written set"
    );
    assert_eq!(
        fs::read_to_string(&custom_path).expect("read custom"),
        hand_written,
        "hand-written custom file survives regeneration byte-for-byte"
    );
    let fresh = render_domain(&spec).expect("render");
    let entity_now = fs::read_to_string(domain_dir.join("entity.rs")).expect("read entity");
    assert_eq!(
        entity_now,
        generated(&fresh, "entity.rs"),
        "generated files are refreshed to the new render"
    );

    // Regenerating again still preserves the custom file.
    let again = regenerate_to_dir(&spec, &base).expect("second regeneration");
    assert_eq!(again.len(), 7);
    assert_eq!(fs::read_to_string(&custom_path).expect("read custom"), hand_written);

    let _ = fs::remove_dir_all(&base);
}
