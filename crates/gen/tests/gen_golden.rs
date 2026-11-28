//! Frozen golden fixture, adversarial validation, and `rustc` compile tests for `orion-gen`.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_gen::{
    DomainSpec, GenError, MAX_GENERATED_LINES, TARGET_MAX_LINES, TARGET_MIN_LINES, WARN_MAX_LINES,
    generate_to_dir, render_domain,
};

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
    assert_eq!(first.len(), 7, "must emit mod.rs + 6 domain layer files");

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
    let base = std::env::temp_dir().join(format!("orion-gen-test-{stamp}"));
    let _ = fs::remove_dir_all(&base);

    let spec = DomainSpec::new("billing_items").with_route_prefix("/v1/billing-items");
    let written = generate_to_dir(&spec, &base).expect("write");
    assert_eq!(written.len(), 7);
    assert!(matches!(generate_to_dir(&spec, &base), Err(GenError::AlreadyExists(_))));

    let lib_rs = base.join("lib.rs");
    fs::write(&lib_rs, "pub mod billing_items;\n").expect("write lib.rs");
    let rlib = base.join("libbilling_check.rlib");
    let status = Command::new("rustc")
        .args(["--edition", "2024", "--crate-type", "lib", "-o"])
        .arg(&rlib)
        .arg(&lib_rs)
        .status()
        .expect("run rustc");
    assert!(status.success(), "generated scaffold must compile cleanly with rustc");

    let _ = fs::remove_dir_all(&base);
}
