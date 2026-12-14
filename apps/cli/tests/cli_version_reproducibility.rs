//! Deterministic output checks for `orion-cli version`.

use orion_cli::{InspectionSnapshot, execute, parse_args};

#[test]
fn cli_version_is_deterministic_and_free_of_host_paths_or_secrets() {
    let (cmd, format) = parse_args(&["version"]).expect("parse version");
    let snapshot = InspectionSnapshot::default();
    let mut first_buf = Vec::new();
    let mut second_buf = Vec::new();
    execute(&cmd, format, &snapshot, &mut first_buf).expect("first version execution");
    execute(&cmd, format, &snapshot, &mut second_buf).expect("second version execution");
    let first = String::from_utf8(first_buf).expect("utf8");
    let second = String::from_utf8(second_buf).expect("utf8");

    assert_eq!(first, second, "version output must be deterministic");
    assert!(
        first.contains(env!("CARGO_PKG_VERSION")),
        "version output must include package version"
    );
    assert!(!first.contains(concat!("/", "Users", "/")));
    assert!(!first.contains(concat!("C:", "\\")));
    assert!(!first.contains("SECRET"));
}
