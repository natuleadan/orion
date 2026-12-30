//! Architecture boundary tests verifying crate isolation, DAG layers, and lint locks.
use std::fs;
use std::path::{Path, PathBuf};
#[path = "architecture/support.rs"]
mod support;
use support::{
    collect_rs_files, parse_all_dependency_names, parse_dependencies, parse_package_name,
};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}
fn crate_tier(name: &str) -> Option<u8> {
    match name {
        "natuleadan-orion-contracts" | "natuleadan-orion-crypto" => Some(0),
        "natuleadan-orion-codec" | "natuleadan-orion-wire" | "natuleadan-orion-pq" => Some(1),
        "natuleadan-orion-auth" | "natuleadan-orion-security" | "natuleadan-orion-resilience" => Some(2),
        "natuleadan-orion-runtime" | "natuleadan-orion-data" | "natuleadan-orion-embedded" => Some(3),
        "natuleadan-orion-transport-rest"
        | "natuleadan-orion-transport-wss"
        | "natuleadan-orion-transport-grpc"
        | "natuleadan-orion-transport-h3" => Some(4),
        "natuleadan-orion-mux" | "natuleadan-orion-client" | "natuleadan-orion-adapters" | "natuleadan-orion-server" | "natuleadan-orion-harness" => Some(5),
        "natuleadan-orion-gen" | "natuleadan-orion-xtask" | "xtask" | "natuleadan-orion-cli" => Some(6),
        _ => None,
    }
}
#[test]
fn hexagonal_dag_and_layer_rules_hold() {
    let root = workspace_root();
    let root_manifest =
        fs::read_to_string(root.join("Cargo.toml")).expect("read workspace Cargo.toml");
    assert!(
        root_manifest.contains("exclude = [\"crates/lint-fixture\", \"fuzz\"]"),
        "workspace Cargo.toml must exclude lint-fixture and fuzz"
    );
    let mut crate_paths: Vec<PathBuf> = Vec::new();
    for base in ["crates", "apps"] {
        let entries = fs::read_dir(root.join(base)).expect("read workspace member directory");
        for entry in entries.flatten() {
            crate_paths.push(entry.path());
        }
    }
    for crate_path in crate_paths {
        if !crate_path.is_dir() {
            continue;
        }
        let dir_name = crate_path.file_name().unwrap_or_default();
        if dir_name == "lint-fixture" {
            continue;
        }
        let manifest_path = crate_path.join("Cargo.toml");
        if !manifest_path.exists() {
            continue;
        }
        let manifest = fs::read_to_string(&manifest_path).expect("read crate Cargo.toml");
        let pkg_name = parse_package_name(&manifest).expect("package name in Cargo.toml");
        let Some(pkg_tier) = crate_tier(&pkg_name) else {
            panic!("unclassified crate in workspace: {pkg_name}");
        };
        for (dep, _optional, _spec) in parse_dependencies(&manifest) {
            assert!(
                dep != "xtask" && dep != "natuleadan-orion-xtask" && dep != "natuleadan-orion-lint-fixture",
                "{pkg_name} must never depend on {dep}"
            );
            if pkg_name == "natuleadan-orion-runtime" {
                assert_ne!(dep, "natuleadan-orion-wire", "natuleadan-orion-runtime must never depend on orion-wire");
            }
            if let Some(dep_tier) = crate_tier(&dep) {
                assert!(
                    dep_tier <= pkg_tier,
                    "DAG violation: {pkg_name} (tier {pkg_tier}) depends on higher tier {dep} (tier {dep_tier})"
                );
            }
        }
        let mut rs_files = Vec::new();
        collect_rs_files(&crate_path.join("src"), &mut rs_files);
        for rs_file in rs_files {
            let src = fs::read_to_string(&rs_file).expect("read crate source file");
            assert!(
                !src.contains("to_ne_bytes") && !src.contains("from_ne_bytes"),
                "native-endian byte conversion forbidden in {}",
                rs_file.display()
            );
        }
    }
}
#[test]
fn whitelist_dependencies_and_anti_olla_rest_profile() {
    let allowed_external = [
        "tokio",
        "hyper",
        "http",
        "http-body",
        "bytes",
        "rustls",
        "tokio-rustls",
        "rustls-pki-types",
        "miniz_oxide",
        "argon2",
        "quinn",
        "h3",
        "h3-quinn",
        "socket2",
        "p12",
    ];
    let crates_dir = workspace_root().join("crates");
    let mut manifest_paths: Vec<PathBuf> = Vec::new();
    for base in ["crates", "apps"] {
        for entry in fs::read_dir(workspace_root().join(base)).expect("read member dir").flatten() {
            manifest_paths.push(entry.path());
        }
    }
    for crate_path in manifest_paths {
        if !crate_path.is_dir()
            || crate_path.file_name().is_some_and(|n| n == "lint-fixture")
        {
            continue;
        }
        let manifest_path = crate_path.join("Cargo.toml");
        if !manifest_path.exists() {
            continue;
        }
        let manifest = fs::read_to_string(&manifest_path).expect("read crate Cargo.toml");
        let pkg_name = parse_package_name(&manifest).expect("package name");
        for dep in parse_all_dependency_names(&manifest) {
            assert!(
                pkg_name == "natuleadan-orion-cli" || dep != "natuleadan-orion-cli",
                "{pkg_name} must never depend on orion-cli (cli is outside the product DAG)"
            );
        }
        for (dep, _optional, spec) in parse_dependencies(&manifest) {
            if !dep.starts_with("natuleadan-orion-") {
                assert!(
                    allowed_external.contains(&dep.as_str()),
                    "{pkg_name} depends on non-whitelisted external crate: {dep}"
                );
                assert!(
                    spec.contains("\"="),
                    "{pkg_name} external dependency {dep} must use exact '=' version pin, got: {spec}"
                );
            }
        }
    }
    let rest_manifest = crates_dir.join("transport-rest/Cargo.toml");
    if rest_manifest.exists() {
        let content = fs::read_to_string(rest_manifest).expect("read transport-rest Cargo.toml");
        let forbidden_rest_deps = [
            "natuleadan-orion-wire",
            "natuleadan-orion-embedded",
            "natuleadan-orion-auth",
            "natuleadan-orion-transport-wss",
            "natuleadan-orion-transport-grpc",
            "natuleadan-orion-transport-h3",
            "natuleadan-orion-data",
        ];
        for (dep, _optional, _spec) in parse_dependencies(&content) {
            assert!(
                !forbidden_rest_deps.contains(&dep.as_str()),
                "transport-rest must never depend on {dep}"
            );
        }
    }
    let server_manifest = crates_dir.join("server/Cargo.toml");
    let content = fs::read_to_string(&server_manifest).expect("read server Cargo.toml");
    assert!(
        content.contains("default = []"),
        "natuleadan-orion-server must keep default = [] minimal feature set"
    );
}
#[test]
fn workspace_locks_immutable_lint_policy() {
    let root_manifest = workspace_root().join("Cargo.toml");
    let content = fs::read_to_string(root_manifest).expect("read workspace Cargo.toml");
    assert!(
        !content.contains("unsafe_code = \"warn\"") && !content.contains("unsafe_code = \"allow\""),
        "unsafe_code must never be weakened to warn or allow"
    );
    let required_entries = [
        "rust-version = \"1.88\"",
        "unsafe_code = \"forbid\"",
        "unsafe_op_in_unsafe_fn = \"warn\"",
        "missing_debug_implementations = \"warn\"",
        "missing_docs = \"warn\"",
        "unreachable_pub = \"warn\"",
        "rust_2018_idioms = { level = \"warn\", priority = -1 }",
        "all = { level = \"warn\", priority = -1 }",
        "pedantic = { level = \"warn\", priority = -1 }",
        "unwrap_used = \"warn\"",
        "expect_used = \"allow\"",
        "panic_in_result_fn = \"warn\"",
        "missing_panics_doc = \"warn\"",
        "missing_errors_doc = \"warn\"",
        "missing_assert_message = \"warn\"",
        "allow_attributes = \"warn\"",
        "allow_attributes_without_reason = \"warn\"",
        "undocumented_unsafe_blocks = \"warn\"",
        "multiple_unsafe_ops_per_block = \"warn\"",
        "module_name_repetitions = \"allow\"",
        "must_use_candidate = \"allow\"",
        "needless_pass_by_value = \"warn\"",
        "module_inception = \"allow\"",
        "enum_glob_use = \"allow\"",
        "fn_params_excessive_bools = \"warn\"",
        "struct_excessive_bools = \"warn\"",
        "clone_on_ref_ptr = \"warn\"",
        "redundant_clone = \"warn\"",
        "rc_buffer = \"warn\"",
        "exhaustive_enums = \"warn\"",
        "string_add = \"warn\"",
        "wildcard_imports = \"warn\"",
        "dbg_macro = \"warn\"",
        "todo = \"warn\"",
        "print_stdout = \"warn\"",
        "print_stderr = \"warn\"",
        "as_conversions = \"warn\"",
        "cast_possible_truncation = \"warn\"",
        "cast_sign_loss = \"warn\"",
        "missing_copy_implementations = \"warn\"",
        "trivial_casts = \"warn\"",
        "trivial_numeric_casts = \"warn\"",
        "meta_variable_misuse = \"warn\"",
        "unused_lifetimes = \"warn\"",
        "unused_import_braces = \"warn\"",
        "non_ascii_idents = \"warn\"",
        "[workspace.lints.rustdoc]",
        "broken_intra_doc_links = \"warn\"",
        "private_intra_doc_links = \"warn\"",
        "missing_crate_level_docs = \"warn\"",
        "private_doc_tests = \"warn\"",
        "invalid_codeblock_attributes = \"warn\"",
        "invalid_rust_codeblocks = \"warn\"",
        "invalid_html_tags = \"warn\"",
        "bare_urls = \"warn\"",
        "redundant_explicit_links = \"warn\"",
        "unescaped_backticks = \"warn\"",
        "unimplemented = \"warn\"",
        "map_err_ignore = \"warn\"",
        "get_unwrap = \"warn\"",
        "unwrap_in_result = \"warn\"",
        "fallible_impl_from = \"warn\"",
        "derive_partial_eq_without_eq = \"warn\"",
        "same_name_method = \"warn\"",
        "partial_pub_fields = \"warn\"",
        "rest_pat_in_fully_bound_structs = \"warn\"",
        "empty_structs_with_brackets = \"warn\"",
        "empty_enum_variants_with_brackets = \"warn\"",
        "rc_mutex = \"warn\"",
        "mutex_atomic = \"warn\"",
        "mutex_integer = \"warn\"",
        "mem_forget = \"warn\"",
        "lossy_float_literal = \"warn\"",
        "negative_feature_names = \"warn\"",
        "redundant_feature_names = \"warn\"",
        "wildcard_dependencies = \"warn\"",
    ];
    for entry in required_entries {
        assert!(
            content.contains(entry),
            "workspace Cargo.toml missing required lint policy entry: {entry}"
        );
    }
}
#[test]
fn workspace_locks_clippy_toml() {
    let clippy_toml = workspace_root().join("clippy.toml");
    assert!(clippy_toml.exists(), "workspace clippy.toml must exist");
    let content = fs::read_to_string(clippy_toml).expect("read workspace clippy.toml");
    let required_entries = [
        "max-fn-params-bools = 0",
        "disallowed-methods",
        "to_ne_bytes",
        "from_ne_bytes",
        "allow-unwrap-in-tests = true",
        "allow-expect-in-tests = true",
        "allow-print-in-tests = true",
    ];
    for entry in required_entries {
        assert!(
            content.contains(entry),
            "clippy.toml missing required policy setting: {entry}"
        );
    }
}
#[test]
fn xtask_locks_doc_and_doctest_gates() {
    let main_rs = workspace_root().join("crates/xtask/src/main.rs");
    let content = fs::read_to_string(main_rs).expect("read xtask main.rs");
    for token in [
        "\"-D warnings\"",
        "RUSTDOCFLAGS",
        "\"--doc\"",
        "\"--all-features\"",
        "\"--no-deps\"",
    ] {
        assert!(
            content.contains(token),
            "xtask validate must keep gate token: {token}"
        );
    }
    assert!(
        !content.contains("cargo fmt") && !content.contains("\"fmt\""),
        "formatters must never run in xtask validate"
    );
}
#[test]
fn lints_dir_mirrors_wired_policy() {
    let root = workspace_root();
    let wired_clippy = fs::read(root.join("clippy.toml")).expect("read wired clippy.toml");
    let canonical_clippy =
        fs::read(root.join("lints/clippy.toml")).expect("read lints/clippy.toml");
    assert_eq!(
        canonical_clippy, wired_clippy,
        "lints/clippy.toml must mirror root clippy.toml byte for byte"
    );
    let wired_manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    let canonical = fs::read_to_string(root.join("lints/lints.toml")).expect("read lints.toml");
    let mut checked = 0_usize;
    for line in canonical.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        assert!(
            wired_manifest.contains(line),
            "lints/lints.toml entry missing from workspace Cargo.toml: {line}"
        );
        checked += 1;
    }
    assert!(checked > 60, "lints/lints.toml must hold the full lint table");
    let mut in_workspace_lints = false;
    for line in wired_manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_workspace_lints = line.starts_with("[workspace.lints");
            continue;
        }
        if !in_workspace_lints
            || line.is_empty()
            || line.starts_with('#')
            || !(line.contains("= \"warn\"")
                || line.contains("= \"forbid\"")
                || line.contains("= \"allow\""))
        {
            continue;
        }
        assert!(
            canonical.contains(line),
            "workspace Cargo.toml lint missing from lints/lints.toml: {line}"
        );
    }
}
#[test]
fn fuzz_targets_and_corpora_are_in_sync() {
    let root = workspace_root();
    let fuzz_lib = fs::read_to_string(root.join("fuzz/src/lib.rs")).expect("fuzz/src/lib.rs");
    let fuzz_toml = fs::read_to_string(root.join("fuzz/Cargo.toml")).expect("fuzz/Cargo.toml");
    assert!(
        fuzz_lib.contains("EXPECTED_TARGET_COUNT: usize = 26"),
        "fuzz/src/lib.rs must declare 26 active targets"
    );
    let expected = [
        ("fuzz_json_parser", "crates/codec/tests/corpus/json"),
        ("fuzz_toml_parser", "crates/codec/tests/corpus/toml"),
        ("fuzz_gzip_inflate", "crates/codec/tests/corpus/gzip"),
        ("fuzz_sse_decoder", "crates/codec/tests/corpus/sse"),
        ("fuzz_wire_reassembler", "crates/wire/tests/corpus/reassembler"),
        ("fuzz_aead_blob", "crates/crypto/tests/corpus/aead"),
        ("fuzz_jwt_verify", "crates/auth/tests/corpus/jwt"),
        ("fuzz_ssrf_url", "crates/security/tests/corpus/ssrf"),
        ("fuzz_rest_extractors", "crates/transport-rest/tests/corpus/extractors"),
        ("fuzz_wss_frames", "crates/transport-wss/tests/corpus/frames"),
        ("fuzz_grpc_frames", "crates/transport-grpc/tests/corpus/frames"),
        ("fuzz_grpc_gateway", "crates/transport-grpc/tests/corpus/gateway"),
        ("fuzz_mux_preface", "crates/mux/tests/corpus/mux"),
        ("fuzz_cron_expr", "crates/runtime/tests/corpus/cron"),
        ("fuzz_h3_frames", "crates/transport-h3/tests/corpus/h3"),
        ("fuzz_mcp_jsonrpc", "crates/adapters/tests/corpus/mcp"),
        ("fuzz_multipart", "crates/transport-rest/tests/corpus/multipart"),
        ("fuzz_post_sse", "crates/transport-rest/tests/corpus/post_sse"),
        ("fuzz_presign_url", "crates/transport-rest/tests/corpus/presign"),
        ("fuzz_webhook_verify", "crates/security/tests/corpus/webhook"),
        ("fuzz_dsa_decode", "crates/pq/tests/corpus/dsa_decode"),
        ("fuzz_mlkem_decap", "crates/pq/tests/corpus/mlkem_decap"),
        ("fuzz_xwing_decap", "crates/pq/tests/corpus/xwing_decap"),
        ("fuzz_slh_verify", "crates/pq/tests/corpus/slh_verify"),
        ("fuzz_hybrid_hello", "crates/wire/tests/corpus/hybrid_hello"),
        ("fuzz_x25519_exchange", "crates/pq/tests/corpus/x25519_exchange"),
    ];
    assert_eq!(expected.len(), 26, "tripwire must enumerate 26 pairs");
    assert_eq!(
        fuzz_lib.matches("\"fuzz_").count(),
        26,
        "ACTIVE_TARGETS must declare 26 unique names"
    );
    let bin_names: Vec<&str> = fuzz_toml
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("name = \"")
                .and_then(|name| name.strip_suffix('"'))
        })
        .filter(|name| name.starts_with("fuzz_"))
        .collect();
    assert_eq!(bin_names.len(), 26, "fuzz/Cargo.toml must declare 26 bins");
    let mut unique_bins = bin_names.clone();
    unique_bins.sort_unstable();
    unique_bins.dedup();
    assert_eq!(unique_bins.len(), 26, "fuzz bin names must be unique");
    for (bin, corpus_rel) in expected {
        assert!(fuzz_lib.contains(bin), "fuzz/src/lib.rs missing {bin}");
        assert!(fuzz_toml.contains(bin), "fuzz/Cargo.toml missing {bin}");
        assert!(
            root.join("fuzz/fuzz_targets").join(format!("{bin}.rs")).is_file(),
            "missing fuzz target file for {bin}"
        );
        assert!(
            root.join(corpus_rel).is_dir(),
            "missing corpus directory {corpus_rel}"
        );
    }
}
#[test]
fn h3_default_features_isolate_ring_and_quinn() {
    let h3_toml = fs::read_to_string(workspace_root().join("crates/transport-h3/Cargo.toml"))
        .expect("transport-h3 Cargo.toml");
    assert!(h3_toml.contains("default = []"), "transport-h3 must keep default = []");
    for (dep, _optional, spec) in parse_dependencies(&h3_toml) {
        if matches!(dep.as_str(), "quinn" | "h3" | "h3-quinn") {
            assert!(
                spec.contains("optional = true"),
                "transport-h3 dependency {dep} must be optional = true"
            );
        }
    }
}
#[test]
fn grpc_outbound_transport_declares_send_sync_clock() {
    let src = fs::read_to_string(workspace_root().join("crates/transport-grpc/src/stream.rs"))
        .expect("stream.rs");
    assert!(
        src.contains("(dyn MonotonicClockPort + Send + Sync)"),
        "injected clock must be Send + Sync"
    );
    assert!(
        src.contains("impl OutboundGrpcPort for LocalGrpcTransport"),
        "outbound transport must keep its port implementation"
    );
}
