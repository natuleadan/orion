//! Real compilation of generated ready bundles, artifacts and DDL entities.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use orion_gen::{
    DdlTable, ScaffoldBundleKind, ScaffoldKind, render_artifact, render_ddl_entity,
    render_scaffold_bundle,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_root(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("orion-gen-compile-{label}-{}-{id}", std::process::id()))
}

fn write_module(src: &Path, relative: &str, content: &str) {
    let path = src.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("module dir");
    }
    fs::write(path, content).expect("module source");
}

#[test]
fn generated_ready_bundles_artifacts_and_ddl_compile_against_workspace_crates() {
    let base = temp_root("all");
    let _ = fs::remove_dir_all(&base);
    let src = base.join("src");
    fs::create_dir_all(&src).expect("src dir");
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().expect("repo root");
    let repo_toml = repo.display().to_string().replace('\\', "/");
    let repo_toml = repo_toml.strip_prefix("//?/").unwrap_or(&repo_toml);
    fs::write(
        base.join("Cargo.toml"),
        format!(
            "[package]\nname = \"generated-contract\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
             [dependencies]\nnatuleadan-orion-contracts = {{ path = \"{repo_toml}/crates/contracts\", features = [\"std\"] }}\n\
             natuleadan-orion-auth = {{ path = \"{repo_toml}/crates/auth\", features = [\"std\"] }}\n\
             natuleadan-orion-security = {{ path = \"{repo_toml}/crates/security\", features = [\"std\"] }}\n\
             natuleadan-orion-crypto = {{ path = \"{repo_toml}/crates/crypto\", features = [\"std\"] }}\n\
             natuleadan-orion-server = {{ path = \"{repo_toml}/crates/server\", features = [\"rest\", \"resilience\"] }}\n"
        ),
    )
    .expect("manifest");

    let mut lib = String::from("//! Generated contract compilation surface.\n");
    for (kind, module) in [
        (ScaffoldBundleKind::Auth, "auth"),
        (ScaffoldBundleKind::BlobTransfer, "file_upload"),
        (ScaffoldBundleKind::Email, "email"),
    ] {
        let dir = kind.dir_name();
        for file in render_scaffold_bundle(kind).expect("ready bundle renders") {
            write_module(&src, &format!("{dir}/{}", file.file_name), &file.content);
        }
        let mod_name = match module {
            "auth" => "auth",
            "file_upload" => "file_upload",
            _ => "email",
        };
        let _ = writeln!(lib, "#[path = \"{dir}/mod.rs\"] pub mod {mod_name};");
    }

    for (index, kind) in [
        ScaffoldKind::Handler,
        ScaffoldKind::Service,
        ScaffoldKind::AccessGuard,
        ScaffoldKind::ErrorRecovery,
        ScaffoldKind::ValueTransform,
        ScaffoldKind::Interceptor,
        ScaffoldKind::ServiceProvider,
        ScaffoldKind::ParamAttribute,
        ScaffoldKind::Module,
    ]
    .into_iter()
    .enumerate()
    {
        let file = render_artifact(kind, "orders").expect("artifact renders");
        let name = format!("artifact_{index}");
        write_module(&src, &format!("{name}.rs"), &file.content);
        let _ = writeln!(lib, "pub mod {name};");
    }

    let table = DdlTable {
        name: String::from("orders"),
        columns: vec![orion_gen::DdlColumn {
            name: String::from("id"),
            sql_type: String::from("BIGINT"),
            rust_type: "i64",
            nullable: false,
            primary_key: true,
        }],
    };
    write_module(&src, "ddl_entity.rs", &render_ddl_entity(&table).expect("ddl entity renders"));
    lib.push_str("pub mod ddl_entity;\n");
    fs::write(src.join("lib.rs"), lib).expect("lib.rs");

    let status = std::process::Command::new(env!("CARGO"))
        .args(["check", "--quiet", "--manifest-path"])
        .arg(base.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(repo.join("target/gen-contract-check"))
        .status()
        .expect("cargo check spawns");
    let _ = fs::remove_dir_all(&base);
    assert!(status.success(), "generated ready bundles, artifacts and DDL entity compile");
}
