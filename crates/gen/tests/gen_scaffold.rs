//! Scaffold, artifact, and ready-resource generation tests.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use orion_gen::{
    AppSpec, ScaffoldKind, GenError, ScaffoldBundleKind, generate_app_to_dir,
    generate_artifact_to_dir, generate_ready_to_dir, render_app, render_artifact,
    render_scaffold_bundle,
};

fn temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let unique = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir()
        .join(format!("natuleadan-orion-gen-output-{}-{label}-{unique}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn app_scaffold_renders_and_writes_a_servable_tree() {
    let files = render_app(&AppSpec::new("shop")).expect("app renders");
    let names: Vec<&str> = files.iter().map(|f| f.file_name).collect();
    assert_eq!(names, ["src/main.rs", "src/lib.rs", "src/app.rs", "README.md", "Cargo.toml"]);
    let main_rs = files.iter().find(|f| f.file_name == "src/main.rs").expect("main").content.clone();
    assert!(main_rs.contains("build_app"), "main wires the generated app: {main_rs}");
    assert!(main_rs.contains("RuntimeTuning::default().build_runtime()"), "main builds the tuned runtime: {main_rs}");
    let app_rs = files.iter().find(|f| f.file_name == "src/app.rs").expect("app").content.clone();
    assert!(app_rs.contains("AppBuilder::default()"), "app.rs uses the builder: {app_rs}");
    let cargo = files.iter().find(|f| f.file_name == "Cargo.toml").expect("cargo").content.clone();
    assert!(!cargo.contains("tokio"), "template manifest keeps no direct runtime crate: {cargo}");

    let base = temp_dir("app");
    let written = generate_app_to_dir(&AppSpec::new("shop"), &base).expect("app writes");
    assert_eq!(written.len(), 5, "five scaffold files written");
    assert!(base.join("shop/Cargo.toml").exists(), "manifest written");
    assert!(matches!(
        generate_app_to_dir(&AppSpec::new("shop"), &base),
        Err(GenError::AlreadyExists(_))
    ), "second generation refuses to overwrite");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn artifacts_render_one_file_per_kind_and_reject_bad_names() {
    for kind in [
        ScaffoldKind::Handler,
        ScaffoldKind::Service,
        ScaffoldKind::AccessGuard,
        ScaffoldKind::ErrorRecovery,
        ScaffoldKind::ValueTransform,
        ScaffoldKind::Interceptor,
        ScaffoldKind::ServiceProvider,
        ScaffoldKind::ParamAttribute,
        ScaffoldKind::Module,
    ] {
        let file = render_artifact(kind, "orders").expect("artifact renders");
        assert_eq!(file.file_name, kind.file_name(), "kind {kind:?} names its file");
        assert!(file.content.lines().count() > 3, "template for {kind:?} is substantive");
    }
    let guard = render_artifact(ScaffoldKind::AccessGuard, "admin_only").expect("guard renders");
    assert!(guard.content.contains("AdminOnlyAccessGuard"), "pascal name applied: {}", guard.content);
    assert!(matches!(
        render_artifact(ScaffoldKind::AccessGuard, "NotSnake"),
        Err(GenError::InvalidDomainName(_))
    ), "invalid artifact names are rejected");
    assert_eq!(ScaffoldKind::parse("access-guard"), Some(ScaffoldKind::AccessGuard));
    assert_eq!(ScaffoldKind::parse("bogus"), None);
    assert_eq!(ScaffoldKind::parse("controller"), None, "non-catalog alias names are not accepted");
    assert_eq!(ScaffoldKind::parse("middleware"), None);

    let out = temp_dir("artifact");
    let written = generate_artifact_to_dir(ScaffoldKind::ValueTransform, "trimmed", &out).expect("artifact writes");
    assert_eq!(written.len(), 1, "one artifact file written");
    assert!(out.join("pipe.rs").exists(), "artifact lands in the output dir");
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn ready_resources_render_their_trees_and_write() {
    let auth = render_scaffold_bundle(ScaffoldBundleKind::Auth).expect("auth renders");
    let auth_names: Vec<&str> = auth.iter().map(|f| f.file_name).collect();
    assert_eq!(auth_names, ["mod.rs", "service.rs", "guard.rs", "dto.rs"]);
    let service = auth.iter().find(|f| f.file_name == "service.rs").expect("service").content.clone();
    assert!(service.contains("verify_bearer_credential"), "auth service delegates to the router: {service}");

    let email = render_scaffold_bundle(ScaffoldBundleKind::Email).expect("email renders");
    let email_service = email.iter().find(|f| f.file_name == "service.rs").expect("service").content.clone();
    assert!(email_service.contains("MailTransportPort"), "email service uses the port: {email_service}");

    let upload = render_scaffold_bundle(ScaffoldBundleKind::BlobTransfer).expect("upload renders");
    let upload_service = upload.iter().find(|f| f.file_name == "service.rs").expect("service").content.clone();
    assert!(upload_service.contains("UPLOAD_NAME_INVALID"), "upload names are sanitized: {upload_service}");
    let upload_names: Vec<&str> = upload.iter().map(|f| f.file_name).collect();
    assert_eq!(
        upload_names,
        ["mod.rs", "service.rs", "storage/mod.rs", "storage/local.rs", "storage/cloud.rs"],
        "storage adapter files render beside the upload service"
    );
    let storage_mod = upload.iter().find(|f| f.file_name == "storage/mod.rs").expect("storage mod").content.clone();
    assert!(storage_mod.contains("trait BlobStorePort"), "generic storage trait renders: {storage_mod}");
    assert!(storage_mod.contains("BLOB_BACKEND"), "adapter selector renders: {storage_mod}");
    let cloud = upload.iter().find(|f| f.file_name == "storage/cloud.rs").expect("cloud adapter").content.clone();
    assert!(cloud.contains("STORAGE_CLOUD_TEMPLATE"), "cloud adapter is an honest starting point: {cloud}");

    let base = temp_dir("ready");
    let written = generate_ready_to_dir(ScaffoldBundleKind::Auth, &base).expect("ready writes");
    assert_eq!(written.len(), 4, "auth tree written");
    assert!(base.join("auth/mod.rs").exists(), "ready tree lands under its kind directory");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn generated_app_compiles_against_the_workspace_crates() {
    let base = temp_dir("appcompile");
    generate_app_to_dir(&AppSpec::new("shop"), &base).expect("app writes");
    let manifest = base.join("shop/Cargo.toml");
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root resolves");
    let mut text = std::fs::read_to_string(&manifest).expect("manifest reads");
    // Windows canonicalize yields a verbatim UNC path (`\\?\D:\...`) whose
    // backslashes are invalid escapes inside a TOML basic string; rewrite
    // the repo path with forward slashes and no UNC prefix.
    let repo_toml = repo.display().to_string().replace('\\', "/");
    let repo_toml = repo_toml.strip_prefix("//?/").unwrap_or(&repo_toml);
    text = text.replace(
        "natuleadan-orion-server = { version = \"0.2\", features = [\"rest\", \"resilience\"] }",
        &format!("natuleadan-orion-server = {{ path = \"{repo_toml}/crates/server\", features = [\"rest\", \"resilience\"] }}"),
    );
    text = text.replace(
        "natuleadan-orion-contracts = { version = \"0.2\" }",
        &format!("natuleadan-orion-contracts = {{ path = \"{repo_toml}/crates/contracts\" }}"),
    );
    std::fs::write(&manifest, text).expect("manifest rewritten to path deps");
    let target_dir = repo.join("target/gen-app-check");
    let status = std::process::Command::new(env!("CARGO"))
        .args(["check", "--quiet", "--manifest-path"])
        .arg(&manifest)
        .arg("--target-dir")
        .arg(&target_dir)
        .status()
        .expect("cargo check spawns");
    assert!(status.success(), "generated app compiles against the workspace crates");
    let _ = std::fs::remove_dir_all(&base);
}
