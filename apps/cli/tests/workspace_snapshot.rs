//! Live workspace snapshot derivation from Cargo manifests.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use orion_cli::{execute, parse_args, workspace_snapshot};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_workspace() -> PathBuf {
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "orion-cli-snapshot-{}-{unique}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("crates/a")).expect("create a");
    fs::create_dir_all(dir.join("crates/b")).expect("create b");
    fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/a\", \"crates/b\"]\n",
    )
    .expect("root manifest");
    fs::write(
        dir.join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\n\n[dependencies]\nnatuleadan-orion-b = { path = \"../b\" }\n",
    )
    .expect("a manifest");
    fs::write(
        dir.join("crates/b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\n\n[dependencies]\n",
    )
    .expect("b manifest");
    dir
}

#[test]
fn workspace_snapshot_reflects_live_path_dependency_edges() {
    let root = temp_workspace();
    let snapshot = workspace_snapshot(&root).expect("derive live snapshot");
    assert_eq!(snapshot.modules.len(), 2);
    assert_eq!(snapshot.modules[0].name, "a");
    assert_eq!(snapshot.modules[0].deps, vec!["b".to_owned()]);
    assert_eq!(snapshot.modules[1].name, "b");
    assert_eq!(snapshot.modules[1].deps, Vec::<String>::new());

    let (cmd, fmt) = parse_args(&["graph", "--output", "json"]).expect("parse graph json");
    let mut json = Vec::new();
    execute(&cmd, fmt, &snapshot, &mut json).expect("render json");
    let text = String::from_utf8(json).expect("utf8 json");
    assert!(text.contains("\"name\":\"a\"") && text.contains("\"deps\":[\"b\"]"), "{text}");

    let (cmd, fmt) = parse_args(&["graph", "--output", "dot"]).expect("parse graph dot");
    let mut dot = Vec::new();
    execute(&cmd, fmt, &snapshot, &mut dot).expect("render dot");
    assert!(String::from_utf8(dot).expect("utf8 dot").contains("\"a\" -> \"b\""));

    let (cmd, fmt) = parse_args(&["graph", "--output", "table"]).expect("parse graph table");
    let mut table = Vec::new();
    execute(&cmd, fmt, &snapshot, &mut table).expect("render table");
    assert!(!table.is_empty() && String::from_utf8(table).expect("utf8 table").contains('b'));

    assert!(parse_args(&["graph", "--output", "xml"]).is_err(), "invalid format rejected");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn non_workspace_manifest_yields_empty_modules_and_bounded_read_handles_oversized_input() {
    let root = std::env::temp_dir().join(format!(
        "orion-cli-nonworkspace-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("create dir");
    fs::write(
        root.join("Cargo.toml"),
        "# no workspace\n[package]\nname = \"single\"\nversion = \"0.1.0\"\n",
    )
    .expect("manifest");
    let snap = workspace_snapshot(&root).expect("read single manifest");
    assert_eq!(snap.modules, Vec::<orion_cli::ModuleNode>::new());
    let _ = fs::remove_dir_all(&root);

    let huge = std::env::temp_dir().join(format!(
        "orion-cli-huge-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&huge);
    fs::create_dir_all(&huge).expect("create huge dir");
    let mut text = String::from("[workspace]\nmembers = [\n  # comment\n  \"crates/a\", # trailing\n  \"crates/b\"\n]\n");
    text.push_str(&"# padding\n".repeat(8_000));
    fs::write(huge.join("Cargo.toml"), text).expect("huge manifest");
    fs::create_dir_all(huge.join("crates/a")).expect("a dir");
    fs::create_dir_all(huge.join("crates/b")).expect("b dir");
    fs::write(huge.join("crates/a/Cargo.toml"), "[package]\nname = \"a\"\n").expect("a");
    fs::write(huge.join("crates/b/Cargo.toml"), "[package]\nname = \"b\"\n").expect("b");
    let snap = workspace_snapshot(&huge).expect("bounded parse");
    assert_eq!(snap.modules.len(), 2, "multi-line commented members parsed within the byte cap");
    assert_eq!(snap.modules[0].name, "a");
    assert_eq!(snap.modules[1].name, "b");
    let _ = fs::remove_dir_all(&huge);
}

#[test]
fn real_workspace_graph_has_no_dangling_edges() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let snap = workspace_snapshot(&root).expect("derive own workspace");
    let names: std::collections::BTreeSet<&str> =
        snap.modules.iter().map(|m| m.name.as_str()).collect();
    assert!(names.len() >= 20, "live workspace members discovered");
    let mut connected = 0_usize;
    for module in &snap.modules {
        if !module.deps.is_empty() {
            connected += 1;
        }
        for dep in &module.deps {
            assert!(names.contains(dep.as_str()), "dangling edge from {} to {dep}", module.name);
        }
    }
    assert!(connected >= 10, "live workspace graph is connected");
    let server = snap.modules.iter().find(|m| m.name == "natuleadan-orion-server").expect("server module");
    assert!(server.deps.iter().any(|d| d == "natuleadan-orion-contracts"), "server depends on contracts");
}

#[test]
fn dependency_names_containing_path_do_not_corrupt_edge_parsing() {
    let root = std::env::temp_dir().join(format!(
        "orion-cli-pathdep-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("crates/a")).expect("a dir");
    fs::create_dir_all(root.join("crates/b")).expect("b dir");
    fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\n").expect("root");
    fs::write(
        root.join("crates/a/Cargo.toml"),
        "[package]\nname = \"pathfinder-a\"\n\n[dependencies]\nnatuleadan-orion-pathfinder = { version = \"0.2\", path = \"../b\" }\n",
    )
    .expect("a");
    fs::write(root.join("crates/b/Cargo.toml"), "[package]\nname = \"pathfinder-b\"\n").expect("b");
    let snap = workspace_snapshot(&root).expect("snapshot");
    assert_eq!(snap.modules[0].name, "pathfinder-a");
    assert_eq!(snap.modules[0].deps, vec![String::from("pathfinder-b")]);
    let _ = fs::remove_dir_all(&root);
}
