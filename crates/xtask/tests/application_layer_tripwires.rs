//! Application layer keeps contexts immutable and domain rules deterministic.

use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn struct_body(source: &str, name: &str) -> String {
    let at = source
        .find(&format!("pub struct {name}"))
        .expect("struct declaration");
    let open = source[at..].find('{').expect("struct body") + at;
    let mut depth = 0_usize;
    for (offset, ch) in source[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return source[open + 1..open + offset].to_owned();
                }
            }
            _ => {}
        }
    }
    panic!("unterminated struct body");
}

fn collect_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn call_context_body_is_immutable_and_has_no_persistence() {
    let root = workspace_root();
    let source = fs::read_to_string(root.join("crates/contracts/src/context.rs")).expect("context");
    let body = struct_body(&source, "CallContext");
    let fields: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|line| line.ends_with(',') && line.contains(':'))
        .collect();
    assert_eq!(
        fields.len(),
        14,
        "CallContext must declare exactly fourteen immutable fields (including subject, roles, principal, peer credentials, locals snapshot, typed extension store, deadline, extension slot, and transport_kind)"
    );
    assert!(
        body.contains("principal"),
        "CallContext must carry the additive typed principal field"
    );
    assert!(
        body.contains("authenticated_subject"),
        "CallContext includes the authenticated subject"
    );
    assert!(
        body.contains("authenticated_roles"),
        "CallContext includes the authenticated roles"
    );
    assert!(
        body.contains("peer_credentials"),
        "CallContext includes optional UDS peer credentials"
    );
    assert!(
        body.contains("typed_extensions"),
        "CallContext includes the typed extension store"
    );
    assert!(
        body.contains("Option<alloc::sync::Arc<str>>"),
        "the authenticated subject is shared immutably, never cloned by value"
    );
    assert!(
        !body.contains("UnitOfWork"),
        "CallContext must not hold a unit of work"
    );
}

#[test]
fn ports_take_an_immutable_call_context() {
    let root = workspace_root();
    let path = root.join("crates/contracts/src/ports.rs");
    let source = fs::read_to_string(&path).expect("ports");
    let mut immutables = 0_usize;
    for (index, line) in source.lines().enumerate() {
        assert!(
            !line.contains("mut CallContext"),
            "{}:{}: ports must take an immutable CallContext",
            path.display(),
            index + 1
        );
        if line.contains("ctx:") && line.contains("CallContext") && line.contains('&') {
            immutables += 1;
        }
    }
    assert!(
        immutables >= 5,
        "ports must pass CallContext to invokers"
    );
}

#[test]
fn domain_rules_avoid_real_clocks() {
    let root = workspace_root();
    for name in ["contracts", "crypto", "wire", "codec"] {
        let mut files = Vec::new();
        collect_sources(&root.join("crates").join(name).join("src"), &mut files);
        for path in files {
            let source = fs::read_to_string(&path).expect("read source");
            for (index, line) in source.lines().enumerate() {
                for token in ["SystemTime::now", "Instant::now", "std::time"] {
                    assert!(
                        !line.contains(token),
                        "{}:{}: domain rules must not read a real clock",
                        path.display(),
                        index + 1
                    );
                }
            }
        }
    }
}
