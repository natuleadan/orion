//! Repository hygiene checks: source layout, pure-Rust tooling, and shell syntax.

use std::fs;
use std::path::Path;
use std::process::Command;

const MAX_LINES: usize = 500;
const SKIP_DIRS: &[&str] = &["target", ".git", "dist"];
const CHECK_EXTS: &[&str] = &["rs", "md", "sh", "toml", "yml", "yaml", "js", "css", "html"];
const ASSET_PLACEHOLDERS: &[&str] = &[
    "// UI helper",
    "/* UI section */",
    "/* UI layout rule */",
];
const FORBIDDEN_FILES: &[&str] = &[
    "package.json",
    "pnpm-lock.yaml",
    "package-lock.json",
    ".prettierrc",
    ".prettierrc.json",
];

pub(crate) fn check(root: &Path) -> bool {
    let mut errors = Vec::new();
    if root.join(".examples").exists() {
        errors.push("forbidden '.examples' directory at repository root".to_string());
    }
    for forbidden in FORBIDDEN_FILES {
        if root.join(forbidden).exists() {
            errors.push(format!("forbidden JS/Node artifact '{forbidden}' in Rust repo"));
        }
    }
    let mut sources: Vec<(std::path::PathBuf, String)> = Vec::new();
    walk(root, root, &mut errors, &mut sources);
    check_orphan_modules(root, &sources, &mut errors);
    if errors.is_empty() {
        println!("PASS hygiene");
        true
    } else {
        println!("FAIL hygiene");
        for err in errors {
            println!("  {err}");
        }
        false
    }
}

fn walk(root: &Path, dir: &Path, errors: &mut Vec<String>, sources: &mut Vec<(std::path::PathBuf, String)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            if !SKIP_DIRS.contains(&name_str.as_ref()) {
                walk(root, &path, errors, sources);
            }
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !CHECK_EXTS.contains(&ext) {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        if ext == "rs" {
            sources.push((path.clone(), content.clone()));
        }
        let rel = path.strip_prefix(root).unwrap_or(&path).display();
        let line_count = content.lines().count();
        if line_count > MAX_LINES {
            errors.push(format!("{rel} has {line_count} lines (max {MAX_LINES})"));
        }
        if name_str != "hygiene.rs" && content.contains("/Users/") {
            errors.push(format!("{rel} contains hardcoded '/Users/' path"));
        }
        if name_str != "hygiene.rs" {
            for domain in ["@gmail.com", "@hotmail.com", "@outlook.com", "@yahoo.com"] {
                if content.contains(domain) {
                    errors.push(format!("{rel} contains personal email domain '{domain}'"));
                }
            }
        }
        if has_cjk(&content) {
            errors.push(format!("{rel} contains non-ASCII CJK characters"));
        }
        if let Some((line_no, codepoint)) = find_invisible_or_bidi(&content) {
            errors.push(format!(
                "{rel}:{line_no} contains hidden bidirectional or zero-width control U+{:04X}",
                u32::from(codepoint)
            ));
        }
        if ext == "md" {
            check_md_hyphens(&rel.to_string(), &content, errors);
        }
        if ext == "sh" {
            check_shell_syntax(&path, &rel.to_string(), errors);
        }
        if matches!(ext, "js" | "css" | "html") {
            check_asset_placeholders(&rel.to_string(), &content, errors);
        }
    }
}

/// Flags source files no crate root reaches through a `mod` declaration,
/// whose items (and tests) would otherwise never compile.
fn check_orphan_modules(root: &Path, sources: &[(std::path::PathBuf, String)], errors: &mut Vec<String>) {
    for (path, _content) in sources {
        let Some(file_name) = path.file_name().map(|name| name.to_string_lossy().into_owned()) else {
            continue;
        };
        if matches!(file_name.as_str(), "lib.rs" | "main.rs" | "build.rs") {
            continue;
        }
        let components: Vec<String> = path.components().map(|part| part.as_os_str().to_string_lossy().into_owned()).collect();
        if components.iter().any(|part| matches!(part.as_str(), "tests" | "benches" | "fuzz" | "bin")) {
            continue;
        }
        let stem = path.file_stem().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        let declared = if stem == "mod" {
            path.parent()
                .and_then(|parent| parent.file_name())
                .map(|name| name.to_string_lossy().into_owned())
        } else {
            Some(stem)
        };
        let Some(declared) = declared else {
            continue;
        };
        let needles = [
            format!("mod {declared};"),
            format!("mod {declared} "),
            format!("mod {declared}::"),
            format!("mod {declared}\n"),
        ];
        // Same-crate scope only: a mention in another crate must not mask this file.
        let home = crate_root_of(path);
        let referenced = sources.iter().any(|(other, content)| {
            other != path
                && crate_root_of(other) == home
                && (needles.iter().any(|needle| content.contains(needle.as_str())) || content.contains(&file_name))
        });
        if !referenced {
            let rel = path.strip_prefix(root).unwrap_or(path).display();
            errors.push(format!("{rel} is not declared by any module (orphan)"));
        }
    }
}

fn crate_root_of(path: &Path) -> std::path::PathBuf {
    path.parent()
        .and_then(|dir| dir.ancestors().find(|dir| dir.join("Cargo.toml").exists()))
        .map_or_else(|| path.parent().map_or_else(|| Path::new("").to_path_buf(), Path::to_path_buf), Path::to_path_buf)
}

fn has_cjk(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '\u{3040}'..='\u{30FF}'
                | '\u{3400}'..='\u{4DBF}'
                | '\u{4E00}'..='\u{9FFF}'
                | '\u{AC00}'..='\u{D7AF}'
        )
    })
}

fn check_shell_syntax(path: &Path, rel: &str, errors: &mut Vec<String>) {
    let out = Command::new("sh").arg("-n").arg(path).output();
    if let Ok(res) = out
        && !res.status.success()
    {
        errors.push(format!("{rel} failed 'sh -n' syntax check"));
    }
}

fn check_md_hyphens(rel: &str, content: &str, errors: &mut Vec<String>) {
    let mut in_code = false;
    for (idx, line) in content.lines().enumerate() {
        if line.trim_start().starts_with("```") {
            in_code = !in_code;
            continue;
        }
        if in_code || line.starts_with("- ") || line.starts_with('|') {
            continue;
        }
        let sanitized = line.replace("2023 - Present", "2023PRESENT");
        if sanitized.contains(" - ") {
            errors.push(format!(
                "{rel}:{} contains spaced hyphen ' - ' in prose",
                idx + 1
            ));
        }
    }
}

fn check_asset_placeholders(rel: &str, content: &str, errors: &mut Vec<String>) {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if ASSET_PLACEHOLDERS.contains(&trimmed) {
            errors.push(format!(
                "{rel}:{} contains placeholder comment '{trimmed}'",
                idx + 1
            ));
        }
    }
}

fn find_invisible_or_bidi(text: &str) -> Option<(usize, char)> {
    for (line_idx, line) in text.lines().enumerate() {
        for (byte_idx, ch) in line.char_indices() {
            let forbidden = matches!(
                ch,
                '\u{00AD}'
                    | '\u{034F}'
                    | '\u{061C}'
                    | '\u{115F}'..='\u{1160}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{3164}'
                    | '\u{FE00}'..='\u{FE0F}'
                    | '\u{FFA0}'
            ) || ((line_idx > 0 || byte_idx > 0) && ch == '\u{FEFF}');
            if forbidden {
                return Some((line_idx + 1, ch));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::check;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("orion_hygiene_{label}_{nanos}"));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn forbids_dot_examples_directory_at_root() {
        let root = temp_dir("dot_examples");
        let _ = fs::create_dir_all(root.join(".examples"));
        assert!(!check(&root), "expected hygiene to fail when .examples exists");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scans_crate_tests_for_line_limit_and_local_paths() {
        let root = temp_dir("tests_scan");
        let tests_dir = root.join("crates").join("sample").join("tests");
        let _ = fs::create_dir_all(&tests_dir);
        let _ = fs::write(
            tests_dir.join("leak.rs"),
            "const LEAK: &str = \"/Users/dev/secret\";\n",
        );
        assert!(!check(&root), "expected hygiene to fail on /Users/ in tests/");

        let _ = fs::write(tests_dir.join("leak.rs"), "const OK: usize = 1;\n");
        let long_body = "const X: usize = 1;\n".repeat(501);
        let _ = fs::write(tests_dir.join("long.rs"), long_body);
        assert!(
            !check(&root),
            "expected hygiene to fail on an oversized file in tests/"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn orphan_source_file_fails_until_declared() {
        let root = temp_dir("orphan_mod");
        let src = root.join("crates").join("sample").join("src");
        let _ = fs::create_dir_all(&src);
        let _ = fs::write(src.join("lib.rs"), "pub fn root() {}\n");
        let _ = fs::write(src.join("orphan.rs"), "pub fn hidden() {}\n");
        assert!(!check(&root), "expected hygiene to fail on an undeclared module file");
        let _ = fs::write(src.join("lib.rs"), "pub mod orphan;\npub fn root() {}\n");
        assert!(check(&root), "expected hygiene to pass once the module is declared");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_trojan_source_bidi_and_invisible_characters() {
        let root = temp_dir("bidi");
        let src = root.join("crates").join("sample").join("src");
        let _ = fs::create_dir_all(&src);
        let _ = fs::write(src.join("lib.rs"), "pub fn ok() { /* \u{202E} */ }\n");
        assert!(!check(&root), "raw bidi override must fail hygiene");
        let _ = fs::write(src.join("lib.rs"), "pub fn ok() { /* \u{061C} */ }\n");
        assert!(!check(&root), "raw arabic letter mark must fail hygiene");
        let _ = fs::write(src.join("lib.rs"), "pub fn ok() {}\n");
        assert!(check(&root), "clean ASCII source passes hygiene");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_oversized_web_assets() {
        let root = temp_dir("oversized_assets");
        let assets = root.join("crates").join("sample").join("src").join("assets");
        let _ = fs::create_dir_all(&assets);
        let long_js = "var x = 1;\n".repeat(501);
        let _ = fs::write(assets.join("app.js"), long_js);
        assert!(!check(&root), "oversized .js asset must fail hygiene");
        let _ = fs::write(assets.join("app.js"), "var x = 1;\n");
        let long_css = ".a { color: red; }\n".repeat(501);
        let _ = fs::write(assets.join("style.css"), long_css);
        assert!(!check(&root), "oversized .css asset must fail hygiene");
        let _ = fs::write(assets.join("style.css"), ".a { color: red; }\n");
        assert!(check(&root), "bounded web assets pass hygiene");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_placeholder_comments_in_web_assets() {
        let root = temp_dir("asset_placeholders");
        let assets = root.join("crates").join("sample").join("src").join("assets");
        let _ = fs::create_dir_all(&assets);
        let _ = fs::write(assets.join("app.js"), "  // UI helper\nfunction f() {}\n");
        assert!(!check(&root), "JS placeholder comment must fail hygiene");
        let _ = fs::write(assets.join("app.js"), "  /* UI section */\nfunction f() {}\n");
        assert!(!check(&root), "JS section placeholder comment must fail hygiene");
        let _ = fs::write(assets.join("app.js"), "function f() {}\n");
        let _ = fs::write(assets.join("style.css"), "/* UI layout rule */\n.a {}\n");
        assert!(!check(&root), "CSS placeholder comment must fail hygiene");
        let _ = fs::write(assets.join("style.css"), ".a {}\n");
        assert!(check(&root), "clean web assets pass hygiene");
        let _ = fs::remove_dir_all(&root);
    }
}
