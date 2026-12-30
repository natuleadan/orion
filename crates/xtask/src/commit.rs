//! Conventional commit message and author policy validator.

use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

const TYPES: &[&str] = &[
    "feat", "fix", "upgrade", "docs", "style", "refactor", "perf", "test", "chore", "ci", "revert",
];
const SCOPES: &[&str] = &[
    "core", "api", "cli", "domain", "math", "tools", "ui", "config", "docs", "ci", "workflow", "hooks", "release", "license", "deps", "security",
];
// Exact maintainer identity enforced for operative repositories.
const AUTHOR_NAME: &str = "Leonardo Jara";
const AUTHOR_EMAIL: &str = "268038834+leojara95@users.noreply.github.com";

pub(crate) fn validate_message(msg: &str) -> Result<(), String> {
    let normalized = msg.replace("\r\n", "\n");
    if !normalized.is_ascii() {
        return Err("commit message must be ASCII English".to_string());
    }
    let trimmed = normalized.trim_end_matches('\n');
    let lines: Vec<&str> = trimmed.lines().collect();
    let Some(header) = lines.first().copied() else {
        return Err("empty commit message".to_string());
    };
    validate_header(header)?;
    validate_body(&lines[1..], trimmed)?;
    Ok(())
}

fn validate_header(header: &str) -> Result<(), String> {
    if header.len() > 100 {
        return Err(format!("header exceeds 100 chars ({})", header.len()));
    }
    if header.ends_with('.') {
        return Err("header must not end with a period".to_string());
    }
    let Some((prefix, desc)) = header.split_once(": ") else {
        return Err("header must match type(scope): description".to_string());
    };
    let Some((commit_type, scope_part)) = prefix.split_once('(') else {
        return Err("header missing scope in parentheses".to_string());
    };
    let Some(scope) = scope_part.strip_suffix(')') else {
        return Err("header scope must end with ')'".to_string());
    };
    if !TYPES.contains(&commit_type) {
        return Err(format!("invalid commit type '{commit_type}'"));
    }
    if !SCOPES.contains(&scope) {
        return Err(format!("invalid commit scope '{scope}'"));
    }
    if desc.chars().any(|c| c.is_ascii_uppercase()) {
        return Err("description must be lowercase".to_string());
    }
    let desc_words = desc.split_whitespace().count();
    if !(3..=6).contains(&desc_words) {
        return Err(format!(
            "description has {desc_words} words (expected 3..=6)"
        ));
    }
    Ok(())
}

fn validate_body(rest: &[&str], full: &str) -> Result<(), String> {
    let lower = full.to_ascii_lowercase();
    for forbidden in [
        "co-authored-by:",
        "signed-off-by:",
        "generated-by:",
        "assisted-by:",
    ] {
        if lower.contains(forbidden) {
            return Err(format!("forbidden trailer '{forbidden}' present"));
        }
    }
    if rest.is_empty() || !rest[0].is_empty() {
        return Err("expected a single blank line after header".to_string());
    }
    let body_lines: Vec<&str> = rest[1..]
        .iter()
        .copied()
        .filter(|line| !line.starts_with('#'))
        .collect();
    if body_lines.iter().any(|line| line.is_empty()) {
        return Err("body bullets must not contain blank lines".to_string());
    }
    if body_lines.len() < 3 {
        return Err(format!("body has {} bullets (minimum 3)", body_lines.len()));
    }
    for line in body_lines {
        let Some(after_dash) = line.strip_prefix("- **") else {
            return Err(format!("bullet must start with '- **Label**: ': {line}"));
        };
        let Some((label, text)) = after_dash.split_once("**: ") else {
            return Err(format!("bullet missing '**: ' separator: {line}"));
        };
        validate_label(label)?;
        let words = text.split_whitespace().count();
        if !(3..=10).contains(&words) {
            return Err(format!(
                "bullet has {words} words (expected 3..=10): {line}"
            ));
        }
    }
    Ok(())
}

fn validate_label(label: &str) -> Result<(), String> {
    let words: Vec<&str> = label.split_whitespace().collect();
    if words.is_empty() {
        return Err("bullet label must not be empty".to_string());
    }
    if words.len() > 4 {
        return Err(format!(
            "bullet label has {} words (expected 1..=4): {label}",
            words.len()
        ));
    }
    if !label.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
        return Err(format!(
            "bullet label must start with an uppercase letter: {label}"
        ));
    }
    if !label
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == ' ' || c == '-')
    {
        return Err(format!(
            "bullet label contains unsupported characters: {label}"
        ));
    }
    Ok(())
}

fn validate_identity(
    author_name: &str,
    author_email: &str,
    committer_name: &str,
    committer_email: &str,
) -> Result<(), String> {
    if author_name != AUTHOR_NAME || author_email != AUTHOR_EMAIL {
        return Err(format!(
            "author must be '{AUTHOR_NAME} <{AUTHOR_EMAIL}>', got '{author_name} <{author_email}>'"
        ));
    }
    if committer_name != AUTHOR_NAME || committer_email != AUTHOR_EMAIL {
        return Err(format!(
            "committer must be '{AUTHOR_NAME} <{AUTHOR_EMAIL}>', got '{committer_name} <{committer_email}>'"
        ));
    }
    Ok(())
}

fn check_git_identity(root: &Path) -> Result<(), String> {
    let name = git_config(root, "user.name")?;
    let email = git_config(root, "user.email")?;
    if name != AUTHOR_NAME {
        return Err(format!(
            "git user.name must be '{AUTHOR_NAME}', got '{name}'"
        ));
    }
    if email != AUTHOR_EMAIL {
        return Err(format!(
            "git user.email must be '{AUTHOR_EMAIL}', got '{email}'"
        ));
    }
    Ok(())
}

fn parse_identity_output(text: &str) -> Result<[&str; 4], String> {
    let mut fields = text.trim_end_matches('\n').split('\0');
    let Some(author_name) = fields.next() else {
        return Err("identity output is missing the author name".to_string());
    };
    let Some(author_email) = fields.next() else {
        return Err("identity output is missing the author email".to_string());
    };
    let Some(committer_name) = fields.next() else {
        return Err("identity output is missing the committer name".to_string());
    };
    let Some(committer_email) = fields.next() else {
        return Err("identity output is missing the committer email".to_string());
    };
    if fields.next().is_some() {
        return Err("identity output has unexpected extra fields".to_string());
    }
    Ok([author_name, author_email, committer_name, committer_email])
}

fn check_commit_identity(root: &Path, sha: &str) -> Result<(), String> {
    let out = Command::new("git")
        .args([
            "show",
            "-s",
            "--format=%an%x00%ae%x00%cn%x00%ce",
            sha,
        ])
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed to read identity for {sha}: {e}"))?;
    if !out.status.success() {
        return Err(format!("failed to read identity for {sha}"));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let fields = parse_identity_output(&text)
        .map_err(|err| format!("unexpected identity format for {sha}: {err}"))?;
    validate_identity(fields[0], fields[1], fields[2], fields[3])
        .map_err(|err| format!("{sha}: {err}"))
}

fn git_config(root: &Path, key: &str) -> Result<String, String> {
    let out = Command::new("git")
        .args(["config", key])
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed to run git config: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub(crate) fn run(root: &Path, args: &[String]) -> ExitCode {
    if let Some(pos) = args.iter().position(|a| a == "--range") {
        let Some(range) = args.get(pos + 1) else {
            eprintln!("FAIL commit-check: missing range argument");
            return ExitCode::FAILURE;
        };
        let out = Command::new("git")
            .args(["rev-list", range])
            .current_dir(root)
            .output();
        let Ok(res) = out else {
            eprintln!("FAIL commit-check: could not list range {range}");
            return ExitCode::FAILURE;
        };
        if !res.status.success() {
            eprintln!("FAIL commit-check: could not list range {range}");
            return ExitCode::FAILURE;
        }
        let shas = String::from_utf8_lossy(&res.stdout);
        for sha in shas.lines().filter(|s| !s.is_empty()) {
            if let Err(err) = check_commit_identity(root, sha) {
                eprintln!("FAIL commit-check ({sha}): {err}");
                return ExitCode::FAILURE;
            }
            let msg_out = Command::new("git")
                .args(["log", "-1", "--format=%B", sha])
                .current_dir(root)
                .output();
            let Ok(mres) = msg_out else {
                eprintln!("FAIL commit-check: could not read {sha}");
                return ExitCode::FAILURE;
            };
            let msg = String::from_utf8_lossy(&mres.stdout);
            if let Err(err) = validate_message(&msg) {
                eprintln!("FAIL commit-check ({sha}): {err}");
                return ExitCode::FAILURE;
            }
        }
        println!("PASS commit-check");
        return ExitCode::SUCCESS;
    }

    let Some(file) = args.first() else {
        eprintln!("FAIL commit-check: pass <msg-file> or --range <rev-range>");
        return ExitCode::FAILURE;
    };
    if let Err(err) = check_git_identity(root) {
        eprintln!("FAIL commit-check: {err}");
        return ExitCode::FAILURE;
    }
    let Ok(msg) = fs::read_to_string(file) else {
        eprintln!("FAIL commit-check: cannot read {file}");
        return ExitCode::FAILURE;
    };
    if let Err(err) = validate_message(&msg) {
        eprintln!("FAIL commit-check: {err}");
        return ExitCode::FAILURE;
    }
    println!("PASS commit-check");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{
        AUTHOR_EMAIL, AUTHOR_NAME, parse_identity_output, validate_identity, validate_message,
    };

    #[test]
    fn accepts_valid_commit_message() {
        let msg = "feat(core): ship native orion core\n\
            \n\
            - **Core**: add clean workspace crate structure\n\
            - **Checks**: verify commit rules in pure Rust\n\
            - **Docs**: align guides with repository standards";
        assert!(validate_message(msg).is_ok());
    }

    #[test]
    fn rejects_uppercase_header_description() {
        let msg = "feat(core): add HTTP3 QUIC transport\n\
            \n\
            - **Core**: valid bullet text here\n\
            - **Checks**: second valid bullet text\n\
            - **Docs**: third valid bullet text";
        assert!(validate_message(msg).is_err());
    }

    #[test]
    fn rejects_double_blank_lines_and_excess_words() {
        let msg = "feat(core): this header has way too many words here\n\
            \n\
            - **Core**: valid bullet text here\n\n\
            - **Checks**: second valid bullet text\n\
            - **Docs**: third valid bullet text";
        assert!(validate_message(msg).is_err());
    }

    #[test]
    fn rejects_bypass_prefixes_and_requires_conventional_revert() {
        let merge = "Merge branch 'dev' into feature";
        assert!(validate_message(merge).is_err());

        let revert_upper = "Revert \"feat(core): add temporary route\"\n\
            \n\
            - **Core**: remove the temporary route\n\
            - **Checks**: verify rollback with regression test\n\
            - **Docs**: explain the reverted change";
        assert!(validate_message(revert_upper).is_err());

        let revert_ok = "revert(core): roll back router change\n\
            \n\
            - **Core**: restore previous routing behaviour\n\
            - **Checks**: cover rollback with regression test\n\
            - **Docs**: describe the reverted change";
        assert!(validate_message(revert_ok).is_ok());
    }

    #[test]
    fn rejects_dependabot_bypass_and_non_ascii_text() {
        let bot_default = "Bump smallvec from 1.16.5 to 1.16.6\n\n\
            Signed-off-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>";
        assert!(validate_message(bot_default).is_err());

        let dependabot_ok = "chore(deps): bump smallvec to 1.16.6\n\
            \n\
            - **Deps**: update locked dependency version\n\
            - **Checks**: confirm workspace tests pass\n\
            - **Docs**: note the dependency version";
        assert!(validate_message(dependabot_ok).is_ok());

        let non_ascii = "feat(core): add naïve parser path\n\
            \n\
            - **Core**: add a parser path description\n\
            - **Checks**: cover the parser path\n\
            - **Docs**: document parser path behaviour";
        assert!(validate_message(non_ascii).is_err());
    }

    #[test]
    fn validates_bullet_label_shape() {
        let message = |label: &str| {
            format!(
                "feat(core): add valid router path\n\n\
                 - **{label}**: valid bullet text here\n\
                 - **Checks**: second valid bullet text\n\
                 - **Docs**: third valid bullet text"
            )
        };
        assert!(validate_message(&message("")).is_err());
        assert!(validate_message(&message("lowercase")).is_err());
        assert!(validate_message(&message("Five word label here now")).is_err());
        assert!(validate_message(&message("Four word label here")).is_ok());
        assert!(validate_message(&message("Bad/Label")).is_err());
    }

    #[test]
    fn validates_exact_maintainer_identity() {
        assert!(
            validate_identity(AUTHOR_NAME, AUTHOR_EMAIL, AUTHOR_NAME, AUTHOR_EMAIL).is_ok()
        );
        assert!(validate_identity("Someone", AUTHOR_EMAIL, "Someone", AUTHOR_EMAIL).is_err());
        assert!(
            validate_identity(
                AUTHOR_NAME,
                "nla-agent@users.noreply.github.com",
                AUTHOR_NAME,
                "nla-agent@users.noreply.github.com",
            )
            .is_err()
        );
        assert!(validate_identity(AUTHOR_NAME, AUTHOR_EMAIL, "GitHub", AUTHOR_EMAIL).is_err());
    }

    #[test]
    fn parses_identity_output_and_rejects_bad_shapes() {
        let fields = parse_identity_output("Alice\0alice@example.test\0Bob\0bob@example.test\n")
            .expect("four identity fields");
        assert_eq!(
            fields,
            [
                "Alice",
                "alice@example.test",
                "Bob",
                "bob@example.test"
            ]
        );
        assert!(parse_identity_output("Alice\0alice@example.test\0Bob").is_err());
        assert!(
            parse_identity_output(
                "Alice\0alice@example.test\0Bob\0bob@example.test\0extra"
            )
            .is_err()
        );
    }
}
