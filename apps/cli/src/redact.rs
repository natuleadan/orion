//! Secret-literal redaction for CLI output surfaces.

const ASSIGNMENTS: &[&str] = &["password=", "secret=", "token=", "api_key="];
const PREFIXES: &[&str] = &["AKIA", "-----BEGIN"];

/// Replaces secret literals in `text` with `[REDACTED]`.
///
/// Values introduced by assignment patterns and credential-looking prefixes
/// are removed while the surrounding route metadata remains readable.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use orion_cli::redact_secret_literals;
///
/// let redacted = redact_secret_literals("/debug?token=secret123");
/// assert_eq!(redacted, "/debug?token=[REDACTED]");
/// assert_eq!(redact_secret_literals("safe/path"), "safe/path");
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn redact_secret_literals(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while cursor < text.len() {
        let tail = &text[cursor..];
        let mut earliest: Option<(usize, &str)> = None;
        for pattern in ASSIGNMENTS.iter().chain(PREFIXES.iter()) {
            if let Some(position) = tail.find(pattern)
                && earliest.is_none_or(|(found, _)| position < found)
            {
                earliest = Some((position, pattern));
            }
        }
        let Some((position, pattern)) = earliest else {
            out.push_str(tail);
            break;
        };
        out.push_str(&tail[..position + pattern.len()]);
        out.push_str("[REDACTED]");
        if PREFIXES.contains(&pattern) {
            break;
        }
        let after = &tail[position + pattern.len()..];
        let value_end = after
            .find(|character: char| character == '&' || character.is_whitespace())
            .unwrap_or(after.len());
        cursor += position + pattern.len() + value_end;
    }
    out
}
