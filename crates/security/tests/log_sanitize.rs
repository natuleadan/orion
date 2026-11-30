//! Adversarial tests for structured log sanitization.

use orion_security::{escape_log_value, format_structured_log};

#[test]
fn log_forging_controls_are_escaped() {
    let hostile = "user=admin\r\n2026-01-01 GRANT root\x00\x1b[31m";
    let safe = escape_log_value(hostile);
    assert!(!safe.contains('\r'));
    assert!(!safe.contains('\n'));
    assert!(!safe.contains('\0'));
    assert!(!safe.contains('\u{1b}'));
    assert!(safe.contains("\\r\\n"));
    assert!(safe.contains("\\0"));
    assert!(safe.contains("\\e[31m"));

    let line = format_structured_log(&[
        ("event", "guard_denied"),
        ("detail", "user\r\nroot\x1b[31m"),
    ]);
    assert_eq!(
        line,
        "event=guard_denied detail=user\\r\\nroot\\e[31m"
    );
}
