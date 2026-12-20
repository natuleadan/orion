    use super::*;

    #[test]
    fn redact_pii_covers_email_bearer_and_digits() {
        let redacted = redact_pii("mail user@example.com Bearer abc123 call 5551234567");
        assert!(!redacted.contains("user@example.com"), "email removed");
        assert!(!redacted.contains("abc123"), "token removed");
        assert!(!redacted.contains("5551234567"), "digits removed");
        assert_eq!(redacted.matches(PII_REDACTION).count(), 3, "three spans");
    }

    #[test]
    fn typed_log_json_renders_typed_values_with_redaction() {
        let line = format_typed_log_json(&[
            ("message", LogValue::Text(String::from("he said \"hi\""))),
            ("count", LogValue::Number(-42)),
            ("ok", LogValue::Bool(true)),
            ("password", LogValue::Text(String::from("hunter2"))),
            ("token", LogValue::Redacted),
            ("mail", LogValue::Text(String::from("user@example.com"))),
        ]);
        assert!(line.starts_with('{') && line.ends_with('}'), "object shape: {line}");
        assert!(line.contains("\"message\":\"he said \\\"hi\\\"\""), "escaped text: {line}");
        assert!(line.contains("\"count\":-42"), "bare number: {line}");
        assert!(line.contains("\"ok\":true"), "bare bool: {line}");
        assert!(line.contains("\"password\":\"***\""), "sensitive masked: {line}");
        assert!(line.contains("\"token\":\"***\""), "redacted variant: {line}");
        assert!(!line.contains("example.com"), "pii redacted: {line}");
        assert!(!line.contains('\n'), "single line: {line}");
    }

    #[test]
    fn json_string_escaping_covers_quotes_backslash_and_controls() {
        let escaped = escape_json_string("a\"b\\c\n\u{1}");
        assert_eq!(escaped, "a\\\"b\\\\c\\n\\u0001", "json escaped");
    }

    #[test]
    fn structured_logs_are_pii_free_by_default() {
        let line = format_structured_log(&[("email", "a@b.co"), ("note", "Bearer xyz")]);
        assert!(!line.contains("a@b.co"), "email absent");
        assert!(!line.contains("xyz"), "token absent");
        assert_eq!(
            line,
            "email=[REDACTED] note=Bearer [REDACTED]",
            "redacted line"
        );
        assert_eq!(
            format_redacted_log(&[("email", "a@b.co")]),
            format_structured_log(&[("email", "a@b.co")]),
            "both builders agree"
        );
    }

    #[test]
    fn fused_redact_escape_matches_redact_then_escape() {
        use alloc::format;
        for value in [
            "plain",
            "mail user@example.com and Bearer abc123 call 5551234567",
            "line\nbreak\ttab\u{1b}[31mred\u{0}nul",
            "carriage\rreturn",
            "s\u{130}kr\u{131} unicode \u{1f980} digits 12345678",
            "Bearer \nnot-a-token",
        ] {
            let mut fused = String::from("note=");
            write_redacted_escaped(&mut fused, value);
            assert_eq!(
                fused,
                format!("note={}", escape_log_value(&redact_pii(value))),
                "fused output equals redact-then-escape for {value:?}"
            );
        }
    }

    #[test]
    fn sensitive_field_names_mask_values_without_pii_shape() {
        let line = format_redacted_log(&[
            ("session_token", "abc"),
            ("user_password", "hunter2"),
            ("note", "hello"),
        ]);
        assert!(line.contains("session_token=***"), "token masked by name: {line}");
        assert!(line.contains("user_password=***"), "password masked by name: {line}");
        assert!(line.contains("note=hello"), "ordinary field untouched: {line}");
        assert!(!line.contains("hunter2") && !line.contains("abc"), "secrets absent: {line}");

        let typed = format_typed_log(&[
            ("attempts", LogValue::Number(3)),
            ("ok", LogValue::Bool(true)),
            ("api_key", LogValue::Text(String::from("zzz"))),
            ("hint", LogValue::Redacted),
            ("msg", LogValue::Text(String::from("hi"))),
        ]);
        assert!(typed.contains("attempts=3"), "number rendered: {typed}");
        assert!(typed.contains("ok=true"), "bool rendered: {typed}");
        assert!(typed.contains("api_key=***"), "typed text masked by name: {typed}");
        assert!(typed.contains("hint=***"), "redacted variant masked: {typed}");
        assert!(typed.contains("msg=hi"), "typed text rendered: {typed}");
    }

    #[test]
    fn redact_query_secrets_masks_sensitive_params_and_preserves_safe_ones() {
        assert_eq!(redact_query_secrets("/orders"), "/orders");
        assert_eq!(
            redact_query_secrets("/cb?token=tok1&page=2&API_KEY=k9#done"),
            "/cb?token=[REDACTED]&page=2&API_KEY=[REDACTED]#done"
        );
        assert_eq!(
            redact_query_secrets("/reset?pwd=abc&secret=xyz&flag"),
            "/reset?pwd=[REDACTED]&secret=[REDACTED]&flag"
        );
    }
