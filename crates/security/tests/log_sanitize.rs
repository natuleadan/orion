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
        ("event", "access_refused"),
        ("detail", "user\r\nroot\x1b[31m"),
    ]);
    assert_eq!(
        line,
        "event=access_refused detail=user\\r\\nroot\\e[31m"
    );
}

#[test]
fn c0_c1_bidi_and_separator_controls_are_escaped() {
    let hostile = "a\u{7}b\u{8}c\u{7f}d\u{9b}e\u{061c}f\u{200e}g\u{200f}h\u{202e}i\u{2066}j\u{2028}k\u{2029}l";
    let safe = escape_log_value(hostile);
    for raw in [
        '\u{7}', '\u{8}', '\u{7f}', '\u{9b}', '\u{061c}', '\u{200e}', '\u{200f}', '\u{202e}', '\u{2066}', '\u{2028}',
        '\u{2029}',
    ] {
        assert!(!safe.contains(raw), "raw control {raw:?} must be escaped: {safe:?}");
    }
    assert!(safe.contains("\\u{0007}"), "BEL escaped as unicode: {safe}");
    assert!(safe.contains("\\u{009B}"), "C1 CSI escaped as unicode: {safe}");
    assert!(safe.contains("\\u{061C}"), "ALM escaped as unicode: {safe}");
    assert!(safe.contains("\\u{200E}"), "LRM escaped as unicode: {safe}");
    assert!(safe.contains("\\u{200F}"), "RLM escaped as unicode: {safe}");
    assert!(safe.contains("\\u{202E}"), "bidi override escaped as unicode: {safe}");
    assert_eq!(
        safe,
        "a\\u{0007}b\\u{0008}c\\u{007F}d\\u{009B}e\\u{061C}f\\u{200E}g\\u{200F}h\\u{202E}i\\u{2066}j\\u{2028}k\\u{2029}l",
        "printable text survives between escapes"
    );

    let invisibles = "x\u{00ad}\u{034f}\u{200b}\u{2060}\u{feff}\u{fe0f}\u{3164}y";
    let safe_inv = escape_log_value(invisibles);
    assert_eq!(
        safe_inv,
        "x\\u{00AD}\\u{034F}\\u{200B}\\u{2060}\\u{FEFF}\\u{FE0F}\\u{3164}y"
    );

    let bounded = orion_security::escape_log_value_bounded("abcdefghij", 5);
    assert_eq!(bounded, "abcde...");
    assert_eq!(orion_security::escape_log_value_bounded("abc", 5), "abc");

    assert_eq!(orion_security::first_bidi_control("clean"), None);
    assert_eq!(orion_security::first_bidi_control("a\u{061c}b"), Some('\u{061c}'));
    assert_eq!(orion_security::first_bidi_control("a\u{202e}b"), Some('\u{202e}'));
}

#[test]
fn closing_the_sink_delivers_every_accepted_line_exactly_once() {
    use std::sync::{Arc, Mutex};

    use orion_contracts::LogSink;
    use orion_security::format_structured_log;

    #[derive(Debug, Default)]
    struct BufferedSink {
        buffered: Arc<Mutex<Vec<String>>>,
        delivered: Arc<Mutex<Vec<String>>>,
        closed: Arc<Mutex<bool>>,
    }

    impl LogSink for BufferedSink {
        fn emit(&self, line: &str) {
            if *self.closed.lock().expect("closed lock") {
                return;
            }
            self.buffered.lock().expect("buffer lock").push(String::from(line));
        }

        fn flush(&self) {
            let mut buffered = self.buffered.lock().expect("buffer lock");
            self.delivered.lock().expect("delivered lock").append(&mut buffered);
        }

        fn close(&self) {
            self.flush();
            *self.closed.lock().expect("closed lock") = true;
        }
    }

    let sink = BufferedSink::default();
    for index in 0..3 {
        sink.emit(&format_structured_log(&[("event", "tick"), ("i", &index.to_string())]));
    }
    sink.close();
    assert_eq!(sink.delivered.lock().expect("delivered lock").len(), 3, "close flushed all accepted lines");
    sink.close();
    assert_eq!(sink.delivered.lock().expect("delivered lock").len(), 3, "second close duplicates nothing");
    sink.emit(&format_structured_log(&[("event", "late")]));
    sink.flush();
    assert_eq!(sink.delivered.lock().expect("delivered lock").len(), 3, "emit after close never arrives");

    let fresh = BufferedSink::default();
    fresh.emit(&format_structured_log(&[("event", "early")]));
    fresh.flush();
    assert_eq!(fresh.delivered.lock().expect("delivered lock").len(), 1, "flush alone delivers");
    fresh.close();
    assert_eq!(fresh.delivered.lock().expect("delivered lock").len(), 1, "close after flush adds nothing");
}
