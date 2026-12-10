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
