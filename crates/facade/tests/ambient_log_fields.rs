#![cfg(feature = "resilience")]
#![allow(missing_docs, reason = "integration test")]

use std::sync::{Arc, Mutex};

use orion_contracts::{LogLevel, LogSink};
use orion_facade::{AppLogger, with_ambient_log_fields};
use orion_security::log::LogValue;

#[derive(Debug, Default)]
struct VecSink {
    lines: Arc<Mutex<Vec<String>>>,
}

impl LogSink for VecSink {
    fn emit(&self, line: &str) {
        self.lines.lock().expect("sink lock").push(line.to_owned());
    }

    fn flush(&self) {}

    fn close(&self) {}
}

#[tokio::test]
async fn ambient_fields_ride_along_and_explicit_fields_win() {
    let sink = Arc::new(VecSink::default());
    let lines = Arc::clone(&sink.lines);
    let logger = AppLogger::new(sink, LogLevel::Trace);

    logger.info("outside", &[]);
    with_ambient_log_fields(
        vec![
            (String::from("tenant"), String::from("acme")),
            (String::from("mode"), String::from("ambient")),
            (String::from("level"), String::from("spoof")),
        ],
        async {
            logger.info("inside", &[("mode", LogValue::Text(String::from("explicit")))]);
        },
    )
    .await;
    logger.info("after", &[]);

    let lines = lines.lock().expect("lines lock").clone();
    assert_eq!(lines.len(), 3, "three records emitted: {lines:?}");
    assert!(!lines[0].contains("tenant"), "no ambient fields outside the scope: {}", lines[0]);
    assert!(lines[1].contains("tenant=acme"), "ambient field emitted inside scope: {}", lines[1]);
    assert!(lines[1].contains("mode=explicit"), "explicit field wins over ambient: {}", lines[1]);
    assert!(lines[1].contains("level=info"), "reserved keys cannot be spoofed ambiently: {}", lines[1]);
    assert!(!lines[1].contains("spoof"), "ambient reserved value dropped: {}", lines[1]);
    assert!(!lines[2].contains("tenant"), "scope ended cleanly: {}", lines[2]);
}
