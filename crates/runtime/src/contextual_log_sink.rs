//! Static-context [`LogSink`] decorator prepending escaped `key=value` fields
//! to every emitted log line.

use std::sync::Arc;

use orion_contracts::LogSink;

/// [`LogSink`] decorator attaching immutable static context fields to every line.
pub struct ContextualLogSink {
    inner: Arc<dyn LogSink>,
    prefix: String,
}

impl core::fmt::Debug for ContextualLogSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ContextualLogSink")
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl ContextualLogSink {
    /// Wraps `inner` and prepends `fields` (sanitized against control/whitespace breaks)
    /// to every emitted record. An empty slice acts as a zero-overhead passthrough.
    #[must_use]
    pub fn new(inner: Arc<dyn LogSink>, fields: &[(&str, &str)]) -> Self {
        let mut prefix = String::new();
        for (key, value) in fields {
            if key.is_empty() {
                continue;
            }
            if !prefix.is_empty() {
                prefix.push(' ');
            }
            for ch in key.chars() {
                if ch.is_control() || ch.is_whitespace() || ch == '=' {
                    prefix.push('_');
                } else {
                    prefix.push(ch);
                }
            }
            prefix.push('=');
            for ch in value.chars() {
                if ch.is_control() || ch.is_whitespace() {
                    prefix.push('_');
                } else {
                    prefix.push(ch);
                }
            }
        }
        Self { inner, prefix }
    }
}

impl LogSink for ContextualLogSink {
    fn emit(&self, line: &str) {
        if self.prefix.is_empty() {
            self.inner.emit(line);
            return;
        }
        let mut combined = String::with_capacity(self.prefix.len() + 1 + line.len());
        combined.push_str(&self.prefix);
        combined.push(' ');
        combined.push_str(line);
        self.inner.emit(&combined);
    }

    fn flush(&self) {
        self.inner.flush();
    }

    fn close(&self) {
        self.inner.close();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use orion_contracts::LogSink;

    use super::ContextualLogSink;
    use crate::ring_log_sink::RingLogSink;

    #[test]
    fn prepends_static_context_and_supports_empty_passthrough() {
        let ring = Arc::new(RingLogSink::new(8));
        let cloned = Arc::clone(&ring);
        let inner: Arc<dyn LogSink> = cloned;
        let passthrough = ContextualLogSink::new(Arc::clone(&inner), &[]);
        passthrough.emit("plain");

        let ctx = ContextualLogSink::new(
            inner,
            &[("service", "orders"), ("region", "us-east")],
        );
        ctx.emit("event=created");
        assert_eq!(
            ring.snapshot(),
            vec!["plain", "service=orders region=us-east event=created"]
        );
    }
}
