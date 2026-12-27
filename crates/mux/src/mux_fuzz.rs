//! Observable mux fuzz analysis: smuggling, `q=NaN`, broken UTF-8 and large headers.

use super::{DetectedProtocol, IncrementalSniffer, RapidResetGuard, sniff_preface};

/// Header-section threshold that marks a 64 KiB adversarial input.
pub(crate) const MUX_HEADER_CAP_BYTES: usize = 65_536;

/// Deterministic findings produced by one mux fuzz input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools, reason = "four independent fuzz signals in one report")]
pub(crate) struct MuxFuzzReport {
    /// Protocol from the direct preface sniffer.
    pub preface: DetectedProtocol,
    /// Protocol from the incremental sniffer.
    pub sniffed: DetectedProtocol,
    /// Both `Content-Length` and `Transfer-Encoding` are present.
    pub cl_te_conflict: bool,
    /// An `Accept` quality token is non-numeric or NaN.
    pub q_nan: bool,
    /// The header section is not valid UTF-8.
    pub invalid_utf8: bool,
    /// The header section reaches the 64 KiB cap.
    pub oversized_headers: bool,
}

impl Default for MuxFuzzReport {
    fn default() -> Self {
        Self {
            preface: DetectedProtocol::Unknown,
            sniffed: DetectedProtocol::Unknown,
            cl_te_conflict: false,
            q_nan: false,
            invalid_utf8: false,
            oversized_headers: false,
        }
    }
}

/// Analyzes one untrusted mux input without allocating proportional to its length.
#[must_use]
pub(crate) fn analyze_mux_input(data: &[u8]) -> MuxFuzzReport {
    let mut sniffer = IncrementalSniffer::new();
    for chunk in data.chunks(3) {
        let _detected = sniffer.feed(chunk);
    }
    let mut report = MuxFuzzReport {
        preface: sniff_preface(data),
        sniffed: sniff_preface(&sniffer.clone().into_prefix()),
        ..MuxFuzzReport::default()
    };
    let terminator = data
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map_or(data.len(), |position| position.saturating_add(4));
    let header_end = terminator.min(data.len());
    let headers = &data[..header_end];
    report.oversized_headers = headers.len() >= MUX_HEADER_CAP_BYTES;
    let Ok(text) = std::str::from_utf8(headers) else {
        report.invalid_utf8 = true;
        return report;
    };
    let mut content_length = false;
    let mut transfer_encoding = false;
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        match name.as_str() {
            "content-length" => content_length = true,
            "transfer-encoding" => transfer_encoding = true,
            "accept" => report.q_nan |= invalid_quality(value),
            _ => {}
        }
    }
    report.cl_te_conflict = content_length && transfer_encoding;
    report
}

fn invalid_quality(value: &str) -> bool {
    let lowered = value.to_ascii_lowercase();
    let Some(position) = lowered.find("q=") else {
        return false;
    };
    let tail = &lowered[position.saturating_add(2)..];
    let token = tail
        .split([',', ';'])
        .next()
        .unwrap_or_default()
        .trim();
    token.parse::<f32>().map_or(true, f32::is_nan)
}

/// Exercises every mux parser reached by the `fuzz_mux_preface` target.
pub(crate) fn exercise(data: &[u8]) {
    let _report = analyze_mux_input(data);
    let mut guard = RapidResetGuard::new(10, 1_000);
    for (index, _byte) in data.iter().enumerate() {
        let _reset = guard.record_reset(u64::try_from(index).unwrap_or(0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    #[test]
    fn frozen_mux_corpus_is_replayed_deterministically() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/mux");
        let mut count = 0_usize;
        for entry in fs::read_dir(&dir).expect("read corpus/mux").flatten() {
            if !entry.path().is_file() {
                continue;
            }
            let bytes = fs::read(entry.path()).expect("corpus seed");
            exercise(&bytes);
            assert_eq!(analyze_mux_input(&bytes), analyze_mux_input(&bytes));
            count += 1;
        }
        assert!(count >= 5, "corpus/mux must hold at least five frozen seeds");
    }

    #[test]
    fn adversarial_headers_are_reported_without_panics() {
        let smuggling = b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\nbody";
        let report = analyze_mux_input(smuggling);
        assert!(report.cl_te_conflict, "CL plus TE is a smuggling signal");
        assert_eq!(report.preface, DetectedProtocol::Http1);

        let nan = b"GET / HTTP/1.1\r\nAccept: text/*;q=NaN\r\n\r\n";
        assert!(analyze_mux_input(nan).q_nan, "non-finite quality is reported");
        assert!(!analyze_mux_input(b"GET / HTTP/1.1\r\nAccept: text/*;q=0.5\r\n\r\n").q_nan);

        let broken = b"GET / HTTP/1.1\r\nX-Bad: \xff\xfe\r\n\r\n";
        assert!(analyze_mux_input(broken).invalid_utf8);

        let mut large = b"GET / HTTP/1.1\r\nX-Big: ".to_vec();
        large.resize(65_536_usize + 8, b'a');
        large.extend_from_slice(b"\r\n\r\n");
        assert!(analyze_mux_input(&large).oversized_headers);
        exercise(&large);
    }

    #[test]
    fn seeded_inputs_stay_within_the_report_contract() {
        let mut state = 0x1234_5678_9abc_def0_u64;
        for _ in 0..512 {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let len = usize::try_from(state >> 56).unwrap_or(0) % 96;
            let bytes: Vec<u8> = (0..len)
                .map(|index| {
                    let offset = u64::try_from(index).unwrap_or(0);
                    state = state.wrapping_mul(2_862_933_555_777_941_757).wrapping_add(offset);
                    u8::try_from((state >> 24) & 0xff).unwrap_or(0)
                })
                .collect();
            exercise(&bytes);
            let first = analyze_mux_input(&bytes);
            assert_eq!(first, analyze_mux_input(&bytes), "report must be deterministic");
        }
    }
}
