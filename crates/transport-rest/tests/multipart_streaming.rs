//! Behavioral tests for `StreamingMultipartParser` (`spool-to-disk`, split boundaries, RAII cleanup).

use std::io::Cursor;

use orion_transport_rest::error::RestError;
use orion_transport_rest::{
    MultipartLimits, SpoolStorage, StreamingMultipartParser, parse_multipart_spooled_reader,
};

#[test]
fn streaming_multipart_spills_large_file_to_disk_across_byte_chunks_and_cleans_up() {
    let ct = "multipart/form-data; boundary=BOUNDARY";
    let file_payload = vec![b'Z'; 128];
    let mut raw = Vec::new();
    raw.extend_from_slice(b"--BOUNDARY\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n");
    raw.extend_from_slice(b"--BOUNDARY\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"big.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n");
    raw.extend_from_slice(&file_payload);
    raw.extend_from_slice(b"\r\n--BOUNDARY--\r\n");

    let mut parser = StreamingMultipartParser::new(ct, MultipartLimits::default(), 32)
        .expect("streaming parser");
    for byte_chunk in raw.chunks(1) {
        parser.feed(byte_chunk).expect("byte chunk feed");
    }
    let parts = parser.finish().expect("finish");
    assert_eq!(parts.len(), 2, "expected 2 parts");
    assert_eq!(parts[0].name(), "title");
    assert!(matches!(parts[0].storage(), SpoolStorage::Memory { bytes: 5 }), "small field stays in RAM");
    assert_eq!(parts[0].read_bytes().expect("field bytes"), b"hello");

    assert_eq!(parts[1].name(), "doc");
    assert_eq!(parts[1].filename(), Some("big.bin"));
    assert_eq!(parts[1].content_type(), Some("application/octet-stream"));
    assert!(
        matches!(parts[1].storage(), SpoolStorage::Disk { bytes: 128 }),
        "file above 32B threshold must spill to disk: {:?}",
        parts[1].storage()
    );
    let temp_path = parts[1].temp_path().expect("temp path").to_path_buf();
    assert!(temp_path.exists(), "spooled temp file must exist while part is alive");
    assert_eq!(parts[1].read_bytes().expect("spooled bytes"), file_payload);

    drop(parts);
    assert!(!temp_path.exists(), "temp file must be removed on Drop");
}

#[test]
fn streaming_multipart_enforces_limits_and_reader_entry() {
    let ct = "multipart/form-data; boundary=b";
    let body = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n0123456789\r\n--b--\r\n";

    let mut parser = StreamingMultipartParser::new(
        ct,
        MultipartLimits {
            max_file_bytes: 4,
            ..MultipartLimits::default()
        },
        2,
    )
    .expect("parser");
    let err = parser.feed(body).expect_err("must reject oversized file");
    assert_eq!(err, RestError::PayloadLimitExceeded);
    assert!(parser.finish().is_err(), "finish after failed feed must fail");

    for (label, limits) in [
        ("total", MultipartLimits { max_total_bytes: 10, ..MultipartLimits::default() }),
        ("parts", MultipartLimits { max_parts: 0, ..MultipartLimits::default() }),
        ("files", MultipartLimits { max_files: 0, ..MultipartLimits::default() }),
        ("part_bytes", MultipartLimits { max_part_bytes: 4, ..MultipartLimits::default() }),
    ] {
        let mut p = StreamingMultipartParser::new(ct, limits, 2).expect(label);
        assert_eq!(p.feed(body).expect_err(label), RestError::PayloadLimitExceeded, "{label}");
    }
    let field_body = b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n0123456789\r\n--b--\r\n";
    let mut fp = StreamingMultipartParser::new(
        ct,
        MultipartLimits {
            max_field_bytes: 4,
            ..MultipartLimits::default()
        },
        2,
    )
    .expect("field limit");
    assert_eq!(fp.feed(field_body).expect_err("field cap"), RestError::PayloadLimitExceeded);

    let parts = parse_multipart_spooled_reader(
        Cursor::new(body),
        ct,
        MultipartLimits::default(),
        4,
    )
    .expect("reader parse");
    assert_eq!(parts.len(), 1);
    assert!(matches!(parts[0].storage(), SpoolStorage::Disk { bytes: 10 }));
    assert_eq!(parts[0].read_bytes().expect("bytes"), b"0123456789");
}

#[test]
fn part_header_limits_are_caller_supplied() {
    let ct = "multipart/form-data; boundary=b";
    let body = b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nvalue\r\n--b--\r\n";
    let tight = MultipartLimits { max_part_header_bytes: 16, ..MultipartLimits::default() };
    assert!(orion_transport_rest::parse_multipart(body, ct, tight).is_err(), "part header over the caller limit rejected");
    let roomy = MultipartLimits { max_part_header_bytes: 8192, ..MultipartLimits::default() };
    let parts = orion_transport_rest::parse_multipart(body, ct, roomy).expect("raised limit admits");
    assert_eq!(parts.len(), 1);
    let few_lines = MultipartLimits { max_part_header_lines: 0, ..MultipartLimits::default() };
    assert!(orion_transport_rest::parse_multipart(body, ct, few_lines).is_err(), "zero header lines admits no part header");
}
