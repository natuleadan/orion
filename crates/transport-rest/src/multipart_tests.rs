//! Unit tests for `parse_multipart` and `MultipartFields` helpers and extension validation.

use super::*;
use crate::multipart_stream::StreamingMultipartParser;

fn body() -> Vec<u8> {
    b"--b\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nvalue\r\n--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b--\r\n".to_vec()
}

#[test]
fn parses_fields_and_files() {
    let parts = parse_multipart(&body(), "multipart/form-data; boundary=b", MultipartLimits::default())
        .expect("parsed");
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].name, "field");
    assert_eq!(parts[0].bytes, b"value");
    assert_eq!(parts[1].filename.as_deref(), Some("a.txt"));
    assert_eq!(parts[1].content_type.as_deref(), Some("text/plain"));
}

#[test]
fn rejects_wrong_content_type() {
    let err = parse_multipart(&body(), "application/json", MultipartLimits::default())
        .expect_err("rejected");
    assert_eq!(err, RestError::UnsupportedMediaType);
}

#[test]
fn rejects_missing_boundary() {
    let err = parse_multipart(&body(), "multipart/form-data", MultipartLimits::default())
        .expect_err("rejected");
    assert_eq!(err, RestError::BadRequest("missing multipart boundary"));
}

#[test]
fn enforces_part_limit() {
    let limits = MultipartLimits {
        max_parts: 1,
        ..MultipartLimits::default()
    };
    assert!(parse_multipart(&body(), "multipart/form-data; boundary=b", limits).is_err());
}

#[test]
fn enforces_total_limit() {
    let limits = MultipartLimits {
        max_total_bytes: 8,
        ..MultipartLimits::default()
    };
    let err = parse_multipart(&body(), "multipart/form-data; boundary=b", limits)
        .expect_err("rejected");
    assert_eq!(err, RestError::PayloadLimitExceeded);
}

fn file_body() -> Vec<u8> {
    b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n\r\n12345\r\n--b--\r\n".to_vec()
}

#[test]
fn enforces_independent_field_file_and_count_limits() {
    let content_type = "multipart/form-data; boundary=b";
    let limits = MultipartLimits {
        max_field_bytes: 4,
        ..MultipartLimits::default()
    };
    assert_eq!(
        parse_multipart(&body(), content_type, limits).expect_err("field rejected"),
        RestError::PayloadLimitExceeded
    );
    let limits = MultipartLimits {
        max_file_bytes: 4,
        ..MultipartLimits::default()
    };
    assert_eq!(
        parse_multipart(&file_body(), content_type, limits).expect_err("file rejected"),
        RestError::PayloadLimitExceeded
    );
    let limits = MultipartLimits {
        max_files: 0,
        ..MultipartLimits::default()
    };
    assert_eq!(
        parse_multipart(&file_body(), content_type, limits).expect_err("count rejected"),
        RestError::PayloadLimitExceeded
    );
    let limits = MultipartLimits {
        max_field_bytes: 1,
        max_file_bytes: 5,
        max_files: 1,
        ..MultipartLimits::default()
    };
    let parts = parse_multipart(&file_body(), content_type, limits).expect("file allowed");
    assert_eq!(parts[0].filename.as_deref(), Some("a.bin"));
    assert_eq!(parts[0].bytes, b"12345");
}

#[test]
fn form_view_splits_fields_and_files_in_order() {
    let parts = parse_multipart(&body(), "multipart/form-data; boundary=b", MultipartLimits::default())
        .expect("parsed");
    let form = MultipartFields::from_parts(parts);
    assert_eq!(form.fields().len(), 1);
    assert_eq!(form.files().len(), 1);
    assert_eq!(form.text("field"), Some("value"));
    assert_eq!(form.file("file").and_then(|part| part.filename.as_deref()), Some("a.txt"));
    assert_eq!(form.field("absent"), None);
    assert_eq!(form.file("field"), None, "fields are not files");
    assert!(!form.is_empty());
    assert!(MultipartFields::default().is_empty());
}

#[test]
fn typed_field_helpers_parse_and_reject_invalid_values() {
    let payload = b"--b\r\nContent-Disposition: form-data; name=\"count\"\r\n\r\n42\r\n--b\r\nContent-Disposition: form-data; name=\"flag\"\r\n\r\ntrue\r\n--b\r\nContent-Disposition: form-data; name=\"meta\"\r\n\r\n{\"tier\":2}\r\n--b\r\nContent-Disposition: form-data; name=\"bad\"\r\n\r\n{broken\r\n--b\r\nContent-Disposition: form-data; name=\"raw\"\r\n\r\n\xff\xfe\r\n--b--\r\n";
    let parts = parse_multipart(payload, "multipart/form-data; boundary=b", MultipartLimits::default())
        .expect("parsed");
    let form = MultipartFields::from_parts(parts);
    assert_eq!(form.field_as::<u32>("count").expect("count"), 42);
    assert_eq!(form.optional_field_as::<bool>("flag").expect("flag"), Some(true));
    assert_eq!(form.optional_field_as::<bool>("missing").expect("missing"), None);
    let meta = form.field_json("meta").expect("json");
    assert!(matches!(meta, orion_codec::JsonValue::Object(_)));
    assert_eq!(
        form.field_as::<u32>("missing").expect_err("absent"),
        RestError::BadRequest("missing or non-utf8 multipart field")
    );
    assert_eq!(
        form.field_as::<u32>("flag").expect_err("bad u32"),
        RestError::BadRequest("invalid multipart field value")
    );
    assert_eq!(
        form.field_json("bad").expect_err("malformed json"),
        RestError::BadRequest("invalid multipart json field")
    );
    assert_eq!(
        form.optional_field_as::<u32>("raw").expect_err("non-utf8 optional field"),
        RestError::BadRequest("invalid multipart field value")
    );
    assert_eq!(
        form.field_json("raw").expect_err("non-utf8 json field"),
        RestError::BadRequest("missing or non-utf8 multipart field")
    );
}

#[test]
fn extension_validation_allows_clean_extensions_and_rejects_traversal() {
    let ok = MultipartFields::from_parts(vec![MultipartPart {
        name: String::from("avatar"),
        filename: Some(String::from("photo.PNG")),
        content_type: Some(String::from("image/png")),
        bytes: b"png".to_vec(),
    }]);
    assert!(ok.validate_extensions(&["png", ".jpg"]).is_ok());
    assert_eq!(ok.validate_extensions(&["pdf"]), Err(RestError::UnsupportedMediaType));

    let bad_name = MultipartFields::from_parts(vec![MultipartPart {
        name: String::from("avatar"),
        filename: Some(String::from("../evil.png")),
        content_type: None,
        bytes: Vec::new(),
    }]);
    assert_eq!(
        bad_name.validate_extensions(&["png"]),
        Err(RestError::BadRequest("unsafe multipart filename"))
    );
}

#[test]
fn validate_magic_mime_detects_real_signatures_and_rejects_spoofed_extensions() {
    let valid_png = MultipartFields::from_parts(vec![MultipartPart {
        name: String::from("avatar"),
        filename: Some(String::from("avatar.png")),
        content_type: Some(String::from("image/png")),
        bytes: b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec(),
    }]);
    valid_png
        .validate_magic_mime(&["image/png", "image/jpeg"])
        .expect("real png passes");

    let spoofed = MultipartFields::from_parts(vec![MultipartPart {
        name: String::from("avatar"),
        filename: Some(String::from("avatar.png")),
        content_type: Some(String::from("image/png")),
        bytes: b"\x7fELF\x02\x01\x01\x00".to_vec(),
    }]);
    assert_eq!(
        spoofed.validate_magic_mime(&["image/png", "image/jpeg"]),
        Err(RestError::UnsupportedMediaType)
    );
}

fn streaming_parts(body_bytes: &[u8]) -> Vec<crate::multipart_stream::SpooledMultipartPart> {
    let mut parser =
        crate::multipart_stream::StreamingMultipartParser::new(
            "multipart/form-data; boundary=b",
            MultipartLimits::default(),
            1024,
        )
        .expect("parser");
    parser.feed(body_bytes).expect("feed");
    parser.finish().expect("finish")
}

#[test]
fn streaming_parts_validate_magic_filename_and_extension() {
    let body_bytes = b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"photo.png\"\r\nContent-Type: image/png\r\n\r\n\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\r\n--b--\r\n";
    let parts = streaming_parts(body_bytes);
    assert_eq!(parts.len(), 1, "one spooled part");
    let part = &parts[0];
    assert_eq!(part.validate_filename().expect("safe name"), "photo.png");
    assert!(part.validate_extensions(&["png"]).is_ok(), "extension allowed");
    assert_eq!(part.detected_mime().expect("sniffed"), "image/png");
    assert!(part.validate_magic_mime(&["image/png"]).is_ok(), "real png passes");
    assert_eq!(
        part.validate_magic_mime(&["image/jpeg"]),
        Err(RestError::UnsupportedMediaType),
        "spoofed expectation rejected"
    );

    let evil = b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"../evil.txt\"\r\n\r\nhello\r\n--b--\r\n";
    let parts = streaming_parts(evil);
    assert_eq!(
        parts[0].validate_filename(),
        Err(RestError::BadRequest("unsafe multipart filename")),
        "traversal filename rejected on the streaming path"
    );
    assert_eq!(
        parts[0].validate_extensions(&["txt"]),
        Err(RestError::BadRequest("unsafe multipart filename")),
        "extension check also rejects traversal"
    );
}

#[test]
fn detect_mime_from_bytes_recognizes_json_and_html() {
    assert_eq!(detect_mime_from_bytes(b"{\"a\":1}"), "application/json");
    assert_eq!(detect_mime_from_bytes(b"  [1, 2]"), "application/json");
    assert_eq!(detect_mime_from_bytes(b"<!DOCTYPE html><html>"), "text/html");
    assert_eq!(detect_mime_from_bytes(b"<HTML>hi"), "text/html");
    assert_eq!(detect_mime_from_bytes(b"plain text"), "text/plain");
}

#[test]
fn bounded_part_headers_reject_oversized_and_too_many_lines() {
    let content_type = "multipart/form-data; boundary=b";
    let oversized = format!(
        "--b\r\nContent-Disposition: form-data; name=\"field\"\r\nx-pad: {}\r\n\r\nvalue\r\n--b--\r\n",
        "a".repeat(9_000)
    );
    assert_eq!(
        parse_multipart(oversized.as_bytes(), content_type, MultipartLimits::default()).expect_err("oversized part header"),
        RestError::PayloadLimitExceeded
    );
    let mut parser = StreamingMultipartParser::new(content_type, MultipartLimits::default(), 64 * 1024).expect("parser");
    let feed = parser.feed(oversized.as_bytes()).expect_err("streaming oversized header");
    assert_eq!(feed, RestError::PayloadLimitExceeded);

    let mut header = String::from("--b\r\nContent-Disposition: form-data; name=\"field\"\r\n");
    for index in 0..33 {
        use std::fmt::Write as _;
        let _ = write!(header, "x-h{index}: v\r\n");
    }
    header.push_str("\r\nvalue\r\n--b--\r\n");
    assert_eq!(
        parse_multipart(header.as_bytes(), content_type, MultipartLimits::default()).expect_err("too many part headers"),
        RestError::PayloadLimitExceeded
    );
    let mut parser = StreamingMultipartParser::new(content_type, MultipartLimits::default(), 64 * 1024).expect("parser2");
    assert_eq!(parser.feed(header.as_bytes()).expect_err("streaming too many headers"), RestError::PayloadLimitExceeded);
}

#[test]
fn part_header_syntax_nested_multipart_and_boundary_cap_are_enforced() {
    let content_type = "multipart/form-data; boundary=b";
    for raw in [
        &b"--b\r\nContent-Disposition : form-data; name=\"f\"\r\n\r\nv\r\n--b--\r\n"[..],
        &b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\nbad name: v\r\n\r\nv\r\n--b--\r\n"[..],
        &b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\nx: a\x00b\r\n\r\nv\r\n--b--\r\n"[..],
        &b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\nv\r\n--b--\r\n"[..],
        &b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\nContent-Disposition: form-data; name=\"g\"\r\n\r\nv\r\n--b--\r\n"[..],
    ] {
        let err = parse_multipart(raw, content_type, MultipartLimits::default()).expect_err("malformed part header");
        assert!(matches!(err, RestError::BadRequest(_)), "bad request expected: {err:?}");
    }
    let boundary70 = "a".repeat(70);
    let boundary71 = "a".repeat(71);
    let body70 = format!(
        "--{boundary70}\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nvalue\r\n--{boundary70}--\r\n"
    );
    let content_type70 = format!("multipart/form-data; boundary={boundary70}");
    let parts = parse_multipart(body70.as_bytes(), &content_type70, MultipartLimits::default()).expect("70 boundary accepted");
    assert_eq!(parts.len(), 1, "one part parsed with 70-char boundary");
    assert_eq!(parts[0].name, "field", "part name parsed");
    assert_eq!(parts[0].bytes, b"value", "part bytes parsed");
    let mut parser = StreamingMultipartParser::new(&content_type70, MultipartLimits::default(), 1_024).expect("streaming 70 boundary");
    for chunk in body70.as_bytes().chunks(3) {
        parser.feed(chunk).expect("chunked feed");
    }
    let spooled = parser.finish().expect("streaming finish");
    assert_eq!(spooled.len(), 1, "streaming parses 70-char boundary in chunks");
    assert_eq!(spooled[0].name(), "field", "streaming part name");
    assert_eq!(spooled[0].read_bytes().expect("read spooled"), b"value", "streaming part bytes");
    assert_eq!(
        parse_multipart(body70.as_bytes(), &format!("multipart/form-data; boundary={boundary71}"), MultipartLimits::default())
            .expect_err("71-char boundary rejected"),
        RestError::BadRequest("invalid multipart boundary")
    );
    assert!(StreamingMultipartParser::new(&format!("multipart/form-data; boundary={boundary71}"), MultipartLimits::default(), 1024).is_err());
}

#[test]
fn part_header_quoted_parameters_duplicates_and_empty_names_are_strict() {
    let content_type = "multipart/form-data; boundary=b";
    let quoted = b"--b\r\nContent-Disposition: form-data; name=\"field\"; filename=\"a;b.txt\"\r\n\r\nv\r\n--b--\r\n";
    let parts = parse_multipart(quoted, content_type, MultipartLimits::default()).expect("quoted semicolon");
    assert_eq!(parts[0].filename.as_deref(), Some("a;b.txt"), "semicolon stays inside quoted value");
    let escaped = b"--b\r\nContent-Disposition: form-data; name=\"field\"; filename=\"a\\\"b.txt\"\r\n\r\nv\r\n--b--\r\n";
    let parts = parse_multipart(escaped, content_type, MultipartLimits::default()).expect("escaped quote");
    assert_eq!(parts[0].filename.as_deref(), Some("a\"b.txt"), "escaped quote decoded");
    for raw in [
        &b"--b\r\nContent-Disposition: form-data; name=\"\"\r\n\r\nv\r\n--b--\r\n"[..],
        &b"--b\r\nContent-Disposition: form-data\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nv\r\n--b--\r\n"[..],
        &b"--b\r\nContent-Disposition: form-data; name=\"field; filename=\"unterminated\r\n\r\nv\r\n--b--\r\n"[..],
        &b"--b\r\nContent-Disposition: form-data; name=\"field\"\r\nContent-Type: text/plain\r\nContent-Type: text/plain\r\n\r\nv\r\n--b--\r\n"[..],
        &b"--b\r\nContent-Disposition: form-data; name=a b\r\n\r\nv\r\n--b--\r\n"[..],
    ] {
        let err = parse_multipart(raw, content_type, MultipartLimits::default()).expect_err("invalid disposition");
        assert!(matches!(err, RestError::BadRequest(_)), "bad request expected: {err:?}");
    }
    let oversized = format!(
        "--b\r\nContent-Disposition: form-data; name=\"field\"\r\nx-pad: {}\r\n\r\nv\r\n--b--\r\n",
        "a".repeat(9_000)
    );
    let mut parser = StreamingMultipartParser::new(content_type, MultipartLimits::default(), 1_048_576).expect("parser");
    let mut failed = None;
    for chunk in oversized.as_bytes().chunks(64) {
        if let Err(err) = parser.feed(chunk) {
            failed = Some(err);
            break;
        }
    }
    assert_eq!(failed, Some(RestError::PayloadLimitExceeded), "split oversized header still bounded");
}
#[test]
fn anchored_delimiters_skip_preamble_epilogue_and_padding() {
    let raw = b"preamble junk --b not a line\r\n--b \t \r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nvalue shot --b midline\r\n--bnotacloser\r\nstill field\r\n--b-- \t\r\nepilogue here";
    let parts = parse_multipart(raw, "multipart/form-data; boundary=b", MultipartLimits::default()).expect("parsed");
    assert_eq!(parts.len(), 1, "one real part survives anchoring");
    assert_eq!(parts[0].name, "field");
    assert_eq!(parts[0].bytes, b"value shot --b midline\r\n--bnotacloser\r\nstill field", "boundary-like content stays inside the part");
}

#[test]
fn streaming_parser_accepts_transport_padding_after_delimiters() {
    let raw = b"--b \t\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nv\r\n--b-- \t\r\n";
    let parts = streaming_parts(raw);
    assert_eq!(parts.len(), 1, "padded delimiters close the stream");
}
