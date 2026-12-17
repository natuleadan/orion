//! Behavioral tests for pretty JSON output, positioned errors, typed
//! pointer access, raw-number fidelity and block-wise parser fast paths.

use std::collections::BTreeMap;

use orion_codec::{
    CodecError, JsonLimits, JsonValue, ScalarStringScanner, StringScanner, SwarStringScanner,
    parse_json, parse_json_detailed, parse_json_with_limits, parse_json_with_scanner,
    to_json_string, to_json_string_pretty, to_json_string_pretty_with_indent,
};
use orion_codec::json_pointer::{JsonPointerSegment, get_by_json_pointer, get_by_pointer, parse_json_pointer};

fn obj(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::Object(pairs.into_iter().map(|(k, v)| (String::from(k), v)).collect())
}

// Pretty serialization

#[test]
fn pretty_uses_two_space_default_indent() {
    let value = obj(vec![
        ("a", JsonValue::Integer(1)),
        ("b", JsonValue::Array(vec![JsonValue::Bool(true), JsonValue::Null])),
    ]);
    let expected = "{\n  \"a\": 1,\n  \"b\": [\n    true,\n    null\n  ]\n}";
    assert_eq!(to_json_string_pretty(&value).expect("pretty"), expected, "pretty layout exact");
}

#[test]
fn pretty_accepts_tab_indent_and_collapses_empty_containers() {
    let value = obj(vec![("empty", JsonValue::Object(BTreeMap::new())), ("list", JsonValue::Array(vec![]))]);
    let text = to_json_string_pretty_with_indent(&value, "\t").expect("tab indent");
    assert_eq!(text, "{\n\t\"empty\": {},\n\t\"list\": []\n}", "tab indent, empty containers collapsed");
    assert_eq!(to_json_string_pretty(&JsonValue::Integer(3)).expect("scalar"), "3", "scalar has no newline");
    assert_eq!(to_json_string_pretty(&JsonValue::String(String::new())).expect("empty string"), "\"\"", "empty string stays quoted without newline");
}

#[test]
fn pretty_rejects_invalid_indent() {
    let value = JsonValue::Integer(1);
    assert_eq!(to_json_string_pretty_with_indent(&value, ""), Err(CodecError::InvalidJson), "empty indent rejected");
    assert_eq!(to_json_string_pretty_with_indent(&value, "         "), Err(CodecError::InvalidJson), "nine spaces rejected");
    assert_eq!(to_json_string_pretty_with_indent(&value, "x"), Err(CodecError::InvalidJson), "non whitespace indent rejected");
    assert!(to_json_string_pretty_with_indent(&value, "        ").is_ok(), "eight spaces accepted");
}

#[test]
fn compact_output_unchanged() {
    let value = parse_json(r#"{"b":[true,null],"a":1}"#).expect("parse");
    assert_eq!(to_json_string(&value).expect("compact"), r#"{"a":1,"b":[true,null]}"#, "compact sorted output preserved");
    let pretty = to_json_string_pretty(&value).expect("pretty");
    assert_eq!(parse_json(&pretty).expect("reparse pretty"), value, "pretty round-trips to the same value");
}

// Positioned parse errors

#[test]
fn detailed_error_reports_offset_line_and_column() {
    let err = parse_json_detailed("{\"a\": }").expect_err("invalid value");
    assert_eq!(err.kind(), &CodecError::InvalidJson, "kind preserved");
    assert_eq!(err.offset(), 6, "offset at the closing brace: {:?}", err.offset());
    assert_eq!(err.line(), 1, "first line");
    assert_eq!(err.column(), 7, "1-based column after the colon space");
    assert!(err.to_string().contains("line 1 column 7"), "display carries position: {err}");
}

#[test]
fn detailed_error_tracks_lines_in_multiline_input() {
    let err = parse_json_detailed("{\n  \"a\": 1,\n  \"b\": tru\n}").expect_err("truncated literal");
    assert_eq!(err.line(), 3, "failure is on the third line: {err}");
    assert!(err.column() >= 3, "column inside the third line: {err}");
}

#[test]
fn detailed_error_column_counts_bytes_with_multibyte_prefix() {
    // Each accented char is 2 bytes: the failure offset is a byte offset and
    // the column counts bytes, so multibyte prefixes widen the column.
    let err = parse_json_detailed("{\"\u{e9}\u{e9}\": }").expect_err("invalid value after multibyte key");
    assert_eq!(err.offset(), 9, "byte offset after two 2-byte chars: {:?}", err.offset());
    assert_eq!(err.column(), 10, "byte column widened by multibyte prefix: {err}");
}

#[test]
fn detailed_error_agrees_with_plain_error_kinds() {
    for input in ["", "   ", "{\"a\":1,\"a\":2}", "\"\\ud800\"", "[1,2", "{\"a\":01}"] {
        let plain = parse_json(input);
        let detailed = parse_json_detailed(input);
        assert_eq!(plain, detailed.map_err(|e| e.kind().clone()), "same kind for {input:?}");
    }
    let limits = JsonLimits { max_bytes: 4, ..JsonLimits::default() };
    let err = orion_codec::parse_json_with_limits_detailed("\"0123456789\"", limits).expect_err("size limit");
    assert_eq!(err.kind(), &CodecError::SizeLimitExceeded, "size limit kind");
    assert_eq!(err.offset(), 4, "size limit stops at the cap");
    let _ = parse_json_with_limits("\"0123456789\"", limits);
}

// Typed pointer access

#[test]
fn typed_pointer_resolves_keys_and_indices() {
    let value = parse_json(r#"{"a":[{"b":7}],"0":"object-key"}"#).expect("parse");
    let path = [JsonPointerSegment::Key(String::from("a")), JsonPointerSegment::Index(0), JsonPointerSegment::from("b")];
    assert_eq!(get_by_pointer(&value, &path), Some(&JsonValue::Integer(7)), "typed path resolves");
    assert_eq!(get_by_pointer(&value, &[JsonPointerSegment::from(0)]), None, "index on object is absent");
    assert_eq!(get_by_pointer(&value, &[JsonPointerSegment::Key(String::from("missing"))]), None, "missing key is absent");
    assert_eq!(get_by_pointer(&value, &[]), Some(&value), "empty path is the document");
    let deep = [JsonPointerSegment::Key(String::from("a")), JsonPointerSegment::Index(9)];
    assert_eq!(get_by_pointer(&value, &deep), None, "index out of range is absent");
}

#[test]
fn rfc6901_pointer_unescapes_and_interprets_by_node() {
    let value = parse_json(r#"{"a/b":1,"m~n":2,"0":"zero","arr":[10,20]}"#).expect("parse");
    assert_eq!(get_by_json_pointer(&value, "").expect("empty"), Some(&value), "empty pointer is the document");
    assert_eq!(get_by_json_pointer(&value, "/a~1b").expect("slash key"), Some(&JsonValue::Integer(1)), "~1 unescapes to slash");
    assert_eq!(get_by_json_pointer(&value, "/m~0n").expect("tilde key"), Some(&JsonValue::Integer(2)), "~0 unescapes to tilde");
    assert_eq!(get_by_json_pointer(&value, "/0").expect("numeric key"), Some(&JsonValue::String(String::from("zero"))), "numeric segment is a key on objects");
    assert_eq!(get_by_json_pointer(&value, "/arr/1").expect("array index"), Some(&JsonValue::Integer(20)), "index on arrays");
    assert_eq!(get_by_json_pointer(&value, "/arr/01").expect("leading zero"), None, "leading-zero index is absent");
    assert_eq!(get_by_json_pointer(&value, "/arr/-").expect("dash index"), None, "dash index is absent");
    assert_eq!(get_by_json_pointer(&value, "/missing/deep").expect("missing"), None, "missing branch is absent");
    assert_eq!(parse_json_pointer("a/b"), Err(CodecError::InvalidJson), "pointer must start with slash");
    assert_eq!(parse_json_pointer("/a~2b"), Err(CodecError::InvalidJson), "invalid escape rejected");
    assert_eq!(parse_json_pointer("/").expect("root key"), vec![String::new()], "single slash is the empty key");
}

// Raw-number fidelity

#[test]
fn integers_beyond_i64_keep_their_lexeme() {
    assert_eq!(parse_json("9223372036854775807").expect("max"), JsonValue::Integer(i64::MAX), "i64 max stays integer");
    assert_eq!(
        parse_json("9223372036854775808").expect("above max"),
        JsonValue::RawNumber(String::from("9223372036854775808")),
        "above i64 max is preserved verbatim"
    );
    assert_eq!(
        parse_json("-9223372036854775809").expect("below min"),
        JsonValue::RawNumber(String::from("-9223372036854775809")),
        "below i64 min is preserved verbatim"
    );
    let raw = parse_json("{\"big\":18446744073709551615}").expect("u64 max");
    assert_eq!(to_json_string(&raw).expect("serialize"), "{\"big\":18446744073709551615}", "lexeme re-emitted exactly");
    assert_eq!(parse_json(&to_json_string(&raw).expect("serialize")).expect("reparse"), raw, "raw round-trips");
}

#[test]
fn manually_built_invalid_raw_number_fails_serialization() {
    let bad = JsonValue::RawNumber(String::from("01"));
    assert_eq!(to_json_string(&bad), Err(CodecError::InvalidJson), "leading zero lexeme rejected on write");
    let bad2 = JsonValue::RawNumber(String::from("1e"));
    assert_eq!(to_json_string(&bad2), Err(CodecError::InvalidJson), "truncated exponent rejected on write");
}

#[test]
fn raw_number_validates_as_number_in_ranges() {
    use orion_codec::validate_json;
    use orion_contracts::{
        Constraint, FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor,
        SchemaNode, Sensitivity, UnknownFieldsPolicy,
    };
    static U64: SchemaNode = SchemaNode::Primitive(PrimitiveKind::U64);
    static I64: SchemaNode = SchemaNode::Primitive(PrimitiveKind::I64);
    static BIG: &[FieldDescriptor] = &[FieldDescriptor {
        name: "big", alias: None, schema: &U64, presence: Presence::Required,
        sensitivity: Sensitivity::Normal, constraints: &[Constraint::RangeU64 { min: 0, max: u64::MAX }],
        default_value: None, min_role: ProjectionRole::Public,
    }];
    static SMALL: &[FieldDescriptor] = &[FieldDescriptor {
        name: "big", alias: None, schema: &U64, presence: Presence::Required,
        sensitivity: Sensitivity::Normal, constraints: &[Constraint::RangeU64 { min: 0, max: 10 }],
        default_value: None, min_role: ProjectionRole::Public,
    }];
    static FIELDS_I64: &[FieldDescriptor] = &[FieldDescriptor {
        name: "big", alias: None, schema: &I64, presence: Presence::Required,
        sensitivity: Sensitivity::Normal, constraints: &[],
        default_value: None, min_role: ProjectionRole::Public,
    }];
    static DTO_U64: SchemaDescriptor = SchemaDescriptor { name: "Big", unknown_fields: UnknownFieldsPolicy::Reject, fields: BIG };
    static DTO_SMALL: SchemaDescriptor = SchemaDescriptor { name: "Big", unknown_fields: UnknownFieldsPolicy::Reject, fields: SMALL };
    static DTO_I64: SchemaDescriptor = SchemaDescriptor { name: "Big", unknown_fields: UnknownFieldsPolicy::Reject, fields: FIELDS_I64 };
    let value = parse_json("{\"big\":9223372036854775808}").expect("parse");
    assert!(validate_json(&value, &DTO_U64).is_ok(), "raw above i64 accepted as u64 in range");
    assert!(validate_json(&value, &DTO_SMALL).is_err(), "raw above the constraint max rejected");
    assert!(validate_json(&value, &DTO_I64).is_err(), "raw above i64 rejected for I64 schema");

}

// Block-wise parser fast paths keep exact semantics

#[test]
fn parser_fast_paths_preserve_semantics_at_block_boundaries() {
    for spaces in [0usize, 1, 7, 8, 9, 16, 17, 64] {
        let input = format!("{}[1,{}2]{}", " ".repeat(spaces), " ".repeat(spaces), " ".repeat(spaces));
        assert_eq!(
            parse_json(&input).expect("whitespace runs parse"),
            JsonValue::Array(vec![JsonValue::Integer(1), JsonValue::Integer(2)]),
            "whitespace run of {spaces} accepted identically"
        );
    }
    for digits in ["1", "1234567", "12345678", "123456789", "123456789012345678901234567890"] {
        let value = parse_json(digits).expect("digit run parses");
        assert_eq!(to_json_string(&value).expect("serialize"), digits, "digit run {digits} round-trips");
    }
    assert_eq!(parse_json("1234567x"), Err(CodecError::InvalidJson), "non-digit after block boundary rejected");
    assert_eq!(parse_json("[12345678,1234567x]"), Err(CodecError::InvalidJson), "invalid digit inside second block rejected");
    assert_eq!(parse_json("1.2345678901234567"), Ok(JsonValue::Float(1.234_567_890_123_456_7)), "long fraction parses to the exact f64");
}

#[test]
fn parser_string_segments_preserve_escapes_and_unicode() {
    let long_plain = format!("\"{}\"", "abcd".repeat(600));
    assert_eq!(parse_json(&long_plain).expect("long string"), JsonValue::String("abcd".repeat(600)), "long plain segment");
    let mixed = "\"pre\\n\\u00e9\\ud83d\\ude00post\"";
    assert_eq!(
        parse_json(mixed).expect("mixed escapes"),
        JsonValue::String(String::from("pre\né😀post")),
        "escapes across segment boundaries"
    );
    let unicode = format!("\"{}\"", "áéíóú".repeat(50));
    assert_eq!(parse_json(&unicode).expect("unicode"), JsonValue::String("áéíóú".repeat(50)), "multibyte segments");
    assert_eq!(parse_json("\"unterminated"), Err(CodecError::InvalidJson), "unterminated still invalid");
    assert_eq!(parse_json("\"\u{1}control\""), Err(CodecError::InvalidJson), "raw control still invalid");
}

// Pluggable string scanning

#[test]
fn custom_scanner_plugs_into_the_parser_without_changing_results() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingScanner {
        calls: std::sync::Arc<AtomicUsize>,
    }
    impl StringScanner for CountingScanner {
        fn find_string_special(&self, bytes: &[u8], start: usize) -> Option<usize> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            ScalarStringScanner.find_string_special(bytes, start)
        }
    }

    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let scanner = CountingScanner { calls: std::sync::Arc::clone(&calls) };
    for input in [
        r#"{"a":"plain","b":"with \"escapes\" and \u00e9"}"#,
        "[1, 2.5, true, null, \"text\"]",
        r#""\ud83d\ude00""#,
        "{invalid",
        "\"unterminated",
    ] {
        let via_scanner = parse_json_with_scanner(input, JsonLimits::default(), &scanner);
        assert_eq!(via_scanner, parse_json(input), "scanner result matches default for {input:?}");
        let via_swar = parse_json_with_scanner(input, JsonLimits::default(), &SwarStringScanner);
        assert_eq!(via_swar, parse_json(input), "swar result matches default for {input:?}");
    }
    assert!(calls.load(Ordering::SeqCst) > 0, "custom scanner was actually consulted");
}

#[test]
fn contract_violating_scanner_rejects_instead_of_panicking() {
    struct PastEnd;
    impl StringScanner for PastEnd {
        fn find_string_special(&self, bytes: &[u8], _start: usize) -> Option<usize> {
            Some(bytes.len() + 5)
        }
    }
    struct BehindCursor;
    impl StringScanner for BehindCursor {
        fn find_string_special(&self, _bytes: &[u8], _start: usize) -> Option<usize> {
            Some(0)
        }
    }
    let input = r#"{"a":"text"}"#;
    assert_eq!(
        parse_json_with_scanner(input, JsonLimits::default(), &PastEnd),
        Err(CodecError::InvalidJson),
        "index past the input rejects as invalid"
    );
    assert_eq!(
        parse_json_with_scanner(input, JsonLimits::default(), &BehindCursor),
        Err(CodecError::InvalidJson),
        "index behind the cursor rejects as invalid"
    );
}

#[test]
fn detailed_parse_with_custom_scanner_keeps_position() {
    let err = orion_codec::parse_json_with_limits_detailed_and_scanner(
        "{\n  \"a\": }",
        JsonLimits::default(),
        &ScalarStringScanner,
    )
    .expect_err("invalid value with custom scanner");
    assert_eq!(err.kind(), &CodecError::InvalidJson, "kind preserved with custom scanner");
    assert_eq!(err.line(), 2, "line preserved with custom scanner: {err}");
    assert_eq!(err.column(), 8, "column preserved with custom scanner: {err}");
}

#[test]
fn scanner_pointing_at_plain_byte_rejects_instead_of_looping() {
    struct PlainPointing;
    impl StringScanner for PlainPointing {
        fn find_string_special(&self, _bytes: &[u8], start: usize) -> Option<usize> {
            Some(start)
        }
    }
    let input = r#"{"a":"text"}"#;
    assert_eq!(
        parse_json_with_scanner(input, JsonLimits::default(), &PlainPointing),
        Err(CodecError::InvalidJson),
        "in-bounds index on a plain byte rejects fail-closed"
    );
}
