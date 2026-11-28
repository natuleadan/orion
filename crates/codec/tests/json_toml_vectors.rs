//! Adversarial, property-based, and corpus replay tests for `orion-codec`.

use std::fs;
use std::path::Path;

use orion_codec::{
    CodecError, JsonLimits, JsonValue, MapEnvSource, NdjsonDecoder, OpenApiDocument, OperationSpec,
    SseFrameDecoder, check_plaintext_secrets, expand_env_vars, fuzz_parse_gzip, fuzz_parse_json,
    fuzz_parse_sse, fuzz_parse_toml, gzip_compress, gzip_decompress_bounded, parse_byte_size,
    parse_json, parse_json_with_limits, parse_toml, to_json_string,
};

#[test]
fn json_adversarial_duplicate_keys_surrogates_depth_empty_and_non_finite() {
    assert_eq!(parse_json(""), Err(CodecError::InvalidJson));
    assert_eq!(parse_json("   "), Err(CodecError::InvalidJson));
    assert_eq!(
        parse_json(r#"{"a":1,"a":2}"#),
        Err(CodecError::DuplicateKey)
    );
    assert_eq!(
        parse_json(r#""\ud800""#),
        Err(CodecError::InvalidJson)
    );
    assert_eq!(
        parse_json(r#""\udc00""#),
        Err(CodecError::InvalidJson)
    );
    assert_eq!(
        to_json_string(&JsonValue::Float(f64::NAN)),
        Err(CodecError::NonFiniteNumber)
    );

    let mut deep = "[".repeat(40);
    deep.push_str(&"]".repeat(40));
    assert_eq!(
        parse_json_with_limits(
            &deep,
            JsonLimits {
                max_depth: 16,
                ..JsonLimits::default()
            }
        ),
        Err(CodecError::SizeLimitExceeded)
    );

    let val = parse_json(r#"{"ok":true,"arr":[1,2,"hi"]}"#).expect("valid json");
    let serialized = to_json_string(&val).expect("serialize");
    assert_eq!(parse_json(&serialized).expect("roundtrip"), val);
}

#[test]
fn ndjson_and_sse_split_crlf_and_malformed_frames() {
    let mut ndjson = NdjsonDecoder::new(JsonLimits::default());
    let first = ndjson.push(b"{\"x\":1}\r\n{\"y\":").expect("partial");
    assert_eq!(first.len(), 1);
    let second = ndjson.push(b"2}\n").expect("complete");
    assert_eq!(second.len(), 1);
    assert_eq!(ndjson.finish().expect("eof"), None);

    let mut sse = SseFrameDecoder::new(4096);
    assert_eq!(sse.push(b":comment\r").expect("split cr"), []);
    assert_eq!(
        sse.push(b"\nid: 42\nevent: ping\ndata: one\r\n").expect("lines"),
        []
    );
    let events = sse.push(b"data: two\r\nretry: 1500\r\n\r\n").expect("dispatch");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id.as_deref(), Some("42"));
    assert_eq!(events[0].event.as_deref(), Some("ping"));
    assert_eq!(events[0].data, "one\ntwo");
    assert_eq!(events[0].retry_ms, Some(1500));
    assert_eq!(sse.last_event_id(), Some("42"));
}

#[test]
fn toml_env_recursion_plaintext_secrets_sizes_and_openapi_rfc9457() {
    let mut env = MapEnvSource::new();
    env.insert("NESTED", "${LOOP}");
    assert_eq!(
        expand_env_vars("val=${NESTED}", &env),
        Err(CodecError::RecursiveEnvVar)
    );

    env.insert("PORT", "8080");
    assert_eq!(
        expand_env_vars("port=${PORT:-3000}", &env).expect("expand"),
        "port=8080"
    );

    let bad_cfg = parse_toml("[auth]\napi_key = \"sk-live-secret\"\n").expect("toml");
    assert_eq!(
        check_plaintext_secrets(&bad_cfg),
        Err(CodecError::PlaintextSecret)
    );

    let good_cfg = parse_toml("[auth]\napi_key = \"${ORION_API_KEY}\"\n").expect("toml");
    assert!(check_plaintext_secrets(&good_cfg).is_ok());

    assert_eq!(parse_byte_size("64 KiB").expect("kib"), 65_536);
    assert_eq!(parse_byte_size("2 MiB").expect("mib"), 2_097_152);

    let mut doc = OpenApiDocument::new("Orion", "0.2.0");
    doc.add_operation(
        "/items",
        "GET",
        OperationSpec {
            summary: String::from("List items"),
            status_codes: vec![200, 404],
        },
    );
    doc.add_operation(
        "/items",
        "POST",
        OperationSpec {
            summary: String::from("Create item"),
            status_codes: vec![201, 400],
        },
    );
    let spec = doc.to_json().expect("openapi json");
    assert!(spec.contains("\"/items\""));
    assert!(spec.contains("\"get\"") && spec.contains("\"post\""));
    assert!(spec.contains("#/components/schemas/ProblemDetails"));
}

#[test]
fn gzip_roundtrip_and_anti_bomb_limit() {
    let payload = b"orion-bounded-compression-payload-".repeat(40);
    let gz = gzip_compress(&payload);
    let restored = gzip_decompress_bounded(&gz, 4096).expect("decompress");
    assert_eq!(restored, payload);

    assert_eq!(
        gzip_decompress_bounded(&gz, 64),
        Err(CodecError::DecompressionBomb)
    );
}

#[test]
fn replay_frozen_codec_corpora_with_assertions() {
    type FuzzRunner = fn(&[u8]);
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let suites: [(&str, FuzzRunner); 4] = [
        ("json", fuzz_parse_json),
        ("toml", fuzz_parse_toml),
        ("sse", fuzz_parse_sse),
        ("gzip", fuzz_parse_gzip),
    ];
    for (dir, runner) in suites {
        let path = base.join(dir);
        let mut count = 0_usize;
        for entry in fs::read_dir(&path).expect("corpus dir").flatten() {
            if entry.path().is_file() {
                let bytes = fs::read(entry.path()).expect("seed bytes");
                runner(&bytes);
                count += 1;
            }
        }
        assert!(count >= 3, "corpus/{dir} must contain at least 3 seeds");
    }

    let gz_bad = fs::read(base.join("gzip/seed_01_bad.bin")).expect("gz bad");
    assert!(gzip_decompress_bounded(&gz_bad, 1_024).is_err());
    let gz_corrupt = fs::read(base.join("gzip/seed_03_corrupt.bin")).expect("gz corrupt");
    assert!(gzip_decompress_bounded(&gz_corrupt, 1_024).is_err());
    let sse_dir = base.join("sse");
    let mut sse_dec = SseFrameDecoder::new(4_096);
    let mut saw_sse_event = false;
    for entry in fs::read_dir(&sse_dir).expect("sse").flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("seed");
            if let Ok(events) = sse_dec.push(&bytes)
                && !events.is_empty()
            {
                saw_sse_event = true;
            }
        }
    }
    assert!(saw_sse_event, "corpus/sse must yield at least one parsed SSE event");
}
