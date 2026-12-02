//! Nominal assertions for every frozen HTTP/3 corpus seed.

use std::fs;
use std::path::Path;

use orion_transport_h3::{QpackGuard, decode_quic_varint, encode_goaway_frame, fuzz_parse_h3};

#[test]
fn all_five_frozen_h3_seeds_have_nominal_assertions() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/h3");
    let mut count = 0_usize;
    for entry in fs::read_dir(&corpus).expect("read h3 corpus").flatten() {
        if entry.path().is_file() {
            fuzz_parse_h3(&fs::read(entry.path()).expect("seed bytes"));
            count += 1;
        }
    }
    assert_eq!(count, 5, "corpus/h3 must hold five frozen seeds");

    let goaway = fs::read(corpus.join("seed_01_goaway.bin")).expect("seed_01");
    assert_eq!(decode_quic_varint(&goaway).expect("type"), (0x07, 1));
    assert_eq!(goaway, encode_goaway_frame(4).expect("goaway"));

    let valid = fs::read(corpus.join("seed_01_valid_frame.bin")).expect("seed_01_valid");
    assert_eq!(decode_quic_varint(&valid[..1]).expect("type"), (1, 1));
    assert_eq!(decode_quic_varint(&valid[1..]).expect("length"), (16, 1));
    assert_eq!(&valid[2..], &b"GET /health"[..]);

    let oversize = fs::read(corpus.join("seed_02_oversize_qpack.bin")).expect("seed_02_oversize");
    assert_eq!(oversize, [0x01_u8, 0x80, 0x01, 0x00, 0x00]);
    assert_eq!(decode_quic_varint(&oversize[1..]).expect("length"), (65_536, 4));
    assert!(
        QpackGuard::default().check_size(65_536).is_err(),
        "oversize QPACK section must produce 431"
    );

    let headers = fs::read(corpus.join("seed_02_qpack_headers.bin")).expect("seed_02_headers");
    assert_eq!(
        QpackGuard::default()
            .decode_and_check_headers(&headers)
            .expect("qpack headers"),
        vec![(String::from(":path"), String::from("/health"))]
    );

    let truncated = fs::read(corpus.join("seed_03_truncated_varint.bin")).expect("seed_03");
    assert!(decode_quic_varint(&truncated).is_err());
}
