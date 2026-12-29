//! Offline frozen binary corpus replay for CBOR, `MessagePack`, and Protobuf wire decoders.

#![cfg(all(feature = "cbor-native", feature = "msgpack-native", feature = "protobuf"))]

use std::fs;
use std::path::Path;

use orion_codec::{
    CborLimits, decode_cbor_native, fuzz_parse_msgpack_native, fuzz_parse_proto_wire,
};

fn replay_dir(dir: &Path, mut feed: impl FnMut(&[u8])) -> usize {
    let entries = fs::read_dir(dir).expect("corpus dir must exist");
    let mut count = 0_usize;
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_file() {
            let bytes = fs::read(&path).expect("read seed");
            feed(&bytes);
            count += 1;
        }
    }
    count
}

#[test]
fn replays_frozen_cbor_msgpack_and_protobuf_corpora_without_panics() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");

    let cbor_n = replay_dir(&base.join("cbor"), |data| {
        let _ = decode_cbor_native(data, CborLimits::default());
    });
    assert!(cbor_n >= 3, "cbor corpus must have >= 3 seeds, found {cbor_n}");

    let msgpack_n = replay_dir(&base.join("msgpack"), |data| {
        fuzz_parse_msgpack_native(data);
    });
    assert!(msgpack_n >= 3, "msgpack corpus must have >= 3 seeds, found {msgpack_n}");

    let proto_n = replay_dir(&base.join("protobuf"), |data| {
        fuzz_parse_proto_wire(data);
    });
    assert!(proto_n >= 3, "protobuf corpus must have >= 3 seeds, found {proto_n}");
}
