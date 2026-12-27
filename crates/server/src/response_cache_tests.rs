    use std::collections::BTreeMap;

    use orion_contracts::OperationOutput;

    use super::envelope::{decode_output, encode_output};

    fn output() -> OperationOutput {
        OperationOutput {
            status: 200,
            payload: b"rows".to_vec(),
            metadata: BTreeMap::from([
                (String::from("content-type"), String::from("application/json")),
                (String::from("location"), String::from("/orders/1")),
            ]),
        }
    }

    #[test]
    fn envelope_roundtrips_status_metadata_and_payload() {
        let encoded = encode_output(&output()).expect("encodable");
        let decoded = decode_output(&encoded).expect("decodable");
        assert_eq!(decoded, output());
    }

    #[test]
    fn corrupt_or_foreign_envelopes_miss() {
        assert_eq!(decode_output(&[1]), None, "truncated header");
        assert_eq!(decode_output(&[9, 0, 200, 0, 0]), None, "unknown version");
        assert_eq!(decode_output(&[1, 0]), None, "truncated status");
        let legacy = [0_u8, 200, b'r', b'o'];
        assert_eq!(decode_output(&legacy), None, "pre-version envelope rejected");
        let mut error_status = Vec::from([2_u8]);
        error_status.extend_from_slice(&0_u64.to_be_bytes());
        error_status.extend_from_slice(&500_u16.to_be_bytes());
        error_status.extend_from_slice(&0_u16.to_be_bytes());
        assert_eq!(decode_output(&error_status), None, "status >= 400 never served");
        let truncated_meta = [1_u8, 0, 200, 0, 1, 0, 5, b'a'];
        assert_eq!(decode_output(&truncated_meta), None, "truncated metadata");
    }


#[test]
fn request_generation_tracking_is_bounded_for_cancelled_requests() {
    use super::generation_impl::{MAX_TRACKED_REQUEST_GENERATIONS, RequestGenerations};

    let tracker = RequestGenerations::new();
    for index in 0..u64::try_from(MAX_TRACKED_REQUEST_GENERATIONS + 64).expect("fits") {
        let mut bytes = [0_u8; 16];
        bytes[..8].copy_from_slice(&index.to_le_bytes());
        tracker.remember("orders:list|digest", bytes, index);
    }
    assert!(
        tracker.tracked() <= MAX_TRACKED_REQUEST_GENERATIONS,
        "cancelled requests cannot grow the tracking map without bound"
    );
    assert_eq!(
        tracker.take("orders:list|digest", [0xFF; 16]),
        None,
        "evicted or absent correlation is not tracked"
    );
}
