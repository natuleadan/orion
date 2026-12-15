//! Transparent gzip request-body decoding for the ingress paths.

use std::collections::BTreeMap;

use orion_contracts::{DomainError, ErrorKind};

pub(crate) fn decode_gzip_if_needed(
    headers: &mut BTreeMap<String, String>,
    body: Vec<u8>,
    max_body: usize,
) -> Result<Vec<u8>, DomainError> {
    let Some(encoding) = headers.get("content-encoding").cloned() else {
        return Ok(body);
    };
    let codings: Vec<&str> = encoding.split(',').map(str::trim).filter(|token| !token.is_empty()).collect();
    if !codings.iter().any(|token| token.eq_ignore_ascii_case("gzip")) {
        return Ok(body);
    }
    if codings.len() > 1 {
        return Err(DomainError::new(
            ErrorKind::UnsupportedMediaType,
            "HTTP_GUNZIP_STACKED",
            "stacked content encodings are not decompressed",
        ));
    }
    if !body.starts_with(&[0x1F, 0x8B]) {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "HTTP_GUNZIP_INVALID",
            "gzip body is malformed",
        ));
    }
    let decoded = orion_codec::gzip_decompress_bounded(&body, max_body).map_err(|_err| {
        DomainError::new(
            ErrorKind::PayloadTooLarge,
            "HTTP_GUNZIP_TOO_LARGE",
            "request body exceeds maximum size after gunzip",
        )
    })?;
    // The body is plain now; drop the stale encoding header so downstream
    // handlers never reinterpret it.
    headers.remove("content-encoding");
    Ok(decoded)
}


#[cfg(test)]
mod gunzip_tests {
    use std::collections::BTreeMap;

    use super::decode_gzip_if_needed;
    use orion_contracts::ErrorKind;

    fn headers_with(value: &str) -> BTreeMap<String, String> {
        BTreeMap::from([(String::from("content-encoding"), String::from(value))])
    }

    #[test]
    fn gunzip_decodes_single_coding_and_removes_the_header() {
        let compressed = orion_codec::gzip_compress(b"hello-orion");
        let mut headers = headers_with("gzip");
        let decoded = decode_gzip_if_needed(&mut headers, compressed, 1024).expect("gunzip");
        assert_eq!(decoded, b"hello-orion");
        assert!(!headers.contains_key("content-encoding"), "stale encoding header removed");
    }

    #[test]
    fn gunzip_rejects_stacked_and_malformed_bodies() {
        let mut stacked = headers_with("deflate, gzip");
        let err = decode_gzip_if_needed(&mut stacked, vec![0x1F, 0x8B, 1], 1024).expect_err("stacked rejected");
        assert_eq!(err.kind(), ErrorKind::UnsupportedMediaType);

        let mut bogus = headers_with("gzip");
        let err = decode_gzip_if_needed(&mut bogus, b"not gzip".to_vec(), 1024).expect_err("malformed rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);

        let mut plain = headers_with("br");
        let body = decode_gzip_if_needed(&mut plain, b"raw".to_vec(), 1024).expect("non-gzip untouched");
        assert_eq!(body, b"raw");
    }
}
