//! Request-body `Content-Encoding` handling: codings are decoded
//! in reverse order (each `gzip` layer bounded by `max_body`);
//! `identity` passes through; unknown codings are rejected.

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
    if codings.is_empty() {
        return Err(DomainError::new(
            ErrorKind::UnsupportedMediaType,
            "HTTP_CONTENT_ENCODING_UNSUPPORTED",
            "request content encoding is not supported",
        ));
    }
    if codings.len() == 1 && codings[0].eq_ignore_ascii_case("identity") {
        return Ok(body);
    }
    let mut decoded_any = false;
    let mut current = body;
    for coding in codings.iter().rev() {
        if coding.eq_ignore_ascii_case("identity") {
            continue;
        }
        if !coding.eq_ignore_ascii_case("gzip") {
            return Err(DomainError::new(
                ErrorKind::UnsupportedMediaType,
                "HTTP_CONTENT_ENCODING_UNSUPPORTED",
                "request content encoding is not supported",
            ));
        }
        if !current.starts_with(&[0x1F, 0x8B]) {
            return Err(DomainError::new(
                ErrorKind::BadRequest,
                "HTTP_GUNZIP_INVALID",
                "gzip body is malformed",
            ));
        }
        current = orion_codec::gzip_decompress_bounded(&current, max_body).map_err(|_err| {
            DomainError::new(
                ErrorKind::PayloadTooLarge,
                "HTTP_GUNZIP_TOO_LARGE",
                "request body exceeds maximum size after gunzip",
            )
        })?;
        decoded_any = true;
    }
    if !decoded_any {
        return Ok(current);
    }
    // The body is plain now; drop the stale encoding header so downstream
    // handlers never reinterpret it.
    headers.remove("content-encoding");
    Ok(current)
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
    fn gunzip_decodes_stacked_gzip_layers() {
        let once = orion_codec::gzip_compress(b"hello-orion");
        let twice = orion_codec::gzip_compress(&once);
        let mut headers = headers_with("gzip, gzip");
        let decoded = decode_gzip_if_needed(&mut headers, twice, 1024).expect("stacked gunzip");
        assert_eq!(decoded, b"hello-orion");
        let mut mixed = headers_with("identity, gzip");
        let decoded = decode_gzip_if_needed(&mut mixed, orion_codec::gzip_compress(b"hi"), 1024).expect("identity layer skipped");
        assert_eq!(decoded, b"hi");
    }

    #[test]
    fn gunzip_rejects_stacked_and_malformed_bodies() {
        let mut stacked = headers_with("deflate, gzip");
        let err = decode_gzip_if_needed(&mut stacked, orion_codec::gzip_compress(b"inner"), 1024).expect_err("unknown outer coding rejected");
        assert_eq!(err.kind(), ErrorKind::UnsupportedMediaType);

        let mut bogus = headers_with("gzip");
        let err = decode_gzip_if_needed(&mut bogus, b"not gzip".to_vec(), 1024).expect_err("malformed rejected");
        assert_eq!(err.kind(), ErrorKind::BadRequest);

        let mut plain = headers_with("br");
        let err = decode_gzip_if_needed(&mut plain, b"raw".to_vec(), 1024).expect_err("unsupported encoding rejected");
        assert_eq!(err.kind(), ErrorKind::UnsupportedMediaType);
        assert_eq!(err.code(), "HTTP_CONTENT_ENCODING_UNSUPPORTED");

        let mut identity = headers_with("identity");
        let body = decode_gzip_if_needed(&mut identity, b"raw".to_vec(), 1024).expect("identity untouched");
        assert_eq!(body, b"raw");
    }
}
