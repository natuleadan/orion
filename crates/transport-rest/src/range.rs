//! Response formatting for satisfiable byte ranges.

/// Builds the status and headers of a `206 Partial Content` response.
#[must_use]
pub fn range_response(start: u64, end: u64, total: u64) -> (u16, Vec<(String, String)>) {
    (
        206,
        vec![
            (
                String::from("Content-Range"),
                format!("bytes {start}-{end}/{total}"),
            ),
            (String::from("Accept-Ranges"), String::from("bytes")),
        ],
    )
}

/// Builds the headers of a `416 Range Not Satisfiable` response.
#[must_use]
pub fn unsatisfiable_range_response(total: u64) -> Vec<(String, String)> {
    vec![
        (
            String::from("Content-Range"),
            format!("bytes */{total}"),
        ),
        (String::from("Accept-Ranges"), String::from("bytes")),
    ]
}

#[cfg(test)]
mod tests {
    use super::{range_response, unsatisfiable_range_response};

    #[test]
    fn range_headers_follow_rfc_9110() {
        let (status, headers) = range_response(2, 5, 10);
        assert_eq!(status, 206);
        assert_eq!(headers[0].1, "bytes 2-5/10");
        assert_eq!(headers[1].1, "bytes");
        let unsatisfied = unsatisfiable_range_response(10);
        assert_eq!(unsatisfied[0].1, "bytes */10");
    }
}
