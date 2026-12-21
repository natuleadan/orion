//! Static representation response builder: validators, preconditions, ranges and byte ranges.

use std::collections::BTreeMap;

use orion_contracts::OperationOutput;
use orion_transport_rest::range::{range_response, unsatisfiable_range_response};
use orion_transport_rest::{etag_matches, if_match_precondition};

use crate::http_date::{format_http_date, parse_http_date};


use super::range_impl::{RangeSelection, build_multipart_body, multipart_boundary, parse_range_capped};
use super::{RequestMode, header_value};

/// Borrowed representation served by one successful static-file resolution.
pub(super) struct FileRepresentation<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) etag: &'a str,
    pub(super) last_modified: Option<u64>,
    pub(super) content_type: &'a str,
    pub(super) cache_control: &'a str,
    pub(super) content_encoding: Option<&'a str>,
    pub(super) content_disposition: Option<&'a str>,
    pub(super) max_ranges: usize,
}

/// Builds the `200`/`206`/`304`/`412`/`416` response for a static representation.
pub(super) fn build_file_response(
    rep: &FileRepresentation<'_>,
    mode: RequestMode,
    headers: &BTreeMap<String, String>,
) -> OperationOutput {
    let precondition_failed = if let Some(if_match) = header_value(headers, "if-match") {
        if_match_precondition(Some(if_match), rep.etag).is_err()
    } else {
        header_value(headers, "if-unmodified-since")
            .and_then(parse_http_date)
            .is_some_and(|since| rep.last_modified.is_some_and(|modified| modified > since))
    };
    if precondition_failed {
        let mut out = empty_response(412);
        insert_validator_headers(&mut out.metadata, rep);
        return out;
    }
    let not_modified = if let Some(if_none_match) = header_value(headers, "if-none-match") {
        etag_matches(Some(if_none_match), rep.etag)
    } else {
        header_value(headers, "if-modified-since")
            .and_then(parse_http_date)
            .is_some_and(|since| rep.last_modified.is_some_and(|modified| modified <= since))
    };
    if not_modified {
        let mut out = empty_response(304);
        insert_validator_headers(&mut out.metadata, rep);
        return out;
    }
    let total = rep.bytes.len();
    let range_allowed = matches!(mode, RequestMode::Get) && total > 0 && if_range_allows(headers, rep);
    if range_allowed
        && let Some(range_header) = header_value(headers, "range")
    {
        match parse_range_capped(range_header, total, rep.max_ranges) {
            RangeSelection::Full => {}
            RangeSelection::Unsatisfiable => {
                let mut out = empty_response(416);
                for (name, value) in unsatisfiable_range_response(u64::try_from(total).unwrap_or(u64::MAX)) {
                    out.metadata.insert(name.to_ascii_lowercase(), value);
                }
                insert_validator_headers(&mut out.metadata, rep);
                return out;
            }
            RangeSelection::Ranges(ranges) if ranges.len() == 1 || rep.content_encoding.is_none() => {
                return ranged_response(rep, &ranges);
            }
            RangeSelection::Ranges(_) => return full_response(rep, mode),
        }
    }
    full_response(rep, mode)
}

fn if_range_allows(headers: &BTreeMap<String, String>, rep: &FileRepresentation<'_>) -> bool {
    let Some(value) = header_value(headers, "if-range") else {
        return true;
    };
    let value = value.trim();
    if value.starts_with('"') || value.starts_with("W/") {
        return !rep.etag.starts_with("W/") && !value.starts_with("W/") && value == rep.etag;
    }
    parse_http_date(value).is_some_and(|date| rep.last_modified == Some(date))
}

fn ranged_response(rep: &FileRepresentation<'_>, ranges: &[super::range_impl::ByteRange]) -> OperationOutput {
    let content_type = rep.content_type;
    if ranges.len() == 1 {
        let range = ranges[0];
        let total = u64::try_from(rep.bytes.len()).unwrap_or(u64::MAX);
        let (status, range_headers) = range_response(
            u64::try_from(range.start).unwrap_or(u64::MAX),
            u64::try_from(range.end).unwrap_or(u64::MAX),
            total,
        );
        let slice = &rep.bytes[range.start..=range.end];
        let mut out = OperationOutput {
            status,
            payload: slice.to_vec(),
            metadata: BTreeMap::new(),
        };
        insert_representation_headers(&mut out.metadata, rep, content_type);
        out.metadata.insert(String::from("content-length"), slice.len().to_string());
        if let Some(disposition) = rep.content_disposition {
            out.metadata.insert(String::from("content-disposition"), String::from(disposition));
        }
        for (name, value) in range_headers {
            out.metadata.insert(name.to_ascii_lowercase(), value);
        }
        return out;
    }
    let total = rep.bytes.len();
    let boundary = multipart_boundary(rep.etag, ranges);
    let body = build_multipart_body(rep.bytes, ranges, total, content_type, &boundary);
    let mut out = OperationOutput {
        status: 206,
        payload: body,
        metadata: BTreeMap::new(),
    };
    out.metadata.insert(
        String::from("content-type"),
        format!("multipart/byteranges; boundary={boundary}"),
    );
    out.metadata.insert(String::from("content-length"), out.payload.len().to_string());
    insert_validator_headers(&mut out.metadata, rep);
    out.metadata.insert(String::from("accept-ranges"), String::from("bytes"));
    if let Some(disposition) = rep.content_disposition {
        out.metadata.insert(String::from("content-disposition"), String::from(disposition));
    }
    out
}

fn full_response(rep: &FileRepresentation<'_>, mode: RequestMode) -> OperationOutput {
    let payload = match mode {
        RequestMode::Get => rep.bytes.to_vec(),
        RequestMode::Head => Vec::new(),
    };
    let mut out = OperationOutput {
        status: 200,
        payload,
        metadata: BTreeMap::new(),
    };
    insert_representation_headers(&mut out.metadata, rep, rep.content_type);
    out.metadata.insert(String::from("content-length"), rep.bytes.len().to_string());
    out.metadata.insert(String::from("accept-ranges"), String::from("bytes"));
    if let Some(disposition) = rep.content_disposition {
        out.metadata.insert(String::from("content-disposition"), String::from(disposition));
    }
    out
}

fn empty_response(status: u16) -> OperationOutput {
    OperationOutput {
        status,
        payload: Vec::new(),
        metadata: BTreeMap::new(),
    }
}

fn insert_validator_headers(metadata: &mut BTreeMap<String, String>, rep: &FileRepresentation<'_>) {
    metadata.insert(String::from("etag"), String::from(rep.etag));
    metadata.insert(String::from("cache-control"), String::from(rep.cache_control));
    if let Some(modified) = rep.last_modified {
        metadata.insert(String::from("last-modified"), format_http_date(modified));
    }
    if rep.content_encoding.is_some() {
        metadata.insert(String::from("vary"), String::from("accept-encoding"));
        if let Some(encoding) = rep.content_encoding {
            metadata.insert(String::from("content-encoding"), String::from(encoding));
        }
    }
}

fn insert_representation_headers(
    metadata: &mut BTreeMap<String, String>,
    rep: &FileRepresentation<'_>,
    content_type: &str,
) {
    metadata.insert(String::from("content-type"), String::from(content_type));
    insert_validator_headers(metadata, rep);
}
