//! H2C response finishing: compression, security headers, and body framing.

use hyper::header::{HeaderName, HeaderValue};

use super::{H2Service, OwnedBody, apply_h2c_security_headers, problem_response};
use crate::http_dispatch::{correlation_headers, error_body_correlated};

impl H2Service {
    pub(super) fn finish_h2c_response(
        &self,
        outcome: crate::http_dispatch::DispatchResult,
        accept_encoding: Option<&str>,
        req_id: &str,
        ts_ms: u64,
    ) -> (hyper::Response<OwnedBody>, u16, u64, Option<String>) {
        match outcome {
            Ok((status, body, mut response_headers)) => {
                for (k, v) in correlation_headers(req_id, ts_ms) {
                    response_headers.entry(k).or_insert(v);
                }
                let forbids_body = crate::http_io::status_forbids_body(status);
                let body = if forbids_body {
                    Vec::new()
                } else {
                    crate::http_server::maybe_compress_response(
                        Some(&self.policies),
                        status,
                        accept_encoding,
                        &mut response_headers,
                        body,
                    )
                };
                let bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
                let status_code = hyper::StatusCode::from_u16(status)
                    .unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
                let mut builder = apply_h2c_security_headers(
                    hyper::Response::builder().status(status_code),
                    &response_headers,
                    self.transport_security,
                );
                for (name, value) in &response_headers {
                    if forbids_body
                        && (name.eq_ignore_ascii_case("content-type")
                            || name.eq_ignore_ascii_case("content-length")
                            || name.eq_ignore_ascii_case("transfer-encoding"))
                    {
                        continue;
                    }
                    if name.eq_ignore_ascii_case("content-length")
                        && (!body.is_empty() || value.trim().parse::<usize>().is_err())
                    {
                        continue;
                    }
                    if name.eq_ignore_ascii_case("set-cookie") {
                        for cookie in value.split('\n').filter(|part| !part.is_empty()) {
                            if let Ok(hval) = HeaderValue::from_str(cookie) {
                                builder = builder.header(HeaderName::from_static("set-cookie"), hval);
                            }
                        }
                        continue;
                    }
                    if let (Ok(name), Ok(value)) =
                        (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(value))
                    {
                        builder = builder.header(name, value);
                    }
                }
                (
                    match builder.body(OwnedBody::new(body)) {
                        Ok(response) => response,
                        Err(_err) => match hyper::Response::builder()
                            .status(status_code)
                            .body(OwnedBody::new(Vec::new()))
                        {
                            Ok(response) => response,
                            Err(_fallback_err) => hyper::Response::new(OwnedBody::new(Vec::new())),
                        },
                    },
                    status,
                    bytes,
                    None,
                )
            }
            Err(error) => {
                let status = error.kind().http_status();
                let resp_body = error_body_correlated(&error, req_id, ts_ms);
                let bytes = u64::try_from(resp_body.len()).unwrap_or(u64::MAX);
                (problem_response(status, &error, req_id, ts_ms, self.transport_security), status, bytes, Some(error.code().to_owned()))
            }
        }
    }
}
