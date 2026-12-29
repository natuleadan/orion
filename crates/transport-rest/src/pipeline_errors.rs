//! Problem-details error responses for the HTTP pipeline.

#[cfg(any(feature = "assets", feature = "crypto"))]
use orion_contracts::record_http_error;

use super::HttpPipeline;
use crate::error::{ProblemContext, RestError};
use crate::http_types::{HttpRequest, HttpResponse};

impl HttpPipeline {
    pub(crate) fn rate_limited_response_for(&self, request: &HttpRequest) -> HttpResponse {
        let mut response = self.rate_limited_response(request);
        let context = ProblemContext::from_request(request);
        response.push_header("X-Request-Id", &context.request_id_header());
        response.push_header("X-Request-Timestamp", &context.timestamp_ms().to_string());
        response.body = RestError::RateLimited.to_problem_json_with(&context).into_bytes();
        response
    }
    #[cfg(any(feature = "assets", feature = "crypto"))]
    pub(crate) fn error_response(error: &RestError) -> HttpResponse {
        record_http_error();
        let mut response = HttpResponse::new(error.status_code());
        response.push_header("Content-Type", "application/problem+json");
        response.push_header("Cache-Control", "no-store");
        response.body = error.to_problem_json().into_bytes();
        response
    }
    pub(crate) fn query_suffix(query: &str) -> String {
        if query.is_empty() {
            String::new()
        } else {
            format!("?{query}")
        }
    }}
