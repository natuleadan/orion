//! Asset responses with strong preconditions and RFC 9110 byte ranges.

use crate::assets::AssetStore;
use crate::error::RestError;
use crate::pipeline::HttpPipeline;
use crate::response::ResponseBody;
use crate::range::{range_response, unsatisfiable_range_response};
use crate::router::{etag_matches, if_match_precondition, if_range_applies};

impl HttpPipeline {
    /// Serves an asset with strong preconditions and RFC 9110 byte-range responses.
    pub fn serve_asset(
        &mut self,
        request: &crate::pipeline::HttpRequest,
        key: &str,
        store: &dyn AssetStore,
    ) -> crate::pipeline::HttpResponse {
        if let Err(response) = self.apply_request_guards(request) {
            return response;
        }
        if let Err(error) = if_match_precondition(request.header("if-match"), &self.etag) {
            return Self::error_response(&error);
        }
        if etag_matches(request.header("if-none-match"), &self.etag) {
            return self.success_response(request, 304, Vec::new(), ResponseBody::Absent);
        }
        let bytes = match store.get_at(key, request.now_ms) {
            Ok(bytes) => bytes,
            Err(error) => return Self::error_response(&error),
        };
        let total = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let Some(range) = request.header("range") else {
            return self.success_response(request, 200, bytes.to_vec(), ResponseBody::Present);
        };
        if !if_range_applies(request.header("if-range"), &self.etag) {
            return self.success_response(request, 200, bytes.to_vec(), ResponseBody::Present);
        }
        match store.get_range(key, range, request.now_ms) {
            Ok((start, end, slice)) => {
                let (status, headers) = range_response(start, end, total);
                let mut response =
                    self.success_response(request, status, slice.to_vec(), ResponseBody::Present);
                for (name, value) in headers {
                    response.push_header(&name, &value);
                }
                response
            }
            Err(RestError::BadRequest("range out of bounds")) => {
                let mut response = Self::error_response(&RestError::RangeNotSatisfiable);
                for (name, value) in unsatisfiable_range_response(total) {
                    response.push_header(&name, &value);
                }
                response
            }
            Err(error) => Self::error_response(&error),
        }
    }
}
