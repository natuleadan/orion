//! Caller-chosen bounds for [`PaginationQuery`] extraction.

use crate::error::RestError;
use crate::http_types::HttpRequest;
use crate::extract::SharedBody;
use crate::request_extractor::{PaginationQuery, extract_pagination};

impl PaginationQuery {
    /// Extracts and validates a pagination window under a caller-chosen maximum page size.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] for malformed or negative
    /// parameters, a zero limit, or a limit above `max_limit`.
    pub fn extract_with_max_limit(request: &HttpRequest, body: &SharedBody, max_limit: u64) -> Result<Self, RestError> {
        let default_limit = Self::DEFAULT_LIMIT.min(max_limit.max(1));
        extract_pagination(request, body, max_limit, default_limit)
    }
}

#[cfg(test)]
mod tests {
    use crate::extract::SharedBody;
    use crate::http_types::HttpRequest;
    use crate::request_extractor::PaginationQuery;
    use crate::HttpMethod;

    #[test]
    fn caller_chosen_max_limit_applies() {
        let request = HttpRequest::new(HttpMethod::Get, "/items", "limit=150", &[], b"", 0);
        let body = SharedBody::from_request(&request);
        assert!(PaginationQuery::extract_with_max_limit(&request, &body, 100).is_err(), "150 over the default-side cap");
        let page = PaginationQuery::extract_with_max_limit(&request, &body, 200).expect("150 within the chosen cap");
        assert_eq!(page.limit(), 150);
    }
}
