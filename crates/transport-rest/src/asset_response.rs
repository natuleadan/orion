//! Asset responses with strong preconditions and RFC 9110 byte ranges.

use crate::assets::{AssetStore, safe_attachment_headers};
use crate::error::RestError;
use crate::pipeline::{CachePolicy, HttpPipeline, HttpRequest, HttpResponse};
use crate::range::{range_response, unsatisfiable_range_response};
use crate::router::{
    check_max_response_bytes, etag_matches, if_match_precondition, if_range_applies,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptVary {
    Absent,
    Present,
}

impl AcceptVary {
    fn from_coding(coding: Option<&str>) -> Self {
        if coding.is_some() {
            Self::Present
        } else {
            Self::Absent
        }
    }
}

/// Delivery policy for one asset response.
///
/// # Examples
///
/// ```
/// use orion_transport_rest::asset_response::AssetDelivery;
///
/// let delivery = AssetDelivery::new().as_attachment().without_range();
/// assert_eq!(delivery, delivery.clone());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools, reason = "delivery flags are orthogonal toggles")]
pub struct AssetDelivery {
    precompressed: bool,
    download: bool,
    range_enabled: bool,
    stale_on_error: bool,
}

impl Default for AssetDelivery {
    fn default() -> Self {
        Self::new()
    }
}

impl AssetDelivery {
    /// Creates an inline, range-enabled delivery without content negotiation.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_rest::asset_response::AssetDelivery;
    ///
    /// assert_eq!(AssetDelivery::default(), AssetDelivery::new());
    /// ```
    pub const fn new() -> Self {
        Self {
            precompressed: false,
            download: false,
            range_enabled: true,
            stale_on_error: false,
        }
    }

    /// Enables `.br`/`.gz` negotiation through the asset store.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_rest::asset_response::AssetDelivery;
    ///
    /// let delivery = AssetDelivery::new().with_precompressed();
    /// assert_ne!(delivery, AssetDelivery::new());
    /// ```
    #[must_use]
    pub const fn with_precompressed(mut self) -> Self {
        self.precompressed = true;
        self
    }

    /// Emits RFC 5987 disposition headers and a sandbox policy.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_rest::asset_response::AssetDelivery;
    ///
    /// let delivery = AssetDelivery::new().as_attachment();
    /// assert_ne!(delivery, AssetDelivery::new());
    /// ```
    #[must_use]
    pub const fn as_attachment(mut self) -> Self {
        self.download = true;
        self
    }

    /// Ignores byte-range requests and serves the complete entity.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_rest::asset_response::AssetDelivery;
    ///
    /// let delivery = AssetDelivery::new().without_range();
    /// assert_ne!(delivery, AssetDelivery::new());
    /// ```
    #[must_use]
    pub const fn without_range(mut self) -> Self {
        self.range_enabled = false;
        self
    }

    /// Serves stale bytes when the fresh lookup fails (`stale-on-error`).
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_rest::asset_response::AssetDelivery;
    ///
    /// let delivery = AssetDelivery::new().with_stale_on_error();
    /// assert_ne!(delivery, AssetDelivery::new());
    /// ```
    #[must_use]
    pub const fn with_stale_on_error(mut self) -> Self {
        self.stale_on_error = true;
        self
    }

    /// Returns whether stale bytes may serve on lookup failure.
    #[must_use]
    pub const fn stale_on_error(self) -> bool {
        self.stale_on_error
    }
}

/// Computes a strong entity tag for the bytes actually served.
///
/// # Examples
///
/// ```
/// use orion_transport_rest::asset_response::asset_etag;
///
/// assert_eq!(asset_etag(b"a"), asset_etag(b"a"));
/// assert_ne!(asset_etag(b"a"), asset_etag(b"b"));
/// assert!(asset_etag(b"a").starts_with('"'));
/// ```
pub fn asset_etag(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("\"{hash:x}\"")
}

impl HttpPipeline {
    fn build_asset_response(
        &self,
        status: u16,
        body: Vec<u8>,
        etag: &str,
        coding: Option<&str>,
        vary_accept_encoding: AcceptVary,
        download_key: Option<&str>,
    ) -> HttpResponse {
        let mut response = HttpResponse::new(status);
        response.push_header("ETag", etag);
        response.push_header("Content-Type", "application/octet-stream");
        let mut vary = String::new();
        match self.cache_policy() {
            CachePolicy::NoStore => {
                response.push_header("Cache-Control", "no-store");
                vary.push_str("Authorization, Cookie");
            }
            CachePolicy::Public => response.push_header("Cache-Control", "public, max-age=60"),
        }
        if let Some(link) = self.deprecation_link() {
            response.push_header("Link", &format!("<{link}>; rel=\"deprecation\""));
            response.push_header("Deprecation", "@0");
            response.push_header("Sunset", "Wed, 31 Dec 2031 23:59:59 GMT");
        }
        if vary_accept_encoding == AcceptVary::Present {
            if !vary.is_empty() {
                vary.push_str(", ");
            }
            vary.push_str("Accept-Encoding");
        }
        if let Some(value) = coding {
            response.push_header("Content-Encoding", value);
        }
        if let Some(key) = download_key {
            for (name, value) in safe_attachment_headers(key) {
                response.push_header(name, &value);
            }
        }
        if !vary.is_empty() {
            response.push_header("Vary", &vary);
        }
        response.body = body;
        response
    }

    /// Serves an asset with strong preconditions and RFC 9110 byte-range responses.
    ///
    /// # Errors
    ///
    /// Returns a mapped error response when guards, lookup, or limits reject the request.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_rest::{
    ///     HttpMethod, HttpRequest, PipelinePolicy, HttpPipeline,
    ///     asset_response::AssetDelivery, InMemoryAssetStore,
    /// };
    ///
    /// let store = InMemoryAssetStore::new();
    /// let request = HttpRequest::new(
    ///     HttpMethod::Get, "/a.txt", "",
    ///     &[(String::from("host"), String::from("api.example.com"))], &[], 0,
    /// );
    /// let mut pipeline = HttpPipeline::new(PipelinePolicy::new());
    /// let response = pipeline.serve_asset_with(&request, "a.txt", &store, &AssetDelivery::new());
    /// assert_eq!(response.status(), 404);
    /// ```
    pub fn serve_asset_with(
        &mut self,
        request: &HttpRequest,
        key: &str,
        store: &dyn AssetStore,
        delivery: &AssetDelivery,
    ) -> HttpResponse {
        if let Err(response) = self.apply_request_guards(request) {
            return response;
        }
        let accept_encoding = request.header("accept-encoding").unwrap_or("");
        let (coding, plain_bytes) = if delivery.precompressed {
            match store.get_negotiated(key, accept_encoding, request.now_ms) {
                Ok(value) => value,
                Err(error) => return Self::error_response(&error),
            }
        } else {
            match store.get_at(key, request.now_ms) {
                Ok(bytes) => (None, bytes),
                Err(error) => return Self::error_response(&error),
            }
        };
        let etag = asset_etag(plain_bytes);
        if let Err(error) = if_match_precondition(request.header("if-match"), &etag) {
            return Self::error_response(&error);
        }
        if etag_matches(request.header("if-none-match"), &etag) {
            return self.build_asset_response(
                304,
                Vec::new(),
                &etag,
                None,
                AcceptVary::from_coding(coding),
                None,
            );
        }
        #[cfg(feature = "compression")]
        let (body, coding) = {
            let mut body = plain_bytes.to_vec();
            let mut coding = coding;
            if coding.is_none() && crate::router::negotiate_accept(Some(accept_encoding), &["gzip", "identity"]).is_ok_and(|c| c == "gzip") && body.len() >= self.gzip_threshold() {
                body = orion_codec::gzip_compress(&body);
                coding = Some("gzip");
            }
            (body, coding)
        };
        #[cfg(not(feature = "compression"))]
        let (body, coding) = (plain_bytes.to_vec(), coding);
        if let Err(error) = check_max_response_bytes(
            u64::try_from(body.len()).unwrap_or(u64::MAX),
            self.response_limit(),
        ) {
            return Self::error_response(&error);
        }
        let coded = coding.is_some();
        let download_key = if delivery.download { Some(key) } else { None };
        let Some(range) = request.header("range") else {
            return self.build_asset_response(
                200,
                body,
                &etag,
                coding,
                AcceptVary::from_coding(coding),
                download_key,
            );
        };
        if !delivery.range_enabled
            || coded
            || !if_range_applies(request.header("if-range"), &etag)
        {
            return self.build_asset_response(
                200,
                body,
                &etag,
                coding,
                AcceptVary::from_coding(coding),
                download_key,
            );
        }
        let total = u64::try_from(plain_bytes.len()).unwrap_or(u64::MAX);
        match store.get_range(key, range, request.now_ms) {
            Ok((start, end, slice)) => {
                let (status, headers) = range_response(start, end, total);
                let mut response = self.build_asset_response(
                    status,
                    slice.to_vec(),
                    &etag,
                    None,
                    AcceptVary::Absent,
                    download_key,
                );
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

    /// Serves an asset with the default inline, range-enabled delivery.
    pub fn serve_asset(
        &mut self,
        request: &HttpRequest,
        key: &str,
        store: &dyn AssetStore,
    ) -> HttpResponse {
        self.serve_asset_with(request, key, store, &AssetDelivery::new())
    }
}
