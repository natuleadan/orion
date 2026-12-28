//! Instance-state extractors sharing one captured request body.

use core::marker::PhantomData;

use crate::error::RestError;
use crate::extract::SharedBody;
use crate::http_types::HttpRequest;
use orion_contracts::DomainError;

use crate::request_extractor::{RequestExtractor, RequiredCookie, SchemaValidatedBody, TransformedQueryParam};

/// Extractor carrying per-instance configuration over one buffered request.
pub trait ConfiguredExtractor {
    /// Value produced by this extractor.
    type Output;
    /// Rejection type returned on invalid input.
    type Rejection: core::error::Error + Send + Sync + 'static;

    /// Extracts a value from `request` and the single `body` capture.
    ///
    /// # Errors
    ///
    /// Returns this extractor's rejection when the request does not satisfy it.
    fn extract_configured(
        &self,
        request: &HttpRequest,
        body: &SharedBody,
    ) -> Result<Self::Output, Self::Rejection>;
}

impl<T, U> ConfiguredExtractor for TransformedQueryParam<T, U>
where
    U: Clone,
{
    type Output = U;
    type Rejection = RestError;

    fn extract_configured(
        &self,
        request: &HttpRequest,
        _body: &SharedBody,
    ) -> Result<Self::Output, Self::Rejection> {
        TransformedQueryParam::extract(self, request)
    }
}

impl ConfiguredExtractor for RequiredCookie {
    type Output = String;
    type Rejection = RestError;

    fn extract_configured(
        &self,
        request: &HttpRequest,
        _body: &SharedBody,
    ) -> Result<Self::Output, Self::Rejection> {
        RequiredCookie::extract(self, request.headers())
    }
}

impl ConfiguredExtractor for SchemaValidatedBody {
    type Output = orion_codec::JsonValue;
    type Rejection = DomainError;

    fn extract_configured(
        &self,
        _request: &HttpRequest,
        body: &SharedBody,
    ) -> Result<Self::Output, Self::Rejection> {
        SchemaValidatedBody::extract(self, body)
    }
}

/// Adapts a stateless [`RequestExtractor`] to [`ConfiguredExtractor`].
#[derive(Debug, Default)]
pub struct Stateless<E>(PhantomData<E>);

impl<E> Stateless<E> {
    /// Creates a stateless adapter for `E`.
    #[must_use]
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<E: RequestExtractor> ConfiguredExtractor for Stateless<E> {
    type Output = E::Output;
    type Rejection = E::Rejection;

    fn extract_configured(
        &self,
        request: &HttpRequest,
        body: &SharedBody,
    ) -> Result<Self::Output, Self::Rejection> {
        E::extract(request, body)
    }
}

/// Runs one configured extractor over a single capture of the buffered body.
///
/// # Errors
///
/// Propagates the configured extractor's rejection.
pub fn run_configured_extractor<E: ConfiguredExtractor>(
    extractor: &E,
    request: &HttpRequest,
) -> Result<E::Output, E::Rejection> {
    let body = SharedBody::from_request(request);
    extractor.extract_configured(request, &body)
}
