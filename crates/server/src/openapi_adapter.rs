//! Opt-in `OpenAPI` document and neutral documentation UI over HTTP.
//!
//! Registering [`OpenApiAdapter`] on the protocol mux serves the
//! rendered `OpenAPI` 3.1 document at `/openapi.json` and a small,
//! dependency-free documentation page at `/openapi` that fetches the
//! document and lists its operations. No third-party UI asset is
//! embedded or fetched: consumers needing a richer viewer supply
//! their own HTML through [`OpenApiAdapter::try_new`]. Responses are
//! `GET`-only and carry `Cache-Control: no-store`; this adapter
//! answers `NoMatch` otherwise, after which downstream method-aware
//! routing may answer `405` or the pipeline handles the request. A
//! consumer mutator runs once over the built document before it is
//! rendered, without reopening generation.
//!
//! Mux dispatch precedes pipeline authentication, so an unguarded
//! adapter serves the document to anyone who can reach the listener.
//! For authenticated APIs attach [`OpenApiAdapter::with_guard`] or
//! protect the listener at the network layer; registering without a
//! guard is a deliberate public-document decision.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_codec::{CodecError, OpenApiDocument};
use orion_contracts::{DomainError, OperationInvoker};

use orion_mux::mux::{HttpAdapterResponse, HttpProtocolAdapter, MatchPriority};

#[path = "openapi_reference.rs"]
mod openapi_reference;

pub use openapi_reference::{NEUTRAL_UI_HTML, ReferenceUiConfig};

/// Path serving the rendered `OpenAPI` document.
pub const OPENAPI_JSON_PATH: &str = "/openapi.json";
/// Path serving the documentation page.
pub const OPENAPI_UI_PATH: &str = "/openapi";

type DocsGuard =
    Arc<dyn Fn(&BTreeMap<String, String>) -> Result<(), DomainError> + Send + Sync>;

/// Serves one rendered `OpenAPI` document and its documentation page.
#[derive(Clone)]
pub struct OpenApiAdapter {
    document_json: String,
    ui_html: String,
    neutral_ui: bool,
    guard: Option<DocsGuard>,
}

impl std::fmt::Debug for OpenApiAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenApiAdapter")
            .field("document_bytes", &self.document_json.len())
            .field("ui_bytes", &self.ui_html.len())
            .finish_non_exhaustive()
    }
}

pub use crate::openapi_derive::{OpenApiDerivedConfig, OpenApiUi};

impl OpenApiAdapter {
    /// Creates an adapter serving `document` with consumer-supplied UI HTML.
    ///
    /// Without a guard (see [`OpenApiAdapter::with_guard`]) the
    /// document is public to anyone who can reach the listener: mux
    /// dispatch precedes pipeline authentication. Registering
    /// unguarded is a deliberate public-document decision.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the document cannot be rendered.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_codec::OpenApiDocument;
    /// use orion_server::OpenApiAdapter;
    /// use orion_mux::mux::HttpProtocolAdapter;
    ///
    /// let document = OpenApiDocument::new("Orders", "1.0.0");
    /// let adapter = OpenApiAdapter::try_new(&document, "<html>docs</html>")
    ///     .expect("document renders");
    /// assert_eq!(adapter.routes_metadata().len(), 2);
    /// ```
    #[must_use = "rendered adapter must be registered to serve"]
    pub fn try_new(
        document: &OpenApiDocument,
        ui_html: impl Into<String>,
    ) -> Result<Self, CodecError> {
        Ok(Self {
            document_json: document.to_json()?,
            ui_html: ui_html.into(),
            neutral_ui: false,
            guard: None,
        })
    }

    /// Creates an adapter serving `document` with the neutral built-in page.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the document cannot be rendered.
    #[must_use = "rendered adapter must be registered to serve"]
    pub fn try_with_neutral_ui(document: &OpenApiDocument) -> Result<Self, CodecError> {
        let mut adapter = Self::try_new(document, NEUTRAL_UI_HTML)?;
        adapter.neutral_ui = true;
        Ok(adapter)
    }

    /// Creates an adapter serving `document` with the self-contained
    /// interactive reference UI (zero external assets).
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the document cannot be rendered.
    #[must_use = "rendered adapter must be registered to serve"]
    pub fn try_with_reference_ui(document: &OpenApiDocument) -> Result<Self, CodecError> {
        Self::try_with_reference_ui_with_logo(document, None)
    }

    /// Creates an adapter serving `document` with the self-contained
    /// interactive reference UI and an optional external `logo_url`
    /// (falls back to the inline constellation SVG when `None` or unreachable).
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the document cannot be rendered.
    #[must_use = "rendered adapter must be registered to serve"]
    pub fn try_with_reference_ui_with_logo(
        document: &OpenApiDocument,
        logo_url: Option<&str>,
    ) -> Result<Self, CodecError> {
        Self::try_with_reference_ui_config(
            document,
            &ReferenceUiConfig {
                logo_url: logo_url.map(String::from),
                ..ReferenceUiConfig::default()
            },
        )
    }

    /// Creates an adapter serving `document` with the self-contained
    /// interactive reference UI configured by `config`.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the document cannot be rendered.
    #[must_use = "rendered adapter must be registered to serve"]
    pub fn try_with_reference_ui_config(
        document: &OpenApiDocument,
        config: &ReferenceUiConfig,
    ) -> Result<Self, CodecError> {
        let document_json = document.to_json()?;
        let ui_html = openapi_reference::render_reference_html(&document_json, config);
        Ok(Self {
            document_json,
            ui_html,
            neutral_ui: false,
            guard: None,
        })
    }

    /// Creates an adapter deriving the document from mux `routes` and the
    /// route `table` (see [`crate::openapi_derive::derive_openapi_document`]).
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the derived document cannot be rendered.
    #[must_use = "rendered adapter must be registered to serve"]
    pub fn try_new_derived(
        title: impl Into<String>,
        version: impl Into<String>,
        routes: &[(&'static str, &'static str)],
        table: &crate::route_policies::RouteTable,
        ui_html: impl Into<String>,
    ) -> Result<Self, CodecError> {
        let document = crate::openapi_derive::derive_openapi_document(title, version, routes, table);
        Self::try_new(&document, ui_html)
    }

    /// Creates an adapter and runs `mutator` over the document first.
    ///
    /// The mutator sees the fully built [`OpenApiDocument`]; rendering
    /// happens once, after mutation.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the mutated document cannot be rendered.
    ///
    /// # Panics
    ///
    /// Propagates a panic from the consumer mutator.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_codec::{OpenApiDocument, OperationSpec};
    /// use orion_server::OpenApiAdapter;
    /// use orion_mux::mux::HttpProtocolAdapter;
    ///
    /// let document = OpenApiDocument::new("Orders", "1.0.0");
    /// let adapter = OpenApiAdapter::try_new_mutated(
    ///     document,
    ///     "<html>docs</html>",
    ///     |document| document.add_operation("/orders", "get", OperationSpec::default()),
    /// )
    ///     .expect("document renders");
    /// assert!(adapter.document_json().contains("\"/orders\""));
    /// assert_eq!(adapter.routes_metadata().len(), 2);
    /// ```
    #[must_use = "rendered adapter must be registered to serve"]
    pub fn try_new_mutated(
        mut document: OpenApiDocument,
        ui_html: impl Into<String>,
        mutator: impl FnOnce(&mut OpenApiDocument),
    ) -> Result<Self, CodecError> {
        mutator(&mut document);
        Self::try_new(&document, ui_html)
    }

    /// Creates a neutral-UI adapter and runs `mutator` over the document first.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] when the mutated document cannot be rendered.
    ///
    /// # Panics
    ///
    /// Propagates a panic from the consumer mutator.
    #[must_use = "rendered adapter must be registered to serve"]
    pub fn try_with_neutral_ui_mutated(
        mut document: OpenApiDocument,
        mutator: impl FnOnce(&mut OpenApiDocument),
    ) -> Result<Self, CodecError> {
        mutator(&mut document);
        let mut adapter = Self::try_new(&document, NEUTRAL_UI_HTML)?;
        adapter.neutral_ui = true;
        Ok(adapter)
    }

    /// Attaches an access guard consulted with the request headers
    /// before either route is served.
    ///
    /// # Errors
    ///
    /// The guard's error is returned to the caller as the adapter
    /// response error; no document or UI bytes are served.
    #[must_use]
    pub fn with_guard(
        mut self,
        guard: impl Fn(&BTreeMap<String, String>) -> Result<(), DomainError> + Send + Sync + 'static,
    ) -> Self {
        self.guard = Some(Arc::new(guard));
        self
    }

    /// Returns the rendered document JSON.
    #[must_use]
    pub fn document_json(&self) -> &str {
        &self.document_json
    }
}

impl HttpProtocolAdapter for OpenApiAdapter {
    fn name(&self) -> &'static str {
        "openapi"
    }

    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
        let path = bare_path(path);
        if method.eq_ignore_ascii_case("GET") && (path == OPENAPI_JSON_PATH || path == OPENAPI_UI_PATH) {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }

    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[("GET", OPENAPI_JSON_PATH), ("GET", OPENAPI_UI_PATH)]
    }

    fn handle_http(
        &self,
        method: &str,
        path: &str,
        _body: &[u8],
        headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        if !method.eq_ignore_ascii_case("GET") {
            return None;
        }
        let path = bare_path(path);
        let (body, content_type) = if path == OPENAPI_JSON_PATH {
            (self.document_json.as_bytes(), "application/json")
        } else if path == OPENAPI_UI_PATH {
            (self.ui_html.as_bytes(), "text/html; charset=utf-8")
        } else {
            return None;
        };
        if let Some(guard) = &self.guard && let Err(error) = guard(headers) {
            return Some(Err(error));
        }
        let mut response_headers = BTreeMap::new();
        response_headers.insert(String::from("content-type"), String::from(content_type));
        response_headers.insert(String::from("cache-control"), String::from("no-store"));
        if self.neutral_ui && path == OPENAPI_UI_PATH {
            response_headers.insert(
                String::from("content-security-policy"),
                String::from("default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'"),
            );
        }
        Some(Ok(HttpAdapterResponse { status: 200, body: body.to_vec(), headers: response_headers }))
    }
}

/// Drops any query suffix so versioned links (`?v=1`) still match.
fn bare_path(path: &str) -> &str {
    path.split_once('?').map_or(path, |(head, _)| head)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use orion_codec::{OpenApiDocument, OperationSpec};

    use super::{NEUTRAL_UI_HTML, OpenApiAdapter, OPENAPI_JSON_PATH, OPENAPI_UI_PATH};
    use orion_mux::mux::{HttpProtocolAdapter, MatchPriority, ProtocolMux};

    fn adapter() -> OpenApiAdapter {
        OpenApiAdapter::try_with_neutral_ui_mutated(
            OpenApiDocument::new("Orders", "1.0.0"),
            |document| {
                document.add_operation("/orders", "get", OperationSpec::default());
            },
        )
        .expect("document renders")
    }

    #[test]
    fn serves_document_and_ui_with_no_store() {
        let adapter = adapter();
        let headers = BTreeMap::new();
        let document = adapter
            .handle_http("GET", OPENAPI_JSON_PATH, b"", &headers, None)
            .expect("handled")
            .expect("ok response");
        assert_eq!(document.status, 200);
        assert_eq!(document.headers.get("content-type").map(String::as_str), Some("application/json"));
        assert_eq!(document.headers.get("cache-control").map(String::as_str), Some("no-store"));
        let text = String::from_utf8_lossy(&document.body);
        assert!(text.contains("\"openapi\":\"3.1.0\""), "document rendered: {text}");
        assert!(text.contains("\"/orders\""), "mutator-added operation present: {text}");

        let ui = adapter
            .handle_http("GET", OPENAPI_UI_PATH, b"", &headers, None)
            .expect("handled")
            .expect("ok response");
        assert_eq!(ui.headers.get("content-type").map(String::as_str), Some("text/html; charset=utf-8"));
        assert_eq!(ui.body, NEUTRAL_UI_HTML.as_bytes(), "neutral ui served verbatim");
        assert_eq!(
            ui.headers.get("content-security-policy").map(String::as_str),
            Some("default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'"),
            "neutral page carries its restrictive CSP"
        );
    }

    #[test]
    fn matches_only_get_on_its_paths_and_registers_metadata() {
        let adapter = adapter();
        assert_eq!(adapter.matches_http("GET", OPENAPI_JSON_PATH, None), MatchPriority::Dedicated);
        assert_eq!(adapter.matches_http("GET", OPENAPI_UI_PATH, None), MatchPriority::Dedicated);
        assert_eq!(adapter.matches_http("POST", OPENAPI_JSON_PATH, None), MatchPriority::NoMatch);
        assert_eq!(adapter.matches_http("GET", "/orders", None), MatchPriority::NoMatch);
        assert!(adapter.handle_http("GET", "/orders", b"", &BTreeMap::new(), None).is_none());

        let mut mux = ProtocolMux::new();
        mux.register_http(Box::new(adapter));
        assert_eq!(
            mux.routes_metadata(),
            vec![("GET", OPENAPI_JSON_PATH), ("GET", OPENAPI_UI_PATH)],
            "routes aggregate into the mux metadata"
        );
    }

    #[test]
    fn consumer_ui_html_is_served_verbatim() {
        let document = OpenApiDocument::new("T", "0");
        let adapter =
            OpenApiAdapter::try_new(&document, "<html>mine</html>").expect("renders");
        let ui = adapter
            .handle_http("GET", OPENAPI_UI_PATH, b"", &BTreeMap::new(), None)
            .expect("handled")
            .expect("ok");
        assert_eq!(ui.body, b"<html>mine</html>");
        assert!(adapter.document_json().contains("\"title\":\"T\""));
        assert!(
            !ui.headers.contains_key("content-security-policy"),
            "consumer HTML carries no adapter-imposed CSP"
        );
    }

    #[test]
    fn guard_denies_before_any_bytes_are_served() {
        use orion_contracts::{DomainError, ErrorKind};

        let denied = adapter().with_guard(|headers| {
            if headers.contains_key("authorization") {
                Ok(())
            } else {
                Err(DomainError::new(ErrorKind::Unauthorized, "DOCS_AUTH", "docs need auth"))
            }
        });
        let err = denied
            .handle_http("GET", OPENAPI_JSON_PATH, b"", &BTreeMap::new(), None)
            .expect("guarded adapter still handles")
            .expect_err("denying guard rejects");
        assert_eq!(err.code(), "DOCS_AUTH");

        let authed = BTreeMap::from([(String::from("authorization"), String::from("Bearer t"))]);
        let served = denied
            .handle_http("GET", OPENAPI_JSON_PATH, b"", &authed, None)
            .expect("handled")
            .expect("allowing guard serves");
        assert_eq!(served.status, 200);
    }

    #[test]
    fn direct_post_and_query_variants_are_handled() {
        let adapter = adapter();
        assert!(
            adapter.handle_http("POST", OPENAPI_JSON_PATH, b"", &BTreeMap::new(), None).is_none(),
            "direct POST calls are not served even bypassing matches_http"
        );
        assert_eq!(
            adapter.matches_http("GET", "/openapi.json?v=1", None),
            MatchPriority::Dedicated,
            "query-suffixed targets still match"
        );
        let versioned = adapter
            .handle_http("GET", "/openapi.json?v=1", b"", &BTreeMap::new(), None)
            .expect("handled")
            .expect("serves");
        assert_eq!(versioned.status, 200);
    }

    #[test]
    fn real_mux_dispatch_serves_get_and_skips_post() {
        let mut mux = ProtocolMux::new();
        mux.register_http(Box::new(adapter()));
        let served = mux
            .dispatch_http("GET", "/openapi.json", b"", &BTreeMap::new())
            .expect("selected")
            .expect("served");
        assert_eq!(served.status, 200);
        assert!(mux.dispatch_http("POST", "/openapi.json", b"", &BTreeMap::new()).is_none());
    }

    #[test]
    fn ui_paths_do_not_match_when_the_adapter_is_not_registered() {
        let mux = ProtocolMux::new();
        assert!(
            !mux.routes_metadata().iter().any(|(_, path)| *path == OPENAPI_JSON_PATH),
            "document route absent without registration"
        );
        assert!(
            !mux.routes_metadata().iter().any(|(_, path)| *path == OPENAPI_UI_PATH),
            "ui route absent without registration"
        );
        assert!(
            mux.dispatch_http("GET", OPENAPI_JSON_PATH, b"", &BTreeMap::new()).is_none(),
            "no adapter serves the document path"
        );
        assert!(
            mux.dispatch_http("GET", OPENAPI_UI_PATH, b"", &BTreeMap::new()).is_none(),
            "no adapter serves the ui path"
        );
    }
}
