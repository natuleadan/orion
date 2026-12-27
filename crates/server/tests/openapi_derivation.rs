//! Derivation of the `OpenAPI` document from mux routes and route policies.

use orion_contracts::{
    DescribeSchema, Presence, PrimitiveKind, SchemaNode, Sensitivity, define_dto,
};
use orion_server::OpenApiAdapter;
use orion_server::route_policies::{RoutePolicy, RouteTable};

static TEXT: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
static COUNT: SchemaNode = SchemaNode::Primitive(PrimitiveKind::I32);
static IDENT: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Uuid);

define_dto! {
    /// Query parameters of the sample route.
    pub struct QueryDto {
        /// Required search text.
        pub q: String => {
            schema: &TEXT,
            presence: Presence::Required,
            sensitivity: Sensitivity::Normal,
            constraints: &[],
        },
        /// Optional page number.
        pub page: i64 => {
            schema: &COUNT,
            presence: Presence::Optional,
            sensitivity: Sensitivity::Normal,
            constraints: &[],
        }
    }
}

define_dto! {
    /// Body of the sample creation route.
    pub struct BodyDto {
        /// Required title.
        pub title: String => {
            schema: &TEXT,
            presence: Presence::Required,
            sensitivity: Sensitivity::Normal,
            constraints: &[],
        }
    }
}

define_dto! {
    /// Response body of the sample route.
    pub struct OrderOut {
        /// Created order identifier.
        pub id: String => {
            schema: &IDENT,
            presence: Presence::Required,
            sensitivity: Sensitivity::Normal,
            constraints: &[],
        }
    }
}

#[test]
fn document_derives_from_routes_and_policy_schemas() {
    let table = RouteTable::new()
        .group(
            "api",
            RoutePolicy::new()
                .with_auth_modes(&["bearer", "cookie"])
                .with_query_schema(QueryDto::schema())
                .with_body_schema(BodyDto::schema())
                .with_output_schema(OrderOut::schema()),
        )
        .route("/orders", "api");
    let routes: &[(&str, &str)] = &[("GET", "/orders"), ("POST", "/orders/{id}")];
    let adapter = OpenApiAdapter::try_new_derived("Orders", "1.0.0", routes, &table, "<html>docs</html>")
        .expect("derived document renders");
    let json = adapter.document_json();

    assert!(json.contains("\"/orders/{id}\""), "template route derived: {json}");
    assert!(json.contains("\"BearerAuth\""), "bearer scheme derived: {json}");
    assert!(!json.contains("Cookie"), "cookie mode has no closed scheme: {json}");
    assert!(json.contains("\"401\""), "auth failure documented: {json}");
    assert!(json.contains("\"422\""), "validation failure documented: {json}");
    assert!(json.contains("\"parameters\""), "query parameters derived: {json}");
    assert!(json.contains("\"name\":\"q\""), "required query parameter: {json}");
    assert!(json.contains("\"in\":\"query\""), "query location: {json}");
    assert!(json.contains("\"requestBody\""), "request body derived: {json}");
    assert!(
        json.contains("\"$ref\":\"#/components/schemas/BodyDto\""),
        "body schema ref resolves: {json}"
    );
    assert!(
        json.contains("\"$ref\":\"#/components/schemas/OrderOut\""),
        "success schema ref resolves: {json}"
    );

    let bare = RouteTable::new();
    let open = OpenApiAdapter::try_new_derived("Open", "0", &[("GET", "/health")], &bare, "ui")
        .expect("bare document renders");
    let bare_json = open.document_json();
    assert!(bare_json.contains("\"/health\""), "unpolicied route still derived: {bare_json}");
    assert!(!bare_json.contains("BearerAuth"), "no scheme without a policy: {bare_json}");
    assert!(!bare_json.contains("parameters"), "no parameters without a schema: {bare_json}");
}

#[test]
fn derive_openapi_extracts_path_params_and_rest_status_codes() {
    let table = RouteTable::new();
    let doc = orion_server::openapi_derive::derive_openapi_document(
        "Users",
        "1.0.0",
        &[("POST", "/users"), ("GET", "/users/:id"), ("DELETE", "/users/:id")],
        &table,
    );
    let json = doc.to_json().expect("json");
    assert!(json.contains("\"/users/{id}\""), "colon param normalized: {json}");
    assert!(json.contains("\"in\":\"path\""), "path parameter emitted: {json}");
    assert!(json.contains("\"201\""), "POST includes 201: {json}");
    assert!(json.contains("\"204\""), "DELETE includes 204: {json}");
    assert!(json.contains("\"404\""), "parameterized route includes 404: {json}");
}

#[test]
fn derived_document_paths_match_mux_route_inventory() {
    use orion_mux::mux::HttpProtocolAdapter;
    let routes = [
        ("GET", "/orders"),
        ("POST", "/orders/:id"),
        ("DELETE", "/orders/:id/items/:item"),
    ];
    let document = orion_server::openapi_derive::derive_openapi_document(
        "Parity",
        "1.0.0",
        &routes,
        &RouteTable::new(),
    );
    let json = document.to_json().expect("json");
    for (_method, pattern) in routes {
        let normalized = pattern
            .split('/')
            .map(|segment| segment.strip_prefix(':').map_or_else(|| segment.to_owned(), |name| format!("{{{name}}}")))
            .collect::<Vec<_>>()
            .join("/");
        assert!(json.contains(&format!("\"{normalized}\"")), "inventory path {normalized} missing: {json}");
    }
    let _ = RouteInventoryAdapter.routes_metadata();
}

#[derive(Debug)]
struct RouteInventoryAdapter;

impl orion_mux::mux::HttpProtocolAdapter for RouteInventoryAdapter {
    fn name(&self) -> &'static str {
        "inventory"
    }

    fn matches_http(&self, _method: &str, _path: &str, _upgrade: Option<&str>) -> orion_mux::mux::MatchPriority {
        orion_mux::mux::MatchPriority::NoMatch
    }

    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[
            ("GET", "/orders"),
            ("GET", "/internal/secret"),
            ("GET", "/public/x"),
            ("GET", "/publicity"),
        ]
    }
}

#[derive(Debug)]
struct AlwaysOkInvoker;

impl orion_contracts::OperationInvoker for AlwaysOkInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a orion_contracts::CallContext,
        _call: orion_contracts::OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::OperationOutput, orion_contracts::DomainError>> {
        Box::pin(async {
            Ok(orion_contracts::OperationOutput {
                status: 200,
                payload: b"ok".to_vec(),
                metadata: std::collections::BTreeMap::new(),
            })
        })
    }
}

#[tokio::test]
async fn builder_derived_openapi_hides_prefixes_without_self_inclusion() {
    let mut mux = orion_mux::ProtocolMux::new();
    mux.register_http(Box::new(RouteInventoryAdapter));
    let app = orion_server::AppBuilder::default()
        .with_mode(orion_server::StartMode::Embedded)
        .with_mux(mux)
        .with_openapi_derived(
            "Orders",
            "1.0.0",
            RouteTable::new(),
            &["/internal", "/public"],
            orion_server::OpenApiUi::Neutral,
        )
        .with_invoker(std::sync::Arc::new(AlwaysOkInvoker))
        .build()
        .expect("embedded openapi app builds");
    let serverless = app.to_serverless().expect("bridge converts");
    let res = serverless
        .handle(orion_server::serverless::ServerlessRequest::new("GET", "/openapi.json"))
        .await;
    assert_eq!(res.status, 200, "derived document served: {}", String::from_utf8_lossy(&res.body));
    let json = String::from_utf8_lossy(&res.body);
    assert!(json.contains("\"/orders\""), "visible route derived: {json}");
    assert!(json.contains("\"/publicity\""), "segment boundary: sibling kept: {json}");
    assert!(!json.contains("/internal/secret"), "hidden route excluded: {json}");
    assert!(!json.contains("\"/public/x\""), "hidden prefix excluded: {json}");
    assert!(!json.contains("/openapi.json"), "adapter must not document itself: {json}");
}
