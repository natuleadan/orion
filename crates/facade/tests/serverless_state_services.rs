//! Named routes, nested groups, mounting, app-state propagation, and
//! managed-service lifecycle over the serverless bridge.

#![cfg(all(feature = "serverless", feature = "rest"))]
#![allow(missing_docs, reason = "integration test")]

use std::sync::Arc;

use orion_contracts::{CallContext, DomainError};
use orion_facade::respond;
use orion_facade::serverless::ServerlessRequest;
use orion_facade::{AppBuilder, RestRouterInvoker, StartMode};

#[tokio::test]
async fn named_routes_groups_mount_and_extra_verbs_dispatch() {
    let mut invoker = RestRouterInvoker::new()
        .route_named("GET", "user-show", "/users/:id", |req| {
            let url = req.url_for_route("user-show", &[("id", req.param("id").unwrap_or("?"))]);
            Box::pin(async move { Ok(respond::text(200, &url.unwrap_or_default())) })
        })
        .query("/search", |_req| Box::pin(async { Ok(respond::text(200, "searched")) }))
        .all("/any", |_req| Box::pin(async { Ok(respond::text(200, "any-method")) }));
    {
        let mut api = invoker.group("/api");
        api.get("/ping", |_req| Box::pin(async { Ok(respond::text(200, "pong")) }));
        let mut v1 = api.group("/v1");
        v1.get("/status", |_req| Box::pin(async { Ok(respond::text(200, "ok")) }));
    }
    let inner = RestRouterInvoker::new().route_named("GET", "inner-echo", "/echo", |req| {
        let url = req.url_for_route("inner-echo", &[]);
        Box::pin(async move { Ok(respond::text(200, &format!("{}|{}", req.call.operation, url.unwrap_or_default()))) })
    });
    invoker = invoker.mount("/sub", Arc::new(inner));
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(invoker))
        .build()
        .expect("embedded app builds");
    let serverless = app.to_serverless().expect("bridge converts");

    let named = serverless.handle(ServerlessRequest::new("GET", "/users/42")).await;
    assert_eq!(named.status, 200);
    assert_eq!(named.body, b"/users/42", "named route URL generation inside handler");

    let grouped = serverless.handle(ServerlessRequest::new("GET", "/api/v1/status")).await;
    assert_eq!(grouped.body, b"ok", "nested group route dispatched");

    let queried = serverless.handle(ServerlessRequest::new("QUERY", "/search")).await;
    assert_eq!(queried.body, b"searched", "QUERY verb registered");

    let any = serverless.handle(ServerlessRequest::new("DELETE", "/any")).await;
    assert_eq!(any.body, b"any-method", "all() covers DELETE");

    let mounted = serverless.handle(ServerlessRequest::new("GET", "/sub/deep/path")).await;
    assert_eq!(mounted.status, 404, "mount delegates stripped path; inner has no such route");
    let mounted_named = serverless.handle(ServerlessRequest::new("GET", "/sub/echo")).await;
    assert_eq!(mounted_named.body, b"GET /echo|/echo", "mounted inner named route resolves inside");

    let mounted_root = serverless.handle(ServerlessRequest::new("GET", "/sub")).await;
    assert_eq!(mounted_root.status, 404, "mount root delegates with / remainder; inner 404s");
}

#[tokio::test]
async fn app_state_and_locals_reach_handlers() {
    use orion_facade::state::AppState;
    let state = Arc::new(AppState::new());
    state.set("greeting", String::from("hello"));
    let invoker = RestRouterInvoker::new()
        .with_app_state(Arc::clone(&state))
        .get("/state", |req| {
            let greeting = req
                .app_state()
                .and_then(|bag| bag.get::<String>("greeting"))
                .unwrap_or_default();
            Box::pin(async move { Ok(respond::text(200, &greeting)) })
        });
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(invoker))
        .with_app_state(Arc::clone(&state))
        .build()
        .expect("embedded app builds");
    assert!(app.app_state().is_some(), "builder installed the state bag on the app");
    let serverless = app.to_serverless().expect("bridge converts");
    let res = serverless.handle(ServerlessRequest::new("GET", "/state")).await;
    assert_eq!(res.body, b"hello");
}

#[derive(Debug)]
struct RecordingService {
    events: Arc<std::sync::Mutex<Vec<String>>>,
}

impl orion_facade::ManagedComponent for RecordingService {
    fn name(&self) -> &'static str {
        "recorder"
    }
    fn activate<'a>(
        &'a self,
        _ctx: &'a CallContext,
    ) -> orion_contracts::BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            self.events.lock().expect("lock").push(String::from("start"));
            Ok(())
        })
    }
    fn liveness<'a>(
        &'a self,
        _ctx: &'a CallContext,
    ) -> orion_contracts::BoxFuture<'a, Result<String, DomainError>> {
        Box::pin(async move { Ok(String::from("recording")) })
    }
    fn deactivate<'a>(
        &'a self,
        _ctx: &'a CallContext,
    ) -> orion_contracts::BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            self.events.lock().expect("lock").push(String::from("terminate"));
            Ok(())
        })
    }
}

#[tokio::test]
async fn managed_service_lifecycle_runs_with_app() {
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let state = Arc::new(orion_facade::state::AppState::new());
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_service(Arc::new(RecordingService { events: Arc::clone(&events) }))
        .with_app_state(Arc::clone(&state))
        .build()
        .expect("embedded app builds");
    let names = app.services().expect("registry installed").names();
    assert_eq!(names, vec![String::from("recorder")]);
    app.run().await.expect("embedded run completes");
    assert_eq!(*events.lock().expect("lock"), vec![String::from("start"), String::from("terminate")]);
    assert!(
        state.get::<Arc<dyn orion_facade::ManagedComponent>>("service:recorder").is_none(),
        "published service entry is removed at shutdown"
    );
}

#[tokio::test]
async fn binder_sources_reply_builder_and_accessors() {
    use std::collections::BTreeMap as Map;
    #[derive(Debug)]
    struct Q;
    impl orion_facade::binder::ValueMapSource for Q {
        fn from_map(map: &Map<String, String>) -> Result<Self, String> {
            match map.get("mode") {
                Some(mode) if mode == "auto" => Ok(Q),
                _ => Err(String::from("mode must be auto")),
            }
        }
    }
    let invoker = RestRouterInvoker::new()
        .register_named_source(
            "hdr",
            std::sync::Arc::new(|req: &orion_facade::RestRequest<'_>| {
                Ok(Map::from([(String::from("mode"), req.header_typed_or("x-mode", String::from("auto")))]))
            }),
        )
        .get("/bind", |req| {
            let q: Result<Q, _> = req.bind().from_query();
            let body = match q {
                Ok(_) => {
                    let raw: Map<String, String> = req.bind().from_named("hdr").expect("custom binder");
                    format!("query-ok:{}", raw.get("mode").map_or("?", String::as_str))
                }
                Err(failure) => format!("bind-failed:{}", failure.detail),
            };
            Box::pin(async move {
                Ok(orion_facade::respond::Reply::status(201)
                    .header("x-made", "yes")
                    .vary("accept-encoding")
                    .text(&body)
                    .build())
            })
        })
        .get("/info", |req| {
            let text = format!(
                "ip={:?} host={:?} sub={:?} scheme={:?} mant={} fresh={}",
                req.ip().map(|ip| ip.to_string()),
                req.hostname(),
                req.subdomains(),
                req.scheme(),
                req.matches_content_type(&["json"]),
                req.is_fresh(Some("\"v1\""), None),
            );
            Box::pin(async move { Ok(respond::text(200, &text)) })
        });
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(invoker))
        .build()
        .expect("embedded app builds");
    let serverless = app.to_serverless().expect("bridge converts");

    let mut request = ServerlessRequest::new("GET", "/bind?mode=auto");
    request.headers.insert(String::from("x-mode"), String::from("auto"));
    let res = serverless.handle(request).await;
    assert_eq!(res.status, 201);
    assert_eq!(res.body, b"query-ok:auto");
    assert_eq!(res.headers.get("x-made").map(String::as_str), Some("yes"));
    assert_eq!(res.headers.get("vary").map(String::as_str), Some("accept-encoding"));

    let mut bad = ServerlessRequest::new("GET", "/bind?mode=manual");
    bad.headers.insert(String::from("x-mode"), String::from("auto"));
    let res = serverless.handle(bad).await;
    assert_eq!(res.body, b"bind-failed:mode must be auto");

    let mut info = ServerlessRequest::new("GET", "/info");
    info.headers.insert(String::from("host"), String::from("api.v1.example.com:8443"));
    info.headers.insert(String::from("if-none-match"), String::from("\"v1\""));
    info.headers.insert(String::from("content-type"), String::from("application/json"));
    let res = serverless.handle(info).await;
    let text = String::from_utf8_lossy(&res.body).into_owned();
    assert!(text.contains("host=Some(\"api.v1.example.com\")"), "hostname stripped port: {text}");
    assert!(text.contains("sub=[\"api\", \"v1\"]"), "subdomains: {text}");
    assert!(text.contains("mant=true"), "json content type matches shorthand: {text}");
    assert!(text.contains("fresh=true"), "etag freshness: {text}");
}

#[tokio::test]
async fn strict_extractor_chain_resolves_in_order() {
    let invoker = RestRouterInvoker::new().get("/who", |req| {
        let chain = [
            orion_facade::SourceExtractor::authorization_source("Bearer"),
            orion_facade::SourceExtractor::header_source("x-api-key"),
        ];
        let value = orion_facade::resolve_source_chain(&chain, &req).unwrap_or_else(|err| err.code().to_string());
        Box::pin(async move { Ok(respond::text(200, &value)) })
    });
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(invoker))
        .build()
        .expect("embedded app builds");
    let serverless = app.to_serverless().expect("bridge converts");

    let mut request = ServerlessRequest::new("GET", "/who");
    request.headers.insert(String::from("authorization"), String::from("Bearer tok-123"));
    request.headers.insert(String::from("x-api-key"), String::from("fallback-key"));
    let res = serverless.handle(request).await;
    assert_eq!(res.body, b"tok-123", "authorization extractor wins first");

    let mut sloppy = ServerlessRequest::new("GET", "/who");
    sloppy.headers.insert(String::from("authorization"), String::from("Bearer  double-space"));
    sloppy.headers.insert(String::from("x-api-key"), String::from("fallback-key"));
    let res = serverless.handle(sloppy).await;
    assert_eq!(res.body, b"fallback-key", "non-token68 bearer falls through the chain");
}

#[tokio::test]
async fn binary_formats_and_json_codec_hook() {
    #[derive(Debug)]
    struct PrefixCodec;
    impl orion_codec::JsonCodec for PrefixCodec {
        fn decode(&self, text: &str) -> Result<orion_codec::JsonValue, orion_codec::CodecError> {
            let stripped = text.strip_prefix("X:").ok_or(orion_codec::CodecError::InvalidJson)?;
            orion_codec::parse_json(stripped)
        }
        fn encode(&self, value: &orion_codec::JsonValue) -> Result<String, orion_codec::CodecError> {
            Ok(format!("X:{}", orion_codec::to_json_string(value)?))
        }
        fn name(&self) -> &'static str {
            "prefix"
        }
    }
    let invoker = RestRouterInvoker::new()
        .post("/echo", |req| {
            let body = req.extract::<orion_facade::JsonPayload>().map_or(respond::JsonValue::Null, |parsed| parsed.0);
            Box::pin(async move { req.format_response(&body) })
        });
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(invoker))
        .with_json_codec(Arc::new(PrefixCodec))
        .build()
        .expect("embedded app builds");
    let serverless = app.to_serverless().expect("bridge converts");

    let mut cbor_req = ServerlessRequest::new("POST", "/echo");
    cbor_req.body = b"X:{\"a\":1}".to_vec();
    cbor_req.headers.insert(String::from("accept"), String::from("application/cbor"));
    cbor_req.headers.insert(String::from("content-type"), String::from("application/json"));
    let res = serverless.handle(cbor_req).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.headers.get("content-type").map(String::as_str), Some("application/cbor"));
    assert_eq!(
        orion_codec::decode_cbor(&res.body).expect("cbor response decodes"),
        respond::JsonValue::Object(std::collections::BTreeMap::from([(String::from("a"), respond::JsonValue::Integer(1))]))
    );
    assert_eq!(res.headers.get("vary").map(String::as_str), Some("Accept"));

    let mut xml_req = ServerlessRequest::new("POST", "/echo");
    xml_req.body = b"X:{\"a\":1}".to_vec();
    xml_req.headers.insert(String::from("accept"), String::from("application/xml"));
    xml_req.headers.insert(String::from("content-type"), String::from("application/json"));
    let res = serverless.handle(xml_req).await;
    assert_eq!(res.body, b"<a>1</a>", "xml negotiation encodes");

    let mut none_req = ServerlessRequest::new("POST", "/echo");
    none_req.body = b"X:{\"a\":1}".to_vec();
    none_req.headers.insert(String::from("accept"), String::from("application/yaml"));
    none_req.headers.insert(String::from("content-type"), String::from("application/json"));
    let res = serverless.handle(none_req).await;
    assert_eq!(res.status, 406, "unacceptable media type is rejected, not masked as json");
}

#[tokio::test]
async fn registration_hooks_observe_routes_groups_and_mounts() {
    use orion_runtime::{HookEvent, HookRegistry, LifecycleHook};
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut registry = HookRegistry::new();
    for hook in [LifecycleHook::RouteDeclared, LifecycleHook::RouteNamed, LifecycleHook::GroupDeclared, LifecycleHook::MountDeclared] {
        let seen = Arc::clone(&seen);
        registry.subscribe_event("collector", hook, move |event: &HookEvent| {
            let detail = event
                .route_template()
                .or_else(|| event.group_path())
                .unwrap_or("?")
                .to_string();
            seen.lock().expect("lock").push(format!("{:?}:{detail}", event.hook()));
        });
    }
    let registry = Arc::new(registry);
    let mut invoker = RestRouterInvoker::new().with_hooks(Arc::clone(&registry));
    invoker = invoker.route_named("GET", "thing", "/things/:id", |_req| {
        Box::pin(async { Ok(orion_facade::respond::text(200, "ok")) })
    });
    {
        let mut group = invoker.group("/api");
        group.get("/ping", |_req| Box::pin(async { Ok(orion_facade::respond::text(200, "pong")) }));
    }
    let _ = invoker.mount("/sub", Arc::new(RestRouterInvoker::new()));
    let events = seen.lock().expect("lock").clone();
    assert!(events.iter().any(|e| e == "RouteDeclared:/things/:id"), "route event: {events:?}");
    assert!(events.iter().any(|e| e == "RouteNamed:/things/:id"), "named route event: {events:?}");
    assert!(events.iter().any(|e| e == "GroupDeclared:/api"), "group event: {events:?}");
    assert!(events.iter().any(|e| e == "MountDeclared:/sub"), "mount event: {events:?}");
}

#[tokio::test]
async fn test_client_budget_grace_and_raw_wire() {
    let invoker = RestRouterInvoker::new()
        .post("/echo", |req| {
            let body = String::from_utf8_lossy(req.body).into_owned();
            Box::pin(async move {
                tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                Ok(orion_facade::respond::text(200, &body))
            })
        });
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(invoker))
        .build()
        .expect("embedded app builds");
    let serverless = app.to_serverless().expect("bridge converts");

    let mut request = ServerlessRequest::new("POST", "/echo");
    request.body = b"slow".to_vec();
    let ok = Box::pin(serverless.test_with_options(request.clone(), &orion_facade::TestOptions { budget: std::time::Duration::from_millis(5), grace: std::time::Duration::from_millis(250) })).await
        .expect("grace window lets the late response land");
    assert_eq!(ok.body, b"slow");

    let err = Box::pin(serverless.test_with_options(request, &orion_facade::TestOptions { budget: std::time::Duration::from_millis(5), grace: std::time::Duration::ZERO })).await
        .expect_err("hard deadline fails");
    assert_eq!(err.code(), "TEST_TIMEOUT");

    let wire = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n4\r\nwire\r\n0\r\n\r\n";
    let res = serverless.handle_raw_wire(wire).await.expect("raw wire parses");
    assert_eq!(res.body, b"wire", "chunked body decoded and dispatched");
    assert!(serverless.handle_raw_wire(b"garbage").await.is_err(), "malformed wire rejected");
}

#[tokio::test]
async fn route_named_replays_when_hooks_attach_late() {
    use orion_runtime::{HookEvent, HookRegistry, LifecycleHook};
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut registry = HookRegistry::new();
    let seen_named = Arc::clone(&seen);
    registry.subscribe_event("names", LifecycleHook::RouteNamed, move |event: &HookEvent| {
        seen_named
            .lock()
            .expect("lock")
            .push(format!("{}:{}", event.route_name().unwrap_or("?"), event.route_template().unwrap_or("?")));
    });
    // Route registered BEFORE the registry is attached: the late
    // attach replays both the declaration and the name.
    let invoker = RestRouterInvoker::new().route_named("GET", "late.thing", "/late/:id", |_req| {
        Box::pin(async { Ok(orion_facade::respond::text(200, "ok")) })
    });
    let _invoker = invoker.with_hooks(Arc::new(registry));
    let events = seen.lock().expect("lock").clone();
    assert_eq!(events, vec!["late.thing:/late/:id"], "late attach replays the route name");
}
