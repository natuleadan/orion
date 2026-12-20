//! Method fallback, redirect safety, and SPA precedence tests.

    use super::*;
    use crate::pipeline::{CachePolicy, PipelinePolicy, RedirectPolicy};
    use crate::router::RoutePolicy;

    fn request(method: HttpMethod, path: &str) -> HttpRequest {
        HttpRequest::new(
            method,
            path,
            "",
            &[(String::from("host"), String::from("api.example.test"))],
            b"",
            0,
        )
    }

    fn pipeline() -> MethodAwarePipeline {
        MethodAwarePipeline::new(
            PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::Public),
        )
    }

    #[test]
    fn head_falls_back_to_get_without_body() {
        let mut pipeline = pipeline();
        pipeline.add_route("GET", "/health", b"ok".to_vec());
        let head = pipeline.handle(&request(HttpMethod::Head, "/health"));
        assert_eq!(head.status(), 200, "HEAD resolves the GET route");
        assert!(head.body().is_empty(), "HEAD must suppress the GET body");
        let get = pipeline.handle(&request(HttpMethod::Get, "/health"));
        assert_eq!(get.body(), b"ok", "GET still serves its body");
    }

    #[test]
    fn disallowed_method_emits_allow_header() {
        let mut pipeline = pipeline();
        pipeline.add_route("GET", "/health", b"ok".to_vec());
        pipeline.add_route("POST", "/health", b"created".to_vec());
        let put = pipeline.handle(&request(HttpMethod::Put, "/health"));
        assert_eq!(put.status(), 405, "unsupported method is rejected");
        assert_eq!(put.header("allow"), Some("GET, HEAD, POST"), "Allow is deterministic");
    }

    #[test]
    fn options_is_not_a_405_and_unknown_path_is_404() {
        let mut router = Router::new();
        router.add_route("GET", "/health", b"ok".to_vec());
        assert_eq!(router.resolve("OPTIONS", "/health"), RouteResolution::NotFound);
        let mut pipeline = pipeline();
        pipeline.add_route("GET", "/health", b"ok".to_vec());
        let missing = pipeline.handle(&request(HttpMethod::Get, "/missing"));
        assert_eq!(missing.status(), 404, "unknown path keeps existing 404");
    }

    #[test]
    fn redirect_table_emits_safe_statuses() {
        let mut table = RedirectTable::new();
        table.insert("/old", RedirectStatus::MovedPermanently, "/new?next=1").expect("safe relative");
        table.insert("/legacy", RedirectStatus::TemporaryRedirect, "https://ok.example/x").expect("safe absolute");
        table.insert("/move", RedirectStatus::PermanentRedirect, "/final").expect("safe relative");
        assert_eq!(table.response_for("/old").map(|reply| reply.0), Some(301));
        assert_eq!(table.response_for("/legacy").map(|reply| reply.0), Some(307));
        assert_eq!(table.response_for("/move").map(|reply| reply.0), Some(308));
        let (_, headers, body) = table.response_for("/old").expect("registered rule");
        assert_eq!(headers[0].1, "/new?next=1", "validated target is emitted");
        assert_eq!(body.len(), 0, "redirect replies stay bodyless");
        assert!(table.response_for("/other").is_none());
    }

    #[test]
    fn redirect_table_rejects_open_redirects_and_injection() {
        let mut table = RedirectTable::new();
        for target in [
            "//evil.example",
            "https://ok.example@evil.example",
            "https://ok.example/%0d%0aX:1",
            "javascript:alert(1)",
            "https://ok.example/a#frag",
            "https://ok.example/a?x=1&x=2",
        ] {
            assert!(table.insert("/old", RedirectStatus::TemporaryRedirect, target).is_err(), "unsafe target {target}");
        }
        assert!(table.insert("old", RedirectStatus::TemporaryRedirect, "/new").is_err());
        assert!(table.insert("/old", RedirectStatus::TemporaryRedirect, "/new").is_ok());
        assert!(table.insert("/old", RedirectStatus::TemporaryRedirect, "/again").is_err(), "duplicate rejected");
        assert_eq!(table.rule_for("/old").map(RedirectRule::target), Some("/new"));
    }

    #[test]
    fn redirect_method_filter_and_same_origin_back() {
        let mut table = RedirectTable::new();
        table.insert("/old", RedirectStatus::TemporaryRedirect, "/new").expect("safe target");
        assert!(table.response_for_method("/old", "GET").is_some());
        assert!(table.response_for_method("/old", "HEAD").is_some());
        assert!(
            table.response_for_method("/old", "POST").is_none(),
            "mutating method must not follow a redirect"
        );
        assert!(table.response_for_method("/old", "DELETE").is_none());

        let host = "api.example.test";
        let same = format!("https://{host}/dashboard?tab=1");
        assert_eq!(
            referer_return_target(Some(&same), host).as_deref(),
            Some("/dashboard?tab=1")
        );
        for hostile in [
            "https://evil.example/dashboard",
            "https://user@api.example.test/dashboard",
            "javascript:alert(1)",
            "https://api.example.test/dashboard#frag",
        ] {
            assert!(
                referer_return_target(Some(hostile), host).is_none(),
                "hostile referer {hostile}"
            );
        }
        assert!(referer_return_target(None, host).is_none());
    }

    #[test]
    fn api_routes_precede_spa_fallback_without_loops() {
        let mut router = Router::new();
        router.add_route("GET", "/api/health", "api");
        let fallback = "spa";
        let policy = RoutePolicy::new();
        let api = api_first_match(&router, "GET", "/api/health/", &fallback, &policy)
            .expect("api wins over fallback");
        assert_eq!(*api.handler, "api");
        assert!(
            api_first_match(&router, "GET", "/api/missing", &fallback, &policy).is_none(),
            "API misses must not fall back to SPA"
        );
        let spa = api_first_match(&router, "GET", "/dashboard/", &fallback, &policy)
            .expect("SPA serves non-API paths");
        assert_eq!(*spa.handler, "spa");
        assert_eq!(normalize_spa_path("/dashboard/"), "/dashboard");
        assert_eq!(normalize_spa_path("//dashboard//x/"), "/dashboard/x");
        assert_eq!(normalize_spa_path("/"), "/");
        assert!(is_api_path("/api/health"));
        assert!(!is_api_path("/dashboard"));
    }

    #[test]
    fn head_matches_get_metadata_without_body() {
        let mut app = pipeline();
        app.add_route("GET", "/health", b"ok".to_vec());
        let get = app.handle(&request(HttpMethod::Get, "/health"));
        let head = app.handle(&request(HttpMethod::Head, "/health"));
        assert_eq!(get.status(), 200);
        assert_eq!(head.status(), 200);
        assert!(head.body().is_empty(), "HEAD suppresses the GET body");
        assert_eq!(head.header("etag"), get.header("etag"));
        assert_eq!(head.header("content-length"), get.header("content-length"));
        assert_eq!(head.header("content-length"), Some("2"));
    }

    #[test]
    fn redirect_307_wildcards_params_query_preservation_and_rule_methods() {
        let mut table = RedirectTable::new();
        table
            .insert_rule(
                "/old/*",
                RedirectStatus::MovedPermanently,
                "/new/*",
                &[],
                RedirectQueryPolicy::Drop,
            )
            .expect("wildcard");
        table
            .insert_rule(
                "/user/:id",
                RedirectStatus::TemporaryRedirect,
                "/profile/:id",
                &["GET", "POST"],
                RedirectQueryPolicy::Preserve,
            )
            .expect("param");
        table
            .insert_rule(
                "/search",
                RedirectStatus::PermanentRedirect,
                "/api/search",
                &[],
                RedirectQueryPolicy::Preserve,
            )
            .expect("query");

        let (st1, hdr1, _) = table.response_for("/old/docs/v2").expect("wildcard hit");
        assert_eq!(st1, 301);
        assert_eq!(hdr1[0].1, "/new/docs/v2");

        let (st2, hdr2, _) = table
            .response_for_method("/user/42?tab=bio", "POST")
            .expect("307 post");
        assert_eq!(st2, 307);
        assert_eq!(hdr2[0].1, "/profile/42?tab=bio");
        assert!(table.response_for_method("/user/42", "DELETE").is_none());

        let (st3, hdr3, _) = table.response_for("/search?q=orion").expect("308 query");
        assert_eq!(st3, 308);
        assert_eq!(hdr3[0].1, "/api/search?q=orion");
    }

    #[test]
    fn redirect_patterns_prefer_longest_prefix() {
        let mut table = RedirectTable::new();
        table
            .insert("/old/*", RedirectStatus::TemporaryRedirect, "/generic/*")
            .expect("generic pattern");
        table
            .insert("/old/special/*", RedirectStatus::MovedPermanently, "/specific/*")
            .expect("specific pattern");
        let (status, headers, _) = table.response_for("/old/special/page").expect("specific resolves");
        assert_eq!(status, 301);
        assert_eq!(headers[0].1, "/specific/page");
        let (status, headers, _) = table.response_for("/old/other").expect("generic resolves");
        assert_eq!(status, 307);
        assert_eq!(headers[0].1, "/generic/other");
    }

    #[test]
    fn redirect_param_substitution_respects_name_boundaries() {
        let mut table = RedirectTable::new();
        table
            .insert("/users/:id/:id2", RedirectStatus::TemporaryRedirect, "/target/:id2/:id")
            .expect("param pattern");
        let (_, headers, _) = table.response_for("/users/7/9").expect("params resolve");
        assert_eq!(headers[0].1, "/target/9/7");
    }

    #[test]
    fn redirect_resolved_location_is_revalidated() {
        let mut table = RedirectTable::new();
        table
            .insert("/jump/:next", RedirectStatus::TemporaryRedirect, "/go/:next")
            .expect("param rule");
        assert!(table.response_for("/jump/a@b").is_none(), "resolved location with authority marker is rejected");
    }


    #[test]
    fn redirect_rejects_authority_captures_backslash_and_dot_segments() {
        let mut table = RedirectTable::new();
        for target in [
            "https://:tenant.example.com/x",
            "https://cdn.example.com:$port/x",
            "https://*example.com/x",
            "/\\evil.example",
            "/a/..//admin",
            "/a/%2e%2e/admin",
            "https://ok.example/a/../admin",
        ] {
            assert!(table.insert("/r", RedirectStatus::TemporaryRedirect, target).is_err(), "unsafe target {target}");
        }
        assert_eq!(table.rule_for("/r"), None, "no unsafe rule registered");
        assert!(table.insert("/port", RedirectStatus::TemporaryRedirect, "https://ok.example:8443/x").is_ok(), "numeric port is not a capture");
        assert!(table.insert("/plain", RedirectStatus::TemporaryRedirect, "/a/b").is_ok());
    }

    #[test]
    fn redirect_status_see_other_emits_303() {
        assert_eq!(RedirectStatus::SeeOther.code(), 303);
        let mut table = RedirectTable::new();
        table.insert("/see", RedirectStatus::SeeOther, "/there").expect("303 rule");
        assert_eq!(table.response_for("/see").map(|reply| reply.0), Some(303));
    }

    #[test]
    fn redirect_cycles_are_rejected_at_insert() {
        let mut table = RedirectTable::new();
        table.insert("/a", RedirectStatus::TemporaryRedirect, "/b").expect("a->b");
        table.insert("/b", RedirectStatus::TemporaryRedirect, "/c").expect("b->c");
        assert!(table.insert("/c", RedirectStatus::TemporaryRedirect, "/a").is_err(), "cycle c->a rejected");
        assert!(table.insert("/self", RedirectStatus::TemporaryRedirect, "/self").is_err(), "self-loop rejected");
        assert!(table.insert("/d", RedirectStatus::TemporaryRedirect, "/a").is_ok(), "acyclic insert still works");
        // Conservative methods-agnostic graph: GET-only forward plus
        // POST-only back edge still counts as a cycle (pinned).
        let mut crossed = RedirectTable::new();
        crossed
            .insert_rule("/x", RedirectStatus::TemporaryRedirect, "/y", &["GET"], RedirectQueryPolicy::Drop)
            .expect("x->y GET");
        assert!(
            crossed
                .insert_rule("/y", RedirectStatus::TemporaryRedirect, "/x", &["POST"], RedirectQueryPolicy::Drop)
                .is_err(),
            "crossed-method cycle rejected conservatively"
        );
        // Absolute external targets form no edges.
        let mut external = RedirectTable::new();
        external.insert("/out", RedirectStatus::TemporaryRedirect, "https://ok.example/home").expect("external");
        assert!(external.insert("/home", RedirectStatus::TemporaryRedirect, "/out").is_ok(), "no edge into absolute targets");
    }
