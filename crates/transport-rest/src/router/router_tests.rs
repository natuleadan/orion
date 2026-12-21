//! Router registration and precedence tests.

use super::Router;
use std::collections::BTreeMap;

#[test]
#[should_panic(expected = "duplicate route")]
fn duplicate_route_fails_fast_at_startup() {
    let mut router = super::Router::new();
    router.add_route("GET", "/files/:id", "one");
    router.add_route("GET", "/files/:id", "two");
}

#[test]
fn trailing_slash_redirect_is_opt_in_and_preserves_query() {
    let mut router = super::Router::new();
    router.add_route_with_policy("GET", "/orders", "orders", super::RoutePolicy::new().with_trailing_slash_redirect());
    assert_eq!(
        router.resolve("GET", "/orders/"),
        super::RouteResolution::TrailingSlashRedirect { location: String::from("/orders") },
        "slash form redirects to canonical without slash"
    );
    assert_eq!(
        router.resolve("GET", "/orders/?page=2"),
        super::RouteResolution::TrailingSlashRedirect { location: String::from("/orders?page=2") },
        "safe query is preserved"
    );
    assert_eq!(router.resolve("GET", "/orders"), super::RouteResolution::Matched, "canonical form still matches");
    assert_eq!(router.resolve("GET", "/"), super::RouteResolution::NotFound, "root never redirects");

    let mut plain = super::Router::new();
    plain.add_route("GET", "/orders", "orders");
    assert_eq!(plain.resolve("GET", "/orders/"), super::RouteResolution::Matched, "without opt-in the collapsed match is preserved");
    assert_eq!(
        router.resolve("GET", "/orders//"),
        super::RouteResolution::TrailingSlashRedirect { location: String::from("/orders") },
        "multiple trailing slashes collapse to the canonical target in one hop"
    );
    assert_eq!(
        router.resolve("GET", "/orders/?page=2&page=3"),
        super::RouteResolution::TrailingSlashRedirect { location: String::from("/orders") },
        "unsafe duplicate query is dropped, never forwarded"
    );

    let mut posting = super::Router::new();
    posting.add_route_with_policy("POST", "/submit", "submit", super::RoutePolicy::new().with_trailing_slash_redirect());
    assert_eq!(
        posting.resolve("POST", "/submit/"),
        super::RouteResolution::TrailingSlashRedirect { location: String::from("/submit") },
        "307 preserves the POST method on redirect"
    );
    assert_eq!(posting.resolve("POST", "/submit"), super::RouteResolution::Matched, "canonical POST still matches");

    assert_eq!(router.trailing_slash_target("OPTIONS", "/orders/"), None, "OPTIONS never redirects");
    let mut options_router = super::Router::new();
    options_router.add_route_with_policy("OPTIONS", "/opts", "opts", super::RoutePolicy::new().with_trailing_slash_redirect());
    assert_eq!(options_router.trailing_slash_target("OPTIONS", "/opts/"), None, "even an opt-in OPTIONS route never redirects");
    assert_ne!(options_router.resolve("OPTIONS", "/opts/"), super::RouteResolution::TrailingSlashRedirect { location: String::from("/opts") }, "resolve never redirects OPTIONS");
}
#[test]
fn precedence_is_per_segment_not_aggregate() {
    let mut router = super::Router::new();
    router.add_route("GET", "/:x/b/c", "param-first");
    router.add_route("GET", "/a/:y/:z", "exact-first");
    let matched = router.match_route("GET", "/a/b/c").expect("a route matches");
    assert_eq!(*matched.handler, "exact-first", "exact first segment beats two later exacts");
    assert_eq!(matched.params.get("y").map(String::as_str), Some("b"), "winner params captured");
}

#[test]
fn options_only_route_resolves_matched_and_advertises_options() {
    let mut router = super::Router::new();
    router.add_route("OPTIONS", "/opts", "opts-handler");
    assert_eq!(router.resolve("OPTIONS", "/opts"), super::RouteResolution::Matched, "own OPTIONS route matches");
    assert_eq!(
        router.resolve("POST", "/opts"),
        super::RouteResolution::MethodNotAllowed { allow: String::from("OPTIONS") },
        "only-OPTIONS path advertises OPTIONS in Allow"
    );
}

#[test]
fn wildcard_captures_are_percent_decoded_strictly() {
    let mut router = super::Router::new();
    router.add_route("GET", "/files/*rest", "files");
    let matched = router.match_route("GET", "/files/a%20b/c%3Fd").expect("wildcard matches");
    assert_eq!(matched.params.get("rest").map(String::as_str), Some("a b/c?d"), "wildcard segments decoded");
    assert!(router.match_route_checked("GET", "/files/%ZZ").is_err(), "invalid escape in wildcard rejects");
}

#[test]
fn optional_and_required_wildcard_and_mixed_segments_match() {
    let mut router = Router::new();
    router.add_route("GET", "/users/:id~", "maybe-user");
    assert!(router.match_route("GET", "/users").is_some(), "optional segment absent matches");
    let one = router.match_route("GET", "/users/42").expect("optional present");
    assert_eq!(one.params.get("id").map(String::as_str), Some("42"));

    let mut files = Router::new();
    files.add_route("GET", "/files/**rest", "files");
    assert!(files.match_route("GET", "/files").is_none(), "required wildcard needs a segment");
    let some = files.match_route("GET", "/files/a/b").expect("tail present");
    assert_eq!(some.params.get("rest").map(String::as_str), Some("a/b"));

    let mut mixed = Router::new();
    mixed.add_route("GET", "/dl/file-:name.:ext", "dl");
    let hit = mixed.match_route("GET", "/dl/file-report.pdf").expect("mixed matches");
    assert_eq!(hit.params.get("name").map(String::as_str), Some("report"));
    assert_eq!(hit.params.get("ext").map(String::as_str), Some("pdf"));
    assert!(mixed.match_route("GET", "/dl/other-report.pdf").is_none(), "literal prefix required");
}

#[test]
fn inline_constraints_gate_matching_and_named_routes_build_urls() {
    use std::collections::BTreeMap;
    let mut router = Router::with_constraints(BTreeMap::from([(
        String::from("even"),
        super::ConstraintPredicate::Simple(std::sync::Arc::new(|value: &str| value.parse::<i64>().is_ok_and(|n| n % 2 == 0))),
    )]));
    router.add_route_named("GET", "/n/:n{integer}", "num", "int-route");
    router.add_route_named("GET", "/e/:n{even}", "even-route", "even-handler");
    assert!(router.match_route("GET", "/n/42").is_some());
    assert!(router.match_route("GET", "/n/xy").is_none(), "failed builtin constraint does not match");
    assert!(router.match_route("GET", "/e/4").is_some(), "custom constraint passes");
    assert!(router.match_route("GET", "/e/5").is_none(), "custom constraint gates");
    let params = BTreeMap::from([(String::from("n"), String::from("7"))]);
    assert_eq!(router.url_for("num", &params).as_deref(), Some("/n/7"));
    assert_eq!(router.url_for("missing", &params), None);
    assert_eq!(router.url_for("num", &BTreeMap::new()), None, "required param missing");
}

#[test]
fn argument_aware_custom_constraints_receive_pattern_args() {
    let mut router = Router::with_constraints(BTreeMap::from([(
        String::from("within"),
        super::ConstraintPredicate::WithArgs(std::sync::Arc::new(|value: &str, args: &[String]| {
        let (Ok(parsed), Some(lo), Some(hi)) = (
            value.parse::<i64>(),
            args.first().and_then(|a| a.parse::<i64>().ok()),
            args.get(1).and_then(|a| a.parse::<i64>().ok()),
        ) else {
            return false;
        };
        (lo..=hi).contains(&parsed)
        }))),
    ]));
    router.add_route("GET", "/r/:n{within(10,20)}", "r");
    assert!(router.match_route("GET", "/r/15").is_some(), "inside the argument range");
    assert!(router.match_route("GET", "/r/25").is_none(), "outside the argument range");
    assert!(router.match_route("GET", "/r/abc").is_none(), "non-numeric gated");
    assert!(router.has_constraint("within"), "base name known regardless of args");
}

#[test]
fn quoted_constraint_args_keep_embedded_commas() {
    let mut router = Router::with_constraints(BTreeMap::from([
        (
            String::from("joined"),
            super::ConstraintPredicate::WithArgs(std::sync::Arc::new(|value: &str, args: &[String]| value == "x" && args == ["a,b", "c"])),
        ),
        (
            String::from("noop"),
            super::ConstraintPredicate::WithArgs(std::sync::Arc::new(|_value: &str, args: &[String]| args.is_empty())),
        ),
    ]));
    router.add_route("GET", "/q/:v{joined(\"a,b\",c)}", "q");
    router.add_route("GET", "/n/:v{noop()}", "n");
    assert!(router.match_route("GET", "/q/x").is_some(), "quoted comma stays one argument");
    assert!(router.match_route("GET", "/q/y").is_none(), "value still gated");
    assert!(router.match_route("GET", "/n/anything").is_some(), "empty parens yield zero arguments");
}

#[test]
fn case_insensitive_matching_is_opt_in() {
    use std::collections::BTreeMap;
    let mut sensitive = Router::new();
    sensitive.add_route("GET", "/Health", "h");
    assert!(sensitive.match_route("GET", "/health").is_none(), "default stays case-sensitive");

    let mut relaxed = Router::new().with_case_insensitive();
    relaxed.add_route("GET", "/Health", "h");
    assert!(relaxed.match_route("GET", "/health").is_some(), "opt-in matches case-insensitively");
    let params = BTreeMap::new();
    assert_eq!(relaxed.url_for("missing", &params), None);
}

#[test]
fn nested_groups_register_under_accumulated_prefixes() {
    let mut router = Router::new();
    {
        let mut api = router.group("/api", super::RoutePolicy::new());
        api.add_route("GET", "/ping", "pong");
        let mut v1 = api.group("/v1", super::RoutePolicy::new());
        v1.add_route_named("GET", "/users/:id", "user", "user-handler");
    }
    assert!(router.match_route("GET", "/api/ping").is_some());
    let hit = router.match_route("GET", "/api/v1/users/9").expect("nested route");
    assert_eq!(hit.params.get("id").map(String::as_str), Some("9"));
    let params = std::collections::BTreeMap::from([(String::from("id"), String::from("9"))]);
    assert_eq!(router.url_for("user", &params).as_deref(), Some("/api/v1/users/9"));
}

#[test]
fn exact_literal_matches_percent_decoded_segment() {
    let mut router = Router::new();
    router.add_route("GET", "/caf\u{e9}", "menu");
    assert!(router.match_route("GET", "/caf%C3%A9").is_some(), "encoded exact literal matches decoded");
    assert!(router.match_route("GET", "/other").is_none(), "different literal still misses");
}

#[test]
fn case_insensitive_index_keeps_exact_bucket() {
    let mut relaxed = Router::new().with_case_insensitive();
    relaxed.add_route("GET", "/Health/Status", "h");
    assert!(relaxed.match_route("GET", "/HEALTH/status").is_some(), "folded index still finds the route");
    assert!(relaxed.match_route("GET", "/nope/status").is_none(), "other first segments miss");
}

#[test]
fn encoded_ascii_first_segment_reaches_exact_bucket() {
    let mut router = Router::new();
    router.add_route("GET", "/api/ping", "pong");
    assert!(router.match_route("GET", "/%61pi/ping").is_some(), "percent-encoded first segment finds the exact bucket");
}
