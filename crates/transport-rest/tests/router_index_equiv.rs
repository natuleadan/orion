//! Equivalence and adversarial cases for the indexed two-phase router.

use orion_transport_rest::router::{RoutePolicy, RouteResolution, Router};

#[test]
fn bucket_partition_and_method_isolation_hold() {
    let mut router = Router::new();
    router.add_route("GET", "/users/:id", "get-user");
    router.add_route("POST", "/users/:id", "post-user");
    router.add_route("GET", "/:tenant/profile", "profile");
    router.add_route("GET", "/", "root");

    assert_eq!(
        router.match_route("GET", "/users/42").map(|m| *m.handler),
        Some("get-user")
    );
    assert_eq!(
        router.match_route("POST", "/users/42").map(|m| *m.handler),
        Some("post-user")
    );
    assert_eq!(
        router.match_route("GET", "/acme/profile").map(|m| *m.handler),
        Some("profile"),
        "param-first routes live in the global bucket"
    );
    assert_eq!(
        router.match_route("GET", "/").map(|m| *m.handler),
        Some("root"),
        "root route lives in the global bucket"
    );
    assert!(router.match_route("GET", "/other/42").is_none());
}

#[test]
fn precedence_survives_bucket_split() {
    let mut router = Router::new();
    router.add_route("GET", "/:x/b/c", "param-first");
    router.add_route("GET", "/a/:y/:z", "exact-first");
    let matched = router.match_route("GET", "/a/b/c").expect("a route matches");
    assert_eq!(*matched.handler, "exact-first");
    assert_eq!(matched.params.get("y").map(String::as_str), Some("b"));
}

#[test]
fn shorter_pattern_wins_over_wildcard_tail_on_score_tuple() {
    // Reverse(full pattern length) is load-bearing: ranks tie at [2, 2] here.
    let mut router = Router::new();
    router.add_route("GET", "/a/b/*rest", "wildcard");
    router.add_route("GET", "/a/b", "exact");
    let matched = router.match_route("GET", "/a/b").expect("a route matches");
    assert_eq!(*matched.handler, "exact");
}

#[test]
fn invalid_capture_after_later_mismatch_is_none_not_bad_request() {
    let mut router = Router::new();
    router.add_route("GET", "/:x/b", "ab");
    // Structural match succeeds only after the length check; the bad capture
    // sits behind a failing literal, so this is a miss, not an error.
    assert!(router.match_route_checked("GET", "/%ZZ/c").ok().flatten().is_none());
    assert_eq!(router.resolve("GET", "/%ZZ/c"), RouteResolution::NotFound);
}

#[test]
fn invalid_capture_in_losing_candidate_still_bad_request() {
    for exact_first in [false, true] {
        let mut router = Router::new();
        if exact_first {
            router.add_route("GET", "/files/%ZZ", "exact");
            router.add_route("GET", "/files/:id", "param");
        } else {
            router.add_route("GET", "/files/:id", "param");
            router.add_route("GET", "/files/%ZZ", "exact");
        }
        assert!(
            router.match_route_checked("GET", "/files/%ZZ").is_err(),
            "any structurally matching invalid capture aborts (exact_first={exact_first})"
        );
    }
}

#[test]
fn wildcard_tail_invalid_capture_is_bad_request() {
    let mut router = Router::new();
    router.add_route("GET", "/files/*rest", "files");
    assert!(router.match_route_checked("GET", "/files/%ZZ").is_err());
}

#[test]
fn non_final_wildcard_spans_to_suffix() {
    let mut router = Router::new();
    router.add_route("GET", "/a/*rest/b", "wild");
    let matched = router.match_route("GET", "/a/x/y/b").expect("suffix matches");
    assert_eq!(matched.params.get("rest").map(String::as_str), Some("x/y"));
    assert!(router.match_route("GET", "/a/x/y").is_none(), "suffix segment is required");
}

#[test]
fn exact_score_tie_keeps_first_registered() {
    let mut router = Router::new();
    router.add_route("GET", "/n/:v{integer}", "constrained");
    router.add_route("GET", "/n/:v", "plain");
    let matched = router.match_route("GET", "/n/5").expect("both match equally");
    assert_eq!(*matched.handler, "constrained", "equal scores keep the first registered");
    let fallback = router.match_route("GET", "/n/abc").expect("unconstrained fallback");
    assert_eq!(*fallback.handler, "plain");
}

#[test]
fn root_and_empty_wildcard_match() {
    let mut router = Router::new();
    router.add_route("GET", "/", "root");
    router.add_route("GET", "/*rest", "star");
    router.add_route("GET", "/files/*rest", "files");
    assert_eq!(router.match_route("GET", "/").map(|m| *m.handler), Some("root"));
    let star_only = {
        let mut r = Router::new();
        r.add_route("GET", "/*rest", "star");
        r
    };
    let matched = star_only.match_route("GET", "/").expect("empty wildcard matches root");
    assert_eq!(matched.params.get("rest").map(String::as_str), Some(""));
    let files = router.match_route("GET", "/files").expect("empty tail matches");
    assert_eq!(*files.handler, "files");
    assert_eq!(files.params.get("rest").map(String::as_str), Some(""));
}

#[test]
fn resolve_bad_request_beats_trailing_redirect_and_405() {
    let mut router = Router::new();
    router.add_route_with_policy(
        "GET",
        "/orders/:id",
        "order",
        RoutePolicy::new().with_trailing_slash_redirect(),
    );
    assert_eq!(
        router.resolve("GET", "/orders/%ZZ/"),
        RouteResolution::BadRequest,
        "bad capture on the original path beats the trailing-slash redirect"
    );
    let mut post_only = Router::new();
    post_only.add_route("POST", "/a/:x", "post-a");
    assert_eq!(
        post_only.resolve("GET", "/a/%ZZ"),
        RouteResolution::BadRequest,
        "bad capture beats the 405 decision"
    );
}

#[test]
fn resolve_bad_request_beats_matched_when_loser_is_invalid() {
    // A valid exact winner AND an invalid param loser coexist: the historical
    // pre-scan returns BadRequest before any match decision.
    let mut router = Router::new();
    router.add_route("GET", "/files/%ZZ", "exact");
    router.add_route("GET", "/files/:id", "param");
    assert_eq!(router.resolve("GET", "/files/%ZZ"), RouteResolution::BadRequest);
}

#[test]
fn allow_for_excludes_only_the_invalid_candidate() {
    let mut router = Router::new();
    router.add_route("GET", "/a/:x", "get-a");
    router.add_route("POST", "/a/%ZZ", "post-a");
    assert_eq!(router.allow_for("/a/%ZZ"), "POST");
}

#[test]
fn resolve_treats_query_as_a_plain_segment() {
    let mut router = Router::new();
    router.add_route("GET", "/orders", "orders");
    assert_eq!(router.resolve("GET", "/orders?x=1"), RouteResolution::NotFound);
    assert_eq!(router.resolve("GET", "/orders"), RouteResolution::Matched);
}

#[test]
fn head_fallback_and_allow_derivation_hold() {
    let mut router = Router::new();
    router.add_route("GET", "/a/:x", "get-a");
    assert_eq!(router.resolve("HEAD", "/a/1"), RouteResolution::HeadFallback);
    assert_eq!(router.allow_for("/a/1"), "GET, HEAD");
}
