use super::{RoutePolicy, RouteTable, TimeoutStatus};

#[test]
fn per_route_timeout_keeps_408_and_504_distinct() {
    let request = RoutePolicy::new()
        .with_timeout_ms(2_000)
        .with_timeout_status(TimeoutStatus::RequestTimeout);
    assert_eq!(request.timeout_ms, Some(2_000));
    assert_eq!(request.timeout_error().status_code(), 408);
    let gateway = RoutePolicy::new().with_timeout_ms(120_000);
    assert_eq!(gateway.timeout_status, TimeoutStatus::GatewayTimeout);
    assert_eq!(gateway.timeout_error().status_code(), 504);
    let table = RouteTable::new()
        .group("price", request)
        .route("/price", "price");
    let (_, policy) = table.policy_for("/price/current").expect("group");
    assert_eq!(policy.timeout_error().status_code(), 408);
}
#[test]
fn route_table_lists_routes_groups_and_inventory() {
    let table = RouteTable::new()
        .group("api", RoutePolicy::new())
        .group("web", RoutePolicy::new())
        .route("/api/orders", "api")
        .route("/web/home", "web")
        .route("/api/users", "api");

    assert_eq!(
        table.routes(),
        [
            (String::from("/api/orders"), String::from("api")),
            (String::from("/web/home"), String::from("web")),
            (String::from("/api/users"), String::from("api")),
        ]
    );
    assert_eq!(table.group_names(), vec!["api", "web"]);
    assert_eq!(
        table.inventory(),
        vec![
            super::RouteInventoryEntry { prefix: String::from("/api/orders"), group: String::from("api") },
            super::RouteInventoryEntry { prefix: String::from("/web/home"), group: String::from("web") },
            super::RouteInventoryEntry { prefix: String::from("/api/users"), group: String::from("api") },
        ]
    );
}
#[cfg(feature = "resilience")]
#[test]
fn pipeline_route_inventory_reflects_the_attached_table() {
    let table = RouteTable::new()
        .group("api", RoutePolicy::new())
        .route("/api/orders", "api")
        .route("/api/users", "api")
        .route("/web/home", "api");
    let pipeline = crate::pipeline::Pipeline::new().with_route_table(table);
    assert_eq!(pipeline.route_inventory().len(), 3);
    assert_eq!(crate::pipeline::Pipeline::new().route_inventory().len(), 0);
}
