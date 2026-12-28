//! Builder-level provider overrides applied before eager initialization.

use std::sync::Arc;

use orion_runtime::{ProviderCatalog, Scope};
use orion_server::{AppBuilder, StartMode};

#[derive(Debug, PartialEq, Eq)]
struct ServiceToken(String);

#[test]
fn override_provider_replaces_a_registered_singleton_before_build() {
    let mut catalog = ProviderCatalog::new();
    catalog
        .try_register::<ServiceToken, _>(Scope::Singleton, Vec::new(), || {
            ServiceToken(String::from("original"))
        })
        .expect("register token");
    let app = AppBuilder::new()
        .with_mode(StartMode::Embedded)
        .with_service_container(catalog)
        .with_singleton_replacement::<ServiceToken, _>(Vec::new(), || {
            ServiceToken(String::from("overridden"))
        })
        .build()
        .expect("build with override");
    let mut container = app.service_container().expect("service container").lock().expect("container lock");
    assert_eq!(
        container.try_resolve::<ServiceToken>(),
        Some(Arc::new(ServiceToken(String::from("overridden"))))
    );
}

#[test]
fn override_provider_on_unregistered_target_fails_build() {
    let app = AppBuilder::new()
        .with_mode(StartMode::Embedded)
        .with_service_container(ProviderCatalog::new())
        .with_singleton_replacement::<ServiceToken, _>(Vec::new(), || {
            ServiceToken(String::from("ghost"))
        })
        .build();
    assert!(app.is_err(), "override target must exist before replacement");
}
