//! Plugin registry: duplicate rejection and inventory.

use std::sync::Arc;

use orion_runtime::{OrionPlugin, ExtensionFault, ExtensionDescriptor};

struct NamedPlugin {
    name: &'static str,
}

impl OrionPlugin for NamedPlugin {
    fn name(&self) -> &'static str {
        self.name
    }

    fn configure(&self) -> Result<(), ExtensionFault> {
        Ok(())
    }

    fn register(&self) -> Result<(), ExtensionFault> {
        Ok(())
    }

    fn shutdown(&self) {}
}

#[test]
fn plugin_try_add_rejects_duplicate_names_and_inventories() {
    let mut registry = ExtensionDescriptor::new();
    registry
        .try_add(Arc::new(NamedPlugin { name: "alpha" }))
        .expect("first registration");
    let duplicate = registry.try_add(Arc::new(NamedPlugin { name: "alpha" }));
    assert_eq!(duplicate.map(|_| ()), Err(ExtensionFault::Duplicate));

    registry
        .try_add(Arc::new(NamedPlugin { name: "beta" }))
        .expect("distinct name registers");
    assert_eq!(
        registry.inventory(),
        vec![("alpha", "0.0.0"), ("beta", "0.0.0")],
        "inventory reports names with the default version in registration order"
    );
}
