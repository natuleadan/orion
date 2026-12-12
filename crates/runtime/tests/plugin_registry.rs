//! Extension catalog: duplicate rejection and descriptors.

use std::sync::Arc;

use orion_runtime::{OrionPlugin, ExtensionFault, ExtensionCatalog};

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
    let mut registry = ExtensionCatalog::new();
    registry
        .try_add(Arc::new(NamedPlugin { name: "alpha" }))
        .expect("first registration");
    let duplicate = registry.try_add(Arc::new(NamedPlugin { name: "alpha" }));
    assert_eq!(duplicate.map(|_| ()), Err(ExtensionFault::Duplicate));

    registry
        .try_add(Arc::new(NamedPlugin { name: "beta" }))
        .expect("distinct name registers");
    let descriptors = registry.plugin_descriptors();
    assert_eq!(descriptors.len(), 2, "both configured extensions are described");
    assert_eq!(descriptors[0].name, "alpha");
    assert_eq!(descriptors[1].name, "beta");
    assert_eq!(descriptors[0].version, "0.0.0");
    assert_eq!(descriptors[1].version, "0.0.0");
}
