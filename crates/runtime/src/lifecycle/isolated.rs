//! Isolated boot, exact diagnostic chains, and scope capture analysis.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::RuntimeError;
use crate::lifecycle::{Scope, ProviderCatalog};

use super::ModuleGraph;

/// Port providers declared for an isolated module boot.
#[derive(Debug, Default, Clone)]
pub struct PortDeclarations {
    providers: BTreeMap<&'static str, BTreeSet<&'static str>>,
}

impl PortDeclarations {
    /// Creates an empty declaration set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Declares `module` as a provider of `port`, recording every duplicate.
    pub fn provide(&mut self, port: &'static str, module: &'static str) -> &mut Self {
        self.providers.entry(port).or_default().insert(module);
        self
    }

    fn chain(path: &[&'static str], tail: &'static str) -> String {
        let mut parts: Vec<&str> = path.to_vec();
        parts.push(tail);
        parts.join(" -> ")
    }
}

impl ModuleGraph {
    /// Boots one module and its dependency closure without starting the full app.
    ///
    /// A missing port yields an exact consumer chain; a port declared by two
    /// modules yields the same chain plus both provider names.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::MissingPortChain`], [`RuntimeError::DuplicatePortChain`]
    /// or [`RuntimeError::DiCycleDetected`] on invalid isolated boot input.
    pub fn boot_isolated(
        &self,
        root: &'static str,
        ports: &PortDeclarations,
    ) -> Result<Vec<&'static str>, RuntimeError> {
        let mut temp = BTreeSet::new();
        let mut perm = BTreeSet::new();
        let mut path = Vec::new();
        let mut order = Vec::new();
        self.isolated_visit(root, ports, &mut temp, &mut perm, &mut path, &mut order)?;
        Ok(order)
    }

    /// Computes the boot order, reporting an exact cycle trace on failure.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::DiCycleTrace`] when a cycle is present.
    pub fn boot_order_trace(&self) -> Result<Vec<&'static str>, RuntimeError> {
        let mut temp = BTreeSet::new();
        let mut perm = BTreeSet::new();
        let mut path = Vec::new();
        let mut order = Vec::new();
        for key in self.nodes.keys().copied().collect::<Vec<_>>() {
            self.trace_visit(key, &mut temp, &mut perm, &mut path, &mut order)?;
        }
        Ok(order)
    }

    fn isolated_visit(
        &self,
        node: &'static str,
        ports: &PortDeclarations,
        temp: &mut BTreeSet<&'static str>,
        perm: &mut BTreeSet<&'static str>,
        path: &mut Vec<&'static str>,
        order: &mut Vec<&'static str>,
    ) -> Result<(), RuntimeError> {
        if perm.contains(node) {
            return Ok(());
        }
        if !temp.insert(node) {
            return Err(RuntimeError::DiCycleDetected);
        }
        path.push(node);
        let deps = self.nodes.get(node).map_or(&[][..], Vec::as_slice);
        for &dep in deps {
            if let Some(providers) = ports.providers.get(dep) {
                if providers.len() > 1 {
                    let names = providers.iter().copied().collect::<Vec<_>>().join(", ");
                    let chain = format!("{}: {names}", PortDeclarations::chain(path, dep));
                    return Err(RuntimeError::DuplicatePortChain(chain));
                }
            } else if !self.nodes.contains_key(dep) {
                return Err(RuntimeError::MissingPortChain(PortDeclarations::chain(path, dep)));
            }
            if !ports.providers.contains_key(dep) {
                self.isolated_visit(dep, ports, temp, perm, path, order)?;
            }
        }
        path.pop();
        temp.remove(node);
        perm.insert(node);
        order.push(node);
        Ok(())
    }

    fn trace_visit(
        &self,
        node: &'static str,
        temp: &mut BTreeSet<&'static str>,
        perm: &mut BTreeSet<&'static str>,
        path: &mut Vec<&'static str>,
        order: &mut Vec<&'static str>,
    ) -> Result<(), RuntimeError> {
        if perm.contains(node) {
            return Ok(());
        }
        if temp.contains(node) {
            let start = path.iter().position(|&item| item == node).unwrap_or(0);
            let mut chain: Vec<&str> = path[start..].to_vec();
            chain.push(node);
            return Err(RuntimeError::DiCycleTrace(chain.join(" -> ")));
        }
        temp.insert(node);
        path.push(node);
        if let Some(deps) = self.nodes.get(node) {
            for &dep in deps {
                self.trace_visit(dep, temp, perm, path, order)?;
            }
        }
        path.pop();
        temp.remove(node);
        perm.insert(node);
        order.push(node);
        Ok(())
    }
}

impl ProviderCatalog {
    /// Reports a singleton capturing a request-scoped provider with an exact chain.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SingletonCaptureTrace`] on the first capture found.
    pub fn validate_scopes_with_trace(&self) -> Result<(), RuntimeError> {
        for (id, entry) in &self.entries {
            if entry.scope != Scope::Singleton {
                continue;
            }
            for dep_id in &entry.deps {
                if let Some(dep) = self.entries.get(dep_id)
                    && dep.scope == Scope::RequestScope
                {
                    let from = self.type_names.get(id).copied().unwrap_or("unknown");
                    let to = self.type_names.get(dep_id).copied().unwrap_or("unknown");
                    return Err(RuntimeError::SingletonCaptureTrace(format!("{from} -> {to}")));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::any::TypeId;

    use super::*;

    struct Consumer;
    struct Dependency;

    #[test]
    fn isolated_boot_reports_exact_missing_and_duplicate_chains() {
        let mut graph = ModuleGraph::new();
        graph.add_module("checkout", vec!["payment"]);
        graph.add_module("payment", vec!["ledger"]);
        let mut ports = PortDeclarations::new();
        assert_eq!(
            graph.boot_isolated("checkout", &ports),
            Err(RuntimeError::MissingPortChain("checkout -> payment -> ledger".into())),
            "missing port chain must name every hop"
        );
        ports.provide("ledger", "ledger_b").provide("ledger", "ledger_a");
        assert_eq!(
            graph.boot_isolated("checkout", &ports),
            Err(RuntimeError::DuplicatePortChain(
                "checkout -> payment -> ledger: ledger_a, ledger_b".into()
            )),
            "duplicate port chain must name both providers"
        );
        let mut valid = PortDeclarations::new();
        valid.provide("ledger", "ledger_a");
        assert_eq!(
            graph.boot_isolated("checkout", &valid),
            Ok(vec!["payment", "checkout"]),
            "isolated closure boots dependency first"
        );
    }

    #[test]
    fn scope_capture_returns_exact_type_chain() {
        let mut di = ProviderCatalog::new();
        di.register::<Consumer, _>(
            Scope::Singleton,
            vec![TypeId::of::<Dependency>()],
            || Consumer,
        );
        di.register::<Dependency, _>(Scope::RequestScope, Vec::new(), || Dependency);
        let expected = format!(
            "{} -> {}",
            core::any::type_name::<Consumer>(),
            core::any::type_name::<Dependency>()
        );
        assert_eq!(
            di.validate_scopes_with_trace(),
            Err(RuntimeError::SingletonCaptureTrace(expected)),
            "singleton capture must name both types in order"
        );
        di.validate_scopes().expect_err("base validation still rejects capture");
    }

    #[test]
    fn cycle_trace_names_every_hop() {
        let mut graph = ModuleGraph::new();
        graph.add_module("A", vec!["B"]);
        graph.add_module("B", vec!["C"]);
        graph.add_module("C", vec!["A"]);
        assert_eq!(
            graph.boot_order_trace(),
            Err(RuntimeError::DiCycleTrace("A -> B -> C -> A".into())),
            "cycle trace must close on the repeated module"
        );
    }
}
