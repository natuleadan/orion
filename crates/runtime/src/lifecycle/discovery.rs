//! Runtime discovery queries over the registered module graph.

use super::ModuleGraph;

impl ModuleGraph {
 /// Lists every registered module name (eager and lazy), sorted.
 ///
 /// This is the runtime discovery surface: it answers exactly the
 /// graph that was registered — nothing is reflected or synthesized.
 /// A name registered in both pools is listed once.
 #[must_use]
 pub fn modules(&self) -> Vec<&'static str> {
     let mut names: Vec<&'static str> =
         self.nodes.keys().copied().chain(self.lazy_nodes.keys().copied()).collect();
     names.sort_unstable();
     names.dedup();
     names
 }

 /// Returns the declared dependencies of a registered module.
 ///
 /// Eager registrations take precedence over lazy ones for the same
 /// name. Returns `None` for names never registered with this graph:
 /// discovery cannot invent modules that were not registered.
 #[must_use]
 pub fn module_deps(&self, name: &str) -> Option<&[&'static str]> {
     self.nodes
         .get(name)
         .or_else(|| self.lazy_nodes.get(name))
         .map(Vec::as_slice)
 }

}
