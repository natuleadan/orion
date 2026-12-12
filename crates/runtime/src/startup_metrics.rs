//! Wall-clock measurement for module graph compilation, eager DI boot and resolution.

use std::time::Instant;

use crate::error::RuntimeError;
use crate::lifecycle::{ModuleGraph, ProviderCatalog};

/// Measured startup latencies across graph compilation, eager boot and resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupCostReport {
    /// Microseconds elapsed computing [`ModuleGraph::boot_order`].
    pub graph_compile_us: u64,
    /// Microseconds elapsed running [`ProviderCatalog::build_eager`].
    pub eager_init_us: u64,
    /// Microseconds elapsed across `sample_iterations` resolution probes.
    pub resolve_sample_us: u64,
    /// Number of resolution probe iterations executed.
    pub sample_iterations: u32,
    /// Number of eager singletons constructed during [`ProviderCatalog::build_eager`].
    pub eager_constructed: usize,
    /// Number of modules in the compiled startup order.
    pub module_count: usize,
}

fn elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// Compiles `graph`, runs eager initialization on `container` and measures
/// `sample_iterations` invocations of `resolve_probe`.
///
/// A `sample_iterations` of `0` is clamped to `1` and reflected in
/// [`StartupCostReport::sample_iterations`].
///
/// # Errors
///
/// Propagates [`RuntimeError`] from topological compilation, scope/cycle
/// validation or the resolution probe.
pub fn measure_startup_costs<F>(
    graph: &mut ModuleGraph,
    container: &mut ProviderCatalog,
    sample_iterations: u32,
    mut resolve_probe: F,
) -> Result<StartupCostReport, RuntimeError>
where
    F: FnMut(&mut ProviderCatalog) -> Result<(), RuntimeError>,
{
    let t_graph = Instant::now();
    let order = graph.boot_order()?;
    let graph_compile_us = elapsed_us(t_graph);
    let module_count = order.len();

    let t_eager = Instant::now();
    let eager_constructed = container.build_eager()?;
    let eager_init_us = elapsed_us(t_eager);

    let iterations = sample_iterations.max(1);
    let t_resolve = Instant::now();
    for _ in 0..iterations {
        resolve_probe(container)?;
    }
    let resolve_sample_us = elapsed_us(t_resolve);

    Ok(StartupCostReport {
        graph_compile_us,
        eager_init_us,
        resolve_sample_us,
        sample_iterations: iterations,
        eager_constructed,
        module_count,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use crate::error::RuntimeError;
    use crate::lifecycle::{ModuleGraph, Scope, ProviderCatalog};

    use super::measure_startup_costs;

    #[test]
    fn measures_graph_eager_boot_and_resolution_samples() {
        let mut graph = ModuleGraph::new();
        graph.add_module("core", vec![]);
        graph.add_module("http", vec!["core"]);

        let eager_hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&eager_hits);
        let mut container = ProviderCatalog::new();
        container
            .register_eager(vec![], move || {
                counter.fetch_add(1, Ordering::Relaxed);
                42_u64
            })
            .expect("register eager");

        let report = measure_startup_costs(&mut graph, &mut container, 25, |di| {
            let val = di.try_resolve::<u64>().ok_or(RuntimeError::ProviderNotFound)?;
            assert_eq!(*val, 42);
            Ok(())
        })
        .expect("startup report");

        assert_eq!(report.module_count, 2);
        assert_eq!(report.eager_constructed, 1);
        assert_eq!(report.sample_iterations, 25);
        assert_eq!(eager_hits.load(Ordering::Relaxed), 1);

        let min_report = measure_startup_costs(&mut graph, &mut container, 0, |di| {
            let _ = di.try_resolve::<u64>().ok_or(RuntimeError::ProviderNotFound)?;
            Ok(())
        })
        .expect("zero sample count clamps to 1");
        assert_eq!(min_report.sample_iterations, 1);
    }

    #[test]
    fn propagates_cycle_and_scope_errors_before_probing() {
        let mut graph = ModuleGraph::new();
        graph.add_module("a", vec!["b"]);
        graph.add_module("b", vec!["a"]);
        let mut container = ProviderCatalog::new();
        assert_eq!(
            measure_startup_costs(&mut graph, &mut container, 5, |_| Ok(())),
            Err(RuntimeError::DiCycleDetected)
        );

        let mut clean_graph = ModuleGraph::new();
        let mut scoped_bad = ProviderCatalog::new();
        scoped_bad.register::<u8, _>(Scope::RequestScope, vec![], || 1);
        scoped_bad.register::<u16, _>(Scope::Singleton, vec![std::any::TypeId::of::<u8>()], || 2);
        assert_eq!(
            measure_startup_costs(&mut clean_graph, &mut scoped_bad, 5, |_| Ok(())),
            Err(RuntimeError::SingletonRequestCapture)
        );
    }
}
