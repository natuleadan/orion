//! `ModuleConfigured` runs in deterministic topological waves with bounded concurrency.

use std::sync::Mutex;

use orion_runtime::{ModuleGraph, ParallelExecutor};

#[test]
fn modules_boot_in_dependency_waves() {
    let mut graph = ModuleGraph::new();
    graph.add_module("core", vec![]);
    graph.add_module("auth", vec!["core"]);
    graph.add_module("worker", vec!["core"]);
    graph.add_module("api", vec!["auth", "worker"]);

    let observed = Mutex::new(Vec::new());
    let waves = graph
        .boot_parallel(&ParallelExecutor::new(2), |module| {
            observed.lock().expect("log").push(module);
            Ok(())
        }, |_module| {})
        .expect("boot");
    assert_eq!(waves, vec![vec!["core"], vec!["auth", "worker"], vec!["api"]]);
    let log = observed.lock().expect("log");
    assert_eq!(log.len(), 4);
    assert_eq!(log[0], "core");
    assert_eq!(log[3], "api");
    assert!(log[1..3].iter().all(|m| *m == "auth" || *m == "worker"));
    drop(log);
    assert_eq!(
        graph.begin_shutdown(),
        Some(vec!["api", "worker", "auth", "core"])
    );
}

#[test]
fn failed_module_rolls_back_started_modules_in_reverse() {
    let mut graph = ModuleGraph::new();
    graph.add_module("core", vec![]);
    graph.add_module("auth", vec!["core"]);
    graph.add_module("worker", vec!["core"]);
    graph.add_module("api", vec!["auth", "worker"]);
    let destroyed = Mutex::new(Vec::new());
    let result = graph.boot_parallel(
        &ParallelExecutor::new(2),
        |module| {
            if module == "worker" { Err(orion_runtime::RuntimeError::PluginFatal) } else { Ok(()) }
        },
        |module| destroyed.lock().expect("log").push(module),
    );
    assert_eq!(result, Err(orion_runtime::RuntimeError::PluginFatal));
    assert_eq!(*destroyed.lock().expect("log"), vec!["auth", "core"]);
    assert_eq!(graph.begin_shutdown(), Some(Vec::new()), "failed boot must not poison teardown");
}
