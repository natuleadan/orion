//! Hierarchical encapsulated route groups with scoped hooks, guards, `404` and error rendering.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use orion_contracts::ports::BoxFuture;
use orion_contracts::{CallContext, DomainError, ErrorKind, OperationCall, OperationInvoker, OperationOutput};

use crate::pipeline::ErrorRendererFn;
use crate::pipeline::RouteGuard;

/// Encapsulated `404 Not Found` handler for a [`ScopedGroup`] prefix.
pub type ScopedNotFoundFn = Arc<dyn Fn(&str, &str) -> OperationOutput + Send + Sync>;

/// Propagation scope of a hook or guard registered inside a [`ScopedGroup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum HookScope {
    /// Applies only to routes declared directly on the current group.
    Local,
    /// Applies to the current group and all descendant groups, never leaking to siblings or parent.
    #[default]
    Scoped,
    /// Promotes to the root group and applies across all groups in the compiled tree.
    Global,
}

/// Deduplication key `(name, seed)` preventing duplicate registration inside a scope lineage.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct ScopeDedupKey {
    /// Logical registration name.
    pub name: String,
    /// Optional disambiguating seed.
    pub seed: Option<String>,
}

/// Pre-dispatch hook invoked inside a [`ScopedGroup`]; returning `Ok(Some(out))` short-circuits.
pub type ScopedHookFn = Arc<
    dyn Fn(&CallContext, &OperationCall) -> Result<Option<OperationOutput>, DomainError>
        + Send
        + Sync,
>;

/// Route handler invoked inside a [`ScopedGroup`].
pub type ScopedRouteFn = Arc<
    dyn Fn(&CallContext, OperationCall) -> BoxFuture<'static, Result<OperationOutput, DomainError>>
        + Send
        + Sync,
>;

struct ScopedRouteDef {
    method: String,
    path: String,
    handler: ScopedRouteFn,
}

/// Hierarchical route group encapsulating hooks, guards, `404`, and `error_renderer`.
pub struct ScopedGroup {
    prefix: String,
    local_hooks: Vec<ScopedHookFn>,
    scoped_hooks: Vec<ScopedHookFn>,
    global_hooks: Vec<ScopedHookFn>,
    local_guards: Vec<Arc<dyn RouteGuard>>,
    scoped_guards: Vec<Arc<dyn RouteGuard>>,
    global_guards: Vec<Arc<dyn RouteGuard>>,
    not_found_handler: Option<ScopedNotFoundFn>,
    error_renderer: Option<ErrorRendererFn>,
    dedup_keys: BTreeSet<ScopeDedupKey>,
    routes: Vec<ScopedRouteDef>,
    children: Vec<Self>,
}

impl std::fmt::Debug for ScopedGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopedGroup")
            .field("prefix", &self.prefix)
            .field("routes", &self.routes.len())
            .field("children", &self.children.len())
            .finish_non_exhaustive()
    }
}

impl ScopedGroup {
    /// Creates a new [`ScopedGroup`] rooted at `prefix`.
    #[must_use]
    pub fn new(prefix: &str) -> Self {
        Self {
            prefix: normalize_prefix(prefix),
            local_hooks: Vec::new(),
            scoped_hooks: Vec::new(),
            global_hooks: Vec::new(),
            local_guards: Vec::new(),
            scoped_guards: Vec::new(),
            global_guards: Vec::new(),
            not_found_handler: None,
            error_renderer: None,
            dedup_keys: BTreeSet::new(),
            routes: Vec::new(),
            children: Vec::new(),
        }
    }

    /// Registers a pre-dispatch hook with the given [`HookScope`].
    #[must_use]
    pub fn with_hook(mut self, scope: HookScope, hook: ScopedHookFn) -> Self {
        match scope {
            HookScope::Local => self.local_hooks.push(hook),
            HookScope::Scoped => self.scoped_hooks.push(hook),
            HookScope::Global => self.global_hooks.push(hook),
        }
        self
    }

    /// Registers a [`RouteGuard`] with the given [`HookScope`].
    #[must_use]
    pub fn with_guard(mut self, scope: HookScope, guard: Arc<dyn RouteGuard>) -> Self {
        match scope {
            HookScope::Local => self.local_guards.push(guard),
            HookScope::Scoped => self.scoped_guards.push(guard),
            HookScope::Global => self.global_guards.push(guard),
        }
        self
    }

    /// Sets the encapsulated `404 Not Found` handler for this prefix and its descendants.
    #[must_use]
    pub fn with_not_found(mut self, handler: ScopedNotFoundFn) -> Self {
        self.not_found_handler = Some(handler);
        self
    }

    /// Sets the encapsulated error renderer for this prefix and its descendants.
    #[must_use]
    pub fn with_error_renderer(mut self, renderer: ErrorRendererFn) -> Self {
        self.error_renderer = Some(renderer);
        self
    }

    /// Registers a route `(method, path)` inside this group.
    #[must_use]
    pub fn route(mut self, method: &str, path: &str, handler: ScopedRouteFn) -> Self {
        self.routes.push(ScopedRouteDef {
            method: method.to_ascii_uppercase(),
            path: normalize_prefix(path),
            handler,
        });
        self
    }

    /// Runs `configure` once per `(name, seed)` within this group's lineage.
    ///
    /// Returns `true` when executed, `false` when already registered in this scope or an ancestor.
    pub fn register_once<F>(&mut self, name: &str, seed: Option<&str>, configure: F) -> bool
    where
        F: FnOnce(&mut Self),
    {
        let key = ScopeDedupKey {
            name: String::from(name),
            seed: seed.map(String::from),
        };
        if !self.dedup_keys.insert(key) {
            return false;
        }
        configure(self);
        true
    }

    /// Creates an isolated child group under `prefix` inheriting `Scoped` policies and dedup keys.
    #[must_use]
    pub fn child<F>(mut self, prefix: &str, configure: F) -> Self
    where
        F: FnOnce(Self) -> Self,
    {
        let child_prefix = join_paths(&self.prefix, prefix);
        let mut child = Self::new(&child_prefix);
        child.dedup_keys.clone_from(&self.dedup_keys);
        let configured = configure(child);
        self.children.push(configured);
        self
    }

    /// Freezes the hierarchy into a thread-safe [`ScopedGroupInvoker`] implementing [`OperationInvoker`].
    #[must_use]
    pub fn into_invoker(self) -> ScopedGroupInvoker {
        let mut global_hooks = Vec::new();
        let mut global_guards = Vec::new();
        collect_globals(&self, &mut global_hooks, &mut global_guards);
        let mut routes = BTreeMap::new();
        let mut not_found_table: Vec<(String, usize, ScopedNotFoundFn)> = Vec::new();
        compile_group(
            &self,
            0,
            &global_hooks,
            &global_guards,
            &[],
            &[],
            &[],
            &mut routes,
            &mut not_found_table,
        );
        not_found_table.sort_by_key(|a| (std::cmp::Reverse(a.0.len()), std::cmp::Reverse(a.1)));
        let not_found_table = not_found_table.into_iter().map(|(p, _d, h)| (p, h)).collect();
        ScopedGroupInvoker { routes, not_found_table }
    }
}

struct CompiledRoute {
    hooks: Vec<ScopedHookFn>,
    guards: Vec<Arc<dyn RouteGuard>>,
    renderers: Vec<ErrorRendererFn>,
    handler: ScopedRouteFn,
}

/// Frozen [`OperationInvoker`] compiled from a [`ScopedGroup`] hierarchy.
pub struct ScopedGroupInvoker {
    routes: BTreeMap<(String, String), CompiledRoute>,
    not_found_table: Vec<(String, ScopedNotFoundFn)>,
}

impl std::fmt::Debug for ScopedGroupInvoker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopedGroupInvoker")
            .field("route_count", &self.routes.len())
            .field("not_found_scopes", &self.not_found_table.len())
            .finish()
    }
}

impl OperationInvoker for ScopedGroupInvoker {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let (method, raw_path) = split_op(&call.operation);
            let path = normalize_prefix(raw_path.split('?').next().unwrap_or(raw_path));
            let key = (method.to_ascii_uppercase(), path.clone());
            let Some(route) = self.routes.get(&key) else {
                for (prefix, handler) in &self.not_found_table {
                    if prefix_matches(prefix, &path) {
                        return Ok(handler(method, &path));
                    }
                }
                return Err(DomainError::new(ErrorKind::NotFound, "ROUTE_NOT_FOUND", "route not found"));
            };
            let result = execute_compiled(route, ctx, call).await;
            match result {
                Ok(out) => Ok(out),
                Err(err) => match crate::pipeline::error_chain::render_error_cascade(&route.renderers, ctx, &err, None) {
                    Ok(Some(rendered)) => Ok(rendered),
                    Ok(None) => Err(err),
                    Err(cap_err) => Err(cap_err),
                },
            }
        })
    }
}

async fn execute_compiled(
    route: &CompiledRoute,
    ctx: &CallContext,
    call: OperationCall,
) -> Result<OperationOutput, DomainError> {
    for guard in &route.guards {
        guard.authorize(None, &call.operation)?;
    }
    for hook in &route.hooks {
        if let Some(early) = hook(ctx, &call)? {
            return Ok(early);
        }
    }
    (route.handler)(ctx, call).await
}

fn collect_globals(
    group: &ScopedGroup,
    hooks: &mut Vec<ScopedHookFn>,
    guards: &mut Vec<Arc<dyn RouteGuard>>,
) {
    hooks.extend(group.global_hooks.iter().cloned());
    guards.extend(group.global_guards.iter().cloned());
    for child in &group.children {
        collect_globals(child, hooks, guards);
    }
}

#[expect(clippy::too_many_arguments, reason = "recursive compilation carries inherited chains and output tables")]
fn compile_group(
    group: &ScopedGroup,
    depth: usize,
    global_hooks: &[ScopedHookFn],
    global_guards: &[Arc<dyn RouteGuard>],
    inherited_hooks: &[ScopedHookFn],
    inherited_guards: &[Arc<dyn RouteGuard>],
    inherited_renderers: &[ErrorRendererFn],
    routes: &mut BTreeMap<(String, String), CompiledRoute>,
    not_found_table: &mut Vec<(String, usize, ScopedNotFoundFn)>,
) {
    let mut scoped_hooks = inherited_hooks.to_vec();
    scoped_hooks.extend(group.scoped_hooks.iter().cloned());
    let mut scoped_guards = inherited_guards.to_vec();
    scoped_guards.extend(group.scoped_guards.iter().cloned());
    let mut renderers = inherited_renderers.to_vec();
    if let Some(renderer) = &group.error_renderer {
        renderers.push(Arc::clone(renderer));
    }
    if let Some(nf) = &group.not_found_handler {
        not_found_table.push((group.prefix.clone(), depth, Arc::clone(nf)));
    }
    for def in &group.routes {
        let mut route_hooks = global_hooks.to_vec();
        route_hooks.extend(scoped_hooks.iter().cloned());
        route_hooks.extend(group.local_hooks.iter().cloned());
        let mut route_guards = global_guards.to_vec();
        route_guards.extend(scoped_guards.iter().cloned());
        route_guards.extend(group.local_guards.iter().cloned());
        let full_path = join_paths(&group.prefix, &def.path);
        routes.insert(
            (def.method.clone(), full_path),
            CompiledRoute {
                hooks: route_hooks,
                guards: route_guards,
                renderers: renderers.clone(),
                handler: Arc::clone(&def.handler),
            },
        );
    }
    for child in &group.children {
        compile_group(
            child,
            depth.saturating_add(1),
            global_hooks,
            global_guards,
            &scoped_hooks,
            &scoped_guards,
            &renderers,
            routes,
            not_found_table,
        );
    }
}

fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() { String::from("/") } else { format!("/{trimmed}") }
}

fn join_paths(prefix: &str, suffix: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    parts.extend(prefix.split('/').filter(|s| !s.is_empty()));
    parts.extend(suffix.split('/').filter(|s| !s.is_empty()));
    if parts.is_empty() { String::from("/") } else { format!("/{}", parts.join("/")) }
}

fn prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
}

fn split_op(op: &str) -> (&str, &str) {
    op.split_once(' ').unwrap_or(("GET", op))
}

#[cfg(test)]
mod tests {
    use super::*;
    use orion_contracts::{CancellationToken, CorrelationId, ProjectionRole, ReadConsistency, TenantScope, Uuid};

    fn test_ctx() -> CallContext {
        CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([1; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Public,
        )
    }

    #[test]
    fn scoped_policies_inherit_downward_without_sibling_leakage_and_dedup_works() {
        let mut root = ScopedGroup::new("/api")
            .with_not_found(Arc::new(|_m, _p| OperationOutput {
                status: 404,
                payload: b"root-404".to_vec(),
                metadata: BTreeMap::new(),
            }));
        assert!(root.register_once("plugin-a", Some("s1"), |_| {}));
        assert!(!root.register_once("plugin-a", Some("s1"), |_| {}));
        assert!(root.register_once("plugin-a", Some("s2"), |_| {}));

        let invoker = root
            .child("/v1", |mut g| {
                assert!(!g.register_once("plugin-a", Some("s1"), |_| {}));
                g.with_hook(
                    HookScope::Scoped,
                    Arc::new(|_ctx, _call| {
                        Ok(Some(OperationOutput {
                            status: 200,
                            payload: b"v1-hook".to_vec(),
                            metadata: BTreeMap::new(),
                        }))
                    }),
                )
                .with_not_found(Arc::new(|_m, _p| OperationOutput {
                    status: 404,
                    payload: b"v1-404".to_vec(),
                    metadata: BTreeMap::new(),
                }))
                .route(
                    "GET",
                    "/ping",
                    Arc::new(|_ctx, _call| {
                        Box::pin(async {
                            Ok(OperationOutput { status: 200, payload: b"ok".to_vec(), metadata: BTreeMap::new() })
                        })
                    }),
                )
            })
            .child("/v2", |g| {
                g.route(
                    "GET",
                    "/ping",
                    Arc::new(|_ctx, _call| {
                        Box::pin(async {
                            Ok(OperationOutput { status: 200, payload: b"v2-ok".to_vec(), metadata: BTreeMap::new() })
                        })
                    }),
                )
            })
            .into_invoker();

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let ctx = test_ctx();
            let v1 = invoker
                .invoke(&ctx, OperationCall { operation: String::from("GET /api/v1/ping"), payload: Vec::new(), metadata: BTreeMap::new() })
                .await
                .expect("v1 ok");
            assert_eq!(v1.payload, b"v1-hook");
            let v2 = invoker
                .invoke(&ctx, OperationCall { operation: String::from("GET /api/v2/ping"), payload: Vec::new(), metadata: BTreeMap::new() })
                .await
                .expect("v2 ok");
            assert_eq!(v2.payload, b"v2-ok", "v1 scoped hook must not leak to sibling v2");
            let nf_v1 = invoker
                .invoke(&ctx, OperationCall { operation: String::from("GET /api/v1/missing"), payload: Vec::new(), metadata: BTreeMap::new() })
                .await
                .expect("v1 404");
            assert_eq!(nf_v1.payload, b"v1-404");
            let nf_v2 = invoker
                .invoke(&ctx, OperationCall { operation: String::from("GET /api/v2/missing"), payload: Vec::new(), metadata: BTreeMap::new() })
                .await
                .expect("v2 404");
            assert_eq!(nf_v2.payload, b"root-404", "v1 404 must not leak to v2");
        });
    }
}
