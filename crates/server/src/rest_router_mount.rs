//! Mounting one router under a prefix (see `super`): names are
//! merged with prefixed patterns and requests delegate with the
//! prefix stripped by segment count.

use std::sync::Arc;

use orion_contracts::{DomainError, ErrorKind, OperationCall, OperationInvoker, OperationOutput};

use super::join_group_prefix;
use super::super::{RestRequest, RestRouterInvoker, split_operation};

/// Opt-in exclusions when mounting a sub-router under a global prefix.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MountOptions {
    excluded: Vec<(String, String)>,
}

impl MountOptions {
    /// Creates empty mount options (all routes receive the mount prefix).
    #[must_use]
    pub const fn new() -> Self {
        Self { excluded: Vec::new() }
    }

    /// Excludes `(method, path)` from receiving the global mount prefix.
    #[must_use]
    pub fn exclude(mut self, method: &str, path: &str) -> Self {
        self.excluded.push((method.to_ascii_uppercase(), normalize_mount_path(path)));
        self
    }

    /// Returns `true` when `(method, path)` is excluded from prefixing.
    #[must_use]
    pub fn is_excluded(&self, method: &str, path: &str) -> bool {
        let normalized = normalize_mount_path(path);
        self.excluded
            .iter()
            .any(|(m, p)| m.eq_ignore_ascii_case(method) && p == &normalized)
    }
}

fn normalize_mount_path(raw: &str) -> String {
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        String::from("/")
    } else {
        format!("/{trimmed}")
    }
}

fn mount_tail_pattern(prefix: &str) -> String {
    if prefix == "/" {
        String::from("/*rest")
    } else {
        format!("{prefix}/*rest")
    }
}

impl RestRouterInvoker {
    /// Mounts `inner` under `prefix`: matching requests are delegated with
    /// the prefix stripped by segment count, for every standard method plus
    /// any custom method declared by `inner`. Named routes of `inner` are
    /// merged into this router's name table with prefixed patterns.
    #[must_use]
    pub fn mount(self, prefix: &str, inner: Arc<RestRouterInvoker>) -> Self {
        self.mount_with_options(prefix, inner, MountOptions::new())
    }

    /// Mounts `inner` under `prefix` while honoring [`MountOptions`] exclusions.
    #[must_use]
    #[expect(clippy::needless_pass_by_value, reason = "owned Arc<T> is the mounting builder style")]
    pub fn mount_with_options(
        mut self,
        prefix: &str,
        inner: Arc<RestRouterInvoker>,
        options: MountOptions,
    ) -> Self {
        let prefix = normalize_mount_path(prefix);
        let options = Arc::new(options);
        for (name, pattern) in inner.route_names().clone() {
            let norm = normalize_mount_path(&pattern);
            let is_excl = options.excluded.iter().any(|(_, p)| p == &norm);
            let joined = if is_excl { norm } else { join_group_prefix(&prefix, &pattern) };
            Arc::make_mut(&mut self.names).insert(name, joined);
        }
        for (method, path) in &options.excluded {
            self.declared.push((method.clone(), path.clone()));
            self.declared_names.push(None);
            self.router.add_route(method, path, mount_handler(Arc::clone(&inner), String::from("/"), None));
        }
        let mut methods: Vec<String> = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "CONNECT", "OPTIONS", "TRACE", "QUERY"].iter().map(|m| String::from(*m)).collect();
        for (method, _pattern) in inner.routes() {
            if !methods.contains(method) {
                methods.push(method.clone());
            }
        }
        let tail_pattern = mount_tail_pattern(&prefix);
        let filter = (!options.excluded.is_empty()).then(|| Arc::clone(&options));
        for method in methods {
            self.declared.push((method.clone(), prefix.clone()));
            self.declared_names.push(None);
            self.mount_prefixes.push((method.clone(), prefix.clone()));
            self.router.add_route(&method, &prefix, mount_handler(Arc::clone(&inner), prefix.clone(), filter.clone()));
            self.declared.push((method.clone(), tail_pattern.clone()));
            self.declared_names.push(None);
            self.router.add_route(&method, &tail_pattern, mount_handler(Arc::clone(&inner), prefix.clone(), filter.clone()));
        }
        self.emit_registration(orion_runtime::LifecycleEvent::MountDeclared, &prefix);
        let shared_registry = matches!((&self.hooks, &inner.hooks), (Some(outer), Some(inner_hooks)) if std::sync::Arc::ptr_eq(outer, inner_hooks));
        if !shared_registry {
            inner.emit_registration(orion_runtime::LifecycleEvent::MountDeclared, &prefix);
        }
        self
    }

}

fn mount_handler(
    inner: Arc<RestRouterInvoker>,
    prefix: String,
    excluded: Option<Arc<MountOptions>>,
) -> super::BoxRestHandler {
    Arc::new(move |request: RestRequest<'_>| {
        let inner = Arc::clone(&inner);
        let prefix = prefix.clone();
        let excluded = excluded.clone();
        Box::pin(async move { delegate_mount(request, &prefix, (*inner).clone(), excluded.as_deref()).await })
    })
}

async fn delegate_mount(
    request: RestRequest<'_>,
    prefix: &str,
    inner: RestRouterInvoker,
    excluded: Option<&MountOptions>,
) -> Result<OperationOutput, DomainError> {
    let (method, path, query) = split_operation(&request.call.operation);
    let skip = prefix.trim_matches('/').split('/').filter(|seg| !seg.is_empty()).count();
    let segments: Vec<&str> = path.trim_matches('/').split('/').filter(|seg| !seg.is_empty()).collect();
    let rest = segments.get(skip..).unwrap_or(&[]);
    let remainder = if rest.is_empty() {
        String::from("/")
    } else {
        format!("/{}", rest.join("/"))
    };
    if prefix != "/" && excluded.is_some_and(|opts| opts.is_excluded(method, &remainder)) {
        return Err(DomainError::new(ErrorKind::NotFound, "ROUTE_NOT_FOUND", "route not found"));
    }
    let target = if query.is_empty() {
        remainder
    } else {
        format!("{remainder}?{query}")
    };
    let call = OperationCall {
        operation: format!("{method} {target}"),
        payload: request.body.to_vec(),
        metadata: request.call.metadata.clone(),
    };
    inner.invoke(request.ctx, call).await
}

#[cfg(test)]
mod tests {
    use super::{MountOptions, mount_tail_pattern};

    #[test]
    fn mount_options_excludes_method_and_path_without_double_slashes() {
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use orion_contracts::{CallContext, CancellationToken, CorrelationId, OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid};
        let opts = MountOptions::new().exclude("get", "/health/");
        assert!(opts.is_excluded("GET", "/health"));
        assert!(!opts.is_excluded("POST", "/health"));
        assert_eq!(mount_tail_pattern("/"), "/*rest");
        assert_eq!(mount_tail_pattern("/api"), "/api/*rest");

        let inner = Arc::new(
            super::RestRouterInvoker::new()
                .get("/health", |_req| Box::pin(async { Ok(OperationOutput { status: 200, payload: b"ok".to_vec(), metadata: BTreeMap::new() }) }))
                .get("/items", |_req| Box::pin(async { Ok(OperationOutput { status: 200, payload: b"items".to_vec(), metadata: BTreeMap::new() }) })),
        );
        let outer = super::RestRouterInvoker::new().mount_with_options("/api", inner, opts);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let ctx = CallContext::new(TenantScope::Global, CorrelationId::new(Uuid::from_bytes([3; 16])), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Public);
            let ok_root = outer.invoke(&ctx, OperationCall { operation: String::from("GET /health"), payload: Vec::new(), metadata: BTreeMap::new() }).await.expect("unprefixed /health works");
            assert_eq!(ok_root.payload, b"ok");
            let blocked_prefixed = outer.invoke(&ctx, OperationCall { operation: String::from("GET /api/health"), payload: Vec::new(), metadata: BTreeMap::new() }).await;
            assert!(blocked_prefixed.is_err(), "excluded route must not be reachable under /api/health");
            let ok_prefixed = outer.invoke(&ctx, OperationCall { operation: String::from("GET /api/items"), payload: Vec::new(), metadata: BTreeMap::new() }).await.expect("non-excluded /api/items works");
            assert_eq!(ok_prefixed.payload, b"items");
        });
    }
}
