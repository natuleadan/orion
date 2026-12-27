//! Mounting one router under a prefix (see `super`): names are
//! merged with prefixed patterns and requests delegate with the
//! prefix stripped by segment count.

use std::sync::Arc;

use orion_contracts::{DomainError, OperationCall, OperationInvoker, OperationOutput};

use super::join_group_prefix;
use super::super::{RestRequest, RestRouterInvoker, split_operation};

impl RestRouterInvoker {
    /// Mounts `inner` under `prefix`: matching requests are delegated with
    /// the prefix stripped by segment count, for every standard method plus
    /// any custom method declared by `inner`. Named routes of `inner` are
    /// merged into this router's name table with prefixed patterns.
    #[must_use]
    #[expect(clippy::needless_pass_by_value, reason = "owned Arc<T> is the mounting builder style")]
    pub fn mount(mut self, prefix: &str, inner: Arc<RestRouterInvoker>) -> Self {
        let prefix = format!("/{}", prefix.trim_matches('/'));
        for (name, pattern) in inner.route_names().clone() {
            let joined = join_group_prefix(&prefix, &pattern);
            Arc::make_mut(&mut self.names).insert(name, joined);
        }
        let mut methods: Vec<String> = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "CONNECT", "OPTIONS", "TRACE", "QUERY"].iter().map(|m| String::from(*m)).collect();
        for (method, _pattern) in inner.routes() {
            if !methods.contains(method) {
                methods.push(method.clone());
            }
        }
        for method in methods {
            self.declared.push((method.clone(), prefix.clone()));
            self.declared_names.push(None);
            self.mount_prefixes.push((method.clone(), prefix.clone()));
            self.router.add_route(&method, &prefix, mount_handler(Arc::clone(&inner), prefix.clone()));
            let tail_pattern = format!("{prefix}/*rest");
            self.declared.push((method.clone(), tail_pattern.clone()));
            self.declared_names.push(None);
            self.router.add_route(&method, &tail_pattern, mount_handler(Arc::clone(&inner), prefix.clone()));
        }
        self.emit_registration(orion_runtime::LifecycleEvent::MountDeclared, &prefix);
        let shared_registry = matches!((&self.hooks, &inner.hooks), (Some(outer), Some(inner_hooks)) if std::sync::Arc::ptr_eq(outer, inner_hooks));
        if !shared_registry {
            inner.emit_registration(orion_runtime::LifecycleEvent::MountDeclared, &prefix);
        }
        self
    }

}

fn mount_handler(inner: Arc<RestRouterInvoker>, prefix: String) -> super::BoxRestHandler {
    Arc::new(move |request: RestRequest<'_>| {
        let inner = Arc::clone(&inner);
        let prefix = prefix.clone();
        Box::pin(async move { delegate_mount(request, &prefix, (*inner).clone()).await })
    })
}

async fn delegate_mount(
    request: RestRequest<'_>,
    prefix: &str,
    inner: RestRouterInvoker,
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
