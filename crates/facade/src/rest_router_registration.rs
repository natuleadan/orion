//! Extended registration surface for [`super::RestRouterInvoker`]:
//! additional verb helpers, named routes, nested groups, constraint and
//! case-sensitivity pass-throughs, and mounting.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{BoxFuture, DomainError, OperationCall, OperationInvoker, OperationOutput};

use super::{BoxRestHandler, RestRequest, RestRouterInvoker, split_operation};

macro_rules! verb_routers {
    () => {
        /// Registers a `HEAD` handler for `pattern`.
        #[must_use]
        pub fn head<F>(self, pattern: &str, handler: F) -> Self
        where
            F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static,
        {
            self.route("HEAD", pattern, handler)
        }

        /// Registers a `CONNECT` handler for `pattern`.
        #[must_use]
        pub fn connect<F>(self, pattern: &str, handler: F) -> Self
        where
            F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static,
        {
            self.route("CONNECT", pattern, handler)
        }

        /// Registers an `OPTIONS` handler for `pattern`.
        #[must_use]
        pub fn options<F>(self, pattern: &str, handler: F) -> Self
        where
            F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static,
        {
            self.route("OPTIONS", pattern, handler)
        }

        /// Registers a `TRACE` handler for `pattern`.
        #[must_use]
        pub fn trace<F>(self, pattern: &str, handler: F) -> Self
        where
            F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static,
        {
            self.route("TRACE", pattern, handler)
        }

        /// Registers a `QUERY` handler for `pattern`.
        #[must_use]
        pub fn query<F>(self, pattern: &str, handler: F) -> Self
        where
            F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static,
        {
            self.route("QUERY", pattern, handler)
        }
    };
}


impl RestRouterInvoker {
    /// Registers a handler under a stable `name` for URL generation.
    ///
    /// # Panics
    ///
    /// Panics on a duplicate route name or pattern (see `Router::add_route_named`).
    #[must_use]
    pub fn route_named<F>(mut self, method: &str, name: &str, pattern: &str, handler: F) -> Self
    where
        F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>>
            + Send
            + Sync
            + 'static,
    {
        let upper = method.to_ascii_uppercase();
        self.declared.push((upper.clone(), String::from(pattern)));
        assert!(!self.names.contains_key(name), "duplicate route name: {name}");
        Arc::make_mut(&mut self.names).insert(String::from(name), String::from(pattern));
        self.router.add_route_named(&upper, pattern, name, Arc::new(handler));
        self.emit_route_registered(&upper, pattern);
        self
    }

    /// Builds the URL of a named route declared on this router.
    #[must_use]
    pub fn url_for_route(&self, name: &str, params: &[(&str, &str)]) -> Option<String> {
        let owned: BTreeMap<String, String> = params.iter().map(|(k, v)| (String::from(*k), String::from(*v))).collect();
        self.router.url_for(name, &owned)
    }

    /// Registers `handler` for an explicit `method` token (alias of [`Self::route`]).
    #[must_use]
    pub fn add<F>(self, method: &str, pattern: &str, handler: F) -> Self
    where
        F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>>
            + Send
            + Sync
            + 'static,
    {
        self.route(method, pattern, handler)
    }

    /// Registers `handler` for every standard method.
    #[must_use]
    pub fn all<F>(mut self, pattern: &str, handler: F) -> Self
    where
        F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>>
            + Send
            + Sync
            + 'static,
    {
        let shared: BoxRestHandler = Arc::new(handler);
        for method in ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "CONNECT", "OPTIONS", "TRACE", "QUERY"] {
            self.declared.push((String::from(method), String::from(pattern)));
            self.router.add_route(method, pattern, Arc::clone(&shared));
            self.emit_route_registered(method, pattern);
        }
        self
    }

    verb_routers!();


    /// Registers a named custom binder usable through ` binder().from_named(name)`.
    #[must_use]
    pub fn register_named_source(mut self, name: &str, source: crate::binder::NamedSourceFn) -> Self {
        Arc::make_mut(&mut self.binders).insert(String::from(name), source);
        self
    }

    /// Installs the validator applied to bound value maps (opt-in).
    #[must_use]
    pub fn with_value_map_validator(mut self, validator: crate::binder::ValueMapValidatorFn) -> Self {
        self.bind_validator = Some(validator);
        self
    }

    /// Attaches the application state bag exposed to handlers via
    /// [`RestRequest::app_state`].
    #[must_use]
    pub fn with_app_state(mut self, state: Arc<crate::state::AppState>) -> Self {
        self.app_state = Some(state);
        self
    }

    /// Installs the lifecycle hook registry notified on route, group,
    /// and mount registration.
    #[must_use]
    pub fn with_hooks(mut self, hooks: Arc<orion_runtime::HookRegistry>) -> Self {
        self.hooks = Some(hooks);
        for (method, pattern) in self.declared.clone() { self.emit_route_registered(&method, &pattern); }
        self
    }

    pub(super) fn emit_route_registered(&self, method: &str, pattern: &str) {
        if let Some(hooks) = &self.hooks {
            let event = orion_runtime::HookEvent::new(orion_runtime::LifecycleHook::RouteDeclared).with_route_template(pattern).with_module(method);
            let _caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hooks.emit_event(&event)));
        }
    }

    pub(super) fn emit_registration(&self, hook: orion_runtime::LifecycleHook, detail: &str) {
        if let Some(hooks) = &self.hooks {
            let event = orion_runtime::HookEvent::new(hook).with_group_path(detail);
            let _caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hooks.emit_event(&event)));
        }
    }

    /// Registers a named constraint predicate usable as `:param<name>`.
    #[must_use]
    pub fn register_constraint<F>(mut self, name: &str, predicate: F) -> Self
    where F: Fn(&str) -> bool + Send + Sync + 'static {
        self.router.register_constraint(name, predicate); self
    }

    /// Switches literal matching to ASCII case-insensitive (before registering routes).
    #[must_use]
    pub fn with_case_insensitive(mut self) -> Self { self.router.enable_case_insensitive(); self }

    /// Opens a nested group registrar rooted at `prefix`.
    #[must_use]
    pub fn group(&mut self, prefix: &str) -> RestGroup<'_> {
        self.emit_registration(orion_runtime::LifecycleHook::GroupDeclared, &join_group_prefix("", prefix));
        RestGroup { invoker: self, prefix: join_group_prefix("", prefix) }
    }

    /// Mounts `inner` under `prefix`: matching requests are delegated with
    /// the prefix stripped by segment count, for every standard method plus
    /// any custom method declared by `inner`. Named routes of `inner` are
    /// merged into this router's name table with prefixed patterns.
    #[must_use]
    #[expect(clippy::needless_pass_by_value, reason = "owned Arc<T> is the mounting builder style")]
    pub fn mount(mut self, prefix: &str, inner: Arc<RestRouterInvoker>) -> Self {
        let prefix = format!("/{}", prefix.trim_matches('/'));
        {
            let names = inner.route_names().clone();
            for (name, pattern) in &names {
                let joined = join_group_prefix(&prefix, pattern);
                Arc::make_mut(&mut self.names).insert(name.clone(), joined);
            }
        }
        let mut methods: Vec<String> = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "CONNECT", "OPTIONS", "TRACE", "QUERY"]
            .iter()
            .map(|m| String::from(*m))
            .collect();
        for (method, _pattern) in inner.routes() {
            if !methods.contains(method) {
                methods.push(method.clone());
            }
        }
        for method in methods {
            self.declared.push((method.clone(), prefix.clone()));
            self.router.add_route(&method, &prefix, mount_handler(Arc::clone(&inner), prefix.clone()));
            let tail_pattern = format!("{prefix}/*rest");
            self.declared.push((method.clone(), tail_pattern.clone()));
            self.router.add_route(&method, &tail_pattern, mount_handler(Arc::clone(&inner), prefix.clone()));
        }
        self.emit_registration(orion_runtime::LifecycleHook::MountDeclared, &prefix);
        self
    }

    /// Returns the named-route table (name -> pattern) declared on this router.
    #[must_use]
    pub fn route_names(&self) -> &BTreeMap<String, String> {
        &self.names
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

fn join_group_prefix(prefix: &str, pattern: &str) -> String {
    let left = prefix.trim_matches('/');
    let right = pattern.trim_start_matches('/');
    match (left.is_empty(), right.is_empty()) {
        (true, _) => String::from(pattern),
        (_, true) => format!("/{left}"),
        (false, false) => format!("/{left}/{right}"),
    }
}

/// Nested group registrar over a borrowed [`RestRouterInvoker`].
pub struct RestGroup<'a> {
    invoker: &'a mut RestRouterInvoker,
    prefix: String,
}

impl<'a> RestGroup<'a> {
    /// Registers `handler` for `(method, pattern)` under this group's prefix.
    pub fn route<F>(&mut self, method: &str, pattern: &str, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        let joined = join_group_prefix(&self.prefix, pattern);
        let owned = std::mem::take(self.invoker);
        *self.invoker = owned.route(method, &joined, handler);
        self
    }

    /// Registers a named route under this group's prefix.
    pub fn route_named<F>(&mut self, method: &str, name: &str, pattern: &str, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        let joined = join_group_prefix(&self.prefix, pattern);
        let owned = std::mem::take(self.invoker);
        *self.invoker = owned.route_named(method, name, &joined, handler);
        self
    }

    /// Registers a `GET` handler under this group's prefix.
    pub fn get<F>(&mut self, pattern: &str, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("GET", pattern, handler)
    }

    /// Registers a `POST` handler under this group's prefix.
    pub fn post<F>(&mut self, pattern: &str, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("POST", pattern, handler)
    }

    /// Registers `handler` with an explicit route policy under this group's prefix.
    pub fn route_with_policy<F>(&mut self, method: &str, pattern: &str, policy: &crate::route_policies::RoutePolicy, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        let joined = join_group_prefix(&self.prefix, pattern);
        let owned = std::mem::take(self.invoker);
        *self.invoker = owned.route_with_policy(method, &joined, policy, handler);
        self
    }

    /// Registers a `PUT` handler under this group's prefix.
    pub fn put<F>(&mut self, pattern: &str, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("PUT", pattern, handler)
    }

    /// Registers a `PATCH` handler under this group's prefix.
    pub fn patch<F>(&mut self, pattern: &str, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("PATCH", pattern, handler)
    }

    /// Registers a `DELETE` handler under this group's prefix.
    pub fn delete<F>(&mut self, pattern: &str, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("DELETE", pattern, handler)
    }

    /// Registers a `HEAD` handler under this group's prefix.
    pub fn head<F>(&mut self, pattern: &str, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("HEAD", pattern, handler)
    }

    /// Opens a nested registrar under an additional `prefix`.
    #[must_use]
    pub fn group(&mut self, prefix: &str) -> RestGroup<'_> {
        let joined = join_group_prefix(&self.prefix, prefix);
        self.invoker.emit_registration(orion_runtime::LifecycleHook::GroupDeclared, &joined);
        RestGroup { invoker: &mut *self.invoker, prefix: joined }
    }

    /// Returns the underlying router invoker.
    #[must_use]
    pub fn finish(self) -> &'a mut RestRouterInvoker {
        self.invoker
    }
}

impl core::fmt::Debug for RestGroup<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("RestGroup").field("prefix", &self.prefix).finish_non_exhaustive()
    }
}


impl RestRequest<'_> {
    /// Builds the URL of a named route declared on this router, substituting
    /// `params` into its pattern. Returns `None` for unknown names or when a
    /// required value is missing.
    #[must_use]
    pub fn url_for_route(&self, name: &str, params: &[(&str, &str)]) -> Option<String> {
        let pattern = self.route_names.get(name)?;
        let owned: BTreeMap<String, String> = params.iter().map(|(k, v)| (String::from(*k), String::from(*v))).collect();
        orion_transport_rest::router::build_route_url(pattern, &owned)
    }

    /// Returns the application state bag attached by the router or carried
    /// by the call context, when configured.
    #[must_use]
    pub fn app_state(&self) -> Option<Arc<crate::state::AppState>> {
        self.ctx
            .extension_state::<crate::state::DispatchExtensions>()
            .and_then(|extensions| extensions.app_state.clone())
            .or_else(|| self.app_state.clone())
    }

    /// Returns the namespaced backing state store carried by the call
    /// context, when configured.
    #[must_use]
    pub fn namespaced_state(&self) -> Option<crate::state::NamespacedStateStore> {
        self.ctx
            .extension_state::<crate::state::DispatchExtensions>()
            .and_then(|extensions| extensions.namespaced_state.clone())
    }

}

impl RestRequest<'_> {
    /// Returns a per-request local by key (set by interceptors or pre-seeded
    /// on the call context).
    #[must_use]
    pub fn local(&self, key: &str) -> Option<&str> {
        self.ctx.local(key)
    }

    /// Returns the per-request locals snapshot.
    #[must_use]
    pub fn locals(&self) -> &BTreeMap<String, String> {
        self.ctx.locals()
    }

    /// Returns the dispatch deadline (wall-clock epoch milliseconds), when set.
    #[must_use]
    pub const fn deadline_at_ms(&self) -> Option<u64> {
        self.ctx.deadline_at_ms()
    }

    /// Reads a flash value queued by [`crate::respond::Reply::flash`]
    /// (cookie-backed; the value stays readable until the cookie expires).
    #[must_use]
    pub fn flash_value(&self, key: &str) -> Option<String> {
        self.cookie(&format!("flash_{}", crate::respond::sanitize_flash_key(key)))
            .map(crate::respond::decode_cookie_component)
    }

    /// Reads one old-input value queued by [`crate::respond::Reply::with_input`].
    #[must_use]
    pub fn old_input(&self, key: &str) -> Option<String> {
        let raw = self.cookie("old_input")?;
        for pair in raw.split('&') {
            if let Some((name, value)) = pair.split_once('=')
                && crate::respond::decode_cookie_component(name) == key
            {
                return Some(crate::respond::decode_cookie_component(value));
            }
        }
        None
    }

}

impl RestRequest<'_> {
    /// Renders template `name` through `engine` with `data` merged over the
    /// request locals (data wins on conflicts), as an HTML response.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the engine fails to render.
    pub fn present_view(
        &self,
        engine: &dyn orion_transport_rest::templates::TemplateEngine,
        name: &str,
        data: &orion_codec::JsonValue,
    ) -> Result<OperationOutput, DomainError> {
        self.present_view_with_layouts(engine, name, data, &[])
    }

    /// Renders template `name` wrapped in `layouts` (innermost first).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the engine fails to render.
    pub fn present_view_with_layouts(
        &self,
        engine: &dyn orion_transport_rest::templates::TemplateEngine,
        name: &str,
        data: &orion_codec::JsonValue,
        layouts: &[&str],
    ) -> Result<OperationOutput, DomainError> {
        let merged = merge_view_data(self.ctx.locals(), data);
        let rendered = engine.present(name, &merged, layouts).map_err(|err| {
            DomainError::with_owned_message(orion_contracts::ErrorKind::Internal, "TEMPLATE_RENDER_FAILED", format!("template render failed: {err}"))
        })?;
        Ok(crate::respond::Reply::status(200)
            .content_type("text/html; charset=utf-8")
            .bytes(rendered.into_bytes())
            .build())
    }
}

fn merge_view_data(
    locals: &std::collections::BTreeMap<String, String>,
    data: &orion_codec::JsonValue,
) -> orion_codec::JsonValue {
    let mut merged: std::collections::BTreeMap<String, orion_codec::JsonValue> = locals
        .iter()
        .map(|(key, value)| (key.clone(), orion_codec::JsonValue::String(value.clone())))
        .collect();
    if let orion_codec::JsonValue::Object(entries) = data {
        for (key, value) in entries {
            merged.insert(key.clone(), value.clone());
        }
        return orion_codec::JsonValue::Object(merged);
    }
    merged.insert(String::from("value"), data.clone());
    orion_codec::JsonValue::Object(merged)
}
