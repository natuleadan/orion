//! Extended registration surface for [`super::RestRouterInvoker`]:
//! additional verb helpers, named routes, nested groups, constraint and
//! case-sensitivity pass-throughs, and mounting.

#[path = "rest_router_mount.rs"]
mod mount_impl;
pub use mount_impl::MountOptions;
use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{BoxFuture, DomainError, OperationOutput};

use super::{BoxRestHandler, RestRequest, RestRouterInvoker};

impl RestRouterInvoker {

    /// Creates an invoker whose router carries a fixed custom constraint
    /// table (see [`orion_transport_rest::Router::with_constraints`]).
    /// Configure constraints here, before registering routes.
    #[must_use]
    pub fn with_constraints(constraints: crate::ConstraintRegistry) -> Self {
        Self { router: orion_transport_rest::Router::with_constraints(constraints), ..Self::default() }
    }

    /// Registers a handler under a stable `name` for URL generation.
    ///
    /// # Panics
    ///
    /// Panics on a duplicate route name or pattern (see `Router::add_route_named`).
    #[must_use]
    pub fn route_named<F>(mut self, method: &str, name: &str, pattern: &str, handler: F) -> Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        let upper = method.to_ascii_uppercase();
        self.declared.push((upper.clone(), String::from(pattern)));
        self.declared_names.push(Some(String::from(name)));
        assert!(!self.names.contains_key(name), "duplicate route name: {name}");
        Arc::make_mut(&mut self.names).insert(String::from(name), String::from(pattern));
        self.router.add_route_named(&upper, pattern, name, Arc::new(handler));
        self.emit_route_registered(&upper, pattern);
        self.emit_route_named(&upper, pattern, name);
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
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route(method, pattern, handler)
    }


    /// Registers a named custom binder usable through `binder().bind_from(BindingSource::named(name))`.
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
        for ((method, pattern), name) in self.declared.clone().into_iter().zip(self.declared_names.clone()) {
            let synthetic = name.is_none()
                && self.mount_prefixes.iter().any(|(mount_method, prefix)| mount_method == &method && (pattern == *prefix || pattern == format!("{prefix}/*rest")));
            if synthetic { continue; }
            self.emit_route_registered(&method, &pattern);
            if let Some(name) = &name { self.emit_route_named(&method, &pattern, name); }
        }
        self
    }

    pub(super) fn emit_route_registered(&self, method: &str, pattern: &str) {
        if let Some(hooks) = &self.hooks {
            let event = orion_runtime::HookEvent::new(orion_runtime::LifecycleEvent::RouteDeclared).with_route_template(pattern).with_module(method);
            let _caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hooks.emit_event(&event)));
        }
    }

    pub(super) fn emit_route_named(&self, method: &str, pattern: &str, name: &str) {
        if let Some(hooks) = &self.hooks {
            let event = orion_runtime::HookEvent::new(orion_runtime::LifecycleEvent::RouteNamed)
                .with_route_template(pattern)
                .with_route_name(name)
                .with_module(method);
            let _caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hooks.emit_event(&event)));
        }
    }

    pub(super) fn emit_registration(&self, hook: orion_runtime::LifecycleEvent, detail: &str) {
        if let Some(hooks) = &self.hooks {
            let event = orion_runtime::HookEvent::new(hook).with_group_path(detail);
            let _caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hooks.emit_event(&event)));
        }
    }

    /// Switches literal matching to ASCII case-insensitive (before registering routes).
    #[must_use]
    pub fn with_case_insensitive(mut self) -> Self { self.router.enable_case_insensitive(); self }

    /// Opens a nested group registrar rooted at `prefix`.
    #[must_use]
    pub fn group(&mut self, prefix: &str) -> RestGroup<'_> {
        self.emit_registration(orion_runtime::LifecycleEvent::GroupDeclared, &join_group_prefix("", prefix));
        RestGroup { invoker: self, prefix: join_group_prefix("", prefix), host_pattern: None }
    }

    /// Returns the named-route table (name -> pattern) declared on this router.
    #[must_use]
    pub fn route_names(&self) -> &BTreeMap<String, String> {
        &self.names
    }
}

pub(super) fn join_group_prefix(prefix: &str, pattern: &str) -> String {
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
    pub(super) invoker: &'a mut RestRouterInvoker,
    pub(super) prefix: String,
    pub(super) host_pattern: Option<String>,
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

    /// Registers a `QUERY` handler under this group's prefix.
    pub fn query<F>(&mut self, pattern: &str, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("QUERY", pattern, handler)
    }

    /// Registers an `OPTIONS` handler under this group's prefix.
    pub fn options<F>(&mut self, pattern: &str, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("OPTIONS", pattern, handler)
    }

    /// Registers a `TRACE` handler under this group's prefix.
    pub fn trace<F>(&mut self, pattern: &str, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("TRACE", pattern, handler)
    }

    /// Registers a `CONNECT` handler under this group's prefix.
    pub fn connect<F>(&mut self, pattern: &str, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("CONNECT", pattern, handler)
    }






    /// Opens a nested registrar under an additional `prefix`.
    #[must_use]
    pub fn group(&mut self, prefix: &str) -> RestGroup<'_> {
        let joined = join_group_prefix(&self.prefix, prefix);
        self.invoker.emit_registration(orion_runtime::LifecycleEvent::GroupDeclared, &joined);
        RestGroup { invoker: &mut *self.invoker, prefix: joined, host_pattern: self.host_pattern.clone() }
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
    pub fn stored_value(&self, key: &str) -> Option<&str> {
        self.ctx.local(key)
    }

    /// Returns the per-request locals snapshot.
    #[must_use]
    pub fn stored_values(&self) -> &BTreeMap<String, String> {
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
    pub fn previous_input(&self, key: &str) -> Option<String> {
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

/// View context for [`RestRequest::render_page`]: page data plus the
/// layout chain to wrap it in (innermost first; empty means the
/// configured default layout, if any).
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct PageView<'a> {
    /// Page data merged over the explicit view locals when supplied
    /// via `PageView::with_locals` (page data wins on conflicts).
    pub data: &'a orion_codec::JsonValue,
    /// Layouts to wrap the page in, innermost first.
    pub layouts: &'a [&'a str],
    /// Explicit locals merged under `data`, when supplied.
    pub locals: Option<&'a std::collections::BTreeMap<String, String>>,
}

impl<'a> PageView<'a> {
    /// A view without explicit layouts or locals.
    #[must_use]
    pub const fn new(data: &'a orion_codec::JsonValue) -> Self {
        Self { data, layouts: &[], locals: None }
    }

    /// A view wrapped in `layouts` (innermost first).
    #[must_use]
    pub const fn with_layouts(data: &'a orion_codec::JsonValue, layouts: &'a [&'a str]) -> Self {
        Self { data, layouts, locals: None }
    }

    /// A view whose template context merges `locals` under `data`
    /// (page data wins on conflicts). Locals enter the render only
    /// through this explicit opt-in, never implicitly.
    #[must_use]
    pub const fn with_locals(data: &'a orion_codec::JsonValue, locals: &'a std::collections::BTreeMap<String, String>) -> Self {
        Self { data, layouts: &[], locals: Some(locals) }
    }

    /// A view with explicit `locals` and `layouts` combined: locals
    /// merge under `data` (page data wins), then layouts wrap.
    #[must_use]
    pub const fn with_locals_and_layouts(data: &'a orion_codec::JsonValue, layouts: &'a [&'a str], locals: &'a std::collections::BTreeMap<String, String>) -> Self {
        Self { data, layouts, locals: Some(locals) }
    }
}


impl RestRequest<'_> {
    /// Renders template `name` through `engine` with `view.data` as
    /// its context — merged over the explicit `PageView::with_locals`
    /// locals when supplied (page data wins) — wrapped in
    /// `view.layouts`, as an HTML response. Request locals are not
    /// merged implicitly.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the engine fails to render.
    pub fn render_page(
        &self,
        engine: &dyn orion_transport_rest::templates::TemplateEngine,
        name: &str,
        view: PageView<'_>,
    ) -> Result<OperationOutput, DomainError> {
        let merged = match view.locals {
            Some(locals) => merge_view_data(locals, view.data),
            None => view.data.clone(),
        };
        let default_layout = self
            .ctx
            .extension_state::<crate::state::DispatchExtensions>()
            .and_then(|extensions| extensions.default_layout.clone());
        let effective_layouts: Vec<&str> = if view.layouts.is_empty() {
            default_layout.as_deref().map_or_else(Vec::new, |one| vec![one])
        } else {
            view.layouts.to_vec()
        };
        let rendered = engine.present(name, &merged, &effective_layouts).map_err(|err| {
            DomainError::with_owned_message(orion_contracts::ErrorKind::Internal, "TEMPLATE_RENDER_FAILED", format!("template render failed: {err}"))
        })?;
        Ok(crate::respond::Reply::status(200)
            .content_type("text/html; charset=utf-8")
            .bytes(rendered.into_bytes())
            .build())
    }
}

/// Merges request locals under page data: locals enter first, then
/// every page entry overwrites on conflict (page data wins). A
/// non-object page value is carried under the `value` key.
fn merge_view_data(
    locals: &std::collections::BTreeMap<String, String>,
    data: &orion_codec::JsonValue,
) -> orion_codec::JsonValue {
    let mut merged: std::collections::BTreeMap<String, orion_codec::JsonValue> =
        locals.iter().map(|(key, value)| (key.clone(), orion_codec::JsonValue::String(value.clone()))).collect();
    match data {
        orion_codec::JsonValue::Object(entries) => {
            for (key, value) in entries {
                merged.insert(key.clone(), value.clone());
            }
        }
        other => {
            merged.insert(String::from("value"), other.clone());
        }
    }
    orion_codec::JsonValue::Object(merged)
}
