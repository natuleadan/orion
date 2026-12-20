//! Structured payload carrier for lifecycle hook notifications.

use crate::lifecycle::LifecycleEvent;

/// Structured event payload delivered to rich lifecycle hook observers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookEvent {
    hook: LifecycleEvent,
    module: Option<String>,
    request_id: Option<String>,
    status_code: Option<u16>,
    error_code: Option<String>,
    signal: Option<String>,
    route_template: Option<String>,
    route_name: Option<String>,
    group_path: Option<String>,
    bound_addr: Option<String>,
}

impl HookEvent {
    /// Creates an event wrapping `hook` with no optional metadata yet.
    #[must_use]
    pub const fn new(hook: LifecycleEvent) -> Self {
        Self {
            hook,
            module: None,
            request_id: None,
            status_code: None,
            error_code: None,
            signal: None,
            route_template: None,
            route_name: None,
            group_path: None,
            bound_addr: None,
        }
    }

    /// Attaches the emitting module or plugin name.
    #[must_use]
    pub fn with_module(mut self, module: impl Into<String>) -> Self {
        self.module = Some(module.into());
        self
    }

    /// Attaches the correlated HTTP request identifier.
    #[must_use]
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.request_id = Some(request_id.into());
        self
    }

    /// Attaches the HTTP status associated with this lifecycle point.
    #[must_use]
    pub const fn with_status_code(mut self, status_code: u16) -> Self {
        self.status_code = Some(status_code);
        self
    }

    /// Attaches the stable domain error code, when applicable.
    #[must_use]
    pub fn with_error_code(mut self, error_code: impl Into<String>) -> Self {
        self.error_code = Some(error_code.into());
        self
    }

    /// Attaches the shutdown trigger signal or cancellation reason.
    #[must_use]
    pub fn with_signal(mut self, signal: impl Into<String>) -> Self {
        self.signal = Some(signal.into());
        self
    }

    /// Attaches the registered route pattern (`METHOD /path` rendering is
    /// the emitter's choice; the module slot carries the method when set).
    #[must_use]
    pub fn with_route_template(mut self, pattern: impl Into<String>) -> Self {
        self.route_template = Some(pattern.into());
        self
    }

    /// Attaches the declared name of a named route.
    #[must_use]
    pub fn with_route_name(mut self, name: impl Into<String>) -> Self {
        self.route_name = Some(name.into());
        self
    }

    /// Attaches the opened group prefix.
    #[must_use]
    pub fn with_group_path(mut self, prefix: impl Into<String>) -> Self {
        self.group_path = Some(prefix.into());
        self
    }

    /// Attaches the bound listen address for ready emissions.
    #[must_use]
    pub fn with_bound_addr(mut self, addr: impl Into<String>) -> Self {
        self.bound_addr = Some(addr.into());
        self
    }

    /// Returns the lifecycle hook discriminant and enum data.
    #[must_use]
    pub const fn hook(&self) -> &LifecycleEvent {
        &self.hook
    }

    /// Returns the module name when this event came from a module loader.
    #[must_use]
    pub fn module(&self) -> Option<&str> {
        self.module.as_deref()
    }

    /// Returns the correlated request identifier, if present.
    #[must_use]
    pub fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }

    /// Returns the terminal or short-circuit HTTP status code, if present.
    #[must_use]
    pub const fn status_code(&self) -> Option<u16> {
        self.status_code
    }

    /// Returns the stable error code, if present.
    #[must_use]
    pub fn error_code(&self) -> Option<&str> {
        self.error_code.as_deref()
    }

    /// Returns the shutdown signal label, if present.
    #[must_use]
    pub fn signal(&self) -> Option<&str> {
        self.signal.as_deref()
    }

    /// Returns the declared route name, when attached.
    #[must_use]
    pub fn route_name(&self) -> Option<&str> {
        self.route_name.as_deref()
    }

    /// Returns the registered route pattern, when attached.
    #[must_use]
    pub fn route_template(&self) -> Option<&str> {
        self.route_template.as_deref()
    }

    /// Returns the opened group prefix, when attached.
    #[must_use]
    pub fn group_path(&self) -> Option<&str> {
        self.group_path.as_deref()
    }

    /// Returns the bound listen address, when attached.
    #[must_use]
    pub fn bound_addr(&self) -> Option<&str> {
        self.bound_addr.as_deref()
    }
}
