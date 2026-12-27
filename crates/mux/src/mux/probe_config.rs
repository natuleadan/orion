//! Configurable administrative probe routes, opt-outs and path overrides.
//!
//! [`ProbeConfig`] keeps startup and liveness independent of readiness, lets
//! each route be disabled or renamed, and reserves the version endpoint for
//! the admin listener only.

use crate::mux::{ProbeScope, ProbeState};

/// Selects one administrative probe for configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProbeKind {
    /// Startup probe (`/_startup` by default).
    Startup,
    /// Liveness probe (`/_live` by default).
    Live,
    /// Alias liveness probe (`/_ping` by default).
    Ping,
    /// Readiness probe (`/_ready` by default).
    Ready,
    /// Alias readiness probe (`/_health` by default).
    Health,
    /// Alias readiness probe (`/_readiness` by default).
    Readiness,
    /// Profiling snapshot (`/_profile` by default; admin listener only,
    /// answered by the admin surface, never by the public probe matcher).
    Profile,
}

/// Routes for administrative probes, each individually disableable or overridable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeConfig {
    startup: Option<String>,
    live: Option<String>,
    ping: Option<String>,
    ready: Option<String>,
    health: Option<String>,
    readiness: Option<String>,
    profile: Option<String>,
    version: Option<&'static str>,
    version_json: Option<&'static str>,
    build_info: Option<&'static orion_contracts::BuildInfo>,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            startup: Some("/_startup".to_owned()),
            live: Some("/_live".to_owned()),
            ping: Some("/_ping".to_owned()),
            ready: Some("/_ready".to_owned()),
            health: Some("/_health".to_owned()),
            readiness: Some("/_readiness".to_owned()),
            profile: Some("/_profile".to_owned()),
            version: None,
            version_json: None,
            build_info: None,
        }
    }
}

impl ProbeConfig {
    /// Creates a config with the canonical probe paths.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets or disables one probe route; `None` makes the route fall through to 404.
    pub fn set(&mut self, kind: ProbeKind, path: Option<&str>) {
        let slot = match kind {
            ProbeKind::Startup => &mut self.startup,
            ProbeKind::Live => &mut self.live,
            ProbeKind::Ping => &mut self.ping,
            ProbeKind::Ready => &mut self.ready,
            ProbeKind::Health => &mut self.health,
            ProbeKind::Readiness => &mut self.readiness,
            ProbeKind::Profile => &mut self.profile,
        };
        *slot = path.map(str::to_owned);
    }

    /// Builder form of [`Self::set`].
    #[must_use]
    pub fn with(mut self, kind: ProbeKind, path: Option<&str>) -> Self {
        self.set(kind, path);
        self
    }

    /// Returns the configured path for `kind`, or `None` when disabled.
    #[must_use]
    pub fn path_for(&self, kind: ProbeKind) -> Option<&str> {
        match kind {
            ProbeKind::Startup => self.startup.as_deref(),
            ProbeKind::Live => self.live.as_deref(),
            ProbeKind::Ping => self.ping.as_deref(),
            ProbeKind::Ready => self.ready.as_deref(),
            ProbeKind::Health => self.health.as_deref(),
            ProbeKind::Readiness => self.readiness.as_deref(),
            ProbeKind::Profile => self.profile.as_deref(),
        }
    }

    /// Injects the metadata served at `/_version` (admin listener only).
    ///
    /// Without injected metadata the route does not answer: the core
    /// never invents build identity from its own compile-time values.
    /// Consumers pass a static such as `env!("CARGO_PKG_VERSION")` from
    /// their own crate or a build-stamped literal.
    #[must_use]
    pub const fn with_version_metadata(mut self, version: &'static str) -> Self {
        self.version = Some(version);
        self
    }

    /// Injects a consumer-built JSON document served verbatim at `/_version`.
    ///
    /// Takes precedence over plain version metadata when both are set;
    /// the core never invents build identity, it only serves the
    /// document the deployment stamped itself.
    #[must_use]
    pub const fn with_version_json(mut self, json: &'static str) -> Self {
        self.version_json = Some(json);
        self
    }

    /// Injects compile-time build metadata served at `/_version`
    /// through its version field, and kept for [`Self::build_info_json`].
    #[must_use]
    pub const fn with_build_info(mut self, info: &'static orion_contracts::BuildInfo) -> Self {
        self.build_info = Some(info);
        self.version = Some(info.version);
        self
    }

    /// Returns the injected build metadata, when configured.
    #[must_use]
    pub const fn build_info(&self) -> Option<&'static orion_contracts::BuildInfo> {
        self.build_info
    }

    /// Returns the explicit JSON version override, when configured.
    #[must_use]
    pub const fn version_json(&self) -> Option<&'static str> {
        self.version_json
    }

    /// Renders the injected build metadata as a JSON document.
    #[must_use]
    pub fn build_info_json(&self) -> Option<String> {
        self.build_info.map(orion_contracts::BuildInfo::to_json)
    }

    /// Returns the injected version metadata, when configured.
    #[must_use]
    pub const fn version_metadata(&self) -> Option<&'static str> {
        self.version
    }

    fn matches(&self, kind: ProbeKind, path: &str) -> bool {
        let slot = match kind {
            ProbeKind::Startup => &self.startup,
            ProbeKind::Live => &self.live,
            ProbeKind::Ping => &self.ping,
            ProbeKind::Ready => &self.ready,
            ProbeKind::Health => &self.health,
            ProbeKind::Readiness => &self.readiness,
            // Profile is answered only by the admin surface, never here.
            ProbeKind::Profile => return false,
        };
        slot.as_deref() == Some(path)
    }
}

/// Evaluates one probe path; `None` tells the caller to answer 404.
pub(crate) fn eval_probe(
    path: &str,
    ready: ProbeState,
    scope: ProbeScope,
    config: &ProbeConfig,
) -> Option<(u16, &'static str)> {
    // Reserved endpoints stay admin-only even when a probe overrides their path.
    match path {
        "/_version" => {
            return match (scope, config.version_json.or(config.version)) {
                (ProbeScope::Admin, Some(version)) => Some((200, version)),
                _ => None,
            };
        }
        "/grpc.health.v1.Health" => {
            return (scope == ProbeScope::Admin).then_some((200, "SERVING"));
        }
        _ => {}
    }
    if config.matches(ProbeKind::Startup, path) || config.matches(ProbeKind::Live, path) {
        return Some((200, "ok"));
    }
    if config.matches(ProbeKind::Ping, path) {
        return Some((200, "pong"));
    }
    if config.matches(ProbeKind::Ready, path)
        || config.matches(ProbeKind::Health, path)
        || config.matches(ProbeKind::Readiness, path)
    {
        return Some(match ready {
            ProbeState::Ready => (200, "ready"),
            ProbeState::Degraded => (207, "degraded"),
            ProbeState::Draining => (503, "draining"),
        });
    }
    None
}
