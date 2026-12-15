//! Endpoint resolution by scheme: the service-discovery port.
//!
//! [`EndpointResolver`] turns a target string into the endpoint list
//! a [`GrpcClient`](crate::GrpcClient) should dial. Registry-backed
//! implementations (external service registries) are consumer code:
//! they own lease TTL, keepalive, and watch-with-initial-snapshot
//! semantics against their registry, and simply feed fresh endpoint
//! lists through the same TLS/SSRF policy as explicit endpoints:
//! a discovered endpoint never bypasses peer verification or the
//! consumer's SSRF policy (the dialer enforces both equally).
//! lists into [`GrpcClient::update_endpoints`](crate::GrpcClient::update_endpoints)
//! (directly or through `resolve_endpoints`). The core ships only
//! scheme resolvers; there is no staleness bound here — expiry is the
//! resolver's responsibility. Resolution performs blocking system
//! DNS on the `dns` path; async callers should offload it.

use crate::status::GrpcStatus;

/// Consumer-implemented endpoint resolution (discovery port).
///
/// Resolvers turn a target string into the endpoint list a
/// [`GrpcClient`](crate::GrpcClient) should dial. Registry-backed
/// implementations (external service registries) are consumer code:
/// they own lease TTL, keepalive, and watch-with-initial-snapshot
/// semantics against their registry, and simply feed fresh endpoint
/// lists into [`crate::GrpcClient::update_endpoints`] (directly or through
/// `resolve_endpoints`). The core ships only scheme resolvers.
/// Discovered endpoints pass through the same TLS/SSRF policy as
/// explicit ones; discovery never bypasses peer verification.
pub trait EndpointResolver: Send + Sync {
    /// Resolves `target` into endpoint strings for the client to dial
    /// (typically `host:port`; `DirectEndpointResolver` returns the
    /// authority verbatim — shape/port validation is the dialer's).
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::InvalidArgument`] for malformed targets
    /// or unsupported schemes, [`GrpcStatus::Unavailable`] when
    /// resolution itself fails or yields nothing.
    fn resolve(&self, target: &str) -> Result<Vec<String>, GrpcStatus>;
}

/// Service-registry port: resolves a logical service name to endpoints.
///
/// Scheme resolvers and registry watchers implement this port so callers
/// address services by name instead of dial targets. Registry adapters
/// remain consumer code: they own leases and watch loops and feed fresh
/// snapshots through the same TLS/SSRF policy as explicit endpoints.
///
/// # Errors
/// Returns [`GrpcStatus::InvalidArgument`] for malformed service names
/// and [`GrpcStatus::Unavailable`] when resolution yields nothing.
pub trait ServiceRegistryPort: Send + Sync {
    /// Resolves `service` into the endpoint strings to dial.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::InvalidArgument`] for malformed service
    /// names and [`GrpcStatus::Unavailable`] when nothing resolves.
    fn resolve_service(&self, service: &str) -> Result<Vec<String>, GrpcStatus>;
}

fn authority_guard(authority: &str) -> Result<(), GrpcStatus> {
    if authority.is_empty()
        || authority.chars().any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return Err(GrpcStatus::InvalidArgument);
    }
    Ok(())
}

/// Resolves `direct://host:port` targets (and bare `host:port`) verbatim.
#[derive(Debug, Default, Clone, Copy)]
pub struct DirectEndpointResolver;

impl EndpointResolver for DirectEndpointResolver {
    fn resolve(&self, target: &str) -> Result<Vec<String>, GrpcStatus> {
        let authority = match target.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("direct") => {
                rest.trim_start_matches('/')
            }
            Some(_) => return Err(GrpcStatus::InvalidArgument),
            None => target,
        };
        authority_guard(authority)?;
        Ok(vec![authority.to_string()])
    }
}

impl ServiceRegistryPort for DirectEndpointResolver {
    fn resolve_service(&self, service: &str) -> Result<Vec<String>, GrpcStatus> {
        EndpointResolver::resolve(self, service)
    }
}

/// Resolves `dns://host[:port]` targets (and bare `host[:port]`)
/// through system DNS (headless-service style).
///
/// The port defaults to `443` when omitted. IPv6 literals need
/// brackets (`dns://[::1]:50051`). Resolution is blocking; async
/// callers should offload it.
#[derive(Debug, Default, Clone, Copy)]
pub struct DnsEndpointResolver;

impl EndpointResolver for DnsEndpointResolver {
    fn resolve(&self, target: &str) -> Result<Vec<String>, GrpcStatus> {
        use std::net::ToSocketAddrs as _;

        let authority = match target.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("dns") => {
                rest.trim_start_matches('/')
            }
            Some(_) => return Err(GrpcStatus::InvalidArgument),
            None => target,
        };
        if authority.is_empty() {
            return Err(GrpcStatus::InvalidArgument);
        }
        authority_guard(authority)?;
        let lookup = if let Some(bracketed) = authority.strip_prefix('[') {
            let (inside, rest) =
                bracketed.split_once(']').ok_or(GrpcStatus::InvalidArgument)?;
            if inside.is_empty() {
                return Err(GrpcStatus::InvalidArgument);
            }
            let port: u16 = if rest.is_empty() {
                443
            } else {
                let digits =
                    rest.strip_prefix(':').ok_or(GrpcStatus::InvalidArgument)?;
                digits.parse().map_err(|_parse| GrpcStatus::InvalidArgument)?
            };
            if port == 0 {
                return Err(GrpcStatus::InvalidArgument);
            }
            format!("[{inside}]:{port}")
        } else if authority.matches(':').count() > 1 {
            // Unbracketed IPv6 is ambiguous; brackets are required.
            return Err(GrpcStatus::InvalidArgument);
        } else {
            let (host, port) = match authority.split_once(':') {
                Some(("", _)) => return Err(GrpcStatus::InvalidArgument),
                Some((host, raw_port)) => {
                    let port: u16 =
                        raw_port.parse().map_err(|_parse| GrpcStatus::InvalidArgument)?;
                    (host, port)
                }
                None => (authority, 443),
            };
            if port == 0 {
                return Err(GrpcStatus::InvalidArgument);
            }
            format!("{host}:{port}")
        };
        let endpoints: Vec<String> = lookup
            .to_socket_addrs()
            .map_err(|_io| GrpcStatus::Unavailable)?
            .map(|addr| addr.to_string())
            .collect();
        if endpoints.is_empty() {
            return Err(GrpcStatus::Unavailable);
        }
        Ok(endpoints)
    }
}

impl ServiceRegistryPort for DnsEndpointResolver {
    fn resolve_service(&self, service: &str) -> Result<Vec<String>, GrpcStatus> {
        EndpointResolver::resolve(self, service)
    }
}

impl crate::stream::GrpcClient {
    /// Resolves `target` through `resolver` and updates the endpoint set.
    ///
    /// An empty resolution leaves the current endpoints untouched
    /// (the same outage guard as
    /// [`GrpcClient::update_endpoints`](crate::GrpcClient::update_endpoints)).
    ///
    /// # Errors
    ///
    /// Returns the resolver's [`GrpcStatus`] failure; endpoints are
    /// unchanged on error.
    pub fn resolve_endpoints(
        &mut self,
        resolver: &dyn EndpointResolver,
        target: &str,
    ) -> Result<(), GrpcStatus> {
        let endpoints = resolver.resolve(target)?;
        self.update_endpoints(endpoints);
        Ok(())
    }

    /// Resolves `service` through a [`ServiceRegistryPort`] and updates endpoints.
    ///
    /// # Errors
    ///
    /// Returns the port's [`GrpcStatus`] failure; endpoints are unchanged on error.
    pub fn resolve_service(
        &mut self,
        registry: &dyn ServiceRegistryPort,
        service: &str,
    ) -> Result<(), GrpcStatus> {
        let endpoints = registry.resolve_service(service)?;
        self.update_endpoints(endpoints);
        Ok(())
    }

    /// Resolves `service` through a [`ServiceRegistryPort`], installing endpoints
    /// only if every endpoint passes the SSRF policy as an IP-literal socket address.
    ///
    /// # Errors
    ///
    /// Returns the port's [`GrpcStatus`] failure, `InvalidArgument` for
    /// unparseable endpoints, or `PermissionDenied` when the policy blocks one;
    /// endpoints remain unchanged on error.
    pub fn resolve_service_checked(
        &mut self,
        registry: &dyn ServiceRegistryPort,
        service: &str,
        policy: &orion_security::SsrfPolicy,
    ) -> Result<(), GrpcStatus> {
        let endpoints = registry.resolve_service(service)?;
        for endpoint in &endpoints {
            let addr: std::net::SocketAddr =
                endpoint.parse().map_err(|_parse| GrpcStatus::InvalidArgument)?;
            policy
                .validate_ip(addr.ip())
                .map_err(|_blocked| GrpcStatus::PermissionDenied)?;
        }
        self.update_endpoints(endpoints);
        Ok(())
    }

    /// Resolves endpoints and installs them only if every endpoint
    /// passes the SSRF policy as an IP-literal socket address.
    ///
    /// Discovered endpoints get exactly the policy an explicit
    /// endpoint would get at dial time: unparseable endpoints fail
    /// [`GrpcStatus::InvalidArgument`], policy-blocked addresses
    /// fail [`GrpcStatus::PermissionDenied`], and on any failure the
    /// current endpoints are unchanged. Hostname endpoints are
    /// rejected here by design — checked resolution is for
    /// IP-literal endpoints (resolvers that return names should
    /// resolve them to addresses first, as DNS resolvers do).
    ///
    /// # Errors
    ///
    /// Returns the resolver's status, `InvalidArgument` for
    /// unparseable endpoints, or `PermissionDenied` when the policy
    /// blocks an endpoint.
    pub fn resolve_endpoints_checked(
        &mut self,
        resolver: &dyn EndpointResolver,
        target: &str,
        policy: &orion_security::SsrfPolicy,
    ) -> Result<(), GrpcStatus> {
        let endpoints = resolver.resolve(target)?;
        for endpoint in &endpoints {
            let addr: std::net::SocketAddr =
                endpoint.parse().map_err(|_parse| GrpcStatus::InvalidArgument)?;
            policy
                .validate_ip(addr.ip())
                .map_err(|_blocked| GrpcStatus::PermissionDenied)?;
        }
        self.update_endpoints(endpoints);
        Ok(())
    }
}
