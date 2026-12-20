//! Pipeline participant registry: one ordered participant list grouped
//! by the phase that runs each entry.

use std::sync::Arc;

use super::RouteGuard;

/// One registered pipeline participant, grouped by the phase that runs
/// it. Builders are adapters onto this single registry.
pub(crate) enum Participant {
    /// Authorization phase: the single global route guard.
    Guard(Box<dyn RouteGuard>),
    /// Authorization phase: a named route guard.
    NamedGuard { name: String, guard: Arc<dyn RouteGuard> },
    /// Ingress phase: the single body validator.
    BodyChecker(Arc<dyn crate::interceptor::BodyChecker>),
    /// Invocation phase: an onion interceptor.
    Interceptor(Arc<dyn crate::interceptor::InvocationInterceptor>),
    /// Invocation phase: an interceptor scoped to a route prefix.
    RouteInterceptor { prefix: String, interceptor: Arc<dyn crate::interceptor::InvocationInterceptor> },
    /// Error phase: an error recoverer (consulted last-registered first).
    ErrorRecoverer(Arc<dyn crate::interceptor::ErrorRecoverer>),
}


impl super::Pipeline {
    /// Appends a participant; single-slot kinds (global guard, body
    /// checker) and same-name named guards replace their prior entry.
    pub(super) fn register_participant(&mut self, participant: Participant) {
        let slot = match &participant {
            Participant::Guard(_) => self.participants.iter().position(|existing| matches!(existing, Participant::Guard(_))),
            Participant::BodyChecker(_) => self.participants.iter().position(|existing| matches!(existing, Participant::BodyChecker(_))),
            Participant::NamedGuard { name, .. } => self.participants.iter().position(|existing| matches!(existing, Participant::NamedGuard { name: existing_name, .. } if existing_name == name)),
            Participant::Interceptor(_) | Participant::RouteInterceptor { .. } | Participant::ErrorRecoverer(_) => None,
        };
        match slot {
            Some(index) => self.participants[index] = participant,
            None => self.participants.push(participant),
        }
    }

    /// The global route guard, when registered.
    pub(super) fn participant_guard(&self) -> Option<&dyn RouteGuard> {
        self.participants.iter().find_map(|participant| match participant {
            Participant::Guard(guard) => Some(guard.as_ref()),
            _ => None,
        })
    }

    /// The named guard registered under `name`, when present.
    pub(super) fn participant_named_guard(&self, name: &str) -> Option<Arc<dyn RouteGuard>> {
        self.participants.iter().find_map(|participant| match participant {
            Participant::NamedGuard { name: registered, guard } if registered == name => Some(Arc::clone(guard)),
            _ => None,
        })
    }

    /// The registered body checker, when present.
    pub(super) fn participant_body_checker(&self) -> Option<&Arc<dyn crate::interceptor::BodyChecker>> {
        self.participants.iter().find_map(|participant| match participant {
            Participant::BodyChecker(checker) => Some(checker),
            _ => None,
        })
    }

    /// Global invocation interceptors in registration order.
    pub(super) fn participant_interceptors(&self) -> Vec<Arc<dyn crate::interceptor::InvocationInterceptor>> {
        self.participants.iter().filter_map(|participant| match participant {
            Participant::Interceptor(interceptor) => Some(Arc::clone(interceptor)),
            _ => None,
        }).collect()
    }

    /// Route-prefix interceptors in registration order.
    pub(super) fn participant_route_interceptors(&self) -> Vec<(String, Arc<dyn crate::interceptor::InvocationInterceptor>)> {
        self.participants.iter().filter_map(|participant| match participant {
            Participant::RouteInterceptor { prefix, interceptor } => Some((prefix.clone(), Arc::clone(interceptor))),
            _ => None,
        }).collect()
    }

    /// Error recoverers in registration order.
    pub(super) fn participant_error_recoverers(&self) -> Vec<Arc<dyn crate::interceptor::ErrorRecoverer>> {
        self.participants.iter().filter_map(|participant| match participant {
            Participant::ErrorRecoverer(recoverer) => Some(Arc::clone(recoverer)),
            _ => None,
        }).collect()
    }

    /// Whether a global guard participant is registered.
    pub(super) fn has_guard_participant(&self) -> bool {
        self.participants.iter().any(|participant| matches!(participant, Participant::Guard(_)))
    }

    /// Whether any named guard participant is registered.
    pub(super) fn has_named_guard_participants(&self) -> bool {
        self.participants.iter().any(|participant| matches!(participant, Participant::NamedGuard { .. }))
    }

    /// Whether a body checker participant is registered.
    pub(super) fn has_body_checker_participant(&self) -> bool {
        self.participants.iter().any(|participant| matches!(participant, Participant::BodyChecker(_)))
    }

    /// Whether any error recoverer participant is registered.
    pub(super) fn has_error_recoverer_participants(&self) -> bool {
        self.participants.iter().any(|participant| matches!(participant, Participant::ErrorRecoverer(_)))
    }

    /// Whether any invocation interceptor participant is registered.
    pub(super) fn has_interceptor_participants(&self) -> bool {
        self.participants.iter().any(|participant| matches!(participant, Participant::Interceptor(_) | Participant::RouteInterceptor { .. }))
    }

}
