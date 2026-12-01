//! Custom stage hooks executed at their declarative chain position.

use std::collections::BTreeSet;

use orion_contracts::{CallContext, DomainError};
use orion_runtime::{CANONICAL_STAGES, ChainDecision, StageChain};

/// Behavior attached to a custom stage inserted into a [`StageChain`].
pub trait StageHook: Send + Sync {
    /// Name matching the inserted stage.
    fn name(&self) -> &str;
    /// Runs the stage, optionally returning an early HTTP status.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the stage fails.
    fn execute(&self, ctx: &CallContext) -> Result<ChainDecision, DomainError>;
}

fn run_hook(
    hook: &dyn StageHook,
    ctx: &CallContext,
) -> Result<Option<u16>, DomainError> {
    if let ChainDecision::ShortCircuit(status) = hook.execute(ctx)? {
        let decision = ChainDecision::try_short_circuit(status).map_err(DomainError::from)?;
        if let ChainDecision::ShortCircuit(valid) = decision {
            return Ok(Some(valid));
        }
    }
    Ok(None)
}

/// Runs custom hooks declared before `stage`, returning an early status if any.
///
/// # Errors
///
/// Returns [`DomainError`] from a hook.
pub fn run_hooks_before(
    chain: &StageChain,
    hooks: &[Box<dyn StageHook>],
    stage: &str,
    ctx: &CallContext,
    executed: &mut BTreeSet<String>,
) -> Result<Option<u16>, DomainError> {
    let names = chain.names();
    let Some(target) = names.iter().position(|name| *name == stage) else {
        return Ok(None);
    };
    for name in names.iter().take(target) {
        if CANONICAL_STAGES.contains(name) || !executed.insert((*name).to_owned()) {
            continue;
        }
        if let Some(hook) = hooks.iter().find(|hook| hook.name() == *name)
            && let Some(status) = run_hook(hook.as_ref(), ctx)?
        {
            return Ok(Some(status));
        }
    }
    Ok(None)
}

/// Runs custom hooks not reached by any canonical stage boundary.
///
/// # Errors
///
/// Returns [`DomainError`] from a hook.
pub fn run_remaining_hooks(
    chain: &StageChain,
    hooks: &[Box<dyn StageHook>],
    ctx: &CallContext,
    executed: &mut BTreeSet<String>,
) -> Result<Option<u16>, DomainError> {
    for name in chain.names() {
        if CANONICAL_STAGES.contains(&name) || !executed.insert(name.to_owned()) {
            continue;
        }
        if let Some(hook) = hooks.iter().find(|hook| hook.name() == name)
            && let Some(status) = run_hook(hook.as_ref(), ctx)?
        {
            return Ok(Some(status));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct DenyHook;

    impl StageHook for DenyHook {
        #[expect(clippy::unnecessary_literal_bound, reason = "trait allows dynamic stage names")]
        fn name(&self) -> &str {
            "pre-guard"
        }
        fn execute(&self, _ctx: &CallContext) -> Result<ChainDecision, DomainError> {
            Ok(ChainDecision::ShortCircuit(403))
        }
    }

    fn context() -> CallContext {
        CallContext::new(
            orion_contracts::TenantScope::Global,
            orion_contracts::CorrelationId::new(orion_contracts::Uuid::from_bytes([1; 16])),
            orion_contracts::CancellationToken::new(),
            orion_contracts::ReadConsistency::Primary,
            orion_contracts::ProjectionRole::Public,
        )
    }

    #[test]
    fn custom_hook_returns_exact_status() {
        let mut chain = StageChain::new();
        chain.insert_before("guard", "pre-guard").expect("insert");
        let hooks: Vec<Box<dyn StageHook>> = vec![Box::new(DenyHook)];
        let mut executed = BTreeSet::new();
        let status = run_hooks_before(&chain, &hooks, "guard", &context(), &mut executed)
            .expect("hook")
            .expect("short circuit");
        assert_eq!(status, 403);
        assert!(executed.contains("pre-guard"));
    }

    #[test]
    fn trailing_hook_runs_in_residual_pass() {
        let mut chain = StageChain::new();
        chain.insert_after("egress", "post-egress").expect("insert");
        let hooks: Vec<Box<dyn StageHook>> = vec![Box::new(PostHook)];
        let mut executed = BTreeSet::new();
        let status = run_remaining_hooks(&chain, &hooks, &context(), &mut executed)
            .expect("hook")
            .expect("short circuit");
        assert_eq!(status, 202);
    }

    #[derive(Debug)]
    struct PostHook;

    impl StageHook for PostHook {
        #[expect(clippy::unnecessary_literal_bound, reason = "trait allows dynamic stage names")]
        fn name(&self) -> &str {
            "post-egress"
        }
        fn execute(&self, _ctx: &CallContext) -> Result<ChainDecision, DomainError> {
            Ok(ChainDecision::ShortCircuit(202))
        }
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;
    use orion_contracts::{CancellationToken, CorrelationId, ProjectionRole, ReadConsistency, TenantScope, Uuid};

    #[derive(Debug)]
    struct OrphanHook;

    impl StageHook for OrphanHook {
        fn name(&self) -> &'static str {
            "orphan"
        }
        fn execute(&self, _ctx: &CallContext) -> Result<ChainDecision, DomainError> {
            Ok(ChainDecision::Continue)
        }
    }

    #[test]
    fn hook_on_removed_stage_is_not_run_at_that_stage() {
        let mut chain = StageChain::new();
        chain.insert_before("guard", "orphan").expect("insert");
        chain.without("guard").expect("remove guard");
        let hooks: Vec<Box<dyn StageHook>> = vec![Box::new(OrphanHook)];
        let ctx = CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([1; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Public,
        );
        let mut executed = BTreeSet::new();
        assert_eq!(
            run_hooks_before(&chain, &hooks, "guard", &ctx, &mut executed),
            Ok(None)
        );
        assert!(executed.is_empty());
    }
}
