//! Quota header/refund modes, per-invoke grants, and key bounding.

use super::Pipeline;

/// Which `RateLimit-*` headers quota stages emit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum RateLimitHeaderMode {
    /// Headers only on rejection (default, unchanged).
    #[default]
    RejectionOnly,
    /// Headers on admitted responses too (from the precedence grant).
    SuccessAndRejection,
    /// No `RateLimit-*` headers anywhere (`Retry-After` stays).
    Suppressed,
}

/// When consumed quota permits are refunded after the final outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum QuotaRefundPolicy {
    /// Refund only server-error failures (default; historical behaviour,
    /// including circuit-breaker refusals).
    #[default]
    ServerErrorOnly,
    /// Never refund.
    CountAll,
    /// Refund when the final status is a failure (4xx or 5xx).
    SkipFailed,
    /// Refund when the final status is successful (< 400).
    SkipSuccessful,
}

/// One consumed permit recorded for header emission and final refund.
#[derive(Debug, Clone)]
pub(crate) struct QuotaGrant {
    pub(crate) key: String,
    pub(crate) window_start: u64,
    pub(crate) limit: u64,
    pub(crate) remaining: u64,
    pub(crate) reset_after_ms: u64,
}

/// Per-invocation quota grant record (reset at every `invoke`).
#[derive(Debug, Default)]
pub(crate) struct QuotaGrants {
    pub(crate) pre_rate: Option<QuotaGrant>,
    pub(crate) post_rate: Option<QuotaGrant>,
    pub(crate) token: Option<QuotaGrant>,
    pub(crate) sliding: Option<QuotaGrant>,
    pub(crate) breaker_refused: bool,
}

impl QuotaGrants {
    /// Precedence grant for success headers: post-auth rails first, then
    /// the pre-auth fixed rail. GCRA records no grant (no remaining API).
    pub(crate) fn precedence(&self) -> Option<&QuotaGrant> {
        self.post_rate.as_ref().or(self.token.as_ref()).or(self.sliding.as_ref()).or(self.pre_rate.as_ref())
    }
}

/// Bounds a rate key: values over 128 bytes are replaced by a
/// `custom-h:` SHA-256 digest prefix, keeping short keys verbatim.
pub(crate) fn bound_rate_key(key: String) -> String {
    use std::fmt::Write as _;
    if key.len() <= 128 {
        return key;
    }
    let digest = orion_crypto::sha256(key.as_bytes());
    let mut out = String::from("custom-h:");
    for byte in &digest[..16] {
        let _ = write!(out, "{byte:02x}");
    }
    out
}


impl Pipeline {
    /// Union of stages skipped for `canonical`: legacy `skip_paths`
    /// prefixes bypass every stage; typed `skip_rules` bypass their sets.
    /// Matching is segment-boundary aware in both surfaces.
    pub(crate) fn skip_stages_for(&self, canonical: &str) -> Vec<orion_runtime::SkipStage> {
        use orion_runtime::{SkipStage, skip_prefix_matches};
        let mut stages: Vec<SkipStage> = Vec::new();
        let mut push = |stage: SkipStage| {
            if !stages.contains(&stage) {
                stages.push(stage);
            }
        };
        if self
            .skip_paths
            .iter()
            .any(|prefix| skip_prefix_matches(prefix, canonical))
        {
            for stage in [
                SkipStage::Authn,
                SkipStage::Csrf,
                SkipStage::Guard,
                SkipStage::Quota,
                SkipStage::Mfa,
            ] {
                push(stage);
            }
        }
        for rule in &self.skip_rules {
            if skip_prefix_matches(rule.prefix(), canonical) {
                for stage in rule.stages() {
                    push(*stage);
                }
            }
        }
        stages
    }


    /// Selects `RateLimit-*` header emission (default `RejectionOnly`).
    #[must_use]
    pub fn with_rate_limit_headers(mut self, mode: RateLimitHeaderMode) -> Self {
        self.rate_limit_header_mode = mode;
        self
    }

    /// Selects when consumed permits are refunded (default `ServerErrorOnly`).
    #[must_use]
    pub fn with_quota_refund_policy(mut self, policy: QuotaRefundPolicy) -> Self {
        self.quota_refund_policy = policy;
        self
    }

    /// Applies the final-outcome refund once per invoke from the recorded
    /// grants, per [`QuotaRefundPolicy`]. GCRA permits cannot refund.
    pub(crate) fn apply_quota_refund(
        &mut self,
        outcome: &Result<orion_contracts::OperationOutput, orion_contracts::DomainError>,
    ) {
        let (status, is_error) = match outcome {
            Ok(output) => (output.status, false),
            Err(error) => (error.kind().http_status(), true),
        };
        let due = match self.quota_refund_policy {
            QuotaRefundPolicy::CountAll => false,
            QuotaRefundPolicy::ServerErrorOnly => {
                self.quota_grants.breaker_refused || (is_error && status >= 500)
            }
            QuotaRefundPolicy::SkipFailed => status >= 400,
            QuotaRefundPolicy::SkipSuccessful => status < 400,
        };
        if !due {
            return;
        }
        if let Some(grant) = self.quota_grants.pre_rate.clone()
            && let Some(shared) = self.pre_rate.as_mut()
        {
            shared.lock().release_in_window(&grant.key, grant.window_start);
        }
        if let Some(grant) = self.quota_grants.post_rate.clone()
            && let Some(shared) = self.post_rate.as_mut()
        {
            shared.lock().release_in_window(&grant.key, grant.window_start);
        }
        if let Some(grant) = self.quota_grants.token.clone()
            && let Some(bucket) = self.token_bucket.as_mut()
        {
            bucket.lock().release(&grant.key);
        }
        if let Some(grant) = self.quota_grants.sliding.clone()
            && let Some(window) = self.window_limiter.as_mut()
        {
            window.lock().release_newest(&grant.key);
        }
    }

}
