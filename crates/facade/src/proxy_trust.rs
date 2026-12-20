//! Trusted-proxy CIDR resolution shared by sanitization, dispatch and admission.
//!
//! The static set is parsed once when policies are assembled; the live slot
//! carries the list and its parsed form under one lock so a reload swaps both
//! atomically and long-lived connections observe the new set.

use std::borrow::Cow;
use std::net::IpAddr;

use orion_security::TrustedCidrs;

use crate::route_policies::RoutePolicies;

/// Shared live trusted-proxy slot: the CIDR list and its parsed form under
/// one lock, swapped atomically by the reload callback.
pub(crate) type LiveTrustedProxies = std::sync::Arc<std::sync::RwLock<(Vec<String>, TrustedCidrs)>>;

/// Parses a proxy CIDR list once; an invalid list parses to the empty set.
pub(crate) fn parse_trusted_cidrs(list: &[String]) -> TrustedCidrs {
    let refs: Vec<&str> = list.iter().map(String::as_str).collect();
    TrustedCidrs::try_from(refs.as_slice()).unwrap_or_default()
}

/// Returns the trusted CIDRs in force: the live pair when a live slot is
/// mounted, otherwise the pre-parsed static set.
pub(crate) fn trusted_cidrs(policies: &RoutePolicies) -> Cow<'_, TrustedCidrs> {
    if let Some(live) = &policies.live_trusted_proxies
        && let Ok(guard) = live.read()
    {
        return Cow::Owned(guard.1);
    }
    // Defensive fallback for literals that set only the source list: parse
    // on the fly instead of silently trusting nobody.
    if policies.trusted_cidrs.is_empty() && !policies.trusted_proxies.is_empty() {
        return Cow::Owned(parse_trusted_cidrs(&policies.trusted_proxies));
    }
    Cow::Borrowed(&policies.trusted_cidrs)
}

/// Returns `true` when `peer` falls inside the trusted CIDRs.
pub(crate) fn is_trusted_proxy(peer: IpAddr, cidrs: &TrustedCidrs) -> bool {
    cidrs.allows(peer)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, RwLock};

    use super::{is_trusted_proxy, parse_trusted_cidrs, trusted_cidrs};
    use crate::route_policies::RoutePolicies;

    #[test]
    fn live_pair_update_is_visible_through_pre_cloned_policies() {
        let live = Arc::new(RwLock::new((Vec::new(), parse_trusted_cidrs(&[]))));
        let policies = RoutePolicies {
            live_trusted_proxies: Some(Arc::clone(&live)),
            ..RoutePolicies::default()
        };
        let peer = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
        assert!(!is_trusted_proxy(peer, &trusted_cidrs(&policies)), "empty live set trusts nobody");
        // The reload callback writes the pair under the same lock; the
        // policies value above shares the Arc, exactly like a connection
        // that cloned its policies at accept time.
        let list = vec![String::from("10.0.0.0/8")];
        {
            let mut guard = live.write().expect("live lock");
            *guard = (list.clone(), parse_trusted_cidrs(&list));
        }
        assert!(is_trusted_proxy(peer, &trusted_cidrs(&policies)), "pre-existing policies see the reloaded set");
    }

    #[test]
    fn invalid_list_parses_to_empty_set() {
        let cidrs = parse_trusted_cidrs(&[String::from("not-a-cidr")]);
        assert_eq!(cidrs.len(), 0, "invalid entries trust nobody");
    }
}
