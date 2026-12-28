//! Arena-backed longest-prefix-match (LPM) CIDR routing tables (`no_std` + `alloc`).
//!
//! Uses a dense `Vec` binary-radix arena with deterministic memory layout and zero heap
//! allocations on [`Ipv4PrefixTable::longest_prefix`], [`Ipv6PrefixTable::longest_prefix`],
//! and [`IpPrefixTable::longest_prefix`].

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::net::{IpNet, Ipv4Net, Ipv6Net};

const NONE_NODE: u32 = u32::MAX;

#[derive(Debug, Clone)]
struct BitNode<V> {
    children: [u32; 2],
    value: Option<(u8, V)>,
}

impl<V> BitNode<V> {
    const fn empty() -> Self {
        Self {
            children: [NONE_NODE, NONE_NODE],
            value: None,
        }
    }
}

#[derive(Debug, Clone)]
struct BitTrie<V> {
    nodes: Vec<BitNode<V>>,
    len: usize,
}

impl<V> Default for BitTrie<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> BitTrie<V> {
    fn new() -> Self {
        Self {
            nodes: alloc::vec![BitNode::empty()],
            len: 0,
        }
    }

    const fn len(&self) -> usize {
        self.len
    }

    fn insert_bits(&mut self, bits: u128, total_bits: u8, mask_bits: u8, value: V) -> Option<V> {
        let mut cur = 0_usize;
        for depth in 0..mask_bits {
            let side = bit_at(bits, total_bits, depth);
            let next = self.nodes[cur].children[side];
            if next == NONE_NODE {
                let Ok(new_idx) = u32::try_from(self.nodes.len()) else {
                    return None;
                };
                self.nodes.push(BitNode::empty());
                self.nodes[cur].children[side] = new_idx;
                cur = usize::try_from(new_idx).unwrap_or(0);
            } else {
                cur = usize::try_from(next).unwrap_or(0);
            }
        }
        let prev = self.nodes[cur].value.replace((mask_bits, value));
        if prev.is_none() {
            self.len += 1;
        }
        prev.map(|(_, v)| v)
    }

    fn remove_bits(&mut self, bits: u128, total_bits: u8, mask_bits: u8) -> Option<V> {
        let mut cur = 0_usize;
        for depth in 0..mask_bits {
            let side = bit_at(bits, total_bits, depth);
            let next = self.nodes[cur].children[side];
            if next == NONE_NODE {
                return None;
            }
            cur = usize::try_from(next).ok()?;
        }
        let removed = self.nodes[cur].value.take()?;
        self.len = self.len.saturating_sub(1);
        Some(removed.1)
    }

    fn longest_match(&self, bits: u128, total_bits: u8) -> Option<(u8, &V)> {
        let mut cur = 0_usize;
        let mut best: Option<(u8, &V)> = None;
        if let Some((mask_bits, ref val)) = self.nodes[cur].value {
            best = Some((mask_bits, val));
        }
        for depth in 0..total_bits {
            let side = bit_at(bits, total_bits, depth);
            let next = self.nodes[cur].children[side];
            if next == NONE_NODE {
                break;
            }
            cur = usize::try_from(next).ok()?;
            if let Some((mask_bits, ref val)) = self.nodes[cur].value {
                best = Some((mask_bits, val));
            }
        }
        best
    }
}

fn bit_at(bits: u128, total_bits: u8, depth: u8) -> usize {
    let shift = u32::from(total_bits.saturating_sub(1).saturating_sub(depth));
    usize::try_from((bits >> shift) & 1).unwrap_or(0)
}

/// IPv4 longest-prefix-match table (`#![no_std]` + `alloc`).
#[derive(Debug, Clone)]
pub struct Ipv4PrefixTable<V> {
    trie: BitTrie<V>,
}

impl<V> Default for Ipv4PrefixTable<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> Ipv4PrefixTable<V> {
    /// Creates an empty IPv4 prefix table.
    #[must_use]
    pub fn new() -> Self {
        Self { trie: BitTrie::new() }
    }

    /// Returns the number of stored CIDR entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.trie.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.trie.len() == 0
    }

    /// Inserts `(net, value)`, returning the previous value for the exact same prefix.
    pub fn insert(&mut self, net: Ipv4Net, value: V) -> Option<V> {
        self.trie
            .insert_bits(u128::from(net.network_bits()), 32, net.mask_bits(), value)
    }

    /// Deletes the entry registered for `net` if present.
    pub fn remove(&mut self, net: Ipv4Net) -> Option<V> {
        self.trie
            .remove_bits(u128::from(net.network_bits()), 32, net.mask_bits())
    }

    /// Zero-allocation longest-prefix match for `addr`.
    #[must_use]
    pub fn longest_prefix(&self, addr: Ipv4Addr) -> Option<(Ipv4Net, &V)> {
        let bits = u32::from_be_bytes(addr.octets());
        let (mask_bits, val) = self.trie.longest_match(u128::from(bits), 32)?;
        let net = Ipv4Net::from_masked(addr, mask_bits).ok()?;
        Some((net, val))
    }
}

/// IPv6 longest-prefix-match table (`#![no_std]` + `alloc`).
#[derive(Debug, Clone)]
pub struct Ipv6PrefixTable<V> {
    trie: BitTrie<V>,
}

impl<V> Default for Ipv6PrefixTable<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> Ipv6PrefixTable<V> {
    /// Creates an empty IPv6 prefix table.
    #[must_use]
    pub fn new() -> Self {
        Self { trie: BitTrie::new() }
    }

    /// Returns the number of stored CIDR entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.trie.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.trie.len() == 0
    }

    /// Inserts `(net, value)`, returning the previous value for the exact same prefix.
    pub fn insert(&mut self, net: Ipv6Net, value: V) -> Option<V> {
        self.trie.insert_bits(net.network_bits(), 128, net.mask_bits(), value)
    }

    /// Deletes the entry registered for `net` if present.
    pub fn remove(&mut self, net: Ipv6Net) -> Option<V> {
        self.trie.remove_bits(net.network_bits(), 128, net.mask_bits())
    }

    /// Zero-allocation longest-prefix match for `addr`.
    #[must_use]
    pub fn longest_prefix(&self, addr: Ipv6Addr) -> Option<(Ipv6Net, &V)> {
        let bits = u128::from_be_bytes(addr.octets());
        let (mask_bits, val) = self.trie.longest_match(bits, 128)?;
        let net = Ipv6Net::from_masked(addr, mask_bits).ok()?;
        Some((net, val))
    }
}

/// Dual-stack IPv4 + IPv6 longest-prefix-match table (`#![no_std]` + `alloc`).
#[derive(Debug, Clone)]
pub struct IpPrefixTable<V> {
    v4: Ipv4PrefixTable<V>,
    v6: Ipv6PrefixTable<V>,
}

impl<V> Default for IpPrefixTable<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> IpPrefixTable<V> {
    /// Initializes an empty combined IPv4/IPv6 prefix table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            v4: Ipv4PrefixTable::new(),
            v6: Ipv6PrefixTable::new(),
        }
    }

    /// Returns total IPv4 + IPv6 entries stored.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Inserts `(net, value)` into the matching family table.
    pub fn insert(&mut self, net: IpNet, value: V) -> Option<V> {
        match net {
            IpNet::V4(v4) => self.v4.insert(v4, value),
            IpNet::V6(v6) => self.v6.insert(v6, value),
        }
    }

    /// Removes `net` from the matching family table.
    pub fn remove(&mut self, net: IpNet) -> Option<V> {
        match net {
            IpNet::V4(v4) => self.v4.remove(v4),
            IpNet::V6(v6) => self.v6.remove(v6),
        }
    }

    /// Zero-allocation longest-prefix match for `ip`.
    #[must_use]
    pub fn longest_prefix(&self, ip: IpAddr) -> Option<(IpNet, &V)> {
        match ip {
            IpAddr::V4(addr) => self.v4.longest_prefix(addr).map(|(n, v)| (IpNet::V4(n), v)),
            IpAddr::V6(addr) => self.v6.longest_prefix(addr).map(|(n, v)| (IpNet::V6(n), v)),
        }
    }
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use super::IpPrefixTable;
    use super::super::net::{CidrError, IpNet, Ipv4Net, Ipv6Net};

    #[test]
    fn strict_cidr_rejects_host_bits_and_lpm_prefers_most_specific_route() {
        assert_eq!(Ipv4Net::parse_exact("10.0.0.1/8"), Err(CidrError::HostBitsSet));
        assert_eq!(Ipv4Net::parse_exact("10.0.0.0/08"), Err(CidrError::InvalidSyntax));
        assert_eq!(Ipv6Net::parse_exact("2001:db8::1/32"), Err(CidrError::HostBitsSet));

        let mut table = IpPrefixTable::<&str>::new();
        let _ = table.insert(IpNet::V4(Ipv4Net::any_route()), "default-v4");
        let _ = table.insert(IpNet::parse_exact("10.0.0.0/8").expect("v4 /8"), "corp");
        let _ = table.insert(IpNet::parse_exact("10.20.0.0/16").expect("v4 /16"), "prod");
        let _ = table.insert(IpNet::V4(Ipv4Net::single_host(Ipv4Addr::new(10, 20, 1, 5))), "bastion");
        let _ = table.insert(IpNet::V6(Ipv6Net::any_route()), "default-v6");
        let _ = table.insert(IpNet::parse_exact("2001:db8::/32").expect("v6 /32"), "doc-v6");
        let _ = table.insert(IpNet::V6(Ipv6Net::single_host(Ipv6Addr::LOCALHOST)), "loopback-v6");

        assert_eq!(table.longest_prefix(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5))).map(|(_, v)| *v), Some("bastion"));
        assert_eq!(table.longest_prefix(IpAddr::V4(Ipv4Addr::new(10, 20, 9, 1))).map(|(_, v)| *v), Some("prod"));
        assert_eq!(table.longest_prefix(IpAddr::V4(Ipv4Addr::new(10, 99, 1, 1))).map(|(_, v)| *v), Some("corp"));
        assert_eq!(table.longest_prefix(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).map(|(_, v)| *v), Some("default-v4"));
        assert_eq!(table.longest_prefix(IpAddr::V6(Ipv6Addr::LOCALHOST)).map(|(_, v)| *v), Some("loopback-v6"));
        assert_eq!(
            table.longest_prefix(IpAddr::V6("2001:db8::42".parse().expect("v6"))).map(|(_, v)| *v),
            Some("doc-v6")
        );
        assert_eq!(table.remove(IpNet::parse_exact("10.20.0.0/16").expect("v4 /16")), Some("prod"));
        assert_eq!(table.longest_prefix(IpAddr::V4(Ipv4Addr::new(10, 20, 9, 1))).map(|(_, v)| *v), Some("corp"));
    }
}
