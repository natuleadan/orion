//! Path-compressed byte trie stored in a flat `Vec` arena (`#![no_std]+alloc`).
//!
//! Read paths (`get`, `contains_key`, `longest_prefix`) allocate zero heap memory;
//! deletion collapses single-child internal links back into compact edges.

use alloc::vec::Vec;

const NONE_NODE: u32 = u32::MAX;

#[derive(Debug, Clone)]
struct TrieNode<V> {
    edge: Vec<u8>,
    value: Option<V>,
    /// Sorted by leading edge byte for deterministic binary search.
    children: Vec<(u8, u32)>,
}

/// Arena-backed compressed byte radix/Patricia map (`#![no_std]` + `alloc`).
#[derive(Debug, Clone)]
pub struct RadixMap<V> {
    nodes: Vec<Option<TrieNode<V>>>,
    free_list: Vec<u32>,
    root: u32,
    len: usize,
}

impl<V> Default for RadixMap<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> RadixMap<V> {
    /// Creates an empty [`RadixMap`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            free_list: Vec::new(),
            root: NONE_NODE,
            len: 0,
        }
    }

    /// Returns the number of stored key-value pairs.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Looks up `key` with zero heap allocations.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<&V> {
        let idx = self.find_exact(key)?;
        self.node(idx)?.value.as_ref()
    }

    /// Returns `true` if `key` is stored (zero heap allocations).
    #[must_use]
    pub fn contains_key(&self, key: &[u8]) -> bool {
        self.get(key).is_some()
    }

    /// Returns the deepest stored key that prefixes `key` as `(matched_len, &V)`.
    #[must_use]
    pub fn longest_prefix(&self, key: &[u8]) -> Option<(usize, &V)> {
        if self.root == NONE_NODE {
            return None;
        }
        let mut cur = self.root;
        let mut offset = 0_usize;
        let mut best: Option<(usize, u32)> = None;

        loop {
            let node = self.node(cur)?;
            let rest = &key[offset..];
            if !rest.starts_with(&node.edge) {
                break;
            }
            offset += node.edge.len();
            if node.value.is_some() {
                best = Some((offset, cur));
            }
            if offset == key.len() {
                break;
            }
            let next_byte = key[offset];
            match node.children.binary_search_by_key(&next_byte, |&(b, _)| b) {
                Ok(pos) => cur = node.children[pos].1,
                Err(_) => break,
            }
        }
        let (matched_len, best_idx) = best?;
        let val = self.node(best_idx)?.value.as_ref()?;
        Some((matched_len, val))
    }

    /// Stores `(key, value)` in the trie, returning any replaced value.
    pub fn insert(&mut self, key: &[u8], value: V) -> Option<V> {
        if self.root == NONE_NODE {
            let root = self.alloc_node(TrieNode {
                edge: key.to_vec(),
                value: Some(value),
                children: Vec::new(),
            });
            self.root = root;
            self.len = 1;
            return None;
        }

        let mut cur = self.root;
        let mut offset = 0_usize;
        loop {
            let rest = &key[offset..];
            let lcp = {
                let node = self.node(cur)?;
                common_prefix_len(&node.edge, rest)
            };
            let edge_len = self.node(cur).map_or(0, |n| n.edge.len());

            if lcp < edge_len {
                // Split `cur` at `lcp`.
                let (tail_edge, old_val, old_children) = {
                    let node = self.node_mut(cur)?;
                    let tail = node.edge.split_off(lcp);
                    let val = node.value.take();
                    let children = core::mem::take(&mut node.children);
                    (tail, val, children)
                };
                let tail_lead = tail_edge[0];
                let old_child = self.alloc_node(TrieNode {
                    edge: tail_edge,
                    value: old_val,
                    children: old_children,
                });

                if lcp == rest.len() {
                    if let Some(node) = self.node_mut(cur) {
                        node.value = Some(value);
                        node.children.push((tail_lead, old_child));
                    }
                } else {
                    let new_edge = rest[lcp..].to_vec();
                    let new_lead = new_edge[0];
                    let new_child = self.alloc_node(TrieNode {
                        edge: new_edge,
                        value: Some(value),
                        children: Vec::new(),
                    });
                    if let Some(node) = self.node_mut(cur) {
                        if tail_lead < new_lead {
                            node.children.push((tail_lead, old_child));
                            node.children.push((new_lead, new_child));
                        } else {
                            node.children.push((new_lead, new_child));
                            node.children.push((tail_lead, old_child));
                        }
                    }
                }
                self.len += 1;
                return None;
            }

            offset += edge_len;
            if offset == key.len() {
                let node = self.node_mut(cur)?;
                let prev = node.value.replace(value);
                if prev.is_none() {
                    self.len += 1;
                }
                return prev;
            }

            let next_byte = key[offset];
            let search = self
                .node(cur)
                .map(|n| n.children.binary_search_by_key(&next_byte, |&(b, _)| b));
            match search {
                Some(Ok(pos)) => {
                    cur = self.node(cur).map_or(NONE_NODE, |n| n.children[pos].1);
                }
                Some(Err(pos)) => {
                    let child_idx = self.alloc_node(TrieNode {
                        edge: key[offset..].to_vec(),
                        value: Some(value),
                        children: Vec::new(),
                    });
                    if let Some(node) = self.node_mut(cur) {
                        node.children.insert(pos, (next_byte, child_idx));
                    }
                    self.len += 1;
                    return None;
                }
                None => return None,
            }
        }
    }

    /// Removes `key`, recompressing single-child Patricia chains on the way back up.
    pub fn remove(&mut self, key: &[u8]) -> Option<V> {
        if self.root == NONE_NODE {
            return None;
        }
        let mut path: Vec<(u32, usize)> = Vec::new();
        let mut cur = self.root;
        let mut offset = 0_usize;

        loop {
            let node = self.node(cur)?;
            let rest = &key[offset..];
            if !rest.starts_with(&node.edge) {
                return None;
            }
            offset += node.edge.len();
            if offset == key.len() {
                break;
            }
            let next_byte = key[offset];
            let pos = node.children.binary_search_by_key(&next_byte, |&(b, _)| b).ok()?;
            let child = node.children[pos].1;
            path.push((cur, pos));
            cur = child;
        }

        let removed = self.node_mut(cur)?.value.take()?;
        self.len = self.len.saturating_sub(1);

        // Recompress or prune `cur` and ancestors.
        self.cleanup_node(cur, &path);
        Some(removed)
    }

    /// Removes all entries whose keys start with `prefix`, returning how many entries were pruned.
    pub fn prune_prefix(&mut self, prefix: &[u8]) -> usize {
        if self.root == NONE_NODE {
            return 0;
        }
        let mut path: Vec<(u32, usize)> = Vec::new();
        let mut cur = self.root;
        let mut offset = 0_usize;

        loop {
            let Some(node) = self.node(cur) else {
                return 0;
            };
            let rest = &prefix[offset..];
            let lcp = common_prefix_len(&node.edge, rest);
            if lcp == rest.len() {
                // Entire subtree rooted at `cur` matches `prefix`.
                let dropped = self.free_subtree(cur);
                if let Some(&(parent, pos)) = path.last() {
                    if let Some(p) = self.node_mut(parent) {
                        let _ = p.children.remove(pos);
                    }
                    self.cleanup_node(parent, &path[..path.len() - 1]);
                } else {
                    self.root = NONE_NODE;
                }
                self.len = self.len.saturating_sub(dropped);
                return dropped;
            }
            if lcp < node.edge.len() {
                return 0;
            }
            offset += node.edge.len();
            let next_byte = prefix[offset];
            let Ok(pos) = node.children.binary_search_by_key(&next_byte, |&(b, _)| b) else {
                return 0;
            };
            let child = node.children[pos].1;
            path.push((cur, pos));
            cur = child;
        }
    }

    fn cleanup_node(&mut self, mut node_idx: u32, path: &[(u32, usize)]) {
        let mut depth = path.len();
        loop {
            let (has_val, child_count) = match self.node(node_idx) {
                Some(n) => (n.value.is_some(), n.children.len()),
                None => return,
            };
            if has_val || child_count > 1 {
                return;
            }
            if child_count == 1 {
                // Merge sole child into `node_idx` (Patricia recompression).
                let (_, child_idx) = match self.node_mut(node_idx) {
                    Some(n) => n.children.remove(0),
                    None => return,
                };
                if let Some(child_node) = self.take_node(child_idx)
                    && let Some(curr) = self.node_mut(node_idx)
                {
                    curr.edge.extend_from_slice(&child_node.edge);
                    curr.value = child_node.value;
                    curr.children = child_node.children;
                }
                return;
            }
            // Leaf with no value: free it and detach from parent.
            let _ = self.take_node(node_idx);
            if depth == 0 {
                self.root = NONE_NODE;
                return;
            }
            depth -= 1;
            let (parent, pos) = path[depth];
            if let Some(p) = self.node_mut(parent) {
                let _ = p.children.remove(pos);
            }
            node_idx = parent;
        }
    }

    fn free_subtree(&mut self, root: u32) -> usize {
        let mut stack = alloc::vec![root];
        let mut count = 0_usize;
        while let Some(idx) = stack.pop() {
            if let Some(node) = self.take_node(idx) {
                if node.value.is_some() {
                    count += 1;
                }
                for (_, child) in node.children {
                    stack.push(child);
                }
            }
        }
        count
    }

    fn find_exact(&self, key: &[u8]) -> Option<u32> {
        if self.root == NONE_NODE {
            return None;
        }
        let mut cur = self.root;
        let mut offset = 0_usize;
        loop {
            let node = self.node(cur)?;
            let rest = &key[offset..];
            if !rest.starts_with(&node.edge) {
                return None;
            }
            offset += node.edge.len();
            if offset == key.len() {
                return Some(cur);
            }
            let next_byte = key[offset];
            let pos = node.children.binary_search_by_key(&next_byte, |&(b, _)| b).ok()?;
            cur = node.children[pos].1;
        }
    }

    fn alloc_node(&mut self, node: TrieNode<V>) -> u32 {
        if let Some(idx) = self.free_list.pop() {
            if let Ok(slot) = usize::try_from(idx) {
                self.nodes[slot] = Some(node);
            }
            return idx;
        }
        let idx = u32::try_from(self.nodes.len()).unwrap_or(NONE_NODE);
        self.nodes.push(Some(node));
        idx
    }

    fn take_node(&mut self, idx: u32) -> Option<TrieNode<V>> {
        let slot = usize::try_from(idx).ok()?;
        let taken = self.nodes.get_mut(slot)?.take();
        if taken.is_some() {
            self.free_list.push(idx);
        }
        taken
    }

    fn node(&self, idx: u32) -> Option<&TrieNode<V>> {
        let slot = usize::try_from(idx).ok()?;
        self.nodes.get(slot)?.as_ref()
    }

    fn node_mut(&mut self, idx: u32) -> Option<&mut TrieNode<V>> {
        let slot = usize::try_from(idx).ok()?;
        self.nodes.get_mut(slot)?.as_mut()
    }
}

/// Path-compressed byte key set implemented over [`RadixMap`].
#[derive(Debug, Clone, Default)]
pub struct RadixSet {
    inner: RadixMap<()>,
}

impl RadixSet {
    /// Creates an empty [`RadixSet`].
    #[must_use]
    pub fn new() -> Self {
        Self { inner: RadixMap::new() }
    }

    /// Inserts `key`, returning `true` if newly inserted.
    pub fn insert(&mut self, key: &[u8]) -> bool {
        self.inner.insert(key, ()).is_none()
    }

    /// Checks whether `key` exists in the set without heap allocation.
    #[must_use]
    pub fn contains(&self, key: &[u8]) -> bool {
        self.inner.contains_key(key)
    }

    /// Removes `key`, returning `true` if present.
    pub fn remove(&mut self, key: &[u8]) -> bool {
        self.inner.remove(key).is_some()
    }

    /// Returns the number of stored keys.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::vec::Vec;
    use super::RadixMap;

    #[test]
    fn radix_map_matches_btreemap_oracle_and_longest_prefix() {
        let mut trie = RadixMap::<u32>::new();
        let mut oracle = BTreeMap::<Vec<u8>, u32>::new();
        let keys: &[&[u8]] = &[
            b"/api",
            b"/api/v1/users",
            b"/api/v1/orders",
            b"/api/v2/users",
            b"/health",
            b"/healthz",
            b"",
        ];
        for (i, &k) in keys.iter().enumerate() {
            let val = u32::try_from(i).unwrap_or(0);
            assert_eq!(trie.insert(k, val), oracle.insert(k.to_vec(), val));
        }
        assert_eq!(trie.len(), oracle.len());
        assert_eq!(trie.longest_prefix(b"/api/v1/users/42"), Some((13, &1)));
        assert_eq!(trie.longest_prefix(b"/api/v9"), Some((4, &0)));

        assert_eq!(trie.remove(b"/api/v1/users"), oracle.remove(b"/api/v1/users".as_slice()));
        assert_eq!(trie.remove(b"/health"), oracle.remove(b"/health".as_slice()));
        for (k, v) in &oracle {
            assert_eq!(trie.get(k), Some(v), "key {k:?} mismatch after recompression");
        }
        assert_eq!(trie.prune_prefix(b"/api/v1"), 1);
        assert_eq!(trie.get(b"/api/v1/orders"), None);
        assert_eq!(trie.get(b"/api/v2/users"), Some(&3));
    }
}
