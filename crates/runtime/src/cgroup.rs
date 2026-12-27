//! Linux cgroup limit discovery for capacity planning.

use std::path::Path;

/// Reads a cgroup limit file and parses it into bytes.
///
/// Accepts `max` as [`u64::MAX`], plain integers, and human sizes such as
/// `64 KiB`. Returns [`None`] when the file cannot be read or parsed.
#[must_use]
pub fn read_cgroup_limit(path: &Path) -> Option<u64> {
    let raw = std::fs::read_to_string(path).ok()?;
    parse_limit(&raw)
}

fn parse_limit(input: &str) -> Option<u64> {
    let text = input.trim();
    if text == "max" {
        return Some(u64::MAX);
    }
    if let Ok(raw) = text.parse::<u64>() {
        return Some(raw);
    }
    parse_sized(text)
}

/// Discovered cgroup memory snapshot for the current process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupMemory {
    /// Effective memory limit in bytes (tightest ancestor limit).
    pub limit_bytes: u64,
    /// Current usage in bytes at the process cgroup.
    pub current_bytes: u64,
    /// Reclaimable page-cache bytes reported by `memory.stat`.
    pub reclaimable_bytes: u64,
}

impl CgroupMemory {
    /// Usage that actually pressures the limit, excluding reclaimable cache.
    #[must_use]
    pub const fn effective_bytes(&self) -> u64 {
        self.current_bytes.saturating_sub(self.reclaimable_bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CgroupVersion {
    V1,
    V2,
}

/// Discovers the process cgroup memory snapshot under `mount_root`.
///
/// `proc_cgroup` is the `/proc/self/cgroup` file naming the process group on
/// cgroup v2 (`0::…`) and v1 (`…:memory:…`); the tightest ancestor limit wins
/// and reclaimable cache from `memory.stat` is reported alongside usage.
/// Returns [`None`] when no finite limit or no usage file is found.
#[must_use]
pub fn discover_memory(proc_cgroup: &Path, mount_root: &Path) -> Option<CgroupMemory> {
    let listing = std::fs::read_to_string(proc_cgroup).ok()?;
    let mut v2_path: Option<String> = None;
    let mut v1_path: Option<String> = None;
    for line in listing.lines() {
        let mut fields = line.splitn(3, ':');
        let (Some(_hierarchy), Some(controllers), Some(path)) = (fields.next(), fields.next(), fields.next()) else {
            continue;
        };
        if controllers.is_empty() {
            v2_path = Some(path.trim_start_matches('/').to_owned());
        } else if controllers.split(',').any(|name| name == "memory") {
            v1_path = Some(path.trim_start_matches('/').to_owned());
        }
    }
    if let Some(relative) = &v2_path {
        let found = snapshot_at(mount_root, relative, "memory.max", "memory.current", CgroupVersion::V2);
        if found.is_some() {
            return found;
        }
    }
    let relative = v1_path.as_deref()?;
    snapshot_at(
        &mount_root.join("memory"),
        relative,
        "memory.limit_in_bytes",
        "memory.usage_in_bytes",
        CgroupVersion::V1,
    )
}

/// Threshold above which cgroup v1 page-aligned `i64::MAX` sentinels are treated as unlimited.
const FINITE_LIMIT_CEILING: u64 = 1_u64 << 62;

fn snapshot_at(
    base: &Path,
    relative: &str,
    limit_file: &str,
    current_file: &str,
    version: CgroupVersion,
) -> Option<CgroupMemory> {
    // Every ancestor with a finite limit is a candidate: its own usage file
    // counts siblings too, so the tightest headroom may sit above the leaf.
    let mut best: Option<CgroupMemory> = None;
    let mut prefix = relative.to_owned();
    loop {
        let dir = if prefix.is_empty() { base.to_path_buf() } else { base.join(&prefix) };
        let finite_limit = read_cgroup_limit(&dir.join(limit_file))
            .filter(|value| *value > 0 && *value < FINITE_LIMIT_CEILING);
        if let (Some(limit), Some(current)) = (finite_limit, read_cgroup_limit(&dir.join(current_file))) {
            let candidate = CgroupMemory {
                limit_bytes: limit,
                current_bytes: current,
                reclaimable_bytes: reclaimable_at(&dir, version).unwrap_or(0),
            };
            let tighter = match best {
                Some(incumbent) => {
                    let cand_pressure = u128::from(candidate.effective_bytes()) * u128::from(incumbent.limit_bytes);
                    let inc_pressure = u128::from(incumbent.effective_bytes()) * u128::from(candidate.limit_bytes);
                    cand_pressure > inc_pressure
                        || (cand_pressure == inc_pressure && candidate.limit_bytes < incumbent.limit_bytes)
                }
                None => true,
            };
            if tighter {
                best = Some(candidate);
            }
        }
        if prefix.is_empty() {
            break;
        }
        prefix = match prefix.rfind('/') {
            Some(index) => prefix[..index].to_owned(),
            None => String::new(),
        };
    }
    best
}

fn reclaimable_at(dir: &Path, version: CgroupVersion) -> Option<u64> {
    let text = std::fs::read_to_string(dir.join("memory.stat")).ok()?;
    let mut v2_total = 0_u64;
    let mut v1_hierarchical = 0_u64;
    let mut v1_local = 0_u64;
    let mut saw_v1_hierarchical = false;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(key), Some(value)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Ok(parsed) = value.parse::<u64>() else {
            continue;
        };
        match version {
            CgroupVersion::V2 => {
                if matches!(key, "active_file" | "inactive_file" | "slab_reclaimable") {
                    v2_total = v2_total.saturating_add(parsed);
                }
            }
            CgroupVersion::V1 => match key {
                "total_active_file" | "total_inactive_file" => {
                    saw_v1_hierarchical = true;
                    v1_hierarchical = v1_hierarchical.saturating_add(parsed);
                }
                "active_file" | "inactive_file" => {
                    v1_local = v1_local.saturating_add(parsed);
                }
                _ => {}
            },
        }
    }
    match version {
        CgroupVersion::V2 => Some(v2_total),
        CgroupVersion::V1 => Some(if saw_v1_hierarchical { v1_hierarchical } else { v1_local }),
    }
}

fn vm_field_kib(status: &Path, prefix: &str) -> Option<u64> {
    use std::io::Read as _;
    let mut buf = [0_u8; 4096];
    let read = std::fs::File::open(status).ok()?.read(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf[..read]);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(prefix) {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// Reads resident set size from a `status` file (`VmRSS:` line, in KiB).
///
/// Only the first 4096 bytes are read, into a stack buffer.
#[must_use]
pub fn vm_rss_bytes(status: &Path) -> Option<u64> {
    vm_field_kib(status, "VmRSS:")?.checked_mul(1024)
}

/// Computes address-space headroom: `Max address space` from a `limits` file
/// minus `VmSize` from a `status` file. Returns [`None`] when the limit is
/// `unlimited`, missing, or already exceeded.
#[must_use]
pub fn address_space_headroom_bytes(limits: &Path, status: &Path) -> Option<u64> {
    let text = std::fs::read_to_string(limits).ok()?;
    let mut limit: Option<u64> = None;
    for line in text.lines() {
        if line.starts_with("Max address space") {
            let token = line.split_whitespace().nth(3)?;
            if token == "unlimited" {
                return None;
            }
            limit = Some(token.parse().ok()?);
        }
    }
    let used = vm_field_kib(status, "VmSize:")?.checked_mul(1024)?;
    limit?.checked_sub(used)
}

fn parse_sized(input: &str) -> Option<u64> {
    let (number, unit) = input.split_once(char::is_whitespace)?;
    let value: u64 = number.parse().ok()?;
    let factor = match unit.trim() {
        "B" => 1_u64,
        "KiB" => 1_u64 << 10,
        "MiB" => 1_u64 << 20,
        "GiB" => 1_u64 << 30,
        _ => return None,
    };
    value.checked_mul(factor)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{address_space_headroom_bytes, discover_memory, vm_rss_bytes};

    fn scratch(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let unique = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("orion-cgroup-{label}-{}-{unique}", std::process::id()))
    }

    fn write(path: &Path, body: &str) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("seed dir");
        std::fs::write(path, body).expect("seed file");
    }

    #[test]
    fn v2_nested_discovery_uses_tightest_limit_and_subtracts_reclaimable() {
        let root = scratch("v2");
        let mount = root.join("sys/fs/cgroup");
        let proc = root.join("proc/self/cgroup");
        write(&proc, "0::user.slice/session.slice\n");
        write(&mount.join("memory.max"), "max\n");
        write(&mount.join("user.slice/memory.max"), "1073741824\n");
        write(&mount.join("user.slice/session.slice/memory.max"), "max\n");
        write(&mount.join("user.slice/session.slice/memory.current"), "1000\n");
        write(&mount.join("user.slice/memory.current"), "1000\n");
        write(
            &mount.join("user.slice/memory.stat"),
            "active_file 300\ninactive_file 200\nslab_reclaimable 100\nanon 400\n",
        );
        write(
            &mount.join("user.slice/session.slice/memory.stat"),
            "active_file 300\ninactive_file 200\nslab_reclaimable 100\nanon 400\n",
        );
        let snapshot = discover_memory(&proc, &mount).expect("v2 snapshot");
        assert_eq!(snapshot.limit_bytes, 1_073_741_824);
        assert_eq!(snapshot.current_bytes, 1000);
        assert_eq!(snapshot.reclaimable_bytes, 600);
        assert_eq!(snapshot.effective_bytes(), 400);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn v1_memory_controller_path_is_followed() {
        let root = scratch("v1");
        let mount = root.join("sys/fs/cgroup");
        let proc = root.join("proc/self/cgroup");
        write(&proc, "12:memory:/docker/abc\n11:cpu:/docker/abc\n");
        write(&mount.join("memory/memory.limit_in_bytes"), "536870912\n");
        write(&mount.join("memory/memory.usage_in_bytes"), "2048\n");
        write(&mount.join("memory/memory.stat"), "active_file 1024\nanon 1024\n");
        write(&mount.join("memory/docker/abc/memory.usage_in_bytes"), "2048\n");
        write(&mount.join("memory/docker/abc/memory.stat"), "active_file 1024\nanon 1024\n");
        let snapshot = discover_memory(&proc, &mount).expect("v1 snapshot");
        assert_eq!(snapshot.limit_bytes, 536_870_912);
        assert_eq!(snapshot.effective_bytes(), 1024);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ancestor_with_siblings_can_be_tighter_than_the_leaf() {
        let root = scratch("ancestor");
        let mount = root.join("sys/fs/cgroup");
        let proc = root.join("proc/self/cgroup");
        write(&proc, "0::user.slice/session.slice\n");
        write(&mount.join("memory.max"), "1000\n");
        write(&mount.join("memory.current"), "900\n");
        write(&mount.join("memory.stat"), "active_file 100\nanon 800\n");
        write(&mount.join("user.slice/session.slice/memory.current"), "500\n");
        let snapshot = discover_memory(&proc, &mount).expect("ancestor snapshot");
        assert_eq!(snapshot.limit_bytes, 1000, "root limit counts sibling usage");
        assert_eq!(snapshot.current_bytes, 900);
        assert_eq!(snapshot.effective_bytes(), 800);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn address_space_headroom_subtracts_vm_size() {
        let root = scratch("aspace");
        let limits = root.join("limits");
        let status = root.join("status");
        write(&limits, "Max address space            1048576            1048576            bytes\n");
        write(&status, "VmSize:\t     256 kB\n");
        assert_eq!(address_space_headroom_bytes(&limits, &status), Some(1_048_576 - 256 * 1024));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn vm_rss_parses_kib_into_bytes() {
        let root = scratch("vmrss");
        let status = root.join("status");
        write(&status, "Name:\torion\nVmRSS:\t   1234 kB\nVmSize:\t 9999 kB\n");
        assert_eq!(vm_rss_bytes(&status), Some(1234 * 1024));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn v1_page_aligned_unlimited_sentinel_is_ignored_and_total_cache_is_not_double_counted() {
        let root = scratch("v1-sentinel");
        let mount = root.join("sys/fs/cgroup");
        let proc = root.join("proc/self/cgroup");
        write(&proc, "12:memory:/docker/abc\n");
        // Leaf has Linux 4 KiB page-aligned unlimited sentinel (i64::MAX & !4095).
        write(&mount.join("memory/docker/abc/memory.limit_in_bytes"), "9223372036854771712\n");
        write(&mount.join("memory/docker/abc/memory.usage_in_bytes"), "4096\n");
        write(&mount.join("memory/memory.limit_in_bytes"), "1048576\n");
        write(&mount.join("memory/memory.usage_in_bytes"), "8192\n");
        write(
            &mount.join("memory/memory.stat"),
            "active_file 1000\ninactive_file 500\ntotal_active_file 2000\ntotal_inactive_file 1000\n",
        );
        let snapshot = discover_memory(&proc, &mount).expect("ancestor finite limit wins");
        assert_eq!(snapshot.limit_bytes, 1_048_576);
        assert_eq!(snapshot.reclaimable_bytes, 3000, "hierarchical total_* must not double-count local");
        assert_eq!(snapshot.effective_bytes(), 5192);
        let _ = std::fs::remove_dir_all(&root);
    }
}
