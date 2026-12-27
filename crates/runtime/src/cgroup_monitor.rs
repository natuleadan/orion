//! Cached-FD zero-allocation Linux cgroup memory monitor with adaptive polling.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::cgroup::{CgroupMemory, discover_memory};

const MIN_POLL_INTERVAL: Duration = Duration::from_millis(10);
const MAX_POLL_INTERVAL: Duration = Duration::from_secs(1);
const RECLAIMABLE_CACHE_TTL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CgroupLayout {
    V1,
    V2,
}

struct MonitorState {
    cached_reclaimable: u64,
    last_stat_refresh: Option<Instant>,
}

/// Persistent cgroup memory monitor holding a pre-opened usage handle so
/// repeated samples avoid VFS lookups and heap allocations.
pub struct CgroupMemoryMonitor {
    limit_bytes: u64,
    current_file: File,
    stat_path: PathBuf,
    layout: CgroupLayout,
    state: Mutex<MonitorState>,
}

impl core::fmt::Debug for CgroupMemoryMonitor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CgroupMemoryMonitor")
            .field("limit_bytes", &self.limit_bytes)
            .field("stat_path", &self.stat_path)
            .finish_non_exhaustive()
    }
}

impl CgroupMemoryMonitor {
    /// Discovers the tightest finite cgroup memory limit under `mount_root`
    /// and pre-opens its usage handle for low-overhead polling.
    ///
    /// Returns [`None`] when no finite cgroup memory limit is discovered or
    /// the usage file cannot be opened.
    #[must_use]
    pub fn discover(proc_cgroup: &Path, mount_root: &Path) -> Option<Self> {
        let initial = discover_memory(proc_cgroup, mount_root)?;
        let listing = std::fs::read_to_string(proc_cgroup).ok()?;
        let mut v2_path: Option<String> = None;
        let mut v1_path: Option<String> = None;
        for line in listing.lines() {
            let mut fields = line.splitn(3, ':');
            let (Some(_h), Some(controllers), Some(path)) = (fields.next(), fields.next(), fields.next()) else {
                continue;
            };
            if controllers.is_empty() {
                v2_path = Some(path.trim_start_matches('/').to_owned());
            } else if controllers.split(',').any(|name| name == "memory") {
                v1_path = Some(path.trim_start_matches('/').to_owned());
            }
        }
        if let Some(rel) = v2_path
            && let Some(mon) = Self::open_matching_dir(
                mount_root,
                &rel,
                "memory.max",
                "memory.current",
                initial.limit_bytes,
                CgroupLayout::V2,
            )
        {
            return Some(mon);
        }
        let rel = v1_path?;
        Self::open_matching_dir(
            &mount_root.join("memory"),
            &rel,
            "memory.limit_in_bytes",
            "memory.usage_in_bytes",
            initial.limit_bytes,
            CgroupLayout::V1,
        )
    }

    fn open_matching_dir(
        base: &Path,
        relative: &str,
        limit_file: &str,
        current_file: &str,
        target_limit: u64,
        layout: CgroupLayout,
    ) -> Option<Self> {
        let mut prefix = relative.to_owned();
        loop {
            let dir = if prefix.is_empty() { base.to_path_buf() } else { base.join(&prefix) };
            if crate::cgroup::read_cgroup_limit(&dir.join(limit_file)) == Some(target_limit)
                && let Ok(handle) = File::open(dir.join(current_file))
            {
                return Some(Self {
                    limit_bytes: target_limit,
                    current_file: handle,
                    stat_path: dir.join("memory.stat"),
                    layout,
                    state: Mutex::new(MonitorState {
                        cached_reclaimable: 0,
                        last_stat_refresh: None,
                    }),
                });
            }
            if prefix.is_empty() {
                return None;
            }
            prefix = match prefix.rfind('/') {
                Some(idx) => prefix[..idx].to_owned(),
                None => String::new(),
            };
        }
    }

    /// Reads the current memory snapshot using the pre-opened file handle into
    /// a 64-byte stack buffer, refreshing `memory.stat` at most once per second.
    #[must_use]
    pub fn sample(&self) -> Option<CgroupMemory> {
        let current_bytes = read_u64_stack(&self.current_file)?;
        let reclaimable_bytes = self.reclaimable_cached();
        Some(CgroupMemory {
            limit_bytes: self.limit_bytes,
            current_bytes,
            reclaimable_bytes,
        })
    }

    /// Returns effective memory pressure in thousandths (`0..=1000`), suitable
    /// for feeding directly into a pressure load shedder.
    #[must_use]
    pub fn pressure_milli(&self) -> u32 {
        let Some(snap) = self.sample() else {
            return 0;
        };
        if snap.limit_bytes == 0 {
            return 1_000;
        }
        let ratio = u128::from(snap.effective_bytes())
            .saturating_mul(1_000)
            / u128::from(snap.limit_bytes);
        u32::try_from(ratio.min(1_000)).unwrap_or(1_000)
    }

    /// Computes an adaptive polling interval clamped to `[10ms, 1s]` that
    /// tightens as effective usage approaches `limit_bytes`.
    #[must_use]
    pub fn recommended_poll_interval(snapshot: CgroupMemory) -> Duration {
        if snapshot.limit_bytes == 0 {
            return MIN_POLL_INTERVAL;
        }
        let headroom = snapshot.limit_bytes.saturating_sub(snapshot.effective_bytes());
        let headroom_milli = u128::from(headroom).saturating_mul(1_000) / u128::from(snapshot.limit_bytes);
        let millis = u64::try_from(headroom_milli).unwrap_or(1_000);
        Duration::from_millis(millis).clamp(MIN_POLL_INTERVAL, MAX_POLL_INTERVAL)
    }

    fn reclaimable_cached(&self) -> u64 {
        let now = Instant::now();
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let needs_refresh = guard
            .last_stat_refresh
            .is_none_or(|prev| now.saturating_duration_since(prev) >= RECLAIMABLE_CACHE_TTL);
        if needs_refresh {
            guard.cached_reclaimable = read_reclaimable(&self.stat_path, self.layout).unwrap_or(0);
            guard.last_stat_refresh = Some(now);
        }
        guard.cached_reclaimable
    }
}

fn read_u64_stack(file: &File) -> Option<u64> {
    let mut buf = [0_u8; 64];
    #[cfg(unix)]
    let n = {
        use std::os::unix::fs::FileExt as _;
        file.read_at(&mut buf, 0).ok()?
    };
    #[cfg(not(unix))]
    let n = {
        use std::io::{Read as _, Seek as _, SeekFrom};
        let mut cloned = file.try_clone().ok()?;
        cloned.seek(SeekFrom::Start(0)).ok()?;
        cloned.read(&mut buf).ok()?
    };
    let text = core::str::from_utf8(&buf[..n]).ok()?.trim();
    text.parse::<u64>().ok()
}

fn read_reclaimable(stat_path: &Path, layout: CgroupLayout) -> Option<u64> {
    let text = std::fs::read_to_string(stat_path).ok()?;
    let mut v2_total = 0_u64;
    let mut v1_hier = 0_u64;
    let mut v1_local = 0_u64;
    let mut saw_hier = false;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(key), Some(val)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Ok(parsed) = val.parse::<u64>() else {
            continue;
        };
        match layout {
            CgroupLayout::V1 => match key {
                "total_active_file" | "total_inactive_file" => {
                    saw_hier = true;
                    v1_hier = v1_hier.saturating_add(parsed);
                }
                "active_file" | "inactive_file" => {
                    v1_local = v1_local.saturating_add(parsed);
                }
                _ => {}
            },
            CgroupLayout::V2 => {
                if matches!(key, "active_file" | "inactive_file" | "slab_reclaimable") {
                    v2_total = v2_total.saturating_add(parsed);
                }
            }
        }
    }
    Some(match layout {
        CgroupLayout::V1 => {
            if saw_hier {
                v1_hier
            } else {
                v1_local
            }
        }
        CgroupLayout::V2 => v2_total,
    })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use super::CgroupMemoryMonitor;
    use crate::cgroup::CgroupMemory;

    fn scratch(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let unique = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("orion-cgmon-{label}-{}-{unique}", std::process::id()))
    }

    fn write(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(path, body).expect("seed fixture");
    }

    #[test]
    fn cached_fd_monitor_observes_live_updates_and_pressure() {
        let root = scratch("live");
        let mount = root.join("sys/fs/cgroup");
        let proc = root.join("proc/self/cgroup");
        write(&proc, "0::app.slice\n");
        write(&mount.join("app.slice/memory.max"), "1000\n");
        write(&mount.join("app.slice/memory.current"), "400\n");
        write(&mount.join("app.slice/memory.stat"), "active_file 100\n");

        let mon = CgroupMemoryMonitor::discover(&proc, &mount).expect("discover monitor");
        assert_eq!(mon.pressure_milli(), 300);

        write(&mount.join("app.slice/memory.current"), "950\n");
        let snap = mon.sample().expect("re-sample via pre-opened fd");
        assert_eq!(snap.effective_bytes(), 850);
        assert_eq!(mon.pressure_milli(), 850);
        assert_eq!(CgroupMemoryMonitor::recommended_poll_interval(snap), Duration::from_millis(150));

        let full = CgroupMemory { limit_bytes: 1000, current_bytes: 1000, reclaimable_bytes: 0 };
        assert_eq!(CgroupMemoryMonitor::recommended_poll_interval(full), Duration::from_millis(10));
        let _ = std::fs::remove_dir_all(&root);
    }
}
