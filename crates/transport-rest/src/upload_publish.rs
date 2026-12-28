//! Atomic durable publication: write to a sibling temporary, sync, rename.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::server::upload::SpoolError;

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
static LAST_PRUNE_BY_DIR: OnceLock<Mutex<BTreeMap<PathBuf, u64>>> = OnceLock::new();

const PRUNE_INTERVAL_SECS: u64 = 600;
const MAX_TRACKED_PRUNE_DIRS: usize = 64;

fn parent_dir(destination: &Path) -> &Path {
    match destination.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn is_publish_temp_name(name: &str) -> bool {
    let Some(middle) = name.strip_prefix(".publish-").and_then(|rest| rest.strip_suffix(".tmp")) else {
        return false;
    };
    let mut parts = middle.split('-');
    matches!((parts.next(), parts.next(), parts.next(), parts.next()), (Some(a), Some(b), Some(c), None)
        if !a.is_empty() && !b.is_empty() && !c.is_empty()
            && a.bytes().all(|byte| byte.is_ascii_digit())
            && b.bytes().all(|byte| byte.is_ascii_digit())
            && c.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Removes abandoned staging files left by terminated processes. Only regular
/// files matching the strict staging naming grammar and older than one hour
/// are unlinked.
pub(crate) fn prune_abandoned_staging_files(parent: &Path) {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    let Some(cutoff) = SystemTime::now().checked_sub(std::time::Duration::from_secs(3600)) else {
        return;
    };
    for entry in entries.flatten() {
        if !is_publish_temp_name(&entry.file_name().to_string_lossy()) {
            continue;
        }
        let path = entry.path();
        let Ok(linked) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if linked.file_type().is_symlink() || !linked.is_file() {
            continue;
        }
        if linked.modified().is_ok_and(|modified| modified < cutoff) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

fn maybe_prune_abandoned_staging_files(parent: &Path) {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
        .max(1);
    let table = LAST_PRUNE_BY_DIR.get_or_init(|| Mutex::new(BTreeMap::new()));
    let should_prune = {
        let mut guard = match table.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(&prev) = guard.get(parent)
            && now_secs.saturating_sub(prev) < PRUNE_INTERVAL_SECS
        {
            false
        } else {
            if guard.len() >= MAX_TRACKED_PRUNE_DIRS && !guard.contains_key(parent) {
                guard.clear();
            }
            guard.insert(parent.to_path_buf(), now_secs);
            true
        }
    };
    if should_prune {
        prune_abandoned_staging_files(parent);
    }
}

struct TempGuard {
    path: std::path::PathBuf,
    armed: bool,
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Writes through `fill` into a fresh sibling temporary, syncs it, and renames
/// it over `destination`, so a failure mid-write never truncates the target.
///
/// # Errors
///
/// Returns [`SpoolError::Publish`] when the temporary cannot be created,
/// written, synced, or renamed into place.
pub(crate) fn publish_atomic<F>(destination: &Path, fill: F) -> Result<(), SpoolError>
where
    F: FnOnce(&mut File) -> Result<(), SpoolError>,
{
    let parent = parent_dir(destination);
    maybe_prune_abandoned_staging_files(parent);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let process = u64::from(std::process::id());
    let mut guard = None;
    let mut output = None;
    for _ in 0..64 {
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".publish-{process}-{stamp}-{sequence}.tmp"));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(handle) => {
                guard = Some(TempGuard { path, armed: true });
                output = Some(handle);
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(SpoolError::Publish),
        }
    }
    let (Some(mut guard), Some(mut output)) = (guard, output) else {
        return Err(SpoolError::Publish);
    };
    fill(&mut output)?;
    if let Ok(existing) = std::fs::symlink_metadata(destination)
        && existing.is_file()
    {
        let _ = output.set_permissions(existing.permissions());
    }
    output.sync_all().map_err(|_error| SpoolError::Publish)?;
    drop(output);
    std::fs::rename(&guard.path, destination).map_err(|_error| SpoolError::Publish)?;
    guard.armed = false;
    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{is_publish_temp_name, publish_atomic};
    use crate::server::upload::SpoolError;

    fn scratch_dir(label: &str) -> std::path::PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let unique = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("orion-publish-{label}-{}-{unique}", std::process::id()))
    }

    #[test]
    fn temp_name_grammar_is_strict() {
        assert!(is_publish_temp_name(".publish-42-1700000000000000000-3.tmp"));
        assert!(!is_publish_temp_name(".publish-42.tmp"));
        assert!(!is_publish_temp_name(".publish-final.tmp"));
        assert!(!is_publish_temp_name("publish-42-1-3.tmp"));
        assert!(!is_publish_temp_name(".publish-42-1-3.tmp.bak"));
    }

    #[test]
    fn publish_replaces_destination_and_leaves_no_temporary() {
        let dir = scratch_dir("ok");
        std::fs::create_dir_all(&dir).expect("seed dir");
        let dest = dir.join("out.bin");
        std::fs::write(&dest, b"previous").expect("seed dest");
        publish_atomic(&dest, |output| {
            output.write_all(b"next").map_err(|_error| SpoolError::Publish)
        })
        .expect("publish succeeds");
        assert_eq!(std::fs::read(&dest).expect("read dest"), b"next");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("list dir")
            .filter_map(Result::ok)
            .collect();
        assert_eq!(leftovers.len(), 1, "only the destination remains");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_fill_keeps_previous_destination() {
        let dir = scratch_dir("fail");
        std::fs::create_dir_all(&dir).expect("seed dir");
        let dest = dir.join("out.bin");
        std::fs::write(&dest, b"previous").expect("seed dest");
        let failed = publish_atomic(&dest, |output| {
            output.write_all(b"partial").map_err(|_error| SpoolError::Publish)?;
            Err(SpoolError::Publish)
        });
        assert!(failed.is_err());
        assert_eq!(std::fs::read(&dest).expect("read dest"), b"previous");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_publishes_to_one_destination_leave_complete_content() {
        let dir = scratch_dir("concurrent");
        std::fs::create_dir_all(&dir).expect("seed dir");
        let dest = dir.join("shared.bin");
        let mut handles = Vec::new();
        for index in 0..8_u8 {
            let dest = dest.clone();
            handles.push(std::thread::spawn(move || {
                let payload = vec![index; 4_096];
                publish_atomic(&dest, |output| {
                    output.write_all(&payload).map_err(|_error| SpoolError::Publish)
                })
                .expect("concurrent publish");
            }));
        }
        for handle in handles {
            handle.join().expect("publish thread");
        }
        let bytes = std::fs::read(&dest).expect("read dest");
        assert_eq!(bytes.len(), 4_096);
        assert!(bytes.iter().all(|byte| *byte == bytes[0]), "content never interleaves");
        let count = std::fs::read_dir(&dir).expect("list dir").filter_map(Result::ok).count();
        assert_eq!(count, 1, "no temporary leftovers");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn publish_preserves_existing_destination_permissions() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("perms");
        std::fs::create_dir_all(&dir).expect("seed dir");
        let dest = dir.join("secret.bin");
        std::fs::write(&dest, b"old").expect("seed dest");
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
        publish_atomic(&dest, |output| {
            output.write_all(b"new").map_err(|_error| SpoolError::Publish)
        })
        .expect("publish succeeds");
        let mode = std::fs::metadata(&dest).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "replacement must preserve existing file mode");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
