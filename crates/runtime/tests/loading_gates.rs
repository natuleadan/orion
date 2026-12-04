//! Single-flight and cgroup discovery gates.

use std::io::Write as _;

use orion_runtime::{SingleFlight, read_cgroup_limit};

#[test]
fn single_flight_collapses_concurrent_loads() {
    let flight = SingleFlight::new();
    assert!(flight.try_acquire("orders:42"), "first wins");
    assert!(!flight.try_acquire("orders:42"), "second waits");
    assert_eq!(flight.in_flight_count(), 1, "one in flight");
    assert!(flight.try_acquire("orders:43"), "other key wins");
    flight.release("orders:42");
    assert!(flight.try_acquire("orders:42"), "winner released");
}

#[test]
fn cgroup_limit_reads_max_and_sized_files() {
    let dir = std::env::temp_dir();
    let max_path = dir.join("orion_cgroup_max_test");
    let sized_path = dir.join("orion_cgroup_sized_test");
    let missing_path = dir.join("orion_cgroup_missing_test");
    std::fs::write(&max_path, "max\n").expect("write max");
    std::fs::write(&sized_path, "64 KiB\n").expect("write sized");
    let _ = std::fs::remove_file(&missing_path);
    assert_eq!(read_cgroup_limit(&max_path), Some(u64::MAX), "max");
    assert_eq!(read_cgroup_limit(&sized_path), Some(65_536), "sized");
    assert_eq!(read_cgroup_limit(&missing_path), None, "missing");
    let mut broken = std::fs::File::create(&sized_path).expect("rewrite");
    writeln!(broken, "broken").expect("write broken");
    assert_eq!(read_cgroup_limit(&sized_path), None, "broken");
    let _ = std::fs::remove_file(&max_path);
    let _ = std::fs::remove_file(&sized_path);
}
