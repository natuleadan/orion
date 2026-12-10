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

#[test]
fn run_shared_executes_once_and_shares_result() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let flight = Arc::new(orion_runtime::SingleFlight::new());
    let executions = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..16 {
        let flight = Arc::clone(&flight);
        let executions = Arc::clone(&executions);
        handles.push(std::thread::spawn(move || {
            flight.do_call("orders:42", || {
                executions.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(30));
                Ok::<u32, String>(7)
            })
        }));
    }
    for handle in handles {
        assert_eq!(handle.join().expect("thread joined"), Ok(7), "every caller shares the leader result");
    }
    assert_eq!(executions.load(Ordering::SeqCst), 1, "leader executed exactly once");

    // A later call is a new flight (shared execution is not retained as a cache entry).
    let again: Result<u32, String> = flight.do_call("orders:42", || Ok(8));
    assert_eq!(again, Ok(8));
}

#[test]
fn do_call_shares_errors_and_isolates_keys() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let flight = Arc::new(orion_runtime::SingleFlight::new());
    let executions = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..3 {
        let flight = Arc::clone(&flight);
        let executions = Arc::clone(&executions);
        handles.push(std::thread::spawn(move || {
            flight.do_call("orders:fail", || {
                executions.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(20));
                Err::<u32, String>(String::from("backend down"))
            })
        }));
    }
    for handle in handles {
        assert_eq!(
            handle.join().expect("thread joined"),
            Err(String::from("backend down")),
            "every caller shares the leader error"
        );
    }
    assert_eq!(executions.load(Ordering::SeqCst), 1, "failing leader also executes once");

    let other: Result<u32, String> = flight.do_call("orders:other", || Ok(3));
    assert_eq!(other, Ok(3), "different key is an independent flight");
}

#[test]
fn do_call_leader_panic_unblocks_followers_and_cleans_up() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let flight = Arc::new(orion_runtime::SingleFlight::new());
    let executions = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..3 {
        let flight = Arc::clone(&flight);
        let executions = Arc::clone(&executions);
        handles.push(std::thread::spawn(move || {
            flight.do_call("orders:panic", || -> Result<u32, String> {
                executions.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(20));
                panic!("leader exploded");
            })
        }));
    }
    for handle in handles {
        assert!(handle.join().is_err(), "leader and followers all observe the panic");
    }
    assert_eq!(executions.load(Ordering::SeqCst), 1, "panicking leader executed once");

    let recovered: Result<u32, String> = flight.do_call("orders:panic", || Ok(5));
    assert_eq!(recovered, Ok(5), "flight slot is cleaned after a panic");
}
