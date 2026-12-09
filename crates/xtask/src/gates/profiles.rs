//! Consumer profile checks driven by the shared profile policy.

use std::path::Path;

use super::Step;
use crate::policy::ConsumerProfile;

/// Verifies that every declared consumer profile still compiles.
pub(crate) fn run_profiles(root: &Path, profiles: &[ConsumerProfile]) -> bool {
    if profiles.is_empty() {
        println!("FAIL consumer profiles: no profiles");
        return false;
    }
    let mut passed = true;
    for profile in profiles {
        let feature_list = profile.features.join(",");
        let mut args = vec!["check", "-p", profile.package, "--no-default-features"];
        if !profile.features.is_empty() {
            args.push("--features");
            args.push(&feature_list);
        }
        let steps = [Step {
            cmd: "cargo",
            args: &args,
            envs: &[],
        }];
        passed &= run_profile(profile, &steps, root);
    }
    passed
}

fn run_profile(profile: &ConsumerProfile, steps: &[Step<'_>], root: &Path) -> bool {
    super::run(profile.name, steps, root)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::run_profiles;
    use crate::policy::CONSUMER_PROFILES;

    const EXPECTED_NAMES: [&str; 8] = [
        "web-minimal",
        "standalone-auth",
        "esp32-baremetal",
        "full-mux",
        "esp32-pq",
        "edge-pq-wire",
        "web-pq",
        "server-pq",
    ];

    #[test]
    fn empty_profile_policy_is_a_hard_failure() {
        assert!(!run_profiles(Path::new("."), &[]));
    }

    #[test]
    fn policy_declares_eight_named_consumer_profiles() {
        assert_eq!(CONSUMER_PROFILES.len(), EXPECTED_NAMES.len());
        for (profile, expected) in CONSUMER_PROFILES.iter().zip(EXPECTED_NAMES.iter()) {
            assert_eq!(profile.name, *expected, "consumer profile name and order");
        }
    }
}
