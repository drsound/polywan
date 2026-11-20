//! Helpers shared by the kernel tests, which run under `unshare -n`.

// Each test binary uses part of them.
#![allow(dead_code)]

use std::process::{Child, Command};
use std::time::{Duration, Instant};

/// Refuses to run in the initial network namespace.
pub fn private_netns() {
    let own = std::fs::read_link("/proc/self/ns/net").expect("own netns");
    let init = std::fs::read_link("/proc/1/ns/net").expect("netns of pid 1 (needs root)");
    assert_ne!(
        own, init,
        "refusing to change the initial network namespace; run under `unshare -n`"
    );
}

/// A line for the operator that libtest does not capture (a passing
/// test's `eprintln!` is shown only on failure): a skip, a part left out.
pub fn notice(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// Runs a shell command and asserts that it succeeds.
pub fn sh(cmd: &str) {
    let ok = Command::new("sh").args(["-c", cmd]).status().expect("sh").success();
    assert!(ok, "{cmd}");
}

/// Starts `unshare -n sleep 120` and returns once it is in its own network
/// namespace: until then, its pid still names the caller's.
pub fn unshared_sleeper() -> Child {
    let child = Command::new("unshare")
        .args(["-n", "sleep", "120"])
        .spawn()
        .expect("unshare");
    let own = std::fs::read_link("/proc/self/ns/net").expect("own netns");
    let deadline = Instant::now() + Duration::from_secs(5);
    while std::fs::read_link(format!("/proc/{}/ns/net", child.id())).is_ok_and(|ns| ns == own) {
        assert!(Instant::now() < deadline, "unshare -n did not enter a namespace in 5 s");
        std::thread::sleep(Duration::from_millis(10));
    }
    child
}
