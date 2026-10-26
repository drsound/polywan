//! The dependency policy of SPEC.md IMPL-2: the daemon depends on the crates
//! IMPL-2 names and on a short list of auxiliary ones, each with its
//! reason; every pre-1.0 crate of the workspace is pinned exactly; the HTTP
//! crates come without their default features and with only the features
//! IMPL-2 gives them.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, bail, ensure};
use serde_json::Value;

use crate::spec::{self, Spec};

/// The crates IMPL-2 names (each must still be named there).
const NAMED: &[&str] = &[
    "tokio",
    "netlink-packet-route",
    "netlink-proto",
    "netlink-sys",
    "rtnetlink",
    "socket2",
    "serde",
    "toml",
    "clap",
    "tracing",
    "hyper",
    "hyper-util",
    "http-body-util",
    "nix",
    "aya",
    "object",
    "zbus",
    "inotify",
    "schemars",
];

/// Further crates the daemon may depend on, with their reason.
const AUXILIARY: &[(&str, &str)] = &[
    ("anyhow", "error context at the command line and startup boundaries"),
    ("futures-channel", "the API's streamed bodies (hyper)"),
    ("futures-util", "the API's streamed bodies (hyper)"),
    ("getrandom", "the instance identifier (FR-EV-2)"),
    ("ipnet", "prefixes in the configuration and the planner"),
    ("netlink-packet-core", "the framing of netlink-packet-route's messages"),
    ("serde_json", "the API's documents (FR-API-5)"),
    ("sha2", "the configuration digest (FR-CFG-7)"),
    ("tracing-subscriber", "the log's output (tracing)"),
];

/// Crates IMPL-2 gives without default features: their allowed features.
const NO_DEFAULTS: &[(&str, &[&str])] = &[
    ("hyper", &["http1", "server", "client"]),
    ("hyper-util", &["tokio"]),
    ("http-body-util", &[]),
    // `proxy`: the properties of NetworkManager's objects (FR-KS-13).
    ("zbus", &["tokio", "proxy"]),
];

/// Features IMPL-2 requires.
const REQUIRED_FEATURES: &[(&str, &[&str])] = &[("socket2", &["all"]), ("nix", &["user", "signal", "fs", "process"])];

/// Dependencies that only build-time features may enable.
const OPTIONAL: &[&str] = &["schemars"];

pub fn check(root: &Path) -> anyhow::Result<()> {
    let impl2 = Spec::load(&root.join("SPEC.md"))?.requirement("IMPL-2")?;
    let named_in_spec: BTreeSet<&str> = spec::ticks(&impl2).into_iter().collect();
    for n in NAMED {
        ensure!(named_in_spec.contains(n), "IMPL-2 no longer names `{n}`: update NAMED");
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--no-deps", "--locked"])
        .arg("--manifest-path")
        .arg(root.join("Cargo.toml"))
        .output()
        .context("cargo metadata")?;
    if !output.status.success() {
        bail!("cargo metadata: {}", String::from_utf8_lossy(&output.stderr));
    }
    let meta: Value = serde_json::from_slice(&output.stdout)?;
    let mut failures = Vec::new();
    for package in meta["packages"].as_array().context("packages")? {
        let pname = package["name"].as_str().unwrap_or_default();
        for d in package["dependencies"].as_array().context("dependencies")? {
            let name = d["name"].as_str().unwrap_or_default();
            let req = d["req"].as_str().unwrap_or_default();
            let kind = d["kind"].as_str().unwrap_or("normal");
            if d.get("path").is_some_and(|p| !p.is_null()) {
                continue;
            }
            if pre_1_0(req) && !(req.starts_with('=') && req.matches('.').count() == 2) {
                failures.push(format!(
                    "{pname}: {kind} dependency {name} {req:?} is pre-1.0: pin it exactly (=x.y.z)"
                ));
            }
            if pname != "polywan" || kind != "normal" {
                continue;
            }
            if !NAMED.contains(&name) && !AUXILIARY.iter().any(|(a, _)| *a == name) {
                failures.push(format!(
                    "polywan: {name} is neither named by IMPL-2 nor an auxiliary crate"
                ));
            }
            let optional = d["optional"].as_bool().unwrap_or(false);
            if OPTIONAL.contains(&name) != optional {
                failures.push(format!(
                    "polywan: {name} must{} be optional",
                    if optional { " not" } else { "" }
                ));
            }
            let features: BTreeSet<&str> = d["features"]
                .as_array()
                .map(|f| f.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if let Some((_, allowed)) = NO_DEFAULTS.iter().find(|(n, _)| *n == name) {
                if d["uses_default_features"].as_bool() != Some(false) {
                    failures.push(format!("polywan: {name} must have default-features = false (IMPL-2)"));
                }
                let extra: Vec<_> = features.iter().filter(|f| !allowed.contains(f)).collect();
                if !extra.is_empty() {
                    failures.push(format!(
                        "polywan: {name} has features {extra:?} that IMPL-2 does not give it"
                    ));
                }
            }
            if let Some((_, required)) = REQUIRED_FEATURES.iter().find(|(n, _)| *n == name) {
                let missing: Vec<_> = required.iter().filter(|f| !features.contains(*f)).collect();
                if !missing.is_empty() {
                    failures.push(format!("polywan: {name} lacks the features {missing:?} of IMPL-2"));
                }
            }
        }
    }
    if failures.is_empty() {
        println!("dependency policy (IMPL-2): ok");
        return Ok(());
    }
    for f in &failures {
        eprintln!("{f}");
    }
    bail!("{} dependency policy failures", failures.len())
}

/// Whether a version requirement selects a pre-1.0 version.
fn pre_1_0(req: &str) -> bool {
    req.trim_start_matches(['=', '^', '~', '>', '<', ' ']).starts_with("0.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_release_requirements() {
        assert!(pre_1_0("^0.30"));
        assert!(pre_1_0("=0.9.0"));
        assert!(!pre_1_0("^1.53"));
        assert!(!pre_1_0("*"));
    }

    #[test]
    fn auxiliary_crates_are_not_named_by_impl2() {
        for (a, _) in AUXILIARY {
            assert!(!NAMED.contains(a), "{a}");
        }
    }
}
