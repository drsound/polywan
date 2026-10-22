//! Checks of PolyWAN against SPEC.md, run by the gates (tests/gate.sh):
//! the registries generated from its tables (§14.4), the dependency policy
//! (IMPL-2), the coverage of its scenarios, codes and metrics. It does not depend on the daemon, so that the registries can
//! be regenerated whatever state the daemon's code is in. Never part of a
//! release binary.

#![forbid(unsafe_code)]

mod coverage;
mod deps;
mod registries;
mod spec;

use std::path::{Path, PathBuf};

use clap::Parser;

#[derive(Parser)]
enum Task {
    /// Generate the registries from SPEC.md; with --check, fail if the
    /// committed file differs.
    Registries {
        #[arg(long)]
        check: bool,
    },
    /// Check the dependency policy of IMPL-2.
    Deps,
    /// Report the scenarios and codes no test covers and the metrics not
    /// produced yet; with --enforce, fail on them (§14.4).
    Coverage {
        #[arg(long)]
        enforce: bool,
    },
}

fn main() -> anyhow::Result<()> {
    match Task::parse() {
        Task::Registries { check } => registries::run(&root(), check),
        Task::Deps => deps::check(&root()),
        Task::Coverage { enforce } => coverage::run(&root(), enforce),
    }
}

/// The workspace's root directory.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
