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

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Context;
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
        Task::Registries { check } => {
            let root = root();
            let spec = spec::Spec::load(&root.join("SPEC.md"))?;
            let text = registries::Registries::parse(&spec)?.render();
            let path = root.join(registries::OUTPUT);
            if check {
                let committed = fs::read_to_string(&path).unwrap_or_default();
                anyhow::ensure!(
                    committed == text,
                    "{} differs from SPEC.md's tables: run `cargo spec registries`",
                    registries::OUTPUT
                );
                println!("registries: equal to SPEC.md");
                Ok(())
            } else {
                fs::write(&path, text).with_context(|| format!("{}", path.display()))
            }
        }
        Task::Deps => deps::check(&root()),
        Task::Coverage { enforce } => coverage::run(&root(), enforce),
    }
}

/// The workspace's root directory.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
