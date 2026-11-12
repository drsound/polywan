//! Cleanup (SPEC.md FR-REC-4, IMPL-7): removes every PolyWAN artifact of the
//! union of the manifest and the configuration, in the reverse order of
//! installation:
//! nftables table, final guard, lookup rules in increasing precedence (each
//! source guard before its source rule), class guards, routes, the group
//! pins, sysctls, and the manifest last.

use anyhow::{Context, Result, anyhow, bail};
use tracing::info;

use crate::config::{Config, FirewallMode};
use crate::netlink::Client;
use crate::nft;
use crate::nftctl;
use crate::observer;
use crate::plan::Layout;
use crate::reconcile;
use crate::state::{Mode, StateDir};
use crate::sysctl;
use crate::system::Scope;
use crate::test_hooks;

pub async fn run(cfg: &Config, state_dir: &StateDir) -> Result<()> {
    // IMPL-6: a manifest this release does not recognise is never used,
    // rewritten or removed: cleanup refuses to run.
    let manifest = state_dir
        .manifest()
        .map_err(|e| anyhow!(crate::state::unrecognised_coded(&e)))?;
    // IMPL-7: the union of the installed layout (the manifest's) and the
    // configured one, each with its own route protocol; teardown removes
    // what both share once.
    let mut layouts = Vec::new();
    let mut managed = cfg.firewall.mode == FirewallMode::Managed;
    if let Some(m) = &manifest {
        // A recognised manifest has a valid mask (IMPL-6).
        if let Some(installed) = m.structure.layout() {
            layouts.push((installed, m.structure.route_protocol));
        }
        managed |= m.structure.firewall_mode == Mode::Managed;
    }
    layouts.push((Layout::of_routing(&cfg.routing), cfg.routing.route_protocol));
    if managed {
        // FR-KS-7: protection ends with the table.
        if cfg.routing.overlay_kill_switch {
            info!("removing the kill switch's filter: nothing is protected from now on");
        }
        test_hooks::step("remove the nftables table").map_err(|e| anyhow!(e))?;
        nftctl::apply(&cfg.firewall.nft_path, &nft::removal())
            .await
            .map_err(|e| anyhow!("removing table inet {}: {e}", nft::TABLE))?;
        info!("removed table inet {}", nft::TABLE);
    }
    let client = Client::new().context("netlink socket")?;
    // The uplinks' devices keep their gateway routes of main out of the
    // view, as the daemon's (design note 9 D2, PK9-F37), identified by the
    // daemon's matcher (Fable PK9-F39).
    let scope = Scope {
        polywan_tables: layouts.iter().map(|(l, _)| l.tables()).collect(),
        identities: crate::identify::blocks_of(cfg),
        ..Default::default()
    };
    let mut system = observer::full(&client, &scope)
        .await
        .map_err(|e| anyhow!("dump: {e}"))?
        .system;
    let ops = reconcile::teardown(&system, &layouts);
    let n = ops.len();
    // Without a pending table there is no nftables step (FR-REC-9).
    // Teardown emits only deletions, each carrying what it deletes (a
    // rule's observed message, a route's own protocol): the protocol given
    // to `execute`, for additions, is unused, and one pass over both
    // layouts keeps every rule before every route (FR-REC-4).
    reconcile::execute(&client, &mut system, &scope, cfg.routing.route_protocol, ops)
        .await
        .map_err(|f| anyhow!("{}: {}", f.op, f.error))?;
    info!(operations = n, "removed PolyWAN's rules and routes");
    // FR-GRP-1, FR-REC-4: every pin, with or without a manifest; files
    // that are not PolyWAN's stay (INV-7).
    test_hooks::step("remove the group pins").map_err(|e| anyhow!(e))?;
    remove_pins(std::path::Path::new(crate::groups::pins::DIR))?;
    test_hooks::step("restore sysctls").map_err(|e| anyhow!(e))?;
    if let Some(m) = &manifest {
        let mut failed = Vec::new();
        for (key, result) in sysctl::restore(m, |_| true, sysctl::read, sysctl::write) {
            match result {
                Ok(()) => info!("restored {}", sysctl::dotted(key)),
                Err(e) => failed.push(format!("{}: {e}", sysctl::dotted(key))),
            }
        }
        // The manifest holds the baselines: it stays until every one is
        // restored, so that cleanup can run again.
        if !failed.is_empty() {
            bail!(
                "restoring sysctls (the manifest is kept; run cleanup again): {}",
                failed.join("; ")
            );
        }
    }
    // FR-REC-4: the checkpoint goes, so that the next start is cold; the
    // drain state, the window record and the email state stay.
    test_hooks::step("remove the state files and the manifest").map_err(|e| anyhow!(e))?;
    state_dir.remove_checkpoint().context("health checkpoint")?;
    state_dir.remove_manifest().context("manifest")
}

/// Removes every PolyWAN pin under `dir` (group links and abandoned test
/// pins), by unlinking: the links detach with their last reference.
pub fn remove_pins(dir: &std::path::Path) -> Result<()> {
    let inv = crate::groups::pins::inventory_at(dir).with_context(|| format!("listing {}", dir.display()))?;
    let mut failed = Vec::new();
    for path in inv.pins.values() {
        if let Err(e) = crate::groups::pins::remove(path) {
            failed.push(format!("{}: {e}", path.display()));
        }
    }
    if !inv.pins.is_empty() && failed.is_empty() {
        info!(pins = inv.pins.len(), "removed the group pins");
    }
    if !failed.is_empty() {
        bail!("removing the group pins: {}", failed.join("; "));
    }
    Ok(())
}
