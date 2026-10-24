//! A `vm` case's own changes to the machine, recorded in [`CASE_DIR`] as a
//! topology run records its own (`owned.jsonl`, [`crate::root`]) and undone
//! by `case.teardown`: the fixture's unit and spec, the drop-in that makes
//! `polywan.service` require the fixture (PK8-D13), the installed package
//! (installed-binary path), the native line configurations
//! ([`super::lines`]), PolyWAN's configuration, enablement and start
//! ([`InstalledService::at`]). The record lives beside the fixture's run,
//! not in it: the fixture rebuilds its run at every boot, the case's
//! changes stay. The snapshot's rollback at release undoes everything
//! anyway; the teardown proves the case leaves nothing running.

use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::fixture::{self, Phase, RUN_ID, SPEC_PATH, Spec, State, UNIT, UNIT_PATH};
use super::op;
use crate::installed::{self, InstalledService};
use crate::netns;
use crate::plan::{Family, Node};
use crate::root::{self, Owned};
use crate::topology::{prefix, write_new};
use crate::traffic::ConnResult;
use crate::unit;

/// The case's record.
pub const CASE_DIR: &str = "/var/lib/polywan-testbed/vm-case";
/// The drop-in by which PolyWAN needs the fixture.
pub const REQUIRES_DROPIN: &str = "/etc/systemd/system/polywan.service.d/50-polywan-testbed-fixture.conf";
/// The package's files on the installed-binary path.
const PACKAGED_UNIT: &str = include_str!("../../../../packaging/polywan.service");
const PACKAGED_SYSUSERS: &str = include_str!("../../../../packaging/sysusers.d/polywan.conf");

fn case_dir() -> Result<&'static Path> {
    let dir = Path::new(CASE_DIR);
    fs::create_dir_all(dir).with_context(|| format!("creating {CASE_DIR}"))?;
    Ok(dir)
}

/// Writes `text` to `path` (mode `mode`), its first change recorded.
fn write_recorded(path: &str, text: &str, mode: u32) -> Result<()> {
    let dir = case_dir()?;
    let path = Path::new(path);
    installed::make_dirs(dir, path.parent().context("a file's directory")?)?;
    installed::keep(dir, path)?;
    write_new(path, text, mode)?;
    installed::restorecon(path)
}

/// Makes the case's changes durable before anything else happens: a power
/// cut soon after a write (D8 5) would otherwise find files empty (delayed
/// allocation) and enablement links missing.
pub(crate) fn durable() -> Result<()> {
    netns::host("sync", [] as [&str; 0])?;
    Ok(())
}

/// `systemctl VERB UNIT` recorded in the case's record; an error with the
/// unit's journal when it fails.
fn systemctl(unit: &str, verb: &str) -> Result<()> {
    let out = installed::systemctl_recorded(case_dir()?, unit, &[verb])?;
    if !out.status.success() {
        let journal = netns::host("journalctl", ["--no-pager", "-b", "-n", "60", "-u", unit]).unwrap_or_default();
        bail!(
            "systemctl {verb} {unit}: {}\n{journal}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// `fixture.install`: the fixture's spec and unit written, the unit
/// enabled (it starts at every boot) and started; returns its state once
/// it is ready, or fails with the reason it gave.
pub fn install_fixture(spec: Spec) -> Result<State> {
    write_recorded(SPEC_PATH, &serde_json::to_string_pretty(&spec)?, 0o644)?;
    write_recorded(UNIT_PATH, &fixture::unit_text(), 0o644)?;
    netns::host("systemctl", ["daemon-reload"])?;
    // Ordering and syntax as systemd reads them, before the first start.
    let verify = std::process::Command::new("systemd-analyze")
        .args(["verify", UNIT_PATH])
        .stdin(Stdio::null())
        .output()?;
    // Its findings about other units (the machine's own) do not count.
    let warnings = String::from_utf8_lossy(&verify.stderr);
    let ours: Vec<&str> = warnings
        .lines()
        .filter(|l| l.contains("polywan-testbed-fixture"))
        .collect();
    ensure!(
        ours.is_empty(),
        "systemd-analyze verify {UNIT_PATH}:\n{}",
        ours.join("\n")
    );
    systemctl(UNIT, "enable")?;
    durable()?;
    let started = systemctl(UNIT, "start");
    let state = fixture::read_state();
    if let Err(e) = started {
        let reason = state.and_then(|s| s.reason).unwrap_or_default();
        bail!("the fixture did not start: {reason}\n{e:#}");
    }
    state.context("the fixture started without a state")
}

/// What `fixture.status` reports.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FixtureStatus {
    pub state: Option<State>,
    /// The unit's `ActiveState/SubState`.
    pub unit: String,
}

pub fn fixture_status(_: ()) -> Result<FixtureStatus> {
    Ok(FixtureStatus {
        state: fixture::read_state(),
        unit: unit::active_state(UNIT)?,
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Wait {
    pub timeout_s: u64,
}

/// `fixture.wait`: the fixture's state in this boot once it has left
/// `starting` (after a boot, the unit may still be building).
pub fn fixture_wait(w: Wait) -> Result<State> {
    let boot = op::boot_id()?;
    let deadline = Instant::now() + Duration::from_secs(w.timeout_s);
    loop {
        if let Some(s) = fixture::read_state().filter(|s| s.boot_id == boot && s.phase != Phase::Starting) {
            return Ok(s);
        }
        let active = unit::active_state(UNIT)?;
        ensure!(
            !active.starts_with("failed"),
            "the fixture failed before writing its state ({active})"
        );
        ensure!(
            Instant::now() < deadline,
            "the fixture is not ready {} s into this boot's wait ({active})",
            w.timeout_s
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// How the package goes in: the distribution's package (`.deb` through
/// dpkg), or the installed-binary path (the static binary and the
/// package's unit and sysusers file where the package puts them).
#[derive(Debug, Serialize, Deserialize)]
pub struct Package {
    /// A `.deb` already copied into the guest.
    pub deb: Option<String>,
    /// The static `polywan` binary already copied into the guest.
    pub binary: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Installed {
    /// `deb` or `binary`.
    pub method: String,
    /// `polywan --version`.
    pub version: String,
}

/// `installed.install`. The `.deb` is left to the snapshot's rollback;
/// the installed-binary path's files are recorded and removed at the
/// teardown.
pub fn install_package(p: Package) -> Result<Installed> {
    let method = match (&p.deb, &p.binary) {
        (Some(deb), _) => {
            netns::host("dpkg", ["-i", deb.as_str()]).context("installing the .deb")?;
            "deb"
        }
        (None, Some(bin)) => {
            let dir = case_dir()?;
            installed::keep(dir, Path::new(installed::BINARY))?;
            fs::copy(bin, installed::BINARY).with_context(|| format!("copying {bin}"))?;
            fs::set_permissions(installed::BINARY, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
            installed::restorecon(Path::new(installed::BINARY))?;
            write_recorded("/usr/lib/systemd/system/polywan.service", PACKAGED_UNIT, 0o644)?;
            write_recorded("/usr/lib/sysusers.d/polywan.conf", PACKAGED_SYSUSERS, 0o644)?;
            netns::host("systemd-sysusers", ["polywan.conf"])?;
            netns::host("systemctl", ["daemon-reload"])?;
            "binary"
        }
        (None, None) => bail!("neither a .deb nor a binary to install"),
    };
    durable()?;
    Ok(Installed {
        method: method.into(),
        version: netns::host(installed::BINARY, ["--version"])?.trim().to_owned(),
    })
}

/// `installed.require_fixture`: PolyWAN starts after the fixture and
/// needs it (PK8-D13), from every boot on.
pub fn require_fixture(_: ()) -> Result<()> {
    let dir = case_dir()?;
    let path = Path::new(REQUIRES_DROPIN);
    installed::make_dirs(dir, path.parent().context("drop-in path")?)?;
    installed::record_once(
        dir,
        Owned::DropIn {
            path: path.into(),
            unit: installed::UNIT.into(),
        },
    )?;
    write_new(
        path,
        &format!(
            "# polywan-testbed: PolyWAN starts after the vm level's fixture and needs it.\n[Unit]\nRequires={UNIT}\nAfter={UNIT}\n"
        ),
        0o644,
    )?;
    installed::restorecon(path)?;
    netns::host("systemctl", ["daemon-reload"])?;
    durable()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Configure {
    /// PolyWAN's configuration, for its default path.
    pub config: String,
    /// Enabled, so that it starts at every boot.
    pub enable: bool,
}

/// `installed.configure`: the configuration written, the service enabled
/// if asked, and started (returns once the daemon sent `READY=1`).
pub fn configure(c: Configure) -> Result<()> {
    let s = InstalledService::at(case_dir()?)?;
    s.write_config(&c.config)?;
    if c.enable {
        let out = s.systemctl(&["enable"])?;
        ensure!(
            out.status.success(),
            "systemctl enable {}: {}",
            installed::UNIT,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    durable()?;
    s.start()
}

/// What `installed.status` reports.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceStatus {
    /// `ActiveState/SubState`.
    pub active: String,
    pub main_pid: Option<u32>,
    pub restarts: u64,
    /// `polywan status --json`, when it answers.
    pub status: Option<Value>,
    /// Its error otherwise.
    pub error: Option<String>,
    /// Each family's balancing members (table 1000's devices).
    pub balancing: Vec<(Family, Vec<String>)>,
}

pub fn service_status(_: ()) -> Result<ServiceStatus> {
    let s = InstalledService::at(case_dir()?)?;
    let out = s.cli(&["status", "--json"])?;
    let (status, error) = if out.status.success() {
        (Some(serde_json::from_slice(&out.stdout)?), None)
    } else {
        (None, Some(crate::polywan::output_text(&out)))
    };
    let mut balancing = Vec::new();
    for f in Family::ALL {
        let routes = netns::host("ip", [f.flag(), "route", "show", "table", "1000"]).unwrap_or_default();
        let words: Vec<&str> = routes.split_whitespace().collect();
        let mut devs: Vec<String> = words
            .windows(2)
            .filter(|w| w[0] == "dev")
            .map(|w| w[1].to_owned())
            .collect();
        devs.sort();
        devs.dedup();
        balancing.push((f, devs));
    }
    Ok(ServiceStatus {
        active: s.active_state()?,
        main_pid: s.main_pid()?,
        restarts: s.property("NRestarts")?.parse().unwrap_or(0),
        status,
        error,
        balancing,
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Traffic {
    /// Connections per family.
    pub count: usize,
}

/// `vm.traffic`: TCP connections to the internet's test servers in every
/// family the fixture configures, from the LAN client (the machine itself
/// in host mode): each with its outcome and the uplink the server saw it
/// come from.
pub fn traffic(t: Traffic) -> Result<Vec<(Family, Vec<ConnResult>)>> {
    let spec = fixture::read_spec()?;
    let topo = fixture::topology()?;
    let node = if spec.host { Node::Router } else { Node::Client };
    spec.families()
        .into_iter()
        .map(|f| Ok((f, topo.connect_many(node, f, 4, t.count, false)?)))
        .collect()
}

/// What `case.teardown` leaves.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Teardown {
    /// The record's entries that could not be undone.
    pub errors: Vec<String>,
    /// The fixture's namespaces still present.
    pub namespaces: Vec<String>,
    pub fixture_unit: String,
    pub polywan_unit: String,
}

/// `case.teardown`: the case's record undone, last change first (PolyWAN
/// stopped and back to its earlier configuration and enablement, the
/// drop-in, the lines, the fixture stopped, which destroys its run, and
/// its unit and spec removed).
pub fn teardown(_: ()) -> Result<Teardown> {
    let entries = root::read_record(Path::new(CASE_DIR))?;
    // No entry names a namespace: the run id names none of the machine's.
    let errors = root::undo("vmcase", &entries);
    netns::host("systemctl", ["daemon-reload"])?;
    if errors.is_empty() {
        fs::remove_dir_all(CASE_DIR).with_context(|| format!("removing {CASE_DIR}"))?;
    }
    Ok(Teardown {
        errors,
        namespaces: netns::list()?
            .into_iter()
            .filter(|n| n.starts_with(&prefix(RUN_ID)))
            .collect(),
        fixture_unit: unit::active_state(UNIT)?,
        polywan_unit: unit::active_state(installed::UNIT)?,
    })
}
