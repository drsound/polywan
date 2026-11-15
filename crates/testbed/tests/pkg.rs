//! AS-96's upgrade cases that need traffic, overlays and the daemon's state,
//! and AS-97's restart and upgrade under a local session (package 18): the
//! installed package's own `polywan.service`, started by systemd in the
//! router namespace of a namespace topology (the drop-in of
//! [`Topology::installed_service`] for an owned router), configured at the
//! daemon's default path and upgraded from the earlier release by its
//! package manager as an administrator upgrades it (`tests/package/pm.sh`,
//! inside the router namespace like every operation whose scripts can run
//! `polywan cleanup`). The status is read on the package's default sockets
//! ([`Topology::installed_polywan`]).
//!
//! Run only by `tests/package/lifecycle.sh --suite`, one scenario at a time,
//! each on a host that the script's reset left without the package, its
//! configuration or its state; never on systemd 252, which gives a unit
//! with `NetworkNamespacePath=` the host's `/sys`. The environment names
//! the package: `POLYWAN_PKG_FORMAT` (`deb`, `rpm` or `aur`),
//! `POLYWAN_PKG_PACKAGE`, `POLYWAN_PKG_EARLIER` (the same build packaged
//! with a lower version; for the AUR package both built archives) and
//! `POLYWAN_PKG_PM` (pm.sh); each scenario fails without it.
//!
//! The barrier: the `.deb` and the `.rpm` restart a running daemon in the
//! upgrade's own transaction, so a `systemctl` shim first in the maintainer
//! scripts' PATH (rpm resets PATH: its `_install_script_path`) logs every
//! call and holds the transaction at `try-restart polywan.service`, either
//! before the restart ([`Barrier::Pause`]: the earlier daemon still runs,
//! the new binary is on disk) or between the restart's stop and its start
//! ([`Barrier::Split`]). The AUR package restarts nothing: the scenario
//! does what its administrator does after the upgrade, at the same points.
//!
//! The earlier release is the same build as the package under test, so the
//! new binary is told apart by its file: the upgrade replaces
//! `/usr/bin/polywan` with a new inode and unlinks the earlier one, which
//! the running daemon still executes.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use testbed::installed::{self, InstalledService};
use testbed::plan::{Family, Node, TCP_PORT, Tunnel, Uplink, tunnel_of};
use testbed::polywan::{self, HealthSpec, Polywan, output_text};
use testbed::{Options, Outcome, Topology};

#[macro_use]
mod common;
use common::*;

/// The topology without line C: the package's cases need no PPPoE (nor
/// its server on the test host).
fn topology() -> Topology {
    build_with(Options {
        pppoe: false,
        ..Options::default()
    })
}

/// The registered service of the scenarios (a system unit file: the
/// generator writes drop-ins for units by name).
const SVC: &str = "pkgsvc.service";
const SVC_UNIT: &str = "/run/systemd/system/pkgsvc.service";
/// The handshake's drop-in that the generator writes for it.
const GENERATED: &str = "/run/systemd/generator/pkgsvc.service.d/polywan-attach.conf";
/// A local policy sending its sockets through B; terminal, so that its
/// handshake fails closed: the service starts only once attached.
const SVC_POLICY: &str =
    "[[policy]]\nname = \"svc\"\nscope = \"local\"\nunit = \"pkgsvc.service\"\nuplink = \"b\"\nfallback = \"block\"\n";
const STATE: &str = "/var/lib/polywan";
const RUNTIME: &str = "/run/polywan";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Deb,
    Rpm,
    Aur,
}

/// The package under test, from lifecycle.sh's environment.
struct Pkg {
    format: Format,
    package: PathBuf,
    earlier: PathBuf,
    pm: PathBuf,
}

impl Pkg {
    fn from_env() -> Result<Pkg> {
        let var = |k: &str| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .with_context(|| {
                    format!("{k} is not set: these scenarios run under tests/package/lifecycle.sh --suite")
                })
        };
        let format = match var("POLYWAN_PKG_FORMAT")?.to_str() {
            Some("deb") => Format::Deb,
            Some("rpm") => Format::Rpm,
            Some("aur") => Format::Aur,
            other => bail!("POLYWAN_PKG_FORMAT: {other:?} is not deb, rpm or aur"),
        };
        Ok(Pkg {
            format,
            package: var("POLYWAN_PKG_PACKAGE")?,
            earlier: var("POLYWAN_PKG_EARLIER")?,
            pm: var("POLYWAN_PKG_PM")?,
        })
    }

    fn word(&self) -> &'static str {
        match self.format {
            Format::Deb => "deb",
            Format::Rpm => "rpm",
            Format::Aur => "aur",
        }
    }

    /// pm.sh's operation `op args...` in the router namespace, with `shim`
    /// (a directory) first in the maintainer scripts' PATH.
    fn command(&self, t: &Topology, shim: Option<&Path>, op: &str, args: &[&Path]) -> Command {
        let mut c = in_router(t, "bash");
        c.args(["-c", r#". "$1"; shift; "$@""#, "sh"])
            .arg(&self.pm)
            .arg(op)
            .args(args)
            .env("FORMAT", self.word())
            .env("WORK", t.dir())
            .stdin(Stdio::null());
        if let Some(s) = shim {
            let path = std::env::var("PATH").unwrap_or_default();
            c.env("PM_SHIM", s).env("PATH", format!("{}:{path}", s.display()));
        }
        c
    }

    /// pm.sh's `op args...`, which must succeed; its output.
    fn run(&self, t: &Topology, op: &str, args: &[&Path]) -> Result<String> {
        let out = self
            .command(t, None, op, args)
            .output()
            .with_context(|| format!("pm.sh {op}"))?;
        ensure!(
            out.status.success(),
            "pm.sh {op} failed ({}): {}",
            out.status,
            output_text(&out)
        );
        Ok(output_text(&out))
    }

    /// pm.sh's `op`, true when it succeeds (a predicate: `pm_known`).
    fn holds(&self, t: &Topology, op: &str) -> Result<bool> {
        Ok(self.command(t, None, op, &[]).output()?.status.success())
    }
}

/// `program` in the router namespace by `nsenter --net`: unlike `ip netns
/// exec`, the host's mounts stay (its `/sys`, with the BPF file system that
/// holds PolyWAN's pinned group links, and no `/etc` entries), as for the
/// package operations of lifecycle.sh.
fn in_router(t: &Topology, program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut c = Command::new("nsenter");
    c.arg(format!("--net=/run/netns/{}", t.router().name())).arg(program);
    c
}

/// Where the shim holds the transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Barrier {
    /// Before the restart: the earlier daemon runs, the new binary is on
    /// disk.
    Pause,
    /// Between the restart's stop (its `ExecStopPost=` included) and its
    /// start.
    Split,
}

/// The `systemctl` shim of a transaction ([`Case::transition_at`]): its
/// directory, and its files in the run directory.
struct Shim {
    dir: PathBuf,
    paused: PathBuf,
    release: PathBuf,
    log: PathBuf,
}

impl Shim {
    fn write(t: &Topology, barrier: Barrier) -> Result<Shim> {
        let real = ["/usr/bin/systemctl", "/bin/systemctl"]
            .into_iter()
            .find(|p| Path::new(p).exists())
            .context("no systemctl")?;
        let dir = t.dir().join("shim");
        fs::create_dir_all(&dir)?;
        let s = Shim {
            paused: t.dir().join("shim-paused"),
            release: t.dir().join("shim-release"),
            log: t.dir().join("shim.log"),
            dir,
        };
        for f in [&s.paused, &s.release] {
            let _ = fs::remove_file(f);
        }
        let (paused, release, log) = (s.paused.display(), s.release.display(), s.log.display());
        let hold = format!(": >{paused}\n\twhile [ ! -e {release} ]; do sleep 0.1; done");
        let held = match barrier {
            Barrier::Pause => hold,
            Barrier::Split => format!("{real} stop polywan.service\n\t{hold}\n\texec {real} start polywan.service"),
        };
        let script = format!(
            "#!/bin/sh\necho \"$*\" >>{log}\ncase \" $* \" in\n*\" try-restart polywan.service \"*)\n\t{held}\n\t;;\nesac\nexec {real} \"$@\"\n"
        );
        let path = s.dir.join("systemctl");
        fs::write(&path, script)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        Ok(s)
    }
}

/// A package operation running in the background, held by the shim:
/// released and waited for (killed after two minutes) when dropped, so
/// that a failing scenario never leaves the package manager waiting.
struct Running {
    child: Child,
    release: PathBuf,
    out: PathBuf,
}

impl Running {
    /// Waits until the shim holds the transaction; fails if the operation
    /// ends first, or after 90 s.
    fn wait_paused(&mut self, paused: &Path) -> Result<()> {
        let start = Instant::now();
        while !paused.exists() {
            if let Some(status) = self.child.try_wait()? {
                bail!(
                    "the package operation ended ({status}) before the shim held it:\n{}",
                    fs::read_to_string(&self.out).unwrap_or_default()
                );
            }
            ensure!(
                start.elapsed() < Duration::from_secs(90),
                "the shim did not hold the transaction within 90 s"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    /// Releases the transaction and returns its output, which must say it
    /// succeeded.
    fn finish(mut self) -> Result<String> {
        fs::write(&self.release, "")?;
        let start = Instant::now();
        let status = loop {
            if let Some(s) = self.child.try_wait()? {
                break s;
            }
            ensure!(
                start.elapsed() < Duration::from_secs(300),
                "the package operation did not end within 300 s"
            );
            std::thread::sleep(Duration::from_millis(100));
        };
        let out = fs::read_to_string(&self.out).unwrap_or_default();
        ensure!(status.success(), "the package operation failed ({status}):\n{out}");
        Ok(out)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = fs::write(&self.release, "");
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(120) {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A scenario's installed package: the release it started from installed,
/// the service in the run's router namespace, the view on its daemon.
struct Case<'t> {
    t: &'t Topology,
    pkg: Pkg,
    svc: InstalledService,
    f: Polywan,
}

impl<'t> Case<'t> {
    /// The earlier release installed (the upgrade cases).
    fn new(t: &'t Topology) -> Result<Case<'t>> {
        Case::from(t, false)
    }

    /// The package under test installed, or the earlier release.
    fn from(t: &'t Topology, package: bool) -> Result<Case<'t>> {
        let pkg = Pkg::from_env()?;
        ensure!(
            !pkg.holds(t, "pm_known")? && !Path::new("/etc/polywan").exists() && !Path::new(STATE).exists(),
            "polywan is installed or configured on this host: lifecycle.sh's reset runs before each scenario"
        );
        let file = if package { &pkg.package } else { &pkg.earlier };
        pkg.run(t, "pm_install", &[file])?;
        Ok(Case {
            svc: t.installed_service()?,
            f: t.installed_polywan()?,
            pkg,
            t,
        })
    }

    fn write_config(&self, text: &str) -> Result<()> {
        self.svc.write_config(text)
    }

    /// Starts the daemon and waits for its first application.
    fn start(&mut self) -> Result<()> {
        self.f.mark_log();
        self.svc.start()?;
        self.f.wait_installed(self.t)
    }

    fn pid(&self) -> Result<u32> {
        self.svc.main_pid()?.context("polywan.service has no main process")
    }

    /// `file` installed over the installed release (an upgrade, or a
    /// downgrade to the earlier release), the transaction held at
    /// `barrier` while `at` runs; for the AUR package, the administrator's
    /// restart after it (a stop and a start for [`Barrier::Split`]), `at`
    /// at the same point. The daemon's start is not waited for: the
    /// scenario says what it expects. Returns the package manager's
    /// output.
    fn transition_at(
        &mut self,
        file: &Path,
        barrier: Barrier,
        at: impl FnOnce(&mut Case<'t>) -> Result<()>,
    ) -> Result<String> {
        let op = if file == self.pkg.earlier {
            "pm_downgrade"
        } else {
            "pm_install"
        };
        if self.pkg.format == Format::Aur {
            let out = self.pkg.run(self.t, op, &[file])?;
            if barrier == Barrier::Split {
                self.svc.stop()?;
            }
            at(self)?;
            self.f.mark_log();
            let verb = if barrier == Barrier::Split { "start" } else { "restart" };
            let r = self.svc.systemctl(&[verb])?;
            eprintln!("systemctl {verb} polywan: {}{}", r.status, output_text(&r));
            return Ok(out);
        }
        let shim = Shim::write(self.t, barrier)?;
        let out = self.t.dir().join("pm.out");
        let log = fs::File::create(&out)?;
        let child = self
            .pkg
            .command(self.t, Some(&shim.dir), op, &[file])
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()
            .with_context(|| format!("pm.sh {op}"))?;
        let mut running = Running {
            child,
            release: shim.release.clone(),
            out,
        };
        running.wait_paused(&shim.paused)?;
        let r = at(self);
        self.f.mark_log();
        let out = running.finish()?;
        r?;
        let calls = fs::read_to_string(&shim.log).unwrap_or_default();
        ensure!(
            calls.contains("try-restart polywan.service"),
            "the shim saw no restart: {calls}"
        );
        Ok(out)
    }

    /// The upgrade to the package under test, held at `barrier`.
    fn upgrade_at(&mut self, barrier: Barrier, at: impl FnOnce(&mut Case<'t>) -> Result<()>) -> Result<String> {
        let package = self.pkg.package.clone();
        self.transition_at(&package, barrier, at)
    }

    /// `file` installed, the daemon restarted (by the transaction, or by
    /// the AUR package's administrator) and its desired state applied.
    fn transition(&mut self, file: &Path) -> Result<String> {
        let before = self.pid()?;
        let out = self.transition_at(file, Barrier::Pause, |_| Ok(()))?;
        let after = self.pid()?;
        ensure!(after != before, "the daemon was not restarted ({before}):\n{out}");
        self.f.wait_installed(self.t)?;
        Ok(out)
    }

    fn upgrade(&mut self) -> Result<String> {
        let package = self.pkg.package.clone();
        self.transition(&package)
    }

    /// What each format's upgrade says: nothing from the `.deb` and the
    /// `.rpm`, which restart the daemon, the restart's remedy from the AUR
    /// package, which leaves it running (DIST-1).
    fn assert_upgrade_output(&self, out: &str) {
        if self.pkg.format == Format::Aur {
            assert!(
                out.contains("restart the service to use the new version"),
                "the AUR package says a restart applies the new version:\n{out}"
            );
        } else {
            assert!(
                !out.lines().any(|l| l.starts_with("polywan:")),
                "nothing reported:\n{out}"
            );
        }
    }

    /// The registered service's unit, in the router namespace: its main
    /// process first connects to two test servers (its result in
    /// `pkgsvc.json`), then sleeps; the manager reloaded, so that the
    /// generator writes its handshake.
    fn service_unit(&self) -> Result<()> {
        let out = self.t.dir().join("pkgsvc.json");
        let dsts = servers(Family::V4, 1, 2, TCP_PORT).join(" ");
        let text = format!(
            "[Service]\nNetworkNamespacePath=/run/netns/{}\nExecStart=/bin/sh -c '{} agent connect --count 2 --timeout-ms 2000 {dsts} >{out}.tmp && mv {out}.tmp {out}; exec sleep infinity'\n",
            self.t.router().name(),
            self.t.agent_bin().display(),
            out = out.display()
        );
        fs::write(SVC_UNIT, text)?;
        testbed::netns::host("systemctl", ["daemon-reload"])?;
        let generated = fs::read_to_string(GENERATED).with_context(|| format!("the generator wrote no {GENERATED}"))?;
        ensure!(
            generated.contains(&format!("{} attach --unit {SVC} --fail-closed", installed::BINARY)),
            "the generated handshake: {generated}"
        );
        Ok(())
    }

    /// (Re)starts the registered service, which starts only once attached
    /// (its handshake fails closed), and checks that its main process's
    /// first connections left through B.
    fn restart_service(&self, when: &str) -> Result<()> {
        let out = self.t.dir().join("pkgsvc.json");
        let _ = fs::remove_file(&out);
        let r = Command::new("systemctl").args(["restart", SVC]).output()?;
        ensure!(
            r.status.success(),
            "{when}: {SVC} did not start: {}\n{}",
            output_text(&r),
            testbed::netns::host("journalctl", ["-q", "--no-pager", "-o", "cat", "-n", "30", "-u", SVC])
                .unwrap_or_default()
        );
        self.t.wait_for(
            "the service's connections",
            Duration::from_secs(10),
            || Ok(out.exists()),
        )?;
        let r: Vec<testbed::ConnResult> = serde_json::from_str(&fs::read_to_string(&out)?)?;
        ensure!(
            !r.is_empty()
                && r.iter()
                    .all(|c| c.outcome == Outcome::Ok && c.uplink() == Some(Uplink::B)),
            "{when}: the service's first connections left through B: {r:?}"
        );
        self.wait_attached(when)
    }

    /// Waits until the status shows the registered service attached.
    fn wait_attached(&self, when: &str) -> Result<()> {
        self.f
            .wait_status(
                self.t,
                &format!("{when}: {SVC} attached"),
                Duration::from_secs(10),
                |s| attachment(s).is_some_and(|a| a.starts_with("attached")),
            )
            .map(drop)
            .with_context(|| {
                format!(
                    "status: {}",
                    self.f.status().map(|s| s["groups"].to_string()).unwrap_or_default()
                )
            })
    }
}

impl Drop for Case<'_> {
    /// The services stopped, and PolyWAN's objects removed by `cleanup`:
    /// those of the router namespace go with it, but its pinned group links
    /// live in the host's BPF file system. The ownership record removes
    /// the configuration and the drop-in afterwards.
    fn drop(&mut self) {
        let _ = testbed::netns::host("systemctl", ["stop", SVC]);
        let _ = fs::remove_file(SVC_UNIT);
        let _ = self.svc.stop();
        if Path::new(installed::CONFIG).exists() {
            let _ = in_router(self.t, installed::BINARY).arg("cleanup").output();
        }
        let _ = testbed::netns::host("systemctl", ["daemon-reload"]);
        let _ = testbed::netns::host("systemctl", ["reset-failed", installed::UNIT, SVC]);
    }
}

/// The registered service's attachment in the status.
fn attachment(s: &serde_json::Value) -> Option<String> {
    s["groups"]["services"]["entries"]
        .as_array()?
        .iter()
        .find(|v| v["unit"] == SVC)
        .and_then(|v| v["attachment"].as_str().map(str::to_owned))
}

fn inode(path: &str) -> Result<u64> {
    Ok(fs::metadata(path).with_context(|| path.to_owned())?.ino())
}

/// The upgrade replaced the binary that process `pid` executes: a new
/// inode at its path, the earlier one unlinked (so that every later
/// execution of the path runs the new file).
fn replaced_under(pid: u32, earlier: u64) -> Result<()> {
    let now = inode(installed::BINARY)?;
    ensure!(now != earlier, "{} is still inode {earlier}", installed::BINARY);
    let exe = fs::read_link(format!("/proc/{pid}/exe"))?;
    ensure!(
        exe.to_string_lossy().ends_with(" (deleted)"),
        "the earlier daemon {pid} executes {}",
        exe.display()
    );
    Ok(())
}

/// Whether every connection succeeded through WireGuard tunnel 1.
fn through_tunnel(r: &[testbed::ConnResult]) -> bool {
    !r.is_empty()
        && r.iter().all(|c| {
            c.outcome == Outcome::Ok && c.observed.map(|o| tunnel_of(o.ip())) == Some(Some(Tunnel::Wireguard(1)))
        })
}

fn assert_through_tunnel(t: &Topology, fam: Family, when: &str) -> Result<()> {
    let dsts = servers(fam, 1, 3, TCP_PORT);
    t.wait_for(
        &format!("{when}: {fam} through the tunnel"),
        Duration::from_secs(20),
        || {
            Ok(through_tunnel(&t.connect_to(
                Node::Client,
                &dsts,
                3,
                false,
                Duration::from_secs(2),
            )?))
        },
    )
    .map(drop)
}

/// The kill switch's stages are installed.
fn stages_installed(t: &Topology) -> bool {
    t.router().sh("nft list chain inet polywan ks_post").is_ok()
}

/// AS-96: an upgrade with a registered service restarted after the
/// payload's replacement and before the daemon's restart: at the barrier
/// the earlier daemon still runs while the new binary is on disk; the
/// service's handshake, which the generator wrote for the installed binary
/// (failing closed), attaches it through the earlier daemon before its main
/// process sends traffic; after the daemon's restart (the transaction's,
/// or the AUR package's administrator's) the service is still attached
/// and the next start attaches it through the new daemon.
#[test]
#[ignore = "needs root, systemd and the package: run by tests/package/lifecycle.sh --suite"]
fn as96_a_service_restarted_mid_upgrade_attaches_through_the_earlier_daemon() -> Result<()> {
    let t = topology();
    let mut c = Case::new(&t)?;
    c.write_config(&polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "",
        SVC_POLICY,
    ))?;
    c.service_unit()?;
    c.start()?;
    c.restart_service("before the upgrade")?;
    let (earlier, binary) = (c.pid()?, inode(installed::BINARY)?);
    let out = c.upgrade_at(Barrier::Pause, |c| {
        assert_eq!(c.pid()?, earlier, "the earlier daemon runs at the barrier");
        replaced_under(earlier, binary)?;
        c.restart_service("at the barrier")
    })?;
    c.assert_upgrade_output(&out);
    let now = c.pid()?;
    ensure!(now != earlier, "the daemon was restarted");
    c.f.wait_installed(&t)?;
    c.wait_attached("after the daemon's restart")?;
    c.restart_service("after the upgrade")?;
    Ok(())
}

/// The daemon's configuration with flow offload on, IPv4 over A and B.
fn offload_config() -> String {
    polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "flow_offload = \"on\"", "")
}

/// A forwarded flow running, offloaded into PolyWAN's flowtable.
fn offloaded_flow(t: &Topology) -> Result<testbed::traffic::Flow> {
    let flow = t.start_flow(
        Node::Client,
        testbed::plan::server(Family::V4, 1),
        Duration::from_millis(100),
    )?;
    t.wait_for("an offloaded connection", Duration::from_secs(10), || {
        Ok(conntrack(t)?.iter().any(|e| e.offloaded()))
    })?;
    Ok(flow)
}

/// AS-96: an upgrade while offload is active: the restart's stop runs the
/// new binary's `remove-offload` (`ExecStopPost=`, after the payload's
/// replacement), so the flowtable is gone before the start, which installs
/// it again; the next stop removes it with the new binary too.
#[test]
#[ignore = "needs root, systemd and the package: run by tests/package/lifecycle.sh --suite"]
fn as96_offload_objects_are_removed_by_the_new_binary() -> Result<()> {
    let t = topology();
    let mut c = Case::new(&t)?;
    c.write_config(&offload_config())?;
    c.start()?;
    ensure!(flowtable_exists(&t)?, "the flowtable before the upgrade");
    let _flow = offloaded_flow(&t)?;
    let (earlier, binary) = (c.pid()?, inode(installed::BINARY)?);
    let out = c.upgrade_at(Barrier::Split, |c| {
        ensure!(netns_exited(earlier), "the earlier daemon stopped");
        ensure!(
            inode(installed::BINARY)? != binary,
            "the payload replaced before the stop"
        );
        ensure!(
            !flowtable_exists(c.t)?,
            "the stop's ExecStopPost= (the new binary) removed the flowtable"
        );
        Ok(())
    })?;
    c.assert_upgrade_output(&out);
    c.f.wait_installed(&t)?;
    ensure!(flowtable_exists(&t)?, "the flowtable after the upgrade");
    let _flow = offloaded_flow(&t)?;
    c.svc.stop()?;
    ensure!(!flowtable_exists(&t)?, "the next stop removed the flowtable");
    Ok(())
}

fn netns_exited(pid: u32) -> bool {
    testbed::netns::exited(pid)
}

/// AS-96: an upgrade while offload is active and the earlier daemon dies
/// (SIGKILL) after the payload's replacement: only the new binary's
/// `ExecStopPost=` can remove the earlier daemon's offload objects (the
/// earlier binary's file is unlinked); the restart's start, held by a test
/// `ExecStartPre=`, finds them gone; then the daemon installs them again.
#[test]
#[ignore = "needs root, systemd and the package: run by tests/package/lifecycle.sh --suite"]
fn as96_offload_objects_of_a_killed_earlier_daemon_are_removed_by_the_new_binary() -> Result<()> {
    let t = topology();
    let mut c = Case::new(&t)?;
    c.write_config(&offload_config())?;
    c.start()?;
    let _flow = offloaded_flow(&t)?;
    let (earlier, binary) = (c.pid()?, inode(installed::BINARY)?);
    let hold = t.dir().join("start-held");
    let released = t.dir().join("start-release");
    let dropin = Path::new("/etc/systemd/system/polywan.service.d/zz-pkg-hold.conf");
    let out = c.upgrade_at(Barrier::Pause, |c| {
        replaced_under(earlier, binary)?;
        ensure!(flowtable_exists(c.t)?, "the earlier daemon's flowtable at the barrier");
        // The automatic restart's start held before its main process (`+`:
        // outside the sandbox, which would hide the run directory's
        // writes).
        fs::write(
            dropin,
            format!(
                "[Service]\nExecStartPre=+/bin/sh -c ': >{h}; while [ ! -e {r} ]; do sleep 0.1; done'\n",
                h = hold.display(),
                r = released.display()
            ),
        )?;
        testbed::netns::host("systemctl", ["daemon-reload"])?;
        // A crash of the main process alone: killing the unit's whole
        // control group can also hit the `ExecStopPost=` that systemd
        // starts at once (seen on systemd 257; docs/troubleshooting.md).
        testbed::netns::host(
            "systemctl",
            ["kill", "--kill-whom=main", "--signal=KILL", installed::UNIT],
        )?;
        let r =
            c.t.wait_for("the restart held at its start", Duration::from_secs(30), || {
                Ok(hold.exists())
            });
        let gone = flowtable_exists(c.t).map(|e| !e);
        let state = c.svc.active_state().unwrap_or_default();
        let journal = testbed::netns::host(
            "journalctl",
            [
                "-q",
                "--no-pager",
                "-o",
                "short-monotonic",
                "--since",
                "-1min",
                "-u",
                installed::UNIT,
            ],
        )
        .unwrap_or_default();
        let _ = fs::remove_file(dropin);
        testbed::netns::host("systemctl", ["daemon-reload"])?;
        fs::write(&released, "")?;
        r?;
        ensure!(
            gone?,
            "the flowtable outlived the killed daemon ({state}):\n{journal}\n{}",
            c.f.log()
                .lines()
                .rev()
                .take(40)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n")
        );
        c.t.wait_for("the held start completed", Duration::from_secs(30), || {
            Ok(c.svc.active_state()? == "active/running")
        })?;
        Ok(())
    })?;
    c.assert_upgrade_output(&out);
    ensure!(!netns_exited(c.pid()?), "running after the upgrade");
    c.f.wait_installed(&t)?;
    ensure!(flowtable_exists(&t)?, "the flowtable after the upgrade");
    c.svc.stop()?;
    ensure!(!flowtable_exists(&t)?, "the next stop removed the flowtable");
    Ok(())
}

/// AS-96: upgrades under traffic with a WireGuard overlay carrying it, in
/// both families: with the kill switch on, then off (a downgrade to the
/// earlier release and an upgrade again); the long flows through the
/// tunnel continue across each restart (warm adoption, the files
/// compatible) and nothing of the tunnel's traffic leaves directly.
#[test]
#[ignore = "needs root, systemd and the package: run by tests/package/lifecycle.sh --suite"]
fn as96_upgrades_under_vpn_traffic_never_send_it_directly() -> Result<()> {
    let t = topology();
    let mut c = Case::new(&t)?;
    let config = |ks: bool| overlay_config(&Family::ALL, &["wg0"], &format!("overlay_kill_switch = {ks}"), "");
    c.write_config(&config(true))?;
    c.start()?;
    wg_quick(&t, Family::V4, Some(1))?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(15))?;
    for fam in Family::ALL {
        assert_through_tunnel(&t, fam, "before the upgrade")?;
    }
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    let flows = Family::ALL
        .iter()
        .map(|f| t.start_flow(Node::Client, testbed::plan::server(*f, 4), Duration::from_millis(100)))
        .collect::<Result<Vec<_>>>()?;
    let out = c.upgrade()?;
    c.assert_upgrade_output(&out);
    for fam in Family::ALL {
        assert_through_tunnel(&t, fam, "after the upgrade with the kill switch")?;
    }
    // The kill switch off.
    c.write_config(&config(false))?;
    let r = c.svc.systemctl(&["reload"])?;
    ensure!(r.status.success(), "reload: {}", output_text(&r));
    t.wait_for("the kill switch's stages removed", Duration::from_secs(10), || {
        Ok(!stages_installed(&t))
    })?;
    let earlier = c.pkg.earlier.clone();
    c.transition(&earlier)?;
    let out = c.upgrade()?;
    c.assert_upgrade_output(&out);
    for fam in Family::ALL {
        assert_through_tunnel(&t, fam, "after the upgrade without the kill switch")?;
    }
    std::thread::sleep(Duration::from_secs(1));
    no_server_traffic(&egress.since(&mark)?, "the tunnel's traffic across the upgrades");
    for r in flows.into_iter().map(|f| f.stop()).collect::<Result<Vec<_>>>()? {
        assert!(
            r.observed.map(|o| tunnel_of(o.ip())) == Some(Some(Tunnel::Wireguard(1))),
            "the flow ran in wg0: {r:?}"
        );
        assert!(
            r.continuous(Duration::from_secs(3)),
            "warm adoption, no interruption: {r:?}"
        );
    }
    Ok(())
}

/// The data files of IMPL-5, by kind word (the files' header), directory
/// and name. The launch records are entries of the attachment record
/// (§12.5), not a file of their own; the runtime record of the state
/// directory's path is the locator, not a data file.
const DATA_FILES: [(&str, &str, &str); 8] = [
    ("window", STATE, ::polywan::state::WINDOW),
    ("overlays", STATE, ::polywan::state::OVERLAYS),
    ("drain", STATE, ::polywan::state::DRAIN),
    ("email", STATE, "email"),
    ("run", STATE, ::polywan::state::RUN),
    ("health", STATE, ::polywan::state::CHECKPOINT),
    ("attachment", RUNTIME, "attachments.json"),
    ("clock", RUNTIME, "clock"),
];

/// The discard diagnostic of each data file of [`DATA_FILES`], by kind
/// word: the text before the file's path; the path follows, then ":
/// format 9".
fn discard_diagnostic(word: &str) -> &'static str {
    match word {
        "window" => "window record discarded: ",
        "overlays" => "the overlay record is not used: ",
        "drain" => "drain state discarded: ",
        "email" => "the email state has another format and was discarded: ",
        "run" => "run record discarded: ",
        "health" => "the health checkpoint is ignored (",
        "attachment" => "the attachment record is not used: ",
        "clock" => "clock record discarded: ",
        _ => unreachable!("{word}"),
    }
}

/// Fresh connections from the client to a test server of each family,
/// a round every 200 ms until `stop`: protected traffic made while the
/// daemon restarts (the egress capture holds its packets), and their
/// results; `ready` is set once a round of both families completed. A
/// connection that fails is a result; the agent failing ends it with the
/// error.
fn probe_until(t: &Topology, stop: &AtomicBool, ready: &AtomicBool) -> Result<Vec<testbed::ConnResult>> {
    let mut all = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        for fam in Family::ALL {
            let dst = servers(fam, 5, 1, TCP_PORT);
            all.extend(t.connect_to(Node::Client, &dst, 1, false, Duration::from_millis(500))?);
        }
        ready.store(true, Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(all)
}

/// AS-96: an upgrade with every data file of another format (written at
/// the barrier between the restart's stop and its start, format 9 in
/// each header), B drained, A's IPv4 gateway retained beside an
/// undeclared VPN's default route, traffic of both families running
/// through the overlay under the kill switch and fresh connections made
/// throughout: each file is discarded with one log line naming it and the
/// format, the drain state's naming B, which starts undrained; A's
/// retention may end (`gateway_lost`, the checkpoint discarded); none of
/// the tunnel's traffic leaves directly, and fresh connections go through
/// the tunnel again after the start. The configuration uses every
/// feature whose file the start reads (an overlay, email, a registered
/// service).
#[test]
#[ignore = "needs root, systemd and the package: run by tests/package/lifecycle.sh --suite"]
fn as96_data_files_of_another_format_are_discarded_at_the_upgrade() -> Result<()> {
    let fam = Family::V4;
    // As m8's: no line C (an undeclared VPN-type interface with a default
    // route) and no IPv6 leak sink.
    let t = build_with(Options {
        pppoe: false,
        ipv6_leak_sink: false,
        ..Options::default()
    });
    let mut c = Case::new(&t)?;
    wg_quick(&t, fam, Some(1))?;
    // The undeclared VPN whose default route will hide A's (m8's AS-83
    // under the kill switch): OpenVPN connected before PolyWAN starts,
    // keeping its device across the restarts that the kill switch's block
    // of its transport causes.
    let pki = testbed::vpn::OvpnPki::new()?;
    let _server = t.start_openvpn_server(1, &pki)?;
    let _client = t.openvpn_client(
        &_server,
        &pki,
        &testbed::vpn::OvpnClient {
            ifname: "vpn0".to_owned(),
            endpoint: fam,
            routes: testbed::vpn::OvpnRoutes::None,
            persist_tun: true,
            ..testbed::vpn::OvpnClient::default()
        },
    )?;
    let email = email(
        "router@example.com",
        &["admin@example.com"],
        "sendmail = \"/usr/bin/true\"\n",
    );
    c.write_config(&overlay_config(
        &Family::ALL,
        &["wg0"],
        "overlay_kill_switch = true",
        &format!("{SVC_POLICY}{email}"),
    ))?;
    c.service_unit()?;
    c.start()?;
    c.restart_service("before the upgrade")?;
    t.wait_wireguard_handshake("wg0", Duration::from_secs(15))?;
    let out = c.f.drain("b", true, false)?;
    ensure!(out.status.success(), "drain b: {}", output_text(&out));
    // A's gateway retained: the VPN's steps (its server's host route
    // through A, A's default deleted, its own default) replace A's default
    // in the main table (FR-DISC-3), the line's DHCP client paused so that
    // it does not put A's back.
    let r = t.router();
    t.dhcp_pause(Uplink::A)?;
    let gw = gateway(&t, fam, Uplink::A)?;
    ensure!(!gw.is_empty(), "A has a default route");
    r.ip(&format!(
        "route add {}/32 via {gw} dev wana",
        testbed::plan::ovpn_endpoint(1, fam)
    ))?;
    r.ip(&format!("route del default via {gw} dev wana"))?;
    r.ip("route add default dev vpn0")?;
    c.f.wait_path_where(&t, "a", fam, "ready, gateway retained", Duration::from_secs(5), |p| {
        p["ready"] == true && p["gateway_origin"] == "retained"
    })
    .with_context(|| {
        format!(
            "A: {}",
            c.f.status()
                .map(|s| polywan::path(&s, "a", fam).to_string())
                .unwrap_or_default()
        )
    })?;
    for f in Family::ALL {
        assert_through_tunnel(&t, f, "before the upgrade")?;
    }
    let flows = t.start_flows(
        Node::Client,
        Family::ALL
            .into_iter()
            .flat_map(|f| (1..3).map(move |n| testbed::plan::server(f, n))),
        Duration::from_millis(100),
    )?;
    let mut egress = t.capture_uplinks()?;
    let mark = egress.mark()?;
    let mut written = Vec::new();
    let (stop, ready) = (AtomicBool::new(false), AtomicBool::new(false));
    let (out, probes) = std::thread::scope(|scope| {
        let prober = scope.spawn(|| probe_until(&t, &stop, &ready));
        // The upgrade begins once the prober made a round of both families.
        let first = t.wait_for("a first round of fresh connections", Duration::from_secs(10), || {
            Ok(ready.load(Ordering::Relaxed) || prober.is_finished())
        });
        if first.is_err() || prober.is_finished() {
            stop.store(true, Ordering::Relaxed);
            return (None, prober.join().expect("the prober"));
        }
        let out = c.upgrade_at(Barrier::Split, |_| {
            for (word, dir, name) in DATA_FILES {
                let path = Path::new(dir).join(name);
                let existing = fs::read(&path).ok();
                // The body after a header, kept; the drain state names B.
                let body = match (word, &existing) {
                    ("drain", _) => b"{\"drained\":[\"b\"]}".to_vec(),
                    (_, Some(text)) => match text.iter().position(|b| *b == b'\n') {
                        Some(i) if text.starts_with(b"polywan ") => text[i + 1..].to_vec(),
                        _ => text.clone(),
                    },
                    (_, None) => b"{}".to_vec(),
                };
                let mut text = format!("polywan {word} 2 9\n").into_bytes();
                text.extend_from_slice(&body);
                fs::write(&path, &text).with_context(|| format!("writing {}", path.display()))?;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
                eprintln!(
                    "fixture {}: {}",
                    path.display(),
                    if existing.is_some() {
                        "the daemon's, rewritten"
                    } else {
                        "new"
                    }
                );
                written.push((word, path));
            }
            Ok(())
        });
        // Until the daemon serves again: the prober's last rounds follow the
        // start.
        let _ = c.f.wait_settled(&t);
        stop.store(true, Ordering::Relaxed);
        (Some(out), prober.join().expect("the prober"))
    });
    let probes = probes?;
    c.assert_upgrade_output(&out.context("the prober made no round of both families before the upgrade")??);
    c.f.wait_settled(&t)?;
    let log = c.f.log();
    for (word, path) in &written {
        let diagnostic = format!("{}{}: format 9", discard_diagnostic(word), path.display());
        let lines: Vec<&str> = log.lines().filter(|l| l.contains(&diagnostic)).collect();
        assert_eq!(
            lines.len(),
            1,
            "{} discarded with one line ({diagnostic}):\n{log}",
            path.display()
        );
        eprintln!("{}: {}", path.display(), lines[0]);
    }
    assert!(
        log.contains("every uplink starts undrained (b were drained)"),
        "the drained uplink named:\n{log}"
    );
    let s = c.f.status()?;
    let b = s["uplinks"]
        .as_array()
        .and_then(|u| u.iter().find(|u| u["name"] == "b"))
        .with_context(|| format!("no uplink b in the status: {s}"))?;
    assert_eq!(b["drained"], false, "B starts undrained: {b}");
    eprintln!("A after the upgrade: {}", polywan::path(&s, "a", fam));
    // Fresh protected connections after the start, and across it: what
    // succeeded went through the tunnel.
    for f in Family::ALL {
        assert_through_tunnel(&t, f, "after the upgrade")?;
    }
    for f in Family::ALL {
        ensure!(
            probes.iter().any(|p| p.dst.is_ipv4() == (f == Family::V4)),
            "no fresh {f} connection was tried across the upgrade"
        );
    }
    let ok: Vec<_> = probes.iter().filter(|p| p.outcome == Outcome::Ok).collect();
    assert!(
        ok.iter()
            .all(|p| p.observed.map(|o| tunnel_of(o.ip())) == Some(Some(Tunnel::Wireguard(1)))),
        "fresh connections across the upgrade went through the tunnel: {ok:?}"
    );
    eprintln!(
        "fresh connections across the upgrade: {} through the tunnel, {} failed",
        ok.len(),
        probes.len() - ok.len()
    );
    std::thread::sleep(Duration::from_secs(1));
    no_server_traffic(&egress.since(&mark)?, "the tunnel's traffic across the upgrade");
    for r in flows.into_iter().map(|f| f.stop()).collect::<Result<Vec<_>>>()? {
        // Interruptions are allowed; what ran, ran in the tunnel.
        assert!(
            r.observed.map(|o| tunnel_of(o.ip())) == Some(Some(Tunnel::Wireguard(1))),
            "the flow ran in wg0: {r:?}"
        );
        eprintln!("flow across the discards: {r:?}");
    }
    Ok(())
}

/// AS-96: a downgrade with a manifest of a later format (its header's
/// format raised at the barrier between the stop and the start): the
/// earlier release's start stops with exit status 78 and the clean-start
/// procedure, and is not restarted (`RestartPreventExitStatus=78`); the
/// transaction succeeds, the `.deb` and the `.rpm` saying that the daemon
/// did not start again. Following the procedure starts it.
#[test]
#[ignore = "needs root, systemd and the package: run by tests/package/lifecycle.sh --suite"]
fn as96_a_downgrade_with_a_later_manifest_stops_with_the_clean_start_procedure() -> Result<()> {
    let t = topology();
    let mut c = Case::from(&t, true)?;
    c.write_config(&polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", ""))?;
    c.start()?;
    let manifest = Path::new(STATE).join(::polywan::state::MANIFEST);
    let earlier = c.pkg.earlier.clone();
    let out = c.transition_at(&earlier, Barrier::Split, |_| {
        let text = fs::read_to_string(&manifest)?;
        let (header, body) = text.split_once('\n').context("the manifest's header")?;
        ensure!(header == "polywan manifest 2 1", "the manifest's header: {header}");
        fs::write(&manifest, format!("polywan manifest 2 2\n{body}"))?;
        Ok(())
    })?;
    if c.pkg.format != Format::Aur {
        assert!(
            out.contains("did not start again after the upgrade"),
            "the transaction says the daemon did not start again:\n{out}"
        );
    }
    t.wait_for("the start refused", Duration::from_secs(30), || {
        Ok(c.svc.active_state()?.starts_with("failed"))
    })?;
    assert_eq!(c.svc.property("ExecMainStatus")?, "78");
    let clean = ::polywan::state::clean_start(&manifest);
    assert!(c.f.log().contains(&clean), "the clean-start procedure:\n{}", c.f.log());
    // Beyond RestartSec=5s: no restart.
    std::thread::sleep(Duration::from_secs(8));
    assert_eq!(c.svc.active_state()?, "failed/failed");
    assert_eq!(c.svc.property("NRestarts")?, "0");
    // The procedure: the file moved out, cleanup, a start.
    fs::rename(&manifest, t.dir().join("manifest.json"))?;
    let out = in_router(&t, installed::BINARY).arg("cleanup").output()?;
    ensure!(out.status.success(), "cleanup: {}", output_text(&out));
    testbed::netns::host("systemctl", ["reset-failed", installed::UNIT])?;
    c.start()?;
    Ok(())
}

/// A private network on A's link in each family (FR-KS-12): provider A
/// holds its first address, the router only an on-link route through
/// wana (m5's).
fn private_on_a(t: &Topology) -> Result<()> {
    t.ns(Node::IspA).ip("addr add 10.71.0.1/24 dev wan")?;
    t.ns(Node::IspA).ip("addr add fd71::1/64 dev wan nodad")?;
    t.router().ip("route add 10.71.0.0/24 dev wana")?;
    t.router().ip("-6 route add fd71::/64 dev wana")?;
    Ok(())
}

/// The private host and its network in `fam`.
fn private_host(fam: Family) -> (&'static str, &'static str) {
    match fam {
        Family::V4 => ("10.71.0.1", "10.71.0.0/24"),
        Family::V6 => ("fd71::1", "fd71::/64"),
    }
}

/// Whether the running kernel is one of those that see a new interval set
/// empty while they commit a ruleset (Linux 7.0 to 7.2, m5's).
fn set_commit_bug() -> bool {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut v = release.trim().split(['.', '-']).map(|n| n.parse::<u32>().ok());
    matches!((v.next().flatten(), v.next().flatten()), (Some(7), Some(0..=2)))
}

/// AS-97 (the package's cell), in both families: the kill switch with the
/// local network allowed, a long-lived TCP connection from the router to
/// port 445 of the private on-link host (the transport of an SMB session),
/// one for the restart and one for the upgrade with `on_shutdown =
/// "keep"` (the default), each exchanging before the operation: the filter
/// and its exception stay while the daemon is stopped, and the same
/// connection exchanges throughout, within the continuity bound. On Linux
/// 7.0 to 7.2 a start can reset it (a kernel defect, m5's
/// `set_commit_bug`), which is reported per operation, not failed; the
/// kernel's release is printed.
#[test]
#[ignore = "needs root, systemd and the package: run by tests/package/lifecycle.sh --suite"]
fn as97_a_local_session_survives_the_restart_and_the_upgrade() -> Result<()> {
    let t = topology();
    let mut c = Case::new(&t)?;
    private_on_a(&t)?;
    let _servers = serve_in(&t, Node::IspA)?;
    c.write_config(&overlay_config(
        &Family::ALL,
        &["wg0"],
        "overlay_kill_switch = true\noverlay_kill_switch_allow_local_network = true",
        "",
    ))?;
    c.start()?;
    c.f.wait_status(&t, "the local networks allowed", Duration::from_secs(5), |s| {
        // A's local networks, as m5's `local_of` reads them.
        Family::ALL.iter().all(|f| {
            s["kill_switch"]["local_networks"]
                .as_array()
                .and_then(|v| v.iter().find(|l| l["uplink"] == "a"))
                .and_then(|l| l["families"][f.to_string().as_str()]["allowed"]["entries"].as_array())
                .is_some_and(|e| e.iter().any(|p| p == private_host(*f).1))
        })
    })?;
    eprintln!(
        "kernel {}",
        fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
    );
    for op in ["restart", "upgrade"] {
        // Live before the operation: each flow has exchanged its first
        // message once started.
        let sessions = Family::ALL
            .iter()
            .map(|f| {
                let dst = std::net::SocketAddr::new(private_host(*f).0.parse()?, testbed::plan::TCP_PORT_SMB);
                Ok((*f, t.start_flow_to(Node::Router, dst, Duration::from_millis(100))?))
            })
            .collect::<Result<Vec<_>>>()?;
        std::thread::sleep(Duration::from_millis(500));
        if op == "restart" {
            c.svc.stop()?;
            assert!(stages_installed(&t), "keep: the filter stays while stopped");
            std::thread::sleep(Duration::from_millis(500));
            c.start()?;
        } else {
            let out = c.upgrade_at(Barrier::Split, |c| {
                ensure!(stages_installed(c.t), "keep: the filter stays during the upgrade");
                std::thread::sleep(Duration::from_millis(500));
                Ok(())
            })?;
            c.assert_upgrade_output(&out);
            c.f.wait_installed(&t)?;
        }
        std::thread::sleep(Duration::from_secs(1));
        for (fam, session) in sessions {
            let r = session.stop()?;
            if set_commit_bug() && r.errno == Some(104) {
                eprintln!("{op}: the {fam} session was reset at a start (Linux 7.0 to 7.2): {r:?}");
                continue;
            }
            assert!(
                r.continuous(Duration::from_secs(2)),
                "{op}: the same {fam} connection throughout: {r:?}"
            );
            eprintln!(
                "{op}: the {fam} session continuous ({} exchanges, longest gap {} ms)",
                r.received, r.max_gap_ms
            );
        }
    }
    Ok(())
}
