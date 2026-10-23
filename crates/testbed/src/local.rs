//! Local processes of the host under test, run as other users in their own
//! control groups (SPEC.md §14.2, host mode).
//!
//! Tests of per-user and per-cgroup routing need processes that belong to a
//! user and to a cgroup the way a login session's or a service's do. The
//! harness keeps them under one cgroup root per run:
//!
//! - where systemd is PID 1 it owns the cgroup hierarchy and delegates only
//!   subtrees, so the root is the cgroup of a transient unit
//!   `polywan-testbed-<run>.service` started with `Delegate=yes`
//!   (`sleep infinity` keeps it alive); its `cgroup.subtree_control` is
//!   empty, so its children may hold processes;
//! - without systemd (the virtual machine of the minimum environment) the
//!   root is a top-level cgroup `polywan-testbed-<run>` created directly
//!   (the hierarchy is mounted at `/run/polywan-testbed-cgroup2` if the
//!   guest mounted none).
//!
//! The root is recorded in the run directory; teardown stops the unit, then
//! kills and removes what is left of the subtree ([`teardown_cgroups`]).

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::netns;
use crate::plan::Node;
use crate::topology::{Topology, write_new};

/// A local user and, optionally, the control group its processes join.
#[derive(Clone, Debug)]
pub struct Local {
    pub uid: u32,
    pub gid: u32,
    /// Path of the cgroup relative to the run's cgroup root, for example
    /// `user.slice/user-1000.slice/session-1.scope`.
    pub cgroup: Option<String>,
}

/// The file of the run directory that records the run's cgroup root.
const ROOT_RECORD: &str = "cgroup-root";

/// Where the harness mounts the cgroup2 hierarchy when nothing has.
const FALLBACK_MOUNT: &str = "/run/polywan-testbed-cgroup2";

/// Whether systemd is PID 1, and so owns the cgroup hierarchy.
fn systemd_is_init() -> bool {
    Path::new("/run/systemd/system").exists()
}

fn unit_name(run_id: &str) -> String {
    format!("polywan-testbed-{run_id}")
}

/// The mount point of the cgroup2 hierarchy, from `/proc/self/mountinfo`
/// (field 5 is the mount point; the filesystem type follows the ` - `
/// separator).
fn cgroup2_mount() -> Result<PathBuf> {
    let text = fs::read_to_string("/proc/self/mountinfo").context("reading /proc/self/mountinfo")?;
    for line in text.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        if right.split_whitespace().next() != Some("cgroup2") {
            continue;
        }
        if let Some(mount) = left.split_whitespace().nth(4) {
            // Spaces in mount points are escaped as \040.
            return Ok(PathBuf::from(mount.replace("\\040", " ")));
        }
    }
    bail!("no cgroup2 hierarchy is mounted")
}

impl Topology {
    /// The run's cgroup root, created on first use and recorded in the run
    /// directory (`cgroup-root`), where teardown finds it.
    fn cgroup_root(&self) -> Result<PathBuf> {
        let record = self.dir().join(ROOT_RECORD);
        if let Some(root) = fs::read_to_string(&record).ok().filter(|r| !r.is_empty()) {
            return Ok(PathBuf::from(root));
        }
        let mount = match cgroup2_mount() {
            Ok(m) => m,
            // A minimal guest without systemd may mount no cgroup2 at all:
            // mount one where nothing else looks (left mounted, it serves
            // later runs).
            Err(_) if !systemd_is_init() => {
                fs::create_dir_all(FALLBACK_MOUNT)?;
                netns::host("mount", ["-t", "cgroup2", "cgroup2", FALLBACK_MOUNT])?;
                PathBuf::from(FALLBACK_MOUNT)
            }
            Err(e) => return Err(e),
        };
        let unit = unit_name(self.run_id());
        // Recorded before anything is created, so that teardown undoes a
        // creation that fails halfway (an empty record: only the unit).
        let direct = mount.join(&unit);
        let pending = if systemd_is_init() {
            PathBuf::new()
        } else {
            direct.clone()
        };
        write_record(&record, &pending)?;
        let root = if systemd_is_init() {
            netns::host(
                "systemd-run",
                [
                    "--unit",
                    &unit,
                    "--property=Delegate=yes",
                    "--collect",
                    "--quiet",
                    "sleep",
                    "infinity",
                ],
            )?;
            let mut group = String::new();
            self.wait_for(&format!("the control group of {unit}"), Duration::from_secs(5), || {
                group = netns::host("systemctl", ["show", "-P", "ControlGroup", &format!("{unit}.service")])?
                    .trim()
                    .to_owned();
                Ok(!group.is_empty())
            })?;
            mount.join(group.trim_start_matches('/'))
        } else {
            fs::create_dir_all(&direct).with_context(|| format!("creating {}", direct.display()))?;
            direct
        };
        write_record(&record, &root)?;
        Ok(root)
    }

    /// Creates (if needed) the cgroup `path` below the run's cgroup root and
    /// returns its directory. The path is relative and has no `..`.
    pub fn cgroup(&self, path: &str) -> Result<PathBuf> {
        for c in Path::new(path).components() {
            if !matches!(c, Component::Normal(_) | Component::CurDir) {
                bail!("cgroup path {path:?} must be relative and without `..`");
            }
        }
        let dir = self.cgroup_root()?.join(path);
        fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        Ok(dir)
    }

    /// A command that runs `program` in the namespace of `node` as the local
    /// user, in its cgroup. The caller appends the program's arguments.
    ///
    /// A host-side `sh -c` first writes its own pid to the cgroup's
    /// `cgroup.procs` and then becomes `ip netns exec ... setpriv ...`: the
    /// cgroup is joined from the host side because `ip netns exec` remounts
    /// `/sys`, which hides the cgroup mount, and the membership survives the
    /// exec. Every value reaches the script as a positional parameter, never
    /// as script text.
    pub fn command_as(&self, node: Node, local: &Local, program: &str) -> Result<Command> {
        let procs = match &local.cgroup {
            Some(c) => self.cgroup(c)?.join("cgroup.procs"),
            None => PathBuf::new(),
        };
        let mut c = Command::new("sh");
        c.arg("-c")
            .arg(
                r#"procs=$1; ns=$2; uid=$3; gid=$4; prog=$5; shift 5
if [ -n "$procs" ]; then echo $$ > "$procs" || exit 125; fi
exec ip netns exec "$ns" setpriv --reuid="$uid" --regid="$gid" --clear-groups -- "$prog" "$@""#,
            )
            .arg("sh")
            .arg(procs)
            .arg(self.ns(node).name())
            .arg(local.uid.to_string())
            .arg(local.gid.to_string())
            .arg(program);
        Ok(c)
    }

    /// Spawns a long-running process as the local user with stdout and
    /// stderr appended to `log`.
    pub fn spawn_as(&self, node: Node, local: &Local, program: &str, args: &[&str], log: &Path) -> Result<Child> {
        let mut c = self.command_as(node, local, program)?;
        c.args(args);
        netns::logged(&mut c, log)?;
        c.spawn()
            .with_context(|| format!("spawning {program} as uid {}", local.uid))
    }
}

/// Stops the run's delegated unit, then kills the processes left in the
/// recorded cgroup root (without systemd, or a unit that did not stop) and
/// removes the directories, bottom-up. Called by `destroy` after the
/// namespaces' processes are killed; a run that never used a cgroup has no
/// record and nothing is done.
pub(crate) fn teardown_cgroups(run_id: &str, run_dir: &Path) -> Result<()> {
    let record = run_dir.join(ROOT_RECORD);
    let Ok(meta) = fs::symlink_metadata(&record) else {
        return Ok(());
    };
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        bail!("{} is not a root-owned file only root can write", record.display());
    }
    let unit = unit_name(run_id);
    if systemd_is_init() && netns::host("systemctl", ["stop", &format!("{unit}.service")]).is_err() {
        // Failing to stop a unit that does not exist is fine; any other
        // failure keeps the record for a retry.
        let state = netns::host("systemctl", ["show", "-P", "LoadState", &format!("{unit}.service")])?;
        if state.trim() != "not-found" {
            bail!("{unit}.service did not stop ({})", state.trim());
        }
    }
    let root = PathBuf::from(fs::read_to_string(&record)?);
    if root.as_os_str().is_empty() || !root.exists() {
        return Ok(());
    }
    // Only the run's own cgroup is killed and removed, whatever the record
    // says: a real directory (no link anywhere on its path) of the cgroup2
    // hierarchy, named after this run.
    let name = root.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let canonical = fs::canonicalize(&root)?;
    if canonical != root
        || !cgroup2_mount().is_ok_and(|m| canonical.starts_with(m))
        || (name != unit && name != format!("{unit}.service"))
    {
        bail!(
            "{} does not name this run's cgroup: {}",
            record.display(),
            root.display()
        );
    }
    let kill_file = root.join("cgroup.kill");
    if kill_file.exists() {
        let _ = fs::write(&kill_file, "1");
    } else {
        for pid in cgroup_pids(&root) {
            let _ = netns::host("kill", ["-KILL", &pid.to_string()]);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match remove_tree(&root) {
            Ok(()) => return Ok(()),
            Err(e) if Instant::now() > deadline => {
                return Err(e).with_context(|| format!("removing cgroup {}", root.display()));
            }
            Err(_) => sleep(Duration::from_millis(50)),
        }
    }
}

/// Replaces the cgroup record atomically: a failure leaves the earlier one.
fn write_record(record: &Path, root: &Path) -> Result<()> {
    let next = record.with_extension("new");
    write_new(&next, &root.to_string_lossy(), 0o644)?;
    fs::rename(&next, record).with_context(|| format!("replacing {}", record.display()))
}

/// The pids listed in every `cgroup.procs` of a cgroup subtree.
fn cgroup_pids(dir: &Path) -> Vec<u32> {
    let mut pids: Vec<u32> = fs::read_to_string(dir.join("cgroup.procs"))
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|p| p.parse().ok())
        .collect();
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            pids.extend(cgroup_pids(&e.path()));
        }
    }
    pids
}

/// Removes a cgroup subtree with `rmdir`, children first (a cgroup
/// directory cannot be emptied with `remove_dir_all`).
fn remove_tree(dir: &Path) -> std::io::Result<()> {
    for e in fs::read_dir(dir)?.flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            remove_tree(&e.path())?;
        }
    }
    match fs::remove_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}
