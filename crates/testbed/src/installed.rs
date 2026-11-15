//! The installed package's `polywan.service` (the `vm` level, package 8).
//!
//! In a virtual machine the daemon under test is the package as installed:
//! the package's own unit, started by systemd in the root network
//! namespace, reading the case's configuration from the daemon's default
//! path, [`CONFIG`]. For fault injection the binary of the same revision
//! built with the test hooks is copied to [`INSTRUMENTED`] and a drop-in
//! replaces only the executable of the unit's `ExecStart=`, `ExecReload=`
//! and `ExecStopPost=` and adds the hooks' `Environment=`, so that the shipped
//! package stays free of test features (SPEC.md §14.1).
//!
//! The package lifecycle's cases (`crates/testbed/tests/pkg.rs`, AS-96) drive
//! the same unit in a run's own router namespace instead: a drop-in sets
//! `NetworkNamespacePath=` to it, binds the router's `/etc` entries as `ip
//! netns exec` mounts them, and appends the daemon's output to the run's
//! `daemon.log`; the unit is otherwise the package's.
//!
//! Every change is recorded in the run's ownership record ([`crate::root`]):
//! the run's teardown stops the service it started, removes the drop-ins and
//! the binary, and puts the configuration back as it found it.

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output, Stdio};

use anyhow::{Context, Result, bail, ensure};

use crate::netns;
use crate::root::{self, Owned, RouterNs};
use crate::topology::{Topology, remove_file, write_new};
use crate::unit::{self, quote};

/// The unit the package installs.
pub const UNIT: &str = "polywan.service";
/// The daemon's default configuration file, which the packaged
/// `ExecStart=/usr/bin/polywan run` reads.
pub const CONFIG: &str = "/etc/polywan/config.toml";
/// The installed binary, for the CLI.
pub const BINARY: &str = "/usr/bin/polywan";
/// Where the instrumented binary goes.
pub const INSTRUMENTED: &str = "/usr/local/libexec/polywan-test/polywan";
/// The drop-in that runs it; last in name order, so that it wins.
pub const DROPIN: &str = "/etc/systemd/system/polywan.service.d/zz-polywan-testbed.conf";
/// The drop-in that runs the unit in a run's own router namespace.
pub const ROUTER_DROPIN: &str = "/etc/systemd/system/polywan.service.d/zz-polywan-testbed-router.conf";

/// The package's service, driven by a case. Every value is a path or a
/// command, so that each phase of a case (a separate process) can make
/// its own.
pub struct InstalledService {
    /// The run directory: its ownership record and the backups.
    dir: PathBuf,
}

impl Topology {
    /// The installed service of this run's router: in the machine's root
    /// namespace ([`RouterNs::Root`]), where systemd starts it, or in the
    /// run's own router namespace ([`RouterNs::Own`]), where the drop-in
    /// [`ROUTER_DROPIN`] puts it (the manager reloaded). The unit must be
    /// stopped: one running would stay in the namespace it runs in.
    pub fn installed_service(&self) -> Result<InstalledService> {
        let s = InstalledService {
            dir: self.dir().to_owned(),
        };
        match self.options().router {
            RouterNs::Root => {}
            RouterNs::Own => s.put_in_router(self)?,
            RouterNs::Process(_) => bail!("the installed service runs in the root namespace or in its own router"),
        }
        Ok(s)
    }
}

impl InstalledService {
    /// The installed service recording its changes in `dir` (created if
    /// absent), apart from any topology run: the `vm` level's case
    /// directory, which outlives the fixture's runs across boots
    /// ([`crate::machine::fixture`]).
    pub fn at(dir: &Path) -> Result<InstalledService> {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        Ok(InstalledService { dir: dir.to_owned() })
    }

    /// The drop-in [`ROUTER_DROPIN`] for `t`'s own router namespace,
    /// recorded first: the run's teardown stops the unit before removing
    /// it.
    fn put_in_router(&self, t: &Topology) -> Result<()> {
        ensure!(
            unit::property(UNIT, "ActiveState")? != "active",
            "{UNIT} runs already: it would stay in its namespace"
        );
        let log = unit::plain(&t.dir().join("daemon.log"))?;
        let mut text = format!(
            "# polywan-testbed: the installed unit in the run's router namespace.\n[Service]\nNetworkNamespacePath=/run/netns/{}\n",
            t.router().name()
        );
        text += &t.router_etc_binds()?;
        let _ = writeln!(text, "StandardOutput=append:{log}\nStandardError=append:{log}");
        let path = Path::new(ROUTER_DROPIN);
        self.make_dirs(path.parent().context("drop-in path")?)?;
        self.record_once(Owned::RouterDropIn {
            path: path.into(),
            unit: UNIT.into(),
        })?;
        write_new(path, &text, 0o644)?;
        netns::host("systemctl", ["daemon-reload"])?;
        Ok(())
    }

    /// Writes the case's configuration to [`CONFIG`] (root-owned; mode
    /// 0644, or the mode of the file it replaces).
    pub fn write_config(&self, text: &str) -> Result<()> {
        let path = Path::new(CONFIG);
        self.make_dirs(path.parent().context("configuration path")?)?;
        let mode = fs::metadata(path).map_or(0o644, |m| m.permissions().mode() & 0o7777);
        self.keep(path)?;
        write_new(path, text, mode)?;
        // `write_new` creates under the umask: the mode exactly.
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        Ok(())
    }

    /// Runs `binary` (the revision's daemon built with the test hooks)
    /// with the hooks' environment `env` in place of the installed one,
    /// from the next start; the unit is reloaded.
    pub fn instrument(&self, binary: &Path, env: &[(String, String)]) -> Result<()> {
        let target = Path::new(INSTRUMENTED);
        self.make_dirs(target.parent().context("instrumented path")?)?;
        self.keep(target)?;
        // Removed first: the running daemon may execute the old file.
        remove_file(target)?;
        fs::copy(binary, target).with_context(|| format!("copying {} to {INSTRUMENTED}", binary.display()))?;
        fs::set_permissions(target, fs::Permissions::from_mode(0o755))?;
        // Labelled as a system binary where SELinux is (Fedora, AlmaLinux).
        restorecon(target)?;
        let texts = unit_texts()?;
        let start = effective(&texts, "ExecStart")?;
        let reload = effective(&texts, "ExecReload")?;
        let stop_post = effective(&texts, "ExecStopPost")?;
        let text = dropin(
            &[
                ("ExecStart", &start),
                ("ExecReload", &reload),
                ("ExecStopPost", &stop_post),
            ],
            target,
            env,
        )?;
        let path = Path::new(DROPIN);
        self.make_dirs(path.parent().context("drop-in path")?)?;
        self.record_once(Owned::DropIn {
            path: path.into(),
            unit: UNIT.into(),
        })?;
        write_new(path, &text, 0o644)?;
        netns::host("systemctl", ["daemon-reload"])?;
        Ok(())
    }

    /// Back to the installed binary from the next start: the drop-in is
    /// removed and the unit reloaded.
    pub fn remove_instrumentation(&self) -> Result<()> {
        remove_file(Path::new(DROPIN))?;
        netns::host("systemctl", ["daemon-reload"])?;
        Ok(())
    }

    /// `systemctl VERB... polywan.service`. The first start and the first
    /// change of enablement in the run are recorded first, with the state
    /// before them: the run's teardown stops a service that was not active
    /// (restarts one that was) and puts the enablement back.
    pub fn systemctl(&self, verb: &[&str]) -> Result<Output> {
        systemctl_recorded(&self.dir, UNIT, verb)
    }

    /// Starts the service; returns once the daemon sent `READY=1`, or fails
    /// with its journal.
    pub fn start(&self) -> Result<()> {
        let out = self.systemctl(&["start"])?;
        if !out.status.success() {
            bail!(
                "systemctl start {UNIT} failed: {}\n{}",
                String::from_utf8_lossy(&out.stderr).trim(),
                self.journal().unwrap_or_else(|e| format!("{e:#}"))
            );
        }
        Ok(())
    }

    /// `systemctl restart`: starts it, or restarts it when it runs.
    pub fn restart(&self) -> Result<()> {
        let out = self.systemctl(&["restart"])?;
        if !out.status.success() {
            bail!(
                "systemctl restart {UNIT} failed: {}\n{}",
                String::from_utf8_lossy(&out.stderr).trim(),
                self.journal().unwrap_or_else(|e| format!("{e:#}"))
            );
        }
        Ok(())
    }

    /// `systemctl stop` and the exit status of the main process.
    pub fn stop(&self) -> Result<ExitStatus> {
        unit::stop(UNIT)
    }

    /// A property of the unit (`MainPID`, `ActiveState`, `NRestarts`).
    pub fn property(&self, name: &str) -> Result<String> {
        unit::property(UNIT, name)
    }

    /// The main process, if any.
    pub fn main_pid(&self) -> Result<Option<u32>> {
        unit::main_pid(UNIT)
    }

    /// `ActiveState/SubState`, for example `active/running`.
    pub fn active_state(&self) -> Result<String> {
        unit::active_state(UNIT)
    }

    /// The journal of the service's current (or last) invocation.
    pub fn journal(&self) -> Result<String> {
        let id = self.property("InvocationID")?;
        let mut c = Command::new("journalctl");
        c.args(["--no-pager", "-o", "short-monotonic"]);
        if id.is_empty() {
            c.args(["-b", "-u", UNIT]);
        } else {
            c.arg(format!("_SYSTEMD_INVOCATION_ID={id}"));
        }
        let out = c.stdin(Stdio::null()).output().context("journalctl")?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Runs the installed CLI (`polywan status --json`), on the package's
    /// default sockets.
    pub fn cli(&self, args: &[&str]) -> Result<Output> {
        Ok(Command::new(BINARY).args(args).stdin(Stdio::null()).output()?)
    }

    fn record_once(&self, entry: Owned) -> Result<()> {
        record_once(&self.dir, entry)
    }

    fn keep(&self, path: &Path) -> Result<()> {
        keep(&self.dir, path)
    }

    fn make_dirs(&self, dir: &Path) -> Result<()> {
        make_dirs(&self.dir, dir)
    }
}

/// `systemctl VERB... UNIT`, recorded in the record of `dir` first: the
/// first start of `unit` and its first change of enablement, each with the
/// state before it, so that the record's undo stops a unit that was not
/// active (restarts one that was) and puts the enablement back.
pub(crate) fn systemctl_recorded(dir: &Path, unit: &str, verb: &[&str]) -> Result<Output> {
    let known = root::read_record(dir)?;
    let starts = verb.iter().any(|v| {
        matches!(
            *v,
            "start" | "restart" | "try-restart" | "reload-or-restart" | "try-reload-or-restart"
        )
    }) || verb.contains(&"--now");
    if starts
        && !known
            .iter()
            .any(|e| matches!(e, Owned::Started { unit: u, .. } if u == unit))
    {
        let was_active = unit::property(unit, "ActiveState")? == "active";
        root::record(
            dir,
            &Owned::Started {
                unit: unit.into(),
                was_active,
            },
        )?;
    }
    let enables = verb.iter().any(|v| matches!(*v, "enable" | "disable" | "reenable"));
    if enables
        && !known
            .iter()
            .any(|e| matches!(e, Owned::Enabled { unit: u, .. } if u == unit))
    {
        let state = Command::new("systemctl")
            .args(["is-enabled", unit])
            .stdin(Stdio::null())
            .output()?;
        let was = String::from_utf8_lossy(&state.stdout).trim() == "enabled";
        root::record(dir, &Owned::Enabled { unit: unit.into(), was })?;
    }
    Ok(Command::new("systemctl")
        .args(verb)
        .arg(unit)
        .stdin(Stdio::null())
        .output()?)
}

/// Labels `path` as its location says, where SELinux is (Fedora,
/// AlmaLinux); nothing elsewhere.
pub(crate) fn restorecon(path: &Path) -> Result<()> {
    match Command::new("restorecon").arg(path).stdin(Stdio::null()).output() {
        Ok(out) if !out.status.success() => bail!(
            "restorecon {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// Records `entry` in the record of `dir` unless it holds it already.
pub(crate) fn record_once(dir: &Path, entry: Owned) -> Result<()> {
    if !root::read_record(dir)?.contains(&entry) {
        root::record(dir, &entry)?;
    }
    Ok(())
}

/// Records the first change of `path` in the record of `dir`: a copy of
/// the file as it was (in `dir/backups`), or its absence.
pub(crate) fn keep(dir: &Path, path: &Path) -> Result<()> {
    let known = root::read_record(dir)?;
    if known
        .iter()
        .any(|e| matches!(e, Owned::File { path: p, .. } if p == path))
    {
        return Ok(());
    }
    let backup = if path.exists() {
        let backups = dir.join("backups");
        fs::create_dir_all(&backups)?;
        let n = fs::read_dir(&backups)?.count();
        let b = backups.join(n.to_string());
        // Mode, owner and group as well: the restoration copies them.
        fs::copy(path, &b).with_context(|| format!("keeping {}", path.display()))?;
        let meta = fs::metadata(path)?;
        std::os::unix::fs::chown(&b, Some(meta.uid()), Some(meta.gid()))?;
        Some(b)
    } else {
        None
    };
    root::record(
        dir,
        &Owned::File {
            path: path.into(),
            backup,
        },
    )
}

/// Creates `path` and its missing parents, each recorded in the record of
/// `dir` before it is made, so that the undo removes what was made (if
/// left empty).
pub(crate) fn make_dirs(dir: &Path, path: &Path) -> Result<()> {
    let missing: Vec<&Path> = path.ancestors().take_while(|d| !d.exists()).collect();
    for d in missing.into_iter().rev() {
        root::record(dir, &Owned::Dir { path: d.into() })?;
        fs::create_dir(d).with_context(|| format!("creating {}", d.display()))?;
        fs::set_permissions(d, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// The texts of the unit's fragment and drop-ins, in systemd's order,
/// without the harness's own drop-in.
fn unit_texts() -> Result<Vec<String>> {
    let fragment = unit::property(UNIT, "FragmentPath")?;
    ensure!(!fragment.is_empty(), "{UNIT} is not installed");
    let dropins = unit::property(UNIT, "DropInPaths")?;
    std::iter::once(fragment.as_str())
        .chain(dropins.split_whitespace())
        .filter(|p| *p != DROPIN && *p != ROUTER_DROPIN)
        .map(|p| fs::read_to_string(p).with_context(|| format!("reading {p}")))
        .collect()
}

/// The command line of `key` (`ExecStart`) in the `[Service]` sections of
/// `texts`, read as systemd does: an empty assignment resets the list.
/// One command is expected (a `Type=notify` service has one).
fn effective(texts: &[String], key: &str) -> Result<String> {
    let mut commands: Vec<String> = Vec::new();
    for text in texts {
        let mut service = false;
        for line in text.lines().map(str::trim) {
            if line.starts_with('[') {
                service = line == "[Service]";
                continue;
            }
            let Some(value) = line.strip_prefix(key).and_then(|r| r.trim_start().strip_prefix('=')) else {
                continue;
            };
            if !service {
                continue;
            }
            ensure!(
                !value.ends_with('\\'),
                "{key}= continued on the next line is not supported: {line}"
            );
            match value.trim() {
                "" => commands.clear(),
                v => commands.push(v.to_owned()),
            }
        }
    }
    match commands.as_slice() {
        [one] => Ok(one.clone()),
        [] => bail!("{UNIT} has no {key}="),
        _ => bail!("{UNIT} has several {key}= commands"),
    }
}

/// `command` (a unit's command line) with its executable replaced by
/// `binary`, its prefixes and arguments kept.
fn replace_executable(command: &str, binary: &Path) -> Result<String> {
    let start = command.find(|c| !"-:+!|".contains(c)).unwrap_or(command.len());
    let (prefix, rest) = command.split_at(start);
    ensure!(
        !rest.starts_with('@'),
        "a command line with its own argv[0] (@) is not supported: {command}"
    );
    let rest = rest.trim_start();
    let args = match rest.chars().next() {
        Some(q @ ('"' | '\'')) => {
            let end = rest[1..]
                .find(q)
                .with_context(|| format!("unterminated quote in {command}"))?;
            &rest[end + 2..]
        }
        _ => rest.find(char::is_whitespace).map_or("", |i| &rest[i..]),
    };
    let exe = binary.to_str().context("binary path")?.replace('$', "$$");
    Ok(format!("{prefix}{}{args}", quote(&exe)))
}

/// The drop-in that runs `binary` in place of the installed executable in
/// each of `commands` (a key and its command line), with the hooks'
/// environment.
fn dropin(commands: &[(&str, &str)], binary: &Path, env: &[(String, String)]) -> Result<String> {
    let mut s = String::from(
        "# polywan-testbed: the revision's binary with the test hooks in place of the installed one.\n[Service]\n",
    );
    for (key, command) in commands {
        let _ = writeln!(s, "{key}=\n{key}={}", replace_executable(command, binary)?);
    }
    for (k, v) in env {
        let kv = format!("{k}={v}");
        ensure!(
            !kv.contains('\n'),
            "a hook's environment cannot hold a line break: {kv:?}"
        );
        let _ = writeln!(s, "Environment={}", quote(&kv));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACKAGED: &str = include_str!("../../../packaging/polywan.service");

    #[test]
    fn the_effective_command_follows_resets() -> Result<()> {
        let texts = vec![PACKAGED.to_owned()];
        assert_eq!(effective(&texts, "ExecStart")?, "/usr/bin/polywan run");
        assert_eq!(effective(&texts, "ExecReload")?, "/usr/bin/polywan reload");
        assert_eq!(effective(&texts, "ExecStopPost")?, "/usr/bin/polywan remove-offload");
        let admin = "[Service]\nExecStart=\nExecStart=/usr/bin/polywan --lock /run/x run\n".to_owned();
        let texts = vec![PACKAGED.to_owned(), admin];
        assert_eq!(effective(&texts, "ExecStart")?, "/usr/bin/polywan --lock /run/x run");
        // Without the reset there are two commands.
        let texts = vec![PACKAGED.to_owned(), "[Service]\nExecStart=/bin/true\n".to_owned()];
        assert!(effective(&texts, "ExecStart").is_err());
        // Another section's key, and a longer key, do not count.
        let texts = vec!["[Unit]\nExecStart=/x\n[Service]\nExecStartPre=/y\nExecStart = /z a\n".to_owned()];
        assert_eq!(effective(&texts, "ExecStart")?, "/z a");
        assert!(effective(&["[Service]\nExecStart=/a \\\n b\n".to_owned()], "ExecStart").is_err());
        Ok(())
    }

    #[test]
    fn only_the_executable_is_replaced() -> Result<()> {
        let b = Path::new(INSTRUMENTED);
        let q = quote(INSTRUMENTED);
        assert_eq!(replace_executable("/usr/bin/polywan run", b)?, format!("{q} run"));
        assert_eq!(replace_executable("/usr/bin/polywan", b)?, q);
        assert_eq!(
            replace_executable("-/usr/bin/polywan reload --socket /run/a", b)?,
            format!("-{q} reload --socket /run/a")
        );
        assert_eq!(
            replace_executable("\"/opt/my polywan\" run \"x y\"", b)?,
            format!("{q} run \"x y\"")
        );
        assert!(replace_executable("@/usr/bin/polywan polywan run", b).is_err());
        assert!(replace_executable("\"/usr/bin/polywan run", b).is_err());
        Ok(())
    }

    #[test]
    fn the_dropin_replaces_the_commands_and_adds_the_hooks() -> Result<()> {
        let env = [("POLYWAN_TEST_FAULTS".to_owned(), "/run/f 1%".to_owned())];
        let text = dropin(
            &[
                ("ExecStart", "/usr/bin/polywan run"),
                ("ExecReload", "/usr/bin/polywan reload"),
                ("ExecStopPost", "/usr/bin/polywan remove-offload"),
            ],
            Path::new(INSTRUMENTED),
            &env,
        )?;
        let q = quote(INSTRUMENTED);
        assert!(
            text.contains(&format!(
                "[Service]\nExecStart=\nExecStart={q} run\nExecReload=\nExecReload={q} reload\nExecStopPost=\nExecStopPost={q} remove-offload\n"
            )),
            "{text}"
        );
        assert!(
            text.ends_with("Environment=\"POLYWAN_TEST_FAULTS=/run/f 1%%\"\n"),
            "{text}"
        );
        Ok(())
    }
}
