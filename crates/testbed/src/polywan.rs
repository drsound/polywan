//! Running the daemon under test (polywan) in the router
//! namespace.
//!
//! The configuration lives under `/run/polywan-tests/<run>`: the daemon refuses
//! configuration files whose parent directories are writable by group or
//! others (FR-CFG-5), which excludes `/tmp`. Every run has its own lock,
//! state directory and log.

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::inject::Daemon;
use crate::netns::Ns;
use crate::plan::{Family, Uplink};
use crate::topology::Topology;

/// `POLYWAN_DAEMON_BIN`: the `polywan` executable under test.
pub fn daemon_bin() -> Result<PathBuf> {
    std::env::var_os("POLYWAN_DAEMON_BIN")
        .map(PathBuf::from)
        .context("POLYWAN_DAEMON_BIN must name the polywan executable")
}

/// One configured uplink of a test configuration.
#[derive(Clone, Debug)]
pub struct UplinkSpec {
    pub uplink: Uplink,
    pub priority: Option<u16>,
    pub weight: u16,
    /// The `nat` of the IPv6 section; `None` leaves it out.
    pub ipv6_nat: Option<&'static str>,
    /// Settings appended to the IPv4 section and to the IPv6 section.
    ipv4_settings: String,
    ipv6_settings: String,
    /// Whether the uplink enables IPv6 when the configuration manages it.
    ipv6: bool,
}

impl UplinkSpec {
    /// Priority 1, weight 1, and IPv6 paths that masquerade: IPv6 has no
    /// NAT default (FR-NAT-1) and the LAN prefix is routed by no provider.
    pub fn new(uplink: Uplink) -> UplinkSpec {
        UplinkSpec {
            uplink,
            priority: Some(1),
            weight: 1,
            ipv6_nat: Some("masquerade"),
            ipv4_settings: String::new(),
            ipv6_settings: String::new(),
            ipv6: true,
        }
    }

    /// No IPv6 section: the uplink enables IPv4 only, whatever families
    /// the configuration manages through other uplinks.
    pub fn ipv4_only(mut self) -> UplinkSpec {
        self.ipv6 = false;
        self
    }

    pub fn priority(mut self, p: Option<u16>) -> UplinkSpec {
        self.priority = p;
        self
    }

    pub fn weight(mut self, w: u16) -> UplinkSpec {
        self.weight = w;
        self
    }

    /// The `nat` of the IPv6 path (`None`: no `nat`, an invalid section).
    pub fn ipv6_nat(mut self, nat: Option<&'static str>) -> UplinkSpec {
        self.ipv6_nat = nat;
        self
    }

    /// Appends settings (TOML lines, for example `gateway = "10.99.0.1"`)
    /// to the section of the path of `family`.
    pub fn path(mut self, family: Family, settings: &str) -> UplinkSpec {
        let text = match family {
            Family::V4 => &mut self.ipv4_settings,
            Family::V6 => &mut self.ipv6_settings,
        };
        text.push_str(settings);
        if !settings.ends_with('\n') {
            text.push('\n');
        }
        self
    }
}

/// [`HealthSpec::fast`]'s lines, for scenarios that add their own.
pub const FAST: &str = "interval = \"1s\"\nstandby_interval = \"1s\"\ntimeout = \"300ms\"\nattempts = 2\n";

/// Health settings for tests: fast unless a scenario needs the defaults.
#[derive(Clone, Debug)]
pub struct HealthSpec {
    pub text: String,
}

impl HealthSpec {
    /// Rounds every second for every path, standby ones included
    /// (`standby_interval` equal to `interval`, FR-PROBE-4), two attempts of
    /// 300 ms, default fall and rise.
    pub fn fast() -> HealthSpec {
        HealthSpec { text: FAST.into() }
    }

    /// The defaults of SPEC.md §11.2 (detection bounds of FR-HEALTH-5).
    pub fn defaults() -> HealthSpec {
        HealthSpec { text: String::new() }
    }

    /// These settings with `extra` (TOML lines of `[health]`, then
    /// possibly `[health.quality]`) appended.
    pub fn with(mut self, extra: &str) -> HealthSpec {
        self.text.push_str(extra);
        self
    }
}

/// The `fwmark_mask` the scenarios run with: `POLYWAN_TEST_FWMARK_MASK` (for
/// example `0xff`, `0x00ff0000`, `0xff000000`, AS-43), the default
/// (`0xff000000`) otherwise. [`config`] writes the key only for a mask that
/// is not the default.
pub fn mask() -> u32 {
    std::env::var("POLYWAN_TEST_FWMARK_MASK")
        .ok()
        .and_then(|v| u32::from_str_radix(v.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0xff00_0000)
}

/// A field value placed in the PolyWAN field of the mark (FR-MARK-3).
pub fn encode(value: u8) -> u32 {
    u32::from(value) << mask().trailing_zeros()
}

/// A bit outside the PolyWAN field, for foreign-mark checks (AS-24).
pub fn foreign_bit(n: u32) -> u32 {
    (0..32)
        .map(|b| 1u32 << b)
        .filter(|b| b & mask() == 0)
        .nth(n as usize)
        .unwrap_or(0)
}

/// [`config`] for IPv4 with fast health settings and nothing else.
pub fn ipv4(uplinks: &[UplinkSpec]) -> String {
    family(uplinks, Family::V4)
}

/// [`config`] for one family with fast health settings and nothing else.
pub fn family(uplinks: &[UplinkSpec], family: Family) -> String {
    config(uplinks, &[family], &HealthSpec::fast(), "", "")
}

/// [`config`] for both families with fast health settings and nothing else.
pub fn dual(uplinks: &[UplinkSpec]) -> String {
    config(uplinks, &Family::ALL, &HealthSpec::fast(), "", "")
}

/// A configuration of `families` over the given uplinks, with `lan` as
/// downlink, and the per-path settings of each [`UplinkSpec`]. `routing`
/// goes into the `[routing]` table; `extra` is appended verbatim (other
/// tables).
pub fn config(uplinks: &[UplinkSpec], families: &[Family], health: &HealthSpec, routing: &str, extra: &str) -> String {
    let mut s = String::new();
    let mut routing = routing.to_owned();
    if mask() != 0xff00_0000 {
        routing = format!("fwmark_mask = {:#x}\n{routing}", mask());
    }
    if !routing.is_empty() {
        let _ = writeln!(s, "[routing]\n{routing}");
    }
    s += "[[downlink]]\ninterface = \"lan\"\n";
    for u in uplinks {
        let _ = writeln!(
            s,
            "[[uplink]]\nname = \"{}\"\ninterface = \"{}\"",
            u.uplink.to_string().to_lowercase(),
            u.uplink.l3_iface()
        );
        if let Some(p) = u.priority {
            let _ = writeln!(s, "priority = {p}");
        }
        let _ = writeln!(s, "weight = {}", u.weight);
        for f in families {
            match f {
                Family::V4 => {
                    s += "[uplink.ipv4]\n";
                    s += &u.ipv4_settings;
                }
                Family::V6 if !u.ipv6 => {}
                Family::V6 => {
                    s += "[uplink.ipv6]\n";
                    if let Some(nat) = u.ipv6_nat {
                        let _ = writeln!(s, "nat = \"{nat}\"");
                    }
                    s += &u.ipv6_settings;
                }
            }
        }
    }
    let _ = writeln!(s, "[health]\n{}", health.text);
    s + extra
}

/// How long a reload's application may take under the gate's load, from
/// the signal to its `config_reloaded` ([`Polywan::wait_reloaded`]).
pub const RELOAD_APPLIED: Duration = Duration::from_secs(20);

/// The daemon under test and its files.
pub struct Polywan {
    daemon: Option<Daemon>,
    /// Length of the log when the daemon was last started.
    log_start: usize,
    pub dir: PathBuf,
    /// The `state_dir` that [`Polywan::write_config`] writes.
    pub state: PathBuf,
    pub config: PathBuf,
    pub lock: PathBuf,
    pub log: PathBuf,
    bin: PathBuf,
    router_ns: String,
    /// Environment of the next starts (test hooks of the daemon).
    env: Vec<(String, String)>,
    /// The shipped unit file the daemon starts as (`POLYWAN_TEST_UNIT`),
    /// or `None` to start it as a child of the test.
    unit: Option<PathBuf>,
    unit_options: crate::unit::UnitOptions,
    /// The main processes of this run's earlier starts, for
    /// [`Polywan::exit_report`].
    started: Vec<u32>,
    /// A view on the installed package's daemon ([`Topology::installed_polywan`]):
    /// its files are the package's, never written or removed here.
    installed: bool,
}

impl Topology {
    /// The directory for the daemon's configuration and state of this run.
    pub fn polywan_dir(&self) -> PathBuf {
        PathBuf::from(crate::topology::POLYWAN_ROOT).join(self.run_id())
    }

    /// Writes `config` (with this run's `state_dir`) and starts the daemon.
    pub fn start_polywan(&self, config: &str) -> Result<Polywan> {
        let mut f = self.prepare_polywan(config)?;
        f.start(self)?;
        Ok(f)
    }

    /// Writes the configuration without starting the daemon (CLI tests).
    pub fn prepare_polywan(&self, config: &str) -> Result<Polywan> {
        let dir = self.polywan_dir();
        fs::create_dir_all(&dir)?;
        for d in [Path::new(crate::topology::POLYWAN_ROOT), dir.as_path()] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o755))?;
        }
        let f = Polywan {
            daemon: None,
            log_start: 0,
            config: dir.join("config.toml"),
            lock: dir.join("lock"),
            log: self.dir().join("daemon.log"),
            state: dir.join("state"),
            dir,
            bin: daemon_bin()?,
            router_ns: self.router().name().to_owned(),
            env: Vec::new(),
            unit: crate::unit::shipped_unit(),
            unit_options: Default::default(),
            started: Vec::new(),
            installed: false,
        };
        f.write_config(config)?;
        Ok(f)
    }

    /// A view on the daemon of the installed package that
    /// [`crate::installed::InstalledService`] drives in this run's router
    /// namespace: the package's default paths (configuration, state
    /// directory, lock, sockets), the installed CLI, the run's
    /// `daemon.log`. It neither starts, stops nor configures the daemon
    /// and removes nothing when dropped; [`Polywan::mark_log`] marks each
    /// start in the log.
    pub fn installed_polywan(&self) -> Result<Polywan> {
        let log = self.dir().join("daemon.log");
        Ok(Polywan {
            daemon: None,
            log_start: fs::metadata(&log).map(|m| m.len() as usize).unwrap_or(0),
            dir: PathBuf::from("/run/polywan"),
            state: PathBuf::from("/var/lib/polywan"),
            config: PathBuf::from(crate::installed::CONFIG),
            lock: PathBuf::from("/run/polywan/lock"),
            log,
            bin: PathBuf::from(crate::installed::BINARY),
            router_ns: self.router().name().to_owned(),
            env: Vec::new(),
            unit: None,
            unit_options: Default::default(),
            started: Vec::new(),
            installed: true,
        })
    }
}

impl Polywan {
    /// Replaces the configuration file (a reload needs [`Polywan::reload`]).
    /// The run's sockets and an existing group replace the API defaults
    /// (`/run/polywan`, group `polywan`) unless the configuration has its own
    /// `[api]` table: parallel runs must not share sockets.
    pub fn write_config(&self, config: &str) -> Result<()> {
        anyhow::ensure!(
            !self.installed,
            "the installed daemon's configuration is written by InstalledService::write_config"
        );
        // The run's state directory, a top-level key: before any table.
        let mut text = format!("state_dir = \"{}\"\n{config}", self.state.display());
        if !text.contains("\n[api]") {
            text += &self.api_table("root", None);
        }
        fs::write(&self.config, text)?;
        fs::set_permissions(&self.config, fs::Permissions::from_mode(0o644))?;
        Ok(())
    }

    /// An `[api]` table with this run's sockets and the given groups.
    pub fn api_table(&self, group: &str, status_group: Option<&str>) -> String {
        let mut table = format!(
            "\n[api]\nsocket = \"{}\"\nstatus_socket = \"{}\"\ngroup = \"{group}\"\n",
            self.control_socket().display(),
            self.status_socket().display()
        );
        if let Some(g) = status_group {
            let _ = writeln!(table, "status_group = \"{g}\"");
        }
        table
    }

    fn args<'a>(&'a self, rest: &[&'a str]) -> Vec<String> {
        let mut v = vec!["--lock".to_owned(), self.lock.display().to_string()];
        v.extend(rest.iter().map(|s| (*s).to_owned()));
        v
    }

    /// Starts `run --config` (again, after a stop).
    pub fn start(&mut self, t: &Topology) -> Result<()> {
        self.start_with(t, &[])
    }

    /// Starts `run --config` with more `run` options (`--reset-state`).
    pub fn start_with(&mut self, t: &Topology, options: &[&str]) -> Result<()> {
        anyhow::ensure!(!self.installed, "the installed daemon is started by InstalledService");
        let config = self.config.display().to_string();
        let mut run = vec!["run", "--config", &config];
        run.extend_from_slice(options);
        let args = self.args(&run);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.log_start = fs::metadata(&self.log).map(|m| m.len() as usize).unwrap_or(0);
        self.daemon = Some(match &self.unit {
            Some(unit) => {
                let socket = self.control_socket().display().to_string();
                let reload = self.args(&["reload", "--socket", &socket]);
                let reload: Vec<&str> = reload.iter().map(String::as_str).collect();
                t.start_daemon_unit(unit, &self.bin, &args, &reload, &self.env, &self.unit_options)?
            }
            None => t.start_daemon(&self.bin, &args, &self.env)?,
        });
        self.started.extend(self.pid());
        Ok(())
    }

    /// Starts the daemon as a child of the test also when the suite runs
    /// under the unit: scenarios about running without systemd.
    pub fn direct(&mut self) {
        self.unit = None;
    }

    /// Prepares the daemon and its CLI for groups (AS-88): this run's own
    /// pin directory ([`Topology::pin_dir`], `POLYWAN_TEST_PIN_DIR`), and
    /// the host's control group and BPF file systems in their mount
    /// namespace, which `ip netns exec` hides by mounting a fresh `/sys`:
    /// a wrapper binds them back from [`Topology::host_mounts`] before it
    /// runs the binary, so that pins persist across the daemon's starts
    /// and the host sees them. The daemon runs as a child of the test: the
    /// sandbox's own cases run under the unit.
    pub fn use_groups(&mut self, t: &Topology) -> Result<()> {
        self.groups_wrapper(t, "")
    }

    /// [`Polywan::use_groups`], the daemon and its CLI then running with
    /// the packaged unit's capabilities except `CAP_BPF` (and without
    /// `CAP_SYS_ADMIN`, which the unit does not have either and which would
    /// allow `bpf(2)` too): a system where groups are unavailable for a
    /// missing feature (AS-56).
    pub fn use_groups_without_bpf(&mut self, t: &Topology) -> Result<()> {
        self.groups_wrapper(
            t,
            "setpriv --inh-caps=-all --bounding-set=-all,+net_admin,+net_raw,+setuid,+setgid,+kill,+chown -- ",
        )
    }

    fn groups_wrapper(&mut self, t: &Topology, prefix: &str) -> Result<()> {
        self.direct();
        self.set_env("POLYWAN_TEST_PIN_DIR", &t.pin_dir().display().to_string());
        // The host's manager is shared: never reloaded by a run.
        self.set_env("POLYWAN_TEST_NO_MANAGER_RELOAD", "1");
        let base = t.host_mounts()?;
        let wrapper = t.exec_dir()?.join("polywan-groups.sh");
        let script = format!(
            "#!/bin/sh\nset -e\nfor d in cgroup bpf; do\n  mount --bind '{}'/$d /sys/fs/$d\ndone\nexec {prefix}'{}' \"$@\"\n",
            base.display(),
            self.bin.display()
        );
        crate::topology::write_executable(&wrapper, &script)?;
        self.bin = wrapper;
        Ok(())
    }

    /// Runs the next daemon starts (not the CLI) in a transient scope of
    /// `slice`, through `systemd-run --scope`, which replaces itself with
    /// the daemon: a daemon inside a group's slice (night decision 40 (c)).
    /// After [`Polywan::use_groups`].
    pub fn run_in_slice(&mut self, t: &Topology, slice: &str) -> Result<()> {
        let wrapper = t.exec_dir()?.join("polywan-in-slice.sh");
        let bin = self.bin.display();
        // The arguments start with `--lock PATH`; a start's third is `run`.
        let script = format!(
            "#!/bin/sh\nif [ \"$3\" = run ]; then\n  exec systemd-run --quiet --collect --scope --slice='{slice}' -- '{bin}' \"$@\"\nfi\nexec '{bin}' \"$@\"\n"
        );
        crate::topology::write_executable(&wrapper, &script)?;
        self.bin = wrapper;
        Ok(())
    }

    /// The drop-in and start options of the next starts under the unit.
    pub fn set_unit_options(&mut self, options: crate::unit::UnitOptions) {
        self.unit_options = options;
    }

    /// The daemon's process, if it runs.
    pub fn pid(&self) -> Option<u32> {
        self.daemon.as_ref().and_then(Daemon::pid)
    }

    /// The unit the daemon runs as: an error unless it was started under one.
    pub fn unit(&self) -> Result<&crate::unit::Unit> {
        self.daemon
            .as_ref()
            .and_then(|d| d.unit())
            .context("the daemon runs without the unit")
    }

    /// Sets an environment variable for the next starts, for the daemon's
    /// test hooks (built with the `test-hooks` feature by `run-suite.sh`).
    pub fn set_env(&mut self, key: &str, value: &str) {
        self.env.retain(|(k, _)| k != key);
        self.env.push((key.to_owned(), value.to_owned()));
    }

    /// Runs a CLI command in the router namespace (with this run's lock and
    /// the environment set by [`Polywan::set_env`]).
    pub fn cli(&self, rest: &[&str]) -> Result<Output> {
        Ok(self.cli_command(rest).output()?)
    }

    /// [`Polywan::cli`] in the background: a command that runs while the
    /// test acts, its output collected by `wait_with_output`.
    pub fn cli_child(&self, rest: &[&str]) -> Result<std::process::Child> {
        use std::process::Stdio;
        Ok(self
            .cli_command(rest)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?)
    }

    fn cli_command(&self, rest: &[&str]) -> std::process::Command {
        let mut c = Ns::new(self.router_ns.as_str()).command(&self.bin);
        self.with_args(&mut c, rest);
        c
    }

    /// This run's lock, `rest` and environment on a command that runs
    /// the binary.
    fn with_args(&self, c: &mut std::process::Command, rest: &[&str]) {
        c.args(self.args(rest)).envs(self.env.iter().map(|(k, v)| (k, v)));
    }

    /// Runs `run --config` with more `run` options in the foreground until
    /// it exits, killed after 30 s: a startup that must be refused, with
    /// its exit status (§9) and diagnostics.
    pub fn run_refused(&self, options: &[&str]) -> Result<Output> {
        let config = self.config.display().to_string();
        let mut run = vec!["run", "--config", &config];
        run.extend_from_slice(options);
        let mut c = Ns::new(self.router_ns.as_str()).command("timeout");
        c.args(["--signal=KILL", "30"]).arg(&self.bin);
        self.with_args(&mut c, &run);
        Ok(c.output()?)
    }

    /// This run's status socket ([`Polywan::write_config`]).
    pub fn status_socket(&self) -> PathBuf {
        self.dir.join("status.sock")
    }

    /// This run's control socket.
    pub fn control_socket(&self) -> PathBuf {
        self.dir.join("api.sock")
    }

    /// `GET /v1/status` through `polywan status --json` on the status
    /// socket.
    pub fn status(&self) -> Result<serde_json::Value> {
        let socket = self.status_socket().display().to_string();
        let out = self.cli(&["status", "--json", "--socket", &socket])?;
        anyhow::ensure!(out.status.success(), "status: {}", output_text(&out));
        Ok(serde_json::from_slice(&out.stdout)?)
    }

    /// `GET path` on the status socket, from the test process: a Unix
    /// socket needs no network namespace.
    fn get(&self, path: &str) -> Result<serde_json::Value> {
        let (code, body) = crate::agent::http(&self.status_socket(), "GET", path, "")?;
        anyhow::ensure!(code == 200, "GET {path}: {code} {body}");
        Ok(serde_json::from_str(&body)?)
    }

    /// An error with the daemon's [`Polywan::exit_report`] once a started
    /// daemon has exited, for waits on other things than its status or log.
    pub fn ensure_running(&self) -> Result<()> {
        if self.daemon.as_ref().is_some_and(Daemon::exited) {
            anyhow::bail!("the daemon exited:\n{}", self.exit_report());
        }
        Ok(())
    }

    /// Waits until `/v1/status` satisfies `cond`; fails if the daemon exits.
    /// Before the daemon serves its status socket, nothing satisfies it.
    pub fn wait_status(
        &self,
        t: &Topology,
        what: &str,
        timeout: Duration,
        mut cond: impl FnMut(&serde_json::Value) -> bool,
    ) -> Result<Duration> {
        t.wait_for(what, timeout, || {
            self.ensure_running()?;
            Ok(self.get("/v1/status").is_ok_and(|s| cond(&s)))
        })
    }

    /// Waits until the desired state is applied, interface settings
    /// included (`generation.applied == generation.desired > 0`): unlike
    /// [`Polywan::wait_installed`], not while a setting keeps failing.
    pub fn wait_settled(&self, t: &Topology) -> Result<()> {
        self.wait_status(t, "the desired state applied", Duration::from_secs(20), |s| {
            let g = &s["daemon"]["generation"];
            g["desired"].as_u64().is_some_and(|d| d > 0) && g["applied"] == g["desired"]
        })
        .map(|_| ())
    }

    /// Waits until the status of `uplink`'s path of `family` ([`path`])
    /// satisfies `cond`, for example `up` and ready.
    pub fn wait_path_where(
        &self,
        t: &Topology,
        uplink: &str,
        family: Family,
        what: &str,
        timeout: Duration,
        cond: impl Fn(&serde_json::Value) -> bool,
    ) -> Result<Duration> {
        self.wait_status(t, &format!("{what} on {uplink} {family}"), timeout, |s| {
            cond(path(s, uplink, family))
        })
    }

    /// Waits until the quality window of `uplink`'s path of `family` holds
    /// `n` samples or more.
    pub fn wait_samples(&self, t: &Topology, uplink: &str, family: Family, n: u64, timeout: Duration) -> Result<()> {
        let what = format!("{n} samples");
        self.wait_path_where(t, uplink, family, &what, timeout, |p| {
            p["statistics"]["samples"].as_u64().is_some_and(|s| s >= n)
        })
        .map(|_| ())
    }

    /// The events so far through `polywan events`: (sequence, type, line).
    pub fn events(&self) -> Result<Vec<(u64, String, String)>> {
        let socket = self.status_socket().display().to_string();
        let out = self.cli(&["events", "--socket", &socket])?;
        anyhow::ensure!(out.status.success(), "events: {}", output_text(&out));
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                // TIMESTAMP #SEQ TYPE MESSAGE
                let mut w = l.split_whitespace().skip(1);
                let seq = w.next()?.strip_prefix('#')?.parse().ok()?;
                Some((seq, w.next()?.to_owned(), l.to_owned()))
            })
            .collect())
    }

    /// The sequence number of the latest event, a cursor for
    /// [`Polywan::wait_event`].
    /// How the running daemon's start found the installation: the `start`
    /// of its `daemon_started` event (FR-EV-1, FR-REC-8).
    pub fn started(&self) -> Result<String> {
        self.started_event()?["start"]
            .as_str()
            .map(str::to_owned)
            .context("no daemon_started event with `start`")
    }

    /// The running daemon's `daemon_started` event (FR-EV-1).
    pub fn started_event(&self) -> Result<serde_json::Value> {
        let page = self.events_page("/v1/events")?;
        page["events"]
            .as_array()
            .into_iter()
            .flatten()
            .rev()
            .find(|e| e["type"] == "daemon_started")
            .cloned()
            .context("no daemon_started event")
    }

    /// The events after sequence number `after` (0: all those kept), as
    /// `/v1/events` returns them (FR-API-2), with their type's fields.
    pub fn events_json(&self, after: u64) -> Result<Vec<serde_json::Value>> {
        let query = if after > 0 {
            format!("/v1/events?after={after}")
        } else {
            "/v1/events".to_owned()
        };
        Ok(self.events_page(&query)?["events"]
            .as_array()
            .cloned()
            .unwrap_or_default())
    }

    /// A page of `/v1/events`, validated against the published schema
    /// (FR-API-5, AS-93): every event the scenarios read has its type's
    /// required contents and values.
    fn events_page(&self, query: &str) -> Result<serde_json::Value> {
        let page = self.get(query)?;
        crate::schema::validate("EventsPage", &page)?;
        Ok(page)
    }

    pub fn latest_event(&self) -> Result<u64> {
        Ok(self.events()?.last().map_or(0, |e| e.0))
    }

    /// Waits until `count` events of type `kind` whose message contains
    /// `needle` exist after sequence number `after` (0: all of them; a
    /// cursor from [`Polywan::latest_event`] keeps an earlier event, a
    /// startup flap for example, from satisfying the wait), through long
    /// polls of `/v1/events` (FR-API-2) that the next event answers.
    pub fn wait_event(
        &self,
        after: u64,
        kind: &str,
        needle: &str,
        count: usize,
        timeout: Duration,
    ) -> Result<Duration> {
        let start = std::time::Instant::now();
        let (mut instance, mut after, mut found) = (None::<String>, Some(after).filter(|a| *a > 0), 0);
        loop {
            let mut query = Vec::new();
            if let Some(i) = &instance {
                query.push(format!("instance={i}"));
            }
            if let Some(a) = after {
                query.push(format!("after={a}"));
            }
            // Whole seconds within the agent's 15 s read timeout.
            let left = timeout.saturating_sub(start.elapsed());
            query.push(format!("wait={}", left.as_secs().clamp(1, 10)));
            let page = self.events_page(&format!("/v1/events?{}", query.join("&")))?;
            if page["reset"] == true {
                found = 0;
            }
            instance = page["instance"].as_str().map(str::to_owned);
            for e in page["events"].as_array().into_iter().flatten() {
                after = e["seq"].as_u64().or(after);
                if e["type"] == kind && e["message"].as_str().is_some_and(|m| m.contains(needle)) {
                    found += 1;
                }
            }
            if found >= count {
                return Ok(start.elapsed());
            }
            if start.elapsed() > timeout {
                anyhow::bail!("timed out after {timeout:?} waiting for {count} {kind} events with {needle:?}");
            }
        }
    }

    /// `polywan drain NAME [--force]` or `undrain NAME` on the control
    /// socket.
    pub fn drain(&self, name: &str, drain: bool, force: bool) -> Result<Output> {
        let socket = self.control_socket().display().to_string();
        let mut args = vec![if drain { "drain" } else { "undrain" }, name, "--socket", &socket];
        if force {
            args.push("--force");
        }
        self.cli(&args)
    }

    /// `polywan portal-login UPLINK ARGS --json` on the control socket
    /// (FR-PORTAL-1, FR-PORTAL-2).
    pub fn portal_login(&self, uplink: &str, args: &[&str]) -> Result<Output> {
        let socket = self.control_socket().display().to_string();
        let mut v = vec!["portal-login", uplink, "--json", "--socket", &socket];
        v.extend_from_slice(args);
        self.cli(&v)
    }

    /// `polywan reload` on the control socket.
    pub fn reload_cli(&self) -> Result<Output> {
        let socket = self.control_socket().display().to_string();
        self.cli(&["reload", "--socket", &socket])
    }

    /// Replaces the configuration with `config` and reloads it through the
    /// control socket; the reload must be applied. Under the gate's load on
    /// min a reload's application outlasted the daemon's 8 s command wait
    /// (the candidate's group checks waiting 3 s for a slow system manager,
    /// then two-phase offload changes of 1 to 2 s per nft transaction: AS-67
    /// and AS-88 at dbcd8e1), and the CLI answered `busy` with the request
    /// taken, as FR-API allows. That answer is followed to the reload's own
    /// outcome (Codex QG-1, QG-2): among the events after a cursor taken
    /// before the call, read on the control socket (a reload can remove the
    /// status socket, AS-51), the `config_reloaded` whose `new` is the
    /// digest of the file written, `applied` within [`RELOAD_APPLIED`] of
    /// the answer, with a `MEASURE` line; `partial`, `superseded`, a
    /// `reload_failed` with that digest or a restarted daemon fail at once.
    /// An earlier reload of the same bytes whose event comes after the call
    /// can end the wait: it applied the same content. The bound is a polling
    /// deadline: the last read may start or finish after it and still end
    /// the wait. A test of the CLI's
    /// own answer calls [`Polywan::reload_cli`].
    pub fn reload_with(&self, config: &str) -> Result<()> {
        self.write_config(config)?;
        let digest = file_digest(&self.config)?;
        let first = self.control_get("/v1/events?limit=1")?;
        let instance = first["instance"].as_str().unwrap_or_default().to_owned();
        let mut after = first["latest"].as_u64().unwrap_or(0);
        let out = self.reload_cli()?;
        if out.status.success() {
            return Ok(());
        }
        let start = std::time::Instant::now();
        let answer = output_text(&out);
        anyhow::ensure!(answer.contains("taken, not yet applied"), "{answer}\n{}", self.log());
        loop {
            self.ensure_running()?;
            let page = self.control_get(&format!("/v1/events?instance={instance}&after={after}"))?;
            anyhow::ensure!(
                page["reset"] != true,
                "the daemon restarted while its reload was followed: {answer}\n{}",
                self.log()
            );
            let events = page["events"].as_array().cloned().unwrap_or_default();
            for e in &events {
                after = e["seq"].as_u64().unwrap_or(after);
                let ours = |key: &str| e[key].as_str() == Some(digest.as_str());
                if e["type"] == "config_reloaded" && ours("new") {
                    anyhow::ensure!(
                        e["reason"] == "applied",
                        "the reload answered busy ended {}: {e}\n{}",
                        e["reason"],
                        self.log()
                    );
                    eprintln!(
                        "MEASURE reload answered busy, applied {:?} after the answer",
                        start.elapsed()
                    );
                    return Ok(());
                }
                anyhow::ensure!(
                    !(e["type"] == "reload_failed" && ours("digest")),
                    "the reload answered busy failed: {e}\n{}",
                    self.log()
                );
            }
            anyhow::ensure!(
                start.elapsed() < RELOAD_APPLIED,
                "the reload answered busy was not applied within {RELOAD_APPLIED:?}: {answer}\n{}",
                self.log()
            );
            if events.is_empty() {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }

    /// `GET path` on the control socket, which also serves reads.
    fn control_get(&self, path: &str) -> Result<serde_json::Value> {
        let (code, body) = crate::agent::http(&self.control_socket(), "GET", path, "")?;
        anyhow::ensure!(code == 200, "GET {path}: {code} {body}");
        Ok(serde_json::from_str(&body)?)
    }

    /// `polywan notify-test` on the control socket.
    pub fn notify_test(&self) -> Result<Output> {
        let socket = self.control_socket().display().to_string();
        self.cli(&["notify-test", "--socket", &socket])
    }

    /// Runs a CLI command with this run's configuration (`--config`).
    pub fn cli_config(&self, args: &[&str]) -> Result<Output> {
        let config = self.config.display().to_string();
        let mut v = args.to_vec();
        v.extend(["--config", &config]);
        self.cli(&v)
    }

    /// The log of a daemon that exited; when its instance lock was held,
    /// the holder from `/proc/locks` too (by device and inode). Under the
    /// unit it was the earlier unit's `ExecStopPost=`, which a restart now
    /// waits for ([`crate::unit::Unit::exited`]).
    fn exit_report(&self) -> String {
        let log = self.log();
        if !log.contains("is held by another instance") {
            return log;
        }
        let read = |pid: &str, f: &str| {
            fs::read(format!("/proc/{pid}/{f}")).map_or_else(
                |_| "gone".to_owned(),
                |b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_owned(),
            )
        };
        let describe = |pid: &str| {
            format!(
                "process {pid}: stat {:?}, command {:?}",
                read(pid, "stat"),
                read(pid, "cmdline")
            )
        };
        let holders = lock_holders(&self.lock).unwrap_or_default();
        let holder = if holders.is_empty() {
            "none any more".to_owned()
        } else {
            holders.iter().map(|pid| describe(pid)).collect::<Vec<_>>().join("; ")
        };
        // Then, every 10 ms for up to 3 s: when the lock goes, and what had
        // it open meanwhile. A process the earlier daemon was spawning
        // shares the descriptor until its exec closes it, and keeps the lock
        // after that daemon's reap (measured: up to 40 ms under load); the
        // daemon waits a second for such a release
        // (`InstanceLock::acquire`), so a refusal here is a holder that
        // stayed.
        let watched = std::time::Instant::now();
        let mut seen = std::collections::BTreeSet::new();
        let mut released = None;
        while watched.elapsed() < Duration::from_secs(3) {
            seen.extend(processes_with_open(&self.lock).iter().map(|pid| describe(pid)));
            if lock_holders(&self.lock).unwrap_or_default().is_empty() {
                released = Some(watched.elapsed());
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        format!(
            "{log}\nthe lock's holder now: {holder}\nthis run's earlier daemons: {:?}\nthe lock released after a further {released:?}; processes seen with it open meanwhile: {seen:?}",
            self.started
        )
    }

    /// The log from now on: the installed daemon's next start
    /// ([`Topology::installed_polywan`]), which this view does not make.
    pub fn mark_log(&mut self) {
        self.log_start = fs::metadata(&self.log).map(|m| m.len() as usize).unwrap_or(0);
    }

    /// The log of the daemon since its last start.
    pub fn log(&self) -> String {
        let all = fs::read(&self.log).unwrap_or_default();
        String::from_utf8_lossy(all.get(self.log_start..).unwrap_or_default()).into_owned()
    }

    /// Waits until the log contains `needle` `count` times or more.
    pub fn wait_log(&self, t: &Topology, needle: &str, count: usize, timeout: Duration) -> Result<Duration> {
        t.wait_for(&format!("{count}× {needle:?} in the daemon log"), timeout, || {
            self.ensure_running()?;
            Ok(self.log().matches(needle).count() >= count)
        })
    }

    /// Waits for the `count`-th `config_reloaded` in the log: emitted when a
    /// reload's application completes (FR-EV-1 as amended in package 17b),
    /// a pass and its nftables and offload changes after the commit, which
    /// under the gate's load on min took over 5 s (package 17's gate). On a
    /// timeout, the reloads' log lines since the start (commit, rejection,
    /// applications), so that a slow application tells itself apart from
    /// a missing event.
    pub fn wait_reloaded(&self, t: &Topology, count: usize) -> Result<Duration> {
        let waited = self
            .wait_log(t, "config_reloaded", count, RELOAD_APPLIED)
            .with_context(|| {
                let keys = ["reload", "committed", "applied", "config_reloaded", "SIGHUP"];
                self.log()
                    .lines()
                    .filter(|l| keys.iter().any(|k| l.contains(k)))
                    .collect::<Vec<_>>()
                    .join("\n")
            })?;
        eprintln!("MEASURE config_reloaded {count} after {waited:?}");
        Ok(waited)
    }

    /// Waits until the daemon has exited (a refused startup, an injected
    /// crash). On a timeout, the log's last lines: what the daemon was
    /// doing instead.
    pub fn wait_exit(&self, t: &Topology, timeout: Duration) -> Result<Duration> {
        let start = std::time::Instant::now();
        t.wait_for("the daemon to exit", timeout, || {
            Ok(self.daemon.as_ref().is_none_or(Daemon::exited))
        })
        .with_context(|| {
            let log = self.log();
            let lines: Vec<&str> = log.lines().collect();
            lines[lines.len().saturating_sub(40)..].join("\n")
        })?;
        Ok(start.elapsed())
    }

    /// Waits for the first application of the desired state (its
    /// `applied` log line), also while an interface setting keeps failing
    /// (AS-27); [`Polywan::wait_settled`] waits for the settings too.
    /// Waits for the first application, then for offload's objects, which
    /// a later pass adds once offload's inputs are read: its first report
    /// (`offload_changed`, at every start) and, when it is active, their
    /// first installation (the flowtable listed) while the status says
    /// they are due: offload `active` with a pair of ends (an eligible
    /// downlink, not suspended, and another eligible interface), and the
    /// application not failing; a later report that suspends (a failed
    /// installation, Codex PK11B-T88) ends the wait as well. Interfaces
    /// whose rows have no eligibility yet (offload's plan not computed)
    /// keep it waiting. Then the desired state applied, or failing
    /// (`apply_failed`, a case's injected failure).
    pub fn wait_installed(&self, t: &Topology) -> Result<()> {
        self.wait_log(t, "applied", 1, Duration::from_secs(20))?;
        self.wait_log(t, "offload_changed:", 1, Duration::from_secs(20))?;
        t.wait_for(
            "offload's flowtable, while the status says it is due",
            Duration::from_secs(20),
            || {
                let s = self.status()?;
                let ends = |list: &str| {
                    s[list].as_array().map_or(0, |a| {
                        a.iter()
                            .filter(|x| {
                                x["offload"]["eligible"] == true
                                    && x["offload"]["suspended"].as_array().is_none_or(Vec::is_empty)
                            })
                            .count()
                    })
                };
                let planned = ["uplinks", "downlinks"].iter().all(|list| {
                    s[*list]
                        .as_array()
                        .is_none_or(|a| a.iter().all(|x| x["offload"]["eligible"].is_boolean()))
                });
                if s["offload"]["state"] == "active" && !planned {
                    return Ok(false);
                }
                let due = s["offload"]["state"] == "active"
                    && ends("downlinks") > 0
                    && ends("downlinks") + ends("uplinks") > 1
                    && !s["status"]["reasons"].to_string().contains("apply_failed");
                Ok(!due
                    || t.router()
                        .output("nft", ["list", "flowtable", "inet", "polywan", "ofl_ft"])?
                        .status
                        .success())
            },
        )?;
        self.wait_status(
            t,
            "the desired state applied, or failing",
            Duration::from_secs(20),
            |s| {
                let g = &s["daemon"]["generation"];
                g["applied"] == g["desired"] || s["status"]["reasons"].to_string().contains("apply_failed")
            },
        )
        .map(|_| ())
    }

    pub fn signal(&self, sig: &str) -> Result<()> {
        self.daemon.as_ref().context("not running")?.signal(sig)
    }

    pub fn reload(&self) -> Result<()> {
        self.signal("HUP")
    }

    /// SIGTERM and the exit status.
    pub fn stop(&mut self) -> Result<std::process::ExitStatus> {
        self.daemon.take().context("not running")?.stop()
    }

    /// SIGKILL, as a crash.
    pub fn kill(&mut self) -> Result<()> {
        if let Some(d) = self.daemon.take() {
            d.signal("KILL")?;
            drop(d);
        }
        Ok(())
    }
}

impl Drop for Polywan {
    fn drop(&mut self) {
        drop(self.daemon.take());
        if !self.installed {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

/// The processes of the granted `flock`s on `lock` in `/proc/locks`:
/// lines such as `1: FLOCK  ADVISORY  WRITE 1234 fd:01:5678 0 EOF` (the
/// process, then the device as hexadecimal major and minor); waiters
/// (`->`) hold nothing. The daemon's `InstanceLock::holder` reads the same.
fn lock_holders(lock: &Path) -> Option<Vec<String>> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(lock).ok()?;
    let wanted = format!(
        "{:02x}:{:02x}:{}",
        nix::libc::major(m.dev()),
        nix::libc::minor(m.dev()),
        m.ino()
    );
    let locks = fs::read_to_string("/proc/locks").ok()?;
    Some(
        locks
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                (f.get(1) == Some(&"FLOCK") && f.get(5) == Some(&wanted.as_str()))
                    .then(|| f.get(4).map(|p| (*p).to_owned()))
                    .flatten()
            })
            .collect(),
    )
}

/// The processes with a descriptor open on `path` (`/proc/*/fd`).
fn processes_with_open(path: &Path) -> Vec<String> {
    let Ok(dir) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    dir.flatten()
        .filter_map(|e| {
            let pid = e.file_name().into_string().ok()?;
            pid.bytes().all(|b| b.is_ascii_digit()).then_some(())?;
            fs::read_dir(e.path().join("fd"))
                .ok()?
                .flatten()
                .any(|fd| fs::read_link(fd.path()).is_ok_and(|t| t == path))
                .then_some(pid)
        })
        .collect()
}

/// Standard error then standard output of a command, as text.
pub fn output_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout)
}

/// The output of a command that must have succeeded; otherwise an error
/// with its [`output_text`].
/// The SHA-256 digest of a file, lowercase hexadecimal: the configuration
/// digest of FR-CFG-8's events (`sha256sum`, which the suite's machines
/// have).
fn file_digest(path: &Path) -> Result<String> {
    let out = std::process::Command::new("sha256sum").arg(path).output()?;
    anyhow::ensure!(out.status.success(), "sha256sum: {}", output_text(&out));
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .map(str::to_owned)
        .context("sha256sum printed nothing")
}

pub fn succeeded(out: Output) -> Result<Output> {
    anyhow::ensure!(out.status.success(), "{}", output_text(&out));
    Ok(out)
}

/// The status (`GET /v1/status`) of `uplink`'s path of `family`; null if
/// there is none.
pub fn path<'a>(status: &'a serde_json::Value, uplink: &str, family: Family) -> &'a serde_json::Value {
    static NONE: serde_json::Value = serde_json::Value::Null;
    status["paths"]
        .as_array()
        .and_then(|p| {
            p.iter()
                .find(|p| p["uplink"] == uplink && p["family"] == family.to_string())
        })
        .unwrap_or(&NONE)
}
