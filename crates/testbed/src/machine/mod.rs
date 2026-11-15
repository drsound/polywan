//! The machines of the `vm` test level (package 8): a target machine
//! restored to its clean snapshot, started, driven over SSH and through
//! its hypervisor, and stopped.
//!
//! A [`Machine`] is one target behind a [`Backend`]: [`proxmox`] (a
//! persistent virtual machine on a Proxmox host, driven through an API
//! token whose role Proxmox itself restricts to the test machines) or
//! [`qemu`] (a QEMU process on the driving host, for the emulated armv7
//! machine). The configuration, a TOML file named by `POLYWAN_VM_CONFIG`
//! ([`Config`], `tests/vm/machines.example.toml`), says where each target
//! lives.
//!
//! A case never owns the machine's power: it asks a lease service
//! ([`lease`]), an independent process on the driving host that takes the
//! level's lock, admits the machine against the host's memory, restores
//! and starts it, collects the kernel's log over netconsole, and stops the
//! machine when the case releases it, exits or dies (SIGKILL included) or
//! stops beating its heartbeat. Inside the guest, a case calls typed
//! operations ([`op`]) of the same testbed binary, which the lease copies
//! into the machine at every acquisition. The guest's fixture (the
//! provider and internet namespaces around the machine's root namespace)
//! is a service of its own, supervised across boots ([`fixture`]); a
//! case's changes to the machine, PolyWAN installed and the lines its
//! network manager configures ([`lines`]) included, are recorded and
//! undone at its teardown ([`case`]). What each target has (its network
//! manager, package format, firewall, Wi-Fi, PPPoE…) is the capability
//! manifest's ([`capabilities`]), by which cases choose their targets.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub mod capabilities;
pub mod case;
pub mod fixture;
pub mod https;
pub mod lease;
pub mod lines;
pub mod medium;
pub mod op;
pub mod proxmox;
pub mod qemu;
pub mod ssh;
pub mod wifi;

pub use lease::Lease;
use ssh::Ssh;

use crate::netns::check_output;

/// Where the testbed binary goes in the guest.
pub const GUEST_BIN: &str = "/usr/local/libexec/polywan-test/polywan-testbed";
/// The management NIC: never plugged, unplugged or cut by a case.
pub const MANAGEMENT_SLOT: &str = "net0";
/// How long a machine has to answer SSH after a start, reset or reboot.
const BOOT_TIMEOUT: Duration = Duration::from_secs(240);
/// A guest operation's default bound.
const OP_TIMEOUT: Duration = Duration::from_secs(300);
/// A guest command's default bound.
const SSH_TIMEOUT: Duration = Duration::from_secs(120);

/// The level's configuration (`POLYWAN_VM_CONFIG`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub driver: DriverConfig,
    pub proxmox: Option<ProxmoxConfig>,
    pub ssh: SshConfig,
    pub targets: BTreeMap<String, Target>,
}

/// The driving host: lock, state, results, admission.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverConfig {
    /// The level's lock, held by the lease service of the running machine.
    pub lock: PathBuf,
    /// The leases' state directories.
    pub state_dir: PathBuf,
    /// Results: `RESULTS/<revision>/<target>/<case>/<run>/`.
    pub results: PathBuf,
    /// The netconsole collector's address (the driving host's management
    /// address and the port the targets send to); absent, none runs.
    pub netconsole: Option<SocketAddr>,
    /// Memory that must stay free on the machine's host after admission.
    pub reserve_mib: u64,
    /// Added to the machine's configured memory at admission (the
    /// hypervisor's overhead).
    pub overhead_mib: u64,
    /// How long the lease service waits for the lock.
    pub lock_wait_s: u64,
    /// The longest lease: the machine is collected and stopped after it.
    pub max_lease_s: u64,
    /// A driver silent for longer than this is taken as hung.
    pub heartbeat_s: u64,
    /// The bound of the collection before the machine is stopped.
    pub collect_s: u64,
}

/// The Proxmox host of the [`proxmox`] targets.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxmoxConfig {
    /// `https://HOST:PORT`.
    pub url: String,
    /// The node the targets run on.
    pub node: String,
    /// The host's public key pin, curl's form (`sha256//BASE64`).
    pub pubkey: String,
    /// The API token: a JSON file with `full-tokenid` and `value`.
    pub token_file: PathBuf,
    /// The pool holding the target machines only.
    pub pool: String,
    /// The bridge of the test networks.
    pub bridge: String,
}

/// How the driving host reaches a guest.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshConfig {
    /// The guest's management address (every target's: one runs at a time).
    pub address: String,
    pub user: String,
    /// The private key the targets trust.
    pub key: PathBuf,
    /// The directory of the targets' host keys, `known_hosts.<target>`
    /// each: the same address answers for every target, the host key says
    /// which one it is.
    pub known_hosts_dir: PathBuf,
}

/// One target machine.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "backend", rename_all = "lowercase")]
pub enum Target {
    Proxmox(proxmox::Target),
    Qemu(qemu::Target),
}

impl Config {
    /// The file `POLYWAN_VM_CONFIG` names.
    pub fn path_from_env() -> Result<PathBuf> {
        std::env::var_os("POLYWAN_VM_CONFIG")
            .map(PathBuf::from)
            .context("POLYWAN_VM_CONFIG names the vm level's configuration (tests/vm/machines.example.toml)")
    }

    pub fn load(path: &Path) -> Result<Config> {
        let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Config::parse(&text).with_context(|| format!("{}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Config> {
        let c: Config = toml::from_str(text)?;
        // The lease service runs from `/`: relative paths would differ.
        let d = &c.driver;
        let mut paths = vec![&d.lock, &d.state_dir, &d.results, &c.ssh.key, &c.ssh.known_hosts_dir];
        if let Some(p) = &c.proxmox {
            paths.push(&p.token_file);
        }
        for p in paths {
            ensure!(p.is_absolute(), "{}: an absolute path", p.display());
        }
        for (name, t) in &c.targets {
            ensure!(
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                "target {name:?}: letters, digits and dashes only"
            );
            if let Target::Proxmox(t) = t {
                ensure!(
                    c.proxmox.is_some(),
                    "target {name} is on Proxmox: a [proxmox] section is needed"
                );
                for s in &t.hotplug_slots {
                    ensure!(
                        proxmox::is_test_slot(s),
                        "target {name}: hot-plug slot {s:?} is not a test NIC slot (net1 and up)"
                    );
                }
            }
        }
        Ok(c)
    }

    pub fn target(&self, name: &str) -> Result<&Target> {
        self.targets.get(name).with_context(|| {
            format!(
                "no target {name} in the configuration (targets: {})",
                self.targets.keys().cloned().collect::<Vec<_>>().join(", ")
            )
        })
    }
}

impl DriverConfig {
    /// A lease's state directory.
    pub fn lease_dir(&self, run: &str) -> PathBuf {
        self.state_dir.join(run)
    }

    /// A case's results: `RESULTS/<revision>/<target>/<case>/<run>/`, the
    /// revision being `POLYWAN_VM_REVISION` (default `dev`).
    pub fn results_dir(&self, target: &str, case: &str, run: &str) -> Result<PathBuf> {
        let revision = std::env::var("POLYWAN_VM_REVISION").unwrap_or_else(|_| "dev".into());
        component("revision", &revision)?;
        component("case", case)?;
        Ok(self.results.join(revision).join(target).join(case).join(run))
    }
}

/// A path component made of letters, digits, '-', '_' and '.'.
fn component(what: &str, s: &str) -> Result<()> {
    ensure!(
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) && !s.starts_with('.'),
        "{what} {s:?}: letters, digits, '-', '_' and '.' only"
    );
    Ok(())
}

/// Hot-plug refused: the machine was suspended in its current boot.
#[derive(Debug)]
pub struct SuspendedHotplug(pub String);

impl std::fmt::Display for SuspendedHotplug {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: PCI hot-plug fails after a suspend until the next boot (observed on Proxmox VE 9.1, q35); reboot the machine before plugging",
            self.0
        )
    }
}

impl std::error::Error for SuspendedHotplug {}

/// A test NIC: its hardware address and its VLAN on the test bridge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nic {
    /// Upper case, colon separated.
    pub mac: String,
    pub vlan: u16,
}

impl Nic {
    /// The NIC pairs' VLANs: uplinks A, B, C and the downlink.
    pub const PAIR_VLANS: std::ops::RangeInclusive<u16> = 11..=14;

    /// The address convention of the targets (`BC:24:11:F8:<vlan>:<side>`):
    /// side 1 the router's NIC of a pair, side 2 its peer; the spare VLANs
    /// 15 to 20 for hot-plug cases.
    pub fn of(vlan: u16, side: u8) -> Nic {
        assert!(vlan <= 0xff, "VLAN {vlan} outside the address convention");
        Nic {
            mac: format!("BC:24:11:F8:{vlan:02X}:{side:02X}"),
            vlan,
        }
    }

    /// The router-side NIC of a pair (VLANs 11 to 14: uplinks A, B, C and
    /// the downlink) or a spare NIC.
    pub fn router(vlan: u16) -> Nic {
        Nic::of(vlan, 1)
    }

    /// The peer NIC of a pair.
    pub fn peer(vlan: u16) -> Nic {
        Nic::of(vlan, 2)
    }

    /// The `i`th spare NIC (VLANs 15 to 20), for hot-plug cases.
    pub fn spare(i: u16) -> Nic {
        assert!(i < 6, "spare NIC {i}: VLANs 15 to 20 only");
        Nic::router(15 + i)
    }

    /// Both sides of every pair.
    pub fn pairs() -> Vec<Nic> {
        Nic::PAIR_VLANS.flat_map(|v| [Nic::router(v), Nic::peer(v)]).collect()
    }

    /// The address as the guest's kernel prints it.
    pub fn mac_lower(&self) -> String {
        self.mac.to_ascii_lowercase()
    }
}

/// What a machine's hypervisor does for the driver. Every action waits for
/// its completion and checks the resulting state before returning.
pub trait Backend {
    /// The machine as the hypervisor names it, for messages.
    fn describe(&self) -> String;
    /// The machine's configured memory.
    fn memory_mib(&self) -> Result<u64>;
    /// The host's free memory.
    fn free_memory_mib(&self) -> Result<u64>;
    /// The level's other machines that are running.
    fn others_running(&self) -> Result<Vec<String>>;
    fn running(&self) -> Result<bool>;
    /// Restores the clean state; the machine must be stopped.
    fn rollback(&self) -> Result<()>;
    fn start(&self) -> Result<()>;
    /// Power cut.
    fn stop(&self) -> Result<()>;
    /// Hardware reset.
    fn reset(&self) -> Result<()>;
    /// The test NIC in a slot (`netN`), if any.
    fn nic(&self, slot: &str) -> Result<Option<Nic>>;
    /// Hot-plugs a NIC into a free slot.
    fn plug(&self, slot: &str, nic: &Nic) -> Result<()>;
    /// Hot-unplugs the NIC of a slot.
    fn unplug(&self, slot: &str) -> Result<()>;
    /// The link of a slot's NIC (the cable), down or up.
    fn set_link(&self, slot: &str, up: bool) -> Result<()>;
    /// The machine's console log on the driving host, where the backend
    /// keeps one (the lease copies it into the results).
    fn console_log(&self) -> Option<PathBuf> {
        None
    }
}

/// Beats the lease's heartbeat file while the driver makes progress: every
/// wait of the machine beats, so that only a driver stuck elsewhere for
/// longer than the lease's heartbeat bound loses its machine.
#[derive(Clone, Debug)]
pub struct Heartbeat {
    path: Option<PathBuf>,
    last: std::cell::Cell<Option<Instant>>,
    /// The lease service's pidfd on the driver: a machine's waits end
    /// when the driver does, so that acquisition stops at once.
    driver: Option<std::sync::Arc<std::os::fd::OwnedFd>>,
}

impl Heartbeat {
    pub fn new(path: Option<PathBuf>) -> Heartbeat {
        Heartbeat {
            path,
            last: std::cell::Cell::new(None),
            driver: None,
        }
    }

    /// Waits that end when the process of `pidfd` ends.
    pub fn watching(mut self, pidfd: std::os::fd::OwnedFd) -> Heartbeat {
        self.driver = Some(std::sync::Arc::new(pidfd));
        self
    }

    /// Stops watching the driver: the lease's cleanup (collection, power
    /// off, rollback) runs to its own bounds after the driver ended.
    pub fn detach(&mut self) {
        self.driver = None;
    }

    /// Whether the watched process has ended (its pidfd readable).
    pub fn driver_ended(&self) -> bool {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        self.driver.as_ref().is_some_and(|fd| {
            let mut fds = [PollFd::new(&**fd, PollFlags::IN)];
            poll(&mut fds, Some(&Timespec { tv_sec: 0, tv_nsec: 0 })).is_ok_and(|n| n > 0)
        })
    }

    pub fn beat(&self) {
        let Some(path) = &self.path else { return };
        if self.last.get().is_some_and(|t| t.elapsed() < Duration::from_secs(5)) {
            return;
        }
        // A failed beat shows as a missing heartbeat: the lease decides.
        if let Ok(f) = fs::File::options().write(true).create(true).truncate(false).open(path) {
            let _ = f.set_modified(std::time::SystemTime::now());
        }
        self.last.set(Some(Instant::now()));
    }

    /// Sleeps, beating.
    pub fn sleep(&self, d: Duration) {
        let end = Instant::now() + d;
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            self.beat();
            std::thread::sleep(left.min(Duration::from_secs(1)));
        }
    }
}

/// A suspend's proof (deep sleep, the boot unchanged).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Suspension {
    /// How much `CLOCK_BOOTTIME - CLOCK_MONOTONIC` grew: the time asleep.
    pub slept_s: f64,
    pub boot_id: String,
}

/// One target, acquired or about to be.
pub struct Machine {
    name: String,
    hotplug_slots: Vec<String>,
    backend: Box<dyn Backend>,
    ssh: Ssh,
    run: String,
    lease_dir: PathBuf,
    results: PathBuf,
    beat: Heartbeat,
    boot: Option<String>,
    /// The driver's bounds on this machine (boot, commands, operations,
    /// collection) are multiplied by it: an emulated machine is several
    /// times slower than the hardware it stands for. 1 elsewhere.
    time_scale: u32,
}

impl Machine {
    /// The machine of target `name` for run `run`, whose lease keeps its
    /// state in `lease_dir` and its results in `results`.
    pub fn new(
        cfg: &Config,
        name: &str,
        run: &str,
        lease_dir: &Path,
        results: &Path,
        beat: Heartbeat,
    ) -> Result<Machine> {
        let (backend, hotplug_slots, address, port, rate_limited, time_scale): (Box<dyn Backend>, _, _, _, _, _) =
            match cfg.target(name)? {
                Target::Proxmox(t) => (
                    Box::new(proxmox::Proxmox::new(
                        cfg.proxmox.as_ref().context("a [proxmox] section")?,
                        t,
                        beat.clone(),
                    )?),
                    t.hotplug_slots.clone(),
                    cfg.ssh.address.clone(),
                    22,
                    t.ssh_rate_limited,
                    1,
                ),
                Target::Qemu(t) => (
                    Box::new(qemu::Qemu::new(name, t, &cfg.ssh.address)?),
                    Vec::new(),
                    "127.0.0.1".to_owned(),
                    t.ssh_port,
                    false,
                    t.time_scale.unwrap_or(1).max(1),
                ),
            };
        let ssh = Ssh::new(
            &cfg.ssh,
            name,
            address,
            port,
            rate_limited,
            &cfg.driver.state_dir,
            time_scale,
        )?;
        Ok(Machine {
            name: name.to_owned(),
            hotplug_slots,
            backend,
            ssh,
            run: run.to_owned(),
            lease_dir: lease_dir.to_owned(),
            results: results.to_owned(),
            beat,
            boot: None,
            time_scale,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn run_id(&self) -> &str {
        &self.run
    }

    /// The case's results directory on the driving host.
    pub fn results(&self) -> &Path {
        &self.results
    }

    /// The boot the machine is in, as last verified.
    pub fn boot_id(&self) -> Option<&str> {
        self.boot.as_deref()
    }

    pub fn backend(&self) -> &dyn Backend {
        &*self.backend
    }

    /// Sleeps, beating the heartbeat: a case waits with this, never with
    /// `std::thread::sleep` for longer than a few seconds.
    pub fn sleep(&self, d: Duration) {
        self.beat.sleep(d);
    }

    pub(crate) fn heartbeat(&self) -> &Heartbeat {
        &self.beat
    }

    pub(crate) fn set_boot(&mut self, boot: String) {
        self.ssh.set_boot(&boot);
        self.boot = Some(boot);
    }

    /// A driver's bound on this machine: `d` times its time scale.
    pub fn scaled(&self, d: Duration) -> Duration {
        d * self.time_scale
    }

    /// The slots preflighted for hot-plug.
    pub fn hotplug_slots(&self) -> &[String] {
        &self.hotplug_slots
    }

    /// Waits until `ready` gives a value, beating, every `interval` up to
    /// `bound` (scaled by the machine's time scale); an error naming `what`
    /// at the bound.
    pub fn wait_for<T>(
        &self,
        what: &str,
        bound: Duration,
        interval: Duration,
        mut ready: impl FnMut() -> Result<Option<T>>,
    ) -> Result<T> {
        let bound = self.scaled(bound);
        let end = Instant::now() + bound;
        loop {
            ensure!(
                !self.beat.driver_ended(),
                "{}: the driver ended while waiting for {what}",
                self.name
            );
            if let Some(v) = ready()? {
                return Ok(v);
            }
            ensure!(
                Instant::now() < end,
                "{}: no {what} within {} s",
                self.name,
                bound.as_secs()
            );
            self.beat.sleep(interval);
        }
    }

    /// Admission (D9, PK8-D23): no other machine of the level running, this
    /// one stopped, and the host's free memory minus the machine's memory
    /// and the overhead above the reserve.
    pub(crate) fn admit(&self, cfg: &Config) -> Result<()> {
        let d = &cfg.driver;
        // Every backend of the configuration: a local QEMU machine and the
        // pool's machines exclude each other too.
        let mut others = self.backend.others_running()?;
        for name in cfg.targets.keys().filter(|n| **n != self.name) {
            if let Target::Qemu(t) = cfg.target(name)?
                && qemu::Qemu::new(name, t, &cfg.ssh.address)?.running()?
            {
                others.push(format!("{name} (local QEMU)"));
            }
        }
        if matches!(cfg.target(&self.name)?, Target::Qemu(_))
            && let Some(p) = &cfg.proxmox
        {
            others.extend(proxmox::Proxmox::pool_running(p)?);
        }
        ensure!(
            others.is_empty(),
            "another machine of the level is running ({}): a build or another run uses the host; nothing is started",
            others.join(", ")
        );
        ensure!(
            !self.backend.running()?,
            "{} is running outside a lease (a build, or a run that lost its lease service); nothing is started",
            self.backend.describe()
        );
        let free = self.backend.free_memory_mib()?;
        let need = self.backend.memory_mib()? + d.overhead_mib;
        ensure!(
            free >= need + d.reserve_mib,
            "not enough free memory on the host: {free} MiB free, {need} MiB needed with {} MiB kept free",
            d.reserve_mib
        );
        Ok(())
    }

    /// Restores, starts, waits for SSH and copies the testbed binary `bin`
    /// (statically linked) into the guest.
    pub(crate) fn acquire(&mut self, bin: &Path) -> Result<()> {
        self.backend.rollback()?;
        self.backend.start()?;
        self.ssh.new_boot();
        let boot = self.wait_boot(None)?;
        self.set_boot(boot);
        self.install(bin)
    }

    /// The lease's cleanup begins: its waits no longer end with the driver.
    pub(crate) fn detach_driver(&mut self) {
        self.beat.detach();
    }

    /// Stops the machine if it runs (a power cut: the lease collected what
    /// it could before).
    pub(crate) fn power_off(&mut self) -> Result<()> {
        self.ssh.close();
        if self.backend.running()? {
            self.backend.stop()?;
        }
        Ok(())
    }

    /// Copies `bin` to [`GUEST_BIN`]; synced, so that a power cut keeps it.
    pub fn install(&self, bin: &Path) -> Result<()> {
        let bytes = fs::read(bin).with_context(|| format!("reading {}", bin.display()))?;
        ensure!(
            is_static_elf(&bytes)?,
            "{} is dynamically linked: the guests need the static build of their architecture (cargo build --target x86_64-unknown-linux-musl or armv7-unknown-linux-musleabihf)",
            bin.display()
        );
        let dir = Path::new(GUEST_BIN).parent().context("guest path")?;
        self.sh(&format!("mkdir -p {}", dir.display()))?;
        let tmp = format!("{GUEST_BIN}.tmp");
        self.ssh.push(bin, &tmp, &self.beat)?;
        self.sh(&format!("chmod 0755 {tmp} && mv -f {tmp} {GUEST_BIN} && sync"))?;
        Ok(())
    }

    /// Runs a shell command in the guest (bounded).
    pub fn ssh(&self, command: &str) -> Result<std::process::Output> {
        self.ssh.run(command, None, self.scaled(SSH_TIMEOUT), &self.beat)
    }

    /// [`Machine::ssh`] with its own bound (scaled by the machine's time
    /// scale), for long commands.
    pub fn ssh_bounded(&self, command: &str, timeout: Duration) -> Result<std::process::Output> {
        self.ssh.run(command, None, self.scaled(timeout), &self.beat)
    }

    /// Runs a shell command in the guest; its standard output, or an error
    /// with its standard error.
    pub fn sh(&self, command: &str) -> Result<String> {
        check_output(&format!("{}: `{command}`", self.name), self.ssh(command)?)
    }

    /// Copies a local file into the guest.
    pub fn push(&self, local: &Path, remote: &str) -> Result<()> {
        self.ssh.push(local, remote, &self.beat)
    }

    /// Copies a guest file to the driving host.
    pub fn pull(&self, remote: &str, local: &Path) -> Result<()> {
        self.ssh.pull(remote, local, &self.beat)
    }

    /// Runs the guest operation `name` ([`op`]) with `input`, in this run and
    /// this boot.
    pub fn op<I: Serialize, O: DeserializeOwned>(&self, name: &str, input: &I) -> Result<O> {
        self.op_bounded(name, input, OP_TIMEOUT)
    }

    /// [`Machine::op`] with its own bound (scaled by the machine's time
    /// scale).
    pub fn op_bounded<I: Serialize, O: DeserializeOwned>(&self, name: &str, input: &I, timeout: Duration) -> Result<O> {
        let timeout = self.scaled(timeout);
        let request = op::Request {
            run: self.run.clone(),
            input: serde_json::to_value(input)?,
        };
        let started = Instant::now();
        let out = self.ssh.run(
            &format!("{GUEST_BIN} vm op {}", ssh::quote(name)),
            Some(serde_json::to_vec(&request)?.as_slice()),
            timeout,
            &self.beat,
        )?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let reply: Option<op::Reply> = stdout.lines().last().and_then(|l| serde_json::from_str(l).ok());
        self.log_op(name, &request, reply.as_ref(), &stderr, started.elapsed());
        let reply = reply.with_context(|| {
            format!(
                "{}: operation {name} gave no reply ({}): {}",
                self.name,
                out.status,
                stderr.trim()
            )
        })?;
        ensure!(
            reply.op == name && reply.run == self.run,
            "{}: the reply is of operation {} in run {}, not {name} in {}",
            self.name,
            reply.op,
            reply.run,
            self.run
        );
        if let Some(boot) = &self.boot {
            ensure!(
                &reply.boot_id == boot,
                "{}: operation {name} ran in boot {}, not {boot}: the machine restarted",
                self.name,
                reply.boot_id
            );
        }
        match reply.result {
            op::Outcome::Ok(v) => serde_json::from_value(v).with_context(|| format!("operation {name}'s output")),
            op::Outcome::Err(e) => bail!("{}: operation {name} failed: {e}\n{}", self.name, stderr.trim()),
        }
    }

    fn log_op(&self, name: &str, request: &op::Request, reply: Option<&op::Reply>, stderr: &str, took: Duration) {
        let line = serde_json::json!({
            "op": name,
            "input": request.input,
            "reply": reply,
            "stderr": stderr,
            "seconds": took.as_secs_f64(),
        });
        let _ = fs::File::options()
            .create(true)
            .append(true)
            .open(self.results.join("ops.jsonl"))
            .and_then(|mut f| writeln!(f, "{line}"));
    }

    /// The guest's boot identifier, read now.
    pub fn read_boot_id(&self) -> Result<String> {
        Ok(self.sh("cat /proc/sys/kernel/random/boot_id")?.trim().to_owned())
    }

    /// Waits for SSH in a boot other than `old` (any boot if `None`); a
    /// new connection each time, since the address is every target's.
    fn wait_boot(&self, old: Option<&str>) -> Result<String> {
        self.wait_for("SSH in a new boot", BOOT_TIMEOUT, Duration::ZERO, || {
            Ok(self.ssh.probe_boot(&self.beat).filter(|b| old != Some(b.as_str())))
        })
    }

    /// Waits for the machine to answer SSH again in its current boot (after
    /// a link change on management's path, or to check it is alive).
    pub fn wait_ssh(&self) -> Result<()> {
        self.wait_for("SSH", BOOT_TIMEOUT, Duration::ZERO, || {
            Ok(self.ssh.probe_boot(&self.beat).map(|_| ()))
        })
    }

    /// Hot-plugs `nic` into `slot`, which setup preflighted (PK8-D11), and
    /// returns the guest's name of the new interface. Refused after a
    /// suspend in the current boot: PCI hot-plug fails until a reboot.
    /// A NIC whose address another one already has (a cloned adapter)
    /// is told apart by its name, new among those with the address.
    pub fn plug(&mut self, slot: &str, nic: &Nic) -> Result<String> {
        self.check_hotplug(slot)?;
        let before = self.guest_nics_with(&nic.mac)?;
        self.backend.plug(slot, nic)?;
        self.wait_guest_nics(&nic.mac, |names| names.iter().find(|n| !before.contains(n)).cloned())
            .context("the plugged NIC's name")
    }

    /// Hot-unplugs the NIC of `slot` and waits until the guest lost it
    /// (one interface fewer with its address).
    pub fn unplug(&mut self, slot: &str) -> Result<()> {
        self.check_hotplug(slot)?;
        let nic = self
            .backend
            .nic(slot)?
            .with_context(|| format!("{}: slot {slot} is empty", self.name))?;
        let before = self.guest_nics_with(&nic.mac)?.len();
        self.backend.unplug(slot)?;
        self.wait_guest_nics(&nic.mac, |names| (names.len() < before).then_some(()))?;
        Ok(())
    }

    /// The names of the guest's interfaces with `mac` as their address or
    /// their permanent address.
    fn guest_nics_with(&self, mac: &str) -> Result<Vec<String>> {
        Ok(self
            .op::<_, Vec<op::NicInfo>>("vm.nics", &())?
            .into_iter()
            .filter(|n| n.has_mac(mac))
            .map(|n| n.name)
            .collect())
    }

    /// Waits up to 30 s until `done` accepts the names of the guest's
    /// interfaces with `mac`.
    fn wait_guest_nics<T>(&self, mac: &str, done: impl Fn(&[String]) -> Option<T>) -> Result<T> {
        self.wait_for(
            &format!("{mac} in the guest"),
            Duration::from_secs(30),
            Duration::from_secs(1),
            || Ok(done(&self.guest_nics_with(mac)?)),
        )
    }

    /// The cable of a slot's NIC pulled (carrier lost in the guest).
    pub fn link_down(&self, slot: &str) -> Result<()> {
        self.backend.set_link(slot, false)
    }

    pub fn link_up(&self, slot: &str) -> Result<()> {
        self.backend.set_link(slot, true)
    }

    /// Power cut. [`Machine::start`] boots it again.
    pub fn hard_stop(&mut self) -> Result<()> {
        self.ssh.close();
        self.backend.stop()
    }

    /// Starts a stopped machine (after [`Machine::hard_stop`]) and waits for a
    /// new boot.
    pub fn start(&mut self) -> Result<()> {
        self.backend.start()?;
        self.after_restart()
    }

    /// Hardware reset; returns in the new boot.
    pub fn reset(&mut self) -> Result<()> {
        self.ssh.close();
        self.backend.reset()?;
        self.after_restart()
    }

    /// The guest's own reboot (`systemctl reboot`); returns in the new boot.
    pub fn reboot(&mut self) -> Result<()> {
        // The connection may end before the command's status comes back.
        let _ = self.ssh("systemctl reboot");
        self.ssh.close();
        self.after_restart()
    }

    fn after_restart(&mut self) -> Result<()> {
        self.ssh.new_boot();
        let old = self.boot.take();
        let boot = self.wait_boot(old.as_deref())?;
        self.set_boot(boot);
        Ok(())
    }

    /// Suspends to RAM for `d` (`rtcwake -m mem`: the RTC alarm wakes the
    /// machine) and proves it slept deeply in the same boot (PK8-D7): the
    /// kernel's sleep state is `deep`, its suspend entry and exit are
    /// logged, and `CLOCK_BOOTTIME - CLOCK_MONOTONIC` grew by at least
    /// `d` less a second. From then on this boot refuses hot-plug.
    pub fn suspend(&mut self, d: Duration) -> Result<Suspension> {
        ensure!(d >= Duration::from_secs(2), "a suspend of at least 2 s");
        let boot = match &self.boot {
            Some(b) => b.clone(),
            None => self.read_boot_id()?,
        };
        // grep, not `journalctl --grep`: builds without PCRE2 lack it.
        const LOG: &str = "journalctl -k -b --no-pager -o cat | grep -E 'PM: suspend (entry|exit)' || true";
        let count = |log: &str| {
            (
                log.lines().filter(|l| l.contains("PM: suspend entry (deep)")).count(),
                log.lines().filter(|l| l.contains("PM: suspend exit")).count(),
            )
        };
        let pre = self.sh(&format!("cat /sys/power/mem_sleep; {LOG}"))?;
        let mem_sleep = pre.lines().next().unwrap_or_default();
        ensure!(
            mem_sleep.contains("[deep]"),
            "{}: the kernel's suspend to RAM is not deep sleep: {mem_sleep}",
            self.name
        );
        let before_log = count(&pre);
        let before: op::Clocks = self.op("vm.clocks", &())?;
        // Recorded before the suspend, keyed by this boot (PK8-D22's note).
        self.record_suspend(&boot)?;
        // Detached from the SSH session, which the sleep may end.
        self.sh(&format!(
            "systemd-run --collect --quiet rtcwake -m mem -s {}",
            d.as_secs()
        ))?;
        self.beat.sleep(Duration::from_secs(1));
        // The last sleep measured, for the message if it stays short.
        let measured = std::cell::Cell::new(0.0);
        let after = self
            .wait_for("resume proven", d + BOOT_TIMEOUT, Duration::from_secs(1), || {
                let Some(now) = self.ssh.probe_boot(&self.beat) else {
                    return Ok(None);
                };
                ensure!(now == boot, "{}: the machine rebooted instead of resuming", self.name);
                // An operation the suspend cut short is retried.
                let Ok(c) = self.op::<_, op::Clocks>("vm.clocks", &()) else {
                    return Ok(None);
                };
                measured.set(c.sleep() - before.sleep());
                Ok((measured.get() >= d.as_secs_f64() - 1.0).then_some(c))
            })
            .with_context(|| format!("{:.1} s asleep measured last", measured.get()))?;
        // The resume may still be logging its exit line.
        let after_log = self.wait_for(
            "suspend exit in the kernel's log",
            Duration::from_secs(10),
            Duration::from_secs(1),
            || Ok(Some(count(&self.sh(LOG)?)).filter(|c| c.1 > before_log.1)),
        )?;
        ensure!(
            after_log.0 == before_log.0 + 1 && after_log.1 == before_log.1 + 1,
            "{}: the kernel logged {} deep suspend entries and {} exits during the suspend, not one each",
            self.name,
            after_log.0 - before_log.0,
            after_log.1 - before_log.1
        );
        Ok(Suspension {
            slept_s: after.sleep() - before.sleep(),
            boot_id: boot,
        })
    }

    fn suspend_record(&self) -> PathBuf {
        self.lease_dir.join("suspended-boot")
    }

    fn record_suspend(&self, boot: &str) -> Result<()> {
        let mut f = fs::File::create(self.suspend_record())?;
        f.write_all(boot.as_bytes())?;
        f.sync_all()?;
        Ok(())
    }

    fn check_hotplug(&self, slot: &str) -> Result<()> {
        ensure!(
            self.hotplug_slots().iter().any(|s| s == slot),
            "{}: slot {slot} was not preflighted for hot-plug (its target's hotplug_slots: {})",
            self.name,
            self.hotplug_slots().join(", ")
        );
        if let Ok(suspended) = fs::read_to_string(self.suspend_record()) {
            let now = match &self.boot {
                Some(b) => b.clone(),
                None => self.read_boot_id()?,
            };
            if suspended.trim() == now {
                return Err(SuspendedHotplug(self.name.clone()).into());
            }
        }
        Ok(())
    }

    /// The guest's journal, every boot (persistent journals), into
    /// `journal-LABEL.log` of the results, bounded in size and time.
    pub fn journal(&self, label: &str, timeout: Duration) -> Result<PathBuf> {
        let path = self.results.join(format!("journal-{label}.log"));
        let file = fs::File::create(&path)?;
        let out = self.ssh.run_to(
            "journalctl --list-boots --no-pager; journalctl --no-pager -q -o short-iso-precise | head -c 67108864",
            file,
            timeout,
            &self.beat,
        )?;
        check_output(&format!("{}: journalctl", self.name), out)?;
        Ok(path)
    }

    /// Closes the SSH connections (the multiplexing master, where one is
    /// used).
    pub(crate) fn close(&self) {
        self.ssh.close();
    }
}

/// Whether an ELF executable has no program interpreter (`PT_INTERP`):
/// statically linked, so that it runs on every guest whatever its C library.
pub fn is_static_elf(b: &[u8]) -> Result<bool> {
    ensure!(b.len() >= 0x40 && b[..4] == *b"\x7fELF", "not an ELF file");
    ensure!(b[5] == 1, "not a little-endian ELF file");
    let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as usize;
    let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize;
    let (phoff, phentsize, phnum) = match b[4] {
        1 => (u32_at(0x1c), u16_at(0x2a), u16_at(0x2c)),
        2 => (
            usize::try_from(u64::from_le_bytes(b[0x20..0x28].try_into()?))?,
            u16_at(0x36),
            u16_at(0x38),
        ),
        c => bail!("ELF class {c}"),
    };
    for i in 0..phnum {
        let o = phoff + i * phentsize;
        ensure!(o + 4 <= b.len(), "truncated program headers");
        if u32_at(o) == 3 {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_heartbeat_sees_its_driver_end() {
        use rustix::process::{Pid, PidfdFlags, pidfd_open};
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let beat = Heartbeat::new(None).watching(pidfd_open(pid, PidfdFlags::empty()).unwrap());
        assert!(!beat.driver_ended());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(beat.driver_ended());
        let mut cleanup = beat.clone();
        cleanup.detach();
        assert!(!cleanup.driver_ended(), "the cleanup's waits outlive the driver");
        assert!(!Heartbeat::new(None).driver_ended());
    }

    #[test]
    fn example_configuration_parses() {
        let text = include_str!("../../../../tests/vm/machines.example.toml");
        let c = Config::parse(text).unwrap();
        assert!(matches!(c.target("debian13-server").unwrap(), Target::Proxmox(_)));
        assert!(matches!(c.target("armv7").unwrap(), Target::Qemu(_)));
        assert!(c.target("nope").unwrap_err().to_string().contains("debian13-server"));
    }

    #[test]
    fn configuration_refuses_typos_and_management_slots() {
        let base = include_str!("../../../../tests/vm/machines.example.toml");
        let typo = base.replace("reserve_mib", "reserve_mb");
        assert!(Config::parse(&typo).is_err());
        let slot = base.replace("hotplug_slots = [\"net9\", \"net10\"]", "hotplug_slots = [\"net0\"]");
        assert_ne!(slot, base);
        assert!(format!("{:#}", Config::parse(&slot).unwrap_err()).contains("net0"));
    }

    #[test]
    fn nic_addresses_follow_the_convention() {
        assert_eq!(Nic::router(11).mac, "BC:24:11:F8:0B:01");
        assert_eq!(Nic::peer(14).mac_lower(), "bc:24:11:f8:0e:02");
    }

    fn elf(class: u8, interp: bool) -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = class;
        b[5] = 1;
        let ptype = if interp { 3u32 } else { 1 };
        if class == 2 {
            b[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
            b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
            b[0x38..0x3a].copy_from_slice(&2u16.to_le_bytes());
            b[0x40 + 56..0x40 + 60].copy_from_slice(&ptype.to_le_bytes());
        } else {
            b[0x1c..0x20].copy_from_slice(&0x34u32.to_le_bytes());
            b[0x2a..0x2c].copy_from_slice(&32u16.to_le_bytes());
            b[0x2c..0x2e].copy_from_slice(&2u16.to_le_bytes());
            b[0x34 + 32..0x34 + 36].copy_from_slice(&ptype.to_le_bytes());
        }
        b
    }

    #[test]
    fn static_executables_have_no_interpreter() {
        assert!(is_static_elf(&elf(2, false)).unwrap());
        assert!(!is_static_elf(&elf(2, true)).unwrap());
        assert!(is_static_elf(&elf(1, false)).unwrap());
        assert!(!is_static_elf(&elf(1, true)).unwrap());
        assert!(is_static_elf(b"#!/bin/sh\n").is_err());
    }
}
