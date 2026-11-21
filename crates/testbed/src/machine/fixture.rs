//! The fixture supervisor of the `vm` level (pkg8-design.md PK8-D13): a
//! guest service, `polywan-testbed-fixture.service` (`Type=notify`), whose
//! main process is `polywan-testbed vm fixture run`. It builds the
//! topology of a [`Spec`] around the machine's root namespace (the NIC
//! pairs adopted, the provider and internet namespaces and their servers),
//! proves its own servers answer (probes from inside the providers, and a
//! probe client on each line's wire), sends `READY=1`, and stays running,
//! watching its helpers. It never waits for PolyWAN or for the router's
//! uplink clients: the lines are the distribution's network manager's.
//! With [`Spec::wifi`] it also builds the simulated Wi-Fi ([`super::wifi`]:
//! provider W, its access points and their medium, all watched, all
//! probed before `READY=1`).
//!
//! A helper's death is logged and turns the fixture's state ([`State`],
//! [`STATE_PATH`], this boot's) into `degraded`; every guest operation but
//! the fixture's own reads it first and fails ([`gate`]), so the case
//! fails at its next step.
//!
//! Across boots: the unit is enabled, ordered before `network-pre.target`
//! (the NICs carry the topology's names before the distribution's manager
//! configures them by those names or by address) and before
//! `polywan.service`, which a case makes require it ([`super::case`]). Each
//! start first removes the previous boot's run, which a power cut leaves
//! behind, and builds the topology again from the spec
//! ([`SPEC_PATH`], persistent). `polywan-testbed vm fixture stop`
//! (`ExecStop=`) destroys the run before systemd ends the main process.

use std::fs;
use std::io::Write as _;
use std::net::SocketAddr;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use super::{GUEST_BIN, Nic, op, wifi};
use crate::netns::{self, Ns};
use crate::plan::{self, Family, Uplink};
use crate::root::{Devices, LineManager, Owned, Pair, RouterNs};
use crate::topology::{self, Downlink, Options, Topology, prefix};
use crate::traffic::{ConnResult, Outcome};
use crate::unit;

/// The fixture's unit.
pub const UNIT: &str = "polywan-testbed-fixture.service";
/// Where a case installs it.
pub const UNIT_PATH: &str = "/etc/systemd/system/polywan-testbed-fixture.service";
/// What the fixture builds, kept across boots.
pub const SPEC_PATH: &str = "/etc/polywan-testbed/fixture.json";
/// The fixture's state in this boot (`/run` is emptied at every boot).
pub const STATE_PATH: &str = "/run/polywan-testbed/fixture.json";
/// The run identifier of the fixture's topology: its namespaces are
/// `tb-vmfx-*`. (Not `fixture`: the run's delegated control group is the
/// transient unit `polywan-testbed-<run>.service`, which would be the
/// fixture's own name.)
pub const RUN_ID: &str = "vmfx";

/// What the fixture builds: the topology's options that a case chooses,
/// the rest being the `vm` level's (the router is the machine's root
/// namespace, the lines are NIC pairs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    pub ipv6: bool,
    /// Provider C (PPPoE) on the third pair.
    pub pppoe: bool,
    /// Host mode: no downlink, no client.
    pub host: bool,
    pub lines: LineManager,
    pub devices: Devices,
    /// The simulated Wi-Fi: provider W's two access points and the
    /// station left to the machine's network manager ([`super::wifi`]).
    #[serde(default)]
    pub wifi: bool,
}

impl Spec {
    /// The targets' pairs (VLANs 11 to 14 for A, B, C and the downlink,
    /// `tests/vm/targets/common.sh`), the lines configured by the
    /// distribution's network manager.
    pub fn pairs(ipv6: bool, pppoe: bool, host: bool) -> Spec {
        let pair = |vlan: u16| Pair {
            router: Nic::router(vlan).mac_lower(),
            peer: Nic::peer(vlan).mac_lower(),
        };
        Spec {
            ipv6,
            pppoe,
            host,
            lines: LineManager::Distribution,
            devices: Devices {
                a: pair(11),
                b: pair(12),
                c: pppoe.then(|| pair(13)),
                lan: (!host).then(|| pair(14)),
            },
            wifi: false,
        }
    }

    /// With the simulated Wi-Fi.
    pub fn with_wifi(mut self) -> Spec {
        self.wifi = true;
        self
    }

    /// The topology's options.
    pub fn options(&self) -> Options {
        Options {
            run_id: Some(RUN_ID.to_owned()),
            work_root: work_root(),
            agent_bin: PathBuf::from(GUEST_BIN),
            ipv6: self.ipv6,
            pppoe: self.pppoe,
            downlink: if self.host { Downlink::None } else { Downlink::Veth },
            router: RouterNs::Root,
            uplink_devices: Some(self.devices.clone()),
            lines: self.lines,
            // `keep` as the topology's default: POLYWAN_TESTBED_KEEP=1
            // keeps a failed build or probe for inspection.
            ..Options::default()
        }
    }

    /// The uplinks it brings up.
    pub fn uplinks(&self) -> Vec<Uplink> {
        let mut v = vec![Uplink::A, Uplink::B];
        if self.pppoe {
            v.push(Uplink::C);
        }
        v
    }

    /// The families configured on the providers.
    pub fn families(&self) -> Vec<Family> {
        if self.ipv6 {
            Family::ALL.to_vec()
        } else {
            vec![Family::V4]
        }
    }
}

/// The testbed's work root, as the topology's default: the fixture's
/// service has no `POLYWAN_TESTBED_DIR`.
fn work_root() -> PathBuf {
    PathBuf::from(topology::WORK_ROOT)
}

/// The spec a case installed.
pub fn read_spec() -> Result<Spec> {
    let text = fs::read_to_string(SPEC_PATH).with_context(|| format!("reading {SPEC_PATH}"))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {SPEC_PATH}"))
}

/// A handle on the fixture's running topology, for operations.
pub fn topology() -> Result<Topology> {
    Topology::attach(read_spec()?.options())
}

/// Where the fixture is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Starting,
    Ready,
    /// A helper died after `READY=1`.
    Degraded,
    /// The build or a probe failed: the service failed to start.
    Failed,
    Stopping,
    Stopped,
}

impl std::fmt::Display for Phase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = serde_json::to_value(self).ok();
        f.write_str(s.as_ref().and_then(|v| v.as_str()).unwrap_or("?"))
    }
}

/// The fixture's state in this boot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub phase: Phase,
    pub boot_id: String,
    /// The supervisor's process.
    pub pid: u32,
    /// Why it is degraded or failed.
    pub reason: Option<String>,
    /// The helpers watched, by name.
    pub helpers: Vec<(String, u32)>,
    /// What the probes proved before `READY=1`.
    pub probes: Vec<String>,
    /// When the phase was entered (seconds since the epoch).
    pub since: u64,
}

impl State {
    fn new(phase: Phase) -> Result<State> {
        Ok(State {
            phase,
            boot_id: op::boot_id()?,
            pid: std::process::id(),
            reason: None,
            helpers: Vec::new(),
            probes: Vec::new(),
            since: now(),
        })
    }

    fn enter(&mut self, phase: Phase, reason: Option<String>) -> Result<()> {
        self.phase = phase;
        self.reason = reason;
        self.since = now();
        write_state(self)
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The fixture's state in this boot, if it started.
pub fn read_state() -> Option<State> {
    serde_json::from_str(&fs::read_to_string(STATE_PATH).ok()?).ok()
}

/// Replaces the state file at once (a reader never sees half of it).
fn write_state(s: &State) -> Result<()> {
    let path = Path::new(STATE_PATH);
    let dir = path.parent().context("state path")?;
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".fixture.{}", std::process::id()));
    fs::write(&tmp, serde_json::to_vec(s)?)?;
    fs::rename(&tmp, path).with_context(|| format!("writing {STATE_PATH}"))
}

/// Fails unless operation `op` may run: the fixture's own operations
/// (install, status, wait) and the case's always may; any other fails while an installed fixture is degraded or
/// failed in this boot (PK8-D13: the case fails at its next step), and
/// the operations that use the fixture's networks ([`uses_fixture`])
/// also unless it is ready in this boot (its state lives in `/run`) with
/// its supervisor running.
pub fn gate(op: &str) -> Result<()> {
    let own = (op.starts_with("fixture.") && !uses_fixture(op)) || op.starts_with("case.");
    if own || !Path::new(SPEC_PATH).exists() {
        return Ok(());
    }
    let state = read_state();
    check(state.as_ref())?;
    if uses_fixture(op) {
        ready(state.as_ref(), &unit::active_state(UNIT)?)?;
    }
    Ok(())
}

/// The operations that need the fixture's providers, lines or radios
/// (the others look at the machine itself, also while the fixture
/// starts after a boot).
fn uses_fixture(op: &str) -> bool {
    ["lines.", "installed.", "wifi."].iter().any(|p| op.starts_with(p))
        || matches!(
            op,
            "vm.traffic"
                | "vm.egress"
                | "vm.udp_egress"
                | "vm.provider_tcp"
                | "caps.pppoe"
                | "fixture.pppoe_reset"
                | "fixture.dns"
                | "fixture.wg_peer"
                | "fixture.ppp_vpn"
        )
}

/// Fails unless the fixture is ready and its unit (the supervisor) active.
fn ready(state: Option<&State>, unit: &str) -> Result<()> {
    match state {
        None => bail!("the fixture has not started in this boot"),
        Some(s) if s.phase != Phase::Ready => bail!("the fixture is {}, not ready (fixture.wait first)", s.phase),
        Some(_) => ensure!(
            unit.starts_with("active"),
            "the fixture's supervisor is not running ({UNIT} {unit})"
        ),
    }
    Ok(())
}

fn check(state: Option<&State>) -> Result<()> {
    match state {
        Some(s) if matches!(s.phase, Phase::Degraded | Phase::Failed) => bail!(
            "the fixture is {}: {}",
            s.phase,
            s.reason.as_deref().unwrap_or("no reason recorded")
        ),
        _ => Ok(()),
    }
}

/// The unit a case installs at [`UNIT_PATH`].
pub fn unit_text() -> String {
    format!(
        "# polywan-testbed: the vm level's fixture (provider and internet namespaces,
# their servers, the NIC pairs adopted). Installed by a case, removed at its
# teardown; the snapshot's rollback removes it anyway.
[Unit]
Description=PolyWAN test fixture (vm test level)
# Before the distribution's network manager names or configures the lines.
Wants=network-pre.target
Before=network-pre.target polywan.service

[Service]
Type=notify
NotifyAccess=main
ExecStart={GUEST_BIN} vm fixture run
ExecStop={GUEST_BIN} vm fixture stop
# The stop destroys the run (its helpers with it); then the main process.
KillMode=mixed
# The probes take 15 to 25 s on the x86_64 targets, about 180 s on the
# emulated armv7 machine.
TimeoutStartSec=600s
TimeoutStopSec=60s

[Install]
WantedBy=multi-user.target
"
    )
}

/// `polywan-testbed vm fixture run`: the service's main process. Returns
/// only on failure (the service then fails to start).
pub fn run() -> Result<()> {
    let mut state = State::new(Phase::Starting)?;
    write_state(&state)?;
    match start() {
        Ok(Started { helpers, probes }) => {
            state.helpers = helpers;
            state.probes = probes;
        }
        Err(e) => {
            let reason = format!("{e:#}");
            let _ = state.enter(Phase::Failed, Some(reason.clone()));
            // A failed build or probe tore its topology down, unless kept
            // (POLYWAN_TESTBED_KEEP=1); what a failure before it left is
            // removed.
            if !Options::default().keep {
                if let Err(d) = topology::destroy(RUN_ID, &work_root()) {
                    eprintln!("polywan-testbed fixture: removing the failed run: {d:#}");
                }
                if let Err(d) = wifi::stop() {
                    eprintln!("polywan-testbed fixture: removing the failed run's Wi-Fi: {d:#}");
                }
            }
            bail!("{reason}");
        }
    }
    state.enter(Phase::Ready, None)?;
    eprintln!("polywan-testbed fixture: ready ({})", state.probes.join("; "));
    notify("READY=1\nSTATUS=ready\n");
    watch(state)
}

/// What a start found.
struct Started {
    /// The helpers to watch, by name.
    helpers: Vec<(String, u32)>,
    /// What the probes proved.
    probes: Vec<String>,
}

/// Builds the topology and proves its servers answer.
fn start() -> Result<Started> {
    let spec = read_spec()?;
    let opts = spec.options();
    // udev names the NICs first: a rename before its own could be undone.
    let _ = netns::host("udevadm", ["settle", "--timeout=30"]);
    let dir = opts.work_root.join(RUN_ID);
    if netns::list()?.iter().any(|n| n.starts_with(&prefix(RUN_ID))) {
        // A run of this boot (the service restarted): destroyed.
        topology::destroy(RUN_ID, &opts.work_root).context("destroying the fixture's earlier run")?;
    } else if dir.exists() {
        // A previous boot's run, which a power cut leaves behind: nothing
        // of it survived the boot but its directory. Its record is not
        // undone: the undo would bring the lines back up as they were
        // then, before the network manager starts.
        fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
    }
    wait_for_nics(&spec.devices)?;
    let t = Topology::build(opts)?;
    let mut helpers = t.helpers()?;
    if spec.wifi {
        helpers.extend(wifi::start(&t, &spec)?);
    }
    let mut probes = probe(&t, &spec)?;
    if spec.wifi {
        probes.extend(wifi::probe(&t, &spec)?);
    }
    // `vm fixture stop` destroys the run; nothing is torn down on exit.
    t.keep();
    Ok(Started { helpers, probes })
}

/// Waits until every NIC of the pairs is present (a boot may still be
/// probing devices).
fn wait_for_nics(d: &Devices) -> Result<()> {
    let macs: Vec<&str> = [Some(&d.a), Some(&d.b), d.c.as_ref(), d.lan.as_ref()]
        .into_iter()
        .flatten()
        .flat_map(|p| [p.router.as_str(), p.peer.as_str()])
        .collect();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let nics = op::nics(())?;
        let missing: Vec<&str> = macs
            .iter()
            .copied()
            .filter(|m| !nics.iter().any(|n| n.has_mac(m)))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "the NIC pairs' devices {} are not in the machine",
            missing.join(", ")
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The fixture's own probes (PK8-D13): each provider reaches the
/// internet's test server in every family, and each line's provider
/// answers a probe client on its wire (DHCPv4 and Router Advertisements
/// on A and B, PPPoE discovery on C).
fn probe(t: &Topology, spec: &Spec) -> Result<Vec<String>> {
    let mut proved = Vec::new();
    for u in spec.uplinks() {
        let ns = t.ns(u.provider());
        for f in spec.families() {
            let dst = SocketAddr::new(plan::servers(f, 1)[0], plan::TCP_PORT).to_string();
            let out = ns.run(
                GUEST_BIN,
                ["agent", "connect", "--count", "1", "--timeout-ms", "3000", &dst],
            )?;
            let r: Vec<ConnResult> = serde_json::from_str(out.trim()).context("the connect agent's output")?;
            ensure!(
                !r.is_empty() && r.iter().all(|c| c.outcome == Outcome::Ok),
                "provider {u} does not reach the internet's test server {dst}: {r:?}"
            );
        }
        proved.push(format!("provider {u} reaches the test server"));
        proved.extend(probe_line(t, spec, u)?);
    }
    Ok(proved)
}

/// A probe client on uplink `u`'s wire: a macvlan of the router-side NIC
/// (named with the prefix the network managers leave alone) moved into a
/// scratch namespace of the run, so that the provider's answers cross the
/// pair's network as the router's would.
fn probe_line(t: &Topology, spec: &Spec, u: Uplink) -> Result<Vec<String>> {
    let scratch = Ns::new(format!("{}probe", prefix(RUN_ID)));
    if !Path::new(netns::RUN_DIR).join(scratch.name()).exists() {
        netns::host("ip", ["netns", "add", scratch.name()])?;
    }
    let dev = format!("tbxprobe{}", u.to_string().to_ascii_lowercase());
    let r = t.router();
    // A line the manager has not brought up yet (a boot) is up for the
    // probe only: left up, it would carry the kernel's own IPv6 addresses
    // when the manager starts ([`Topology::adopt_devices`]).
    let line = u.carrier_iface();
    let flags = fs::read_to_string(format!("/sys/class/net/{line}/flags"))
        .with_context(|| format!("reading {line}'s flags"))?;
    let was_up = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).is_ok_and(|f| f & 1 != 0);
    if !was_up {
        r.run("ip", ["link", "set", "dev", line, "up"])?;
    }
    t.own(Owned::Link { name: dev.clone() })?;
    r.run(
        "ip",
        ["link", "add", &dev, "link", line, "type", "macvlan", "mode", "bridge"],
    )?;
    r.run("ip", ["link", "set", "dev", &dev, "netns", scratch.name()])?;
    let found = (|| -> Result<Vec<String>> {
        scratch.sysctl(&[&format!("net.ipv6.conf.{dev}.accept_dad=0")])?;
        scratch.run("ip", ["link", "set", "dev", "lo", "up"])?;
        scratch.run("ip", ["link", "set", "dev", &dev, "up"])?;
        let mut found = Vec::new();
        if u == Uplink::C {
            // Up to three discoveries (each of three attempts): the
            // network manager may still be taking the line over (below).
            let mut out = String::new();
            for _ in 0..3 {
                out = pppoe_discovery(&scratch, &dev)?;
                if out.contains("Access-Concentrator") {
                    break;
                }
            }
            ensure!(
                out.contains("Access-Concentrator"),
                "provider C's PPPoE server did not answer a discovery on its line: {out}"
            );
            found.push("provider C answers PPPoE discovery".to_owned());
            return Ok(found);
        }
        dhcp_probe(&scratch, &dev).with_context(|| format!("provider {u}"))?;
        found.push(format!("provider {u} answers DHCPv4"));
        if spec.ipv6 {
            slaac_probe(&scratch, &dev).with_context(|| format!("provider {u}"))?;
            found.push(format!("provider {u} answers Router Solicitations"));
        }
        Ok(found)
    })();
    // The macvlan goes with the namespace.
    let deleted = netns::host("ip", ["netns", "del", scratch.name()]);
    let downed = if was_up {
        Ok(String::new())
    } else {
        r.run("ip", ["link", "set", "dev", line, "down"])
    };
    let found = found?;
    deleted?;
    downed?;
    Ok(found)
}

/// A DHCPv4 client on `dev` of `ns` gets a lease (and exits, configuring
/// nothing): the line's provider answers DHCP.
pub(super) fn dhcp_probe(ns: &Ns, dev: &str) -> Result<()> {
    // One lease, then exit; nothing configured (`-s /bin/true`).
    // Replies broadcast (`-B`): right after the build renamed the NIC,
    // the machine's network manager may still be taking it over and a
    // new address's unicast replies can be missed (seen on Fedora).
    // Three seconds between tries, as real clients back off: dnsmasq
    // checks an address with a ping (up to 3 s) before offering it, and
    // a client that asks every second queues discoveries ahead of its
    // own requests until it gives up. BusyBox's client, under its own
    // name where the target has it in PATH, else through busybox: a
    // `udhcpc` in PATH is what ifupdown runs for its DHCP lines, ahead
    // of the distribution's client.
    let args = [
        "-B",
        "-i",
        dev,
        "-f",
        "-q",
        "-n",
        "-t",
        "5",
        "-T",
        "3",
        "-s",
        "/bin/true",
    ];
    let out = if in_path("udhcpc") {
        ns.output("udhcpc", args)?
    } else {
        ns.output("busybox", std::iter::once("udhcpc").chain(args))?
    };
    ensure!(
        out.status.success(),
        "no DHCPv4 lease for a probe client: {}",
        crate::polywan::output_text(&out)
    );
    Ok(())
}

/// `dev` of `ns` gets a global IPv6 address within 15 s: the line's
/// provider answers Router Solicitations.
pub(super) fn slaac_probe(ns: &Ns, dev: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let a = ns.ip_json(&format!("-6 addr show dev {dev} scope global"))?;
        if a.as_array().is_some_and(|l| {
            l.iter()
                .any(|i| i["addr_info"].as_array().is_some_and(|x| !x.is_empty()))
        }) {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "Router Advertisements gave a probe client no address in 15 s"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Whether `program` is an executable in a directory of `PATH`.
fn in_path(program: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::env::var_os("PATH").is_some_and(|p| {
        std::env::split_paths(&p)
            .any(|d| fs::metadata(d.join(program)).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0))
    })
}

/// A PPPoE discovery on `dev`: ppp's `pppoe-discovery`, else rp-pppoe's
/// `pppoe -A`.
fn pppoe_discovery(ns: &Ns, dev: &str) -> Result<String> {
    let out = if in_path("pppoe-discovery") {
        ns.output("pppoe-discovery", ["-I", dev])?
    } else {
        ns.output("pppoe", ["-A", "-I", dev])?
    };
    Ok(crate::polywan::output_text(&out))
}

/// Watches the helpers until systemd ends the process: the first death is
/// logged and recorded as `degraded`, unless the fixture is being stopped.
fn watch(mut state: State) -> Result<()> {
    loop {
        std::thread::sleep(Duration::from_secs(1));
        if state.phase != Phase::Ready {
            continue;
        }
        let Some((name, pid)) = state.helpers.iter().find(|(_, p)| netns::exited(*p)).cloned() else {
            continue;
        };
        // `vm fixture stop` writes `stopping` before it kills anything: a
        // death it causes is seen after that, and not reported.
        std::thread::sleep(Duration::from_secs(2));
        if read_state().is_some_and(|s| matches!(s.phase, Phase::Stopping | Phase::Stopped)) {
            state.phase = Phase::Stopping;
            continue;
        }
        let reason = format!("{name} (pid {pid}) exited");
        eprintln!("polywan-testbed fixture: degraded: {reason}");
        state.enter(Phase::Degraded, Some(reason.clone()))?;
        notify(&format!("STATUS=degraded: {reason}\n"));
    }
}

/// `polywan-testbed vm fixture stop` (`ExecStop=`): destroys the run.
pub fn stop() -> Result<()> {
    let mut state = read_state().map_or_else(|| State::new(Phase::Stopping), Ok)?;
    state.enter(Phase::Stopping, state.reason.clone())?;
    let destroyed = topology::destroy(RUN_ID, &work_root());
    // The radios go after their namespaces, whatever became of those.
    let r = wifi::stop().and(destroyed);
    state.enter(Phase::Stopped, r.as_ref().err().map(|e| format!("{e:#}")))?;
    r
}

/// Sends `message` to systemd (`NOTIFY_SOCKET`), if it listens.
fn notify(message: &str) {
    let Some(target) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let target = target.to_string_lossy().into_owned();
    let sent = (|| -> std::io::Result<()> {
        let address = match target.strip_prefix('@') {
            Some(name) => std::os::unix::net::SocketAddr::from_abstract_name(name)?,
            None => std::os::unix::net::SocketAddr::from_pathname(&target)?,
        };
        UnixDatagram::unbound()?.send_to_addr(message.as_bytes(), &address)?;
        Ok(())
    })();
    if let Err(e) = sent {
        let _ = writeln!(std::io::stderr(), "polywan-testbed fixture: notifying systemd: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(phase: Phase) -> State {
        State {
            phase,
            boot_id: "b".into(),
            pid: 1,
            reason: Some("provider A's server (pid 9) exited".into()),
            helpers: vec![],
            probes: vec![],
            since: 0,
        }
    }

    #[test]
    fn only_a_degraded_or_failed_fixture_stops_an_operation() {
        assert!(check(None).is_ok());
        for p in [Phase::Starting, Phase::Ready, Phase::Stopping, Phase::Stopped] {
            assert!(check(Some(&state(p))).is_ok(), "{p}");
        }
        for p in [Phase::Degraded, Phase::Failed] {
            let e = check(Some(&state(p))).unwrap_err().to_string();
            assert!(e.contains(&format!("the fixture is {p}")) && e.contains("pid 9"), "{e}");
        }
    }

    #[test]
    fn operations_on_the_fixture_need_it_ready_and_supervised() {
        assert!(ready(Some(&state(Phase::Ready)), "active/running").is_ok());
        let e = ready(Some(&state(Phase::Ready)), "failed/failed")
            .unwrap_err()
            .to_string();
        assert!(e.contains("supervisor is not running"), "{e}");
        for p in [Phase::Starting, Phase::Stopping, Phase::Stopped] {
            let e = ready(Some(&state(p)), "active/running").unwrap_err().to_string();
            assert!(e.contains(&format!("the fixture is {p}, not ready")), "{e}");
        }
        assert!(ready(None, "inactive/dead").is_err());
        assert!(uses_fixture("vm.egress") && uses_fixture("lines.configure") && uses_fixture("caps.pppoe"));
        assert!(!uses_fixture("vm.read") && !uses_fixture("vm.nics") && !uses_fixture("caps.check"));
    }

    #[test]
    fn the_spec_follows_the_targets_pairs() {
        let s = Spec::pairs(true, true, false);
        assert_eq!(s.devices.a.router, "bc:24:11:f8:0b:01");
        assert_eq!(s.devices.b.peer, "bc:24:11:f8:0c:02");
        assert_eq!(
            s.devices.c.as_ref().map(|p| p.router.as_str()),
            Some("bc:24:11:f8:0d:01")
        );
        assert_eq!(
            s.devices.lan.as_ref().map(|p| p.peer.as_str()),
            Some("bc:24:11:f8:0e:02")
        );
        assert_eq!(s.uplinks(), [Uplink::A, Uplink::B, Uplink::C]);
        let o = s.options();
        assert_eq!(o.router, RouterNs::Root);
        assert_eq!(o.downlink, Downlink::Veth);
        assert_eq!(o.lines, LineManager::Distribution);
        assert_eq!(o.run_id.as_deref(), Some(RUN_ID));
        // The options a borrowed router takes: checked as the build would.
        crate::root::check_options(&o).unwrap();
        let h = Spec::pairs(false, false, true);
        assert!(h.devices.c.is_none() && h.devices.lan.is_none());
        assert_eq!(h.options().downlink, Downlink::None);
        assert_eq!(h.families(), [Family::V4]);
        crate::root::check_options(&h.options()).unwrap();
        let text = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<Spec>(&text).unwrap(), s);
        // The Wi-Fi is off unless asked, also in a spec written without it.
        assert!(!s.wifi && h.clone().with_wifi().wifi);
        let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
        v.as_object_mut().unwrap().remove("wifi");
        assert_eq!(serde_json::from_value::<Spec>(v).unwrap(), s);
    }

    #[test]
    fn the_unit_is_a_notify_service_ordered_before_the_lines_and_polywan() {
        let u = unit_text();
        for line in [
            "Type=notify",
            "NotifyAccess=main",
            "Before=network-pre.target polywan.service",
            "Wants=network-pre.target",
            "KillMode=mixed",
            "WantedBy=multi-user.target",
            &format!("ExecStart={GUEST_BIN} vm fixture run"),
            &format!("ExecStop={GUEST_BIN} vm fixture stop"),
        ] {
            assert!(u.lines().any(|l| l == line), "{line} missing:\n{u}");
        }
        // The run's delegated control group is polywan-testbed-<run>.service.
        assert_ne!(format!("polywan-testbed-{RUN_ID}.service"), UNIT);
    }

    #[test]
    fn states_round_trip_and_name_their_phase() {
        let s = state(Phase::Degraded);
        let text = serde_json::to_string(&s).unwrap();
        assert!(text.contains(r#""phase":"degraded""#), "{text}");
        assert_eq!(serde_json::from_str::<State>(&text).unwrap(), s);
        assert_eq!(Phase::Stopping.to_string(), "stopping");
    }

    #[test]
    fn the_fixtures_own_operations_pass_the_gate() {
        // Whatever the machine's state: the gate never stops these.
        for op in ["fixture.status", "fixture.wait", "case.teardown"] {
            assert!(gate(op).is_ok(), "{op}");
        }
    }
}
