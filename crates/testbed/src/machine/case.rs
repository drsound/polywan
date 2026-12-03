//! A `vm` case's own changes to the machine, recorded in [`CASE_DIR`] as a
//! topology run records its own (`owned.jsonl`, [`crate::root`]) and undone
//! by `case.teardown`: the fixture's unit and spec, the drop-in that makes
//! `polywan.service` require the fixture, the installed package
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
use crate::plan::{self, Family, Node, Uplink};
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

/// Writes `text` to `path` (mode `mode`), its first change recorded in
/// the case's record (SELinux label restored).
pub(crate) fn write_recorded(path: &str, text: &str, mode: u32) -> Result<()> {
    let dir = case_dir()?;
    let path = Path::new(path);
    installed::make_dirs(dir, path.parent().context("a file's directory")?)?;
    installed::keep(dir, path)?;
    write_new(path, text, mode)?;
    installed::restorecon(path)
}

/// Makes the case's changes durable before anything else happens: a power
/// cut soon after a write would otherwise find files empty (delayed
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

/// How the package goes in: PolyWAN's package in the target's format,
/// installed the way that distribution's users install a downloaded
/// package, or the installed-binary path (the static binary and the
/// package's unit and sysusers file where the package puts them).
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Package {
    /// A `.deb` already copied into the guest: `dpkg -i`.
    Deb(String),
    /// An `.rpm` already copied into the guest: `dnf install` of the file,
    /// its dependencies from the installed packages (the repositories are
    /// left out: the machine is offline during cases).
    Rpm(String),
    /// The AUR package's directory already copied into the guest (its
    /// `PKGBUILD`, install script and sources, as the release builds
    /// them): built by `makepkg` as an unprivileged user, as AUR users
    /// build it, then `pacman -U`.
    Aur(String),
    /// The static `polywan` binary already copied into the guest.
    Binary(String),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Installed {
    /// `deb`, `rpm`, `aur` or `binary`.
    pub method: String,
    /// `polywan --version`.
    pub version: String,
    /// What the package manager says it installed (`polywan` or
    /// `polywan-bin` and its version); empty on the installed-binary path.
    pub package: String,
}

/// Where the AUR package is built.
const AUR_BUILD: &str = "/var/tmp/polywan-testbed-aur";

/// `installed.install`. A package is left to the snapshot's rollback; the
/// installed-binary path's files are recorded and removed at the
/// teardown.
pub fn install_package(p: Package) -> Result<Installed> {
    let (method, package) = match &p {
        Package::Deb(deb) => {
            netns::host("dpkg", ["-i", deb.as_str()]).context("installing the .deb")?;
            ("deb", netns::host("dpkg-query", ["-W", "polywan"])?)
        }
        Package::Rpm(rpm) => {
            netns::host("dnf", ["-y", "--disablerepo=*", "install", rpm.as_str()]).context("installing the .rpm")?;
            ("rpm", netns::host("rpm", ["-q", "polywan"])?)
        }
        Package::Aur(dir) => {
            let script = format!(
                "set -e; rm -rf {AUR_BUILD}; cp -r {dir} {AUR_BUILD}; chown -R nobody: {AUR_BUILD}; cd {AUR_BUILD}; \
                 runuser -u nobody -- env HOME={AUR_BUILD} makepkg --noconfirm --nocolor; \
                 pacman -U --noconfirm {AUR_BUILD}/polywan-bin-*.pkg.tar.*; cd /; rm -rf {AUR_BUILD}"
            );
            netns::host("sh", ["-c", script.as_str()]).context("building and installing the AUR package")?;
            ("aur", netns::host("pacman", ["-Q", "polywan-bin"])?)
        }
        Package::Binary(bin) => {
            let dir = case_dir()?;
            installed::keep(dir, Path::new(installed::BINARY))?;
            fs::copy(bin, installed::BINARY).with_context(|| format!("copying {bin}"))?;
            fs::set_permissions(installed::BINARY, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
            installed::restorecon(Path::new(installed::BINARY))?;
            write_recorded("/usr/lib/systemd/system/polywan.service", PACKAGED_UNIT, 0o644)?;
            write_recorded("/usr/lib/sysusers.d/polywan.conf", PACKAGED_SYSUSERS, 0o644)?;
            netns::host("systemd-sysusers", ["polywan.conf"])?;
            netns::host("systemctl", ["daemon-reload"])?;
            ("binary", String::new())
        }
    };
    durable()?;
    Ok(Installed {
        method: method.into(),
        version: netns::host(installed::BINARY, ["--version"])?.trim().to_owned(),
        package: package.trim().to_owned(),
    })
}

/// The emulated armv7 machine's substitute (QEMU with TCG, the vm level's
/// only emulated target): there `nft` runs exceed the daemon's 10 s
/// deadline for minutes after a start, the start took up to 88 s against
/// the packaged unit's 90 s, and a reconciler pass with timed-out `nft`
/// runs outlasted the watchdog's 30 s (IMPL-12's keep-alives at most a
/// third of it plus a pass apart), so systemd killed a daemon that was
/// only slow. A longer start timeout and watchdog interval keep the unit's
/// behaviour otherwise as packaged; the packaged values are exercised on
/// every x86_64 target. No real armv7 machine runs the vm level: the Pi's
/// records are of the arm64 build.
const EMULATED: &str = if cfg!(target_arch = "arm") {
    "# The emulated armv7 machine (QEMU TCG) is several times slower than real hardware.\n[Service]\nTimeoutStartSec=300s\nWatchdogSec=120s\n"
} else {
    ""
};

/// `installed.require_fixture`: PolyWAN starts after the fixture and
/// needs it, from every boot on; on the emulated armv7 machine,
/// with [`EMULATED`]'s longer bounds.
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
            "# polywan-testbed: PolyWAN starts after the vm level's fixture and needs it.\n[Unit]\nRequires={UNIT}\nAfter={UNIT}\n{EMULATED}"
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
/// if asked, and started or restarted (returns once the daemon sent
/// `READY=1`).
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
    // A restart, so that a configuration written while PolyWAN runs takes
    // effect (`start` of a running unit does nothing).
    s.restart()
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

#[derive(Debug, Serialize, Deserialize)]
pub struct EgressInput {
    /// Connections per family.
    pub count: usize,
    /// Distinct test servers the connections cycle over.
    pub destinations: u8,
}

/// What `vm.egress` saw: the connections as the servers saw them, and the
/// router's egress as each provider counted it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EgressReport {
    pub connections: Vec<(Family, Vec<ConnResult>)>,
    /// For each uplink of the fixture and family: the distinct TCP
    /// connections to the test servers (opening segments, retransmissions
    /// counted once) that the uplink's provider received from the router.
    pub counted: Vec<(Uplink, Family, usize)>,
    /// Opening segments a provider received with a source that is not the
    /// router's on that provider's line (traffic leaving by the wrong
    /// uplink, which per-provider totals alone could hide).
    #[serde(default)]
    pub foreign: Vec<String>,
}

/// Whether `src` is an address the router can have on `u`'s line: the
/// uplink's public prefixes, and for provider B its CGNAT customer link
/// (`plan`'s address table).
fn from_line(u: Uplink, src: std::net::IpAddr) -> bool {
    plan::attribute(src) == Some(u)
        || (u == Uplink::B && "100.64.0.0/24".parse::<plan::Prefix>().is_ok_and(|p| p.contains(src)))
}

/// `vm.egress`: [`traffic`] with every provider capturing what it
/// receives from the router (PPPoE frames decoded), so that the traffic
/// leaving the machine is counted where it arrives, per provider and
/// family, not inferred from routes or from the servers' view.
pub fn egress(e: EgressInput) -> Result<EgressReport> {
    let spec = fixture::read_spec()?;
    let topo = fixture::topology()?;
    let node = if spec.host { Node::Router } else { Node::Client };
    let mut captures = topo.capture_uplinks()?;
    let connections = spec
        .families()
        .into_iter()
        .map(|f| Ok((f, topo.connect_many(node, f, e.destinations, e.count, false)?)))
        .collect::<Result<Vec<_>>>()?;
    // Late frames included.
    let packets = captures.packets_after(Duration::from_millis(500))?;
    let mut seen = std::collections::BTreeSet::new();
    let mut foreign = std::collections::BTreeSet::new();
    for (u, p) in packets {
        if p.is_syn()
            && p.dport == Some(plan::TCP_PORT)
            && let (Some(f), Some(src), Some(sport), Some(dst)) = (p.family(), p.src, p.sport, p.dst)
        {
            seen.insert((u, f, src, sport, dst));
            if !from_line(u, src) {
                foreign.insert(format!("{src} port {sport} to {dst} at provider {u}"));
            }
        }
    }
    let mut counted = Vec::new();
    for u in spec.uplinks() {
        for f in spec.families() {
            let n = seen.iter().filter(|(su, sf, ..)| *su == u && *sf == f).count();
            counted.push((u, f, n));
        }
    }
    Ok(EgressReport {
        connections,
        counted,
        foreign: foreign.into_iter().collect(),
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UdpEgressInput {
    /// The destination port of the datagrams.
    pub port: u16,
    /// Datagrams per family, each from a fresh socket.
    pub count: usize,
}

/// What `vm.udp_egress` saw, per family: the datagrams each provider
/// received from the router, and the senders' errors (a kill switch's
/// `drop` in the output path answers `sendto` with EPERM).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UdpEgressReport {
    pub counted: Vec<(Family, Uplink, usize)>,
    pub errors: Vec<String>,
}

impl UdpEgressReport {
    /// The datagrams counted at every provider, all families.
    pub fn total(&self) -> usize {
        self.counted.iter().map(|(.., n)| n).sum()
    }
}

/// `vm.udp_egress`: router-originated UDP datagrams (the machine's own,
/// unbound) to the internet's first test server at `port`, in every family
/// the fixture configures, counted where they arrive: at the providers'
/// captures, so that a datagram the kill switch lets through is told from
/// one it drops whatever the destination answers (nothing listens there).
pub fn udp_egress(e: UdpEgressInput) -> Result<UdpEgressReport> {
    let spec = fixture::read_spec()?;
    let topo = fixture::topology()?;
    let mut captures = topo.capture_uplinks()?;
    let mut errors = Vec::new();
    for f in spec.families() {
        let dst = std::net::SocketAddr::new(plan::server(f, 1), e.port);
        let any: std::net::SocketAddr = match f {
            Family::V4 => "0.0.0.0:0".parse()?,
            Family::V6 => "[::]:0".parse()?,
        };
        for _ in 0..e.count {
            let r = std::net::UdpSocket::bind(any).and_then(|s| s.send_to(b"polywan-testbed", dst));
            if let Err(err) = r {
                errors.push(format!("{f} to {dst}: {err}"));
            }
        }
    }
    let packets = captures.packets_after(Duration::from_millis(500))?;
    let mut counted = Vec::new();
    for u in spec.uplinks() {
        for f in spec.families() {
            let n = packets
                .iter()
                .filter(|(pu, p)| {
                    *pu == u
                        && p.is_udp()
                        && p.family() == Some(f)
                        && p.dport == Some(e.port)
                        && p.dst == Some(plan::server(f, 1))
                })
                .count();
            counted.push((f, u, n));
        }
    }
    Ok(UdpEgressReport { counted, errors })
}

/// The internet's resolver of `fixture.dns`: its transient unit, its hosts
/// file and its query log.
pub const DNS_UNIT: &str = "polywan-testbed-dns.service";
pub const DNS_HOSTS: &str = "/run/polywan-testbed/dns.hosts";
pub const DNS_LOG: &str = "/run/polywan-testbed/dns.log";
const DNS_PID: &str = "/run/polywan-testbed/dns.pid";

#[derive(Debug, Serialize, Deserialize)]
pub struct DnsNames {
    /// The names it answers, with their addresses (any other name is
    /// refused: no upstream, which resolvers take as a temporary failure,
    /// like a query the kill switch drops).
    pub names: Vec<(String, std::net::IpAddr)>,
}

/// `fixture.dns`: a resolver on the internet node at
/// [`plan::dns_server`]'s addresses (off every line's network: its
/// queries leave through an uplink), started at the first call as a
/// transient unit, so that it outlives the operation (the snapshot's
/// rollback removes it with the rest), its names replaced at every call
/// (dnsmasq reads its hosts file again at SIGHUP, and the call returns
/// once its log says so). Each query is logged in [`DNS_LOG`] with its
/// source.
pub fn dns(d: DnsNames) -> Result<()> {
    let hosts: String = d.names.iter().map(|(n, a)| format!("{a} {n}\n")).collect();
    let dir = Path::new(DNS_HOSTS).parent().context("hosts path")?;
    fs::create_dir_all(dir)?;
    fs::write(DNS_HOSTS, hosts)?;
    // dnsmasq logs "read FILE - N names" (or "addresses") at each reading.
    let reads = || {
        fs::read_to_string(DNS_LOG)
            .unwrap_or_default()
            .matches(&format!("read {DNS_HOSTS}"))
            .count()
    };
    let wait_read = |before: usize, what: &str| -> Result<()> {
        let start = Instant::now();
        while reads() <= before {
            ensure!(
                start.elapsed() < Duration::from_secs(10),
                "the internet's resolver {what}: {}",
                fs::read_to_string(DNS_LOG).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    };
    if unit::active_state(DNS_UNIT)?.starts_with("active") {
        let before = reads();
        // To dnsmasq alone: the unit's main process is the testbed's
        // `exec`, which a SIGHUP would end, and the unit with it.
        let pid = fs::read_to_string(DNS_PID).with_context(|| format!("reading {DNS_PID}"))?;
        netns::host("kill", ["-HUP", pid.trim()])?;
        return wait_read(before, "did not read its names again");
    }
    let topo = fixture::topology()?;
    let (v4, v6) = (plan::dns_server(Family::V4), plan::dns_server(Family::V6));
    topo.ensure_endpoints([v4, v6])?;
    fs::write(DNS_LOG, "")?;
    // The testbed's `exec` as the unit's main process, as the fixture
    // starts its own helpers: under SELinux (alma10) a unit whose main
    // process is `ip` runs dnsmasq confined, which may not write its log.
    let mut args: Vec<String> = [
        format!("--unit={DNS_UNIT}").as_str(),
        "--collect",
        "--quiet",
        // Its log's times in UTC, whatever the guest's zone (the vm
        // level's cases compare them with events' times).
        "--setenv=TZ=UTC",
        super::GUEST_BIN,
        "exec",
        RUN_ID,
        "inet",
        "dnsmasq",
        "--keep-in-foreground",
        format!("--pid-file={DNS_PID}").as_str(),
        "--conf-file=/dev/null",
        "--no-resolv",
        "--no-hosts",
        "--port=53",
        "--user=root",
        "--bind-interfaces",
        "--log-queries",
    ]
    .iter()
    .map(|a| a.to_string())
    .collect();
    args.extend([
        format!("--addn-hosts={DNS_HOSTS}"),
        format!("--listen-address={v4}"),
        format!("--listen-address={v6}"),
        format!("--log-facility={DNS_LOG}"),
    ]);
    netns::host("systemd-run", args)?;
    wait_read(0, "did not start")
}

/// `fixture.wg_peer`: WireGuard server 1 on the internet node
/// ([`crate::topology::Topology::start_wireguard_peer`]: a kernel device,
/// no process), its keys and the router's returned for the machine's own
/// configuration.
pub fn wg_peer(_: ()) -> Result<crate::vpn::WgPeer> {
    fixture::topology()?.start_wireguard_peer(1)
}

/// The PPP-over-TCP VPN server's transient unit (`fixture.ppp_vpn`).
pub const PPP_VPN_UNIT: &str = "polywan-testbed-ppp-vpn.service";

/// `fixture.ppp_vpn`: a PPP-based VPN's server on the internet node (AS-65's
/// vm cell): socat listening at [`plan::ppp_vpn_endpoint`]'s IPv4 address,
/// each connection handed to the distribution's pppd (IPCP with fixed
/// addresses, IPv6CP with fixed interface identifiers), as a transient
/// unit. The server has its own `/etc/ppp` (the namespace's, without the
/// distribution's options), whose `ipv6-up` gives the server its global
/// tunnel address and routes the router's through the link, and its own
/// `/run` (its pid file would otherwise be the router's `/run/pppN.pid`).
pub fn ppp_vpn(_: ()) -> Result<()> {
    let topo = fixture::topology()?;
    let (v4, v6) = (Family::V4, Family::V6);
    if unit::active_state(PPP_VPN_UNIT)?.starts_with("active") {
        return Ok(());
    }
    topo.ensure_endpoints([plan::ppp_vpn_endpoint(v4), plan::ppp_vpn_endpoint(v6)])?;
    let etc = topo.netns_etc(Node::Inet).join("ppp");
    fs::create_dir_all(&etc)?;
    let script = |name: &str, text: String| -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let p = etc.join(name);
        fs::write(&p, text)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755))?;
        Ok(())
    };
    script(
        "ipv6-up",
        format!(
            "#!/bin/sh\n# polywan-testbed PPP VPN server, pppd ipv6-up: $1 is the interface.\n\
             PATH=/usr/local/sbin:/usr/sbin:/sbin:$PATH\n\
             ip -6 addr add {}/128 dev \"$1\" nodad\nip -6 route add {}/128 dev \"$1\"\n",
            plan::ppp_vpn_addr(v6, 1),
            plan::ppp_vpn_addr(v6, 2)
        ),
    )?;
    script(
        "server",
        format!(
            "#!/bin/sh\n# polywan-testbed PPP VPN server: one pppd per connection, on socat's socket.\n\
             PATH=/usr/local/sbin:/usr/sbin:/sbin:$PATH\n\
             exec pppd notty nodetach noauth local {}:{} +ipv6 ipv6 ::1,::2 noccp novj nodeflate nobsdcomp \
             lcp-echo-interval 1 lcp-echo-failure 5 ip-up-script /bin/true ip-down-script /bin/true\n",
            plan::ppp_vpn_addr(v4, 1),
            plan::ppp_vpn_addr(v4, 2)
        ),
    )?;
    let listen = format!(
        "mount -t tmpfs polywan-testbed /run && exec socat TCP-LISTEN:{},bind={},reuseaddr,fork EXEC:/etc/ppp/server",
        plan::PPP_VPN_PORT,
        plan::ppp_vpn_endpoint(v4)
    );
    netns::host(
        "systemd-run",
        [
            format!("--unit={PPP_VPN_UNIT}").as_str(),
            "--collect",
            "--quiet",
            super::GUEST_BIN,
            "exec",
            RUN_ID,
            "inet",
            "sh",
            "-c",
            listen.as_str(),
        ],
    )?;
    let start = Instant::now();
    loop {
        let ss = topo
            .inet()
            .run("ss", ["-Hltn", &format!("sport = :{}", plan::PPP_VPN_PORT)])?;
        if !ss.trim().is_empty() {
            return Ok(());
        }
        // The emulated armv7 target can take more than 10 s to start it.
        ensure!(
            start.elapsed() < Duration::from_secs(30),
            "the PPP VPN server is not listening ({PPP_VPN_UNIT} {})",
            unit::active_state(PPP_VPN_UNIT).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ProviderTcpInput {
    pub dst: std::net::SocketAddr,
    pub millis: u64,
}

/// `vm.provider_tcp`: the TCP segments to `dst` each provider receives
/// from the router in `millis` (a running connection's, such as a VPN's
/// transport with its keepalives), per uplink.
pub fn provider_tcp(i: ProviderTcpInput) -> Result<Vec<(Uplink, usize)>> {
    let spec = fixture::read_spec()?;
    let topo = fixture::topology()?;
    let mut captures = topo.capture_uplinks()?;
    std::thread::sleep(Duration::from_millis(i.millis));
    let packets = captures.packets_after(Duration::from_millis(200))?;
    Ok(spec
        .uplinks()
        .into_iter()
        .map(|u| {
            let n = packets
                .iter()
                .filter(|(pu, p)| {
                    *pu == u
                        && p.proto == Some(crate::capture::TCP)
                        && p.dst == Some(i.dst.ip())
                        && p.dport == Some(i.dst.port())
                })
                .count();
            (u, n)
        })
        .collect())
}

/// `fixture.pppoe_reset`: provider C ends the PPPoE session (its pppd
/// terminates the link); the line's own configuration must reconnect.
pub fn pppoe_reset(_: ()) -> Result<()> {
    fixture::topology()?.pppoe_reset()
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
    // The fixture's helpers that operations started (absent units fail the
    // stop, which is nothing to undo).
    let _ = netns::host("systemctl", ["stop", DNS_UNIT, PPP_VPN_UNIT]);
    let entries = root::read_record(Path::new(CASE_DIR))?;
    // No entry names a namespace: the run id names none of the machine's.
    let mut errors = root::undo("vmcase", &entries);
    for helper in [DNS_UNIT, PPP_VPN_UNIT] {
        let state = unit::active_state(helper)?;
        if state.starts_with("active") || state.starts_with("deactivating") {
            errors.push(format!("{helper} still {state} after its stop"));
        }
    }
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
