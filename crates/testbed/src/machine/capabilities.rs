//! The capability manifest of the `vm` level's targets
//! (`tests/vm/targets/capabilities.toml`, pkg8-design.md PK8-D8, PK8-D15,
//! PK8-D21): what each target has, so that a case selects its targets by
//! capability rather than by name, and the guest's side of the checks
//! that prove it (`vm_targets_match_their_description`): every declared
//! capability is exercised on the machine, so that a manifest that lies
//! fails.
//!
//! The manifest is compiled into the testbed binary: the driver reads it
//! for the case's choices (the line manager, the package format, host
//! mode on the desktops), and passes a target's entry to the guest's
//! checks, which never read it themselves.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use super::fixture::{self, RUN_ID};
use super::lines::Manager;
use super::op::read_trimmed as read;
use crate::netns::{self, Ns};
use crate::topology::prefix;

/// The manifest's text, as the repository has it.
pub const MANIFEST: &str = include_str!("../../../../tests/vm/targets/capabilities.toml");

/// The management NIC's hardware address (`tests/vm/targets/common.sh`).
pub const MANAGEMENT_MAC: &str = "bc:24:11:f8:0a:02";

/// Every target's entry.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub targets: BTreeMap<String, Capabilities>,
}

impl Manifest {
    /// The manifest compiled in.
    pub fn get() -> Result<Manifest> {
        Manifest::parse(MANIFEST)
    }

    pub fn parse(text: &str) -> Result<Manifest> {
        let m: Manifest = toml::from_str(text).context("tests/vm/targets/capabilities.toml")?;
        for (name, c) in &m.targets {
            c.consistent().with_context(|| format!("target {name}"))?;
        }
        Ok(m)
    }

    /// `name`'s entry.
    pub fn target(&self, name: &str) -> Result<&Capabilities> {
        self.targets
            .get(name)
            .with_context(|| format!("{name} has no entry in tests/vm/targets/capabilities.toml"))
    }
}

/// The machine's processor architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    X86_64,
    Armv7,
}

/// How the cases run PolyWAN on the target, by the target's use (not a
/// capability: nothing to check).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The router of a LAN (the fixture's LAN client behind it).
    Router,
    /// A host: the machine's own traffic over its uplinks, no LAN, as on
    /// desktops and workstations.
    Host,
}

/// The format of the distribution's packages, the one PolyWAN's package
/// for that target takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageFormat {
    Deb,
    Rpm,
    /// An Arch Linux package built from the AUR (pacman's format).
    Aur,
}

/// The security module confining programs, as the distribution enables
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lsm {
    /// SELinux enforcing under the distribution's policy.
    Selinux,
    /// AppArmor with the distribution's profiles loaded.
    Apparmor,
    None,
}

/// A firewall frontend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Firewall {
    Firewalld,
    Ufw,
}

/// An installed firewall frontend's state as shipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallState {
    Active,
    Inactive,
}

/// How a PPPoE line is configured on the target (PK8-D21): its supported
/// configuration, which the scenario cases use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Pppoe {
    /// NetworkManager's PPPoE connection.
    Nm,
    /// ifupdown's `ppp` provider (`pon`/`poff`, `persist`).
    Ifupdown,
    /// A `pppd` peer started by a systemd unit (netplan has no PPPoE).
    Pppd,
    /// None: the fixture has no PPPoE provider on this target (no PPPoE
    /// server for the distribution).
    None,
}

/// What a target has. Every key is required: the manifest says what is
/// absent as plainly as what is there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    pub arch: Arch,
    pub mode: Mode,
    /// A desktop: a graphical session (a display manager's greeter or a
    /// user's) runs after boot.
    pub desktop: bool,
    /// The network manager that configures the machine's lines.
    pub lines: Manager,
    pub package: PackageFormat,
    /// The running kernel's series (`major.minor`).
    pub kernel_series: String,
    /// The kernel has the `ovpn` module (OpenVPN's data channel offload).
    pub ovpn: bool,
    pub lsm: Lsm,
    /// Booted with UEFI Secure Boot, the kernel locked down by it.
    pub secure_boot: bool,
    /// The firewall frontends installed, each with its state as shipped
    /// (at most one active).
    pub firewalls: BTreeMap<Firewall, FirewallState>,
    /// systemd-resolved runs and owns the resolver.
    pub resolved: bool,
    /// Two test users (`alice`, `bob`) with lingering user managers.
    pub users: bool,
    /// The kernel's log reaches the driving host over netconsole (the
    /// console log level as shipped lets it through).
    pub netconsole: bool,
    /// Suspend to RAM (deep sleep) with an RTC wake.
    pub suspend: bool,
    /// NIC hot-plug through the hypervisor (preflighted slots).
    pub hotplug: bool,
    /// The simulated Wi-Fi (mac80211_hwsim, the access points in the
    /// fixture, the station in the machine's NetworkManager).
    pub wifi: bool,
    /// The target's PPPoE configuration.
    pub pppoe: Pppoe,
    /// Docker's engine.
    pub docker: bool,
    pub tailscale: bool,
    pub headscale: bool,
    /// strongSwan (swanctl) with the kernel's IPsec (XFRM).
    pub strongswan: bool,
    /// NetworkManager's VPN plugins (`openvpn`, `openconnect`).
    pub nm_vpn: Vec<String>,
    /// NetworkManager's CLAT (`ipv4.clat`, 1.58 and later), which
    /// translates IPv4 over an IPv6-only line.
    pub nm_clat: bool,
    /// Firefox as a snap.
    pub firefox_snap: bool,
    pub flatpak: bool,
}

impl Capabilities {
    /// The rules between keys.
    fn consistent(&self) -> Result<()> {
        ensure!(
            self.firewalls.values().filter(|s| **s == FirewallState::Active).count() <= 1,
            "two active firewall frontends"
        );
        ensure!(
            !self.wifi || self.lines == Manager::Nm,
            "the simulated Wi-Fi's station is configured through NetworkManager only"
        );
        ensure!(
            self.pppoe != Pppoe::Nm || self.lines == Manager::Nm,
            "a NetworkManager PPPoE line on a target whose lines are not NetworkManager's"
        );
        ensure!(
            self.nm_vpn.is_empty() || self.lines == Manager::Nm,
            "NetworkManager VPN plugins without NetworkManager"
        );
        ensure!(
            !self.nm_clat || self.lines == Manager::Nm,
            "NetworkManager's CLAT without NetworkManager"
        );
        for p in &self.nm_vpn {
            ensure!(
                ["openvpn", "openconnect"].contains(&p.as_str()),
                "unknown NetworkManager VPN plugin {p}"
            );
        }
        let parts: Vec<&str> = self.kernel_series.split('.').collect();
        ensure!(
            parts.len() == 2 && parts.iter().all(|p| p.parse::<u32>().is_ok()),
            "kernel_series {:?} is not major.minor",
            self.kernel_series
        );
        Ok(())
    }
}

/// One capability's check in the guest.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub capability: String,
    pub ok: bool,
    /// What was seen.
    pub detail: String,
}

/// How long any program a check runs may take: a check never hangs the
/// case (a client waiting for a server that never comes).
const COMMAND_TIMEOUT: &str = "30";

/// `program ARGS` in the guest, bounded by [`COMMAND_TIMEOUT`]: its
/// standard output, or an error with its output.
fn run<const N: usize>(program: &str, args: [&str; N]) -> Result<String> {
    netns::host("timeout", ["-k", "5", COMMAND_TIMEOUT, program].into_iter().chain(args))
}

/// `sh -c COMMAND` in the guest, bounded: its standard output, or an
/// error with its output.
fn sh(command: &str) -> Result<String> {
    run("sh", ["-c", command])
}

/// Whether `command` exits with 0 (output discarded).
fn succeeds(command: &str) -> bool {
    sh(&format!("{command} >/dev/null 2>&1")).is_ok()
}

/// `program ARGS` whatever its exit status, bounded.
fn output<const N: usize>(program: &str, args: [&str; N]) -> Result<std::process::Output> {
    std::process::Command::new("timeout")
        .args(["-k", "5", COMMAND_TIMEOUT, program])
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .with_context(|| format!("running {program}"))
}

fn has(program: &str) -> bool {
    succeeds(&format!("command -v {program}"))
}

/// The name of the interface with hardware address `mac`.
fn iface_of(mac: &str) -> Result<String> {
    super::op::nics(())?
        .into_iter()
        .find(|n| n.has_mac(mac))
        .map(|n| n.name)
        .with_context(|| format!("no interface with {mac}"))
}

/// `caps.check`: every capability of `c` the guest can prove by itself,
/// each exercised (the fixture's, the hypervisor's and netconsole's are
/// the driver's: Wi-Fi, PPPoE sessions, lines on the NIC pairs,
/// hot-plug, suspend, netconsole).
pub fn check(c: Capabilities) -> Result<Vec<Finding>> {
    let mut v = Vec::new();
    let mut push = |capability: &str, r: Result<String>| {
        let (ok, detail) = match r {
            Ok(d) => (true, d),
            Err(e) => (false, format!("{e:#}")),
        };
        v.push(Finding {
            capability: capability.to_owned(),
            ok,
            detail,
        });
    };
    push("arch", arch(c.arch));
    push("init", init());
    push("lines", manager(c.lines));
    push("package", package(c.package));
    push("kernel_series", kernel_series(&c.kernel_series));
    push("ovpn", ovpn(c.ovpn));
    push("lsm", lsm(c.lsm));
    push("secure_boot", secure_boot(c.secure_boot));
    push("firewalls", firewalls(&c.firewalls));
    push("resolved", resolved(c.resolved));
    push("users", users(c.users));
    push("desktop", desktop(c.desktop));
    push("docker", docker(c.docker));
    push("tailscale", tailscale(c.tailscale));
    push("headscale", headscale(c.headscale));
    push("strongswan", strongswan(c.strongswan));
    push("nm_vpn", nm_vpn(&c.nm_vpn));
    push("nm_clat", nm_clat(c.nm_clat));
    push("firefox_snap", firefox_snap(c.firefox_snap));
    push("flatpak", flatpak(c.flatpak));
    Ok(v)
}

fn arch(a: Arch) -> Result<String> {
    let m = sh("uname -m")?.trim().to_owned();
    let seen = match m.as_str() {
        "x86_64" => Arch::X86_64,
        "armv7l" => Arch::Armv7,
        other => bail!("uname -m: {other}"),
    };
    ensure!(seen == a, "{m}");
    Ok(m)
}

/// systemd is PID 1 and answers.
fn init() -> Result<String> {
    let comm = read("/proc/1/comm").unwrap_or_default();
    ensure!(comm == "systemd", "PID 1 is {comm}");
    // The boot finishes (a desktop's may still be starting when SSH
    // answers); `degraded` (a unit failed) is still a running manager.
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let state = output("systemctl", ["is-system-running"])?;
        let s = String::from_utf8_lossy(&state.stdout).trim().to_owned();
        if ["running", "degraded"].contains(&s.as_str()) {
            return Ok(format!("systemd, {s}"));
        }
        ensure!(
            ["initializing", "starting"].contains(&s.as_str()) && Instant::now() < deadline,
            "systemctl is-system-running: {s}"
        );
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn active(unit: &str) -> bool {
    succeeds(&format!("systemctl -q is-active {unit}"))
}

/// The declared manager configures the management NIC, from the
/// provisioning's own configuration, and the other managers do not run.
fn manager(m: Manager) -> Result<String> {
    let dev = iface_of(MANAGEMENT_MAC)?;
    let nm = active("NetworkManager.service");
    let networkd = active("systemd-networkd.service");
    let detail = match m {
        Manager::Nm => {
            ensure!(nm, "NetworkManager is not running");
            let s = run(
                "nmcli",
                ["-t", "-g", "GENERAL.STATE,GENERAL.CONNECTION", "device", "show", &dev],
            )?;
            let mut l = s.lines();
            let (state, conn) = (l.next().unwrap_or_default(), l.next().unwrap_or_default());
            ensure!(
                state.starts_with("100") && conn == "polywan-mgmt",
                "NetworkManager on {dev}: {state}, {conn}"
            );
            format!("NetworkManager has {dev} connected by polywan-mgmt")
        }
        Manager::Netplan => {
            ensure!(!nm, "NetworkManager runs");
            ensure!(networkd, "systemd-networkd is not running");
            let s = run("networkctl", ["status", "--no-pager", &dev])?;
            let file = s
                .lines()
                .find_map(|l| l.trim().strip_prefix("Network File:"))
                .map(str::trim)
                .unwrap_or_default()
                .to_owned();
            ensure!(
                file.contains("netplan-polywan-mgmt"),
                "systemd-networkd configures {dev} from {file:?}, not from netplan's polywan-mgmt:\n{s}"
            );
            let state = s
                .lines()
                .find_map(|l| l.trim().strip_prefix("State:"))
                .map(str::trim)
                .unwrap_or_default()
                .to_owned();
            ensure!(state.contains("(configured)"), "{dev}: {state}");
            format!("systemd-networkd configures {dev} from {file} ({state})")
        }
        Manager::Ifupdown => {
            ensure!(!nm, "NetworkManager runs");
            ensure!(!networkd, "systemd-networkd runs");
            let s = run("ifquery", ["--state", &dev])?;
            ensure!(s.trim() == format!("{dev}={dev}"), "ifquery --state {dev}: {s:?}");
            format!("ifupdown brought {dev} up")
        }
    };
    Ok(detail)
}

/// The distribution's package database is the declared format's and
/// holds the system's own init.
fn package(p: PackageFormat) -> Result<String> {
    let out = match p {
        PackageFormat::Deb => run("dpkg-query", ["-W", "-f", "${Status} ${Version}", "systemd"])?,
        PackageFormat::Rpm => run("rpm", ["-q", "systemd"])?,
        PackageFormat::Aur => run("pacman", ["-Q", "systemd"])?,
    };
    let out = out.trim().to_owned();
    if p == PackageFormat::Deb {
        ensure!(out.starts_with("install ok installed"), "dpkg: systemd {out}");
    }
    Ok(format!("systemd {out}"))
}

fn kernel_series(series: &str) -> Result<String> {
    let release = read("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut parts = release.split(|c: char| !c.is_ascii_digit());
    let seen = format!(
        "{}.{}",
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default()
    );
    ensure!(seen == series, "{release} is of series {seen}");
    Ok(release)
}

fn ovpn(want: bool) -> Result<String> {
    let loaded = output("modprobe", ["ovpn"])?;
    let seen = loaded.status.success() && Path::new("/sys/module/ovpn").exists();
    ensure!(
        seen == want,
        "modprobe ovpn: {}",
        crate::polywan::output_text(&loaded).trim()
    );
    Ok(if seen { "the module loads" } else { "no module" }.into())
}

fn lsm(want: Lsm) -> Result<String> {
    let selinux = read("/sys/fs/selinux/enforce").is_some_and(|e| e == "1");
    let apparmor = read("/sys/module/apparmor/parameters/enabled").is_some_and(|e| e == "Y");
    let apparmor_profiles = if apparmor {
        read("/sys/kernel/security/apparmor/profiles").map_or(0, |p| p.lines().count())
    } else {
        0
    };
    let seen = if selinux {
        Lsm::Selinux
    } else if apparmor_profiles > 0 {
        Lsm::Apparmor
    } else {
        Lsm::None
    };
    ensure!(
        seen == want,
        "SELinux enforcing {selinux}, AppArmor profiles {apparmor_profiles}"
    );
    Ok(match seen {
        Lsm::Selinux => format!(
            "SELinux enforcing, policy {}",
            read("/sys/fs/selinux/policyvers").unwrap_or_default()
        ),
        Lsm::Apparmor => format!("AppArmor, {apparmor_profiles} profiles loaded"),
        Lsm::None => "none".into(),
    })
}

/// The firmware's SecureBoot variable is set and the kernel is locked
/// down by it (what closes debugfs and unsigned modules).
fn secure_boot(want: bool) -> Result<String> {
    const VAR: &str = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d0-aa8d-00e098032b8c";
    // Four bytes of attributes, then the value; where efivarfs does not
    // show it, the kernel's own line at boot.
    let on = match fs::read(VAR) {
        Ok(b) => b.get(4) == Some(&1),
        Err(_) => run(
            "journalctl",
            ["-k", "-b", "--no-pager", "-q", "-o", "cat", "-g", "Secure boot enabled"],
        )
        .is_ok_and(|l| !l.trim().is_empty()),
    };
    let lockdown = read("/sys/kernel/security/lockdown").unwrap_or_default();
    let locked = lockdown.contains("[integrity]") || lockdown.contains("[confidentiality]");
    if want {
        ensure!(on && locked, "SecureBoot variable {on}, lockdown {lockdown:?}");
    } else {
        ensure!(!on, "the firmware booted with Secure Boot (lockdown {lockdown:?})");
    }
    Ok(format!("Secure Boot {on}, lockdown {lockdown}"))
}

/// Each installed frontend answers with the state declared; the others
/// are not installed.
fn firewalls(installed: &BTreeMap<Firewall, FirewallState>) -> Result<String> {
    let mut seen = Vec::new();
    for f in [Firewall::Firewalld, Firewall::Ufw] {
        let program = match f {
            Firewall::Firewalld => "firewall-cmd",
            Firewall::Ufw => "ufw",
        };
        let Some(state) = installed.get(&f) else {
            ensure!(!has(program), "{program} is installed");
            continue;
        };
        let on = match f {
            Firewall::Firewalld => {
                let out = output("firewall-cmd", ["--state"])?;
                let s = String::from_utf8_lossy(&out.stdout).trim().to_owned()
                    + String::from_utf8_lossy(&out.stderr).trim();
                ensure!(s == "running" || s == "not running", "firewall-cmd --state: {s}");
                let on = s == "running";
                if on {
                    // Its rules are in the kernel.
                    run("nft", ["list", "table", "inet", "firewalld"]).context("firewalld runs without its table")?;
                    let zone = run("firewall-cmd", ["--get-default-zone"])?;
                    seen.push(format!("firewalld running (zone {})", zone.trim()));
                } else {
                    seen.push("firewalld not running".into());
                }
                on
            }
            Firewall::Ufw => {
                let s = run("ufw", ["status"])?;
                let first = s.lines().next().unwrap_or_default().trim().to_owned();
                ensure!(
                    first == "Status: active" || first == "Status: inactive",
                    "ufw status: {s}"
                );
                seen.push(format!("ufw {}", first.trim_start_matches("Status: ")));
                first == "Status: active"
            }
        };
        ensure!(
            on == (*state == FirewallState::Active),
            "{f:?} {} as shipped",
            if on { "active" } else { "inactive" }
        );
    }
    Ok(if seen.is_empty() {
        "none".into()
    } else {
        seen.join(", ")
    })
}

fn resolved(want: bool) -> Result<String> {
    let on = active("systemd-resolved.service");
    ensure!(on == want, "systemd-resolved active {on}");
    if !on {
        return Ok("not running".into());
    }
    // It answers, and the resolver's configuration is its stub's.
    run("resolvectl", ["status"])?;
    let conf = fs::canonicalize("/etc/resolv.conf")?;
    ensure!(
        conf.starts_with("/run/systemd/resolve"),
        "/etc/resolv.conf is {}",
        conf.display()
    );
    Ok(format!("resolvectl answers, /etc/resolv.conf {}", conf.display()))
}

/// `alice` and `bob` linger, and their user managers run.
fn users(want: bool) -> Result<String> {
    let mut seen = Vec::new();
    for u in ["alice", "bob"] {
        let uid = sh(&format!("id -u {u}")).map(|s| s.trim().to_owned());
        let Ok(uid) = uid else {
            ensure!(!want, "no user {u}");
            continue;
        };
        let linger = run("loginctl", ["show-user", u, "-p", "Linger", "--value"]).unwrap_or_default();
        let manager = active(&format!("user@{uid}.service"));
        let state = output("systemctl", ["--user", "-M", &format!("{u}@"), "is-system-running"])?;
        let state = String::from_utf8_lossy(&state.stdout).trim().to_owned();
        let ok = linger.trim() == "yes" && manager && ["running", "degraded"].contains(&state.as_str());
        ensure!(
            ok == want,
            "{u}: linger {}, user@{uid} active {manager}, its manager {state}",
            linger.trim()
        );
        seen.push(format!("{u} ({state})"));
    }
    Ok(seen.join(", "))
}

/// A graphical session (the display manager's greeter or a user's) runs
/// within a minute of boot.
fn desktop(want: bool) -> Result<String> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let sessions = run("loginctl", ["list-sessions", "--no-legend"]).unwrap_or_default();
        let graphical: Vec<String> = sessions
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .filter_map(|id| {
                let t = run("loginctl", ["show-session", id, "-p", "Type", "-p", "Class", "--value"]).ok()?;
                let mut l = t.lines();
                let (ty, class) = (l.next()?.to_owned(), l.next().unwrap_or_default().to_owned());
                ["wayland", "x11"]
                    .contains(&ty.as_str())
                    .then(|| format!("{ty} {class}"))
            })
            .collect();
        if !graphical.is_empty() {
            ensure!(want, "graphical sessions: {}", graphical.join(", "));
            return Ok(graphical.join(", "));
        }
        if !want {
            return Ok("no graphical session".into());
        }
        ensure!(Instant::now() < deadline, "no graphical session a minute after boot");
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// `want` false: `program` is not installed.
fn absent(program: &str) -> Result<String> {
    ensure!(!has(program), "{program} is installed");
    Ok("not installed".into())
}

fn docker(want: bool) -> Result<String> {
    if !want {
        return absent("docker");
    }
    // Socket activation starts the engine where it is not running.
    let v = run("docker", ["info", "--format", "{{.ServerVersion}}"])?;
    Ok(format!("engine {}", v.trim()))
}

fn tailscale(want: bool) -> Result<String> {
    if !want {
        return absent("tailscale");
    }
    run("systemctl", ["start", "tailscaled.service"])?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        // tailscaled answers its local interface (logged out here).
        let out = output("tailscale", ["status", "--json"])?;
        let state = serde_json::from_slice::<serde_json::Value>(&out.stdout)
            .ok()
            .and_then(|v| v["BackendState"].as_str().map(str::to_owned));
        if let Some(s) = state.filter(|s| s != "NoState") {
            let _ = run("systemctl", ["stop", "tailscaled.service"]);
            return Ok(format!("tailscaled answers, {s}"));
        }
        ensure!(
            Instant::now() < deadline,
            "tailscale status: {}",
            crate::polywan::output_text(&out)
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// A server on the loopback, configured as a case configures its own
/// control server (offline: the embedded DERP server instead of
/// Tailscale's map; the packaged configuration fetches that map at start
/// and exits without the internet), answers its command line.
fn headscale(want: bool) -> Result<String> {
    if !want {
        return absent("headscale");
    }
    let dir = Path::new("/run/polywan-testbed/headscale-check");
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir)?;
    let d = dir.display();
    let config = dir.join("config.yaml");
    fs::write(
        &config,
        format!(
            "server_url: http://127.0.0.1:18080\nlisten_addr: 127.0.0.1:18080\n\
             metrics_listen_addr: 127.0.0.1:19090\ngrpc_listen_addr: 127.0.0.1:50444\n\
             noise:\n  private_key_path: {d}/noise_private.key\n\
             prefixes:\n  v4: 100.64.0.0/10\n  v6: fd7a:115c:a1e0::/48\n\
             derp:\n  server:\n    enabled: true\n    region_id: 999\n    region_code: test\n    region_name: test\n\
             \x20   stun_listen_addr: 127.0.0.1:13478\n    private_key_path: {d}/derp_server_private.key\n\
             \x20   automatically_add_embedded_derp_region: true\n    ipv4: 127.0.0.1\n\
             \x20 urls: []\n  paths: []\n  auto_update_enabled: false\n\
             database:\n  type: sqlite\n  sqlite:\n    path: {d}/db.sqlite\n\
             unix_socket: {d}/headscale.sock\nunix_socket_permission: \"0770\"\n\
             dns:\n  magic_dns: false\n  override_local_dns: false\n\
             policy:\n  mode: file\n  path: \"\"\n"
        ),
    )?;
    let config = config.display().to_string();
    let log = fs::File::create(dir.join("serve.log"))?;
    let mut server = std::process::Command::new("headscale")
        .args(["-c", &config, "serve"])
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()
        .context("starting headscale")?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let r = loop {
        let out = output("timeout", ["10", "headscale", "-c", &config, "users", "list"])?;
        if out.status.success() {
            break Ok("a server on the loopback answers".to_owned());
        }
        if Instant::now() >= deadline || server.try_wait()?.is_some() {
            let log = fs::read_to_string(dir.join("serve.log")).unwrap_or_default();
            break Err(anyhow::anyhow!(
                "headscale users list: {}\nthe server's log:\n{log}",
                crate::polywan::output_text(&out)
            ));
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    let _ = server.kill();
    let _ = server.wait();
    let _ = fs::remove_dir_all(dir);
    r
}

/// charon answers swanctl, and the kernel takes an IPsec security
/// association (in a scratch namespace).
fn strongswan(want: bool) -> Result<String> {
    if !want {
        return absent("swanctl");
    }
    run("systemctl", ["start", "strongswan.service"])?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let stats = loop {
        match run("swanctl", ["--stats"]) {
            Ok(s) => break s,
            Err(e) if Instant::now() >= deadline => {
                return Err(e.context("swanctl --stats"));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(500)),
        }
    };
    let _ = run("systemctl", ["stop", "strongswan.service"]);
    let scratch = Ns::new(format!("{}xfrm", prefix(RUN_ID)));
    run("ip", ["netns", "add", scratch.name()])?;
    let sa = scratch
        .run(
            "ip",
            [
                "xfrm",
                "state",
                "add",
                "src",
                "192.0.2.1",
                "dst",
                "192.0.2.2",
                "proto",
                "esp",
                "spi",
                "0x100",
                "mode",
                "tunnel",
                "aead",
                "rfc4106(gcm(aes))",
                "0x0102030405060708090a0b0c0d0e0f1011121314",
                "128",
            ],
        )
        .and_then(|_| scratch.run("ip", ["xfrm", "state", "list"]));
    run("ip", ["netns", "del", scratch.name()])?;
    let sa = sa?;
    ensure!(sa.contains("spi 0x00000100"), "the security association: {sa}");
    let uptime = stats.lines().next().unwrap_or_default().trim().to_owned();
    Ok(format!("charon answers ({uptime}), XFRM takes an ESP state"))
}

/// Each plugin is registered with NetworkManager (a `.name` file naming
/// its D-Bus service, which NetworkManager reads to start it) and its
/// service program runs. (A connection of the plugin's type is accepted by
/// nmcli without the plugin: no proof.)
fn nm_vpn(plugins: &[String]) -> Result<String> {
    let mut seen = Vec::new();
    for p in plugins {
        let service = format!("org.freedesktop.NetworkManager.{p}");
        let program = ["/usr/lib/NetworkManager/VPN", "/etc/NetworkManager/VPN"]
            .iter()
            .filter_map(|d| fs::read_dir(d).ok())
            .flatten()
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "name"))
            .filter_map(|e| fs::read_to_string(e.path()).ok())
            .find(|t| t.lines().any(|l| l.trim() == format!("service={service}")))
            .and_then(|t| {
                t.lines()
                    .find_map(|l| l.trim().strip_prefix("program=").map(str::to_owned))
            })
            .with_context(|| format!("no NetworkManager VPN plugin registers {service}"))?;
        run(&program, ["--help"]).with_context(|| format!("{program} --help"))?;
        seen.push(format!("{p} ({program})"));
    }
    Ok(if seen.is_empty() {
        "none".into()
    } else {
        seen.join(", ")
    })
}

fn firefox_snap(want: bool) -> Result<String> {
    let listed = has("snap") && succeeds("snap list firefox");
    ensure!(listed == want, "snap list firefox: {listed}");
    if !listed {
        return Ok("no Firefox snap".into());
    }
    // snapd answers about the snap's revision and its launcher.
    let info = run("snap", ["info", "--verbose", "firefox"])?;
    let installed = info
        .lines()
        .find(|l| l.starts_with("installed:"))
        .unwrap_or_default()
        .trim()
        .to_owned();
    ensure!(!installed.is_empty(), "snap info firefox: {info}");
    ensure!(Path::new("/snap/bin/firefox").exists(), "/snap/bin/firefox missing");
    Ok(installed)
}

/// NetworkManager 1.58 or later (its CLAT), or not.
fn nm_clat(want: bool) -> Result<String> {
    if !has("nmcli") {
        ensure!(!want, "nmcli is not installed");
        return Ok("not installed".into());
    }
    let v = run("nmcli", ["--version"])?;
    let numbers: Vec<u32> = v
        .split_whitespace()
        .last()
        .unwrap_or_default()
        .split('.')
        .map_while(|n| n.parse().ok())
        .collect();
    let clat = numbers.get(..2).is_some_and(|n| (n[0], n[1]) >= (1, 58));
    ensure!(clat == want, "{}: CLAT {clat}", v.trim());
    Ok(v.trim().to_owned())
}

fn flatpak(want: bool) -> Result<String> {
    if !want {
        return absent("flatpak");
    }
    run("flatpak", ["list"])?;
    let v = run("flatpak", ["--version"])?;
    Ok(v.trim().to_owned())
}

/// What a PPPoE session over line C proved.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PppoeSession {
    /// The session's local IPv4 address.
    pub ipv4: String,
    /// Its IPv6 link-local address (IPv6CP).
    pub ipv6_link_local: String,
    /// pppd's version.
    pub pppd: String,
}

/// `caps.pppoe`: a PPPoE session from the distribution's PPP stack (its
/// pppd, its PPPoE plugin, the kernel's PPPoE) against the fixture's
/// provider C, over line C's wire: the stack every PPPoE configuration
/// of PK8-D21 runs on. (The configuration itself, NetworkManager's,
/// ifupdown's or a pppd unit, is the packaged-unit case's, D8 6.) Run
/// from a macvlan of the router-side NIC in a scratch namespace, as the
/// fixture's probes, so that nothing of the machine's own changes.
pub fn pppoe_session(_: ()) -> Result<PppoeSession> {
    let spec = fixture::read_spec()?;
    ensure!(spec.pppoe, "the fixture has no PPPoE provider");
    let line = crate::plan::Uplink::C.carrier_iface();
    let scratch = Ns::new(format!("{}pppcheck", prefix(RUN_ID)));
    let dev = "tbxpppcheck";
    let linkname = "tb-vmfx-pppcheck";
    // A line its manager has not brought up is up for the session only
    // (as the fixture's probes leave it).
    let flags = read(format!("/sys/class/net/{line}/flags")).with_context(|| format!("no {line}"))?;
    let was_up = u32::from_str_radix(flags.trim_start_matches("0x"), 16).is_ok_and(|f| f & 1 != 0);
    let _ = netns::host("ip", ["netns", "del", scratch.name()]);
    netns::host("ip", ["netns", "add", scratch.name()])?;
    let r = (|| -> Result<PppoeSession> {
        netns::host("ip", ["link", "set", "dev", line, "up"])?;
        netns::host(
            "ip",
            ["link", "add", dev, "link", line, "type", "macvlan", "mode", "bridge"],
        )?;
        netns::host("ip", ["link", "set", "dev", dev, "netns", scratch.name()])?;
        scratch.run("ip", ["link", "set", "dev", "lo", "up"])?;
        scratch.run("ip", ["link", "set", "dev", dev, "up"])?;
        let pppd = output("pppd", ["--version"])?;
        let version = crate::polywan::output_text(&pppd).trim().to_owned();
        // `updetach`: pppd returns once the link is up (or fails).
        let out = scratch.output(
            "timeout",
            [
                "60",
                "pppd",
                "plugin",
                "pppoe.so",
                &format!("nic-{dev}"),
                "noauth",
                "+ipv6",
                "ipv6cp-accept-local",
                "noipdefault",
                "nodefaultroute",
                "user",
                "testbed",
                "unit",
                "9",
                "linkname",
                linkname,
                "maxfail",
                "1",
                "mtu",
                "1492",
                "mru",
                "1492",
                "updetach",
            ],
        )?;
        ensure!(out.status.success(), "pppd: {}", crate::polywan::output_text(&out));
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            // An error of `ip` (ppp9 gone with the session) is shown as
            // such, not as an empty listing.
            let v4 = scratch
                .run("ip", ["-4", "-o", "addr", "show", "dev", "ppp9"])
                .unwrap_or_else(|e| format!("({e:#})"));
            let v6 = scratch
                .run("ip", ["-6", "-o", "addr", "show", "dev", "ppp9", "scope", "link"])
                .unwrap_or_else(|e| format!("({e:#})"));
            let word = |s: &str| {
                let w: Vec<&str> = s.split_whitespace().collect();
                w.iter()
                    .position(|x| *x == "inet" || *x == "inet6")
                    .and_then(|i| w.get(i + 1))
                    .map(|a| (*a).to_owned())
            };
            if let (Some(ipv4), Some(ipv6_link_local)) = (word(&v4), word(&v6)) {
                return Ok(PppoeSession {
                    ipv4,
                    ipv6_link_local,
                    pppd: version,
                });
            }
            ensure!(
                Instant::now() < deadline,
                "the session's addresses on ppp9: {v4:?} {v6:?}"
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    })();
    // pppd ends with the session: every process of the scratch namespace
    // ended (never the root namespace's), their exit required.
    let ended = end_processes(&scratch);
    let _ = fs::remove_file(format!("/run/ppp-{linkname}.pid"));
    // Where setup stopped before the move, the macvlan is still here.
    let _ = netns::host("ip", ["link", "del", "dev", dev]);
    let deleted = netns::host("ip", ["netns", "del", scratch.name()]);
    let downed = if was_up {
        Ok(String::new())
    } else {
        netns::host("ip", ["link", "set", "dev", line, "down"])
    };
    let r = r?;
    ended?;
    deleted?;
    downed?;
    Ok(r)
}

/// Ends every process of `ns`, a scratch namespace of the check: SIGTERM,
/// then SIGKILL, until none is left (10 s); refused for the root
/// namespace or one whose identity cannot be read.
fn end_processes(ns: &Ns) -> Result<()> {
    let id = netns::NsId::named(ns.name())?;
    ensure!(
        id != netns::NsId::init()?,
        "{} names the root network namespace",
        ns.name()
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut signal = "-TERM";
    loop {
        let pids = ns.pids()?;
        if pids.is_empty() {
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "processes left in {}: {pids:?}", ns.name());
        for pid in &pids {
            let _ = netns::host("kill", [signal, &pid.to_string()]);
        }
        std::thread::sleep(Duration::from_millis(500));
        signal = "-KILL";
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_manifest_describes_every_target() {
        let m = Manifest::get().unwrap();
        let names: Vec<&str> = m.targets.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            [
                "alma10",
                "armv7",
                "debian12-k6127",
                "debian13-homelab",
                "debian13-server",
                "fedora44-workstation",
                "omarchy",
                "ubuntu2404-server",
                "ubuntu2604-desktop",
                "ubuntu2604-server",
            ]
        );
        // The rules hold for every entry (checked at parsing), and the
        // simulated Wi-Fi is on the desktops' hosts only, by the owner's
        // choice.
        for (name, c) in &m.targets {
            assert!(!c.wifi || c.mode == Mode::Host, "{name}");
        }
    }

    /// An entry, as TOML, with `change` applied to the debian13-server one.
    fn edited(change: impl Fn(&str) -> String) -> Result<Manifest> {
        let start = MANIFEST.find("[targets.debian13-server]").unwrap();
        let end = start + MANIFEST[start..].find("\n\n").unwrap();
        Manifest::parse(&change(&MANIFEST[start..end]))
    }

    #[test]
    fn entries_say_everything_and_hold_together() {
        assert!(edited(str::to_owned).is_ok());
        // A key missing, an unknown key, an unknown value.
        assert!(edited(|e| e.replace("\nflatpak = false", "")).is_err());
        assert!(edited(|e| e.replace("flatpak = false", "flatpak = false\nbluetooth = true")).is_err());
        assert!(edited(|e| e.replace(r#"lines = "ifupdown""#, r#"lines = "connman""#)).is_err());
        // Wi-Fi, PPPoE by NetworkManager and its VPN plugins need its lines.
        assert!(edited(|e| e.replace("wifi = false", "wifi = true")).is_err());
        assert!(edited(|e| e.replace(r#"pppoe = "ifupdown""#, r#"pppoe = "nm""#)).is_err());
        assert!(edited(|e| e.replace("nm_vpn = []", r#"nm_vpn = ["openvpn"]"#)).is_err());
        assert!(edited(|e| e.replace("nm_clat = false", "nm_clat = true")).is_err());
        // One active firewall at most; a series is major.minor.
        assert!(
            edited(|e| e.replace(
                "firewalls = {}",
                r#"firewalls = { ufw = "active", firewalld = "active" }"#
            ))
            .is_err()
        );
        assert!(edited(|e| e.replace("firewalls = {}", r#"firewalls = { ufw = "inactive" }"#)).is_ok());
        assert!(edited(|e| e.replace(r#"kernel_series = "6.12""#, r#"kernel_series = "6.12.1""#)).is_err());
    }
}
