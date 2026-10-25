//! The vm level's own cases (package 8): the machinery every scenario's
//! `vm` case relies on, checked on real target machines before any
//! scenario is written against it.
//!
//! They need root on the driving host, the level's configuration
//! (`POLYWAN_VM_CONFIG`, `tests/vm/machines.example.toml`) and the static
//! testbed binary, which also goes into the guests (`POLYWAN_TESTBED_BIN`,
//! or this build's when it is static); the armv7 machine gets the armv7
//! build (`POLYWAN_TESTBED_BIN_ARMV7`). `POLYWAN_VM_TARGETS` (comma
//! separated) chooses the targets, every target of the configuration by
//! default. One test thread: one machine runs at a time.
//!
//! The cases with PolyWAN installed take its package in each target's
//! format from `POLYWAN_VM_PACKAGES`, the directory `tests/vm/run-vm.sh`
//! builds from the revision as the release builds them: the `.deb`, the
//! `.rpm` and the AUR package's build directory (`aur/`). Without it, they
//! install the static `polywan` binary built without the test hooks
//! (`POLYWAN_DAEMON_BIN`, `POLYWAN_DAEMON_BIN_ARMV7` on armv7) by the
//! installed-binary path; D8 6, which is about the packages, needs them.
//!
//! Cases choose their targets by capability (the manifest
//! `tests/vm/targets/capabilities.toml`, [`each_where`]), never by name:
//! the Wi-Fi case runs where the simulated Wi-Fi is (the others are
//! skipped); PolyWAN runs as a host or as a router, its lines are written
//! for the machine's network manager and its package is chosen as each
//! target's entry says. `vm_targets_match_their_description` proves every
//! entry on its machine.
//!
//! The armv7 machine is emulated (QEMU with TCG on the driving host: no
//! x86 hypervisor runs armv7), the level's one substitute for real
//! hardware; it has the other targets' shape (management, four NIC pairs)
//! and runs the same cases where its manifest entry allows.
//!
//! What these cases leave to later packages: the packages' lifecycle
//! (AS-96, package 18); the group programs on the 32-bit kernel (AS-88,
//! packages 14 to 16), whose machine and control group IDs D8 7 proves.

use std::io::BufRead;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use testbed::machine::capabilities::{Arch, Capabilities, Finding, Manifest, Mode, PackageFormat, Pppoe, PppoeSession};
use testbed::machine::case::{
    Configure, EgressInput, EgressReport, FixtureStatus, Installed, Package, ServiceStatus, Teardown, Traffic, Wait,
};
use testbed::machine::fixture::{self, Phase, Spec};
use testbed::machine::lease::{self, State};
use testbed::machine::lines::{Configured, Lines, Manager};
use testbed::machine::op::{
    Clocks, ControlGroup, FileWrite, Identity, Mac, Message, NicInfo, PathInput, PermanentAddress, Unit,
};
use testbed::machine::wifi;
use testbed::machine::{Config, GUEST_BIN, Heartbeat, Lease, Machine, Nic, SuspendedHotplug};
use testbed::polywan::{HealthSpec, UplinkSpec};
use testbed::traffic::{ConnResult, FlowReport, Outcome};
use testbed::{Family, Uplink};

fn config_path() -> PathBuf {
    Config::path_from_env().unwrap_or_else(|e| panic!("{e:#}"))
}

fn config() -> Config {
    Config::load(&config_path()).unwrap_or_else(|e| panic!("{e:#}"))
}

fn bin() -> PathBuf {
    std::env::var_os("POLYWAN_TESTBED_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_polywan-testbed")))
}

fn targets() -> Vec<String> {
    match std::env::var("POLYWAN_VM_TARGETS") {
        Ok(t) => t
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .collect(),
        Err(_) => config().targets.keys().cloned().collect(),
    }
}

/// An architecture's build of a binary: `x86_64` from `x86_64`, armv7's
/// from the environment variable `armv7` names.
fn for_arch(target: &str, x86_64: PathBuf, armv7: &str) -> Result<PathBuf> {
    match caps(target).arch {
        Arch::X86_64 => Ok(x86_64),
        Arch::Armv7 => std::env::var_os(armv7)
            .map(PathBuf::from)
            .with_context(|| format!("{target} is armv7: {armv7} must name the armv7 build (tests/vm/run-vm.sh)")),
    }
}

fn acquire(target: &str, case: &str) -> Result<Lease> {
    assert!(testbed::is_root(), "the vm level needs root on the driving host");
    let guest = for_arch(target, bin(), "POLYWAN_TESTBED_BIN_ARMV7")?;
    Lease::acquire(&config_path(), target, case, &bin(), &guest)
}

/// Releases a lease; an error unless its service collected nothing wrong
/// and restored the machine.
fn release(l: Lease) -> Result<()> {
    let r = l.release()?;
    let keep = std::env::var_os("POLYWAN_VM_KEEP").is_some_and(|v| v == "1");
    ensure!(
        r.errors.is_empty() && (r.restored || keep),
        "release ({}): restored {}, errors: {}",
        r.reason,
        r.restored,
        r.errors.join("; ")
    );
    Ok(())
}

/// Runs `f` on every target, each acquired and released; every target's
/// failure is reported.
fn each(case: &str, f: impl Fn(&mut Lease) -> Result<()>) {
    each_where(case, |_| true, f);
}

/// [`each`] on the targets whose capabilities `keep` accepts (the others
/// are named and skipped).
fn each_where(case: &str, keep: impl Fn(&Capabilities) -> bool, f: impl Fn(&mut Lease) -> Result<()>) {
    let manifest = manifest();
    let mut failures = Vec::new();
    for t in targets() {
        let Ok(c) = manifest.target(&t) else {
            failures.push(format!("{t}: no entry in tests/vm/targets/capabilities.toml"));
            continue;
        };
        if !keep(c) {
            eprintln!("{case}: {t} skipped");
            continue;
        }
        let r = acquire(&t, case).and_then(|mut l| {
            let outcome = f(&mut l).with_context(|| format!("results in {}", l.results().display()));
            let released = release(l);
            outcome.and(released)
        });
        if let Err(e) = r {
            failures.push(format!("{t}: {e:#}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// The NIC pairs' interfaces (VLANs 11 to 14, both sides).
fn pairs(m: &Machine) -> Result<Vec<NicInfo>> {
    let nics: Vec<NicInfo> = m.op("vm.nics", &())?;
    Nic::pairs()
        .iter()
        .map(|p| {
            nics.iter()
                .find(|n| n.has_mac(&p.mac))
                .cloned()
                .with_context(|| format!("no interface with {}", p.mac))
        })
        .collect()
}

/// What a pair's interface looks like to a case: its name, address and
/// carrier.
fn shape(v: &[NicInfo]) -> Vec<(String, String, Option<bool>)> {
    v.iter()
        .map(|n| (n.name.clone(), n.address.clone(), n.carrier))
        .collect()
}

/// The NIC pairs' router-side interfaces (VLANs 11 to 14), which stay in
/// the root namespace whatever the fixture adopts.
fn router_nics(m: &Machine) -> Result<Vec<NicInfo>> {
    let nics: Vec<NicInfo> = m.op("vm.nics", &())?;
    Nic::PAIR_VLANS
        .map(Nic::router)
        .map(|p| {
            nics.iter()
                .find(|n| n.has_mac(&p.mac))
                .cloned()
                .with_context(|| format!("no interface with {}", p.mac))
        })
        .collect()
}

fn manifest() -> Manifest {
    Manifest::get().unwrap_or_else(|e| panic!("{e:#}"))
}

/// `target`'s capabilities (the manifest compiled into the testbed).
fn caps(target: &str) -> Capabilities {
    manifest().target(target).unwrap_or_else(|e| panic!("{e:#}")).clone()
}

/// The fixture a case with PolyWAN installed uses on `c`'s target: both
/// families, provider C's PPPoE server where the target has one (its line
/// left alone), host mode as the target's entry says.
fn fixture_spec(c: &Capabilities) -> Spec {
    Spec::pairs(true, c.pppoe != Pppoe::None, c.mode == Mode::Host)
}

/// The static `polywan` binary to install, built without the test hooks.
fn daemon_bin() -> Result<PathBuf> {
    std::env::var_os("POLYWAN_DAEMON_BIN")
        .map(PathBuf::from)
        .context("POLYWAN_DAEMON_BIN must name the static polywan binary to install")
}

/// PolyWAN's configuration for the fixture's `uplinks`, both families;
/// in host mode without the downlink and without IPv6 translation (a host
/// translates nothing, FR-CFG-11).
fn polywan_config(uplinks: &[Uplink], host: bool) -> String {
    let uplinks: Vec<UplinkSpec> = uplinks
        .iter()
        .map(|&u| {
            let s = UplinkSpec::new(u);
            if host { s.ipv6_nat(None) } else { s }
        })
        .collect();
    let c = testbed::polywan::config(&uplinks, &Family::ALL, &HealthSpec::fast(), "", "");
    if host {
        c.replace("[[downlink]]\ninterface = \"lan\"\n", "")
    } else {
        c
    }
}

/// The fixture (PK8-D13, with provider C's server up but its line left
/// alone), PolyWAN installed ([`install_package`]), the lines A, B (and
/// the LAN) configured by the machine's network manager, PolyWAN made to
/// require the fixture, configured, enabled and started, and routing
/// checked ([`routes`]).
fn install_polywan(m: &Machine) -> Result<Spec> {
    let c = caps(m.name());
    let spec = fixture_spec(&c);
    let st: fixture::State = m.op("fixture.install", &spec)?;
    ensure!(st.phase == Phase::Ready, "the fixture: {st:?}");
    let i = install_package(m)?;
    let l: Configured = m.op(
        "lines.configure",
        &Lines {
            manager: c.lines,
            uplinks: vec![Uplink::A, Uplink::B],
            pppoe: c.pppoe,
            lan: !spec.host,
            wifi: false,
        },
    )?;
    eprintln!(
        "{}: {} installed ({}), lines by {:?}: {}",
        m.name(),
        i.version,
        i.method,
        l.manager,
        l.names.join(", ")
    );
    m.op::<_, ()>("installed.require_fixture", &())?;
    m.op::<_, ()>(
        "installed.configure",
        &Configure {
            config: polywan_config(&[Uplink::A, Uplink::B], spec.host),
            enable: true,
        },
    )?;
    routes(m, "after the installation")?;
    Ok(spec)
}

/// The directory of PolyWAN's packages built from this revision
/// (`tests/vm/run-vm.sh`), if given.
fn packages() -> Option<PathBuf> {
    std::env::var_os("POLYWAN_VM_PACKAGES").map(PathBuf::from)
}

/// The one file of `dir` whose name starts with `prefix` and ends with
/// `suffix`.
fn package_file(dir: &std::path::Path, prefix: &str, suffix: &str) -> Result<PathBuf> {
    let found: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(prefix) && n.ends_with(suffix))
        })
        .collect();
    match found.as_slice() {
        [one] => Ok(one.clone()),
        _ => bail!("{}: {found:?} for {prefix}*{suffix}, one expected", dir.display()),
    }
}

/// PolyWAN's package in the target's format, from [`packages`] (the
/// `.deb`, the `.rpm`, or the AUR package's directory, built in the
/// guest); without them, the installed-binary path.
fn install_package(m: &Machine) -> Result<Installed> {
    let dir = std::path::Path::new(GUEST_BIN)
        .parent()
        .context("guest path")?
        .display()
        .to_string();
    let c = caps(m.name());
    let package = match packages() {
        None => {
            let remote = format!("{dir}/polywan");
            m.push(&for_arch(m.name(), daemon_bin()?, "POLYWAN_DAEMON_BIN_ARMV7")?, &remote)?;
            Package::Binary(remote)
        }
        Some(p) => match c.package {
            PackageFormat::Deb => {
                let remote = format!("{dir}/polywan.deb");
                let arch = match c.arch {
                    Arch::X86_64 => "amd64",
                    Arch::Armv7 => "armhf",
                };
                m.push(&package_file(&p, "polywan_", &format!("_{arch}.deb"))?, &remote)?;
                Package::Deb(remote)
            }
            PackageFormat::Rpm => {
                let remote = format!("{dir}/polywan.rpm");
                m.push(&package_file(&p, "polywan-", ".x86_64.rpm")?, &remote)?;
                Package::Rpm(remote)
            }
            PackageFormat::Aur => {
                let local = p.join("aur");
                let remote = format!("{dir}/aur");
                m.sh(&format!("rm -rf {remote} && mkdir {remote}"))?;
                for e in std::fs::read_dir(&local).with_context(|| format!("reading {}", local.display()))? {
                    let e = e?;
                    let name = e.file_name().to_string_lossy().into_owned();
                    m.push(&e.path(), &format!("{remote}/{name}"))?;
                }
                Package::Aur(remote)
            }
        },
    };
    m.op("installed.install", &package)
}

/// Waits until PolyWAN balances over `wana` and `wanb` in both families,
/// then checks that connections from the LAN client (the machine itself in
/// host mode) reach the internet's test servers through A or B, as the
/// servers see them. PolyWAN's status then.
fn routes(m: &Machine, when: &str) -> Result<ServiceStatus> {
    let s = balancing(m, &["wana", "wanb"], when)?;
    let traffic: Vec<(Family, Vec<ConnResult>)> = m.op("vm.traffic", &Traffic { count: 8 })?;
    for (f, r) in &traffic {
        ensure!(
            r.len() == 8
                && r.iter()
                    .all(|c| c.outcome == Outcome::Ok && matches!(c.uplink(), Some(Uplink::A | Uplink::B))),
            "{when}, {f}: {r:?}"
        );
    }
    Ok(s)
}

/// Waits until PolyWAN balances over exactly `devices` in both families;
/// its status then.
fn balancing(m: &Machine, devices: &[&str], when: &str) -> Result<ServiceStatus> {
    let mut want: Vec<String> = devices.iter().map(|d| (*d).to_owned()).collect();
    want.sort();
    let last = std::cell::RefCell::new(None);
    m.wait_for(
        &format!("PolyWAN balancing over {} {when}", devices.join(", ")),
        Duration::from_secs(120),
        Duration::from_secs(2),
        || {
            let s: ServiceStatus = m.op("installed.status", &())?;
            let up = s.balancing.iter().all(|(_, d)| d == &want);
            *last.borrow_mut() = Some(s.clone());
            Ok(up.then_some(s))
        },
    )
    .with_context(|| format!("PolyWAN's last status: {:?}", last.borrow()))
}

/// After a boot: the fixture rebuilt and ready, PolyWAN started by its
/// enablement and routing again.
fn after_boot(m: &Machine, when: &str) -> Result<()> {
    let st: fixture::State = m.op(
        "fixture.wait",
        &Wait {
            timeout_s: m.scaled(Duration::from_secs(180)).as_secs(),
        },
    )?;
    ensure!(st.phase == Phase::Ready, "the fixture {when}: {st:?}");
    let s = routes(m, when)?;
    ensure!(s.active == "active/running", "PolyWAN {when}: {s:?}");
    Ok(())
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_targets_match_their_description() {
    // D8 1, PK8-D8: each target boots from its clean snapshot as its
    // environment record describes it, with management only on its
    // address and the NIC pairs present, and has exactly what its entry in
    // the capability manifest says, each capability exercised: the guest's
    // own checks (`caps.check`), the kernel's log over netconsole
    // (PK8-D14), the fixture with the target's PPPoE provider and
    // simulated Wi-Fi ready (their probes are the check), a PPPoE session
    // from the target's PPP stack, a line on a NIC pair configured by the
    // target's network manager getting both families' addresses and
    // default routes, NIC hot-plug, suspend to RAM. Every configured
    // target must have an entry; entries without a machine in this run
    // are named.
    let cfg = config();
    let manifest = manifest();
    let run = targets();
    let undescribed: Vec<&String> = cfg
        .targets
        .keys()
        .filter(|t| !manifest.targets.contains_key(*t))
        .collect();
    assert!(
        undescribed.is_empty(),
        "configured targets without an entry in tests/vm/targets/capabilities.toml: {undescribed:?}"
    );
    for t in manifest.targets.keys().filter(|t| !run.contains(t)) {
        if cfg.targets.contains_key(t) {
            eprintln!("vm_targets_match_their_description: {t} not in this run, not checked");
        } else {
            eprintln!("vm_targets_match_their_description: {t} has no machine in POLYWAN_VM_CONFIG, not checked");
        }
    }
    let address = cfg.ssh.address;
    each("vm_targets_match_their_description", |m| {
        let c = caps(m.name());
        let id: Identity = m.op("vm.identity", &())?;
        let env = id.environment.clone().context("no environment record")?;
        ensure!(env["target"] == m.name(), "environment record of {}", env["target"]);
        ensure!(
            env["kernel"] == id.kernel.as_str(),
            "kernel {} booted, {} recorded",
            id.kernel,
            env["kernel"]
        );
        if let Some(nft) = env["nft"].as_str().filter(|n| !n.is_empty()) {
            ensure!(id.nft.as_deref() == Some(nft), "nft {:?}, {nft} recorded", id.nft);
        }
        let global = m.sh("ip -o addr show scope global | awk '{print $4}'")?;
        ensure!(
            global.split_whitespace().collect::<Vec<_>>() == [format!("{address}/24")],
            "global addresses: {global:?}"
        );
        let defaults = m.sh("ip route show default; ip -6 route show default")?;
        ensure!(defaults.trim().is_empty(), "default routes on management: {defaults}");
        pairs(m)?;

        let name = m.name().to_owned();
        let mut failures = Vec::new();
        let mut report = |capability: &str, r: Result<String>| match r {
            Ok(detail) => eprintln!("{name}: {capability}: {detail}"),
            Err(e) => failures.push(format!("{capability}: {e:#}")),
        };
        // Every check is bounded; together they may take minutes (a boot
        // still finishing, servers started and stopped).
        let findings: Vec<Finding> = m.op_bounded("caps.check", &c, Duration::from_secs(900))?;
        for f in findings {
            report(
                &f.capability,
                if f.ok {
                    Ok(f.detail)
                } else {
                    Err(anyhow::anyhow!(f.detail))
                },
            );
        }
        report("netconsole", netconsole(m, &id, c.netconsole));

        // The fixture: its probes prove provider C's PPPoE server and the
        // simulated Wi-Fi where declared.
        let mut spec = fixture_spec(&c);
        if c.wifi {
            spec = spec.with_wifi();
        }
        let fixture = m.op::<_, fixture::State>("fixture.install", &spec).and_then(|st| {
            ensure!(st.phase == Phase::Ready, "the fixture: {st:?}");
            Ok(st)
        });
        match fixture {
            Err(e) => report("the fixture", Err(e.context(format!("{spec:?}")))),
            Ok(st) => {
                let probed = |p: &str| {
                    if st.probes.iter().any(|x| x == p) {
                        Ok(format!("the fixture's probe: {p}"))
                    } else {
                        Err(anyhow::anyhow!("probe {p:?} missing: {:?}", st.probes))
                    }
                };
                if c.wifi {
                    report(
                        "wifi",
                        probed("access point 1 associates a station")
                            .and(probed("access point 2 associates a station")),
                    );
                }
                if c.pppoe != Pppoe::None {
                    report(
                        "pppoe",
                        probed("provider C answers PPPoE discovery").and_then(|_| {
                            let s: PppoeSession = m.op("caps.pppoe", &())?;
                            Ok(format!(
                                "a session from {}: {} and {} ({:?} configuration: D8 6)",
                                s.pppd, s.ipv4, s.ipv6_link_local, c.pppoe
                            ))
                        }),
                    );
                }
                report("lines (a NIC pair)", line_by_manager(m, c.lines));
                let t: Result<Teardown> = m.op("case.teardown", &());
                report(
                    "the case's teardown",
                    t.and_then(|t| {
                        ensure!(t.errors.is_empty() && t.namespaces.is_empty(), "{t:?}");
                        Ok("nothing left".into())
                    }),
                );
            }
        }
        if c.hotplug {
            let r = hotplug(m);
            report("hotplug", r);
        }
        // Last: no hot-plug after a resume in the same boot.
        if c.suspend {
            let r = m.suspend(Duration::from_secs(10)).and_then(|s| {
                ensure!(s.slept_s >= 9.0, "slept {:.1} s", s.slept_s);
                Ok(format!("deep sleep, {:.1} s asleep", s.slept_s))
            });
            report("suspend", r);
        }
        drop(report);
        ensure!(failures.is_empty(), "{}", failures.join("\n"));
        Ok(())
    });
}

/// The kernel's log reaches the driving host over netconsole, or (where
/// the manifest says it does not) a marker never arrives. The console
/// receives (and netconsole sends) the levels below the console log level
/// as the distribution ships it: Fedora Workstation's 3 passes levels 0 to
/// 2, Omarchy's 0 nothing. The marker goes at level 3 where that passes
/// (Ubuntu's 4 does), lower where needed, never at 0 (journald would
/// broadcast it to terminals): below level 2 nothing can be sent.
fn netconsole(m: &Machine, id: &Identity, want: bool) -> Result<String> {
    let level = id.console_loglevel.context("no console log level")?;
    if level < 2 {
        ensure!(!want, "console log level {level}: nothing reaches netconsole");
        return Ok(format!("console log level {level}: nothing sent"));
    }
    let level = level.min(4) - 1;
    let marker = format!("polywan-vmlevel-marker-{}", m.run_id());
    m.sh(&format!("echo '<{level}>{marker}' > /dev/kmsg"))?;
    let log = m.results().join("netconsole.log");
    let arrived = m
        .wait_for(
            "netconsole marker in the collector's log",
            Duration::from_secs(10),
            Duration::from_millis(500),
            || {
                Ok(std::fs::read_to_string(&log)
                    .is_ok_and(|t| t.contains(&marker))
                    .then_some(()))
            },
        )
        .is_ok();
    ensure!(arrived == want, "a level {level} marker arrived: {arrived}");
    Ok(format!(
        "a level {level} marker {}",
        if arrived { "received" } else { "not received" }
    ))
}

/// Line A configured by the machine's network manager in its native form
/// gets an IPv4 address by DHCP, a global IPv6 address by Router
/// Advertisements and both default routes, within 60 s.
fn line_by_manager(m: &Machine, manager: Manager) -> Result<String> {
    let l: Configured = m.op(
        "lines.configure",
        &Lines {
            manager,
            uplinks: vec![Uplink::A],
            pppoe: Pppoe::None,
            lan: false,
            wifi: false,
        },
    )?;
    let iface = Uplink::A.carrier_iface();
    let shown = m.wait_for(
        &format!("{iface}'s addresses and default routes by {manager:?}"),
        Duration::from_secs(60),
        Duration::from_secs(2),
        || {
            let s = m.sh(&format!(
                "ip -4 -o addr show dev {iface} scope global; ip -6 -o addr show dev {iface} scope global; \
                 ip -4 route show default dev {iface}; ip -6 route show default dev {iface}"
            ))?;
            let ok = s.contains("inet ")
                && s.contains("inet6 ")
                && s.lines().filter(|l| l.starts_with("default")).count() >= 2;
            Ok(ok.then_some(s))
        },
    )?;
    let words: Vec<&str> = shown.split_whitespace().collect();
    let addr = |k: &str| {
        words
            .iter()
            .position(|w| *w == k)
            .and_then(|i| words.get(i + 1))
            .copied()
            .unwrap_or_default()
    };
    Ok(format!(
        "{} by {manager:?}: {} and {}, both default routes",
        l.names.join(", "),
        addr("inet"),
        addr("inet6")
    ))
}

/// A spare NIC plugged into a preflighted slot appears with its address,
/// and is gone once unplugged.
fn hotplug(m: &mut Machine) -> Result<String> {
    let slot = m
        .hotplug_slots()
        .first()
        .cloned()
        .context("no preflighted hot-plug slot")?;
    let nic = Nic::spare(0);
    let name = m.plug(&slot, &nic)?;
    let seen: Vec<NicInfo> = m.op("vm.nics", &())?;
    let present = seen.iter().any(|n| n.name == name && n.has_mac(&nic.mac));
    m.unplug(&slot)?;
    ensure!(present, "{} plugged as {name}, not among the interfaces", nic.mac);
    let after: Vec<NicInfo> = m.op("vm.nics", &())?;
    ensure!(
        !after.iter().any(|n| n.has_mac(&nic.mac)),
        "{} still present after the unplug",
        nic.mac
    );
    Ok(format!("{} plugged into {slot} as {name}, then unplugged", nic.mac))
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_uplinks_have_permanent_addresses() {
    // D8 2: the router-side NICs have a permanent hardware address
    // (`addr_assign_type` 0, IFLA_PERM_ADDRESS kept across an address
    // change); a veth has neither.
    each("vm_uplinks_have_permanent_addresses", |m| {
        for vlan in Nic::PAIR_VLANS {
            let nic = Nic::router(vlan);
            let p: PermanentAddress = m.op("vm.permanent_address", &Mac { mac: nic.mac.clone() })?;
            ensure!(
                p.addr_assign_type == Some(0),
                "{}: addr_assign_type {:?}",
                p.name,
                p.addr_assign_type
            );
            ensure!(
                p.permaddr_after_change.as_deref() == Some(nic.mac_lower().as_str()),
                "{}: permanent address {:?}",
                p.name,
                p.permaddr_after_change
            );
            ensure!(
                p.veth_addr_assign_type != Some(0) && p.veth_permaddr_after_change.is_none(),
                "the veth: addr_assign_type {:?}, permanent address {:?}",
                p.veth_addr_assign_type,
                p.veth_permaddr_after_change
            );
        }
        Ok(())
    });
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_nic_unplug_replug_and_another_port() {
    // D8 3: a NIC unplugged and plugged back into its slot comes back with
    // its name; plugged into another slot it gets another name and keeps
    // its permanent address; the NIC pairs are unaffected.
    each_where(
        "vm_nic_unplug_replug_and_another_port",
        |c| c.hotplug,
        |m| {
            let slots = m.hotplug_slots().to_vec();
            ensure!(
                slots.len() >= 2,
                "two preflighted hot-plug slots needed, the target has {slots:?}"
            );
            let before = shape(&pairs(m)?);
            let nic = Nic::spare(0);
            let first = m.plug(&slots[0], &nic)?;
            m.unplug(&slots[0])?;
            let again = m.plug(&slots[0], &nic)?;
            ensure!(again == first, "replugged into {} as {again}, first {first}", slots[0]);
            m.unplug(&slots[0])?;
            let other = m.plug(&slots[1], &nic)?;
            ensure!(
                other != first,
                "{} in another slot ({}) kept the name {first}",
                nic.mac,
                slots[1]
            );
            let p: PermanentAddress = m.op("vm.permanent_address", &Mac { mac: nic.mac.clone() })?;
            ensure!(
                p.addr_assign_type == Some(0) && p.permaddr_after_change.as_deref() == Some(nic.mac_lower().as_str()),
                "{other}: addr_assign_type {:?}, permanent address {:?}",
                p.addr_assign_type,
                p.permaddr_after_change
            );
            m.unplug(&slots[1])?;
            let after = shape(&pairs(m)?);
            ensure!(after == before, "the pairs changed: {before:?} then {after:?}");
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_suspend_and_resume() {
    // D8 4 (PK8-D7): with the fixture and the installed PolyWAN routing, a
    // 10 s suspend to RAM is deep sleep in the same boot (the proof is
    // `Machine::suspend`'s: sleep state `deep`, the kernel's entry and
    // exit, CLOCK_BOOTTIME - CLOCK_MONOTONIC grown by 9 s or more); the
    // NIC pairs' router-side interfaces come back as they were; hot-plug is
    // refused for the rest of the boot; the fixture kept every helper (no
    // operation fails on a degraded fixture), the daemon survived (same
    // process, no restart), its status answers and routing works again.
    each_where(
        "vm_suspend_and_resume",
        |c| c.suspend,
        |m| {
            install_polywan(m)?;
            let service: ServiceStatus = m.op("installed.status", &())?;
            let before = shape(&router_nics(m)?);
            let boot = m.boot_id().map(str::to_owned);
            let s = m.suspend(Duration::from_secs(10))?;
            ensure!(s.slept_s >= 9.0, "slept {:.1} s", s.slept_s);
            ensure!(
                boot.as_deref() == Some(s.boot_id.as_str()),
                "boot {:?}, then {}",
                boot,
                s.boot_id
            );
            let c: Clocks = m.op("vm.clocks", &())?;
            ensure!(c.sleep() >= 9.0, "{c:?}");
            m.wait_for(
                "the NIC pairs' router-side interfaces back as before the suspend",
                Duration::from_secs(15),
                Duration::from_secs(1),
                || Ok((shape(&router_nics(m)?) == before).then_some(())),
            )?;
            if let Some(slot) = m.hotplug_slots().first().cloned() {
                match m.plug(&slot, &Nic::spare(0)) {
                    Err(e) if e.is::<SuspendedHotplug>() => {}
                    Err(e) => bail!("plug after the suspend failed for another reason: {e:#}"),
                    Ok(name) => {
                        let _ = m.unplug(&slot);
                        bail!("plugged as {name} after a suspend in the same boot");
                    }
                }
            }
            let f: FixtureStatus = m.op("fixture.status", &())?;
            ensure!(
                f.state.as_ref().is_some_and(|s| s.phase == Phase::Ready),
                "the fixture after the resume: {f:?}"
            );
            let after = routes(m, "after the resume")?;
            ensure!(
                after.main_pid.is_some() && after.main_pid == service.main_pid && after.restarts == service.restarts,
                "PolyWAN did not survive the suspend: before {service:?}, after {after:?}"
            );
            Ok(())
        },
    );
}

/// Whether boot `boot` was shut down: logind's "system shutdown
/// initiated" entry (its catalog message identifier, whatever the wording;
/// `systemctl reboot` goes through logind), the one mark every target's
/// persistent journal still records (Omarchy's stops before
/// `shutdown.target` or journald's `Journal stopped`). An error if the
/// journal does not hold that boot.
fn ended_cleanly(m: &Machine, boot: &str) -> Result<bool> {
    const SHUTDOWN: &str = "98268866d1d54a499c4e98921d93bc40";
    let id = boot.replace('-', "");
    Ok(!m
        .sh(&format!(
            "journalctl -b {id} --no-pager -q -o cat MESSAGE_ID={SHUTDOWN}"
        ))?
        .trim()
        .is_empty())
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_power_loss_and_reboot() {
    // D8 5 (PK8-D7, PK8-D12): with the fixture and the installed PolyWAN
    // enabled, data written and synced (its directory too) before a power
    // cut survives it; each power cut, reboot and reset gives a new boot
    // identifier; the journal shows the cut and the reset boots ended
    // without a shutdown, the rebooted one with it; after each, the
    // fixture rebuilt its run at boot, PolyWAN started at boot and routes
    // over the NIC pairs again. The case's teardown then leaves nothing
    // running.
    each("vm_power_loss_and_reboot", |m| {
        install_polywan(m)?;
        let path = "/root/polywan-vmlevel-durable".to_owned();
        let content = m.run_id().to_owned();
        m.op::<_, ()>(
            "vm.durable_write",
            &FileWrite {
                path: path.clone(),
                content: content.clone(),
            },
        )?;
        let boot = |m: &Machine| m.boot_id().map(str::to_owned).context("no boot");
        let cut = boot(m)?;
        m.hard_stop()?;
        m.start()?;
        let rebooted = boot(m)?;
        ensure!(rebooted != cut, "same boot after the power cut");
        let kept: Option<String> = m.op("vm.read", &PathInput { path: path.clone() })?;
        ensure!(
            kept.as_deref() == Some(content.as_str()),
            "after the power cut: {kept:?}"
        );
        ensure!(!ended_cleanly(m, &cut)?, "the cut boot was shut down");
        after_boot(m, "after the power cut")?;
        m.reboot()?;
        let reset = boot(m)?;
        ensure!(ended_cleanly(m, &rebooted)?, "the rebooted boot was not shut down");
        after_boot(m, "after the reboot")?;
        m.reset()?;
        ensure!(!ended_cleanly(m, &reset)?, "the reset boot was shut down");
        after_boot(m, "after the reset")?;
        let t: Teardown = m.op("case.teardown", &())?;
        ensure!(
            t.errors.is_empty()
                && t.namespaces.is_empty()
                && t.fixture_unit.starts_with("inactive")
                && t.polywan_unit.starts_with("inactive"),
            "the case's teardown: {t:?}"
        );
        Ok(())
    });
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_packaged_unit_routes_over_the_pairs() {
    // D8 6: PolyWAN's package in the target's format, built from this
    // revision as the release builds it (`tests/vm/run-vm.sh`): the `.deb`
    // installed by dpkg, the `.rpm` by dnf, the AUR package built by
    // makepkg and installed by pacman. Its unit, as packaged, enabled and
    // started with the configuration at its default path. The router (the
    // host, on the targets used as hosts) is the machine's root namespace
    // with three uplinks on the NIC pairs, both families: A and B by DHCPv4
    // and Router Advertisements, C by PPPoE (IPCP, IPv6CP and Router
    // Advertisements on the PPP link), each configured by the machine's
    // own network manager in its native form (netplan with PK8-D19's remedy
    // for networkd's foreign routes; PPPoE as the target's manifest says,
    // PK8-D21). PolyWAN balances over the three in both families, and the
    // traffic leaving the machine is counted where it arrives, at each
    // provider: every uplink carries connections in both families, and
    // each provider counts exactly the connections the servers attribute to
    // it. Again after the provider ends the PPPoE session (the line's own
    // configuration reconnects, PK8-D21) and after a reboot (the lines, the
    // fixture and PolyWAN come back by themselves). Where the target has no
    // PPPoE (alma10: no PPPoE server on RHEL 10), A and B only. Every
    // target, the emulated armv7 machine included (its NIC pairs are QEMU's
    // NICs joined by UDP on the driving host's loopback). The case's
    // teardown then leaves nothing running.
    assert!(
        packages().is_some(),
        "D8 6 installs the packages: POLYWAN_VM_PACKAGES must name the directory tests/vm/run-vm.sh builds"
    );
    each("vm_packaged_unit_routes_over_the_pairs", |m| {
        let c = caps(m.name());
        let spec = fixture_spec(&c);
        let st: fixture::State = m.op("fixture.install", &spec)?;
        ensure!(st.phase == Phase::Ready, "the fixture: {st:?}");
        let i = install_package(m)?;
        let format = serde_json::to_value(c.package)?;
        ensure!(
            format.as_str() == Some(i.method.as_str()),
            "installed by {}, the target takes {format}",
            i.method
        );
        let uplinks = spec.uplinks();
        let l: Configured = m.op(
            "lines.configure",
            &Lines {
                manager: c.lines,
                uplinks: uplinks.clone(),
                pppoe: c.pppoe,
                lan: !spec.host,
                wifi: false,
            },
        )?;
        eprintln!(
            "{}: {} ({}, {}), lines by {:?}: {}",
            m.name(),
            i.package,
            i.method,
            i.version,
            l.manager,
            l.names.join(", ")
        );
        m.op::<_, ()>("installed.require_fixture", &())?;
        m.op::<_, ()>(
            "installed.configure",
            &Configure {
                config: polywan_config(&uplinks, spec.host),
                enable: true,
            },
        )?;
        let devices: Vec<&str> = uplinks.iter().map(|u| u.l3_iface()).collect();
        let routed = |m: &Machine, when: &str| -> Result<()> {
            let s = balancing(m, &devices, when)?;
            ensure!(s.active == "active/running", "PolyWAN {when}: {s:?}");
            let r: EgressReport = m.op(
                "vm.egress",
                &EgressInput {
                    count: 60,
                    destinations: 30,
                },
            )?;
            let counted = egress_counted(&r, &uplinks).with_context(|| when.to_owned())?;
            eprintln!("{}: egress at the providers {when}: {counted}", m.name());
            Ok(())
        };
        routed(m, "after the installation")?;
        if uplinks.contains(&Uplink::C) {
            // PK8-D21: the line's own configuration reconnects, dual
            // stack, after the provider ends the session.
            let ppp = Uplink::C.l3_iface();
            let ifindex = |m: &Machine| -> Result<String> {
                Ok(m.sh(&format!("cat /sys/class/net/{ppp}/ifindex 2>/dev/null || true"))?
                    .trim()
                    .to_owned())
            };
            let before = ifindex(m)?;
            m.op::<_, ()>("fixture.pppoe_reset", &())?;
            m.wait_for(
                "a new PPP session after the provider ended the last one",
                Duration::from_secs(120),
                Duration::from_secs(1),
                || {
                    let now = ifindex(m)?;
                    Ok((!now.is_empty() && now != before).then_some(()))
                },
            )?;
            routed(m, "after the PPPoE session's end")?;
        }
        // Every line, the fixture and PolyWAN back by themselves after
        // a reboot.
        m.reboot()?;
        let st: fixture::State = m.op(
            "fixture.wait",
            &Wait {
                timeout_s: m.scaled(Duration::from_secs(180)).as_secs(),
            },
        )?;
        ensure!(st.phase == Phase::Ready, "the fixture after the reboot: {st:?}");
        routed(m, "after the reboot")?;
        let t: Teardown = m.op("case.teardown", &())?;
        ensure!(
            t.errors.is_empty()
                && t.namespaces.is_empty()
                && t.fixture_unit.starts_with("inactive")
                && t.polywan_unit.starts_with("inactive"),
            "the case's teardown: {t:?}"
        );
        Ok(())
    });
}

/// Every connection succeeded, every uplink of `uplinks` carried some in
/// each family as its provider counted them, and each provider counted
/// exactly the connections the servers attribute to it (so none left
/// unseen, none through another provider).
fn egress_counted(r: &EgressReport, uplinks: &[Uplink]) -> Result<String> {
    let mut seen = Vec::new();
    for (f, conns) in &r.connections {
        let failed: Vec<&ConnResult> = conns.iter().filter(|c| c.outcome != Outcome::Ok).collect();
        ensure!(failed.is_empty(), "{f}: failed connections: {failed:?}");
        let mut total = 0;
        for &u in uplinks {
            let by_servers = conns.iter().filter(|c| c.uplink() == Some(u)).count();
            let counted = r
                .counted
                .iter()
                .find(|(cu, cf, _)| *cu == u && cf == f)
                .map_or(0, |x| x.2);
            ensure!(counted > 0, "{f}: provider {u} counted no connection: {:?}", r.counted);
            ensure!(
                counted == by_servers,
                "{f}: provider {u} counted {counted} connections, the servers saw {by_servers} from it"
            );
            total += counted;
            seen.push(format!("{u} {f} {counted}"));
        }
        ensure!(
            total == conns.len(),
            "{f}: the providers counted {total} of {} connections: {:?}",
            conns.len(),
            r.counted
        );
    }
    Ok(seen.join(", "))
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_fixture_supervises_its_helpers() {
    // PK8-D13: the fixture's service is ready once its own probes passed
    // (the test server from every provider, DHCPv4 and Router
    // Advertisements on A and B, PPPoE discovery on C, each on the line's
    // wire); a helper's death is logged and makes it degraded, and the next
    // guest operation fails; the case's teardown stops it, destroys its
    // run (the NICs back under their names, no namespace left) and removes
    // its unit, after which operations pass again.
    each("vm_fixture_supervises_its_helpers", |m| {
        let names = |m: &Machine| -> Result<Vec<(String, String)>> {
            let nics: Vec<NicInfo> = m.op("vm.nics", &())?;
            Ok(Nic::pairs()
                .into_iter()
                .map(|p| {
                    let name = nics.iter().find(|n| n.has_mac(&p.mac)).map(|n| n.name.clone());
                    (p.mac, name.unwrap_or_default())
                })
                .collect())
        };
        let before = names(m)?;
        let spec = fixture_spec(&caps(m.name()));
        let st: fixture::State = m.op("fixture.install", &spec)?;
        ensure!(st.phase == Phase::Ready, "{st:?}");
        let mut probes = vec![
            "provider A reaches the test server",
            "provider A answers DHCPv4",
            "provider A answers Router Solicitations",
            "provider B answers DHCPv4",
            "provider B answers Router Solicitations",
        ];
        if spec.pppoe {
            probes.extend([
                "provider C reaches the test server",
                "provider C answers PPPoE discovery",
            ]);
        }
        for p in probes {
            ensure!(st.probes.iter().any(|x| x == p), "probe {p:?} missing: {:?}", st.probes);
        }
        // The internet's test server, A's and B's dnsmasq, C's PPPoE server.
        let helpers = if spec.pppoe { 4 } else { 3 };
        ensure!(st.helpers.len() == helpers, "helpers: {:?}", st.helpers);
        let (name, pid) = st
            .helpers
            .iter()
            .find(|(n, _)| n.starts_with("provider A"))
            .cloned()
            .context("provider A's server among the helpers")?;
        m.sh(&format!("kill {pid}"))?;
        let degraded = m.wait_for(
            "the fixture degraded",
            Duration::from_secs(20),
            Duration::from_secs(1),
            || {
                let f: FixtureStatus = m.op("fixture.status", &())?;
                Ok(f.state.filter(|s| s.phase == Phase::Degraded))
            },
        )?;
        ensure!(
            degraded.reason.as_deref().is_some_and(|r| r.contains(&name)),
            "{degraded:?}"
        );
        let e = m.op::<_, Clocks>("vm.clocks", &()).unwrap_err();
        ensure!(format!("{e:#}").contains("the fixture is degraded"), "{e:#}");
        let journal = m.sh(&format!("journalctl -b --no-pager -o cat -u {}", fixture::UNIT))?;
        ensure!(
            journal.contains(&format!("degraded: {name}")),
            "the fixture's journal:\n{journal}"
        );
        let t: Teardown = m.op("case.teardown", &())?;
        ensure!(
            t.errors.is_empty() && t.namespaces.is_empty() && t.fixture_unit.starts_with("inactive"),
            "the case's teardown: {t:?}"
        );
        ensure!(
            m.ssh(&format!("test -e {}", fixture::UNIT_PATH))?.status.code() == Some(1),
            "{} left",
            fixture::UNIT_PATH
        );
        let after = names(m)?;
        ensure!(after == before, "the NICs' names: {before:?} before, {after:?} after");
        let _: Clocks = m.op("vm.clocks", &())?;
        Ok(())
    });
}

/// A flow across a Wi-Fi event ran without error, from the station's own
/// address as the server saw it (provider W's, untranslated).
fn wifi_flows_survived(what: &str, flows: &[(Family, FlowReport)]) -> Result<()> {
    ensure!(flows.len() == 2, "{what}: flows {flows:?}");
    for (f, r) in flows {
        ensure!(
            r.error.is_none() && r.received > 0 && r.observed.is_some_and(|o| wifi::is_w(o.ip())),
            "{what}: the {f} flow: {r:?}"
        );
    }
    Ok(())
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_wifi_roams_and_survives_a_carrier_loss() {
    // PK8-D29, PK8-D30 on the desktops, PolyWAN installed and using the
    // Wi-Fi with lines A and B. The fixture is ready once its probe station
    // associated with each access point and got a DHCPv4 lease and a SLAAC
    // address through it; the machine's station, configured as a desktop
    // user does in its own NetworkManager, associates with IPv4, IPv6 and
    // both default routes, and PolyWAN balances over it. Then two distinct
    // events, each observed on its own:
    // - a roam: the access point in use turned down from 20 to 0 dBm (still
    //   running); the station's own supplicant moves to the other one,
    //   keeping its addresses and default routes; flows from its addresses
    //   keep going; the carrier losses the roam itself caused are reported;
    // - injected carrier losses of 0.3 s and 3 s (the access point
    //   disassociates the station, which then hears nothing that long, the
    //   other access point out of reach): the carrier is down at least that
    //   long (the station's supplicant decides how much longer), the
    //   station comes back to the same access point, its addresses and
    //   routes are those of before within 30 s, the flows survive; whether
    //   they were kept all along is reported.
    // After each, PolyWAN balances over the station again. The teardown
    // leaves no namespace, no radio and no exclusion behind.
    each_where(
        "vm_wifi_roams_and_survives_a_carrier_loss",
        |c| c.wifi,
        |m| {
            let spec = Spec::pairs(true, false, true).with_wifi();
            let st: fixture::State = m.op("fixture.install", &spec)?;
            ensure!(st.phase == Phase::Ready, "the fixture: {st:?}");
            for n in 1..=2 {
                for p in [
                    format!("access point {n} associates a station"),
                    format!("provider W answers DHCPv4 through access point {n}"),
                    format!("provider W answers Router Solicitations through access point {n}"),
                ] {
                    ensure!(st.probes.contains(&p), "probe {p:?} missing: {:?}", st.probes);
                }
            }
            ensure!(
                st.probes.iter().any(|p| p == "provider W reaches the test server") && st.helpers.len() == 7,
                "{st:?}"
            );
            let i = install_package(m)?;
            let l: Configured = m.op(
                "lines.configure",
                &Lines {
                    manager: caps(m.name()).lines,
                    uplinks: vec![Uplink::A, Uplink::B],
                    pppoe: Pppoe::None,
                    lan: false,
                    wifi: true,
                },
            )?;
            let sta: wifi::Station = m.op("wifi.station", &())?;
            eprintln!(
                "{}: {} installed ({}), lines by {:?}: {}; station {sta:?}",
                m.name(),
                i.version,
                i.method,
                l.manager,
                l.names.join(", ")
            );
            ensure!(
                sta.bssid.is_some()
                    && sta.ipv4.len() == 1
                    && sta.ipv4.iter().all(|a| a.starts_with("198.18.66."))
                    && sta.ipv6.iter().any(|a| a.starts_with("2001:db8:d:ffff:"))
                    && sta.default_v4 == [wifi::GATEWAY_V4.to_string()]
                    && !sta.default_v6.is_empty(),
                "the station after its association: {sta:?}"
            );
            m.op::<_, ()>("installed.require_fixture", &())?;
            let config = polywan_config(&[Uplink::A, Uplink::B], true)
                + &format!(
                    "[[uplink]]\nname = \"wifi\"\ninterface = \"{}\"\npriority = 1\nweight = 1\n[uplink.ipv4]\n[uplink.ipv6]\n",
                    sta.iface
                );
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            let devices = ["wana", "wanb", sta.iface.as_str()];
            balancing(m, &devices, "after the association")?;
            let traffic: Vec<(Family, Vec<ConnResult>)> = m.op("vm.traffic", &Traffic { count: 8 })?;
            for (f, r) in &traffic {
                ensure!(
                    r.iter().all(|c| c.outcome == Outcome::Ok
                        && (c.uplink().is_some() || c.observed.is_some_and(|o| wifi::is_w(o.ip())))),
                    "{f}: {r:?}"
                );
            }

            let roam: wifi::RoamReport = m.op("wifi.roam", &wifi::Roam { dbm: 0, timeout_s: 180 })?;
            eprintln!(
                "{}: roam from {} to {:?} in {:.2} s, {} carrier losses (longest {} ms), flows {:?}",
                m.name(),
                roam.from,
                roam.to,
                roam.seconds,
                roam.carrier_losses,
                roam.longest_carrier_loss_ms,
                roam.flows
            );
            ensure!(
                roam.to.as_ref().is_some_and(|t| *t != roam.from),
                "no roam in 180 s: {roam:?}"
            );
            ensure!(
                roam.after.configuration() == roam.before.configuration(),
                "the roam changed the station's addresses or routes: {:?} then {:?}",
                roam.before,
                roam.after
            );
            wifi_flows_survived("the roam", &roam.flows)?;
            balancing(m, &devices, "after the roam")?;

            for ms in [300, 3000] {
                let loss: wifi::LossReport = m.op("wifi.carrier_loss", &wifi::Loss { ms, timeout_s: 60 })?;
                eprintln!(
                    "{}: carrier loss of {ms} ms: lost {} ms after the disassociation, down {:?} ms, on {:?} then {:?}, \
                 addresses and routes kept throughout {}, back {:?} ms after the carrier, flows {:?}",
                    m.name(),
                    loss.to_loss_ms,
                    loss.down_ms,
                    loss.before.bssid,
                    loss.after.bssid,
                    loss.configuration_kept,
                    loss.configured_ms,
                    loss.flows
                );
                ensure!(
                    loss.down_ms.is_some_and(|d| d >= ms),
                    "the carrier loss of {ms} ms: {loss:?}"
                );
                ensure!(
                    loss.after.bssid == loss.before.bssid && loss.configured_ms.is_some(),
                    "the carrier loss of {ms} ms moved the station, or its addresses and routes did not come back: {:?} then {:?}",
                    loss.before,
                    loss.after
                );
                wifi_flows_survived(&format!("the carrier loss of {ms} ms"), &loss.flows)?;
                balancing(m, &devices, &format!("after the carrier loss of {ms} ms"))?;
            }

            let t: Teardown = m.op("case.teardown", &())?;
            ensure!(
                t.errors.is_empty()
                    && t.namespaces.is_empty()
                    && t.fixture_unit.starts_with("inactive")
                    && t.polywan_unit.starts_with("inactive"),
                "the case's teardown: {t:?}"
            );
            let left = m.sh(&format!(
            "ls -d /sys/module/mac80211_hwsim {} /etc/NetworkManager/system-connections/polywan-testbed-wifi.nmconnection 2>/dev/null; true",
            wifi::NM_EXCLUSION
        ))?;
            ensure!(left.trim().is_empty(), "left after the teardown: {left}");
            Ok(())
        },
    );
}

const DIRTY: &str = "/root/polywan-vmlevel-dirty";

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_machinery_recovers_from_failures() {
    // PK8-D6, PK8-D16: a failing guest operation fails the call and leaves
    // the machine usable; a driver killed with SIGKILL, after dirtying the
    // disk and the NIC configuration, has its machine collected and
    // stopped within 3 min, its diagnostics kept; the next acquisition
    // succeeds, on a machine the rollback restored (disk and NICs).
    let target = targets().into_iter().next().expect("a target");
    let r = (|| -> Result<()> {
        const CASE: &str = "vm_machinery_recovers_from_failures";
        let m = acquire(&target, CASE)?;
        let e = m
            .op::<_, ()>(
                "vm.fail",
                &Message {
                    message: "failing on purpose".into(),
                },
            )
            .unwrap_err();
        ensure!(format!("{e:#}").contains("failing on purpose"), "{e:#}");
        let _: Identity = m.op("vm.identity", &())?;
        release(m)?;

        let cfg = config();
        let killed_case = format!("{CASE}-killed");
        let mut child = Command::new(bin())
            .args(["vm", "hold", &target, "--case", &killed_case])
            .env("POLYWAN_VM_CONFIG", config_path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().context("stdout")?).read_line(&mut line)?;
        let run = line
            .strip_prefix("ready ")
            .and_then(|r| r.split_whitespace().next())
            .with_context(|| format!("the holding driver said {line:?}"))?
            .to_owned();
        let dir = cfg.driver.lease_dir(&run);
        let results = cfg.driver.results_dir(&target, &killed_case, &run)?;
        let mut held = Machine::new(&cfg, &target, &run, &dir, &results, Heartbeat::new(None))?;
        held.op::<_, ()>(
            "vm.durable_write",
            &FileWrite {
                path: DIRTY.into(),
                content: "dirty".into(),
            },
        )?;
        let slot = held.hotplug_slots().first().cloned().context("a hot-plug slot")?;
        held.plug(&slot, &Nic::spare(0))?;
        child.kill()?;
        child.wait()?;
        let killed = Instant::now();
        held.wait_for(
            "stop after the driver's death",
            Duration::from_secs(180),
            Duration::from_secs(2),
            || Ok((!held.backend().running()?).then_some(())),
        )?;
        eprintln!(
            "stopped {:.0} s after the driver's death",
            killed.elapsed().as_secs_f64()
        );
        let r = held.wait_for(
            "final state of the killed driver's lease",
            Duration::from_secs(60),
            Duration::from_secs(1),
            || {
                Ok(match lease::read_state(&dir) {
                    Some(State::Released(r)) => Some(r),
                    _ => None,
                })
            },
        )?;
        ensure!(
            r.reason.contains("driver ended") && r.collected && r.restored && r.errors.is_empty(),
            "the killed driver's lease: {r:?}"
        );
        let journal = std::fs::metadata(results.join("journal-release.log")).map_or(0, |m| m.len());
        ensure!(journal > 0, "no journal in {}", results.display());
        let _ = std::fs::remove_dir_all(&dir);

        let m = acquire(&target, CASE)?;
        ensure!(
            m.backend().nic(&slot)?.is_none(),
            "{slot} still configured after the rollback"
        );
        let dirty: Option<String> = m.op("vm.read", &PathInput { path: DIRTY.into() })?;
        ensure!(dirty.is_none(), "the dirty file survived the rollback");
        release(m)
    })();
    if let Err(e) = r {
        panic!("{target}: {e:#}");
    }
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_armv7_control_group_ids_exceed_32_bits() {
    // D8 7, the machine for AS-88's 32-bit kernel (SPEC.md §14.1 item 3,
    // FR-GRP-1): on the emulated armv7 machine, a 32-bit kernel and
    // userland, PolyWAN's armv7 release binary (an ELF for 32-bit ARM),
    // installed by its armhf package as the release builds it, answers
    // `--version` and routes over two uplinks (the fixture, the lines by
    // the machine's own network manager, the unit as packaged); the
    // control group of its running unit has an ID above 2^32 as the system
    // manager reads it from the directory's file handle, whose lower half
    // is the inode number `stat` gives and whose upper half is a
    // generation of at least 1, lost by anything that takes the inode
    // number for the ID. The group programs on that kernel are AS-88's
    // (packages 14 to 16).
    each_where(
        "vm_armv7_control_group_ids_exceed_32_bits",
        |c| c.arch == Arch::Armv7,
        |m| {
            install_polywan(m)?;
            let version = m.sh("polywan --version")?;
            ensure!(
                version.trim() == format!("polywan {}", env!("CARGO_PKG_VERSION")),
                "polywan --version: {version}"
            );
            // The ELF header: class 1 (32-bit), machine 40 (ARM).
            let header = m.sh("head -c 20 \"$(command -v polywan)\" | od -An -tx1")?;
            let bytes: Vec<&str> = header.split_whitespace().collect();
            ensure!(
                bytes.get(4) == Some(&"01") && bytes.get(18..20) == Some(&["28", "00"][..]),
                "the installed polywan is not a 32-bit ARM executable: {header}"
            );
            let g: ControlGroup = m.op(
                "vm.control_group",
                &Unit {
                    unit: "polywan.service".into(),
                },
            )?;
            ensure!(
                g.machine.starts_with("armv7") && g.pointer_bits == 32,
                "not a 32-bit armv7 machine: {g:?}"
            );
            ensure!(
                g.id > u64::from(u32::MAX) && g.id >> 32 >= 1 && g.id & 0xffff_ffff == g.inode,
                "polywan.service's control group {}: ID {:#x}, inode {:#x}",
                g.path,
                g.id,
                g.inode
            );
            eprintln!(
                "{}: {} ({}) in {}: control group ID {:#x} (generation {}, inode {})",
                m.name(),
                version.trim(),
                g.machine,
                g.path,
                g.id,
                g.id >> 32,
                g.inode
            );
            let t: Teardown = m.op("case.teardown", &())?;
            ensure!(
                t.errors.is_empty() && t.namespaces.is_empty(),
                "the case's teardown: {t:?}"
            );
            Ok(())
        },
    );
}
