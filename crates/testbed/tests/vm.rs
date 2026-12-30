//! The vm level's own cases: the machinery every scenario's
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
//! installed-binary path; the packaged-unit case, which is about the packages,
//! needs them.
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
//! What these cases leave to the other scenarios: the packages' lifecycle
//! (AS-96); the group programs on the 32-bit kernel (AS-88), whose machine and
//! control group IDs the armv7 case proves.

use std::io::BufRead;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use testbed::machine::capabilities::{
    Arch, Capabilities, Finding, Firewall, FirewallState, Manifest, Mode, PackageFormat, Pppoe, PppoeSession,
};
use testbed::machine::case::{
    Configure, EgressInput, EgressReport, FixtureStatus, Installed, Package, ServiceStatus, Teardown, Traffic,
    UdpEgressInput, UdpEgressReport, Wait,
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
use testbed::{Family, Uplink, plan};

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
fn for_arch(c: &Capabilities, target: &str, x86_64: PathBuf, armv7: &str) -> Result<PathBuf> {
    match c.arch {
        Arch::X86_64 => Ok(x86_64),
        Arch::Armv7 => std::env::var_os(armv7)
            .map(PathBuf::from)
            .with_context(|| format!("{target} is armv7: {armv7} must name the armv7 build (tests/vm/run-vm.sh)")),
    }
}

fn acquire(c: &Capabilities, target: &str, case: &str) -> Result<Lease> {
    assert!(testbed::is_root(), "the vm level needs root on the driving host");
    let guest = for_arch(c, target, bin(), "POLYWAN_TESTBED_BIN_ARMV7")?;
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
fn each(case: &str, f: impl Fn(&mut Lease, &Capabilities) -> Result<()>) {
    each_where(case, |_| true, f);
}

/// [`each`] on the targets whose capabilities `keep` accepts (the others
/// are named and skipped).
fn each_where(case: &str, keep: impl Fn(&Capabilities) -> bool, f: impl Fn(&mut Lease, &Capabilities) -> Result<()>) {
    each_named(case, |_, c| keep(c), f);
}

/// [`each_where`] with the target's name: only for a case whose targets are
/// environments rather than capabilities (the resource regression check,
/// whose baseline belongs to one machine on one host).
fn each_named(
    case: &str,
    keep: impl Fn(&str, &Capabilities) -> bool,
    f: impl Fn(&mut Lease, &Capabilities) -> Result<()>,
) {
    let manifest = manifest();
    let mut failures = Vec::new();
    for t in targets() {
        let Ok(c) = manifest.target(&t) else {
            failures.push(format!("{t}: no entry in tests/vm/targets/capabilities.toml"));
            continue;
        };
        if !keep(&t, c) {
            eprintln!("{case}: {t} skipped");
            continue;
        }
        let r = acquire(c, &t, case).and_then(|mut l| {
            let outcome = f(&mut l, c).with_context(|| format!("results in {}", l.results().display()));
            let released = release(l);
            outcome.and(released)
        });
        if let Err(e) = r {
            failures.push(format!("{t}: {e:#}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// The guest's interfaces of `wanted`, by hardware address.
fn nics_by_mac(m: &Machine, wanted: &[Nic]) -> Result<Vec<NicInfo>> {
    let nics: Vec<NicInfo> = m.op("vm.nics", &())?;
    wanted
        .iter()
        .map(|p| {
            nics.iter()
                .find(|n| n.has_mac(&p.mac))
                .cloned()
                .with_context(|| format!("no interface with {}", p.mac))
        })
        .collect()
}

/// The NIC pairs' interfaces (VLANs 11 to 14, both sides).
fn pairs(m: &Machine) -> Result<Vec<NicInfo>> {
    nics_by_mac(m, &Nic::pairs())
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
    nics_by_mac(m, &Nic::PAIR_VLANS.map(Nic::router).collect::<Vec<_>>())
}

fn manifest() -> Manifest {
    Manifest::get().unwrap_or_else(|e| panic!("{e:#}"))
}

/// The case's teardown (`case.teardown`), which must leave nothing: every
/// record entry undone, no namespace of the fixture, its unit and
/// PolyWAN's inactive.
fn teardown_clean(m: &Machine) -> Result<()> {
    let t: Teardown = m.op("case.teardown", &())?;
    ensure!(
        t.errors.is_empty()
            && t.namespaces.is_empty()
            && t.fixture_unit.starts_with("inactive")
            && t.polywan_unit.starts_with("inactive"),
        "the case's teardown: {t:?}"
    );
    Ok(())
}

/// The fixture a case with PolyWAN installed uses on `c`'s target: both
/// families, provider C's PPPoE server where the target has one (its line
/// left alone), host mode as the target's entry says.
fn fixture_spec(c: &Capabilities) -> Spec {
    Spec::pairs(true, c.pppoe != Pppoe::None, c.mode == Mode::Host)
}

/// PolyWAN's configuration for the fixture's `uplinks`, both families;
/// in host mode without the downlink and without IPv6 translation (a host
/// translates nothing, FR-CFG-11).
fn polywan_config(uplinks: &[Uplink], host: bool) -> String {
    polywan_config_with(uplinks, host, &HealthSpec::fast())
}

/// [`polywan_config`] with `routing` (lines of the `[routing]` table).
fn polywan_config_routing(uplinks: &[Uplink], host: bool, routing: &str) -> String {
    polywan_config_full(uplinks, host, &HealthSpec::fast(), routing)
}

/// [`polywan_config`] with the health settings `health`.
fn polywan_config_with(uplinks: &[Uplink], host: bool, health: &HealthSpec) -> String {
    polywan_config_full(uplinks, host, health, "")
}

fn polywan_config_full(uplinks: &[Uplink], host: bool, health: &HealthSpec, routing: &str) -> String {
    let uplinks: Vec<UplinkSpec> = uplinks
        .iter()
        .map(|&u| {
            let s = UplinkSpec::new(u);
            if host { s.ipv6_nat(None) } else { s }
        })
        .collect();
    let c = testbed::polywan::config(&uplinks, &Family::ALL, health, routing, "");
    if host {
        c.replace("[[downlink]]\ninterface = \"lan\"\n", "")
    } else {
        c
    }
}

/// The fixture (with provider C's server up but its line left alone),
/// PolyWAN installed ([`install_package`]), the lines A, B (and
/// the LAN) configured by the machine's network manager, PolyWAN made to
/// require the fixture, configured, enabled and started, and routing
/// checked ([`routes`]).
fn install_polywan(m: &Machine, c: &Capabilities) -> Result<Spec> {
    install_polywan_with(m, c, "")
}

/// [`install_polywan`] with `routing` (lines of the `[routing]` table).
fn install_polywan_with(m: &Machine, c: &Capabilities, routing: &str) -> Result<Spec> {
    let spec = install_polywan_unchecked(m, c, routing)?;
    routes(m, "after the installation")?;
    Ok(spec)
}

/// [`install_polywan_with`] without the routing check: PolyWAN started,
/// whatever its first applications give.
fn install_polywan_unchecked(m: &Machine, c: &Capabilities, routing: &str) -> Result<Spec> {
    let spec = fixture_spec(c);
    install_fixture(m, &spec)?;
    let i = install_package(m, c)?;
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
            config: polywan_config_routing(&[Uplink::A, Uplink::B], spec.host, routing),
            enable: true,
        },
    )?;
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
fn install_package(m: &Machine, c: &Capabilities) -> Result<Installed> {
    let dir = std::path::Path::new(GUEST_BIN)
        .parent()
        .context("guest path")?
        .display()
        .to_string();
    let package = match packages() {
        None => {
            let remote = format!("{dir}/polywan");
            m.push(
                &for_arch(c, m.name(), testbed::polywan::daemon_bin()?, "POLYWAN_DAEMON_BIN_ARMV7")?,
                &remote,
            )?;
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
    applied_if_slow(m, when)?;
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

/// On a machine whose bounds are scaled (the emulated armv7 machine, whose
/// unit bounds the testbed's `machine::case` lengthens), waits
/// until PolyWAN applied its desired state, whatever it reports degraded:
/// there `nft` runs exceed their 10 s deadline for a minute or two after a
/// start (`apply_failed`, retried), and the balancing routes are in place
/// before the ruleset that lets the traffic through, so a traffic check
/// right after [`balancing`] can time out. The daemon can also leave a
/// status request without an answer there: printed, and asked again within
/// the same bound. Elsewhere nothing to wait for.
fn applied_if_slow(m: &Machine, when: &str) -> Result<()> {
    if m.scaled(Duration::from_secs(1)) <= Duration::from_secs(1) {
        return Ok(());
    }
    let mut last = serde_json::Value::Null;
    let started = Instant::now();
    m.wait_for(
        &format!("PolyWAN's desired state applied {when}"),
        Duration::from_secs(45),
        Duration::from_secs(2),
        || {
            let answer: ServiceStatus = m.op("installed.status", &())?;
            let Some(s) = answer.status else {
                last = serde_json::json!({ "no status": answer.error, "unit": answer.active });
                eprintln!("{}: {when}, asked again: {last}", m.name());
                return Ok(None);
            };
            let g = &s["daemon"]["generation"];
            last = serde_json::json!({ "status": s["status"]["state"], "reasons": s["status"]["reasons"], "generation": g });
            Ok((g["applied"].as_u64().is_some() && g["applied"] == g["desired"]).then_some(()))
        },
    )
    .with_context(|| format!("{last:#}"))?;
    eprintln!(
        "{}: applied {when} after {:?} more: {last}",
        m.name(),
        started.elapsed()
    );
    Ok(())
}

/// Installs and starts the fixture of `spec`, which must be ready.
fn install_fixture(m: &Machine, spec: &Spec) -> Result<fixture::State> {
    let st: fixture::State = m.op("fixture.install", spec)?;
    ensure!(st.phase == Phase::Ready, "the fixture: {st:?}");
    Ok(st)
}

/// Waits for the fixture rebuilt at a boot, which must be ready.
fn fixture_back(m: &Machine, when: &str) -> Result<()> {
    let st: fixture::State = m.op(
        "fixture.wait",
        &Wait {
            timeout_s: m.scaled(Duration::from_secs(180)).as_secs(),
        },
    )?;
    ensure!(st.phase == Phase::Ready, "the fixture {when}: {st:?}");
    Ok(())
}

/// After a boot: the fixture rebuilt and ready, PolyWAN started by its
/// enablement and routing again.
fn after_boot(m: &Machine, when: &str) -> Result<()> {
    fixture_back(m, when)?;
    let s = routes(m, when)?;
    ensure!(s.active == "active/running", "PolyWAN {when}: {s:?}");
    Ok(())
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_targets_match_their_description() {
    // Each target boots from its clean snapshot as its
    // environment record describes it, with management only on its
    // address and the NIC pairs present, and has exactly what its entry in
    // the capability manifest says, each capability exercised: the guest's
    // own checks (`caps.check`), the kernel's log over netconsole, the fixture
    // with the target's PPPoE provider and simulated Wi-Fi ready (their probes
    // are the check), a PPPoE session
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
    each("vm_targets_match_their_description", |m, c| {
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
        // Management's address the only global one, except, on the targets
        // that declare Docker, on the bridges a home lab's Docker, libvirt
        // and Incus start at boot with their own addresses (docker0, br-*,
        // virbr0, incusbr0): never on a NIC.
        let global = m.sh("ip -o addr show scope global | while read -r _ dev _ addr _; do \
             if [ -d /sys/class/net/$dev/bridge ]; then echo bridge $dev $addr; else echo nic $dev $addr; fi; done")?;
        let (bridged, nics): (Vec<&str>, Vec<&str>) =
            global.lines().partition(|l| c.docker && l.starts_with("bridge "));
        ensure!(
            nics.len() == 1 && nics[0].ends_with(&format!(" {address}/24")),
            "global addresses: {global:?}"
        );
        if !bridged.is_empty() {
            eprintln!("{}: global addresses on bridges: {}", m.name(), bridged.join(", "));
        }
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
        let findings: Vec<Finding> = m.op_bounded("caps.check", c, Duration::from_secs(900))?;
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
        let mut spec = fixture_spec(c);
        if c.wifi {
            spec = spec.with_wifi();
        }
        let fixture = install_fixture(m, &spec);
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
                                "a session from {}: {} and {} ({:?} configuration)",
                                s.pppd, s.ipv4, s.ipv6_link_local, c.pppoe
                            ))
                        }),
                    );
                }
                report("lines (a NIC pair)", line_by_manager(m, c.lines));
                report("the case's teardown", teardown_clean(m).map(|()| "nothing left".into()));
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
    // The router-side NICs have a permanent hardware address
    // (`addr_assign_type` 0, IFLA_PERM_ADDRESS kept across an address
    // change); a veth has neither.
    each("vm_uplinks_have_permanent_addresses", |m, _| {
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
    // A NIC unplugged and plugged back into its slot comes back with
    // its name; plugged into another slot it gets another name and keeps
    // its permanent address; the NIC pairs are unaffected.
    each_where(
        "vm_nic_unplug_replug_and_another_port",
        |c| c.hotplug,
        |m, _| {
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
    // With the fixture and the installed PolyWAN routing, a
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
        |m, c| {
            install_polywan(m, c)?;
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

/// PolyWAN's daemon log since `since` (`date +%s` in the guest).
fn daemon_log(m: &Machine, since: &str) -> Result<String> {
    m.sh(&format!(
        "journalctl -u {} --since @{since} --no-pager -o cat",
        testbed::installed::UNIT
    ))
}

/// PolyWAN's `path_state_changed` events of `uplink`'s paths after
/// `after`, as `name: old -> new (reason)`, and the cursor after them.
fn state_events(m: &Machine, uplink: &str, after: u64) -> Result<(Vec<String>, u64)> {
    let (events, last) = guest_events(m, "path_state_changed", after)?;
    let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_owned();
    let changes = events
        .iter()
        .filter(|e| text(&e["object"]["name"]).starts_with(&format!("{uplink}/")))
        .map(|e| {
            format!(
                "{}: {} -> {} ({})",
                text(&e["object"]["name"]),
                text(&e["old"]),
                text(&e["new"]),
                text(&e["reason"])
            )
        })
        .collect();
    Ok((changes, last))
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_suspend_cancels_rounds_and_probes_at_resume() {
    // AS-80's suspend (FR-PROBE-4), the release build without
    // test hooks: PolyWAN installed with lines A and B, rounds running 4 s
    // of every 5 (quality gates make them run to completion, one target
    // never answers). A real 10 s suspend to RAM is seen as a resume from
    // CLOCK_BOOTTIME - CLOCK_MONOTONIC; a round across it is cancelled, not
    // counted; once the view is resynchronised every ready path is probed
    // (none waits for `evaluate`: the view is the same); no path goes
    // `down` for it, and PolyWAN balances over both lines again.
    each_where(
        "vm_suspend_cancels_rounds_and_probes_at_resume",
        |c| c.suspend,
        |m, c| {
            let spec = install_polywan(m, c)?;
            let health = HealthSpec::defaults().with(
                "timeout = \"2s\"\nattempts = 2\n[health.ipv4]\ntargets = [\"icmp:1.1.1.1\", \"icmp:8.8.8.8\", \"icmp:9.9.9.9\", \"icmp:4.2.2.2\"]\n\
                 [health.ipv6]\ntargets = [\"icmp:2606:4700:4700::1111\", \"icmp:2001:4860:4860::8888\", \"icmp:2620:fe::fe\", \"icmp:2001:4860:4860::8844\"]\n\
                 [health.quality]\nmax_rtt = \"5s\"\n",
            );
            let config = polywan_config_with(&[Uplink::A, Uplink::B], spec.host, &health);
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            balancing(m, &["wana", "wanb"], "with the long rounds")?;
            m.sleep(Duration::from_secs(12));
            let since = m.sh("date +%s")?.trim().to_owned();
            let (_, cursor) = guest_events(m, "path_state_changed", 0)?;
            let s = m.suspend(Duration::from_secs(10))?;
            ensure!(s.slept_s >= 9.0, "slept {:.1} s", s.slept_s);
            let log = m.wait_for(
                "PolyWAN's resume probing",
                Duration::from_secs(20),
                Duration::from_secs(1),
                || {
                    let log = daemon_log(m, &since)?;
                    Ok(log.contains("resume: ready paths probed").then_some(log))
                },
            )?;
            let resumed = log.lines().filter(|l| l.contains("resumed from a suspend")).count();
            let cancelled = log.lines().filter(|l| l.contains("probe round cancelled")).count();
            eprintln!(
                "{}: slept {:.1} s; resumes seen {resumed}, rounds cancelled {cancelled}; {}",
                m.name(),
                s.slept_s,
                log.lines()
                    .find(|l| l.contains("resume: ready paths probed"))
                    .unwrap_or_default()
            );
            ensure!(resumed == 1, "one resume: {log}");
            ensure!(
                log.contains("resume: ready paths probed waiting=0"),
                "every path probed at once: {log}"
            );
            ensure!(!log.contains("prober failed"), "{log}");
            balancing(m, &["wana", "wanb"], "after the resume")?;
            let (changes, _) = guest_events(m, "path_state_changed", cursor)?;
            ensure!(changes.is_empty(), "no change of state for the suspend: {changes:?}");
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

/// Whether the kernel refuses to delete an accelerated conntrack entry
/// (PLAT-6): 6.1.0 to 6.1.31, every 6.2.y, 6.3.0 to 6.3.5.
fn refuses_accelerated_deletion(k: &::polywan::offload::kernel::Release) -> bool {
    let (major, minor, patch) = k.version;
    match (major, minor) {
        (6, 1) => patch < 32,
        (6, 2) => true,
        (6, 3) => patch < 6,
        _ => false,
    }
}

/// PolyWAN's status in the guest (`polywan status --json`).
fn guest_status(m: &Machine) -> Result<serde_json::Value> {
    let s: ServiceStatus = m.op("installed.status", &())?;
    s.status.with_context(|| format!("no status: {:?}", s.error))
}

/// The guest's router UDP entries from the LAN client's source `port`,
/// as `conntrack -L` prints them.
fn udp_entries(m: &Machine, port: u16) -> Result<String> {
    m.sh(&format!(
        "conntrack -L -p udp --orig-port-src {port} 2>/dev/null || true"
    ))
}

/// The guest's events of `kind` after `after` (their sequence numbers),
/// with the last sequence number seen.
fn guest_events(m: &Machine, kind: &str, after: u64) -> Result<(Vec<serde_json::Value>, u64)> {
    let out = m.sh("polywan events --json")?;
    let mut last = after;
    let mut found = Vec::new();
    for line in out.lines().filter(|l| !l.trim().is_empty()) {
        let e: serde_json::Value = serde_json::from_str(line).with_context(|| format!("event line {line:?}"))?;
        let seq = e["seq"].as_u64().unwrap_or(0);
        last = last.max(seq);
        if seq > after && e["type"] == kind {
            found.push(e);
        }
    }
    Ok((found, last))
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_accelerated_udp_entries_are_refused_before_6_1_32() {
    // AS-75 and AS-77's accelerated entries below 6.1.32 (PLAT-6,
    // FR-UDP-4, FR-UDP-6), on a kernel that refuses to delete an
    // accelerated conntrack entry (debian12-k6127, Linux 6.1.27): there
    // PolyWAN's own offload is inactive (`kernel`), so a test flowtable
    // of another table accelerates the entries (the conntrack harness;
    // a foreign flowtable is what FR-CT-2 forbids, hence only a test's).
    // The LAN client's UDP flow (answered by the server, so that the
    // flowtable admits it) is pinned to A. Created while UDP recovery is
    // off, its entry has no labels: after a reload turning recovery on,
    // `reset-udp-flows` selects it and, accelerated, it is refused,
    // counted, with the CLI's advice to run the reset again; without the
    // flowtable a second reset deletes it. The flow's next datagram makes
    // a labelled entry, accelerated again; A loses its upstream, and the
    // evaluation after the delay refuses it, counted in the event and
    // shown in the status; without the flowtable, the next evaluation (a
    // reload's) deletes it and the status shows no refused entry.
    let case = "vm_accelerated_udp_entries_are_refused_before_6_1_32";
    each_where(
        case,
        |c| c.kernel_series == "6.1" && c.mode != Mode::Host,
        |m, c| {
            let k = ::polywan::offload::kernel::Release::from_sources(None, &m.sh("uname -v")?, &m.sh("uname -r")?)
                .context("the guest's kernel release")?;
            ensure!(
                refuses_accelerated_deletion(&k),
                "{k}: this case needs a kernel that refuses to delete accelerated entries (PLAT-6)"
            );
            let spec = fixture_spec(c);
            install_fixture(m, &spec)?;
            install_package(m, c)?;
            m.op::<_, Configured>(
                "lines.configure",
                &Lines {
                    manager: c.lines,
                    uplinks: vec![Uplink::A, Uplink::B],
                    pppoe: c.pppoe,
                    lan: true,
                    wifi: false,
                },
            )?;
            m.op::<_, ()>("installed.require_fixture", &())?;
            let server = testbed::plan::server(Family::V4, 1);
            let config = |recovery: bool| {
                testbed::polywan::config(
                    &[UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B)],
                    &Family::ALL,
                    &HealthSpec::fast(),
                    &format!("udp_recovery = {recovery}"),
                    &format!(
                        "[[policy]]\nname = \"to-a\"\nfamily = \"ipv4\"\ndestination = \"{server}/32\"\nuplink = \"a\"\nfallback = \"balance\"\n"
                    ),
                )
            };
            let configure = |recovery: bool, enable: bool| {
                m.op::<_, ()>(
                    "installed.configure",
                    &Configure {
                        config: config(recovery),
                        enable,
                    },
                )
            };
            configure(false, true)?;
            balancing(m, &["wana", "wanb"], "after the installation")?;
            let s = guest_status(m)?;
            ensure!(
                s["offload"]["state"] == "inactive" && s["offload"]["reason"] == "kernel",
                "offload on {k}: {:#}",
                s["offload"]
            );
            // The flow: a datagram every 200 ms from port 5900, each
            // answered by the server (its port 7001).
            let port = 5900;
            let client = format!("{}client", testbed::topology::prefix(fixture::RUN_ID));
            m.sh(&format!(
                "setsid -f ip netns exec {client} {GUEST_BIN} agent udp-send --src-port {port} --ports 1 \
                 --count 3000 --interval-ms 200 {server}:{} </dev/null >/dev/null 2>&1",
                testbed::plan::UDP_PORT
            ))?;
            m.wait_for(
                "the flow's entry",
                Duration::from_secs(10),
                Duration::from_millis(500),
                || Ok(udp_entries(m, port)?.contains("ASSURED").then_some(())),
            )
            .with_context(|| udp_entries(m, port).unwrap_or_default())?;
            // Recovery on: the entry made before has no labels.
            configure(true, false)?;
            m.sh("polywan reload")?;
            let flowtable = "table inet tb_ebusy {\n  flowtable f {\n    hook ingress priority 0; devices = { lan, wana };\n  }\n  chain fw {\n    type filter hook forward priority 0; policy accept;\n    meta l4proto udp ct state established flow add @f\n  }\n}\n";
            let accelerate = || -> Result<()> {
                m.sh(&format!("printf '%s' '{flowtable}' | nft -f -"))?;
                m.wait_for(
                    "the flow accelerated",
                    Duration::from_secs(10),
                    Duration::from_millis(500),
                    || Ok(udp_entries(m, port)?.contains("[OFFLOAD]").then_some(())),
                )
                .with_context(|| udp_entries(m, port).unwrap_or_default())
            };
            let decelerate = || -> Result<()> {
                m.sh("nft delete table inet tb_ebusy")?;
                m.wait_for(
                    "the flow back on the slow path",
                    Duration::from_secs(10),
                    Duration::from_millis(500),
                    || Ok((!udp_entries(m, port)?.contains("[OFFLOAD]")).then_some(())),
                )
            };
            accelerate()?;
            let reset = |what: &str| -> Result<serde_json::Value> {
                let out = m.sh("polywan reset-udp-flows --json")?;
                let answer: serde_json::Value = serde_json::from_str(&out).with_context(|| format!("{what}: {out}"))?;
                eprintln!("{}: reset {what}: {}", m.name(), answer["counts"]);
                Ok(answer)
            };
            // The CLI's counts and its advice for a refused entry.
            let told = m.sh("polywan reset-udp-flows")?;
            eprintln!("{}: reset of the accelerated entry: {told}", m.name());
            ensure!(
                told.contains("uplink a: 1 selected, 0 deleted, 0 ended meanwhile, 1 refused")
                    && told.contains(
                        "1 accelerated flows were refused by the kernel (before Linux 6.1.32); run the reset again later"
                    ),
                "the accelerated entry refused: {told}"
            );
            ensure!(udp_entries(m, port)?.contains("[OFFLOAD]"), "the refused entry kept");
            decelerate()?;
            let deleted = reset("on the slow path")?;
            ensure!(
                deleted["counts"]["deleted"] == 1 && deleted["counts"]["refused"] == 0,
                "the entry deleted once on the slow path: {deleted}"
            );
            m.wait_for(
                "the flow's new entry",
                Duration::from_secs(10),
                Duration::from_millis(500),
                || Ok(udp_entries(m, port)?.contains("ASSURED").then_some(())),
            )?;
            // UDP recovery: the new entry is labelled; accelerated, A fails.
            accelerate()?;
            let (_, cursor) = guest_events(m, "udp_flows_recovered", 0)?;
            let provider_a = format!("{}ispa", testbed::topology::prefix(fixture::RUN_ID));
            m.sh(&format!("ip netns exec {provider_a} ip link set core down"))?;
            let evaluated = |what: &str, after: u64| -> Result<(serde_json::Value, u64)> {
                m.wait_for(what, Duration::from_secs(60), Duration::from_secs(1), || {
                    let (found, last) = guest_events(m, "udp_flows_recovered", after)?;
                    Ok(found
                        .into_iter()
                        .find(|e| e["message"].as_str().is_some_and(|x| x.contains("a/ipv4")))
                        .map(|e| (e, last)))
                })
            };
            let (first, cursor) = evaluated("A's evaluation", cursor)?;
            eprintln!("{}: {first}", m.name());
            ensure!(
                first["counts"]["refused"].as_u64() >= Some(1) && first["counts"]["deleted"] == 0,
                "the evaluation refuses the accelerated entry: {first}"
            );
            let shown = guest_status(m)?;
            let rows = &shown["udp_recovery"]["refused"];
            ensure!(
                rows.as_array().is_some_and(|r| r
                    .iter()
                    .any(|x| x["uplink"] == "a" && x["family"] == "ipv4" && x["entries"].as_u64() >= Some(1))),
                "the status shows the refused entry: {rows}"
            );
            decelerate()?;
            m.sh("polywan reload")?;
            let (second, _) = evaluated("A's evaluation after the reload", cursor)?;
            eprintln!("{}: {second}", m.name());
            ensure!(
                second["counts"]["deleted"].as_u64() >= Some(1) && second["counts"]["refused"] == 0,
                "the next evaluation deletes it: {second}"
            );
            let rows = guest_status(m)?["udp_recovery"]["refused"].clone();
            ensure!(
                rows.as_array().is_some_and(Vec::is_empty),
                "no refused entry left: {rows}"
            );
            // The bracket keeps pkill from matching its own shell.
            m.sh("pkill -f '[a]gent udp-send' || true")?;
            teardown_clean(m)?;
            Ok(())
        },
    );
}

/// The first global address of `family` on the guest's `iface` with its
/// prefix length (`ip -j addr`), skipping temporary ones.
fn global_address(m: &Machine, iface: &str, family: Family) -> Result<Option<(std::net::IpAddr, u8)>> {
    let out = m.sh(&format!("ip -j {} addr show dev {iface} scope global", family.flag()))?;
    let v: serde_json::Value = serde_json::from_str(&out).with_context(|| format!("ip -j addr: {out}"))?;
    let found = v
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|l| l["addr_info"].as_array().cloned().unwrap_or_default())
        .filter(|a| a["temporary"].as_bool() != Some(true))
        .find_map(|a| {
            let ip: std::net::IpAddr = a["local"].as_str()?.parse().ok()?;
            Some((ip, u8::try_from(a["prefixlen"].as_u64()?).ok()?))
        });
    Ok(found)
}

/// Another address of `ip`'s network: host `.200` (IPv4) or `::200`.
fn sibling(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V4(a) => {
            let [x, y, z, _] = a.octets();
            std::net::Ipv4Addr::new(x, y, z, 200).into()
        }
        std::net::IpAddr::V6(a) => {
            let mut s = a.segments();
            s[4..].copy_from_slice(&[0, 0, 0, 0x200]);
            std::net::Ipv6Addr::from(s).into()
        }
    }
}

/// The guest's conntrack entries of `family`'s TCP connections to `port`
/// from the LAN client, as `conntrack -L` prints them.
fn tcp_entries(m: &Machine, family: Family, port: u16) -> Result<String> {
    let client = match family {
        Family::V4 => testbed::plan::LAN_CLIENT_V4.to_string(),
        Family::V6 => testbed::plan::LAN_CLIENT_V6.to_string(),
    };
    m.sh(&format!(
        "conntrack -L -f {family} -p tcp -s {client} --dport {port} 2>/dev/null || true"
    ))
}

/// A long-lived flow of `family` from the LAN client to server 1 (the
/// guest's agent, 15 s, an exchange every 50 ms), accelerated exactly when
/// `accelerated` ([`watch_flow`]); the conntrack entries seen and the
/// flow's report. The agent's standard input stays open: its end would
/// stop the flow.
fn long_flow(m: &Machine, case: &str, family: Family, accelerated: bool) -> Result<(String, FlowReport)> {
    let client = format!("{}client", testbed::topology::prefix(fixture::RUN_ID));
    let port = testbed::plan::TCP_PORT;
    let dst = std::net::SocketAddr::new(testbed::plan::server(family, 1), port);
    let report = format!("/tmp/{case}-{family}.json");
    m.sh(&format!(
        "rm -f {report}; setsid -f sh -c 'sleep 30 | ip netns exec {client} {GUEST_BIN} agent flow --interval-ms 50 \
         --duration-ms 15000 {dst} > {report} 2>&1' </dev/null >/dev/null 2>&1"
    ))?;
    watch_flow(
        m,
        &family.to_string(),
        accelerated,
        || tcp_entries(m, family, port),
        || m.sh(&format!("cat {report} 2>&1 || true")),
    )
}

/// Watches a long-lived flow (the agent's, 15 s) its caller started:
/// accelerated within a few exchanges when `accelerated`, never otherwise
/// (checked until the flow ends, a last time after its report). `entries`
/// lists the flow's conntrack entries, `output` the agent's output, whose
/// last line is its report once it ended (a ready
/// line comes first). The entries seen and the flow's report.
fn watch_flow(
    m: &Machine,
    what: &str,
    accelerated: bool,
    entries: impl Fn() -> Result<String>,
    output: impl Fn() -> Result<String>,
) -> Result<(String, FlowReport)> {
    let report =
        || -> Result<Option<FlowReport>> { Ok(output()?.lines().last().and_then(|l| serde_json::from_str(l).ok())) };
    let mut seen = String::new();
    let mut offloaded = false;
    let until = Instant::now() + Duration::from_secs(if accelerated { 8 } else { 25 });
    while Instant::now() < until && !offloaded {
        std::thread::sleep(Duration::from_millis(500));
        let done = !accelerated && report()?.is_some();
        seen = entries()?;
        offloaded = seen.contains("[OFFLOAD]");
        if done {
            break;
        }
    }
    eprintln!("{}: {what}: {}", m.name(), seen.trim());
    ensure!(
        offloaded == accelerated,
        "{what}: accelerated {offloaded}, expected {accelerated}: {seen}\nthe flow: {}",
        output()?
    );
    let r: FlowReport = m.wait_for(
        &format!("the {what} flow's report"),
        Duration::from_secs(30),
        Duration::from_secs(1),
        report,
    )?;
    eprintln!("{}: {what} flow: {r:?}", m.name());
    Ok((seen, r))
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_static_snat_is_translated_as_without_offload() {
    // AS-72's static SNAT: uplink A translates both families to a static
    // `source`, another address of A's networks on wana (so that the
    // servers tell it from masquerade's), B only its backup. The servers
    // see the static address for short connections and for a long-lived
    // one in each family, which keeps exchanging (its replies translated
    // back); that one is accelerated exactly when the status says offload
    // is active with wana and the LAN eligible, its entry translated to
    // the static address either way.
    let case = "vm_static_snat_is_translated_as_without_offload";
    each_where(
        case,
        |c| c.mode != Mode::Host,
        |m, c| {
            let spec = fixture_spec(c);
            install_fixture(m, &spec)?;
            install_package(m, c)?;
            m.op::<_, Configured>(
                "lines.configure",
                &Lines {
                    manager: c.lines,
                    uplinks: vec![Uplink::A, Uplink::B],
                    pppoe: c.pppoe,
                    lan: true,
                    wifi: false,
                },
            )?;
            m.op::<_, ()>("installed.require_fixture", &())?;
            let mut statics = Vec::new();
            for family in Family::ALL {
                let (ip, len) = m
                    .wait_for(
                        &format!("wana's {family} address"),
                        Duration::from_secs(60),
                        Duration::from_secs(1),
                        || global_address(m, "wana", family),
                    )
                    .with_context(|| m.sh("ip addr show dev wana").unwrap_or_default())?;
                let s = sibling(ip);
                ensure!(s != ip, "wana's {family} address {ip} is already .200");
                let nodad = if family == Family::V6 { " nodad" } else { "" };
                m.sh(&format!("ip {} addr add {s}/{len} dev wana{nodad}", family.flag()))?;
                statics.push((family, s));
            }
            let source = |f: Family| statics.iter().find(|(x, _)| *x == f).map(|(_, s)| *s).unwrap();
            let a = UplinkSpec::new(Uplink::A)
                .path(
                    Family::V4,
                    &format!("nat = \"snat\"\nsource = \"{}\"", source(Family::V4)),
                )
                .ipv6_nat(Some("snat"))
                .path(Family::V6, &format!("source = \"{}\"", source(Family::V6)));
            let b = UplinkSpec::new(Uplink::B).priority(Some(2));
            m.op::<_, ()>(
                "installed.configure",
                &Configure {
                    config: testbed::polywan::config(&[a, b], &Family::ALL, &HealthSpec::fast(), "", ""),
                    enable: true,
                },
            )?;
            balancing(m, &["wana"], "after the installation")?;
            settled(m, "after the installation")?;
            let traffic: Vec<(Family, Vec<ConnResult>)> = m.op("vm.traffic", &Traffic { count: 8 })?;
            for (f, r) in &traffic {
                ensure!(
                    r.len() == 8
                        && r.iter()
                            .all(|c| c.outcome == Outcome::Ok && c.observed.map(|o| o.ip()) == Some(source(*f))),
                    "{f}: the servers see {}: {r:?}",
                    source(*f)
                );
            }
            let s = guest_status(m)?;
            let eligible = |list: &str, iface: &str| {
                s[list].as_array().is_some_and(|l| {
                    l.iter()
                        .any(|x| x["interface"] == iface && x["offload"]["eligible"] == true)
                })
            };
            let accelerated =
                s["offload"]["state"] == "active" && eligible("uplinks", "wana") && eligible("downlinks", "lan");
            eprintln!(
                "{}: offload {}, wana and lan eligible: {accelerated}",
                m.name(),
                s["offload"]["state"]
            );
            for family in Family::ALL {
                let (seen, r) = long_flow(m, case, family, accelerated)?;
                // The flow's own entry (by its source port, in whatever
                // state: a flow never accelerated is read once it ended).
                let port = r.local.map(|l| l.port()).context("the flow's local address")?;
                let (from, to) = (format!("sport={port} "), format!("dst={} ", source(family)));
                ensure!(
                    seen.lines().any(|l| l.contains(&from) && l.contains(&to)),
                    "{family}: the flow's entry (port {port}) translated to {}: {seen}",
                    source(family)
                );
                ensure!(
                    r.observed.map(|o| o.ip()) == Some(source(family)) && r.continuous(Duration::from_secs(2)),
                    "{family}: the flow seen from {} and continuous: {r:?}",
                    source(family)
                );
            }
            teardown_clean(m)?;
            Ok(())
        },
    );
}

/// Waits until PolyWAN applied its desired state and reports nothing
/// degraded: on the emulated armv7 machine, `nft` runs exceed their 10 s
/// deadline for a minute or two after a boot (seen since the first cases, before
/// offload), and offload is retried, suspended and resumed meanwhile.
fn settled(m: &Machine, when: &str) -> Result<()> {
    let mut last = serde_json::Value::Null;
    m.wait_for(
        &format!("PolyWAN's desired state applied {when}"),
        Duration::from_secs(60),
        Duration::from_secs(1),
        || {
            let s = guest_status(m)?;
            let done = s["status"]["state"] == "ok" && s["daemon"]["generation"]["applied"] == s["daemon"]["generation"]["desired"];
            last = serde_json::json!({ "status": s["status"]["state"], "reasons": s["status"]["reasons"], "generation": s["daemon"]["generation"] });
            Ok(done.then_some(()))
        },
    )
    .with_context(|| format!("{last:#}"))
}

/// Whether a kernel of `series` (major.minor) sends a flowtable's PPPoE
/// packets without the peer's hardware address (PLAT-6: 6.19 to 7.0).
fn pppoe_broken(series: &str) -> bool {
    let mut p = series.split('.').map(|x| x.parse::<u32>().unwrap_or(0));
    let version = (p.next().unwrap_or(0), p.next().unwrap_or(0), 0);
    ::polywan::offload::kernel::Release {
        version,
        name: series.to_owned(),
    }
    .pppoe_transmission_broken()
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_pppoe_lines_are_accelerated() {
    // AS-72's PPPoE connection of NetworkManager (alma10) and pppd's lines
    // under a systemd unit (the Ubuntu servers), on the routers: provider
    // C's line as the machine's own configuration writes it, first in
    // priority, A its backup. The line is identified as PPPoE by its own
    // program's source (NetworkManager's applied connection, or the live
    // pppd's options), as the daemon's log names it, and eligible, its stack (ppp0 and the NIC) in the flowtable; a long-lived
    // flow per family through it is accelerated, continuous, seen from the
    // line's address. After the provider ends the session, the new one
    // (another ppp0) is identified again and its flows accelerated. On a
    // kernel from 6.19 to 7.0 (Ubuntu 26.04) the line is not eligible
    // (`kernel_pppoe`), its stack not listed and its flows never
    // accelerated.
    let case = "vm_pppoe_lines_are_accelerated";
    each_where(
        case,
        |c| c.mode == Mode::Router && matches!(c.pppoe, Pppoe::Nm | Pppoe::Pppd),
        |m, c| {
            let spec = fixture_spec(c);
            install_fixture(m, &spec)?;
            install_package(m, c)?;
            m.op::<_, Configured>(
                "lines.configure",
                &Lines {
                    manager: c.lines,
                    uplinks: vec![Uplink::A, Uplink::C],
                    pppoe: c.pppoe,
                    lan: true,
                    wifi: false,
                },
            )?;
            m.op::<_, ()>("installed.require_fixture", &())?;
            let a = UplinkSpec::new(Uplink::A).priority(Some(2));
            let line = UplinkSpec::new(Uplink::C);
            m.op::<_, ()>(
                "installed.configure",
                &Configure {
                    config: testbed::polywan::config(&[a, line], &Family::ALL, &HealthSpec::fast(), "", ""),
                    enable: true,
                },
            )?;
            let broken = pppoe_broken(&c.kernel_series);
            let ppp = Uplink::C.l3_iface();
            let nic = Uplink::C.carrier_iface();
            let accelerated = |m: &Machine, when: &str| -> Result<()> {
                balancing(m, &[ppp], when)?;
                let mut last = serde_json::Value::Null;
                m.wait_for(
                    &format!("the PPPoE line identified {when}"),
                    Duration::from_secs(30),
                    Duration::from_secs(1),
                    || {
                        let s = guest_status(m)?;
                        let row = |list: &str, iface: &str| {
                            s[list]
                                .as_array()
                                .and_then(|l| l.iter().find(|x| x["interface"] == iface).cloned())
                                .unwrap_or_default()
                        };
                        let (line, lan) = (row("uplinks", ppp), row("downlinks", "lan"));
                        let identified = if broken {
                            line["offload"]["eligible"] == false && line["offload"]["reason"] == "kernel_pppoe"
                        } else {
                            line["offload"]["eligible"] == true
                        };
                        let done =
                            s["offload"]["state"] == "active" && lan["offload"]["eligible"] == true && identified;
                        last = serde_json::json!({ "offload": s["offload"]["state"], "line": line, "lan": lan });
                        Ok(done.then_some(()))
                    },
                )
                .with_context(|| format!("{last:#}"))?;
                // The source that identified the line, as the daemon logs
                // it: the line's own program, not another source.
                let said = match c.pppoe {
                    Pppoe::Nm => "as NetworkManager's connection says",
                    _ => "as its pppd's options say",
                };
                let journal = m.sh(&format!(
                    "journalctl -b --no-pager -o cat -u polywan.service | grep -o '{ppp}: a PPP.*' || true"
                ))?;
                let expected = format!("{ppp}: a PPPoE line over {nic}, {said}");
                ensure!(
                    journal.lines().last() == Some(expected.as_str()),
                    "{when}: the line's last identification is not {expected:?}: {journal}"
                );
                eprintln!("{}: {when}: {}", m.name(), journal.trim().replace('\n', " | "));
                let listed = m.sh("nft list flowtables 2>&1")?;
                for d in [ppp, nic] {
                    let present = listed.contains(&format!(" {d},"))
                        || listed.contains(&format!(" {d} "))
                        || listed.contains(&format!("\"{d}\""));
                    ensure!(
                        present != broken,
                        "{when}: {d} listed in the flowtable exactly when the line is eligible: {listed}"
                    );
                }
                for family in Family::ALL {
                    let (_, r) = long_flow(m, case, family, !broken)?;
                    // Masquerade takes the kernel's source, a temporary
                    // address where privacy extensions are on (Ubuntu).
                    let own = m.sh(&format!(
                        "ip -j {} addr show dev {ppp} scope global | jq -r '.[].addr_info[].local'",
                        family.flag()
                    ))?;
                    ensure!(
                        r.observed.is_some_and(|o| own.lines().any(|a| a == o.ip().to_string()))
                            && r.continuous(Duration::from_secs(2)),
                        "{when}: {family}: the flow seen from an address of {ppp} ({}) and continuous: {r:?}",
                        own.trim()
                    );
                }
                Ok(())
            };
            accelerated(m, "after the installation")?;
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
            accelerated(m, "after the PPPoE session's end")?;
            teardown_clean(m)?;
            Ok(())
        },
    );
}

/// The strongSwan setup of the IPsec case (`@…@` filled in): a responder,
/// a second charon in the fixture's internet namespace with its own
/// configuration and vici socket, whose swanctl file lives under
/// /etc/swanctl (AppArmor confines swanctl there); the router's charon
/// (strongswan.service) installing no routes. Site-to-site: the LAN's
/// prefixes and S2. Client: virtual addresses from the responder's pools
/// and S3. The internet node reaches the LAN through provider A from S2
/// (peer-originated connections) and the virtual addresses; provider A
/// routes the LAN to the router for the spoof.
const SWAN_SETUP: &str = r#"set -eu
P=tb-vmfx-
for a in @S2@/32 @S3@/32; do ip -n ${P}inet addr add $a dev targets; done
for a in @S2V6@/128 @S3V6@/128; do ip -n ${P}inet addr add $a dev targets nodad; done
ip -n ${P}inet route replace 198.51.100.0/24 via 198.18.0.2 src @S2@
ip -n ${P}inet -6 route replace 2001:db8:1::/64 via 2001:db8:fff0:a::2 src @S2V6@
ip -n ${P}inet route replace 10.99.0.1/32 via 198.18.0.2
ip -n ${P}inet -6 route replace fd99::1/128 via 2001:db8:fff0:a::2
ip -n ${P}ispa route replace 198.51.100.0/24 via @W4@
R=/run/tb-swan
mkdir -p $R /etc/swanctl/tb-responder
cat > $R/strongswan.conf <<EOC
charon {
  load_modular = yes
  plugins {
    include /etc/strongswan.d/charon/*.conf
  }
}
include /etc/strongswan.d/*.conf
charon {
  install_routes = no
  plugins {
    vici {
      socket = unix://$R/charon.vici
    }
  }
}
charon-systemd {
  install_routes = no
  plugins {
    vici {
      socket = unix://$R/charon.vici
    }
  }
}
EOC
cat > /etc/swanctl/tb-responder/swanctl.conf <<EOC
connections {
  site {
    local_addrs = 198.18.0.1
    local {
      auth = psk
      id = site
    }
    remote {
      auth = psk
      id = router
    }
    children {
      site {
        local_ts = @S2@/32, @S2V6@/128
        remote_ts = 198.51.100.0/24, 2001:db8:1::/64
        esp_proposals = aes128gcm16-modp3072, aes128gcm16
      }
    }
  }
  gateway {
    local_addrs = 198.18.0.1
    pools = v4, v6
    local {
      auth = psk
      id = gateway
    }
    remote {
      auth = psk
      id = client
    }
    children {
      gw {
        local_ts = @S3@/32, @S3V6@/128
        esp_proposals = aes128gcm16-modp3072, aes128gcm16
      }
    }
  }
}
pools {
  v4 {
    addrs = 10.99.0.1/32
  }
  v6 {
    addrs = fd99::1/128
  }
}
@SECRETS@
EOC
setsid -f env STRONGSWAN_CONF=$R/strongswan.conf ip netns exec ${P}inet /usr/sbin/charon-systemd > $R/charon.log 2>&1 < /dev/null
for i in $(seq 40); do [ -S $R/charon.vici ] && break; sleep 0.25; done
swanctl --load-all --uri unix://$R/charon.vici --file /etc/swanctl/tb-responder/swanctl.conf > $R/responder-load.log 2>&1
printf 'charon {\n  install_routes = no\n}\ncharon-systemd {\n  install_routes = no\n}\n' > /etc/strongswan.d/tb-routes.conf
cat > /etc/swanctl/conf.d/tb.conf <<EOC
connections {
  s2s {
    local_addrs = @W4@
    remote_addrs = 198.18.0.1
    local {
      auth = psk
      id = router
    }
    remote {
      auth = psk
      id = site
    }
    children {
      s2s {
        local_ts = 198.51.100.0/24, 2001:db8:1::/64
        remote_ts = @S2@/32, @S2V6@/128
        esp_proposals = aes128gcm16-modp3072
      }
    }
  }
  rw {
    local_addrs = @W4@
    remote_addrs = 198.18.0.1
    vips = 0.0.0.0, ::
    local {
      auth = psk
      id = client
    }
    remote {
      auth = psk
      id = gateway
    }
    children {
      rw {
        remote_ts = @S3@/32, @S3V6@/128
        esp_proposals = aes128gcm16-modp3072
      }
    }
  }
}
@SECRETS@
EOC
systemctl start strongswan.service
for i in $(seq 40); do swanctl --stats > /dev/null 2>&1 && break; sleep 0.25; done
swanctl --load-all > $R/router-load.log 2>&1
"#;

const SWAN_SECRETS: &str = "secrets {
  ike-site {
    id-1 = router
    id-2 = site
    secret = polywan-testbed-site
  }
  ike-gw {
    id-1 = client
    id-2 = gateway
    secret = polywan-testbed-gateway
  }
}";

/// The guest's conntrack entries of `family` whose lines contain `has`.
fn entries_with(m: &Machine, family: Family, has: &str) -> Result<Vec<String>> {
    let out = m.sh(&format!("conntrack -L -f {family} 2>/dev/null || true"))?;
    Ok(out.lines().filter(|l| l.contains(has)).map(str::to_owned).collect())
}

/// The counters of an nftables listing, in order.
fn counters(listing: &str) -> Vec<u64> {
    listing
        .split("counter packets ")
        .skip(1)
        .filter_map(|c| c.split_whitespace().next()?.parse().ok())
        .collect()
}

/// A connection's reply destination (the translated address and port
/// the peer answers to) in a `conntrack -L` line.
fn reply_destination(line: &str) -> Option<std::net::SocketAddr> {
    let field = |key: &str| line.split_whitespace().filter_map(move |w| w.strip_prefix(key)).nth(1);
    Some(std::net::SocketAddr::new(
        field("dst=")?.parse().ok()?,
        field("dport=")?.parse().ok()?,
    ))
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_strongswan_tunnels_are_never_accelerated() {
    // AS-72 (vm, strongSwan; FR-OFL-4, FR-OFL-5, FR-NAT-2, FR-DISC-2):
    // uplink A masquerades both families and carries two IKEv2 tunnels of
    // the router's charon to a responder behind the internet node. A
    // site-to-site tunnel whose policies name the LAN's prefixes and
    // server S2: its traffic is left untranslated and protected (ESP only
    // on the wire), its connections opened from either side are never
    // accelerated beside the accelerated connections to S1, a cleartext
    // datagram spoofed as S2 from provider A is dropped while one spoofed
    // as S1 reaches the client, and a rekey is counted as an `ipsec`
    // retirement. A client with virtual addresses and no routes installed,
    // the administrator translating the LAN's traffic to S3 to them (NAT
    // before IPsec): never accelerated, protected, and the virtual
    // addresses, which charon installs on wana, are not A's source.
    let case = "vm_strongswan_tunnels_are_never_accelerated";
    each_where(
        case,
        |c| c.strongswan && c.mode != Mode::Host,
        |m, c| {
            let spec = fixture_spec(c);
            install_fixture(m, &spec)?;
            install_package(m, c)?;
            m.op::<_, Configured>(
                "lines.configure",
                &Lines {
                    manager: c.lines,
                    uplinks: vec![Uplink::A, Uplink::B],
                    pppoe: c.pppoe,
                    lan: true,
                    wifi: false,
                },
            )?;
            m.op::<_, ()>("installed.require_fixture", &())?;
            let srv = |f: Family, n: u8| plan::server(f, n);
            let pins = format!(
                "[[policy]]\nname = \"servers-a-4\"\nfamily = \"ipv4\"\ndestination = \"{}\"\nuplink = \"a\"\nfallback = \"balance\"\n\
                 [[policy]]\nname = \"servers-a-6\"\nfamily = \"ipv6\"\ndestination = \"{}\"\nuplink = \"a\"\nfallback = \"balance\"\n",
                plan::SERVERS_V4,
                plan::SERVERS_V6
            );
            m.op::<_, ()>(
                "installed.configure",
                &Configure {
                    config: testbed::polywan::config(
                        &[UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B)],
                        &Family::ALL,
                        &HealthSpec::fast(),
                        "",
                        &pins,
                    ),
                    enable: true,
                },
            )?;
            balancing(m, &["wana", "wanb"], "after the installation")?;
            let w4 = global_address(m, "wana", Family::V4)?.context("wana's IPv4 address")?.0;
            let status = || guest_status(m);
            let ipsec = |s: &serde_json::Value| s["offload"]["retirements"]["by_cause"]["ipsec"].as_u64().unwrap_or(0);
            let s = status()?;
            let eligible = |list: &str, iface: &str| {
                s[list].as_array().is_some_and(|l| {
                    l.iter()
                        .any(|x| x["interface"] == iface && x["offload"]["eligible"] == true)
                })
            };
            ensure!(
                s["offload"]["state"] == "active" && eligible("uplinks", "wana") && eligible("downlinks", "lan"),
                "offload active with wana and lan eligible: {:#}",
                s["offload"]
            );

            // strongSwan, the wire at provider A's ingress, the spoof's
            // marking at provider A and its counters at the client, and a
            // server on the client for the peer-originated connections.
            let script = SWAN_SETUP
                .replace("@SECRETS@", SWAN_SECRETS)
                .replace("@W4@", &w4.to_string())
                .replace("@S2@", &srv(Family::V4, 2).to_string())
                .replace("@S3@", &srv(Family::V4, 3).to_string())
                .replace("@S2V6@", &srv(Family::V6, 2).to_string())
                .replace("@S3V6@", &srv(Family::V6, 3).to_string());
            m.sh(&script).with_context(|| {
                m.sh("cat /run/tb-swan/*.log; journalctl -u strongswan --no-pager | tail -20")
                    .unwrap_or_default()
            })?;
            let p = testbed::topology::prefix(fixture::RUN_ID);
            let (ispa, client, inet) = (format!("{p}ispa"), format!("{p}client"), format!("{p}inet"));
            let mut wire = String::from(
                "table netdev tbw {\n  chain in {\n    type filter hook ingress device \"wan\" priority 0; policy accept;\n    meta l4proto esp counter\n",
            );
            for n in [2, 3] {
                wire += &format!(
                    "    ip daddr {} counter\n    ip6 daddr {} counter\n",
                    srv(Family::V4, n),
                    srv(Family::V6, n)
                );
            }
            wire += "  }\n}\n";
            m.sh(&format!(
                "ip netns exec {ispa} nft -f - <<'EON'\n{wire}table inet tbs {{\n  chain out {{\n    type filter hook output priority 0; policy accept;\n    \
                 udp sport 7001 counter ip dscp set cs1\n  }}\n}}\nEON\n\
                 ip netns exec {client} nft -f - <<'EON'\ntable inet tbc {{\n  chain in {{\n    type filter hook input priority 0; policy accept;\n    \
                 ip dscp cs1 udp sport 7001 udp dport 5900 counter\n    ip dscp cs1 udp sport 7001 udp dport 5901 counter\n  }}\n}}\nEON\n\
                 setsid -f ip netns exec {client} {GUEST_BIN} agent serve --log /tmp/{case}-client-serve.jsonl > /dev/null 2>&1 < /dev/null"
            ))?;
            let wire_counts = || -> Result<Vec<u64>> {
                Ok(counters(
                    &m.sh(&format!("ip netns exec {ispa} nft list table netdev tbw"))?,
                ))
            };

            // The site-to-site tunnel: its coming up retires.
            let before = ipsec(&status()?);
            m.sh("swanctl --initiate --child s2s 2>/dev/null")?;
            m.wait_for(
                "the site-to-site tunnel's retirement",
                Duration::from_secs(10),
                Duration::from_millis(500),
                || Ok((ipsec(&status()?) > before).then_some(())),
            )?;
            // Flows (a report per line of /tmp): TCP to S1 and S2 in both
            // families from the client, to the client from S2, and UDP
            // to S1 and S2 (answered by the servers' echo).
            let flow = |ns: &str, dst: std::net::SocketAddr, name: &str, secs: u64| -> Result<String> {
                let report = format!("/tmp/{case}-{name}.json");
                m.sh(&format!(
                    "setsid -f sh -c 'sleep {} | ip netns exec {ns} {GUEST_BIN} agent flow --interval-ms 50 \
                     --duration-ms {} {dst} > {report} 2>&1' </dev/null >/dev/null 2>&1",
                    secs + 10,
                    secs * 1000
                ))?;
                Ok(report)
            };
            let port = plan::TCP_PORT;
            let lan = |f: Family| match f {
                Family::V4 => std::net::IpAddr::from(plan::LAN_CLIENT_V4),
                Family::V6 => plan::LAN_CLIENT_V6.into(),
            };
            let mut reports = Vec::new();
            for f in Family::ALL {
                for (n, name) in [(1, "control"), (2, "site")] {
                    let r = flow(
                        &client,
                        std::net::SocketAddr::new(srv(f, n), port),
                        &format!("{name}-{f}"),
                        70,
                    )?;
                    reports.push((format!("{name} {f}"), r, n));
                }
                let r = flow(&inet, std::net::SocketAddr::new(lan(f), port), &format!("peer-{f}"), 70)?;
                reports.push((format!("peer {f}"), r, 0));
            }
            for (sport, n) in [(5900, 1), (5901, 2)] {
                m.sh(&format!(
                    "setsid -f ip netns exec {client} {GUEST_BIN} agent udp-send --src-port {sport} --count 1400 \
                     --interval-ms 50 {}:{} > /dev/null 2>&1 < /dev/null",
                    srv(Family::V4, n),
                    plan::UDP_PORT
                ))?;
            }
            // The connections to S1 are accelerated; those of the tunnel,
            // from either side and of either protocol, never are.
            let site = |f: Family| format!("={} ", srv(f, 2));
            let check = |when: &str, wait: Duration| -> Result<()> {
                m.wait_for(
                    &format!("the connections to S1 accelerated {when}"),
                    wait,
                    Duration::from_millis(500),
                    || {
                        let mut all = true;
                        for f in Family::ALL {
                            let control = entries_with(m, f, &format!("={} ", srv(f, 1)))?;
                            // TCP, and IPv4's UDP.
                            let expected = if f == Family::V4 { 2 } else { 1 };
                            all &= control.iter().filter(|l| l.contains("[OFFLOAD]")).count() >= expected;
                        }
                        Ok(all.then_some(()))
                    },
                )
                .with_context(|| {
                    m.sh("conntrack -L 2>/dev/null | grep 198.18.100; conntrack -L -f ipv6 2>/dev/null | grep ff00")
                        .unwrap_or_default()
                })?;
                let until = Instant::now() + Duration::from_secs(3);
                while Instant::now() < until {
                    for f in Family::ALL {
                        let tunnel = entries_with(m, f, &site(f))?;
                        // The client's and the peer's TCP, IPv4's UDP.
                        let expected = if f == Family::V4 { 3 } else { 2 };
                        ensure!(
                            tunnel.len() >= expected && !tunnel.iter().any(|l| l.contains("[OFFLOAD]")),
                            "{when}, {f}: the tunnel's connections (client's, peer's, UDP) never accelerated: {tunnel:#?}"
                        );
                    }
                    std::thread::sleep(Duration::from_millis(300));
                }
                Ok(())
            };
            check("with the site-to-site tunnel", Duration::from_secs(10))?;
            let wire_s2s = wire_counts()?;
            ensure!(
                wire_s2s[0] >= 40 && wire_s2s[1..3] == [0, 0],
                "provider A's ingress (ESP, cleartext to S2 v4 v6, S3 v4 v6): {wire_s2s:?}"
            );

            // The spoof: provider A sends cleartext datagrams from S1 and S2
            // to the client's UDP flows (S1's to its translated address).
            let control = entries_with(m, Family::V4, "sport=5900 dport=7001")?;
            let to = control
                .first()
                .and_then(|l| reply_destination(l))
                .with_context(|| format!("the UDP flow to S1: {control:?}"))?;
            for (from, dst) in [
                (srv(Family::V4, 1), to),
                (srv(Family::V4, 2), std::net::SocketAddr::new(lan(Family::V4), 5901)),
            ] {
                m.sh(&format!(
                    "ip netns exec {ispa} {GUEST_BIN} agent udp-send --transparent --src {from} --src-port 7001 --count 5 --interval-ms 100 {dst}"
                ))?;
            }
            std::thread::sleep(Duration::from_secs(1));
            let sent = counters(&m.sh(&format!("ip netns exec {ispa} nft list table inet tbs"))?);
            let got = counters(&m.sh(&format!("ip netns exec {client} nft list table inet tbc"))?);
            eprintln!(
                "{}: spoofed datagrams sent {sent:?}, received as S1 and S2 {got:?}",
                m.name()
            );
            ensure!(
                sent == [10] && got == [5, 0],
                "the spoof: sent {sent:?}, received as S1 and S2 {got:?}"
            );

            // A rekey retires; the tunnel's connections stay on the slow path.
            let before = ipsec(&status()?);
            m.sh("swanctl --rekey --child s2s 2>/dev/null")?;
            m.wait_for(
                "the rekey's retirement",
                Duration::from_secs(10),
                Duration::from_millis(500),
                || Ok((ipsec(&status()?) > before).then_some(())),
            )?;
            check("after the rekey", Duration::from_secs(15))?;
            let wire_rekey = wire_counts()?;
            ensure!(
                wire_rekey[0] > wire_s2s[0] && wire_rekey[1..3] == [0, 0],
                "provider A's ingress after the rekey: {wire_rekey:?}"
            );

            // The client: virtual addresses on wana, A's source unchanged
            // and A still balanced; the administrator's translation to them.
            let before = ipsec(&status()?);
            m.sh("swanctl --initiate --child rw 2>/dev/null")?;
            let vips = m.sh("ip -br addr show dev wana")?;
            ensure!(
                vips.contains("10.99.0.1/32") && vips.contains("fd99::1/128"),
                "the virtual addresses on wana: {vips}"
            );
            m.wait_for(
                "the client's retirement",
                Duration::from_secs(10),
                Duration::from_millis(500),
                || Ok((ipsec(&status()?) > before).then_some(())),
            )?;
            std::thread::sleep(Duration::from_secs(5));
            let s = status()?;
            for f in Family::ALL {
                let path = s["paths"]
                    .as_array()
                    .and_then(|p| p.iter().find(|p| p["uplink"] == "a" && p["family"] == f.to_string()))
                    .with_context(|| format!("A's {f} path: {:#}", s["paths"]))?;
                ensure!(
                    path["state"] == "up" && !["10.99.0.1", "fd99::1"].contains(&path["source"].as_str().unwrap_or("")),
                    "A's {f} path with the virtual addresses: {path:#}"
                );
            }
            balancing(m, &["wana", "wanb"], "with the client's virtual addresses")?;
            m.sh(&format!(
                "nft -f - <<'EON'\ntable inet tb_vip {{\n  chain post {{\n    type nat hook postrouting priority srcnat - 1; policy accept;\n    \
                 oifname \"wana\" ip daddr {} snat ip to 10.99.0.1\n    oifname \"wana\" ip6 daddr {} snat ip6 to fd99::1\n  }}\n}}\nEON",
                srv(Family::V4, 3),
                srv(Family::V6, 3)
            ))?;
            let mut vip_reports = Vec::new();
            for f in Family::ALL {
                let r = flow(
                    &client,
                    std::net::SocketAddr::new(srv(f, 3), port),
                    &format!("client-{f}"),
                    12,
                )?;
                vip_reports.push((f, r));
            }
            std::thread::sleep(Duration::from_secs(2));
            let until = Instant::now() + Duration::from_secs(3);
            while Instant::now() < until {
                for f in Family::ALL {
                    let e = entries_with(m, f, &format!("={} ", srv(f, 3)))?;
                    ensure!(
                        !e.is_empty() && !e.iter().any(|l| l.contains("[OFFLOAD]")),
                        "{f}: the client tunnel's connection never accelerated: {e:#?}"
                    );
                }
                std::thread::sleep(Duration::from_millis(300));
            }
            let wire_vip = wire_counts()?;
            ensure!(
                wire_vip[0] > wire_rekey[0] && wire_vip[1..] == [0, 0, 0, 0],
                "provider A's ingress with the client: {wire_vip:?}"
            );

            // Every flow continuous, each seen from the address its tunnel
            // or the masquerade gives.
            let report = |path: &str| -> Result<FlowReport> {
                m.wait_for(
                    &format!("the report {path}"),
                    Duration::from_secs(60),
                    Duration::from_secs(1),
                    || {
                        let out = m.sh(&format!("cat {path} 2>/dev/null || true"))?;
                        Ok(out.lines().last().and_then(|l| serde_json::from_str(l).ok()))
                    },
                )
            };
            for (f, path) in vip_reports {
                let r = report(&path)?;
                let vip: std::net::IpAddr = if f == Family::V4 { "10.99.0.1" } else { "fd99::1" }.parse()?;
                ensure!(
                    r.continuous(Duration::from_secs(2)) && r.observed.map(|o| o.ip()) == Some(vip),
                    "{f} through the client: {r:?}"
                );
            }
            for (name, path, n) in reports {
                let r = report(&path)?;
                eprintln!("{}: {name}: {r:?}", m.name());
                let seen = r.observed.map(|o| o.ip());
                let f = if name.ends_with("ipv4") { Family::V4 } else { Family::V6 };
                let from = match n {
                    1 => seen.is_some_and(|ip| ip != lan(f)),
                    2 => seen == Some(lan(f)),
                    _ => seen == Some(srv(f, 2)),
                };
                ensure!(r.continuous(Duration::from_secs(2)) && from, "{name}: {r:?}");
            }
            // The bracket keeps pkill from matching its own shell.
            m.sh(
                "pkill -f 'agent serve --log /tmp/[v]m_strongswan' || true; swanctl --terminate --ike rw >/dev/null 2>&1 || true; \
                 swanctl --terminate --ike s2s >/dev/null 2>&1 || true; systemctl stop strongswan.service; \
                 for p in $(pgrep charon-systemd); do kill $p; done; nft delete table inet tb_vip",
            )?;
            teardown_clean(m)?;
            Ok(())
        },
    );
}

/// A common ruleset of AS-74's vm case, as a target has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ruleset {
    /// firewalld as shipped and enabled.
    Firewalld,
    /// ufw enabled as an administrator of a router enables it.
    Ufw,
    /// Docker's engine as installed, its containers running.
    Docker,
}

/// The common rulesets of `c`'s target.
fn rulesets(c: &Capabilities) -> Vec<Ruleset> {
    let mut r = Vec::new();
    if c.firewalls.contains_key(&Firewall::Firewalld) {
        r.push(Ruleset::Firewalld);
    }
    if c.firewalls.contains_key(&Firewall::Ufw) {
        r.push(Ruleset::Ufw);
    }
    if c.docker {
        r.push(Ruleset::Docker);
    }
    r
}

/// The administrator's commands that turn `r` on, as a router's
/// administrator does before installing PolyWAN: firewalld running (as
/// shipped where the manifest says active); ufw allowing SSH and the
/// LAN's routed traffic, then enabled; Docker as it runs.
fn ruleset_on(m: &Machine, r: Ruleset) -> Result<String> {
    Ok(match r {
        Ruleset::Firewalld => m.sh(
            "systemctl enable --now firewalld.service >/dev/null 2>&1; firewall-cmd --state; \
             firewall-cmd --version; firewall-cmd --get-active-zones | tr '\\n' ' '",
        )?,
        Ruleset::Ufw => m.sh(
            "ufw allow 22/tcp >/dev/null && ufw route allow in on lan >/dev/null && ufw --force enable && \
             ufw version | head -1; ufw status verbose | head -4 | tr '\\n' ' '",
        )?,
        Ruleset::Docker => m.sh(
            "systemctl start docker.service; systemctl is-active docker.service; docker version --format '{{.Server.Version}}'; \
             docker ps --format '{{.Names}}' | tr '\\n' ' '",
        )?,
    }
    .trim()
    .replace('\n', ", "))
}

/// The status's offload state with each reason's code, and the warnings
/// and errors of the status and of the online check-config (each as
/// JSON), after the scanner's bound passed (1 s from a notification,
/// FR-OFL-8). The info-level findings are logged.
fn offload_verdict(m: &Machine) -> Result<(String, Vec<String>, Vec<String>)> {
    std::thread::sleep(Duration::from_secs(3));
    let s = guest_status(m)?;
    let out = m.sh("polywan check-config --json 2>/dev/null || true")?;
    let cc: serde_json::Value = serde_json::from_str(&out).with_context(|| format!("check-config: {out}"))?;
    let mut warned = Vec::new();
    for (from, list) in [("status", &s["findings"]["entries"]), ("check-config", &cc["findings"])] {
        for f in list.as_array().into_iter().flatten() {
            // The fixture's own IPv6 leak sink (a metric-1 default route
            // of its `tbxleak6` device, on every router), not the ruleset's.
            let sink = f["code"] == "unused_default_route"
                && f["object"]["name"]
                    .as_str()
                    .is_some_and(|n| n.contains("dev tbxleak6 "));
            if sink {
                continue;
            }
            if f["severity"] == "info" {
                eprintln!("{}: {from} info: {f}", m.name());
            } else {
                warned.push(format!("{from}: {f}"));
            }
        }
    }
    let reasons = s["offload"]["reasons"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| r["code"].as_str().unwrap_or("?").to_owned())
        .collect();
    Ok((
        s["offload"]["state"].as_str().unwrap_or("?").to_owned(),
        reasons,
        warned,
    ))
}

/// AS-74 with a common ruleset: offload active with `downlinks` and wana
/// eligible, no suspension and no warning or error at all.
fn offload_clean(m: &Machine, downlinks: &[&str], when: &str) -> Result<()> {
    let mut last = serde_json::Value::Null;
    m.wait_for(
        &format!("offload active with wana, {} eligible {when}", downlinks.join(", ")),
        Duration::from_secs(60),
        Duration::from_secs(1),
        || {
            let s = guest_status(m)?;
            let eligible = |list: &str, iface: &str| {
                s[list].as_array().is_some_and(|l| {
                    l.iter()
                        .any(|x| x["interface"] == iface && x["offload"]["eligible"] == true)
                })
            };
            let done = s["offload"]["state"] == "active"
                && eligible("uplinks", "wana")
                && downlinks.iter().all(|d| eligible("downlinks", d));
            last = serde_json::json!({ "offload": s["offload"]["state"], "reasons": s["offload"]["reasons"]["entries"],
                "uplinks": s["uplinks"], "downlinks": s["downlinks"] });
            Ok(done.then_some(()))
        },
    )
    .with_context(|| format!("{last:#}"))?;
    let (state, reasons, warned) = offload_verdict(m)?;
    ensure!(
        state == "active" && reasons.is_empty() && warned.is_empty(),
        "{when}: offload {state}, reasons {reasons:?}, warnings and errors:\n{}",
        warned.join("\n")
    );
    eprintln!("{}: {when}: offload active, no reason, no warning", m.name());
    Ok(())
}

/// An administrator's rule a ruleset's case adds (`add`, taken away by
/// `del`) to prove that the scanner reads the ruleset's chains: in a chain
/// reachable by established forwarded traffic it gives the reason
/// `expect` (with the offload state it implies) through a finding naming
/// `chain`; after the ruleset's own acceptance of established traffic
/// (`expect` none) it changes nothing, so that the clean verdict is seen
/// to follow that acceptance.
struct Control {
    add: String,
    del: String,
    chain: String,
    expect: Option<(&'static str, &'static str)>,
}

impl Control {
    /// Adds the rule, reads the verdict after the scanner's bound, takes
    /// the rule away and checks the verdict; offload is then clean again.
    fn check(&self, m: &Machine) -> Result<()> {
        m.sh(&self.add)?;
        let (state, reasons, warned) = offload_verdict(m)?;
        m.sh(&self.del)?;
        let chain = &self.chain;
        match self.expect {
            Some((want, code)) => ensure!(
                state == want
                    && reasons.iter().any(|r| r == code)
                    // Both reporting paths, each on its own.
                    && ["status: ", "check-config: "].iter().all(|from| warned
                        .iter()
                        .any(|w| w.starts_with(from) && w.contains(code) && w.contains(chain.as_str()))),
                "a rule reachable in {chain}: offload {state} (expected {want}), reasons {reasons:?} (expected \
                 {code}), warnings:\n{}",
                warned.join("\n")
            ),
            None => ensure!(
                state == "active" && reasons.is_empty() && warned.is_empty(),
                "a rule in {chain} after its acceptance of established traffic: offload {state}, reasons \
                 {reasons:?}, warnings:\n{}",
                warned.join("\n")
            ),
        }
        eprintln!(
            "{}: a rule {} in {chain}: offload {state}, reasons {reasons:?}",
            m.name(),
            if self.expect.is_some() {
                "reachable"
            } else {
                "after the acceptance"
            }
        );
        offload_clean(m, &["lan"], &format!("without the rule in {chain}"))
    }
}

/// `r`'s controls. firewalld owns its table (`flags owner`): its rules
/// come from firewalld itself, a zone's rich rule writing a mark bit in
/// the zone's prerouting chain (reached by every packet: a mark write, a
/// warning without suspension) and a policy's rate-limited acceptance
/// (forward, after firewalld's acceptance of established traffic). ufw
/// and Docker take iptables rules in their chains: a length rule dropping
/// large packets (a suspension), at the head of ufw's forward chain and
/// Docker's DOCKER-USER, and in ufw's after its acceptance.
fn controls(m: &Machine, r: Ruleset) -> Result<Vec<Control>> {
    Ok(match r {
        Ruleset::Firewalld => {
            let zone = m.sh("firewall-cmd --get-default-zone")?.trim().to_owned();
            let client = plan::LAN_CLIENT_V4;
            let mark =
                format!("--zone={zone} --rich-rule='rule family=ipv4 source address={client} mark set=0x100/0x100'");
            let policy = "firewall-cmd --permanent --policy tb-control";
            vec![
                Control {
                    add: format!("firewall-cmd {}", mark.replacen("--rich-rule", "--add-rich-rule", 1)),
                    del: format!("firewall-cmd {}", mark.replacen("--rich-rule", "--remove-rich-rule", 1)),
                    chain: format!("inet firewalld mangle_PRE_{zone}_allow"),
                    expect: Some(("active", "offload_mark_write")),
                },
                Control {
                    add: format!(
                        "firewall-cmd --permanent --new-policy tb-control >/dev/null && {policy} --add-ingress-zone {zone} \
                         >/dev/null && {policy} --add-egress-zone ANY >/dev/null && {policy} --add-rich-rule='rule \
                         family=ipv4 source address={client} accept limit value=100/s' >/dev/null && firewall-cmd --reload"
                    ),
                    del: "firewall-cmd --permanent --delete-policy tb-control >/dev/null && firewall-cmd --reload"
                        .into(),
                    chain: "inet firewalld filter_FWD_policy_tb-control_allow".into(),
                    expect: None,
                },
            ]
        }
        Ruleset::Ufw => {
            let chain = "ufw-before-forward";
            let listing = m.sh(&format!("iptables -S {chain}"))?;
            ensure!(
                listing
                    .lines()
                    .nth(1)
                    .is_some_and(|l| l.contains("RELATED,ESTABLISHED -j ACCEPT")),
                "{chain}'s first rule accepts established traffic: {listing}"
            );
            let rule = "-m length --length 1401:65535 -j DROP";
            [(1, Some(("suspended", "offload_established_rule"))), (2, None)]
                .into_iter()
                .map(|(at, expect)| Control {
                    add: format!("iptables -I {chain} {at} {rule}"),
                    del: format!("iptables -D {chain} {rule}"),
                    chain: format!("ip filter {chain}"),
                    expect,
                })
                .collect()
        }
        Ruleset::Docker => {
            let rule = "-m length --length 1401:65535 -j DROP";
            vec![Control {
                add: format!("iptables -I DOCKER-USER 1 {rule}"),
                del: format!("iptables -D DOCKER-USER {rule}"),
                chain: "ip filter DOCKER-USER".into(),
                expect: Some(("suspended", "offload_established_rule")),
            }]
        }
    })
}

/// A long-lived flow from a container on Docker's default bridge to server
/// 1 (the testbed's static agent, mounted into Docker's Alpine image),
/// accelerated exactly when `accelerated`, continuous, its entry translated
/// to wana's or wanb's address.
fn container_flow(m: &Machine, name: &str, accelerated: bool) -> Result<()> {
    let dst = std::net::SocketAddr::new(plan::server(Family::V4, 1), plan::TCP_PORT);
    m.sh(&format!(
        "docker rm -f {name} >/dev/null 2>&1; docker run -d -q --name {name} -v {GUEST_BIN}:/tb:ro alpine:3.22 \
         sh -c 'sleep 30 | /tb agent flow --interval-ms 50 --duration-ms 15000 {dst}' >/dev/null"
    ))?;
    let ip = m
        .sh(&format!(
            "docker inspect -f '{{{{range .NetworkSettings.Networks}}}}{{{{.IPAddress}}}}{{{{end}}}}' {name}"
        ))?
        .trim()
        .to_owned();
    let watched = watch_flow(
        m,
        &format!("{name} ({ip})"),
        accelerated,
        || {
            m.sh(&format!(
                "conntrack -L -p tcp -s {ip} --dport {} 2>/dev/null || true",
                plan::TCP_PORT
            ))
        },
        || m.sh(&format!("docker logs {name} 2>&1")),
    );
    m.sh(&format!("docker rm -f {name} >/dev/null"))?;
    let (seen, r) = watched?;
    // Its own entry translated to a line's address (provider B's CGNAT
    // translates again: the server's view does not tell).
    let mut lines = Vec::new();
    for d in ["wana", "wanb"] {
        lines.extend(global_address(m, d, Family::V4)?.map(|(a, _)| a));
    }
    let port = r
        .local
        .map(|l| l.port())
        .context("the container flow's local address")?;
    let own = seen.lines().find(|l| l.contains(&format!("sport={port} ")));
    ensure!(
        own.and_then(reply_destination).is_some_and(|d| lines.contains(&d.ip()))
            && r.continuous(Duration::from_secs(2)),
        "{name}: the flow's entry translated to a line's address ({lines:?}) and the flow continuous: {own:?} {r:?}"
    );
    Ok(())
}

/// A long-lived flow from the internet node to a container's port that
/// Docker publishes (7700 on the host, Docker's DNAT to the container's
/// agent server), through A: accelerated exactly when `accelerated`,
/// continuous.
fn published_flow(m: &Machine, case: &str, accelerated: bool) -> Result<()> {
    let w4 = global_address(m, "wana", Family::V4)?.context("wana's IPv4 address")?.0;
    let inet = format!("{}inet", testbed::topology::prefix(fixture::RUN_ID));
    let report = format!("/tmp/{case}-published.json");
    m.sh(&format!(
        "rm -f {report}; setsid -f sh -c 'sleep 30 | ip netns exec {inet} {GUEST_BIN} agent flow --interval-ms 50 \
         --duration-ms 15000 {w4}:7700 > {report} 2>&1' </dev/null >/dev/null 2>&1"
    ))?;
    let (_, r) = watch_flow(
        m,
        "the published port's",
        accelerated,
        || m.sh("conntrack -L -p tcp --dport 7700 2>/dev/null || true"),
        || m.sh(&format!("cat {report} 2>&1 || true")),
    )?;
    ensure!(
        r.continuous(Duration::from_secs(2)),
        "the published port's flow continuous: {r:?}"
    );
    Ok(())
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_ipsec_without_xfrm_user_warns_with_pfkey() {
    // AS-72's kernel without the IPsec netlink interface whose PF_KEY
    // interface is loaded (FR-OFL-5), on the routers
    // whose `xfrm_user` is a module: made impossible to load (an `install`
    // line of modprobe, so that the socket's creation answers
    // `EPROTONOSUPPORT` as on a kernel without it) and `af_key` loaded
    // before PolyWAN starts. Offload stays active with the warning
    // `offload_ipsec_unfollowed` in the status and in the online
    // check-config; unloading `af_key` ends it at the next full
    // reconciliation (60 s) in both.
    let case = "vm_ipsec_without_xfrm_user_warns_with_pfkey";
    let code = ::polywan::doc::Code::OffloadIpsecUnfollowed.as_str();
    let warned = |m: &Machine| -> Result<(String, bool, bool)> {
        let s = guest_status(m)?;
        let out = m.sh("polywan check-config --json 2>/dev/null || true")?;
        let cc: serde_json::Value = serde_json::from_str(&out).with_context(|| format!("check-config: {out}"))?;
        let has = |list: &serde_json::Value| {
            list.as_array()
                .is_some_and(|l| l.iter().any(|f| f["code"] == code && f["severity"] == "warning"))
        };
        Ok((
            s["offload"]["state"].as_str().unwrap_or("?").to_owned(),
            has(&s["findings"]["entries"]),
            has(&cc["findings"]),
        ))
    };
    each_where(
        case,
        |c| c.mode == Mode::Router,
        |m, c| {
            // Offload is inactive by design on a kernel that refuses to
            // delete accelerated entries (`offload_inactive`, PLAT-6), so
            // its warning cannot show there.
            let k = ::polywan::offload::kernel::Release::from_sources(None, &m.sh("uname -v")?, &m.sh("uname -r")?)
                .context("the guest's kernel release")?;
            if refuses_accelerated_deletion(&k) {
                eprintln!("{}: {k} keeps offload inactive (PLAT-6): skipped", m.name());
                return Ok(());
            }
            let module = m.sh("modinfo -F filename xfrm_user 2>/dev/null || true")?;
            if !module.trim().ends_with(".ko") && !module.contains(".ko.") {
                eprintln!("{}: xfrm_user is {:?}, not a module: skipped", m.name(), module.trim());
                return Ok(());
            }
            let probe = m.sh(
                "echo 'install xfrm_user /bin/false' > /etc/modprobe.d/tb-no-xfrm-user.conf; \
                 modprobe -r xfrm_user 2>/dev/null; modprobe af_key; \
                 lsmod | awk '{print $1}' | grep -qx xfrm_user && echo xfrm_user-loaded; \
                 test -e /proc/net/pfkey && echo pfkey-present; ip xfrm policy 2>&1 | head -1",
            )?;
            eprintln!("{}: {}", m.name(), probe.trim().replace('\n', ", "));
            // Another component can hold xfrm_user (seen on the target with
            // Docker, libvirt and Incus): the kernel case cannot be made
            // there, so the target is skipped with the holders named.
            if probe.contains("xfrm_user-loaded") {
                let holders = m.sh(
                    "lsmod | grep '^xfrm_user ' || true; ls /sys/module/xfrm_user/holders 2>/dev/null | tr '\\n' ' '; ss -A netlink -p 2>/dev/null | grep -w xfrm | tr -s ' ' | tr '\\n' ' '",
                )?;
                eprintln!(
                    "{}: xfrm_user is in use ({}): skipped",
                    m.name(),
                    holders.trim().replace('\n', "; ")
                );
                m.sh("rm -f /etc/modprobe.d/tb-no-xfrm-user.conf")?;
                return Ok(());
            }
            ensure!(
                probe.contains("pfkey-present"),
                "xfrm_user unloadable and af_key loaded: {probe}"
            );
            install_polywan(m, c)?;
            let state = |m: &Machine, want: bool, when: &str| -> Result<()> {
                let mut last = (String::new(), false, false);
                m.wait_for(
                    &format!(
                        "offload active, {code} {} {when}",
                        if want { "in both" } else { "in neither" }
                    ),
                    Duration::from_secs(if want { 60 } else { 100 }),
                    Duration::from_secs(2),
                    || {
                        last = warned(m)?;
                        Ok((last.0 == "active" && last.1 == want && last.2 == want).then_some(()))
                    },
                )
                .with_context(|| {
                    format!(
                        "offload {}, in the status {}, in check-config {}",
                        last.0, last.1, last.2
                    )
                })
            };
            state(m, true, "with af_key loaded")?;
            m.sh("modprobe -r af_key; test ! -e /proc/net/pfkey")?;
            state(m, false, "after af_key's unloading")?;
            m.sh("rm -f /etc/modprobe.d/tb-no-xfrm-user.conf")?;
            teardown_clean(m)?;
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_common_rulesets_leave_offload_active() {
    // AS-74's common rulesets (vm; FR-OFL-7, FR-OFL-8) on the routers that
    // have them: firewalld as AlmaLinux ships and enables it, ufw enabled
    // on the Ubuntu servers as an administrator of a router enables it
    // (SSH allowed, the LAN's routed traffic allowed), Docker's engine as
    // the home-lab machine runs it (its iptables-nft rules, read with
    // their xt options). Each calls for no suspension and no warning:
    // offload active, nothing in the status or the online check-config,
    // the LAN's flows accelerated in both families. The controls
    // ([`controls`]): an administrator's rule in the ruleset's chains that
    // established forwarded traffic reaches gives its reason, naming the
    // chain (a length rule suspends offload, firewalld's mark write warns),
    // and offload is clean again without it; a rule after the ruleset's
    // acceptance of established traffic changes nothing. With Docker, a container's flow is not accelerated while
    // only the LAN is declared and is once docker0 is, as is a flow to a
    // port Docker publishes; the verdict is the same either way.
    // fedora44-workstation's firewalld is not here: a host's offload is
    // inactive by design, and its scanner's warnings with it.
    let case = "vm_common_rulesets_leave_offload_active";
    each_where(
        case,
        |c| c.mode == Mode::Router && !rulesets(c).is_empty(),
        |m, c| {
            let rs = rulesets(c);
            for r in &rs {
                eprintln!("{}: {r:?}: {}", m.name(), ruleset_on(m, *r)?);
            }
            install_polywan(m, c)?;
            offload_clean(m, &["lan"], "after the installation")?;
            for family in Family::ALL {
                let (_, f) = long_flow(m, case, family, true)?;
                ensure!(
                    f.continuous(Duration::from_secs(2)),
                    "{family}: the LAN's flow continuous: {f:?}"
                );
            }
            for r in &rs {
                for control in controls(m, *r)? {
                    control.check(m)?;
                }
            }
            if rs.contains(&Ruleset::Docker) {
                m.sh(&format!(
                    "docker rm -f tb-serve >/dev/null 2>&1; docker run -d -q --name tb-serve -p 7700:7000 \
                     -v {GUEST_BIN}:/tb:ro alpine:3.22 /tb agent serve >/dev/null"
                ))?;
                // Not accelerated because docker0 is not declared, not
                // because the published port's rules suspend.
                offload_clean(m, &["lan"], "with a port published")?;
                container_flow(m, "tb-flow", false)?;
                published_flow(m, case, false)?;
                offload_clean(m, &["lan"], "after the undeclared bridge's flows")?;
                let config = polywan_config(&[Uplink::A, Uplink::B], false).replace(
                    "[[downlink]]\ninterface = \"lan\"\n",
                    "[[downlink]]\ninterface = \"lan\"\n\n[[downlink]]\ninterface = \"docker0\"\n",
                );
                ensure!(config.contains("docker0"), "docker0 declared: {config}");
                m.op::<_, ()>("installed.configure", &Configure { config, enable: false })?;
                m.sh("polywan reload")?;
                offload_clean(m, &["lan", "docker0"], "with docker0 declared")?;
                container_flow(m, "tb-flow", true)?;
                published_flow(m, case, true)?;
                m.sh("docker rm -f tb-serve >/dev/null")?;
            }
            teardown_clean(m)?;
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_power_loss_and_reboot() {
    // With the fixture and the installed PolyWAN
    // enabled, data written and synced (its directory too) before a power
    // cut survives it; each power cut, reboot and reset gives a new boot
    // identifier; the journal shows the cut and the reset boots ended
    // without a shutdown, the rebooted one with it; after each, the
    // fixture rebuilt its run at boot, PolyWAN started at boot and routes
    // over the NIC pairs again. The case's teardown then leaves nothing
    // running.
    each("vm_power_loss_and_reboot", |m, c| {
        install_polywan(m, c)?;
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
        teardown_clean(m)?;
        Ok(())
    });
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_as86_a_power_loss_is_reported_unclean() {
    // AS-86 (vm part): after a clean restart `daemon_started` says
    // `clean`; after a power cut, PolyWAN started at boot reports its
    // previous run as `unclean` (no clean stop recorded, no result from the
    // service manager), and the journal of the cut boot shows no clean
    // stop.
    each("vm_as86_a_power_loss_is_reported_unclean", |m, c| {
        install_polywan(m, c)?;
        m.sh("systemctl restart polywan")?;
        let started = started_reason(m)?;
        ensure!(started["reason"] == "clean", "after a clean restart: {started}");
        let cut = m.boot_id().map(str::to_owned).context("no boot")?;
        m.hard_stop()?;
        m.start()?;
        ensure!(
            m.boot_id().map(str::to_owned).as_deref() != Some(cut.as_str()),
            "same boot after the power cut"
        );
        ensure!(!ended_cleanly(m, &cut)?, "the cut boot was shut down");
        after_boot(m, "after the power cut")?;
        let started = started_reason(m)?;
        ensure!(started["reason"] == "unclean", "after the power cut: {started}");
        eprintln!("{}: after the power cut: {started}", m.name());
        teardown_clean(m)?;
        Ok(())
    });
}

/// The `daemon_started` event of the daemon's current run, once it is
/// there.
fn started_reason(m: &Machine) -> Result<serde_json::Value> {
    m.wait_for(
        "daemon_started",
        Duration::from_secs(90),
        Duration::from_secs(2),
        || {
            Ok(guest_events(m, "daemon_started", 0)
                .ok()
                .and_then(|(e, _)| e.into_iter().next()))
        },
    )
}

const MAIL_DIR: &str = "/var/lib/polywan/test-mail";
const MAIL_FAIL: &str = "/etc/polywan-test-sendmail-fail";
const MAIL_STUB: &str = "/usr/local/sbin/polywan-test-sendmail";

/// A recording sendmail in the guest: one `.args` and one `.eml` file per
/// accepted call in a directory the service may write (and a reboot keeps),
/// exit status 75 for every call while [`MAIL_FAIL`] exists.
fn install_mail_stub(m: &Machine) -> Result<()> {
    m.sh(&format!(
        "install -d -m 0755 -o root -g root {MAIL_DIR} && cat > {MAIL_STUB} <<'EOS'\n\
#!/bin/sh\n\
d={MAIL_DIR}\n\
f=$d/$(date +%s%N)-$$\n\
if [ -e {MAIL_FAIL} ]; then\n\
  echo \"$@\" >> $d/failed.log\n\
  cat > /dev/null\n\
  exit 75\n\
fi\n\
echo \"$@\" > $f.args\n\
cat > $f.tmp\n\
mv $f.tmp $f.eml\n\
exit 0\n\
EOS\n\
chown root:root {MAIL_STUB} && chmod 0755 {MAIL_STUB}"
    ))?;
    Ok(())
}

/// The case's PolyWAN configuration with email through the stub, changes
/// collected for 5 s.
fn mail_config(host: bool) -> String {
    format!(
        "{}\n[notify]\ncoalesce = \"5s\"\n\n[notify.email]\nfrom = \"polywan@example.com\"\nto = [\"admin@example.com\"]\n\
         sendmail = \"{MAIL_STUB}\"\n",
        polywan_config(&[Uplink::A, Uplink::B], host)
    )
}

/// PolyWAN with email through the stub, accepting and quiet (nothing
/// pending, the stub's directory empty).
fn configure_mail(m: &Machine, spec: &Spec) -> Result<()> {
    install_mail_stub(m)?;
    m.op::<_, ()>(
        "installed.configure",
        &Configure {
            config: mail_config(spec.host),
            enable: true,
        },
    )?;
    routes(m, "with email configured")?;
    m.sleep(Duration::from_secs(20));
    m.sh(&format!("rm -f {MAIL_FAIL} {MAIL_DIR}/*"))?;
    Ok(())
}

/// An accepted message: its Subject and its decoded body.
struct Mail {
    subject: String,
    body: String,
}

/// The messages the stub accepted, oldest first.
fn accepted_mail(m: &Machine) -> Result<Vec<Mail>> {
    let files = m.sh(&format!("ls {MAIL_DIR}/*.eml 2>/dev/null | sort || true"))?;
    let mut mails = Vec::new();
    for f in files.lines().filter(|l| !l.trim().is_empty()) {
        let subject = m.sh(&format!("sed -n 's/^Subject: //p;/^\\r\\?$/q' {f}"))?;
        let body = m.sh(&format!(
            "if grep -qi '^Content-Transfer-Encoding: base64' {f}; then \
             awk 'b{{print}} /^\\r?$/{{b=1}}' {f} | base64 -d; else awk 'b{{print}} /^\\r?$/{{b=1}}' {f}; fi"
        ))?;
        mails.push(Mail {
            subject: subject.trim().to_owned(),
            body,
        });
    }
    Ok(mails)
}

/// The status's email block, if the status answers.
fn email_status(m: &Machine) -> Option<serde_json::Value> {
    guest_status(m).ok().map(|s| s["notifications"]["email"].clone())
}

/// Waits until the status shows delayed email and since when it fails;
/// that time. The finding `email_failing` must be there.
fn wait_delayed(m: &Machine, when: &str) -> Result<String> {
    m.wait_for(
        &format!("delayed email {when}"),
        Duration::from_secs(120),
        Duration::from_secs(2),
        || {
            let Ok(s) = guest_status(m) else { return Ok(None) };
            let e = &s["notifications"]["email"];
            let since = e["failing_since"].as_str().map(str::to_owned);
            Ok(match since {
                Some(since)
                    if e["delayed"].as_u64().unwrap_or(0) >= 1
                        && e["last_attempt_failed"] == true
                        && !findings_of(&s, "email_failing").is_empty() =>
                {
                    Some(since)
                }
                _ => None,
            })
        },
    )
}

/// Drains uplink a and undrains it; each waited for in the events (the
/// `n`th of this run of the daemon).
fn drain_cycle(m: &Machine, n: usize) -> Result<()> {
    for (cmd, kind) in [("drain", "uplink_drained"), ("undrain", "uplink_undrained")] {
        m.sh(&format!("polywan {cmd} a"))?;
        m.wait_for(kind, Duration::from_secs(30), Duration::from_secs(1), || {
            Ok((guest_events(m, kind, 0)?.0.len() >= n).then_some(()))
        })?;
    }
    Ok(())
}

/// The outcome of each hook in an online `notify-test`, by program.
fn hook_outcomes(m: &Machine) -> Result<Vec<(String, String, String)>> {
    let out = m.ssh("polywan notify-test --json")?;
    let answer: serde_json::Value = serde_json::from_slice(&out.stdout).with_context(|| {
        format!(
            "notify-test: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })?;
    Ok(answer["channels"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["channel"] == "hook")
        .map(|c| {
            (
                c["program"].as_str().unwrap_or("?").to_owned(),
                c["outcome"].as_str().unwrap_or("?").to_owned(),
                c["stderr"].as_str().unwrap_or("").trim().to_owned(),
            )
        })
        .collect())
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_hook_sandbox_exceptions() {
    // The exceptions docs/troubleshooting.md gives for hooks stopped by the
    // packaged unit's sandbox ("A hook or the mail program fails only under
    // the service"), each failing without its drop-in and working with it,
    // under the installed package's unit: a hook writing a directory
    // provisioned for the hook user (ReadWritePaths=); a hook mapping
    // memory both writable and executable as a just-in-time compiler does
    // (MemoryDenyWriteExecute=no; Python's mmap stands in for a JIT
    // runtime, which the targets do not install); a hook handing work to
    // another service through a path unit watching that directory.
    // Without the drop-in, a failed online notify-test points to the
    // documentation.
    const DIR: &str = "/var/lib/tb-hook";
    const RAN: &str = "/run/tb-handoff-ran";
    each_where(
        "vm_hook_sandbox_exceptions",
        |c| c.mode == Mode::Router,
        |m, c| {
            let spec = install_polywan(m, c)?;
            let python = m.sh("command -v python3 || true")?.trim().to_owned();
            m.sh(&format!(
                "set -e; install -d -o nobody -g \"$(id -gn nobody)\" -m 0755 {DIR}; \
                 printf '#!/bin/sh\\necho ok > {DIR}/written\\n' > /usr/local/bin/tb-write; \
                 printf '#!/bin/sh\\ndate > {DIR}/request\\n' > /usr/local/bin/tb-handoff; \
                 chmod 0755 /usr/local/bin/tb-write /usr/local/bin/tb-handoff; \
                 printf '[Path]\\nPathChanged={DIR}/request\\n[Install]\\nWantedBy=multi-user.target\\n' \
                   > /etc/systemd/system/tb-handoff.path; \
                 printf '[Service]\\nType=oneshot\\nExecStart=/bin/sh -c \"date > {RAN}\"\\n' \
                   > /etc/systemd/system/tb-handoff.service; \
                 systemctl daemon-reload; systemctl start tb-handoff.path"
            ))?;
            let mut hooks = vec!["/usr/local/bin/tb-write", "/usr/local/bin/tb-handoff"];
            if python.is_empty() {
                eprintln!("{}: no python3: the just-in-time case skipped", m.name());
            } else {
                m.sh(&format!(
                    "printf '#!{python}\\nimport mmap\\nmmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)\\n' \
                       > /usr/local/bin/tb-jit && chmod 0755 /usr/local/bin/tb-jit"
                ))?;
                hooks.push("/usr/local/bin/tb-jit");
            }
            let mut config = polywan_config(&[Uplink::A, Uplink::B], spec.host);
            for h in &hooks {
                config += &format!("\n[[notify.hook]]\ncommand = [\"{h}\"]\n");
            }
            write_guest_config(m, &config)?;
            let answer = guest_reload(m)?;
            ensure!(answer["result"] == "applied", "the reload: {answer}");

            // Without the drop-in: every hook fails, and the human output
            // points to the documentation.
            let before = hook_outcomes(m)?;
            eprintln!("{}: without the drop-in: {before:?}", m.name());
            ensure!(
                before.len() == hooks.len() && before.iter().all(|(_, o, _)| o == "failed"),
                "without the drop-in: {before:?}"
            );
            let human = m.ssh("polywan notify-test")?;
            let text = String::from_utf8_lossy(&human.stdout);
            ensure!(
                !human.status.success() && text.contains("#a-hook-or-the-mail-program-fails-only-under-the-service"),
                "the pointer: {text}"
            );
            ensure!(
                m.sh(&format!("test -e {RAN} && echo ran || true"))?.trim().is_empty(),
                "handed off without the drop-in"
            );

            // The documented drop-in.
            m.sh(&format!(
                "set -e; mkdir -p /etc/systemd/system/polywan.service.d; \
                 printf '[Service]\\nReadWritePaths={DIR}\\nMemoryDenyWriteExecute=no\\n' \
                   > /etc/systemd/system/polywan.service.d/hooks.conf; \
                 systemctl daemon-reload; systemctl restart polywan"
            ))?;
            routes(m, "after the drop-in")?;
            let after = hook_outcomes(m)?;
            eprintln!("{}: with the drop-in: {after:?}", m.name());
            ensure!(
                after.len() == hooks.len() && after.iter().all(|(_, o, _)| o == "succeeded"),
                "with the drop-in: {after:?}"
            );
            ensure!(m.sh(&format!("cat {DIR}/written"))?.trim() == "ok", "the written file");
            m.wait_for(
                "the path unit's service run",
                Duration::from_secs(10),
                Duration::from_secs(1),
                || {
                    Ok(m.sh(&format!("test -e {RAN} && echo ran || true"))?
                        .contains("ran")
                        .then_some(()))
                },
            )?;

            m.sh(&format!(
                "rm -f /etc/systemd/system/polywan.service.d/hooks.conf; systemctl stop tb-handoff.path; \
                 rm -f /etc/systemd/system/tb-handoff.path /etc/systemd/system/tb-handoff.service {RAN}; \
                 systemctl daemon-reload; systemctl restart polywan"
            ))?;
            teardown_clean(m)?;
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_package_lifecycle() {
    // AS-96 for the .rpm and the AUR package (the .deb's runs on the CI
    // runner and the gate's hosts): tests/package/lifecycle.sh on the
    // targets of those formats, with the package built from this revision,
    // the same build packaged with a lower version as the earlier release
    // (run-vm.sh), the daemon with the test hooks (a cleanup failing
    // midway) and the upgrade cases under traffic (the pkg test executable
    // with the testbed binary, --suite). The script builds its own
    // namespaces and never touches the machine's networking; its check
    // list goes to the case's log.
    const DIR: &str = "/var/tmp/polywan-lifecycle";
    each_where(
        "vm_package_lifecycle",
        |c| matches!(c.package, PackageFormat::Rpm | PackageFormat::Aur),
        |m, c| {
            let p = packages().context("POLYWAN_VM_PACKAGES: the packages built by run-vm.sh")?;
            m.sh(&format!("rm -rf {DIR} && mkdir -p {DIR}/tests/package {DIR}/earlier"))?;
            for f in ["lifecycle.sh", "pm.sh"] {
                m.push(&p.join("lifecycle").join(f), &format!("{DIR}/tests/package/{f}"))?;
            }
            m.push(&p.join("polywan-hooks"), &format!("{DIR}/polywan-hooks"))?;
            m.sh(&format!("mkdir -p {DIR}/suite"))?;
            for f in ["pkg", "polywan-testbed"] {
                m.push(&p.join("suite").join(f), &format!("{DIR}/suite/{f}"))?;
            }
            let (package, earlier) = match c.package {
                PackageFormat::Rpm => {
                    m.push(
                        &package_file(&p, "polywan-", ".x86_64.rpm")?,
                        &format!("{DIR}/polywan.rpm"),
                    )?;
                    m.push(
                        &package_file(&p.join("earlier"), "polywan-", ".x86_64.rpm")?,
                        &format!("{DIR}/earlier/polywan.rpm"),
                    )?;
                    (format!("{DIR}/polywan.rpm"), format!("{DIR}/earlier/polywan.rpm"))
                }
                _ => {
                    for (local, remote) in [
                        (p.join("aur"), format!("{DIR}/aur")),
                        (p.join("earlier/aur"), format!("{DIR}/earlier/aur")),
                    ] {
                        m.sh(&format!("mkdir -p {remote}"))?;
                        for e in std::fs::read_dir(&local).with_context(|| format!("reading {}", local.display()))? {
                            let e = e?;
                            m.push(&e.path(), &format!("{remote}/{}", e.file_name().to_string_lossy()))?;
                        }
                    }
                    (format!("{DIR}/aur"), format!("{DIR}/earlier/aur"))
                }
            };
            m.sh(&format!(
                "chmod 0755 {DIR}/polywan-hooks {DIR}/suite/pkg {DIR}/suite/polywan-testbed"
            ))?;
            let out = m.ssh_bounded(
                &format!(
                    "bash {DIR}/tests/package/lifecycle.sh --hooks {DIR}/polywan-hooks --suite {DIR}/suite {package} {earlier} 2>&1"
                ),
                Duration::from_secs(90 * 60),
            )?;
            let log = String::from_utf8_lossy(&out.stdout);
            eprintln!("{}: lifecycle.sh\n{log}", m.name());
            ensure!(
                out.status.success(),
                "lifecycle.sh failed ({}): {}",
                out.status,
                failed_checks(&log)
            );
            m.sh(&format!("rm -rf {DIR}"))?;
            // The script's own reset leaves nothing (no guest operation
            // ran, so the case has no record for case.teardown).
            let left = m.sh("systemctl is-active polywan.service || true; \
                 ls -d /etc/polywan /var/lib/polywan /usr/bin/polywan 2>/dev/null || true; \
                 ip netns list")?;
            ensure!(left.trim() == "inactive", "left behind: {left}");
            Ok(())
        },
    );
}

/// The failed checks of lifecycle.sh's output, with the line of their
/// section.
fn failed_checks(log: &str) -> String {
    let mut section = "";
    let mut failed = Vec::new();
    for line in log.lines() {
        if line.starts_with("== ") {
            section = line;
        } else if line.trim_start().starts_with("FAIL") {
            failed.push(format!("{section}: {}", line.trim()));
        }
    }
    failed.join("\n")
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_as85_delayed_email_survives_a_restart_and_a_reboot() {
    // AS-85 (vm part, email): with the mail program failing, the delayed
    // messages and the time sending began to fail survive `systemctl
    // restart` (whose `daemon_started` says `clean`) and a reboot (PolyWAN
    // started by itself); when the mail program accepts, the next retry
    // sends exactly one `PolyWAN delayed notifications` message (or, when
    // PolyWAN started after the reboot with no path up, an outage at
    // startup by FR-MAIL-5, that outage's summary, which carries the
    // delayed changes) holding the changes since the first drain, oldest
    // first (both drain/undrain pairs, the restart's and the reboot's
    // daemon_stopping and daemon_started), and none of them separately;
    // after an outage's summary only, an ordinary notification of later
    // changes may follow (a line back after the batch that carries
    // `outage_ended` closed, FR-MAIL-5); then nothing is delayed and
    // `email_failing` is gone.
    each_where(
        "vm_as85_delayed_email_survives_a_restart_and_a_reboot",
        |c| c.mode == Mode::Router,
        |m, c| {
            let spec = install_polywan(m, c)?;
            configure_mail(m, &spec)?;
            m.sh(&format!("touch {MAIL_FAIL}"))?;
            drain_cycle(m, 1)?;
            let since = wait_delayed(m, "after the first drain")?;
            eprintln!("{}: failing since {since}", m.name());

            m.sh("systemctl restart polywan")?;
            let started = started_reason(m)?;
            ensure!(started["reason"] == "clean", "after the restart: {started}");
            let again = wait_delayed(m, "after the restart")?;
            ensure!(again == since, "failing since {since}, after the restart {again}");
            drain_cycle(m, 1)?;

            m.reboot()?;
            after_boot(m, "after the reboot")?;
            let again = wait_delayed(m, "after the reboot")?;
            ensure!(again == since, "failing since {since}, after the reboot {again}");
            let first_attempt = m.sh(&format!("wc -l < {MAIL_DIR}/failed.log"))?;
            eprintln!("{}: failed attempts so far: {}", m.name(), first_attempt.trim());
            ensure!(
                accepted_mail(m)?.is_empty(),
                "a message was accepted while the stub failed"
            );

            m.sh(&format!("rm -f {MAIL_FAIL}"))?;
            m.wait_for(
                "the delayed message accepted",
                Duration::from_secs(20 * 60),
                Duration::from_secs(5),
                || Ok((!accepted_mail(m)?.is_empty()).then_some(())),
            )?;
            // What follows within 30 s is judged with it.
            m.sleep(Duration::from_secs(30));
            let mails = accepted_mail(m)?;
            let (mail, later) = mails.split_first().context("no accepted message")?;
            // An outage during the reboot (no path up when PolyWAN starts)
            // turns the delayed message into the outage's summary, which
            // carries the delayed changes (docs/email.md, "Outages").
            ensure!(
                mail.subject.starts_with("PolyWAN delayed notifications")
                    || (mail.subject.starts_with("PolyWAN outage summary")
                        && mail.body.contains("Connectivity was lost at")),
                "subject {:?}:\n{}",
                mail.subject,
                mail.body
            );
            let changes = change_types(&mail.body);
            ensure!(
                changes.windows(2).all(|w| w[0].0 <= w[1].0),
                "the changes are not oldest first:\n{}",
                mail.body
            );
            let wanted = [
                "uplink_drained",
                "uplink_undrained",
                "daemon_stopping",
                "daemon_started",
                "uplink_drained",
                "uplink_undrained",
                "daemon_stopping",
                "daemon_started",
            ];
            let seen: Vec<&str> = changes.iter().map(|(_, t)| *t).filter(|t| wanted.contains(t)).collect();
            ensure!(seen == wanted, "changes {seen:?}, wanted {wanted:?}:\n{}", mail.body);
            // Only after a summary, and only later changes: none of the
            // delayed ones, of the outage's or of the summary's (a change
            // line starts with its time, so an equal line is the same event).
            ensure!(
                later.is_empty() || mail.subject.starts_with("PolyWAN outage summary"),
                "accepted: {:?}",
                mails.iter().map(|x| x.subject.as_str()).collect::<Vec<_>>()
            );
            for x in later {
                ensure!(
                    x.subject.starts_with("PolyWAN notification")
                        && !change_types(&x.body)
                            .iter()
                            .any(|(_, t)| wanted.contains(t) || t.starts_with("outage_"))
                        && !x
                            .body
                            .lines()
                            .any(|l| l.starts_with(|c: char| c.is_ascii_digit()) && mail.body.lines().any(|s| s == l)),
                    "after the summary, {:?}:\n{}\nthe summary:\n{}",
                    x.subject,
                    x.body,
                    mail.body
                );
                eprintln!("{}: later changes, after the summary:\n{}", m.name(), x.body);
            }
            eprintln!("{}: the delayed message:\n{}", m.name(), mail.body);
            m.wait_for(
                "nothing delayed and no email_failing",
                Duration::from_secs(30),
                Duration::from_secs(2),
                || {
                    let Ok(s) = guest_status(m) else { return Ok(None) };
                    let e = &s["notifications"]["email"];
                    Ok((e["delayed"] == 0
                        && e["failing_since"].is_null()
                        && findings_of(&s, ::polywan::doc::Code::EmailFailing.as_str()).is_empty())
                    .then_some(()))
                },
            )
            .with_context(|| format!("email status: {:?}", email_status(m)))?;
            teardown_clean(m)?;
            Ok(())
        },
    );
}

/// The provider namespace of line `u` (`a` or `b`).
fn provider_ns(u: &str) -> String {
    format!("{}isp{u}", testbed::topology::prefix(fixture::RUN_ID))
}

/// Takes both lines' provider side down or up (the lines' links stay).
fn lines_provider(m: &Machine, up: bool) -> Result<()> {
    let state = if up { "up" } else { "down" };
    for u in ["a", "b"] {
        m.sh(&format!("ip netns exec {} ip link set core {state}", provider_ns(u)))?;
    }
    Ok(())
}

/// The guest's epoch seconds of an RFC 3339 time.
fn guest_epoch(m: &Machine, rfc: &str) -> Result<f64> {
    m.sh(&format!("date -d '{rfc}' +%s.%N"))?
        .trim()
        .parse()
        .with_context(|| format!("epoch of {rfc}"))
}

/// Turns time synchronisation off in the guest, with its clock first set
/// from the driving host's; the proof of its state.
fn stop_time_sync(m: &Machine) -> Result<String> {
    set_clock(
        m,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs(),
    )?;
    let out = m.sh("timedatectl set-ntp false || true; \
         for u in systemd-timesyncd chrony chronyd ntpd-rs ntpd ntpsec; do \
           if systemctl cat $u > /dev/null 2>&1; then systemctl disable --now $u 2>&1 || true; fi; done; \
         timedatectl show -p NTP -p NTPSynchronized; \
         for u in systemd-timesyncd chrony chronyd ntpd-rs ntpd ntpsec; do \
           if systemctl cat $u > /dev/null 2>&1; then echo \"$u: $(systemctl is-active $u)\"; fi; done")?;
    ensure!(
        out.contains("NTP=no") && !out.contains(": active"),
        "time synchronisation not off: {out}"
    );
    Ok(out)
}

/// Sets the guest's system clock (and its hardware clock, where there is one).
fn set_clock(m: &Machine, epoch: u64) -> Result<()> {
    m.sh(&format!(
        "date -u -s @{epoch} > /dev/null && (hwclock --systohc 2>/dev/null || true)"
    ))?;
    Ok(())
}

/// The clock from the driving host's, synchronisation back on.
fn restore_time(m: &Machine) -> Result<()> {
    set_clock(
        m,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs(),
    )?;
    m.sh("timedatectl set-ntp true || true; \
         for u in systemd-timesyncd chrony chronyd ntpd-rs ntpd ntpsec; do \
           if systemctl cat $u > /dev/null 2>&1; then systemctl enable --now $u 2>&1 || true; fi; done")?;
    Ok(())
}

/// Both lines down until their `outage_started` shows (one already in the
/// ring, a startup outage, does not count); the event.
fn start_outage(m: &Machine) -> Result<serde_json::Value> {
    let (_, cursor) = guest_events(m, "outage_started", 0)?;
    lines_provider(m, false)?;
    m.wait_for(
        "outage_started",
        Duration::from_secs(120),
        Duration::from_secs(2),
        || Ok(guest_events(m, "outage_started", cursor)?.0.into_iter().next()),
    )
}

/// The changes listed in a message's body: (time, event type) of each line
/// `TIME TYPE[ UPLINK FAMILY]: MESSAGE`.
fn change_types(body: &str) -> Vec<(&str, &str)> {
    body.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            Some((w.next()?, w.next()?.trim_end_matches(':')))
        })
        .filter(|(t, _)| t.len() > 10 && t.as_bytes()[4] == b'-')
        .collect()
}

/// The summary's first line, "Connectivity was lost at START and returned
/// at END, after DURATION": START and END as the guest's epoch seconds,
/// DURATION in seconds.
fn summary_times(m: &Machine, body: &str) -> Result<(f64, f64, u64)> {
    let line = body
        .lines()
        .find(|l| l.starts_with("Connectivity was lost at "))
        .context("no \"Connectivity was lost at\" line")?;
    let rest = &line["Connectivity was lost at ".len()..];
    let (start, rest) = rest.split_once(" and returned at ").context("no end")?;
    let (end, rest) = rest.split_once(", after ").context("no duration")?;
    let words: Vec<&str> = rest.split(['.', '(']).next().unwrap_or("").split_whitespace().collect();
    let mut secs = 0;
    for pair in words.chunks(2) {
        let n: u64 = pair[0].parse().with_context(|| format!("duration in {line:?}"))?;
        secs += n * match pair.get(1).copied() {
            Some("h") => 3600,
            Some("min") => 60,
            Some("s") => 1,
            other => anyhow::bail!("unit {other:?} in {line:?}"),
        };
    }
    Ok((guest_epoch(m, start)?, guest_epoch(m, end)?, secs))
}

/// The run's `outage_ended` event and the message that summarises it.
fn outage_summary(m: &Machine) -> Result<(serde_json::Value, Mail)> {
    let ended = m.wait_for("outage_ended", Duration::from_secs(180), Duration::from_secs(2), || {
        Ok(guest_events(m, "outage_ended", 0)?.0.into_iter().next())
    })?;
    let mails = m.wait_for(
        "the outage summary",
        Duration::from_secs(60),
        Duration::from_secs(2),
        || {
            let v = accepted_mail(m)?;
            Ok(v.iter()
                .any(|x| x.subject.starts_with("PolyWAN outage summary"))
                .then_some(v))
        },
    )?;
    m.sleep(Duration::from_secs(15));
    let mails = if mails.is_empty() { mails } else { accepted_mail(m)? };
    let summaries: Vec<&Mail> = mails
        .iter()
        .filter(|x| x.subject.starts_with("PolyWAN outage summary"))
        .collect();
    ensure!(
        summaries.len() == 1,
        "{} summaries; subjects {:?}",
        summaries.len(),
        mails.iter().map(|x| x.subject.as_str()).collect::<Vec<_>>()
    );
    for x in mails
        .iter()
        .filter(|x| !x.subject.starts_with("PolyWAN outage summary"))
    {
        ensure!(
            !change_types(&x.body).iter().any(|(_, t)| *t == "outage_ended"),
            "outage_ended mailed separately: {}",
            x.body
        );
    }
    let summary = mails
        .into_iter()
        .find(|x| x.subject.starts_with("PolyWAN outage summary"))
        .context("the summary")?;
    Ok((ended, summary))
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_as85_outage_across_a_reboot_without_time_synchronisation() {
    // AS-85 (vm part, reboot on a machine without time synchronisation):
    // an outage that starts before a reboot and ends after it is
    // summarised once, by the system clock; its duration is not marked
    // uncertain (FR-MAIL-5: the kernel's synchronisation state is not
    // read, the clock is right) and equals the time between the two
    // events within 30 s.
    each_where(
        "vm_as85_outage_across_a_reboot_without_time_synchronisation",
        |c| c.mode == Mode::Router,
        |m, c| {
            let mut run = || -> Result<()> {
                let spec = install_polywan(m, c)?;
                configure_mail(m, &spec)?;
                eprintln!("{}: {}", m.name(), stop_time_sync(m)?.replace('\n', "; "));
                let started = start_outage(m)?;
                let start = guest_epoch(m, started["time"].as_str().context("time")?)?;
                m.sleep(Duration::from_secs(30));
                m.reboot()?;
                after_boot(m, "after the reboot")?;
                let (ended, summary) = outage_summary(m)?;
                // The outage's end as recorded, not the event's writing:
                // on the emulated armv7 target the event can be written
                // seconds after connectivity came back.
                let end = guest_epoch(m, ended["end"].as_str().context("end")?)?;
                let duration = ended["duration_seconds"].as_f64().context("duration_seconds")?;
                eprintln!("{}: outage_ended {ended}\n{}", m.name(), summary.body);
                ensure!(
                    (duration - (end - start)).abs() <= 30.0 && duration >= 30.0,
                    "duration {duration} s, events {:.1} s apart",
                    end - start
                );
                ensure!(!summary.body.contains("uncertain"), "the summary:\n{}", summary.body);
                // The summary's own times and duration: those of the outage
                // across the reboot (the events' times within 2 s, the
                // duration within 1 s of its times).
                let (lost, back, secs) = summary_times(m, &summary.body)?;
                ensure!(
                    (lost - start).abs() <= 2.0
                        && (back - end).abs() <= 2.0
                        && (secs as f64 - (back - lost)).abs() <= 1.0,
                    "summary {lost:.0} to {back:.0} after {secs} s; events {start:.0} to {end:.0}:\n{}",
                    summary.body
                );
                Ok(())
            };
            let r = run();
            let t = restore_time(m);
            r?;
            t?;
            teardown_clean(m)?;
            Ok(())
        },
    );
}

/// One outage across a reboot with PolyWAN disabled for it, the clock
/// `before` (epoch) at the outage's start when given, and `after` (called
/// with the outage's start, epoch seconds) when PolyWAN starts again; the
/// summary.
fn outage_with_clock(
    m: &mut Machine,
    before: Option<u64>,
    after: impl Fn(f64) -> u64,
) -> Result<(serde_json::Value, Mail)> {
    m.sh(&format!("rm -f {MAIL_DIR}/*"))?;
    m.sh("systemctl disable polywan 2>&1")?;
    if let Some(t) = before {
        set_clock(m, t)?;
        m.sleep(Duration::from_secs(5));
    }
    let started = start_outage(m)?;
    let start = guest_epoch(m, started["time"].as_str().context("time")?)?;
    m.sleep(Duration::from_secs(30));
    m.reboot()?;
    fixture_back(m, "after the reboot")?;
    let off = m.sh("systemctl is-active polywan || true")?;
    ensure!(off.trim() != "active", "PolyWAN started at boot: {off}");
    set_clock(m, after(start))?;
    m.sh("systemctl start polywan")?;
    let r = outage_summary(m)?;
    eprintln!("{}: outage_ended {}\n{}", m.name(), r.0, r.1.body);
    Ok(r)
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_as85_outage_across_a_reboot_with_the_clock_set_back() {
    // AS-85 (vm part, clock set back at boot): an outage recorded before a
    // reboot and ended after it, with time synchronisation off, is
    // summarised with its duration marked uncertain when (a) the clock was
    // set two hours back at boot (the end before the start), (b) it was set
    // to 2020-01-01 (before the release's build; here too the end is before
    // the start, so the same reason shows), and (c) the outage started
    // while the clock showed 2020-01-01 and the clock was right at the end
    // (the start before the release's build, the other reason).
    each_where(
        "vm_as85_outage_across_a_reboot_with_the_clock_set_back",
        |c| c.mode == Mode::Router,
        |m, c| {
            let mut run = || -> Result<()> {
                let spec = install_polywan(m, c)?;
                configure_mail(m, &spec)?;
                eprintln!("{}: {}", m.name(), stop_time_sync(m)?.replace('\n', "; "));
                let host_now = || {
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0)
                };
                const BACK: &str = "(uncertain: the system clock shows the end before the start)";
                const FLOOR: &str = "(uncertain: the system clock was set earlier than this release)";
                let (_, a) = outage_with_clock(m, None, |start| start as u64 - 7200)?;
                ensure!(a.body.contains(BACK), "set two hours back:\n{}", a.body);
                set_clock(m, host_now())?;
                let (_, b) = outage_with_clock(m, None, |_| 1_577_836_800)?;
                ensure!(b.body.contains(BACK), "set to 2020-01-01:\n{}", b.body);
                set_clock(m, host_now())?;
                let (_, c3) = outage_with_clock(m, Some(1_577_836_800), |_| host_now())?;
                ensure!(c3.body.contains(FLOOR), "started in 2020:\n{}", c3.body);
                Ok(())
            };
            let r = run();
            let t = restore_time(m);
            r?;
            t?;
            teardown_clean(m)?;
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_packaged_unit_routes_over_the_pairs() {
    // PolyWAN's package in the target's format, built from this
    // revision as the release builds it (`tests/vm/run-vm.sh`): the `.deb`
    // installed by dpkg, the `.rpm` by dnf, the AUR package built by
    // makepkg and installed by pacman. Its unit, as packaged, enabled and
    // started with the configuration at its default path. The router (the
    // host, on the targets used as hosts) is the machine's root namespace
    // with three uplinks on the NIC pairs, both families: A and B by DHCPv4
    // and Router Advertisements, C by PPPoE (IPCP, IPv6CP and Router
    // Advertisements on the PPP link), each configured by the machine's
    // own network manager in its native form (netplan with the remedy
    // for networkd's foreign routes; PPPoE as the target's manifest
    // says). PolyWAN balances over the three in both families, and the
    // traffic leaving the machine is counted where it arrives, at each
    // provider: every uplink carries connections in both families, and
    // each provider counts exactly the connections the servers attribute to
    // it. Again after the provider ends the PPPoE session (the line's own
    // configuration reconnects) and after a reboot (the lines, the
    // fixture and PolyWAN come back by themselves). Where a target has no
    // PPPoE (`pppoe = "none"`), A and B only. Every
    // target, the emulated armv7 machine included (its NIC pairs are QEMU's
    // NICs joined by UDP on the driving host's loopback). The case's
    // teardown then leaves nothing running.
    assert!(
        packages().is_some(),
        "the packaged-unit case installs the packages: POLYWAN_VM_PACKAGES must name the directory tests/vm/run-vm.sh builds"
    );
    each("vm_packaged_unit_routes_over_the_pairs", |m, c| {
        let spec = fixture_spec(c);
        install_fixture(m, &spec)?;
        let i = install_package(m, c)?;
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
        // The installed unit's exposure as this target's systemd scores it
        // online (recorded for the security page; the gate checks the
        // source file offline, packaging/polywan.service.security).
        // Each command checked on its own, so that an error is never
        // recorded as a score; the drop-ins named, since the fragment's hash
        // alone does not identify the effective unit.
        let version = m.sh("systemctl --version")?;
        let fragment = m.sh("systemctl show -P FragmentPath polywan")?;
        let hash = m.sh(&format!("sha256sum {}", fragment.trim()))?;
        let dropins = m.sh("systemctl show -P DropInPaths polywan")?;
        let analysis = m.sh("systemd-analyze security --no-pager polywan")?;
        let overall = analysis
            .lines()
            .rev()
            .find(|l| l.contains("Overall exposure level"))
            .with_context(|| format!("no overall exposure in: {analysis}"))?;
        eprintln!(
            "{}: sandbox score: {} | {} | drop-ins: [{}] | {}",
            m.name(),
            version.lines().next().unwrap_or_default(),
            hash.trim(),
            dropins.trim(),
            overall.trim()
        );
        eprintln!("{}: sandbox analysis:\n{analysis}", m.name());
        let devices: Vec<&str> = uplinks.iter().map(|u| u.l3_iface()).collect();
        let routed = |m: &Machine, when: &str| -> Result<()> {
            let s = balancing(m, &devices, when)?;
            ensure!(s.active == "active/running", "PolyWAN {when}: {s:?}");
            applied_if_slow(m, when)?;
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
            // The line's own configuration reconnects, dual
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
        fixture_back(m, "after the reboot")?;
        routed(m, "after the reboot")?;
        teardown_clean(m)?;
        Ok(())
    });
}

/// Every connection succeeded, every uplink of `uplinks` carried some in
/// each family as its provider counted them, and each provider counted
/// exactly the connections the servers attribute to it, each from the
/// router's address on its line (so none left unseen, none through
/// another provider).
fn egress_counted(r: &EgressReport, uplinks: &[Uplink]) -> Result<String> {
    ensure!(
        r.foreign.is_empty(),
        "connections left by another uplink than their source's: {:?}",
        r.foreign
    );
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
    // The fixture's service is ready once its own probes passed
    // (the test server from every provider, DHCPv4 and Router
    // Advertisements on A and B, PPPoE discovery on C, each on the line's
    // wire); a helper's death is logged and makes it degraded, and the next
    // guest operation fails; the case's teardown stops it, destroys its
    // run (the NICs back under their names, no namespace left) and removes
    // its unit, after which operations pass again.
    each("vm_fixture_supervises_its_helpers", |m, c| {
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
        let spec = fixture_spec(c);
        let st = install_fixture(m, &spec)?;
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
        teardown_clean(m)?;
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

/// Waits until the station's addresses and default routes are `want`'s and
/// stay so for 10 s; how often they changed meanwhile is reported.
fn station_settled(m: &Machine, want: &wifi::Station, when: &str) -> Result<()> {
    let mut since: Option<Instant> = None;
    let mut changes = 0;
    let mut last = None;
    let started = Instant::now();
    m.wait_for(
        &format!("the station's addresses and routes stable for 10 s {when}"),
        Duration::from_secs(90),
        Duration::from_millis(500),
        || {
            let s: wifi::Station = m.op("wifi.station", &())?;
            if s.configuration() == want.configuration() {
                if since.get_or_insert_with(Instant::now).elapsed() >= Duration::from_secs(10) {
                    return Ok(Some(()));
                }
            } else if since.take().is_some() {
                changes += 1;
            }
            last = Some(s);
            Ok(None)
        },
    )
    .with_context(|| format!("wanted {:?}, last {last:?}", want.configuration()))?;
    if changes > 0 || started.elapsed() > Duration::from_secs(12) {
        eprintln!(
            "{}: the station settled {when} after {:?}, {changes} changes meanwhile",
            m.name(),
            started.elapsed()
        );
    }
    Ok(())
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_wifi_roams_and_survives_a_carrier_loss() {
    // On the desktops, PolyWAN installed and using the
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
        |m, c| {
            let spec = Spec::pairs(true, false, true).with_wifi();
            let st = install_fixture(m, &spec)?;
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
            let i = install_package(m, c)?;
            let l: Configured = m.op(
                "lines.configure",
                &Lines {
                    manager: c.lines,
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

            let (_, mut seen) = guest_events(m, "path_state_changed", 0)?;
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
                // FR-HEALTH-3's roaming hold on a real NetworkManager: the
                // Wi-Fi paths' changes of state during the loss (reported:
                // whether NetworkManager keeps the addresses and the
                // routes, without removing and adding them again, is its
                // own; the hold's rules are the namespace scenarios'; a
                // loss less than a minute after a held return is not held).
                let (changes, last) = state_events(m, "wifi", seen)?;
                eprintln!("{}: PolyWAN during the carrier loss of {ms} ms: {changes:?}", m.name());
                seen = last;
                // The station settled before the next loss: NetworkManager
                // may restart its DHCPv4 a few seconds after the carrier's
                // return (Ubuntu Desktop, 2026-11-27: the lease dropped 4 s
                // after the 0.3 s loss, back 17 s later), and a loss starting
                // meanwhile finds no IPv4 address for its flows.
                station_settled(m, &loss.before, &format!("after the carrier loss of {ms} ms"))?;
            }

            teardown_clean(m)?;
            let left = m.sh(&format!(
            "ls -d /sys/module/mac80211_hwsim {} /etc/NetworkManager/system-connections/polywan-testbed-wifi.nmconnection 2>/dev/null; true",
            wifi::NM_EXCLUSION
        ))?;
            ensure!(left.trim().is_empty(), "left after the teardown: {left}");
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_issue29_wifi_scans_keep_a_permanent_mac_line_ready() {
    // 2.0.0's issue #29 on a real Wi-Fi stack (mac80211_hwsim, the
    // desktop's own NetworkManager and supplicant): PolyWAN installed with
    // lines A, B and the station, identified by its permanent address. Each
    // scan ends with the kernel's wireless event (WEXT, an RTM_NEWLINK with
    // the name, index and flags only), each counted by the daemon's own
    // debug line as it ignores it; five completed scans of its channel leave the station's
    // paths with no change of state, the active sets unchanged and the
    // station in the balancing (read as the link's state, the event
    // dropped the permanent address that identifies the line).
    each_where(
        "vm_issue29_wifi_scans_keep_a_permanent_mac_line_ready",
        |c| c.wifi,
        |m, c| {
            // A kernel without wireless extensions sends no such event
            // (Fedora 44's): the issue cannot arise there.
            let wext = m.sh("grep -hs '^# CONFIG_CFG80211_WEXT is not set' /boot/config-$(uname -r) || true")?;
            if !wext.trim().is_empty() {
                eprintln!(
                    "{}: CONFIG_CFG80211_WEXT is not set: no wireless event to ignore, skipped",
                    m.name()
                );
                return Ok(());
            }
            let spec = Spec::pairs(true, false, true).with_wifi();
            install_fixture(m, &spec)?;
            install_package(m, c)?;
            m.op::<_, Configured>(
                "lines.configure",
                &Lines {
                    manager: c.lines,
                    uplinks: vec![Uplink::A, Uplink::B],
                    pppoe: Pppoe::None,
                    lan: false,
                    wifi: true,
                },
            )?;
            let sta: wifi::Station = m.op("wifi.station", &())?;
            ensure!(
                sta.bssid.is_some() && sta.ipv4.len() == 1,
                "the station after its association: {sta:?}"
            );
            // iproute prints the permanent address only where it differs
            // from the current one (a randomised address).
            let link = m.sh(&format!("ip -d link show dev {}", sta.iface))?;
            let word_after = |key: &str| {
                let mut w = link.split_whitespace();
                w.find(|x| *x == key).and(w.next()).map(str::to_owned)
            };
            let permanent = word_after("permaddr")
                .or_else(|| word_after("link/ether"))
                .context("the station's address")?;
            m.op::<_, ()>("installed.require_fixture", &())?;
            // The daemon at debug level: its "wireless event ignored" lines
            // count the events that reached it (none on a kernel built
            // without CONFIG_CFG80211_WEXT, which sends no such event).
            let dropin = "/etc/systemd/system/polywan.service.d/zz-issue29-debug.conf";
            m.sh(&format!(
                "mkdir -p /etc/systemd/system/polywan.service.d && printf '[Service]\\nEnvironment=POLYWAN_LOG=debug\\n' > {dropin} && systemctl daemon-reload"
            ))?;
            let config = polywan_config(&[Uplink::A, Uplink::B], true)
                + &format!(
                    "[[uplink]]\nname = \"wifi\"\npermanent_mac = \"{permanent}\"\npriority = 1\nweight = 1\n[uplink.ipv4]\n[uplink.ipv6]\n"
                );
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            let devices = ["wana", "wanb", sta.iface.as_str()];
            balancing(m, &devices, "after the association")?;
            let index = m.sh(&format!("cat /sys/class/net/{}/ifindex", sta.iface))?;
            let index = index.trim().to_owned();
            let ignored = || -> Result<usize> {
                let n = m.sh(&format!(
                    "journalctl -u polywan --no-pager -o cat | grep -cE 'wireless event ignored ifindex={index}( |$)' || true"
                ))?;
                Ok(n.trim().parse().unwrap_or(0))
            };
            let (_, states) = guest_events(m, "path_state_changed", 0)?;
            let (_, sets) = guest_events(m, "active_set_changed", 0)?;
            // Scans of the channel in use only: the event comes at the
            // scan's end all the same, without the seconds a scan of every
            // channel keeps the radio away, which lose probes on the
            // simulated radio (measured: `probe_failed` transitions at every
            // full scan), a cost of the radio and not of the notification.
            let link = m.sh(&format!("iw dev {} link", sta.iface))?;
            let freq = link
                .lines()
                .find_map(|l| l.trim().strip_prefix("freq:"))
                .map(|f| f.trim().split('.').next().unwrap_or_default().to_owned())
                .context("the station's channel")?;
            let mut not_balanced = Vec::new();
            for n in 1..=5 {
                // A scan the supplicant runs at the same moment is refused
                // (busy), or aborted (iw prints "scan aborted!" and exits
                // 0): retried until one completes, the count taken right
                // before each attempt.
                let deadline = Instant::now() + Duration::from_secs(90);
                let before = loop {
                    let before = ignored()?;
                    let out = m.ssh_bounded(
                        &format!("iw dev {} scan freq {freq} 2>&1", sta.iface),
                        Duration::from_secs(30),
                    )?;
                    if out.status.success() && !String::from_utf8_lossy(&out.stdout).contains("scan aborted") {
                        break before;
                    }
                    ensure!(Instant::now() < deadline, "scan {n} never completed in 90 s");
                    std::thread::sleep(Duration::from_secs(2));
                };
                let reached = m.wait_for(
                    &format!("scan {n}'s wireless event in PolyWAN's log"),
                    Duration::from_secs(10),
                    Duration::from_millis(500),
                    || Ok((ignored()? > before).then_some(())),
                );
                if reached.is_err() {
                    let wext = m.sh(
                        "c=/boot/config-$(uname -r); if [ -r $c ]; then grep -hE '^(# )?CONFIG_CFG80211_WEXT[ =]' $c || echo 'CONFIG_CFG80211_WEXT absent'; else echo \"$c unreadable\"; fi",
                    )?;
                    bail!(
                        "scan {n} completed but no wireless event reached PolyWAN (kernel: {})",
                        wext.trim()
                    );
                }
                let s: ServiceStatus = m.op("installed.status", &())?;
                if !s.balancing.iter().all(|(_, d)| d.iter().any(|x| x == &sta.iface)) {
                    not_balanced.push(format!("after scan {n}: {:?}", s.balancing));
                }
            }
            let (changes, _) = state_events(m, "wifi", states)?;
            let (set_changes, _) = guest_events(m, "active_set_changed", sets)?;
            eprintln!(
                "{}: {} wireless events of {} ({permanent}, ifindex {index}) ignored; path changes {changes:?}; active-set changes {}",
                m.name(),
                ignored()?,
                sta.iface,
                set_changes.len()
            );
            ensure!(
                changes.is_empty() && set_changes.is_empty() && not_balanced.is_empty(),
                "the scans moved the line: paths {changes:?}, active sets {set_changes:?}, balancing {not_balanced:?}"
            );
            m.sh(&format!("rm -f {dropin} && systemctl daemon-reload"))?;
            teardown_clean(m)?;
            Ok(())
        },
    );
}

const DIRTY: &str = "/root/polywan-vmlevel-dirty";

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_machinery_recovers_from_failures() {
    // A failing guest operation fails the call and leaves
    // the machine usable; a driver killed with SIGKILL, after dirtying the
    // disk and the NIC configuration, has its machine collected and
    // stopped within 3 min, its diagnostics kept; the next acquisition
    // succeeds, on a machine the rollback restored (disk and NICs).
    // The first target that can hot-plug a NIC (the case dirties one).
    let manifest = manifest();
    let (target, c) = targets()
        .into_iter()
        .find_map(|t| manifest.target(&t).ok().filter(|c| c.hotplug).map(|c| (t, c)))
        .expect("a target with hot-plug");
    let r = (|| -> Result<()> {
        const CASE: &str = "vm_machinery_recovers_from_failures";
        let m = acquire(c, &target, CASE)?;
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

        let m = acquire(c, &target, CASE)?;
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
    // The machine for AS-88's 32-bit kernel (SPEC.md §14.1 item 3,
    // FR-GRP-1): on the emulated armv7 machine, a 32-bit kernel and
    // userland, PolyWAN's armv7 release binary (an ELF for 32-bit ARM),
    // installed by its armhf package as the release builds it, answers
    // `--version` and routes over two uplinks (the fixture, the lines by
    // the machine's own network manager, the unit as packaged); the
    // control group of its running unit has an ID above 2^32 as the system
    // manager reads it from the directory's file handle, whose lower half
    // is the inode number `stat` gives and whose upper half is a
    // generation of at least 1, lost by anything that takes the inode
    // number for the ID. The group programs on that kernel are AS-88's.
    each_where(
        "vm_armv7_control_group_ids_exceed_32_bits",
        |c| c.arch == Arch::Armv7,
        |m, c| {
            install_polywan(m, c)?;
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
            teardown_clean(m)?;
            Ok(())
        },
    );
}

/// The active findings of `code` in a status document, or the findings of
/// a `check-config --json` answer, by object name.
fn findings_of(s: &serde_json::Value, code: &str) -> Vec<String> {
    s["findings"]["entries"]
        .as_array()
        .or_else(|| s["findings"].as_array())
        .into_iter()
        .flatten()
        .filter(|f| f["code"] == code)
        .filter_map(|f| f["object"]["name"].as_str().map(str::to_owned))
        .collect()
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_network_manager_reports_a_captive_portal() {
    // AS-98's NetworkManager cases (FR-PORTAL-3, FR-KS-13) with the real
    // message bus and NetworkManager, the release build:
    // PolyWAN installed in host mode with lines A and B by NetworkManager,
    // whose connectivity check asks a test server on the internet node
    // (an HTTP server serving another page than the expected answer, as a
    // captive portal's redirect does). Both devices report `portal`:
    // `portal_detected` for a and b, no window opened; the server's page
    // the expected answer: cleared. With the kill switch on (an absent
    // overlay declared), the check is blocked: `connectivity_check_blocked`
    // and no `portal_detected` (NetworkManager sees `limited` or `none`).
    each_where(
        "vm_network_manager_reports_a_captive_portal",
        |c| c.lines == Manager::Nm,
        |m, c| {
            let spec = install_polywan(m, c)?;
            let inet = format!("{}inet", testbed::topology::prefix(fixture::RUN_ID));
            let server = plan::server(Family::V4, 1);
            m.sh(&format!(
                "mkdir -p /tmp/portal && printf 'Please log in' > /tmp/portal/check && \
                 setsid -f ip netns exec {inet} python3 -m http.server 8080 --directory /tmp/portal \
                 > /tmp/portal.log 2>&1 < /dev/null"
            ))?;
            m.sh(&format!(
                "printf '[connectivity]\\nenabled=true\\nuri=http://{server}:8080/check\\nresponse=NetworkManager is online\\ninterval=10\\n' \
                 > /etc/NetworkManager/conf.d/99-polywan-test-portal.conf && nmcli general reload conf"
            ))?;
            let check = || m.sh("nmcli networking connectivity check || true");
            let wait = |what: &str, cond: &dyn Fn(&serde_json::Value) -> bool| -> Result<serde_json::Value> {
                m.wait_for(what, Duration::from_secs(60), Duration::from_secs(2), || {
                    let _ = check();
                    let s = guest_status(m)?;
                    Ok(cond(&s).then_some(s))
                })
                .with_context(|| {
                    format!(
                        "NetworkManager's devices: {}",
                        m.sh("nmcli -t -f DEVICE,IP4-CONNECTIVITY,IP6-CONNECTIVITY device || true")
                            .unwrap_or_default()
                    )
                })
            };
            let s = wait("portal_detected for a and b", &|s| {
                let v = findings_of(s, ::polywan::doc::Code::PortalDetected.as_str());
                v.contains(&"a".to_owned()) && v.contains(&"b".to_owned())
            })?;
            ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::PortalDetected);
            ensure!(s["portal_login"].is_null(), "no window opened: {}", s["portal_login"]);
            eprintln!(
                "{}: portal reported; {}",
                m.name(),
                m.sh("nmcli -t -f DEVICE,IP4-CONNECTIVITY device")
                    .unwrap_or_default()
                    .trim()
            );
            m.sh("printf 'NetworkManager is online' > /tmp/portal/check")?;
            wait("portal_detected cleared", &|s| {
                findings_of(s, ::polywan::doc::Code::PortalDetected.as_str()).is_empty()
            })?;
            // The kill switch blocks NetworkManager's check.
            // IPv6 NAT left unset only in host mode: a router must set it
            // (FR-NAT-1).
            let config = testbed::polywan::config(
                &[Uplink::A, Uplink::B].map(|u| {
                    let s = UplinkSpec::new(u);
                    if spec.host { s.ipv6_nat(None) } else { s }
                }),
                &Family::ALL,
                &HealthSpec::fast(),
                "overlay_kill_switch = true",
                "[[overlay]]\ninterface = \"wg9\"\n",
            );
            let config = if spec.host {
                config.replace("[[downlink]]\ninterface = \"lan\"\n", "")
            } else {
                config
            };
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            let s = wait(::polywan::doc::Code::ConnectivityCheckBlocked.as_str(), &|s| {
                !findings_of(s, ::polywan::doc::Code::ConnectivityCheckBlocked.as_str()).is_empty()
            })?;
            ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::ConnectivityCheckBlocked);
            ensure!(
                findings_of(&s, ::polywan::doc::Code::PortalDetected.as_str()).is_empty(),
                "{}",
                s["findings"]["entries"]
            );
            eprintln!(
                "{}: under the kill switch: {}",
                m.name(),
                m.sh("nmcli -t -f DEVICE,IP4-CONNECTIVITY device")
                    .unwrap_or_default()
                    .trim()
            );
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_resolved_servers_of_a_router_line() {
    // AS-98's provider resolver (FR-COEX-5) with the
    // real message bus and systemd-resolved, the release build: PolyWAN
    // installed as a router with lines A and B by the target's network
    // manager (netplan with systemd-networkd), whose DHCP gives each line
    // its provider's server, on the line's own network: nothing reported.
    // A server off A's network added to A's link in resolved (`resolvectl
    // dns`, standing for a provider that hands one out: the reader reads
    // resolved's per-link servers whatever set them) is reported, naming
    // it, within a full reconciliation (10 s here) at most; the remedy's
    // local policy (for root's connections: a unit's group is not used here) clears it.
    each_where(
        "vm_resolved_servers_of_a_router_line",
        |c| c.resolved && c.mode == Mode::Router,
        |m, c| {
            let spec = install_polywan(m, c)?;
            let configure = |extra: &str| -> Result<()> {
                let config = testbed::polywan::config(
                    &[UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B)],
                    &Family::ALL,
                    &HealthSpec::fast(),
                    "reconcile_interval = \"10s\"",
                    extra,
                );
                ensure!(!spec.host, "a router");
                m.op::<_, ()>("installed.configure", &Configure { config, enable: true })
            };
            configure("")?;
            balancing(m, &["wana", "wanb"], "configured")?;
            eprintln!(
                "{}: resolved: {}",
                m.name(),
                m.sh("resolvectl dns").unwrap_or_default().trim()
            );
            m.sleep(Duration::from_secs(12));
            let s = guest_status(m)?;
            ensure!(
                findings_of(&s, ::polywan::doc::Code::ProviderResolverUnpinned.as_str()).is_empty(),
                "the providers' servers are on their lines: {}",
                s["findings"]["entries"]
            );
            let current = m.sh("resolvectl dns wana")?;
            let mut servers: Vec<&str> = current
                .split_whitespace()
                .filter(|w| w.parse::<std::net::IpAddr>().is_ok())
                .collect();
            servers.push("203.0.113.53");
            let added = Instant::now();
            m.sh(&format!("resolvectl dns wana {}", servers.join(" ")))?;
            let s = m.wait_for(
                "provider_resolver_unpinned for a",
                Duration::from_secs(25),
                Duration::from_secs(1),
                || {
                    let s = guest_status(m)?;
                    Ok(findings_of(&s, ::polywan::doc::Code::ProviderResolverUnpinned.as_str())
                        .contains(&"a".to_owned())
                        .then_some(s))
                },
            )?;
            ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::ProviderResolverUnpinned);
            let detail = s["findings"]["entries"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|f| f["code"] == ::polywan::doc::Code::ProviderResolverUnpinned.as_str())
                .and_then(|f| f["detail"].as_str())
                .unwrap_or_default()
                .to_owned();
            eprintln!("{}: reported after {:?}: {detail}", m.name(), added.elapsed());
            ensure!(detail.contains("uses 203.0.113.53, keep its queries on a"), "{detail}");
            configure(
                "[[policy]]\nname = \"dns-a\"\nscope = \"local\"\nuser = \"root\"\ndestination = \"203.0.113.53/32\"\nuplink = \"a\"\nfallback = \"block\"\n",
            )?;
            m.wait_for(
                "cleared by the remedy's policy",
                Duration::from_secs(25),
                Duration::from_secs(1),
                || {
                    let s = guest_status(m)?;
                    Ok(findings_of(&s, ::polywan::doc::Code::ProviderResolverUnpinned.as_str())
                        .is_empty()
                        .then_some(()))
                },
            )?;
            Ok(())
        },
    );
}

/// The `portal_ID` set's element as `nft list set` prints it in the guest
/// (empty without one).
fn guest_portal_element(m: &Machine, id: u64) -> Result<String> {
    Ok(m.sh(&format!(
        "nft list set inet polywan portal_{id} 2>/dev/null | grep -o 'expires [^ ,}}]*' || true"
    ))?
    .trim()
    .to_owned())
}

/// The portal element's remaining time in seconds, from `expires 1m5s`-like
/// text (`None` without one).
fn expires_s(text: &str) -> Option<f64> {
    // One line per family's element: the first.
    let t = text.lines().next()?.strip_prefix("expires ")?;
    // nftables prints `1m5s` or `59s980ms`, which the configuration's
    // duration format reads.
    ::polywan::duration::parse(t).ok().map(|d| d.as_secs_f64())
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_portal_window_across_a_suspend() {
    // AS-84's suspend cases (FR-PORTAL-1, FR-PORTAL-2, FR-KS-4), the release
    // build with the kill switch on (an absent overlay
    // declared): a 40 s window and a 50 s suspend to RAM: at the resume the
    // daemon ends it at once on CLOCK_BOOTTIME (`expired`), its route and
    // the authorisation removed. Without the daemon (killed during a 60 s
    // window), a 70 s suspend: the kernel's element, the backstop, is still
    // there after the resume (later, never earlier: nftables' timeouts do not
    // count the suspend), and the next start removes it.
    each_where(
        "vm_portal_window_across_a_suspend",
        |c| c.suspend && c.mode == Mode::Router,
        |m, c| {
            install_polywan(m, c)?;
            let config = testbed::polywan::config(
                &[UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B)],
                &Family::ALL,
                &HealthSpec::fast(),
                "overlay_kill_switch = true",
                "[[overlay]]\ninterface = \"wg9\"\n",
            );
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            let s = guest_status(m)?;
            let id = s["uplinks"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|u| u["name"] == "a")
                .and_then(|u| u["id"].as_u64())
                .context("a's id")?;
            // With the daemon.
            let (_, cursor) = guest_events(m, "portal_login_ended", 0)?;
            let answer = m.sh("polywan portal-login a --for 40s --json")?;
            ensure!(answer.contains("\"direct_traffic_allowed\":true"), "{answer}");
            ensure!(!guest_portal_element(m, id)?.is_empty(), "the authorisation installed");
            let s = m.suspend(Duration::from_secs(50))?;
            ensure!(s.slept_s >= 45.0, "slept {:.1} s", s.slept_s);
            let ended = m.wait_for(
                "the window ended at the resume",
                Duration::from_secs(10),
                Duration::from_millis(500),
                || {
                    let (found, _) = guest_events(m, "portal_login_ended", cursor)?;
                    Ok(found.into_iter().find(|e| e["reason"] == "expired"))
                },
            )?;
            eprintln!("{}: slept {:.1} s; {}", m.name(), s.slept_s, ended["message"]);
            m.wait_for(
                "the authorisation and the route removed",
                Duration::from_secs(5),
                Duration::from_millis(500),
                || {
                    let route = m.sh("ip route show table 1096")?;
                    Ok((guest_portal_element(m, id)?.is_empty() && route.trim().is_empty()).then_some(()))
                },
            )?;
            // Without the daemon: kept down until the end of the suspend
            // (a runtime drop-in without restarts: the packaged unit's
            // `Restart=always` would start it again 5 s after the kill, and
            // that start removes the element, as it must), the main process
            // killed by its PID (`systemctl kill -s KILL` failed on systemd
            // 255, Ubuntu 24.04: "Failed to send signal SIGKILL to auxiliary
            // processes: Invalid argument").
            const NO_RESTART: &str = "/run/systemd/system/polywan.service.d/zz-polywan-testbed-no-restart.conf";
            m.sh(&format!(
                "mkdir -p /run/systemd/system/polywan.service.d && printf '[Service]\\nRestart=no\\n' > {NO_RESTART} && \
                 systemctl daemon-reload"
            ))?;
            m.sh("polywan portal-login a --for 60s --json")?;
            let pid = m
                .sh(&format!("systemctl show -P MainPID {}", testbed::installed::UNIT))?
                .trim()
                .to_owned();
            ensure!(pid != "0" && !pid.is_empty(), "PolyWAN's main process: {pid:?}");
            m.sh(&format!("kill -KILL {pid}"))?;
            m.wait_for(
                "the killed daemon's unit stopped",
                Duration::from_secs(30),
                Duration::from_millis(500),
                || {
                    let state = m.sh(&format!("systemctl is-active {} || true", testbed::installed::UNIT))?;
                    Ok(matches!(state.trim(), "failed" | "inactive").then_some(()))
                },
            )?;
            let before = guest_portal_element(m, id)?;
            let s = m.suspend(Duration::from_secs(70))?;
            ensure!(s.slept_s >= 65.0, "slept {:.1} s", s.slept_s);
            let after = guest_portal_element(m, id)?;
            eprintln!(
                "{}: killed, slept {:.1} s: the element before {before:?}, after {after:?}",
                m.name(),
                s.slept_s
            );
            ensure!(
                !after.is_empty(),
                "never earlier: the element outlives the suspend ({before:?})"
            );
            if let (Some(b), Some(a)) = (expires_s(&before), expires_s(&after)) {
                ensure!(a <= b, "the element's time only goes down: {before:?} then {after:?}");
            }
            let state = m.sh(&format!("systemctl is-active {} || true", testbed::installed::UNIT))?;
            ensure!(
                matches!(state.trim(), "failed" | "inactive"),
                "PolyWAN started again before the end of the suspend: {state}"
            );
            m.sh(&format!(
                "rm -f {NO_RESTART} && systemctl daemon-reload && systemctl restart {}",
                testbed::installed::UNIT
            ))?;
            m.wait_for(
                "the start removes what the killed run left",
                Duration::from_secs(30),
                Duration::from_secs(1),
                || {
                    let route = m.sh("ip route show table 1096")?;
                    Ok((guest_portal_element(m, id)?.is_empty() && route.trim().is_empty()).then_some(()))
                },
            )?;
            Ok(())
        },
    );
}

/// The bootstrap window's remaining milliseconds in the guest's `bootstrap`
/// set (`None` without an element).
fn guest_window_left(m: &Machine) -> Result<Option<u64>> {
    let v: serde_json::Value = serde_json::from_str(&m.sh("nft -j list set inet polywan bootstrap")?)?;
    Ok(v["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| o["set"]["elem"].as_array())
        .flatten()
        .filter_map(|e| e["elem"]["expires"].as_u64())
        .max()
        .map(|s| s * 1000))
}

/// Router-originated datagrams to `port`, counted at the providers.
fn guest_udp(m: &Machine, port: u16) -> Result<UdpEgressReport> {
    m.op("vm.udp_egress", &UdpEgressInput { port, count: 3 })
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn as70_a_bootstrap_window_across_a_suspend() {
    // AS-70's suspend case (FR-KS-10: the 2-minute bound on CLOCK_BOOTTIME,
    // the 10-minute allowance; IMPL-5's window record), the release build
    // with the kill switch on: a WireGuard overlay `wg0` with
    // `bootstrap_dns = true` whose peer has no endpoint (a tunnel waiting
    // to resolve its server's name) opens the window: the machine's own
    // datagrams to port 53 reach a provider, those to another port do not,
    // and a fresh name resolves through the system's resolver as the target
    // configures one (systemd-resolved, NetworkManager or libc), its query
    // reaching the internet's resolver. A 150 s suspend to RAM, past the bound with the daemon running: at the
    // resume the daemon closes the window at once (`expired`) and removes
    // the element, which the kernel's timeout alone would keep (nftables'
    // timeouts do not count the suspend, as AS-84's portal case measures);
    // port 53 is blocked again (a fresh name's query no longer reaches the
    // resolver), and the peer, still without an endpoint,
    // gets no new window within the allowance.
    each_where(
        "as70_a_bootstrap_window_across_a_suspend",
        |c| c.suspend,
        |m, c| {
            let spec = install_polywan(m, c)?;
            let probe = plan::server(Family::V4, 1);
            let names = |names: &[&str]| testbed::machine::case::DnsNames {
                names: names.iter().map(|n| ((*n).to_owned(), probe)).collect(),
            };
            m.op::<_, ()>("fixture.dns", &names(&["probe.polywan.test"]))?;
            use_internet_resolver(m, c, "probe.polywan.test", probe)?;
            let config = polywan_config_routing(&[Uplink::A, Uplink::B], spec.host, "overlay_kill_switch = true")
                + "\n[[overlay]]\ninterface = \"wg0\"\nbootstrap_dns = true\n";
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            let blocked = guest_udp(m, 53)?;
            ensure!(blocked.total() == 0, "port 53 blocked before the window: {blocked:?}");
            let (_, cursor) = guest_events(m, "bootstrap_window_changed", 0)?;
            // A tunnel whose peer has no endpoint yet, as wg-quick leaves
            // it while its `Endpoint`'s name cannot be resolved. The key in
            // /etc/wireguard, where wg-quick keeps it: on ubuntu2604-server
            // `wg` could not open one in /run ("fopen: Permission denied").
            m.sh(
                "ip link add wg0 type wireguard && umask 077 && mkdir -p /etc/wireguard && \
                 wg genkey > /etc/wireguard/polywan-test.key && \
                 wg set wg0 private-key /etc/wireguard/polywan-test.key peer $(wg genkey | wg pubkey) allowed-ips 0.0.0.0/0,::/0 && \
                 ip link set wg0 up",
            )?;
            let opened = m.wait_for(
                "the window opened",
                Duration::from_secs(15),
                Duration::from_millis(500),
                || {
                    let (found, _) = guest_events(m, "bootstrap_window_changed", cursor)?;
                    Ok(found.into_iter().find(|e| e["new"] == "open"))
                },
            )?;
            let left = m.wait_for(
                "the window's element",
                Duration::from_secs(5),
                Duration::from_millis(500),
                || guest_window_left(m),
            )?;
            ensure!((100_000..=120_000).contains(&left), "a 2-minute window: {left} ms left");
            let dns = guest_udp(m, 53)?;
            let other = guest_udp(m, 54)?;
            eprintln!(
                "{}: {}; port 53 {:?}, port 54 {:?}",
                m.name(),
                opened["message"],
                dns.counted,
                other.counted
            );
            for f in spec.families() {
                ensure!(
                    dns.counted.iter().any(|(cf, _, n)| *cf == f && *n > 0),
                    "port 53 through the window in {f}: {dns:?}"
                );
            }
            ensure!(other.total() == 0, "only DNS's ports: {other:?}");
            m.op::<_, ()>("fixture.dns", &names(&["during.polywan.test"]))?;
            // Retried: a lookup is one datagram with a 2 s timeout.
            let answered = m
                .wait_for(
                    "a fresh name through the window",
                    Duration::from_secs(10),
                    Duration::from_millis(500),
                    || resolves(m, "during.polywan.test"),
                )
                .with_context(|| {
                    m.sh(&format!(
                        "cat /etc/resolv.conf; tail -20 {}",
                        testbed::machine::case::DNS_LOG
                    ))
                    .unwrap_or_default()
                })?;
            ensure!(answered == probe, "a fresh name through the window: {answered}");
            ensure!(
                resolver_queries(m, "during.polywan.test")? > 0,
                "the query reached the resolver"
            );
            let (_, cursor) = guest_events(m, "bootstrap_window_changed", 0)?;
            let s = m.suspend(Duration::from_secs(150))?;
            ensure!(s.slept_s >= 140.0, "slept {:.1} s", s.slept_s);
            let closed = m.wait_for(
                "the window closed at the resume",
                Duration::from_secs(10),
                Duration::from_millis(500),
                || {
                    let (found, _) = guest_events(m, "bootstrap_window_changed", cursor)?;
                    Ok(found.into_iter().find(|e| e["new"] == "closed"))
                },
            )?;
            ensure!(closed["reason"] == "expired", "closed at the bound: {closed}");
            m.wait_for(
                "the element removed",
                Duration::from_secs(5),
                Duration::from_millis(500),
                || Ok(guest_window_left(m)?.is_none().then_some(())),
            )?;
            let after = guest_udp(m, 53)?;
            m.op::<_, ()>("fixture.dns", &names(&["after.polywan.test"]))?;
            let got = resolves(m, "after.polywan.test")?;
            eprintln!(
                "{}: slept {:.1} s; {}; port 53 {:?}; a fresh name {got:?}",
                m.name(),
                s.slept_s,
                closed["message"],
                after.counted
            );
            ensure!(after.total() == 0, "port 53 blocked after the window: {after:?}");
            ensure!(got.is_none(), "no name resolved after the window: {got:?}");
            ensure!(
                resolver_queries(m, "after.polywan.test")? == 0,
                "no query reached the resolver"
            );
            // The peer still has no endpoint: no new window within the
            // allowance (a reconciliation and the interface's own events
            // pass meanwhile; the next opening is due 10 minutes after the
            // first, on the same clock).
            m.sleep(Duration::from_secs(15));
            let (found, _) = guest_events(m, "bootstrap_window_changed", cursor)?;
            let reopened: Vec<_> = found.iter().filter(|e| e["new"] == "open").collect();
            ensure!(reopened.is_empty(), "no window within the allowance: {reopened:?}");
            ensure!(guest_window_left(m)?.is_none(), "no element within the allowance");
            let st = guest_status(m)?;
            let w = &st["kill_switch"]["bootstrap"][0];
            ensure!(
                w["overlay"] == "wg0" && w["state"] == "closed" && w["next_allowed"].is_string(),
                "the status: closed, the next opening named: {w}"
            );
            Ok(())
        },
    );
}

/// The WireGuard overlays' firewall mark and table in the `vm` cases'
/// profiles: outside PolyWAN's default field (0x00ff0000) and Tailscale's.
const WG_MARK: u32 = 0xca6c;
const WG_TABLE: u32 = 51820;

/// A NetworkManager WireGuard profile for `ifc` with peer `peer`'s server
/// given by `endpoint` (a name), as FR-ROUTE-7's remedy makes it
/// derivable (mark, table, no automatic default route), written as a
/// keyfile owned by root (the files PolyWAN reads, FR-KS-9) and loaded.
fn nm_wireguard_profile(m: &Machine, ifc: &str, peer: &testbed::vpn::WgPeer, endpoint: &str) -> Result<()> {
    let address = |f: Family| format!("{}/{}", plan::wg_router_addr(peer.n, f), plan::wg_tunnel(peer.n, f).len);
    let profile = format!(
        "[connection]\nid={ifc}\ntype=wireguard\ninterface-name={ifc}\nautoconnect=false\n\n\
         [wireguard]\nprivate-key={key}\nfwmark={WG_MARK}\nip4-auto-default-route=0\nip6-auto-default-route=0\n\n\
         [wireguard-peer.{server}]\nendpoint={endpoint}:{port}\nallowed-ips=0.0.0.0/0;::/0;\n\n\
         [ipv4]\nmethod=manual\naddress1={a4}\nroute-table={WG_TABLE}\n\n\
         [ipv6]\nmethod=manual\naddress1={a6}\nroute-table={WG_TABLE}\n",
        key = peer.router.private,
        server = peer.server.public,
        port = plan::wg_port(peer.n),
        a4 = address(Family::V4),
        a6 = address(Family::V6),
    );
    let path = format!("/etc/NetworkManager/system-connections/{ifc}.nmconnection");
    m.sh(&format!(
        "umask 077 && cat > {path} <<'EOF'\n{profile}EOF\nchown root:root {path} && nmcli connection reload"
    ))?;
    Ok(())
}

/// Whether `ifc`'s every peer has an endpoint (`wg show`'s `(none)`
/// otherwise; no peer at all is no endpoint either).
fn wg_endpoints_set(m: &Machine, ifc: &str) -> Result<bool> {
    let out = m.sh(&format!("wg show {ifc} endpoints 2>/dev/null || true"))?;
    Ok(!out.trim().is_empty() && !out.contains("(none)"))
}

/// The internet's resolver ([`plan::dns_server`], `fixture.dns`) made the
/// system's, as the target's own tools set a resolver: the lines' profiles
/// where NetworkManager manages them (it writes `/etc/resolv.conf` or
/// systemd-resolved itself, and would overwrite either at the next
/// activation), the lines' servers in systemd-resolved where it runs
/// otherwise, an immutable `/etc/resolv.conf` elsewhere; proven with
/// `name` before the case uses it.
fn use_internet_resolver(m: &Machine, c: &Capabilities, name: &str, address: std::net::IpAddr) -> Result<()> {
    let server = plan::dns_server(Family::V4);
    if c.lines == Manager::Nm {
        // On the lines' own profiles, reapplied (no reactivation):
        // NetworkManager writes them to resolv.conf, or to
        // systemd-resolved, which then sends each line's queries through
        // its device, as desktops resolve. (Its global DNS did not reach
        // systemd-resolved on ubuntu2604-desktop, measured.)
        m.sh(&format!(
            "for d in wana wanb; do c=$(nmcli -g GENERAL.CONNECTION device show $d) && \
             nmcli connection modify \"$c\" ipv4.dns {server} ipv4.ignore-auto-dns yes && nmcli device reapply $d || exit 1; done"
        ))?;
    } else if c.resolved {
        m.sh(&format!(
            "for l in wana wanb; do resolvectl dns $l {server} && resolvectl domain $l '~.'; done; resolvectl flush-caches"
        ))?;
    } else {
        // Immutable: the lines' DHCP clients (dhcpcd, dhclient) rewrite it
        // at their next change (measured on debian13-server: dhcpcd's file
        // without servers within seconds), which an administrator pinning a
        // resolver prevents likewise; the snapshot's rollback restores it.
        m.sh(&format!(
            "chattr -i /etc/resolv.conf 2>/dev/null; rm -f /etc/resolv.conf && \
             printf 'nameserver {server}\\noptions timeout:2 attempts:1\\n' > /etc/resolv.conf && chattr +i /etc/resolv.conf"
        ))?;
    }
    m.wait_for(
        "the system resolver answers through the internet's",
        Duration::from_secs(20),
        Duration::from_secs(1),
        || Ok(resolves(m, name)?.filter(|a| *a == address).map(|_| ())),
    )
}

/// The address the system resolver gives `name` (libc, as a program sees
/// it; `None` when the lookup fails or takes more than 30 s: after the VPN
/// went down under the kill switch, systemd-resolved on Fedora 44 kept one
/// lookup going for more than 120 s (2026-11-28): with the kill switch on,
/// its interface-bound UDP queries are rejected and it sends each query over
/// TCP, which the tunnel carried on a connection resolved keeps open; after
/// the down it keeps writing into that dead connection;
/// `resolvectl reset-server-features` closes it, and lookups work at once
/// when the tunnel is back (measured 2026-11-29 and 2026-11-30); the callers
/// print the time).
fn resolves(m: &Machine, name: &str) -> Result<Option<std::net::IpAddr>> {
    let out = m.sh(&format!("timeout 30 getent ahostsv4 {name} || true"))?;
    Ok(out.split_whitespace().next().and_then(|a| a.parse().ok()))
}

/// The resolver's log lines for `name`, for the diagnostics.
fn server_queries(m: &Machine, name: &str) -> String {
    let lines = resolver_log(m, name).unwrap_or_default();
    format!("the resolver's log for {name}:\n{}", lines.join("\n"))
}

/// The internet's resolver's log lines for `name` (its queries and
/// answers, with dnsmasq's times).
fn resolver_log(m: &Machine, name: &str) -> Result<Vec<String>> {
    // A missing or unreadable log fails, never reads as no queries.
    let log = m.sh(&format!(
        "test -r {log} && {{ grep -F -- '{name}' {log} || true; }}",
        log = testbed::machine::case::DNS_LOG
    ))?;
    Ok(log.lines().map(str::to_owned).collect())
}

/// The queries for `name` the internet's resolver logged in a later whole
/// second than `after` (Unix time). dnsmasq writes `Mon DD HH:MM:SS`
/// without a year, in UTC (the fixture runs it with `TZ=UTC`); the year is
/// the guest's, or the one before when that would put the query more than a
/// day ahead (a log read across the new year).
fn queries_after(m: &Machine, name: &str, after: u64) -> Result<Vec<String>> {
    let mut late = Vec::new();
    for l in resolver_log(m, name)?.into_iter().filter(|l| l.contains("query[")) {
        let w: Vec<&str> = l.split_whitespace().take(3).collect();
        ensure!(w.len() == 3, "the resolver's time in {l:?}");
        let (mon, day, time) = (w[0], w[1], w[2]);
        let at: u64 = m
            .sh(&format!(
                "y=$(date -u +%Y); t=$(date -u -d '{day} {mon} '$y' {time}' +%s) && \
                 if [ $t -gt $(( $(date -u +%s) + 86400 )) ]; then t=$(date -u -d '{day} {mon} '$((y - 1))' {time}' +%s); fi && echo $t"
            ))?
            .trim()
            .parse()
            .with_context(|| format!("the resolver's time in {l:?}"))?;
        if at > after {
            late.push(l);
        }
    }
    Ok(late)
}

/// The queries for `name` the internet's resolver logged.
fn resolver_queries(m: &Machine, name: &str) -> Result<usize> {
    Ok(resolver_log(m, name)?.iter().filter(|l| l.contains("query[")).count())
}

/// `ifc`'s `overlay_waiting_for_endpoint` in the status `s`.
fn wait_finding(s: &serde_json::Value, ifc: &str) -> Option<serde_json::Value> {
    findings_with(s, ::polywan::doc::Code::OverlayWaitingForEndpoint.as_str())
        .into_iter()
        .find(|f| f["object"]["name"] == ifc)
}

/// The first `bootstrap_window_changed` after `cursor` that moves `ifc`'s
/// window to `new` (`open` or `closed`), waited for up to `bound`.
fn window_event(m: &Machine, ifc: &str, cursor: u64, new: &str, bound: Duration) -> Result<serde_json::Value> {
    m.wait_for(
        &format!("{ifc}'s window {new}"),
        bound,
        Duration::from_millis(500),
        || {
            let (found, _) = guest_events(m, "bootstrap_window_changed", cursor)?;
            Ok(found
                .into_iter()
                .find(|e| e["new"] == new && e["message"].as_str().unwrap_or_default().contains(ifc)))
        },
    )
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn as70_a_networkmanager_wireguard_profile_resolves_through_the_window() {
    // AS-70's NetworkManager cases (FR-KS-10, FR-KS-9's profile reading),
    // the release build with the kill switch on: two NetworkManager
    // WireGuard profiles (the derivable settings FR-ROUTE-7's remedy
    // gives), their server given by name, each an overlay with
    // `bootstrap_dns = true`, the internet's resolver the lines' DNS server
    // in their profiles (through systemd-resolved where it runs). The resolver
    // first refuses the server's name (a temporary failure, as while
    // nothing can be resolved), in both start orders: NetworkManager
    // activating wg0 with PolyWAN running, and wg1 activated with PolyWAN
    // stopped, PolyWAN started after. Each time the profile's device waits
    // without an endpoint and the window opens (at the interface's
    // appearance, at startup); a fresh name resolves through the window
    // and the query reaches the resolver; the name is then served, and
    // NetworkManager's own retry, within the window, sets the endpoint: the
    // window closes (`complete`), the tunnel's handshake follows under the
    // kill switch, and a fresh name no longer reaches the resolver (the
    // tunnel down: nothing else would carry it). Each order uses its own
    // overlay, so its own allowance. The time from the name being served to
    // the endpoint is printed (NetworkManager's retry interval, which the
    // window's 2 minutes must cover). In the first order the name is held
    // until the wait is reported (30 s), and served before NetworkManager's
    // retry 63 s after its first failed lookup; a name held past that retry
    // outlasts the window (`as70_a_networkmanager_profile_outlasting_the_window_is_a_warning`).
    each_where(
        "as70_a_networkmanager_wireguard_profile_resolves_through_the_window",
        |c| c.lines == Manager::Nm,
        |m, c| {
            let spec = install_polywan(m, c)?;
            let probe = plan::server(Family::V4, 1);
            // `server`: the tunnel's server name, served.
            let names = |extra: &[&str], server: Option<&str>| {
                let mut v: Vec<(String, std::net::IpAddr)> = extra.iter().map(|n| ((*n).to_owned(), probe)).collect();
                if let Some(n) = server {
                    v.push((n.to_owned(), plan::wg_endpoint(1, Family::V4)));
                }
                testbed::machine::case::DnsNames { names: v }
            };
            m.op::<_, ()>("fixture.dns", &names(&["probe.polywan.test"], None))?;
            use_internet_resolver(m, c, "probe.polywan.test", probe)?;
            let peer: testbed::vpn::WgPeer = m.op("fixture.wg_peer", &())?;
            let config = polywan_config_routing(&[Uplink::A, Uplink::B], spec.host, "overlay_kill_switch = true")
                + "\n[[overlay]]\ninterface = \"wg0\"\nbootstrap_dns = true\n\n[[overlay]]\ninterface = \"wg1\"\nbootstrap_dns = true\n";
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            for (ifc, polywan_first) in [("wg0", true), ("wg1", false)] {
                let order = if polywan_first {
                    "PolyWAN first"
                } else {
                    "NetworkManager first"
                };
                // Each phase its own server name: the first one's answer
                // may be cached by the resolver.
                let server = format!("{ifc}.polywan.test");
                m.op::<_, ()>("fixture.dns", &names(&[], None))?;
                nm_wireguard_profile(m, ifc, &peer, &server)?;
                let (_, mut cursor) = guest_events(m, "bootstrap_window_changed", 0)?;
                // NetworkManager's first lookup of the name, at activation.
                let activated = Instant::now();
                if polywan_first {
                    m.sh(&format!("nmcli connection up {ifc}"))?;
                } else {
                    m.sh(&format!("systemctl stop {}", testbed::installed::UNIT))?;
                    m.sh(&format!("nmcli connection up {ifc}"))?;
                    m.wait_for(
                        "the profile's device, without an endpoint",
                        Duration::from_secs(15),
                        Duration::from_millis(500),
                        || {
                            let present =
                                m.sh(&format!("ip link show dev {ifc} >/dev/null 2>&1 && echo yes || true"))?;
                            Ok((present.trim() == "yes" && !wg_endpoints_set(m, ifc)?).then_some(()))
                        },
                    )?;
                    m.sh(&format!("systemctl start {}", testbed::installed::UNIT))?;
                    // A new daemon numbers its events from the start.
                    cursor = 0;
                }
                let opened = window_event(m, ifc, cursor, "open", Duration::from_secs(30)).context(order)?;
                ensure!(!wg_endpoints_set(m, ifc)?, "{order}: {ifc} still without an endpoint");
                // The overlay waits for its endpoint (FR-ROUTE-7): the
                // router's DNS is not routed into it.
                let waiting = m.wait_for(
                    &format!("{order}: {ifc} waits for its endpoint"),
                    Duration::from_secs(15),
                    Duration::from_millis(500),
                    || {
                        let s = guest_status(m)?;
                        Ok(s["overlays"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .any(|o| o["interface"] == ifc && o["waiting"] == "waiting_for_endpoint")
                            .then(Instant::now))
                    },
                )?;
                // What routes the router's DNS while the window is open:
                // the overlay's table (NetworkManager's peer routes, if it
                // installs them before resolving) and the lookup itself.
                let routing = m.sh(&format!(
                    "echo '# table {WG_TABLE}:'; ip -4 route show table {WG_TABLE}; echo '# route get:'; ip route get {}; \
                     echo '# wg:'; wg show {ifc} | grep -v 'private key'",
                    plan::dns_server(Family::V4)
                ))?;
                eprintln!("{}: {order}: while the window is open:\n{routing}", m.name());
                // A fresh name resolves through the window.
                let during = format!("during-{ifc}.polywan.test");
                m.op::<_, ()>("fixture.dns", &names(&[during.as_str()], None))?;
                let answered = m.wait_for(
                    &format!("{order}: a fresh name through the window"),
                    Duration::from_secs(15),
                    Duration::from_secs(1),
                    || resolves(m, &during),
                )?;
                ensure!(answered == probe, "{during}: {answered}");
                ensure!(
                    resolver_queries(m, &during)? > 0,
                    "{order}: the query reached the resolver"
                );
                if polywan_first {
                    // The name held unresolved for 40 s after the wait was
                    // seen (the information 30 s after the wait began, the
                    // window still passing DNS past NetworkManager's retry
                    // at 31 s), then served before its retry 63 s after
                    // its first failed lookup, which falls within the
                    // window (the next, at 127 s, would not: the expiry
                    // case).
                    let shown = m.wait_for(
                        &format!("{order}: {ifc}'s wait reported"),
                        Duration::from_secs(40).saturating_sub(waiting.elapsed()),
                        Duration::from_secs(1),
                        || Ok(wait_finding(&guest_status(m)?, ifc)),
                    )?;
                    ensure!(shown["severity"] == "info", "{order}: {shown}");
                    m.sleep(Duration::from_secs(40).saturating_sub(waiting.elapsed()));
                    ensure!(
                        activated.elapsed() < Duration::from_secs(60),
                        "{order}: the name would be served {:.1} s after the activation, too close to NetworkManager's retry at 63 s",
                        activated.elapsed().as_secs_f64()
                    );
                }
                // The server's name served: NetworkManager's retry.
                let served = Instant::now();
                m.op::<_, ()>("fixture.dns", &names(&[], Some(server.as_str())))?;
                let closed = window_event(m, ifc, cursor, "closed", Duration::from_secs(120)).with_context(|| {
                    format!(
                        "{order}: the name served {:.1} s ago; {}; wg: {}",
                        served.elapsed().as_secs_f64(),
                        server_queries(m, &server),
                        m.sh(&format!("wg show {ifc} endpoints || true"))
                            .unwrap_or_default()
                            .trim()
                    )
                })?;
                let retried = served.elapsed();
                // NetworkManager's lookups of the server's name as the
                // resolver saw them (its retries back off: 1, 3, 7, 15, 31,
                // 63, 127 s after the first failure, NetworkManager's
                // `_peers_retry_in_msec`).
                eprintln!("{}: {order}: {}", m.name(), server_queries(m, &server));
                ensure!(
                    closed["reason"] == "complete",
                    "{order}: closed by the endpoint: {closed}"
                );
                // The wait's report cleared at the endpoint; a wait shorter
                // than 30 s never reported.
                m.wait_for(
                    &format!("{order}: {ifc}'s wait no longer reported"),
                    Duration::from_secs(5),
                    Duration::from_millis(500),
                    || Ok(wait_finding(&guest_status(m)?, ifc).is_none().then_some(())),
                )?;
                // The wait as the daemon timed it: reported 30 s after it
                // began, never when it ended sooner.
                let (began, reported, ended) = endpoint_wait(m, ifc, cursor)?;
                let (began, ended) = (
                    began.context("the wait's beginning in overlay_changed")?,
                    ended.context("the wait's end in overlay_changed")?,
                );
                let lasted = ended.duration_since(began).unwrap_or_default();
                match reported {
                    Some(at) => ensure!(
                        at.duration_since(began).unwrap_or_default() >= Duration::from_millis(29_500),
                        "{order}: reported {:?} after the wait began",
                        at.duration_since(began)
                    ),
                    None => ensure!(
                        lasted < Duration::from_secs(30),
                        "{order}: a wait of {lasted:?} not reported"
                    ),
                }
                if lasted < Duration::from_secs(30) {
                    ensure!(reported.is_none(), "{order}: a wait of {lasted:?} reported");
                }
                ensure!(wg_endpoints_set(m, ifc)?, "{order}: {ifc}'s endpoint set");
                // Traffic through the tunnel, so that it handshakes (the
                // profile has no keepalive).
                m.sh(&format!(
                    "ping -c 3 -i 0.5 -W 1 -I {ifc} {} >/dev/null 2>&1 || true",
                    plan::wg_server_addr(1, Family::V4)
                ))?;
                m.wait_for(
                    &format!("{order}: {ifc}'s handshake under the kill switch"),
                    Duration::from_secs(20),
                    Duration::from_secs(1),
                    || {
                        let out = m.sh(&format!("wg show {ifc} latest-handshakes"))?;
                        Ok(out
                            .split_whitespace()
                            .nth(1)
                            .and_then(|t| t.parse::<u64>().ok())
                            .filter(|t| *t > 0)
                            .map(|_| ()))
                    },
                )?;
                m.sh(&format!("nmcli connection down {ifc}"))?;
                // The window closed and the tunnel down: a fresh name
                // reaches no resolver.
                let after = format!("after-{ifc}.polywan.test");
                m.op::<_, ()>("fixture.dns", &names(&[after.as_str()], None))?;
                let looked = Instant::now();
                let got = resolves(m, &after)?;
                eprintln!(
                    "{}: {order}: the lookup of {after} after the window took {:.1} s",
                    m.name(),
                    looked.elapsed().as_secs_f64()
                );
                eprintln!(
                    "{}: {order}: {}; NetworkManager set the endpoint {:.1} s after the name was served; {}; after: {got:?}",
                    m.name(),
                    opened["message"],
                    retried.as_secs_f64(),
                    closed["message"]
                );
                ensure!(got.is_none(), "{order}: {after} resolved after the window: {got:?}");
                ensure!(
                    resolver_queries(m, &after)? == 0,
                    "{order}: {after}'s query reached the resolver"
                );
            }
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn as70_a_networkmanager_profile_outlasting_the_window_is_a_warning() {
    // AS-70's expiry run (FR-KS-10, FR-ROUTE-7), the release build with the
    // kill switch on: a NetworkManager WireGuard profile, its server given
    // by name, an overlay with `bootstrap_dns = true`; the resolver refuses
    // the name until the window has expired (NetworkManager's retries back
    // off to 63 and 127 s after the first failure, so a name failing for
    // more than about a minute outlasts the 2 minutes). The window closes
    // `expired`, `overlay_waiting_for_endpoint` becomes a warning naming
    // the next allowed opening (the status's `next_allowed`), and the name
    // served afterwards is not looked up through the lines: the endpoint
    // stays unset past NetworkManager's retry at 127 s. The remedy the
    // warning gives: the profile taken down and up at the time it names
    // (`nmcli connection up` alone reactivates the same device, which opens
    // no window: measured on Fedora 44, 2026-11-28) opens a
    // new window (its device appears again), NetworkManager resolves the
    // name, the window closes `complete` and the warning clears. The
    // control is the candidate's build, which keeps the finding `info`.
    each_where(
        "as70_a_networkmanager_profile_outlasting_the_window_is_a_warning",
        |c| c.lines == Manager::Nm,
        |m, c| {
            let spec = install_polywan(m, c)?;
            let probe = plan::server(Family::V4, 1);
            let server = "expiry.polywan.test";
            let fresh = "after-expiry.polywan.test";
            let names = |served: bool| testbed::machine::case::DnsNames {
                names: [("probe.polywan.test", probe), (fresh, probe)]
                    .into_iter()
                    .map(|(n, a)| (n.to_owned(), a))
                    .chain(served.then(|| (server.to_owned(), plan::wg_endpoint(1, Family::V4))))
                    .collect(),
            };
            m.op::<_, ()>("fixture.dns", &names(false))?;
            use_internet_resolver(m, c, "probe.polywan.test", probe)?;
            let peer: testbed::vpn::WgPeer = m.op("fixture.wg_peer", &())?;
            let config = polywan_config_routing(&[Uplink::A, Uplink::B], spec.host, "overlay_kill_switch = true")
                + "\n[[overlay]]\ninterface = \"wg0\"\nbootstrap_dns = true\n";
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            nm_wireguard_profile(m, "wg0", &peer, server)?;
            let ifindex = || {
                m.sh("cat /sys/class/net/wg0/ifindex 2>/dev/null || true")
                    .map(|s| s.trim().to_owned())
            };
            let bound = Duration::from_secs(150);
            let (_, cursor) = guest_events(m, "bootstrap_window_changed", 0)?;
            let activated = Instant::now();
            m.sh("nmcli connection up wg0")?;
            window_event(m, "wg0", cursor, "open", bound)?;
            let first = ifindex()?;
            let expired = window_event(m, "wg0", cursor, "closed", bound)?;
            ensure!(expired["reason"] == "expired", "closed at its bound: {expired}");
            ensure!(!wg_endpoints_set(m, "wg0")?, "wg0 still without an endpoint");
            // No lookup of the server's name reaches the resolver in a later
            // whole second than the closure's (NetworkManager's retry at
            // 127 s, about 7 s after it, during the fresh name's lookup below
            // included), judged by the resolver's own times: a count taken at
            // the closure raced that retry (a gate's run read it 6.5 s after
            // the closure, past the retry's time). The resolver logs whole
            // seconds, so a query within the closure's second is not ordered
            // against it.
            let closed_at = ::polywan::events::parse_rfc3339(expired["time"].as_str().unwrap_or_default())
                .with_context(|| format!("the closure's time: {expired}"))?
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            // The finding and the window's next opening from one status.
            let (warned, s) = m
                .wait_for(
                    "the wait reported as a warning",
                    Duration::from_secs(10),
                    Duration::from_millis(500),
                    || {
                        let s = guest_status(m)?;
                        Ok(wait_finding(&s, "wg0")
                            .filter(|f| f["severity"] == "warning")
                            .map(|f| (f, s)))
                    },
                )
                .with_context(|| format!("the finding: {:?}", guest_status(m).map(|s| wait_finding(&s, "wg0"))))?;
            let windows = &s["kill_switch"]["bootstrap"];
            let next = windows
                .as_array()
                .into_iter()
                .flatten()
                .find(|w| w["overlay"] == "wg0")
                .and_then(|w| w["next_allowed"].as_str())
                .with_context(|| format!("wg0's next allowed window in the status: {windows}"))?
                .to_owned();
            let detail = warned["detail"].as_str().unwrap_or_default();
            ensure!(
                detail.starts_with(&format!("Restart wg0 at {next} or later")),
                "the warning names the next allowed window ({next}): {warned}"
            );
            // The window closed: a fresh name reaches no resolver.
            let looked = Instant::now();
            ensure!(resolves(m, fresh)?.is_none(), "{fresh} resolved after the window");
            eprintln!(
                "{}: the lookup of {fresh} after the window took {:.1} s",
                m.name(),
                looked.elapsed().as_secs_f64()
            );
            ensure!(
                resolver_queries(m, fresh)? == 0,
                "{fresh}'s query reached the resolver after the window"
            );
            // Served now, the server's name is not looked up through the
            // lines: NetworkManager's retry at 127 s fails under the kill
            // switch.
            m.op::<_, ()>("fixture.dns", &names(true))?;
            m.sleep(Duration::from_secs(140).saturating_sub(activated.elapsed()));
            let late = queries_after(m, server, closed_at)?;
            ensure!(late.is_empty(), "the name looked up after the window: {late:?}");
            // The remedy: the profile taken down and up at the time named.
            let now = m
                .sh("date -u +%s.%N")?
                .trim()
                .parse::<f64>()
                .context("the guest's clock")?;
            let at = ::polywan::events::parse_rfc3339(&next)
                .with_context(|| format!("next allowed {next:?}"))?
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs_f64();
            m.sleep(Duration::from_secs_f64((at - now).max(0.0) + 2.0));
            ensure!(
                !wg_endpoints_set(m, "wg0")?,
                "wg0's endpoint set before the restart: {}",
                server_queries(m, server)
            );
            // Still none through the lines, up to the restart.
            let late = queries_after(m, server, closed_at)?;
            ensure!(
                late.is_empty(),
                "the name looked up after the window, before the restart: {late:?}"
            );
            let (_, cursor) = guest_events(m, "bootstrap_window_changed", 0)?;
            m.sh("nmcli connection down wg0 && nmcli connection up wg0")?;
            let reopened = window_event(m, "wg0", cursor, "open", bound).with_context(|| {
                format!(
                    "wg0's interface index {first} before, {} after",
                    ifindex().unwrap_or_default()
                )
            })?;
            let closed = window_event(m, "wg0", cursor, "closed", bound)?;
            ensure!(closed["reason"] == "complete", "closed by the endpoint: {closed}");
            ensure!(wg_endpoints_set(m, "wg0")?, "wg0's endpoint set");
            m.wait_for(
                "the warning cleared",
                Duration::from_secs(5),
                Duration::from_millis(500),
                || Ok(wait_finding(&guest_status(m)?, "wg0").is_none().then_some(())),
            )?;
            eprintln!(
                "{}: expired {}; warned: {}; restarted: interface index {first} -> {}; {}; {}",
                m.name(),
                expired["time"],
                warned["summary"],
                ifindex()?,
                reopened["message"],
                closed["message"]
            );
            m.sh("nmcli connection down wg0")?;
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn as64_a_networkmanager_profile_waiting_for_its_endpoint_keeps_the_lines() {
    // AS-64's NetworkManager cell (FR-ROUTE-7), the release build with the
    // kill switch off: a NetworkManager WireGuard profile (the derivable
    // settings FR-ROUTE-7's remedy gives), its server given by name, the
    // name refused by the resolver at activation (as at boot before the
    // lines are up): NetworkManager configures the peer without an endpoint
    // and installs the peer routes in the overlay's table at once. The
    // overlay waits for its endpoint: the router's connections and a fresh
    // name use the lines (without systemd-resolved too, where the router's
    // DNS used to go into the tunnel for good); once the name is served,
    // NetworkManager's own retry sets the endpoint and the router's new
    // connections enter the tunnel. The time from the name being served to
    // the endpoint is printed.
    each_where(
        "as64_a_networkmanager_profile_waiting_for_its_endpoint_keeps_the_lines",
        |c| c.lines == Manager::Nm,
        |m, c| {
            let spec = install_polywan(m, c)?;
            let probe = plan::server(Family::V4, 1);
            let server = "wg0.polywan.test";
            let names = |extra: &[&str], served: bool| testbed::machine::case::DnsNames {
                names: extra
                    .iter()
                    .map(|n| ((*n).to_owned(), probe))
                    .chain(served.then(|| (server.to_owned(), plan::wg_endpoint(1, Family::V4))))
                    .collect(),
            };
            m.op::<_, ()>("fixture.dns", &names(&["probe.polywan.test"], false))?;
            use_internet_resolver(m, c, "probe.polywan.test", probe)?;
            let peer: testbed::vpn::WgPeer = m.op("fixture.wg_peer", &())?;
            let config =
                polywan_config_routing(&[Uplink::A, Uplink::B], spec.host, "") + "\n[[overlay]]\ninterface = \"wg0\"\n";
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            m.op::<_, ()>("fixture.dns", &names(&[], false))?;
            nm_wireguard_profile(m, "wg0", &peer, server)?;
            m.sh("nmcli connection up wg0")?;
            let waits = |want: bool| {
                m.wait_for(
                    if want {
                        "wg0 waits for its endpoint"
                    } else {
                        "wg0 no longer waits"
                    },
                    Duration::from_secs(20),
                    Duration::from_millis(500),
                    || {
                        let s = guest_status(m)?;
                        let waiting = s["overlays"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .any(|o| o["interface"] == "wg0" && o["waiting"] == "waiting_for_endpoint");
                        Ok((waiting == want).then_some(()))
                    },
                )
            };
            waits(true)?;
            ensure!(!wg_endpoints_set(m, "wg0")?, "wg0 without an endpoint");
            let routing = m.sh(&format!(
                "echo '# table {WG_TABLE}:'; ip -4 route show table {WG_TABLE}; echo '# route get:'; ip route get {probe}"
            ))?;
            let conns = ordinary_connections(m, &[std::net::SocketAddr::new(probe, plan::TCP_PORT)], 2)?;
            ensure!(
                conns
                    .iter()
                    .all(|c| c.outcome == Outcome::Ok && matches!(c.uplink(), Some(Uplink::A | Uplink::B))),
                "the router's connections through the lines: {}\n{routing}",
                connections_text(&conns)
            );
            m.op::<_, ()>("fixture.dns", &names(&["fresh.polywan.test"], false))?;
            let fresh = m.wait_for(
                "a fresh name through the lines",
                Duration::from_secs(15),
                Duration::from_secs(1),
                || resolves(m, "fresh.polywan.test"),
            )?;
            ensure!(fresh == probe, "fresh.polywan.test: {fresh}");
            let served = Instant::now();
            m.op::<_, ()>("fixture.dns", &names(&[], true))?;
            m.wait_for(
                "NetworkManager sets the endpoint",
                Duration::from_secs(150),
                Duration::from_secs(1),
                || Ok(wg_endpoints_set(m, "wg0")?.then_some(())),
            )?;
            let retried = served.elapsed();
            waits(false)?;
            // Traffic through the tunnel, so that it handshakes (the profile
            // has no keepalive), then the router's new connections there.
            m.sh(&format!(
                "ping -c 3 -i 0.5 -W 1 -I wg0 {} >/dev/null 2>&1 || true",
                plan::wg_server_addr(1, Family::V4)
            ))?;
            let route = m.sh(&format!("ip route get {probe}"))?;
            ensure!(route.contains("dev wg0"), "new connections into wg0: {route}");
            eprintln!(
                "{}: NetworkManager set the endpoint {:.1} s after the name was served",
                m.name(),
                retried.as_secs_f64()
            );
            m.sh("nmcli connection down wg0")?;
            Ok(())
        },
    );
}

/// The wait for an endpoint of `ifc` in the guest's `overlay_changed`
/// events after `cursor` (FR-ROUTE-7), on the daemon's clock: when it
/// began, when `overlay_waiting_for_endpoint` first appeared, when it
/// ended.
type Instants = (
    Option<std::time::SystemTime>,
    Option<std::time::SystemTime>,
    Option<std::time::SystemTime>,
);
fn endpoint_wait(m: &Machine, ifc: &str, cursor: u64) -> Result<Instants> {
    let (events, _) = guest_events(m, "overlay_changed", cursor)?;
    let code = ::polywan::doc::Code::OverlayWaitingForEndpoint.as_str();
    let (mut began, mut reported, mut ended) = (None, None, None);
    for e in events.iter().filter(|e| e["object"]["name"] == ifc) {
        let at = e["time"].as_str().and_then(::polywan::events::parse_rfc3339);
        let (was, is) = (
            e["old"]["waiting_for_endpoint"] == true,
            e["new"]["waiting_for_endpoint"] == true,
        );
        if is && !was && began.is_none() {
            began = at;
        }
        if was && !is && began.is_some() && ended.is_none() {
            ended = at;
        }
        if reported.is_none() && e["findings"].to_string().contains(code) {
            reported = at;
        }
    }
    Ok((began, reported, ended))
}

/// The router's own connections (`count` a family, unbound) to the
/// internet's test server 2, as the server saw them.
fn router_connections(m: &Machine, families: &[Family], count: usize) -> Result<Vec<ConnResult>> {
    let dsts: Vec<String> = families
        .iter()
        .map(|&f| std::net::SocketAddr::new(plan::server(f, 2), plan::TCP_PORT).to_string())
        .collect();
    let out = m.sh(&format!(
        "{GUEST_BIN} agent connect --count {} --timeout-ms 3000 {}",
        count * families.len(),
        dsts.join(" ")
    ))?;
    serde_json::from_str(out.trim()).with_context(|| format!("the connections' results: {out}"))
}

/// The device and gateway of `table`'s default route of family `f`
/// (`main`'s own choice when `table` is `None`, by `ip route get` to test
/// server 2).
fn chosen_route(m: &Machine, f: Family, table: Option<u32>) -> Result<Option<(String, Option<String>)>> {
    let flag = if f == Family::V6 { "-6" } else { "-4" };
    let v: serde_json::Value = match table {
        None => serde_json::from_str(&m.sh(&format!("ip -j {flag} route get {}", plan::server(f, 2)))?)?,
        Some(t) => serde_json::from_str(&m.sh(&format!("ip -j {flag} route show table {t} default"))?)?,
    };
    Ok(v.as_array()
        .and_then(|a| a.first())
        .and_then(|r| Some((r["dev"].as_str()?.to_owned(), r["gateway"].as_str().map(str::to_owned)))))
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn as65_ipv6_through_a_ppp_based_vpn() {
    // AS-65's PPP-based VPN cell (FR-ROUTE-9; spike S11 left IPv6 over PPP
    // unvalidated: its router had no tunnel address and borrowed an
    // uplink's), the release build: a PPP-over-TCP VPN, the distribution's
    // pppd at both ends (the server on the internet node, `fixture.ppp_vpn`;
    // the router's run by socat, which holds the TCP connection), its
    // transport pinned to A by a
    // host route to the server as VPN clients add, IPCP's tunnel address and
    // a global IPv6 address on the router's side, the defaults pppd's own
    // (`defaultroute` at metric 50, `defaultroute6`), or, where pppd added
    // none beside the uplinks' defaults, one at metric 50 (NetworkManager's
    // shape). First without PolyWAN (stopped, cleaned up): the main table's
    // own choice per family (`ip route get`: device and gateway) and the
    // router's connections through it. Then with PolyWAN: table 1097's
    // default equals that choice exactly for the families whose choice is
    // the tunnel, none for the others; the router's new connections of those
    // families reach the server from the tunnel's addresses, the others
    // through the uplinks; on a router, the LAN client's too with the
    // administrator's masquerade on the tunnel (the server routes no LAN
    // prefix); the transport's segments (payload and keepalives) arrive at
    // provider A, none at B. The main table's tunnel defaults deleted with
    // the VPN up: the copy withdrawn within 1 s (timed in the guest), new
    // connections through the uplinks; pppd ended: nothing comes back.
    each_where(
        "as65_ipv6_through_a_ppp_based_vpn",
        |c| fixture_spec(c).ipv6,
        |m, c| {
            let spec = install_polywan(m, c)?;
            let families = spec.families();
            let unit = testbed::installed::UNIT;
            m.sh(&format!("systemctl stop {unit} && polywan cleanup"))?;
            // The fixture's IPv6 leak sink (a default at metric 1 through a
            // dummy device, counting what escapes PolyWAN) would be the main
            // table's own choice: out of the way for the case.
            m.sh("ip -6 route del default dev tbxleak6 metric 1 2>/dev/null || true")?;
            let server = plan::ppp_vpn_endpoint(Family::V4);
            let gw = m
                .sh("ip -4 route show default dev wana | awk '{print $3; exit}'")?
                .trim()
                .to_owned();
            ensure!(!gw.is_empty(), "A's IPv4 gateway");
            m.sh(&format!("ip route replace {server}/32 via {gw} dev wana"))?;
            m.op::<_, ()>("fixture.ppp_vpn", &())?;
            // socat holds the TCP connection and runs pppd on its standard
            // input and output (`notty`), pppd's options in a peers file
            // (`call`): run the other way round (pppd's `pty "socat …"`),
            // socat inherits pppd's SELinux domain, which may not connect to
            // the port (alma10, Fedora 44: `name_connect` denied to
            // `pppd_t` on `unreserved_port_t`, measured 2026-11-27).
            m.sh(
                "mkdir -p /etc/ppp/peers && printf '%s\\n' notty nodetach noauth local ifname pppvpn ipparam polywan-vpn \
                 defaultroute defaultroute-metric 50 +ipv6 ipv6 ::2,::1 defaultroute6 noccp novj nodeflate nobsdcomp \
                 lcp-echo-interval 1 lcp-echo-failure 5 > /etc/ppp/peers/polywan-testbed-vpn",
            )?;
            m.sh(&format!(
                "systemd-run --unit=polywan-testbed-vpn --collect --quiet socat TCP:{server}:{port} \
                 'EXEC:pppd call polywan-testbed-vpn'",
                port = plan::PPP_VPN_PORT
            ))?;
            let tunnel4 = plan::ppp_vpn_addr(Family::V4, 2);
            m.wait_for(
                "the VPN's link: IPCP's address and IPv6CP's link-local address",
                Duration::from_secs(30),
                Duration::from_millis(500),
                || {
                    let a = m.sh("ip -o addr show dev pppvpn 2>/dev/null || true")?;
                    Ok((a.contains(&format!("inet {tunnel4}")) && a.contains("inet6 fe80::2")).then_some(()))
                },
            )
            .with_context(|| {
                m.sh("journalctl -b -q --no-pager -o cat -u polywan-testbed-vpn | tail -20")
                    .unwrap_or_default()
            })?;
            m.sh(&format!(
                "ip -6 addr add {}/128 dev pppvpn nodad",
                plan::ppp_vpn_addr(Family::V6, 2)
            ))?;
            let mut fallback = Vec::new();
            for f in &families {
                let flag = if *f == Family::V6 { "-6" } else { "-4" };
                if m.sh(&format!("ip {flag} route show default dev pppvpn"))?
                    .trim()
                    .is_empty()
                {
                    m.sh(&format!("ip {flag} route add default dev pppvpn metric 50"))?;
                    fallback.push(*f);
                }
            }
            let defaults = m.sh("ip -4 route show default; ip -6 route show default")?;
            eprintln!(
                "{}: pppd's own defaults, {}; the defaults:\n{defaults}",
                m.name(),
                if fallback.is_empty() {
                    "both families".to_owned()
                } else {
                    format!("none for {fallback:?} (added at metric 50)")
                }
            );
            // Without PolyWAN: the main table's own choice.
            let mut tunnel_families = Vec::new();
            let mut choice = Vec::new();
            for &f in &families {
                let route = chosen_route(m, f, None)?;
                eprintln!("{}: {f}: the main table chooses {route:?}", m.name());
                if route.as_ref().is_some_and(|(dev, _)| dev == "pppvpn") {
                    tunnel_families.push(f);
                }
                choice.push((f, route));
            }
            ensure!(
                tunnel_families.contains(&Family::V6),
                "the case needs the tunnel's IPv6 default chosen by the main table: {defaults}"
            );
            let through = |r: &[ConnResult], per: usize| -> Result<()> {
                for &f in &families {
                    let n = r.iter().filter(|c| Family::of(c.dst.ip()) == f).count();
                    ensure!(n == per, "{n} {f} connections, {per} wanted: {}", connections_text(r));
                }
                for c in r {
                    let f = Family::of(c.dst.ip());
                    let tunnel = tunnel_families.contains(&f);
                    let via_tunnel = c.observed.map(|o| o.ip()) == Some(plan::ppp_vpn_addr(f, 2));
                    ensure!(
                        c.outcome == Outcome::Ok && via_tunnel == tunnel && (tunnel || c.uplink().is_some()),
                        "{} (the tunnel for {tunnel_families:?}): {}",
                        c.dst,
                        connections_text(r)
                    );
                }
                Ok(())
            };
            let baseline = router_connections(m, &families, 4)?;
            through(&baseline, 4).context("without PolyWAN")?;

            // With PolyWAN.
            m.sh(&format!("systemctl start {unit}"))?;
            balancing(m, &["wana", "wanb"], "started beside the VPN")?;
            m.wait_for(
                "table 1097's defaults as the main table's choice",
                Duration::from_secs(15),
                Duration::from_millis(500),
                || {
                    for (f, route) in &choice {
                        let copied = chosen_route(m, *f, Some(1097))?;
                        let want = route.clone().filter(|_| tunnel_families.contains(f));
                        if copied != want {
                            return Ok(None);
                        }
                    }
                    Ok(Some(()))
                },
            )
            .with_context(|| {
                m.sh("ip -4 route show table 1097; ip -6 route show table 1097")
                    .unwrap_or_default()
            })?;
            let with = router_connections(m, &families, 8)?;
            eprintln!("{}: with PolyWAN: {}", m.name(), connections_text(&with));
            through(&with, 8).context("with PolyWAN")?;
            if !spec.host {
                // Where firewalld runs (alma10), the administrator also puts
                // the tunnel in a zone: without it the LAN client's
                // connections to the tunnel were rejected (2026-11-27; the
                // tunnel, which NetworkManager does not manage, is in no
                // zone of its own).
                let firewalld = c.firewalls.get(&Firewall::Firewalld) == Some(&FirewallState::Active);
                if firewalld {
                    m.sh("firewall-cmd --zone=\"$(firewall-cmd --get-default-zone)\" --add-interface=pppvpn")?;
                }
                m.sh("nft add table inet pwtvpnnat && \
                     nft add chain inet pwtvpnnat post '{ type nat hook postrouting priority 100; }' && \
                     nft add rule inet pwtvpnnat post oifname pppvpn masquerade")?;
                let lan: Vec<(Family, Vec<ConnResult>)> = m.op("vm.traffic", &Traffic { count: 4 })?;
                m.sh("nft delete table inet pwtvpnnat")?;
                if firewalld {
                    eprintln!(
                        "{}: firewalld's zones: {}",
                        m.name(),
                        m.sh("firewall-cmd --get-active-zones | tr '\\n' ' '")?.trim()
                    );
                    m.sh("firewall-cmd --zone=\"$(firewall-cmd --get-default-zone)\" --remove-interface=pppvpn")?;
                }
                let flat: Vec<ConnResult> = lan.into_iter().flat_map(|(_, r)| r).collect();
                eprintln!(
                    "{}: the LAN client, masqueraded on the tunnel: {}",
                    m.name(),
                    connections_text(&flat)
                );
                through(&flat, 4).context("the LAN client")?;
            }
            let transport: Vec<(Uplink, usize)> = m.op(
                "vm.provider_tcp",
                &testbed::machine::case::ProviderTcpInput {
                    dst: std::net::SocketAddr::new(server, plan::PPP_VPN_PORT),
                    millis: 3000,
                },
            )?;
            // The transport's placement: its TCP connection's segments (its
            // keepalives during this idle interval) at A alone; the payload's
            // passage through the tunnel is the servers' view above.
            eprintln!("{}: the transport's segments at the providers: {transport:?}", m.name());
            ensure!(
                transport.iter().any(|(u, n)| *u == Uplink::A && *n > 0)
                    && transport.iter().all(|(u, n)| *u == Uplink::A || *n == 0),
                "the transport on A alone: {transport:?}"
            );

            // The main table's tunnel defaults deleted, the VPN up: the copy
            // withdrawn within 1 s, timed in the guest.
            let flags: Vec<&str> = tunnel_families
                .iter()
                .map(|f| if *f == Family::V6 { "-6" } else { "-4" })
                .collect();
            let dels: Vec<String> = flags
                .iter()
                .map(|f| format!("ip {f} route del default dev pppvpn"))
                .collect();
            let copies: Vec<String> = flags.iter().map(|f| format!("present {f}")).collect();
            // A failed deletion or listing fails the command (no time).
            let withdrawn = m.sh(&format!(
                "present() {{ o=$(ip $1 route show table 1097 default) || exit 3; [ -n \"$o\" ]; }}; \
                 t0=$(date +%s%N); {} || exit 2; while {}; do sleep 0.01; [ $(( ($(date +%s%N) - t0) / 1000000 )) -gt 5000 ] && break; done; \
                 t=$(( ($(date +%s%N) - t0) / 1000000 )); ip link show dev pppvpn up | grep -q pppvpn || exit 4; echo $t",
                dels.join(" && "),
                copies.join(" || ")
            ))?;
            let ms: u64 = withdrawn
                .trim()
                .parse()
                .with_context(|| format!("the withdrawal's time: {withdrawn}"))?;
            eprintln!(
                "{}: the copy withdrawn {ms} ms after the main table's defaults were deleted",
                m.name()
            );
            ensure!(ms <= 1000, "deletion withdraws the copy within 1 s: {ms} ms");
            let after = router_connections(m, &families, 4)?;
            ensure!(
                after.len() == 4 * families.len()
                    && after.iter().all(|c| c.outcome == Outcome::Ok && c.uplink().is_some()),
                "the uplinks again: {}",
                connections_text(&after)
            );
            // pppd ended: nothing comes back.
            m.sh("systemctl stop polywan-testbed-vpn; rm -f /etc/ppp/peers/polywan-testbed-vpn")?;
            m.sleep(Duration::from_secs(2));
            for &f in &families {
                ensure!(
                    chosen_route(m, f, Some(1097))?.is_none(),
                    "no copy for {f} after pppd's end"
                );
            }
            m.sh(&format!("ip route del {server}/32"))?;
            m.sh("ip -6 route add default dev tbxleak6 metric 1 2>/dev/null || true")?;
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn as79_permanent_mac_uplink_follows_a_rename() {
    // AS-82's rename and AS-79's (FR-DISC-1, FR-FW-5, FR-REC-2), the release
    // build: line A identified by its NIC's permanent address
    // (`permanent_mac`), with the kill switch on (an absent overlay
    // declared) and offload as configured by default. A's NIC is renamed
    // (down, a new name, up, as a device plugged into another port comes
    // back): the uplink follows the device under its new name, the table
    // names it, and once the line's IPv4 default is back (the test adds it,
    // standing for the DHCP client, which ifupdown bound to the old name;
    // IPv6's comes from the Router Advertisements) A is balanced again
    // under the new name; the status shows the matched device.
    each_where(
        "as79_permanent_mac_uplink_follows_a_rename",
        |c| c.mode == Mode::Router && c.lines == Manager::Ifupdown,
        |m, c| {
            install_polywan(m, c)?;
            let mac = Nic::router(11).mac_lower();
            let config = testbed::polywan::config(
                &[UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B)],
                &Family::ALL,
                &HealthSpec::fast(),
                "overlay_kill_switch = true",
                "[[overlay]]\ninterface = \"wg9\"\n",
            )
            .replace("interface = \"wana\"", &format!("permanent_mac = \"{mac}\""));
            ensure!(config.contains("permanent_mac"), "{config}");
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            balancing(m, &["wana", "wanb"], "identified by its permanent address")?;
            let gateway = m
                .sh("ip -4 route show default dev wana | awk '{print $3; exit}'")?
                .trim()
                .to_owned();
            ensure!(!gateway.is_empty(), "A's IPv4 gateway");
            let address = m
                .sh("ip -4 -o addr show dev wana scope global | awk '{print $4; exit}'")?
                .trim()
                .to_owned();
            ensure!(!address.is_empty(), "A's IPv4 address");
            let renamed = Instant::now();
            m.sh("ip link set wana down && ip link set wana name wanx && ip link set wanx up")?;
            // The DHCP client ifupdown started for the old name may have
            // deconfigured the line at the link's loss: the address and the
            // default as it had them, once the carrier is back.
            m.wait_for(
                "A's carrier",
                Duration::from_secs(10),
                Duration::from_millis(200),
                || Ok((m.sh("cat /sys/class/net/wanx/carrier")?.trim() == "1").then_some(())),
            )?;
            m.sh(&format!(
                "ip addr replace {address} dev wanx && ip route replace default via {gateway} dev wanx metric 100"
            ))?;
            let s = m.wait_for(
                "the uplink follows its device's new name",
                Duration::from_secs(30),
                Duration::from_millis(500),
                || {
                    let s = guest_status(m)?;
                    let a = s["uplinks"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .find(|u| u["name"] == "a")
                        .cloned();
                    Ok(a.filter(|a| a["interface"] == "wanx").map(|_| s))
                },
            )?;
            eprintln!(
                "{}: followed in {:?}: {}",
                m.name(),
                renamed.elapsed(),
                s["uplinks"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|u| u["name"] == "a")
                    .map(ToString::to_string)
                    .unwrap_or_default()
            );
            balancing(m, &["wanb", "wanx"], "after the rename")?;
            let table = m.sh("nft list table inet polywan")?;
            ensure!(
                table.contains("\"wanx\"") && !table.contains("\"wana\""),
                "the table names the new name only"
            );
            Ok(())
        },
    );
}

/// Uplink `name`'s entry in a status document (null when absent).
fn uplink_entry(s: &serde_json::Value, name: &str) -> serde_json::Value {
    s["uplinks"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|u| u["name"] == name)
        .cloned()
        .unwrap_or_default()
}

/// Uplink `name`'s paths in a status document: each family's readiness
/// and reason.
fn paths_of(s: &serde_json::Value, name: &str) -> Vec<(String, bool, String)> {
    s["paths"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["uplink"] == name)
        .map(|p| {
            (
                p["family"].as_str().unwrap_or_default().to_owned(),
                p["ready"] == true,
                p["reason"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

/// Whether uplink `name` has paths and none is ready.
fn none_ready(s: &serde_json::Value, name: &str) -> bool {
    let p = paths_of(s, name);
    !p.is_empty() && p.iter().all(|(_, ready, _)| !ready)
}

/// Whether every path of uplink `name` is not ready with `reason`.
fn not_ready_with(s: &serde_json::Value, name: &str, reason: &str) -> bool {
    let p = paths_of(s, name);
    !p.is_empty() && p.iter().all(|(_, ready, r)| !ready && r == reason)
}

/// The findings of `code` in a status document: (object name, summary,
/// detail).
fn findings_full(s: &serde_json::Value, code: &str) -> Vec<(String, String, String)> {
    let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_owned();
    s["findings"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| f["code"] == code)
        .map(|f| (text(&f["object"]["name"]), text(&f["summary"]), text(&f["detail"])))
        .collect()
}

/// Waits up to `bound` for a status that `cond` accepts; the last one's
/// uplinks, paths and findings in the error.
fn status_where(
    m: &Machine,
    what: &str,
    bound: Duration,
    cond: impl Fn(&serde_json::Value) -> bool,
) -> Result<serde_json::Value> {
    let last = std::cell::RefCell::new(serde_json::Value::Null);
    m.wait_for(what, bound, Duration::from_millis(500), || {
        let s: ServiceStatus = m.op("installed.status", &())?;
        let Some(s) = s.status else { return Ok(None) };
        let ok = cond(&s);
        *last.borrow_mut() = s.clone();
        Ok(ok.then_some(s))
    })
    .with_context(|| {
        let s = last.borrow();
        format!(
            "the last status: uplinks {}, paths {}, findings {}",
            s["uplinks"], s["paths"], s["findings"]["entries"]
        )
    })
}

/// The successful offload retirements since the start, all causes.
fn retirements(s: &serde_json::Value) -> u64 {
    s["offload"]["retirements"]["by_cause"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(_, n)| n.as_u64())
        .sum()
}

/// Line A's IPv4 address (as `ADDRESS/LEN`) and gateway on `dev`.
fn ipv4_line(m: &Machine, dev: &str) -> Result<(String, String)> {
    let gateway = m
        .sh(&format!(
            "ip -4 route show default dev {dev} | awk '{{print $3; exit}}'"
        ))?
        .trim()
        .to_owned();
    let address = m
        .sh(&format!(
            "ip -4 -o addr show dev {dev} scope global | awk '{{print $4; exit}}'"
        ))?
        .trim()
        .to_owned();
    ensure!(
        !gateway.is_empty() && !address.is_empty(),
        "{dev}'s IPv4 address and gateway"
    );
    Ok((address, gateway))
}

/// Line A carried by `dev`, an adapter the machine's network manager does
/// not configure (plugged in or renamed): IPv6 by the provider's Router
/// Advertisements (`accept_ra` 2 on a router, addresses generated by the
/// kernel: an adapter renamed to wana was found with `addr_gen_mode` 1 and
/// no address from the advertised prefix, set so by something else than
/// PolyWAN, which never writes these settings; the cause is not measured),
/// the IPv4 address and default as A's DHCP client had them, set by the
/// test.
fn carry_line_a(m: &Machine, dev: &str, (address, gateway): &(String, String)) -> Result<()> {
    m.sh(&format!(
        "sysctl -qw net.ipv6.conf.{dev}.accept_ra=2 net.ipv6.conf.{dev}.addr_gen_mode=0 \
         net.ipv6.conf.{dev}.autoconf=1 && ip link set {dev} up"
    ))?;
    m.wait_for(
        &format!("{dev}'s carrier"),
        Duration::from_secs(10),
        Duration::from_millis(200),
        || Ok((m.sh(&format!("cat /sys/class/net/{dev}/carrier"))?.trim() == "1").then_some(())),
    )?;
    m.sh(&format!(
        "ip addr replace {address} dev {dev} && ip route replace default via {gateway} dev {dev} metric 100"
    ))?;
    Ok(())
}

/// Starts a watcher in the guest: the time (seconds since the epoch) at
/// which the first line of `command`'s output matching the shell pattern
/// `glob` was read, written to `/tmp/<label>.time` with the line (only on
/// a match), `command` then ended. Lines are read by the shell, which
/// forks only at the match. Listening once this returns.
fn first_line_watch(m: &Machine, label: &str, command: &str, glob: &str) -> Result<()> {
    let t = format!("/tmp/{label}");
    m.sh(&format!(
        "rm -f {t}.time {t}.line {t}.fifo && mkfifo {t}.fifo && cat > {t}.sh <<'EOS'\n\
         {command} > {t}.fifo & producer=$!\n\
         while IFS= read -r l; do\n\
         case \"$l\" in {glob}) date +%s.%N > {t}.at; printf '%s\\n' \"$l\" > {t}.line; mv {t}.at {t}.time; break;; esac\n\
         done < {t}.fifo\n\
         kill $producer\n\
         EOS\n\
         setsid -f sh {t}.sh < /dev/null > /dev/null 2>&1; sleep 1"
    ))?;
    Ok(())
}

/// The time [`first_line_watch`] wrote, waited for up to 10 s.
fn first_line_at(m: &Machine, label: &str) -> Result<f64> {
    m.wait_for(
        &format!("the watcher {label}"),
        Duration::from_secs(10),
        Duration::from_millis(200),
        || {
            let t = m.sh(&format!("cat /tmp/{label}.time 2>/dev/null || true"))?;
            Ok(t.trim().parse::<f64>().ok())
        },
    )
}

/// PolyWAN's configuration with the kill switch on (an absent overlay
/// declared) for uplinks A and B, A identified as `a_identity` says (a
/// line such as `permanent_mac = "…"`), both families.
fn identity_config(a_identity: &str, extra: &str) -> String {
    testbed::polywan::config(
        &[UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B)],
        &Family::ALL,
        &HealthSpec::fast(),
        "overlay_kill_switch = true",
        &format!("[[overlay]]\ninterface = \"wg9\"\n{extra}"),
    )
    .replace("interface = \"wana\"", a_identity)
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn as79_permanent_mac_uplink_plugged_cloned_and_replaced() {
    // AS-82's runtime identity cases with hot-plugged adapters, and AS-79's
    // appearance (FR-DISC-1, FR-FW-5, IMPL-5), the release build with the
    // kill switch on (an absent overlay declared) and offload as configured
    // by default. Line A moves to an adapter of its own (a spare NIC on A's
    // VLAN, whose peer is provider A), identified by `permanent_mac`; wana
    // is taken down and its addresses removed. The adapter's addressing is
    // the test's (A's address and default as the DHCP client had them; IPv6
    // by the provider's advertisements), standing for a client the
    // distribution's manager would start for a known name.
    // - Absent at startup: a's paths not ready (`interface_removed`), none
    //   seen; plugged in: the table names it before its path's route is
    //   installed (both watched in the guest), offload retired, balanced.
    // - A clone plugged in beside it (a second NIC with the same address,
    //   on a spare VLAN): neither used (`identity_conflict` naming both),
    //   until the clone is unplugged.
    // - Unplugged (`interface_removed`, seen) and plugged into another slot,
    //   which gives it another name: followed under the new name.
    // - Replaced by another adapter in that slot (its name, another
    //   permanent address): a has no device, the hint names the new adapter
    //   with its permanent address, also after a restart and a reboot (the
    //   manifest's last matched name).
    each_where(
        "as79_permanent_mac_uplink_plugged_cloned_and_replaced",
        |c| c.hotplug && c.mode == Mode::Router && c.lines == Manager::Ifupdown,
        |m, c| {
            install_polywan(m, c)?;
            let slots = m.hotplug_slots().to_vec();
            ensure!(slots.len() >= 2, "two hot-plug slots needed: {slots:?}");
            // The names the slots give (slot-dependent, whatever the NIC).
            let mut names = Vec::new();
            for slot in &slots[..2] {
                names.push(m.plug(slot, &Nic::spare(5))?);
                m.unplug(slot)?;
            }
            let (n1, n2) = (names[0].clone(), names[1].clone());
            ensure!(n1 != n2, "both slots give {n1}");
            let line = ipv4_line(m, "wana")?;
            m.sh("ip link set wana down && ip addr flush dev wana")?;
            let adapter = Nic {
                mac: Nic::spare(0).mac,
                vlan: 11,
            };
            let config = identity_config(&format!("permanent_mac = \"{}\"", adapter.mac_lower()), "");
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            // Absent at startup.
            let s = status_where(m, "a without a device, none seen", Duration::from_secs(30), |s| {
                let a = uplink_entry(s, "a");
                a["unmatched"] == "no_device" && a["seen"] == false && not_ready_with(s, "a", "interface_removed")
            })?;
            ensure!(uplink_entry(&s, "a")["interface"].is_null(), "no name while unmatched");
            balancing(m, &["wanb"], "with a absent")?;
            let before = retirements(&guest_status(m)?);
            // Plugged in.
            first_line_watch(m, "named", "nft monitor", &format!("*'\"{n1}\"'*"))?;
            first_line_watch(m, "routed", "ip monitor route", &format!("*'dev {n1} '*'table 1001'*"))?;
            ensure!(m.plug(&slots[0], &adapter)? == n1, "the adapter's name in {}", slots[0]);
            carry_line_a(m, &n1, &line)?;
            balancing(m, &[n1.as_str(), "wanb"], "with the adapter plugged in")?;
            // Two readers scheduled independently: a measurement of the order
            // (the correctness of the barrier is
            // `vm_name_taken_over_while_applications_fail`'s).
            let (named, routed) = (first_line_at(m, "named")?, first_line_at(m, "routed")?);
            let s = guest_status(m)?;
            let a = uplink_entry(&s, "a");
            ensure!(
                a["interface"] == n1.as_str() && a["device"]["permanent_address"] == adapter.mac_lower().as_str(),
                "{a}"
            );
            // Where offload is active (debian12-k6127 counted no retirement).
            ensure!(
                s["offload"]["state"] != "active" || retirements(&s) > before,
                "offload retired at the adapter's appearance: {}",
                s["offload"]["retirements"]
            );
            eprintln!(
                "{}: plugged in as {n1}: named {:.0} ms before its route; offload {}, retirements {}",
                m.name(),
                (routed - named) * 1000.0,
                s["offload"]["state"],
                s["offload"]["retirements"]
            );
            // A clone beside it.
            let clone = Nic {
                mac: adapter.mac.clone(),
                vlan: Nic::spare(1).vlan,
            };
            ensure!(m.plug(&slots[1], &clone)? == n2, "the clone's name in {}", slots[1]);
            let s = status_where(m, "a in an identity conflict", Duration::from_secs(10), |s| {
                let a = uplink_entry(s, "a");
                a["unmatched"] == ::polywan::doc::Code::IdentityConflict.as_str()
                    && not_ready_with(s, "a", ::polywan::doc::Code::IdentityConflict.as_str())
            })?;
            ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::IdentityConflict);
            let a = uplink_entry(&s, "a");
            let mut conflicting: Vec<String> = a["conflicting"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            conflicting.sort();
            let mut both = vec![n1.clone(), n2.clone()];
            both.sort();
            ensure!(conflicting == both, "{a}");
            let found = findings_full(&s, ::polywan::doc::Code::IdentityConflict.as_str());
            ensure!(
                found
                    .iter()
                    .any(|(o, summary, _)| o == "a" && summary.contains(&n1) && summary.contains(&n2)),
                "{found:?}"
            );
            m.unplug(&slots[1])?;
            balancing(m, &[n1.as_str(), "wanb"], "with the clone unplugged")?;
            // Unplugged, then into the other slot. The paths' `reason`
            // follows the current cause once the device is gone, after the
            // carrier's loss the kernel reports first.
            m.unplug(&slots[0])?;
            let s = status_where(m, "a without a device, seen", Duration::from_secs(10), |s| {
                let a = uplink_entry(s, "a");
                a["unmatched"] == "no_device" && a["seen"] == true && not_ready_with(s, "a", "interface_removed")
            })?;
            eprintln!("{}: unplugged: a's paths {:?}", m.name(), paths_of(&s, "a"));
            ensure!(m.plug(&slots[1], &adapter)? == n2, "the adapter's name in {}", slots[1]);
            carry_line_a(m, &n2, &line)?;
            balancing(m, &[n2.as_str(), "wanb"], "with the adapter in the other slot")?;
            // Replaced by another adapter, which gets its name.
            m.unplug(&slots[1])?;
            let other = Nic {
                mac: Nic::spare(1).mac,
                vlan: 11,
            };
            ensure!(
                m.plug(&slots[1], &other)? == n2,
                "the replacement's name in {}",
                slots[1]
            );
            let hinted = |m: &Machine, when: &str| -> Result<()> {
                let s = status_where(
                    m,
                    &format!("the replacement hinted {when}"),
                    Duration::from_secs(30),
                    |s| {
                        findings_full(s, ::polywan::doc::Code::IdentityHintReplacedDevice.as_str())
                            .iter()
                            .any(|(o, summary, detail)| {
                                o == "a" && summary.contains(&n2) && detail.contains(&other.mac_lower())
                            })
                    },
                )?;
                ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::IdentityHintReplacedDevice);
                let a = uplink_entry(&s, "a");
                ensure!(
                    a["unmatched"] == "no_device" && none_ready(&s, "a"),
                    "{when}: the hint is never a match: {a}"
                );
                Ok(())
            };
            hinted(m, "at once")?;
            m.sh(&format!("systemctl restart {}", testbed::installed::UNIT))?;
            hinted(m, "after a restart")?;
            m.reboot()?;
            fixture_back(m, "after the reboot")?;
            hinted(m, "after a reboot")?;
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_identity_hints_and_one_device_named_twice() {
    // AS-82's cases without hot-plug (FR-DISC-1), the release build:
    // - One device named twice: a by `interface = "wana"`, a third uplink c
    //   by wana's permanent address. At startup neither uses it
    //   (`identity_conflict` naming the device and both blocks, in the
    //   status and in online `check-config`, which accepts the file); then,
    //   with a named `wanz`, c matches wana until a rename to wanz makes
    //   the same conflict at runtime, and a rename back ends it.
    // - A bond that takes wana in inherits its address as its current one:
    //   with a identified by wana's permanent address, a keeps wana, the
    //   bond's port, reported by `interface_is_port` naming the bond (in the
    //   status and online `check-config`), no hint; the bond is never
    //   matched, and the finding clears when the bond goes.
    // - A device given the configured permanent address of an absent
    //   adapter as its current address (a bridge): named as a hint
    //   (`identity_hint_inherited_address`), never matched, cleared when it
    //   goes.
    each_where(
        "vm_identity_hints_and_one_device_named_twice",
        |c| c.mode == Mode::Router && c.lines == Manager::Ifupdown,
        |m, c| {
            install_polywan(m, c)?;
            let mac = Nic::router(11).mac_lower();
            let with_c = |a: &str| {
                testbed::polywan::config(
                    &[UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B)],
                    &Family::ALL,
                    &HealthSpec::fast(),
                    "",
                    &format!(
                        "[[uplink]]\nname = \"c\"\npermanent_mac = \"{mac}\"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\nnat = \"masquerade\"\n"
                    ),
                )
                .replace("interface = \"wana\"", &format!("interface = \"{a}\""))
            };
            let conflict = |s: &serde_json::Value, device: &str| {
                ["a", "c"].iter().all(|u| {
                    let e = uplink_entry(s, u);
                    e["unmatched"] == CONFLICT.as_str()
                        && e["conflicting"] == serde_json::json!([device])
                        && none_ready(s, u)
                }) && findings_full(s, CONFLICT.as_str())
                    .iter()
                    .filter(|(o, summary, _)| {
                        (o == "a" || o == "c")
                            && summary.contains(&format!("the device {device} is named by"))
                            && summary.contains("uplink a")
                            && summary.contains("uplink c")
                    })
                    .count()
                    == 2
            };
            m.op::<_, ()>(
                "installed.configure",
                &Configure {
                    config: with_c("wana"),
                    enable: true,
                },
            )?;
            // At startup the paths' first reason is the conflict; later the
            // `reason` of a path that stays not ready follows the current
            // cause.
            let s = status_where(
                m,
                "a and c in conflict over wana at startup",
                Duration::from_secs(30),
                |s| {
                    conflict(s, "wana")
                        && not_ready_with(s, "a", CONFLICT.as_str())
                        && not_ready_with(s, "c", CONFLICT.as_str())
                },
            )?;
            ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::IdentityConflict);
            balancing(m, &["wanb"], "with wana named twice")?;
            let out = m.sh("polywan check-config --json; true")?;
            let answer: serde_json::Value =
                serde_json::from_str(out.trim()).with_context(|| format!("check-config: {out}"))?;
            ensure!(answer["result"] == "accepted", "check-config accepts it: {answer}");
            let named = findings_of(&answer, CONFLICT.as_str());
            ensure!(
                named.contains(&"a".to_owned()) && named.contains(&"c".to_owned()),
                "online check-config reports both: {answer}"
            );
            ::polywan::doc::testing::expect_code(&answer, ::polywan::doc::Code::IdentityConflict);
            // The same conflict by a rename at runtime.
            m.op::<_, ()>(
                "installed.configure",
                &Configure {
                    config: with_c("wanz"),
                    enable: true,
                },
            )?;
            status_where(m, "c matches wana, a has no device", Duration::from_secs(30), |s| {
                uplink_entry(s, "c")["device"]["name"] == "wana" && uplink_entry(s, "a")["unmatched"] == "no_device"
            })?;
            m.sh("ip link set wana down && ip link set wana name wanz && ip link set wanz up")?;
            let s = status_where(
                m,
                "a and c in conflict over wanz after the rename",
                Duration::from_secs(10),
                // a, without a device until then, now shows the conflict.
                |s| conflict(s, "wanz") && not_ready_with(s, "a", CONFLICT.as_str()),
            )?;
            ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::IdentityConflict);
            m.sh("ip link set wanz down && ip link set wanz name wana && ip link set wana up")?;
            status_where(m, "c matches wana again", Duration::from_secs(10), |s| {
                uplink_entry(s, "c")["device"]["name"] == "wana" && findings_full(s, CONFLICT.as_str()).is_empty()
            })?;
            // A bond that inherits wana's address.
            let config = testbed::polywan::config(
                &[UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B)],
                &Family::ALL,
                &HealthSpec::fast(),
                "",
                "",
            )
            .replace("interface = \"wana\"", &format!("permanent_mac = \"{mac}\""));
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            status_where(m, "a matches wana", Duration::from_secs(30), |s| {
                uplink_entry(s, "a")["device"]["name"] == "wana"
            })?;
            const PORT: ::polywan::doc::Code = ::polywan::doc::Code::InterfaceIsPort;
            const CONFLICT: ::polywan::doc::Code = ::polywan::doc::Code::IdentityConflict;
            const INHERITED: ::polywan::doc::Code = ::polywan::doc::Code::IdentityHintInheritedAddress;
            // On debian13-server a new bond kept an address of its own after
            // the enslaving (measured; systemd-udev's MACAddressPolicy is the
            // likely cause, not verified): the adapter's address is set on
            // it, as an administrator may.
            m.sh(&format!(
                "ip link add bond0 address {mac} type bond mode active-backup && ip link set wana down && \
                 ip link set wana master bond0 && ip link set bond0 up"
            ))?;
            let current = m.sh("cat /sys/class/net/bond0/address")?;
            ensure!(
                current.trim() == mac,
                "bond0's current address {current:?}, wana's {mac}"
            );
            let s = status_where(m, "a's device reported as bond0's port", Duration::from_secs(10), |s| {
                findings_full(s, PORT.as_str()).iter().any(|(o, summary, detail)| {
                    o == "a"
                        && summary.contains("names wana, which is a port of bond0")
                        && detail.starts_with("Identify bond0 instead")
                })
            })?;
            ::polywan::doc::testing::expect_code(&s, PORT);
            ensure!(
                findings_full(&s, INHERITED.as_str()).is_empty(),
                "a matched port is no hint: {s}"
            );
            let a = uplink_entry(&s, "a");
            ensure!(a["device"]["name"] == "wana", "the bond is never matched: {a}");
            // A warning leaves check-config successful.
            let out = m.sh("polywan check-config --json")?;
            let answer: serde_json::Value =
                serde_json::from_str(out.trim()).with_context(|| format!("check-config: {out}"))?;
            ::polywan::doc::testing::expect_code(&answer, PORT);
            ensure!(
                findings_of(&answer, PORT.as_str()).contains(&"a".to_owned()),
                "online check-config reports it: {answer}"
            );
            m.sh("ip link set wana nomaster && ip link del bond0")?;
            status_where(m, "the port finding cleared", Duration::from_secs(10), |s| {
                findings_full(s, PORT.as_str()).is_empty()
            })?;
            // An absent adapter's address on a bridge.
            let spare = Nic::spare(0).mac_lower();
            let config = testbed::polywan::config(
                &[UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B)],
                &Family::ALL,
                &HealthSpec::fast(),
                "",
                "",
            )
            .replace("interface = \"wana\"", &format!("permanent_mac = \"{spare}\""));
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            status_where(m, "a without a device", Duration::from_secs(30), |s| {
                uplink_entry(s, "a")["unmatched"] == "no_device"
            })?;
            m.sh(&format!(
                "ip link add br9 address {spare} type bridge && ip link set br9 up"
            ))?;
            let s = status_where(m, "br9 hinted", Duration::from_secs(10), |s| {
                findings_full(s, INHERITED.as_str()).iter().any(|(o, summary, detail)| {
                    o == "br9" && summary.contains(&spare) && detail.contains("interface = \"br9\"")
                })
            })?;
            ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::IdentityHintInheritedAddress);
            ensure!(
                uplink_entry(&s, "a")["unmatched"] == "no_device",
                "the bridge is never matched: {s}"
            );
            m.sh("ip link del br9")?;
            status_where(m, "the hint cleared", Duration::from_secs(10), |s| {
                findings_full(s, INHERITED.as_str()).is_empty()
            })?;
            Ok(())
        },
    );
}

/// The kill switch's rejections of devices in an identity conflict in the
/// output stage (`ks_output_conflict_ipv4`), in packets; none without the
/// counter.
fn conflict_rejections(m: &Machine) -> Result<Option<u64>> {
    let out = m.sh("nft list counter inet polywan ks_output_conflict_ipv4 2>/dev/null; true")?;
    Ok(out
        .split_whitespace()
        .skip_while(|w| *w != "packets")
        .nth(1)
        .and_then(|n| n.parse().ok()))
}

/// The router's pings to `gateway` (three, one second each): the replies
/// received, and ping's output; an error unless ping sent all three (its
/// summary read).
fn pings(m: &Machine, gateway: &str) -> Result<(u32, String)> {
    let out = m.sh(&format!("ping -n -c 3 -W 1 {gateway} 2>&1; true"))?;
    let summary = out.lines().find(|l| l.contains("transmitted")).map(|l| {
        l.split(',')
            .map(|p| p.split_whitespace().next().and_then(|n| n.parse::<u32>().ok()))
            .collect::<Vec<_>>()
    });
    match summary.as_deref() {
        Some([Some(3), Some(received), ..]) => Ok((*received, out)),
        _ => bail!("ping to {gateway} did not send three packets:\n{out}"),
    }
}

/// The router's traffic to provider A's gateway, an on-link destination
/// through wana while `devices` are in an identity conflict: no reply
/// (checked first, so that a build without the guard fails on the leak
/// itself), then the kill switch's conflict chain as the cause (its
/// counter grows) and the set of conflicted devices naming `devices`.
fn conflict_guarded(m: &Machine, gateway: &str, devices: &[&str], when: &str) -> Result<()> {
    let before = conflict_rejections(m)?;
    let (received, out) = pings(m, gateway)?;
    ensure!(
        received == 0,
        "{when}: the router's pings to {gateway} through wana leave (received {received}):\n{out}"
    );
    let after = conflict_rejections(m)?;
    ensure!(
        matches!((before, after), (Some(b), Some(a)) if a >= b + 3),
        "{when}: the conflict chain rejected the pings (counter {before:?} -> {after:?}):\n{out}"
    );
    // The rejection recorded for wana, the gateway and ICMP (FR-KS-9's
    // per-destination record of the output stage).
    let records = m.sh("nft list set inet polywan rejected_output_v4_proto")?;
    ensure!(
        records.contains(&format!("\"wana\" . {gateway} . icmp")),
        "{when}: the rejection recorded for wana, {gateway} and ICMP:\n{records}"
    );
    let set = m.sh("nft list set inet polywan conflicted")?;
    for d in devices {
        ensure!(
            set.contains(&format!("\"{d}\"")),
            "{when}: {d} in the conflicted set:\n{set}"
        );
    }
    eprintln!(
        "{}: {when}: pings rejected, conflict rejections {before:?} -> {after:?}",
        m.name()
    );
    Ok(())
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_identity_conflicts_stay_under_the_kill_switch() {
    // FR-KS-1, FR-DISC-1: the release build, the kill switch on
    // (an absent overlay declared): a device that matches a declared
    // uplink's identity while it is in a conflict stays a declared uplink
    // for the kill switch. The router's traffic to provider A's gateway
    // (an on-link destination, which the kill switch blocks) through wana:
    // - one device named twice (a by `interface = "wana"`, a third uplink
    //   c by wana's permanent address): rejected by the conflict chain;
    // - two devices with one permanent address (a by wana's permanent
    //   address, a hot-plugged NIC given the same address, on another
    //   VLAN): both in the set, wana's traffic rejected.
    // The finding says the kill switch blocks the devices, `warning`. The
    // control run (a build before the fix) lets the pings through.
    each_where(
        "vm_identity_conflicts_stay_under_the_kill_switch",
        |c| c.hotplug && c.mode == Mode::Router && c.lines == Manager::Ifupdown,
        |m, c| {
            install_polywan(m, c)?;
            let mac = Nic::router(11).mac_lower();
            let (_, gateway) = ipv4_line(m, "wana")?;
            // The gateway answers the router while the kill switch is off,
            // so that a silent one later is the guard's doing.
            let (received, out) = pings(m, &gateway)?;
            ensure!(
                received > 0,
                "provider A's gateway {gateway} answers before the conflict:\n{out}"
            );
            // One device named twice.
            let config = identity_config(
                "interface = \"wana\"",
                &format!(
                    "[[uplink]]\nname = \"c\"\npermanent_mac = \"{mac}\"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\nnat = \"masquerade\"\n"
                ),
            );
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            // The conflict first, the guard (the leak checked first), then
            // the finding's texts: a build without the guard fails on the
            // leak itself.
            status_where(m, "a and c in conflict over wana", Duration::from_secs(30), |s| {
                findings_with(s, CONFLICT.as_str()).len() == 2
            })?;
            conflict_guarded(m, &gateway, &["wana"], "wana named twice")?;
            let s = status_where(m, "the finding says wana is guarded", Duration::from_secs(10), |s| {
                findings_with(s, CONFLICT.as_str()).iter().all(|f| {
                    f["severity"] == "warning"
                        && f["detail"]
                            .as_str()
                            .is_some_and(|d| d.contains("The kill switch blocks all traffic through wana"))
                })
            })?;
            ::polywan::doc::testing::expect_code(&s, CONFLICT);
            // Two devices with one permanent address.
            let slots = m.hotplug_slots().to_vec();
            ensure!(!slots.is_empty(), "a hot-plug slot needed");
            let twin = Nic {
                mac: Nic::router(11).mac,
                vlan: 13,
            };
            let config = identity_config(&format!("permanent_mac = \"{mac}\""), "");
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            status_where(m, "a matches wana", Duration::from_secs(30), |s| {
                uplink_entry(s, "a")["device"]["name"] == "wana"
            })?;
            let name = m.plug(&slots[0], &twin)?;
            m.sh(&format!("ip link set {name} up"))?;
            status_where(m, "wana and its twin in conflict", Duration::from_secs(30), |s| {
                findings_with(s, CONFLICT.as_str())
                    .iter()
                    .any(|f| f["object"]["name"] == "a")
            })?;
            conflict_guarded(m, &gateway, &["wana", name.as_str()], "two devices with wana's address")?;
            let s = status_where(m, "the finding says both are guarded", Duration::from_secs(10), |s| {
                findings_with(s, CONFLICT.as_str()).iter().any(|f| {
                    f["object"]["name"] == "a"
                        && f["severity"] == "warning"
                        && f["detail"].as_str().is_some_and(|d| {
                            d.contains("The kill switch blocks all traffic through")
                                && d.contains("wana")
                                && d.contains(name.as_str())
                        })
                })
            })?;
            ::polywan::doc::testing::expect_code(&s, CONFLICT);
            m.unplug(&slots[0])?;
            status_where(m, "a back on wana", Duration::from_secs(30), |s| {
                uplink_entry(s, "a")["device"]["name"] == "wana" && findings_with(s, CONFLICT.as_str()).is_empty()
            })?;
            Ok(())
        },
    );
}

const CONFLICT: ::polywan::doc::Code = ::polywan::doc::Code::IdentityConflict;

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_a_conflict_a_downlink_shares_is_degraded_under_the_kill_switch() {
    // The exception (FR-KS-1, identity_conflict's
    // severity), the release build: a device that a downlink also names
    // (a by `interface = "wana"`, a second downlink by wana's permanent
    // address) is not guarded: with the kill switch on the finding is
    // `degraded` and says so, the set of conflicted devices does not name
    // wana; a reload that turns the kill switch off makes it a `warning`,
    // one that turns it on again `degraded` (the identification's devices
    // unchanged across both reloads). The control run (a
    // build without this refresh) keeps the severity across the reloads.
    each_where(
        "vm_a_conflict_a_downlink_shares_is_degraded_under_the_kill_switch",
        |c| c.mode == Mode::Router && c.lines == Manager::Ifupdown,
        |m, c| {
            install_polywan(m, c)?;
            let mac = Nic::router(11).mac_lower();
            let downlink = format!("[[downlink]]\npermanent_mac = \"{mac}\"\n");
            let on = identity_config("interface = \"wana\"", &downlink);
            let off = on.replace("overlay_kill_switch = true", "overlay_kill_switch = false");
            ensure!(off != on, "the kill switch's line in the configuration");
            let unguarded = |f: &serde_json::Value| {
                f["detail"]
                    .as_str()
                    .is_some_and(|d| d.contains("The kill switch does not guard wana, which a downlink also names"))
            };
            // One finding per claimant: uplink a and the downlink (named
            // by its identity, wana's permanent address).
            let claimants = |s: &serde_json::Value| {
                let f = findings_with(s, CONFLICT.as_str());
                let mut objects: Vec<(String, String)> = f
                    .iter()
                    .map(|f| {
                        (
                            f["object"]["kind"].as_str().unwrap_or_default().to_owned(),
                            f["object"]["name"].as_str().unwrap_or_default().to_owned(),
                        )
                    })
                    .collect();
                objects.sort();
                (objects
                    == [
                        ("downlink".to_owned(), mac.clone()),
                        ("uplink".to_owned(), "a".to_owned()),
                    ])
                .then_some(f)
            };
            let degraded = |s: &serde_json::Value| {
                claimants(s).is_some_and(|f| f.iter().all(|f| f["severity"] == "degraded" && unguarded(f)))
            };
            let warning = |s: &serde_json::Value| {
                claimants(s).is_some_and(|f| f.iter().all(|f| f["severity"] == "warning" && !unguarded(f)))
            };
            m.op::<_, ()>(
                "installed.configure",
                &Configure {
                    config: on.clone(),
                    enable: true,
                },
            )?;
            let s = status_where(
                m,
                "the shared device degraded at startup",
                Duration::from_secs(30),
                degraded,
            )?;
            ::polywan::doc::testing::expect_code(&s, CONFLICT);
            let set = m.sh("nft list set inet polywan conflicted")?;
            ensure!(!set.contains("\"wana\""), "wana is not guarded:\n{set}");
            type Want<'a> = &'a dyn Fn(&serde_json::Value) -> bool;
            let steps: [(&String, &str, Want); 2] = [
                (&off, "a warning after the kill switch is turned off", &warning),
                (&on, "degraded after the kill switch is turned on again", &degraded),
            ];
            for (config, what, want) in steps {
                write_guest_config(m, config)?;
                let answer = guest_reload(m)?;
                ensure!(answer["result"] == "applied", "{what}: the reload: {answer}");
                status_where(m, what, Duration::from_secs(10), want)?;
            }
            Ok(())
        },
    );
}

/// A `firewall.nft_path` wrapper, `/usr/local/sbin/polywan-test-nft`: every
/// `nft -f` (PolyWAN's applications) fails while `/run/polywan-test-nft-fail`
/// exists, the rest runs `nft`.
fn nft_wrapper(m: &Machine) -> Result<()> {
    let nft = m.sh("command -v nft")?.trim().to_owned();
    m.sh(&format!(
        "cat > /usr/local/sbin/polywan-test-nft <<'EOS'\n#!/bin/sh\n\
         # polywan-testbed: PolyWAN's table applications fail while the file exists.\n\
         if [ -e /run/polywan-test-nft-fail ]; then\n  for a in \"$@\"; do [ \"$a\" = -f ] && {{ echo injected failure >&2; exit 1; }}; done\nfi\n\
         exec {nft} \"$@\"\nEOS\nchmod 0755 /usr/local/sbin/polywan-test-nft"
    ))?;
    Ok(())
}

/// PolyWAN's flowtable as `nft list` prints it, empty without one.
fn polywan_flowtable(m: &Machine) -> Result<String> {
    m.sh("nft list flowtable inet polywan ofl_ft 2>/dev/null || true")
}

/// What the daemon's log since `since` says about its table being changed
/// by a third party or the kill switch compromised (AS-82's takeover).
fn takeover_reports(m: &Machine, since: &str) -> Result<Vec<String>> {
    Ok(daemon_log(m, since)?
        .lines()
        .filter(|l| l.contains("third party") || l.contains("compromised"))
        .map(str::to_owned)
        .collect())
}

/// What [`take_over_wana`] leaves: the hot-plug slots, A's IPv4 line, the
/// adapter that took the name and the time of the renames (seconds since
/// the epoch).
struct Takeover {
    slots: Vec<String>,
    line: (String, String),
    adapter: Nic,
    since: String,
    /// The kernel's flowtable listed wana before the renames (offload
    /// active on this target).
    offloaded: bool,
}

/// AS-82's name taken over: PolyWAN installed with a identified by
/// `interface = "wana"`, the kill switch on (an absent overlay declared)
/// and its applications through [`nft_wrapper`] (failing from now on with
/// `fail`); wana renamed away (wanq, its addresses removed) and an adapter
/// plugged into the first hot-plug slot (on A's VLAN) renamed to wana,
/// carrying line A.
fn take_over_wana(m: &mut Machine, c: &Capabilities, fail: bool) -> Result<Takeover> {
    install_polywan(m, c)?;
    let slots = m.hotplug_slots().to_vec();
    ensure!(!slots.is_empty(), "a hot-plug slot needed");
    nft_wrapper(m)?;
    let config = identity_config(
        "interface = \"wana\"",
        "[firewall]\nnft_path = \"/usr/local/sbin/polywan-test-nft\"\n",
    );
    m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
    balancing(m, &["wana", "wanb"], "through the wrapper")?;
    let line = ipv4_line(m, "wana")?;
    let adapter = Nic {
        mac: Nic::spare(3).mac,
        vlan: 11,
    };
    let plugged = m.plug(&slots[0], &adapter)?;
    let offloaded = polywan_flowtable(m)?
        .split(|c: char| !c.is_alphanumeric())
        .any(|w| w == "wana");
    if fail {
        m.sh("touch /run/polywan-test-nft-fail")?;
    }
    let since = m.sh("date +%s")?.trim().to_owned();
    m.sh(&format!(
        "ip link set wana down && ip link set wana name wanq && ip addr flush dev wanq && ip link set {plugged} name wana"
    ))?;
    carry_line_a(m, "wana", &line)?;
    Ok(Takeover {
        slots,
        line,
        adapter,
        since,
        offloaded,
    })
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_identity_of_a_name_taken_over_and_a_plugged_downlink() {
    // AS-82's name taken over and AS-53's runtime case (FR-DISC-1, FR-FW-5,
    // FR-CFG-12), with hot-plugged adapters, the release build, offload as
    // configured by default:
    // - a identified by `interface = "wana"`, the kill switch on (an absent
    //   overlay declared), its applications through a `firewall.nft_path`
    //   wrapper: wana renamed away (wanq) and a plugged adapter (on A's VLAN)
    //   renamed to wana: a follows the adapter (what the daemon reports
    //   about its table meanwhile is printed). The same with the table's
    //   applications failing is `vm_name_taken_over_while_applications_fail`.
    // - A downlink identified by `permanent_mac` (a spare NIC on the LAN's
    //   VLAN, which the LAN client is on; lan taken down and its addresses
    //   removed), named by a policy's `input_interface` that sends the LAN
    //   through B with `fallback = "block"`: unmatched while absent; once
    //   plugged in (given the LAN's addresses), matched and the policy
    //   routes the client's connections through B only.
    each_where(
        "vm_identity_of_a_name_taken_over_and_a_plugged_downlink",
        |c| c.hotplug && c.mode == Mode::Router && c.lines == Manager::Ifupdown,
        |m, c| {
            // A takeover as it normally goes: what the daemon reports about
            // its table meanwhile (the offload objects hook devices).
            let Takeover {
                slots,
                line,
                adapter,
                since,
                ..
            } = take_over_wana(m, c, false)?;
            balancing(m, &["wana", "wanb"], "on the adapter that took the name").with_context(|| {
                m.sh(
                    "ip -6 addr show dev wana; ip -6 route show dev wana; sysctl net.ipv6.conf.wana.accept_ra \
                     net.ipv6.conf.wana.addr_gen_mode net.ipv6.conf.wana.autoconf net.ipv6.conf.wana.disable_ipv6",
                )
                .unwrap_or_default()
            })?;
            let a = uplink_entry(&guest_status(m)?, "a");
            ensure!(
                a["device"]["permanent_address"] == adapter.mac_lower().as_str(),
                "a on the adapter: {a}"
            );
            let reported = takeover_reports(m, &since)?;
            eprintln!("MEASURE {}: a takeover reported {reported:?}", m.name());
            // A back on its own adapter.
            m.unplug(&slots[0])?;
            m.sh("ip link set wanq name wana")?;
            carry_line_a(m, "wana", &line)?;
            // A downlink plugged in. B in a lower tier than A, so that only
            // the policy sends the LAN's connections through B: A alone is
            // balanced, before and after the LAN's connections.
            let lan = Nic {
                mac: Nic::spare(2).mac,
                vlan: 14,
            };
            m.sh("ip link set lan down && ip addr flush dev lan")?;
            let config = testbed::polywan::config(
                &[UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B).priority(Some(2))],
                &Family::ALL,
                &HealthSpec::fast(),
                "",
                &format!(
                    "[[policy]]\nname = \"lan-via-b\"\ninput_interface = \"{}\"\nuplink = \"b\"\nfallback = \"block\"\n",
                    lan.mac_lower()
                ),
            )
            .replace("[[downlink]]\ninterface = \"lan\"", &format!("[[downlink]]\npermanent_mac = \"{}\"", lan.mac_lower()));
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            let s = status_where(m, "the downlink without a device", Duration::from_secs(30), |s| {
                s["downlinks"][0]["unmatched"] == "no_device"
            })?;
            ensure!(s["downlinks"][0]["seen"] == false, "{}", s["downlinks"]);
            let name = m.plug(&slots[0], &lan)?;
            m.sh(&format!(
                "ip link set {name} up && ip addr add {}/24 dev {name} && ip -6 addr add {}/64 dev {name} nodad",
                plan::LAN_ROUTER_V4,
                plan::LAN_ROUTER_V6
            ))?;
            balancing(m, &["wana"], "with B in the lower tier")?;
            status_where(m, "the downlink matched", Duration::from_secs(10), |s| {
                s["downlinks"][0]["device"]["name"] == name.as_str()
            })?;
            let table = m.sh("nft list table inet polywan")?;
            ensure!(
                table.contains(&format!("iifname \"{name}\"")),
                "the table matches what arrives from {name}"
            );
            // The client's neighbour entries for the router's addresses
            // point at lan's address until they are probed again.
            let traffic = m.wait_for(
                "the LAN's connections through B only",
                Duration::from_secs(60),
                Duration::from_secs(3),
                || {
                    let t: Vec<(Family, Vec<ConnResult>)> = m.op("vm.traffic", &Traffic { count: 8 })?;
                    let families: Vec<Family> = t.iter().map(|(f, _)| *f).collect();
                    let ok = families == Family::ALL
                        && t.iter().all(|(_, r)| {
                            r.len() == 8
                                && r.iter()
                                    .all(|c| c.outcome == Outcome::Ok && c.uplink() == Some(Uplink::B))
                        });
                    Ok(ok.then_some(t))
                },
            )?;
            balancing(m, &["wana"], "after the LAN's connections")?;
            eprintln!(
                "{}: the downlink {name}: {} families through B",
                m.name(),
                traffic.len()
            );
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_network_manager_clat_on_an_ipv6_only_line() {
    // AS-98's CLAT cases (FR-DISC-10, FR-ROUTE-11) with NetworkManager's
    // own CLAT, the release build: provider A made IPv6-only (its DHCPv4
    // replies and its own advertisements dropped, advertisements with a
    // PREF64 option sent instead), A's connection set to `ipv4.clat force`
    // with IPv4 by DHCP allowed to fail: NetworkManager gives wana its CLAT
    // address and an IPv4 default through IPv6. Lines A and B by
    // NetworkManager, both families configured:
    // - B with IPv4, kill switch off, then on: `clat_unsupported` for a's
    //   IPv4 naming b as the line IPv4 uses;
    // - B without IPv4 (its connection's IPv4 disabled), kill switch on:
    //   IPv4-only sites unreachable through a, no configuration remedy; off:
    //   the remedy (remove [uplink.ipv4]);
    // - IPv6 only configured: no `clat_unsupported`, no
    //   `family_not_enabled` for a.
    each_where(
        "vm_network_manager_clat_on_an_ipv6_only_line",
        |c| c.nm_clat,
        |m, c| {
            let host = c.mode == Mode::Host;
            install_fixture(m, &Spec::pairs(true, false, host))?;
            let i = install_package(m, c)?;
            m.op::<_, ()>("installed.require_fixture", &())?;
            let l: Configured = m.op(
                "lines.configure",
                &Lines {
                    manager: Manager::Nm,
                    uplinks: vec![Uplink::A, Uplink::B],
                    pppoe: Pppoe::None,
                    lan: !host,
                    wifi: false,
                },
            )?;
            eprintln!(
                "{}: {} ({}), lines {}",
                m.name(),
                i.version,
                i.method,
                l.names.join(", ")
            );
            let ispa = format!("{}ispa", testbed::topology::prefix(fixture::RUN_ID));
            m.sh(&format!(
                "ip netns exec {ispa} nft -f - <<'EON'\ntable inet polywan-test-ipv6only {{\n  chain out {{\n    type filter hook output priority 0; policy accept;\n    \
                 udp sport 67 drop\n    \
                 icmpv6 type nd-router-advert ip6 length != 64 drop\n    icmpv6 type nd-router-advert @th,384,8 != 38 drop\n  }}\n}}\nEON\n\
                 setsid -f ip netns exec {ispa} {GUEST_BIN} agent send-ra --device wan --lifetime 1800 \
                 --prefix 2001:db8:a:ffff:: --pref64 64:ff9b:: --count 1200 --interval-us 3000000 > /tmp/clat-ra.log 2>&1 < /dev/null"
            ))?;
            m.sh(
                "nmcli connection modify polywan-testbed-wana ipv4.method auto ipv4.may-fail yes ipv4.clat force && \
                 nmcli connection down polywan-testbed-wana; nmcli connection up polywan-testbed-wana || true",
            )?;
            let clat = m.wait_for(
                "NetworkManager's CLAT on wana",
                Duration::from_secs(120),
                Duration::from_secs(2),
                || {
                    let s = m.sh("ip -4 addr show dev wana; ip -4 route show default dev wana")?;
                    Ok((s.contains("192.0.0.") && s.contains("via inet6")).then_some(s))
                },
            )?;
            eprintln!("{}: {}", m.name(), clat.trim());
            let config = |kill_switch: bool, families: &[Family]| {
                let uplinks = [Uplink::A, Uplink::B].map(|u| {
                    let s = UplinkSpec::new(u);
                    if host { s.ipv6_nat(None) } else { s }
                });
                let (routing, extra) = if kill_switch {
                    ("overlay_kill_switch = true", "[[overlay]]\ninterface = \"wg9\"\n")
                } else {
                    ("", "")
                };
                let c = testbed::polywan::config(&uplinks, families, &HealthSpec::fast(), routing, extra);
                if host {
                    c.replace("[[downlink]]\ninterface = \"lan\"\n", "")
                } else {
                    c
                }
            };
            let expect = |kill_switch: bool, families: &[Family], start: &str| -> Result<()> {
                m.op::<_, ()>(
                    "installed.configure",
                    &Configure {
                        config: config(kill_switch, families),
                        enable: true,
                    },
                )?;
                let what = format!("kill switch {kill_switch}, {families:?}: {start:?}");
                let s = status_where(m, &what, Duration::from_secs(60), |s| {
                    let clat = findings_full(s, ::polywan::doc::Code::ClatUnsupported.as_str());
                    let shown = if start.is_empty() {
                        clat.is_empty()
                    } else {
                        clat.iter().any(|(o, _, d)| o == "a/ipv4" && d.starts_with(start))
                    };
                    shown && !findings_of(s, ::polywan::doc::Code::FamilyNotEnabled.as_str()).contains(&"a".to_owned())
                })?;
                eprintln!(
                    "{}: {what}: {:?}",
                    m.name(),
                    findings_full(&s, ::polywan::doc::Code::ClatUnsupported.as_str())
                );
                Ok(())
            };
            let other = "IPv4 traffic uses b while a offers IPv4 only through translation. Why:";
            expect(false, &Family::ALL, other)?;
            expect(true, &Family::ALL, other)?;
            m.sh("nmcli connection modify polywan-testbed-wanb ipv4.method disabled && \
                 nmcli connection up polywan-testbed-wanb")?;
            expect(true, &Family::ALL, "IPv4-only sites are unreachable through a. Why:")?;
            expect(
                false,
                &Family::ALL,
                "IPv4-only sites are unreachable through a. To let the system route IPv4 through a's translation, remove [uplink.ipv4] from every line",
            )?;
            expect(false, &[Family::V6], "")?;
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_name_taken_over_while_applications_fail() {
    // AS-82's "an uplink identified by `interface` whose device is renamed
    // away while another device is renamed to its name, with a failing
    // table replacement" (FR-DISC-1, FR-FW-5, FR-OFL-2), the release build,
    // the kill switch on (an absent overlay declared), offload as configured
    // by default, PolyWAN's applications through a `firewall.nft_path`
    // wrapper that refuses them while a file exists: wana renamed away and a
    // plugged adapter (on A's VLAN) renamed to wana while every application
    // fails. With the offload objects listing wana (offload active), the
    // adapter carries a's paths only once their re-creation for it succeeds
    // (Linux before 7.0 keeps a flowtable on the device it hooked, renamed
    // away), and the kernel's flowtable then lists wana, not wanq; the
    // renamed-away device listed meanwhile is never reported as a third
    // party's change (nor the kill switch compromised). Without them
    // (offload inactive on the target), the table matches the adapter by
    // name alone and a is used on it at once, as FR-DISC-1 reads.
    each_where(
        "vm_name_taken_over_while_applications_fail",
        |c| c.hotplug && c.mode == Mode::Router && c.lines == Manager::Ifupdown,
        |m, c| {
            let Takeover {
                adapter,
                since,
                offloaded,
                ..
            } = take_over_wana(m, c, true)?;
            eprintln!("MEASURE {}: offload objects listing wana: {offloaded}", m.name());
            if offloaded {
                for _ in 0..10 {
                    let st: ServiceStatus = m.op("installed.status", &())?;
                    let s = st.status.clone().context("no status")?;
                    let ready = paths_of(&s, "a").iter().any(|(_, ready, _)| *ready);
                    let used = st.balancing.iter().any(|(_, d)| d.iter().any(|n| n == "wana"));
                    ensure!(
                        !ready && !used,
                        "the new wana used before its offload objects: paths {:?}, balancing {:?}, a {}",
                        paths_of(&s, "a"),
                        st.balancing,
                        uplink_entry(&s, "a")
                    );
                    m.sleep(Duration::from_secs(1));
                }
                m.sh("rm /run/polywan-test-nft-fail")?;
                balancing(m, &["wana", "wanb"], "once the applications pass")?;
                // The failed retirements suspended offload until a full
                // reconciliation finds the table consistent (FR-OFL-9): the
                // flowtable comes back then, on the adapter.
                let listed = m.wait_for(
                    "the flowtable back",
                    Duration::from_secs(150),
                    Duration::from_secs(1),
                    || {
                        let out = polywan_flowtable(m)?;
                        Ok(out.contains("devices").then_some(out))
                    },
                )?;
                ensure!(
                    listed.contains("wana") && !listed.contains("wanq"),
                    "the flowtable on the adapter: {listed}"
                );
            } else {
                balancing(m, &["wana", "wanb"], "while the applications fail, by name alone")?;
                m.sh("rm /run/polywan-test-nft-fail")?;
            }
            let a = uplink_entry(&guest_status(m)?, "a");
            ensure!(
                a["device"]["permanent_address"] == adapter.mac_lower().as_str(),
                "a on the adapter: {a}"
            );
            let reported = takeover_reports(m, &since)?;
            ensure!(reported.is_empty(), "the takeover reported {reported:?}");
            Ok(())
        },
    );
}

// Registered services under the packaged unit and its
// generator, and group programs on the 32-bit kernel (AS-88, AS-89). The
// services are unit files of the case in /etc/systemd/system, the
// configuration is at the default path, so that systemd runs PolyWAN's
// generator (the package's /usr/lib/systemd/system-generators/
// polywan-generator) at every manager reload and the handshakes are the
// generated ones.

/// Writes `units` (name, text) into /etc/systemd/system, then reloads the
/// manager.
fn write_units(m: &Machine, units: &[(&str, String)]) -> Result<()> {
    let mut script = String::from("set -e\n");
    for (name, text) in units {
        let path = format!("/etc/systemd/system/{name}");
        script.push_str(&format!(
            "mkdir -p \"$(dirname {path})\"\ncat > {path} <<'EOU'\n{text}EOU\n"
        ));
    }
    script.push_str("systemctl daemon-reload\n");
    m.sh(&script).map(drop)
}

/// A service whose main process sleeps: it runs until stopped.
fn sleeping_service(extra: &str) -> String {
    format!("[Service]\nExecStart=/bin/sleep infinity\n{extra}")
}

/// A oneshot service whose main process opens `count` unbound TCP
/// connections to the destinations listed in `/run/<unit>.dsts`, writing
/// their results (JSON) to `/run/<unit>.json` ([`service_connections`]).
fn connecting_service(count: usize) -> String {
    format!(
        "[Service]\nType=oneshot\nExecStart=/bin/sh -c 'exec {GUEST_BIN} agent connect --count {count} --timeout-ms 3000 $(cat /run/%n.dsts)'\n\
         StandardOutput=file:/run/%n.json\n"
    )
}

/// Starts the oneshot `unit` ([`connecting_service`]) towards `dsts` and
/// reads its connections' results.
fn service_connections(m: &Machine, unit: &str, dsts: &[std::net::SocketAddr]) -> Result<Vec<ConnResult>> {
    let list: Vec<String> = dsts.iter().map(ToString::to_string).collect();
    m.sh(&format!(
        "echo '{}' > /run/{unit}.dsts; rm -f /run/{unit}.json; systemctl start {unit}",
        list.join(" ")
    ))?;
    let out = m.sh(&format!("cat /run/{unit}.json"))?;
    serde_json::from_str(out.trim()).with_context(|| format!("{unit}'s results: {out}"))
}

/// The router's ordinary connections (root's, in no group), `count` to
/// each of `dsts`.
fn ordinary_connections(m: &Machine, dsts: &[std::net::SocketAddr], count: usize) -> Result<Vec<ConnResult>> {
    let list: Vec<String> = dsts.iter().map(ToString::to_string).collect();
    let out = m.sh(&format!(
        "{GUEST_BIN} agent connect --count {} --timeout-ms 3000 {}",
        count * dsts.len(),
        list.join(" ")
    ))?;
    serde_json::from_str(out.trim()).with_context(|| format!("the connections' results: {out}"))
}

/// For each family, a test server that the router's ordinary traffic
/// reaches through A: the multipath hash is on addresses (FR-SYS-4), so
/// balancing makes one choice per destination, which the control
/// connections show; a group's connections through B to that destination
/// are then its selection's doing.
fn ordinary_through_a(m: &Machine, families: &[Family]) -> Result<Vec<std::net::SocketAddr>> {
    families
        .iter()
        .map(|&f| {
            for n in 1..=16 {
                let dst = std::net::SocketAddr::new(plan::server(f, n), plan::TCP_PORT);
                let r = ordinary_connections(m, &[dst], 2)?;
                if r.iter()
                    .all(|c| c.outcome == Outcome::Ok && c.uplink() == Some(Uplink::A))
                {
                    return Ok(dst);
                }
            }
            bail!("no test server that ordinary {f} traffic reaches through A")
        })
        .collect()
}

/// A group's connections `routed` to `dsts` all through B, the ordinary
/// ones to the same destinations still through A afterwards.
fn group_through_b(
    m: &Machine,
    what: &str,
    routed: &[ConnResult],
    dsts: &[std::net::SocketAddr],
    per: usize,
) -> Result<()> {
    ensure!(
        routed.len() == per * dsts.len()
            && routed
                .iter()
                .all(|r| r.outcome == Outcome::Ok && r.uplink() == Some(Uplink::B)),
        "{what}'s connections through B: {}",
        connections_text(routed)
    );
    let control = ordinary_connections(m, dsts, 2)?;
    ensure!(
        control
            .iter()
            .all(|c| c.outcome == Outcome::Ok && c.uplink() == Some(Uplink::A)),
        "the ordinary connections to the same destinations still through A: {}",
        connections_text(&control)
    );
    Ok(())
}

/// Connections' outcomes and the uplinks the server saw, for messages.
fn connections_text(r: &[ConnResult]) -> String {
    r.iter()
        .map(|c| format!("{} {:?} via {:?}", c.dst, c.outcome, c.uplink()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A local policy sending `unit`'s sockets through uplink `b`; `"block"`
/// is terminal (`--fail-closed`), `"balance"` falls through.
fn unit_policy(name: &str, unit: &str, fallback: &str) -> String {
    format!(
        "\n[[policy]]\nname = \"{name}\"\nscope = \"local\"\nunit = \"{unit}\"\nuplink = \"b\"\nfallback = \"{fallback}\"\n"
    )
}

/// The status's entry for the registered service `unit`.
fn service_entry(s: &serde_json::Value, unit: &str) -> serde_json::Value {
    s["groups"]["services"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|v| v["unit"] == unit)
        .cloned()
        .unwrap_or_default()
}

/// The status's group of `key` (`unit:NAME`).
fn group_entry(s: &serde_json::Value, key: &str) -> serde_json::Value {
    s["groups"]["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|v| v["key"] == key)
        .cloned()
        .unwrap_or_default()
}

/// The findings of `code` in a status (a bounded list, `findings.entries`)
/// or a check-config answer (a plain `findings` array).
fn findings_with(s: &serde_json::Value, code: &str) -> Vec<serde_json::Value> {
    s["findings"]["entries"]
        .as_array()
        .or_else(|| s["findings"].as_array())
        .into_iter()
        .flatten()
        .filter(|x| x["code"] == code)
        .cloned()
        .collect()
}

/// Waits until PolyWAN's status satisfies `ok`; that status.
fn wait_status(
    m: &Machine,
    what: &str,
    limit: Duration,
    ok: impl Fn(&serde_json::Value) -> bool,
) -> Result<serde_json::Value> {
    let last = std::cell::RefCell::new(serde_json::Value::Null);
    m.wait_for(what, limit, Duration::from_secs(1), || {
        let Ok(s) = guest_status(m) else { return Ok(None) };
        let done = ok(&s);
        *last.borrow_mut() = s.clone();
        Ok(done.then_some(s))
    })
    .with_context(|| {
        let s = last.borrow();
        format!("groups: {}\nfindings: {}", s["groups"], s["findings"]["entries"])
    })
}

/// Waits until the registered service `unit`'s status entry has `field`
/// equal to `want`.
fn wait_service(m: &Machine, unit: &str, field: &str, want: &str) -> Result<serde_json::Value> {
    wait_status(m, &format!("{unit}'s {field} {want}"), Duration::from_secs(30), |s| {
        service_entry(s, unit)[field] == want
    })
}

/// PolyWAN's pins (the names in /sys/fs/bpf/polywan).
fn guest_pins(m: &Machine) -> Result<Vec<String>> {
    Ok(m.sh("ls /sys/fs/bpf/polywan 2>/dev/null || true")?
        .lines()
        .map(str::to_owned)
        .collect())
}

/// `journalctl -u UNIT` of this boot.
fn unit_journal(m: &Machine, unit: &str) -> Result<String> {
    m.sh(&format!("journalctl -b -q --no-pager -o cat -u {unit} || true"))
}

/// Whether a handshake's journal text says the service was kept from
/// starting (refused, or unattached with `--fail-closed`).
fn kept_from_starting(text: &str) -> bool {
    text.contains("does not start") || text.contains("may not start")
}

/// `systemctl show -p PROPERTY --value UNIT`.
fn unit_property(m: &Machine, unit: &str, property: &str) -> Result<String> {
    Ok(m.sh(&format!("systemctl show -p {property} --value {unit}"))?
        .trim()
        .to_owned())
}

/// `polywan reload --json`'s answer.
fn guest_reload(m: &Machine) -> Result<serde_json::Value> {
    let out = m.ssh("polywan reload --json")?;
    serde_json::from_slice(&out.stdout).with_context(|| {
        format!(
            "reload: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

/// Writes PolyWAN's configuration at the default path (nothing reloaded).
fn write_guest_config(m: &Machine, config: &str) -> Result<()> {
    m.sh(&format!("cat > /etc/polywan/config.toml <<'EOC'\n{config}EOC\n"))
        .map(drop)
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn as89_registered_services_under_the_packaged_unit() {
    // AS-89 (sd cases, run on the vm level's routers with the package
    // installed: polywan.service as packaged, its generator, real unit
    // files): the configuration registers services after the generator
    // last ran, so PolyWAN's start finds their handshakes missing and
    // asks for `Manager.Reload()`, after which they are effective (with
    // `--fail-closed` for a terminal group); an administrator's drop-in
    // shadowing the generated one, one resetting `ExecStartPre=`, one
    // adding the `-` flag and one dropping `+` stay mismatched (status
    // degraded, `handshake_mismatch`); registered services, a `User=` one
    // and one started by its alias included, are attached by their
    // handshake before their main process (not in place); a registered
    // service's own connections, unbound, leave through its selection
    // (AS-61 under the packaged unit: seen by the server from B, to a
    // destination that ordinary traffic reaches through A); a reload that
    // registers a service, changes a class and deregisters one asks for a
    // manager reload and is confirmed (its drop-ins follow); an unrelated
    // manager reload after a rejected edit keeps the handshakes of the
    // services the file names (`--fail-closed` kept, the generator's line
    // in the kernel log), one with a file that is not TOML removes every
    // drop-in (missing, and the generator's reason in the kernel log), the
    // next one brings them back; after `systemctl daemon-reexec` the daemon subscribes
    // again and answers the next start's handshake; the alias (`unit_alias`)
    // pointed at another unit moves the group's attachment, and removed by
    // `systemctl disable` is an `unknown_service`; a terminal service
    // restarted in a loop of 50 ms is attached at every start; groups
    // unavailable (the unit without `CAP_BPF`, without the `bpf` system
    // call): a terminal service does not start, a falling-through one
    // starts unattached, a terminal slice makes startup exit with 78.
    each_where(
        "as89_registered_services_under_the_packaged_unit",
        |c| c.mode == Mode::Router && c.arch == Arch::X86_64,
        |m, c| {
            let spec = install_polywan(m, c)?;
            m.sh("test -L /usr/lib/systemd/system-generators/polywan-generator")
                .context("the package's generator")?;
            let bin = m.sh("readlink -f /usr/lib/systemd/system-generators/polywan-generator")?;
            ensure!(bin.trim() == "/usr/bin/polywan", "the generator links to {bin}");
            let reset = |name: &str, lines: &str| format!("[Service]\nExecStartPre=\n{lines}\n# {name}\n");
            write_units(
                m,
                &[
                    ("pwt-a.service", sleeping_service("")),
                    ("pwt-u.service", sleeping_service("User=nobody\n")),
                    (
                        "pwt-real.service",
                        sleeping_service("[Install]\nAlias=pwt-al.service\nWantedBy=multi-user.target\n"),
                    ),
                    (
                        "pwt-other.service",
                        sleeping_service("[Install]\nAlias=pwt-al.service\nWantedBy=multi-user.target\n"),
                    ),
                    (
                        "pwt-loop.service",
                        "[Unit]\nStartLimitIntervalSec=0\n[Service]\nExecStart=/bin/true\nRestart=always\nRestartSec=50ms\n"
                            .to_owned(),
                    ),
                    ("pwt-sh.service", sleeping_service("")),
                    ("pwt-rs.service", sleeping_service("")),
                    ("pwt-mi.service", sleeping_service("")),
                    ("pwt-np.service", sleeping_service("")),
                    ("pwt-new.service", sleeping_service("")),
                    ("pwt-route.service", connecting_service(4 * spec.families().len())),
                    (
                        "pwt-sh.service.d/polywan-attach.conf",
                        "[Service]\nEnvironment=SHADOWED=1\n".to_owned(),
                    ),
                    ("pwt-rs.service.d/zz-reset.conf", reset("reset", "")),
                    (
                        "pwt-mi.service.d/zz-minus.conf",
                        reset("minus", "ExecStartPre=-+/usr/bin/polywan attach --unit pwt-mi.service"),
                    ),
                    (
                        "pwt-np.service.d/zz-noplus.conf",
                        reset("noplus", "ExecStartPre=/usr/bin/polywan attach --unit pwt-np.service"),
                    ),
                ],
            )?;
            m.sh("systemctl enable pwt-real.service")?;
            let base = polywan_config(&[Uplink::A, Uplink::B], spec.host);
            let policies = |a: &str, u: &str, new: bool, sh: bool| {
                let mut p = unit_policy("a", "pwt-a.service", a)
                    + &unit_policy("u", "pwt-u.service", u)
                    + &unit_policy("al", "pwt-al.service", "balance")
                    + &unit_policy("loop", "pwt-loop.service", "block")
                    + &unit_policy("rs", "pwt-rs.service", "balance")
                    + &unit_policy("mi", "pwt-mi.service", "balance")
                    + &unit_policy("np", "pwt-np.service", "balance")
                    + &unit_policy("route", "pwt-route.service", "balance");
                if sh {
                    p += &unit_policy("sh", "pwt-sh.service", "balance");
                }
                if new {
                    p += &unit_policy("new", "pwt-new.service", "balance");
                }
                p
            };
            let first = base.clone() + &policies("block", "balance", false, true);
            // Written and the daemon restarted: the generator last ran
            // without these services.
            m.op::<_, ()>(
                "installed.configure",
                &Configure {
                    config: first.clone(),
                    enable: true,
                },
            )?;
            let want = [
                ("pwt-a.service", "effective"),
                ("pwt-u.service", "effective"),
                ("pwt-al.service", "effective"),
                ("pwt-loop.service", "effective"),
                ("pwt-sh.service", "shadowed"),
                ("pwt-rs.service", "missing"),
                ("pwt-mi.service", "ignored"),
                ("pwt-np.service", "wrong_arguments"),
                ("pwt-route.service", "effective"),
            ];
            let s = wait_status(m, "the handshakes read", Duration::from_secs(30), |s| {
                want.iter().all(|(u, h)| service_entry(s, u)["handshake"] == *h)
            })?;
            for (u, h) in want {
                ensure!(
                    service_entry(&s, u)["handshake"] == h,
                    "{u}: {} (want {h})\n{}",
                    service_entry(&s, u),
                    s["groups"]
                );
            }
            let mismatched: Vec<String> = findings_with(&s, ::polywan::doc::Code::HandshakeMismatch.as_str())
                .iter()
                .filter_map(|f| f["object"]["name"].as_str().map(str::to_owned))
                .collect();
            ensure!(mismatched.len() == 4, "handshake_mismatch: {mismatched:?}");
            ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::HandshakeMismatch);
            ensure!(s["status"]["state"] == "degraded", "{}", s["status"]["reasons"]);
            let generated = m.sh("cat /run/systemd/generator/pwt-a.service.d/polywan-attach.conf")?;
            ensure!(
                generated.contains("ExecStartPre=+/usr/bin/polywan attach --unit pwt-a.service --fail-closed")
                    && generated.contains("After=polywan.service"),
                "the generated drop-in: {generated}"
            );
            ensure!(
                m.sh("test -e /run/systemd/generator/pwt-al.service.d/polywan-attach.conf && echo yes")?
                    .contains("yes"),
                "no drop-in under the alias's name"
            );
            let journal = m.sh("journalctl -b -q --no-pager -o cat -u polywan")?;
            eprintln!(
                "{}: PolyWAN's start: {}",
                m.name(),
                journal
                    .lines()
                    .filter(|l| l.contains("reload") || l.contains("handshake"))
                    .collect::<Vec<_>>()
                    .join(" | ")
            );

            // Started, by name, by alias, as another user: attached by the
            // handshake before the main process.
            m.sh("systemctl start pwt-a.service pwt-u.service pwt-al.service")?;
            for u in ["pwt-a.service", "pwt-u.service", "pwt-al.service"] {
                wait_service(m, u, "attachment", "attached")?;
            }
            let s = guest_status(m)?;
            let al = group_entry(&s, "unit:pwt-al.service");
            ensure!(
                al["attached"]["entries"][0]["cgroup"] == "/system.slice/pwt-real.service"
                    && al["unit"] == "pwt-real.service",
                "the alias's group: {al}"
            );
            // A registered service's connections through its selection, to
            // destinations that ordinary traffic reaches through A.
            let dsts = ordinary_through_a(m, &spec.families())?;
            let routed = service_connections(m, "pwt-route.service", &dsts)?;
            eprintln!("{}: pwt-route: {}", m.name(), connections_text(&routed));
            group_through_b(m, "pwt-route", &routed, &dsts, 4)?;
            // The alias is an info finding of check-config and the log.
            let out = m.ssh("polywan check-config --json")?;
            let check: serde_json::Value = serde_json::from_slice(&out.stdout)
                .with_context(|| String::from_utf8_lossy(&out.stderr).into_owned())?;
            ensure!(
                findings_with(&check, ::polywan::doc::Code::UnitAlias.as_str())
                    .iter()
                    .any(|f| f["object"]["name"] == "system/pwt-al.service"),
                "check-config: {check}"
            );
            ::polywan::doc::testing::expect_code(&check, ::polywan::doc::Code::UnitAlias);

            // A reload registering pwt-new, making pwt-u terminal and
            // deregistering pwt-sh: confirmed, the drop-ins follow.
            write_guest_config(m, &(base.clone() + &policies("block", "block", true, false)))?;
            let answer = guest_reload(m)?;
            ensure!(answer["result"] == "applied", "the reload: {answer}");
            let s = wait_service(m, "pwt-new.service", "handshake", "effective")?;
            ensure!(
                service_entry(&s, "pwt-u.service")["handshake"] == "effective",
                "{}",
                s["groups"]
            );
            ensure!(service_entry(&s, "pwt-sh.service").is_null(), "{}", s["groups"]);
            ensure!(
                m.sh("cat /run/systemd/generator/pwt-u.service.d/polywan-attach.conf")?
                    .contains("--fail-closed"),
                "pwt-u's drop-in"
            );
            ensure!(
                m.sh("test -e /run/systemd/generator/pwt-sh.service.d && echo kept || true")?
                    .trim()
                    .is_empty(),
                "pwt-sh's drop-in kept after its deregistration"
            );

            // An unrelated manager reload after a rejected edit (a file
            // that is TOML but not a valid configuration): the generator
            // still writes the handshakes of the services it names, pwt-a's
            // with `--fail-closed` (its policy is terminal), so the start
            // block survives, and says so in the kernel log. A file that is
            // not TOML: nothing written, every handshake missing, why in the
            // kernel log. The configuration back, the next reload restores
            // them.
            let generator_lines = |m: &Machine| -> Result<Vec<String>> {
                Ok(m.sh("dmesg | grep polywan-generator || true")?
                    .lines()
                    .map(str::to_owned)
                    .collect())
            };
            let new_generator_line = |m: &Machine, before: usize, what: &str| -> Result<String> {
                let lines = generator_lines(m)?;
                ensure!(lines.len() > before, "no new generator line in the kernel log {what}");
                eprintln!("{}: the generator {what}: {}", m.name(), lines[lines.len() - 1]);
                Ok(lines[before..].join("\n"))
            };
            let good = base.clone() + &policies("block", "block", true, false);
            let before = generator_lines(m)?.len();
            write_guest_config(m, &(good.clone() + "\n[[policy]]\nname = \"broken\"\n"))?;
            m.sh("systemctl daemon-reload")?;
            let line = new_generator_line(m, before, "after the rejected edit")?;
            ensure!(
                line.contains("Handshakes written for the services it names")
                    && line.contains("pwt-a.service (start blocked without PolyWAN)"),
                "the generator's line after the rejected edit: {line}"
            );
            ensure!(
                m.sh("cat /run/systemd/generator/pwt-a.service.d/polywan-attach.conf")?
                    .contains("--fail-closed"),
                "pwt-a's drop-in after the rejected edit"
            );
            let s = guest_status(m)?;
            ensure!(
                service_entry(&s, "pwt-a.service")["handshake"] == "effective",
                "pwt-a after the rejected edit: {}",
                service_entry(&s, "pwt-a.service")
            );
            let before = generator_lines(m)?.len();
            write_guest_config(m, &(good.clone() + "\n[[policy]\n"))?;
            m.sh("systemctl daemon-reload")?;
            let s = wait_service(m, "pwt-a.service", "handshake", "missing")?;
            ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::HandshakeMismatch);
            let line = new_generator_line(m, before, "with a file that is not TOML")?;
            ensure!(
                line.contains("no handshake written"),
                "the generator's line with a file that is not TOML: {line}"
            );
            ensure!(
                m.sh("test -e /run/systemd/generator/pwt-a.service.d/polywan-attach.conf && echo kept || true")?
                    .trim()
                    .is_empty(),
                "pwt-a's drop-in kept with a file that is not TOML"
            );
            write_guest_config(m, &good)?;
            m.sh("systemctl daemon-reload")?;
            wait_service(m, "pwt-a.service", "handshake", "effective")?;

            // daemon-reexec: subscribed again, the next start's handshake
            // answered.
            m.sh("systemctl daemon-reexec")?;
            m.sh("systemctl restart pwt-a.service")?;
            wait_service(m, "pwt-a.service", "attachment", "attached")?;
            let journal = unit_journal(m, "pwt-a.service")?;
            ensure!(!kept_from_starting(&journal), "pwt-a: {journal}");

            // An unprivileged account's unicast copy of the bus's
            // "systemd left" signal, sent to the daemon's connection, is not
            // taken for the bus's own (the manager stays reachable).
            let lost = "the system manager is not reachable";
            let count = |m: &Machine| -> Result<usize> {
                Ok(m.sh(&format!(
                    "journalctl -u polywan --no-pager -o cat | grep -c '{lost}' || true"
                ))?
                .trim()
                .parse()
                .unwrap_or(0))
            };
            let before = count(m)?;
            let forged = m.sh(
                "for n in $(busctl --system --no-legend list | awk '$3 == \"polywan\" && $1 ~ /^:/ {print $1}'); do \
                 setpriv --reuid=65534 --regid=65534 --clear-groups \
                 busctl --system emit --destination=\"$n\" /org/freedesktop/DBus org.freedesktop.DBus NameOwnerChanged \
                 sss org.freedesktop.systemd1 :1.1 '' && echo sent; done",
            )?;
            ensure!(forged.contains("sent"), "the forged signal was not sent: {forged}");
            m.sleep(Duration::from_secs(3));
            ensure!(
                count(m)? == before,
                "a forged NameOwnerChanged cut the system manager off"
            );

            // The alias pointed at another unit: the group follows it at the
            // manager reload; removed: an unknown service, with Alias=.
            m.sh(
                "systemctl start pwt-other.service && systemctl disable pwt-real.service && \
                 systemctl enable pwt-other.service && systemctl daemon-reload",
            )?;
            let s = wait_status(m, "the alias's group on pwt-other", Duration::from_secs(30), |s| {
                group_entry(s, "unit:pwt-al.service")["attached"]["entries"][0]["cgroup"]
                    == "/system.slice/pwt-other.service"
                    && group_entry(s, "unit:pwt-al.service")["unit"] == "pwt-other.service"
            })?;
            ensure!(
                group_entry(&s, "unit:pwt-al.service")["attached"]["entries"]
                    .as_array()
                    .map(Vec::len)
                    == Some(1),
                "{}",
                s["groups"]
            );
            m.sh("systemctl disable pwt-other.service && systemctl daemon-reload")?;
            // An unknown service is a finding of check-config and the log.
            let unknown = m.wait_for(
                "the removed alias reported",
                Duration::from_secs(30),
                Duration::from_secs(2),
                || {
                    let out = m.ssh("polywan check-config --json")?;
                    let check: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
                    Ok(findings_with(&check, ::polywan::doc::Code::UnknownService.as_str())
                        .into_iter()
                        .find(|f| f["object"]["name"] == "system/pwt-al.service"))
                },
            )?;
            ::polywan::doc::testing::expect_code(&unknown, ::polywan::doc::Code::UnknownService);
            ensure!(
                unknown.to_string().contains("Alias="),
                "unknown_service without the Alias= explanation: {unknown}"
            );

            // A terminal service restarted every 50 ms: attached at every
            // start (with --fail-closed a refused handshake would stop it).
            // NRestarts is read before the stop: a stop that finds the unit
            // waiting for its next restart resets the counter (measured on
            // systemd 252: 0 after every such stop; kept when the stop finds
            // it in ExecStartPre=).
            m.sh("systemctl start pwt-loop.service")?;
            m.sleep(Duration::from_secs(15));
            let restarts: u64 = unit_property(m, "pwt-loop.service", "NRestarts")?.parse().unwrap_or(0);
            m.sh("systemctl stop pwt-loop.service")?;
            let journal = unit_journal(m, "pwt-loop.service")?;
            let refused = journal.lines().filter(|l| kept_from_starting(l)).count();
            eprintln!("{}: pwt-loop restarted {restarts} times, {refused} refused", m.name());
            ensure!(restarts >= 20, "pwt-loop restarted {restarts} times");
            ensure!(
                refused == 0,
                "pwt-loop refused {refused} times: {}",
                journal
                    .lines()
                    .filter(|l| kept_from_starting(l))
                    .take(3)
                    .collect::<Vec<_>>()
                    .join(" | ")
            );
            let s = wait_status(m, "the loop's attachments released", Duration::from_secs(30), |s| {
                group_entry(s, "unit:pwt-loop.service")["attached"]["entries"]
                    .as_array()
                    .is_none_or(Vec::is_empty)
            })?;
            let n = group_entry(&s, "unit:pwt-loop.service")["number"].as_u64().unwrap_or(0);
            let left: Vec<String> = guest_pins(m)?
                .into_iter()
                .filter(|p| p.starts_with(&format!("g{n:02}-")))
                .collect();
            ensure!(left.is_empty(), "pwt-loop's pins left: {left:?}");
            ensure!(
                unit_property(m, "polywan.service", "ActiveState")? == "active",
                "PolyWAN after the loop"
            );

            // Groups unavailable: without CAP_BPF, then without the bpf
            // system call.
            for (what, line) in [
                ("CAP_BPF", "CapabilityBoundingSet=~CAP_BPF"),
                ("bpf", "SystemCallFilter=~bpf"),
            ] {
                m.sh(&format!(
                    "mkdir -p /etc/systemd/system/polywan.service.d && printf '[Service]\\n{line}\\n' > \
                     /etc/systemd/system/polywan.service.d/zz-no-bpf.conf && systemctl daemon-reload && \
                     systemctl restart polywan"
                ))?;
                let s = wait_status(
                    m,
                    &format!("groups unavailable without {what}"),
                    Duration::from_secs(30),
                    |s| !findings_with(s, ::polywan::doc::Code::GroupsUnavailable.as_str()).is_empty(),
                )?;
                ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::GroupsUnavailable);
                ensure!(
                    s["status"]["state"] == "degraded",
                    "without {what}: {}",
                    s["status"]["reasons"]
                );
                ensure!(guest_pins(m)?.is_empty(), "pins without {what}: {:?}", guest_pins(m)?);
                let refused = m.ssh("systemctl restart pwt-a.service")?;
                ensure!(!refused.status.success(), "terminal pwt-a started without {what}");
                m.sh("systemctl restart pwt-new.service")?;
                wait_service(m, "pwt-new.service", "attachment", "unattached")?;
                ensure!(
                    unit_journal(m, "pwt-new.service")?.contains("starts without its group"),
                    "pwt-new's warning without {what}"
                );
            }
            // A terminal slice: startup exits with 78.
            write_guest_config(
                m,
                &(good.clone()
                    + "\n[[policy]]\nname = \"slice\"\nscope = \"local\"\nunit = \"pwt.slice\"\nuplink = \"b\"\nfallback = \"block\"\n"),
            )?;
            let _ = m.ssh("systemctl restart polywan");
            let code = unit_property(m, "polywan.service", "ExecMainStatus")?;
            ensure!(code == "78", "a terminal slice without bpf: exit status {code}");
            m.sh("rm /etc/systemd/system/polywan.service.d/zz-no-bpf.conf && systemctl daemon-reload")?;
            write_guest_config(m, &good)?;
            m.sh("systemctl reset-failed polywan; systemctl restart polywan")?;
            m.sh("systemctl restart pwt-a.service")?;
            wait_service(m, "pwt-a.service", "attachment", "attached")?;
            Ok(())
        },
    );
}

/// Waits until `unit`'s start job of this boot has ended (SSH can answer
/// before PolyWAN's start, which waits for the bus with a terminal slice).
fn start_ended(m: &Machine, unit: &str) -> Result<String> {
    m.wait_for(
        &format!("{unit} started or failed"),
        Duration::from_secs(120),
        Duration::from_secs(1),
        || {
            let state = unit_property(m, unit, "ActiveState")?;
            Ok((state != "activating" && unit_property(m, unit, "Job")?.is_empty()).then_some(state))
        },
    )
}

/// `systemctl show`'s monotonic time (µs) at which `unit` became active
/// in this boot (0: not yet).
fn active_since(m: &Machine, unit: &str) -> Result<u64> {
    Ok(unit_property(m, unit, "ActiveEnterTimestampMonotonic")?
        .parse()
        .unwrap_or(0))
}

/// Makes the system message bus start late at the next boots with the
/// drop-in `text` (printf's format) of dbus.service.
fn late_bus(m: &Machine, text: &str) -> Result<()> {
    m.sh(&format!(
        "mkdir -p /etc/systemd/system/dbus.service.d && printf '{text}' > \
         /etc/systemd/system/dbus.service.d/zz-late.conf && systemctl daemon-reload"
    ))
    .map(drop)
}

/// The policy of a terminal slice group (`pwt.slice`).
fn terminal_slice_policy() -> String {
    "\n[[policy]]\nname = \"slice\"\nscope = \"local\"\nunit = \"pwt.slice\"\nuplink = \"b\"\nfallback = \"block\"\n"
        .to_owned()
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn as89_cold_boots_with_the_bus_late_and_without_a_bus() {
    // AS-89's boot cases on a router with the .deb: services enabled at
    // boot, registered by name (falling-through and terminal), by an alias
    // (`Alias=`), and by two names of one service.
    // With the bus answering late (45 s after PolyWAN's start): PolyWAN's
    // start is not delayed; the handshakes answered without the manager
    // (`manager_unreachable`): the falling-through services start
    // unattached at once, a terminal one asks again for 30 s and is kept
    // from starting, another terminal one, whose own commands take 25 s
    // before its handshake, asks again until the manager answers and
    // starts attached (FR-GRP-2); the alias's handshake is answered from
    // its group, whose key and number are those of the earlier boot; once
    // the manager answers, the running services are attached in place and
    // the two names are a `group_conflict` naming both. With a terminal slice the late bus is waited for, and
    // the terminal service then starts attached. Without a message bus
    // (dbus removed): a terminal slice makes startup exit with 78;
    // without it PolyWAN starts degraded (`groups_unavailable`, the D-Bus
    // remedy), a falling-through service starts unattached, a terminal
    // one does not start, the alias's handshake is answered from its
    // group.
    each_where(
        "as89_cold_boots_with_the_bus_late_and_without_a_bus",
        |c| c.mode == Mode::Router && c.arch == Arch::X86_64 && c.package == PackageFormat::Deb,
        |m, c| {
            let spec = install_polywan(m, c)?;
            let enabled = |alias: &str| {
                let alias = if alias.is_empty() {
                    String::new()
                } else {
                    format!("Alias={alias}\n")
                };
                sleeping_service(&format!("[Install]\n{alias}WantedBy=multi-user.target\n"))
            };
            write_units(
                m,
                &[
                    ("pwt-a.service", enabled("")),
                    ("pwt-t.service", enabled("")),
                    (
                        "pwt-r.service",
                        sleeping_service("ExecStartPre=/bin/sleep 25\n[Install]\nWantedBy=multi-user.target\n"),
                    ),
                    ("pwt-real.service", enabled("pwt-al.service")),
                    ("pwt-two.service", enabled("pwt-two-al.service")),
                ],
            )?;
            m.sh("systemctl enable pwt-a.service pwt-t.service pwt-r.service pwt-real.service pwt-two.service")?;
            let base = polywan_config(&[Uplink::A, Uplink::B], spec.host)
                + &unit_policy("a", "pwt-a.service", "balance")
                + &unit_policy("t", "pwt-t.service", "block")
                + &unit_policy("r", "pwt-r.service", "block")
                + &unit_policy("al", "pwt-al.service", "balance");
            m.op::<_, ()>(
                "installed.configure",
                &Configure {
                    config: base.clone(),
                    enable: true,
                },
            )?;
            let s = wait_status(m, "the alias's group", Duration::from_secs(30), |s| {
                group_entry(s, "unit:pwt-al.service")["number"].is_u64()
            })?;
            let number = group_entry(&s, "unit:pwt-al.service")["number"].clone();
            // Two names of pwt-two: refused by startup while the manager
            // answers, so written with PolyWAN stopped, for the boot.
            let two = unit_policy("two", "pwt-two.service", "balance")
                + &unit_policy("two-al", "pwt-two-al.service", "balance");
            m.sh("systemctl stop polywan")?;
            write_guest_config(m, &(base.clone() + &two))?;
            // The bus answers 45 s after PolyWAN's start, whatever the
            // lines' own start takes (a fixed delay of the bus alone could
            // end before network.target): after pwt-t's 30 s of handshakes
            // (the last one up to 7 s long), within pwt-r's, which begin
            // 25 s after PolyWAN's start.
            late_bus(
                m,
                "[Unit]\\nAfter=polywan.service\\n[Service]\\nExecStartPre=/bin/sleep 45\\n",
            )?;
            m.reboot()?;
            fixture_back(m, "after the boot with the bus late")?;
            // Each start decided (the bus 45 s late, pwt-t's handshakes up
            // to 37 s) before the journals are read.
            for unit in [
                "polywan.service",
                "dbus.service",
                "pwt-a.service",
                "pwt-t.service",
                "pwt-r.service",
                "pwt-real.service",
                "pwt-two.service",
            ] {
                start_ended(m, unit)?;
            }
            let (polywan, dbus) = (active_since(m, "polywan.service")?, active_since(m, "dbus.service")?);
            eprintln!(
                "{}: bus late: polywan active at {polywan} µs, dbus at {dbus} µs",
                m.name()
            );
            ensure!(
                polywan > 0 && polywan < dbus,
                "PolyWAN waited for the bus: {polywan} µs, dbus {dbus} µs"
            );
            // The bus's socket listened while its service was held, so each
            // of PolyWAN's connection attempts waited (up to 10 s) instead of
            // failing at once: the reconnections stayed a second apart (30
            // fast failures would space them 30 s), and the one pending
            // when the bus started was served at once, within pwt-r's
            // window.
            ensure!(
                unit_property(m, "dbus.socket", "ActiveState")? == "active"
                    && active_since(m, "dbus.socket")? < polywan,
                "the bus's socket did not listen before PolyWAN's start"
            );
            ensure!(
                unit_journal(m, "pwt-a.service")?.contains("starts without its group"),
                "pwt-a: {}",
                unit_journal(m, "pwt-a.service")?
            );
            ensure!(
                kept_from_starting(&unit_journal(m, "pwt-t.service")?),
                "pwt-t: {}",
                unit_journal(m, "pwt-t.service")?
            );
            ensure!(
                unit_journal(m, "pwt-real.service")?.contains("starts without its group"),
                "pwt-real (pwt-al): {}",
                unit_journal(m, "pwt-real.service")?
            );
            let s = wait_status(
                m,
                "the running services attached in place",
                Duration::from_secs(90),
                |s| {
                    service_entry(s, "pwt-a.service")["attachment"] == "attached_in_place"
                        && service_entry(s, "pwt-al.service")["attachment"] == "attached_in_place"
                },
            )?;
            ensure!(
                group_entry(&s, "unit:pwt-al.service")["number"] == number,
                "the alias's group number: {} before the boot, {} after",
                number,
                group_entry(&s, "unit:pwt-al.service")
            );
            ensure!(
                service_entry(&s, "pwt-t.service")["attachment"] == "kept_from_starting",
                "pwt-t: {}",
                service_entry(&s, "pwt-t.service")
            );
            let s = wait_service(m, "pwt-r.service", "attachment", "attached")?;
            let r_journal = unit_journal(m, "pwt-r.service")?;
            ensure!(
                !kept_from_starting(&r_journal) && unit_property(m, "pwt-r.service", "ActiveState")? == "active",
                "pwt-r: {r_journal}"
            );
            // Refused first, then asked again: the retry recovered it.
            ensure!(
                unit_journal(m, "polywan.service")?
                    .contains("pwt-r.service's handshake: the system manager did not give"),
                "pwt-r's first handshake was not refused: {}",
                unit_journal(m, "polywan.service")?
            );
            eprintln!(
                "{}: pwt-r active at {} µs, dbus at {dbus} µs",
                m.name(),
                active_since(m, "pwt-r.service")?
            );
            ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::ServiceKeptFromStarting);
            let conflict = findings_with(&s, ::polywan::doc::Code::GroupConflict.as_str());
            ensure!(
                conflict
                    .iter()
                    .any(|f| f.to_string().contains("pwt-two.service") && f.to_string().contains("pwt-two-al.service")),
                "group_conflict naming both: {conflict:?}"
            );
            ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::GroupConflict);
            let two_journal = unit_journal(m, "pwt-two.service")?;
            ensure!(
                two_journal.contains("starts without its group"),
                "pwt-two: {two_journal}"
            );

            // A terminal slice: the late bus waited for (here 35 s after
            // the bus's own start, within PolyWAN's 30 s wait when the
            // lines take their usual 20 to 30 s).
            write_guest_config(m, &(base.clone() + &terminal_slice_policy()))?;
            late_bus(m, "[Service]\\nExecStartPre=/bin/sleep 35\\n")?;
            m.reboot()?;
            fixture_back(m, "after the boot with a terminal slice")?;
            start_ended(m, "polywan.service")?;
            let (polywan, dbus) = (active_since(m, "polywan.service")?, active_since(m, "dbus.service")?);
            eprintln!(
                "{}: terminal slice: polywan active at {polywan} µs, dbus at {dbus} µs",
                m.name()
            );
            ensure!(
                polywan >= dbus,
                "PolyWAN did not wait for the bus: {polywan} µs, dbus {dbus} µs"
            );
            wait_service(m, "pwt-t.service", "attachment", "attached")?;

            // No message bus.
            m.sh(
                "rm /etc/systemd/system/dbus.service.d/zz-late.conf && DEBIAN_FRONTEND=noninteractive \
                 apt-get -y -q remove dbus-daemon dbus-broker- >/dev/null",
            )?;
            m.reboot()?;
            fixture_back(m, "after the boot without a bus")?;
            start_ended(m, "polywan.service")?;
            ensure!(
                m.sh("test -e /run/dbus/system_bus_socket && echo present || true")?
                    .trim()
                    .is_empty(),
                "the bus's socket after its removal"
            );
            let code = unit_property(m, "polywan.service", "ExecMainStatus")?;
            ensure!(code == "78", "a terminal slice without a bus: exit status {code}");
            let log = unit_journal(m, "polywan.service")?;
            ensure!(log.contains("D-Bus"), "the remedy: {log}");
            write_guest_config(m, &base)?;
            m.sh("systemctl reset-failed polywan; systemctl restart polywan")?;
            let s = wait_status(m, "groups unavailable without a bus", Duration::from_secs(30), |s| {
                !findings_with(s, ::polywan::doc::Code::GroupsUnavailable.as_str()).is_empty()
            })?;
            ensure!(s["status"]["state"] == "degraded", "{}", s["status"]["reasons"]);
            ensure!(
                findings_with(&s, ::polywan::doc::Code::GroupsUnavailable.as_str())
                    .iter()
                    .any(|f| f.to_string().contains("D-Bus")),
                "the remedy: {}",
                s["findings"]["entries"]
            );
            ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::GroupsUnavailable);
            m.sh("systemctl restart pwt-a.service pwt-real.service")?;
            for u in ["pwt-a.service", "pwt-al.service"] {
                wait_service(m, u, "attachment", "unattached")?;
            }
            ensure!(
                m.ssh("systemctl restart pwt-t.service")?.status.code() != Some(0),
                "terminal pwt-t started without a bus"
            );
            ensure!(
                unit_journal(m, "pwt-real.service")?.contains("starts without its group"),
                "pwt-al's handshake without a bus"
            );
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn as89_a_restart_of_dbus_broker() {
    // AS-89: the daemon's connection to the system manager across a
    // restart of the bus (dbus-broker, as the target runs it): it
    // reconnects, resolves the registered units again and attaches the
    // service started meanwhile; the next start's handshake is answered.
    each_where(
        "as89_a_restart_of_dbus_broker",
        |c| c.mode == Mode::Router && c.arch == Arch::X86_64 && c.package == PackageFormat::Rpm,
        |m, c| {
            let spec = install_polywan(m, c)?;
            ensure!(
                m.sh("systemctl is-active dbus-broker || true")?.trim() == "active",
                "this target does not run dbus-broker"
            );
            write_units(
                m,
                &[
                    ("pwt-a.service", sleeping_service("")),
                    ("pwt-b.service", sleeping_service("")),
                ],
            )?;
            let config = polywan_config(&[Uplink::A, Uplink::B], spec.host)
                + &unit_policy("a", "pwt-a.service", "balance")
                + &unit_policy("b", "pwt-b.service", "balance");
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            m.sh("systemctl start pwt-a.service")?;
            wait_service(m, "pwt-a.service", "attachment", "attached")?;
            // systemd-logind does not reconnect to a restarted bus on this
            // target (every SSH login then waits two minutes for it), so
            // the case restarts it as well; PolyWAN's own reconnection is
            // what is checked.
            m.sh("systemctl restart dbus-broker && systemctl restart systemd-logind && \
                 systemctl start pwt-b.service")?;
            let s = wait_status(
                m,
                "pwt-b attached after the bus's restart",
                Duration::from_secs(60),
                |s| {
                    matches!(
                        service_entry(s, "pwt-b.service")["attachment"].as_str(),
                        Some("attached" | "attached_in_place")
                    )
                },
            )?;
            eprintln!(
                "{}: pwt-b after the bus's restart: {}",
                m.name(),
                service_entry(&s, "pwt-b.service")
            );
            m.sh("systemctl restart pwt-a.service")?;
            wait_service(m, "pwt-a.service", "attachment", "attached")?;
            ensure!(
                !unit_journal(m, "pwt-a.service")?.contains("starts without its group"),
                "pwt-a after the bus's restart: {}",
                unit_journal(m, "pwt-a.service")?
            );
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn as89_a_forged_owner_loss_is_ignored() {
    // FR-GRP-1: any peer of the system bus can send the daemon
    // a unicast `NameOwnerChanged` with the bus's interface, saying that
    // the system manager left. Only the bus's own signal counts: sent by an
    // unprivileged user to each of the daemon's connections (seen on the
    // bus by a monitor), it neither makes the manager unreachable (no
    // warning in the log) nor stops the groups: the attached service stays
    // attached and a service started afterwards is attached at its start.
    // An invariant of the daemon whatever the library's own filtering: the
    // control run (a build without the daemon's own filter) tells whether the match rule alone
    // already kept the forged signal out.
    each_where(
        "as89_a_forged_owner_loss_is_ignored",
        |c| c.mode == Mode::Router && c.arch == Arch::X86_64,
        |m, c| {
            let spec = install_polywan(m, c)?;
            write_units(
                m,
                &[
                    ("pwt-a.service", sleeping_service("")),
                    ("pwt-b.service", sleeping_service("")),
                ],
            )?;
            let config = polywan_config(&[Uplink::A, Uplink::B], spec.host)
                + &unit_policy("a", "pwt-a.service", "balance")
                + &unit_policy("b", "pwt-b.service", "balance");
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            m.sh("systemctl start pwt-a.service")?;
            wait_service(m, "pwt-a.service", "attachment", "attached")?;
            let owner = m.sh(
                "busctl --system call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus \
                 GetNameOwner s org.freedesktop.systemd1 | awk '{print $2}' | tr -d '\"'",
            )?;
            let owner = owner.trim().to_owned();
            ensure!(owner.starts_with(":1."), "the system manager's unique name: {owner:?}");
            let names = m.sh(&format!(
                "pid=$(systemctl show -p MainPID --value {unit}); \
                 busctl --system list --unique --no-legend | awk -v p=\"$pid\" '$2 == p {{print $1}}'",
                unit = testbed::installed::UNIT
            ))?;
            let names: Vec<&str> = names.split_whitespace().collect();
            ensure!(!names.is_empty(), "the daemon's connections to the system bus");
            let since = m.sh("date +%s")?.trim().to_owned();
            for name in &names {
                // The emitter's status apart; the bus's record of the
                // signal: addressed to the daemon's connection, from
                // another sender than the bus, with the manager's name.
                let seen = m.sh(&format!(
                    "rm -f /run/pwt-monitor; timeout 6 busctl --system monitor --json=short {name} > /run/pwt-monitor 2>&1 & \
                     sleep 1; runuser -u nobody -- busctl --system emit --destination={name} /org/freedesktop/DBus \
                     org.freedesktop.DBus NameOwnerChanged sss org.freedesktop.systemd1 {owner} '' \
                     && echo EMITTED; wait; cat /run/pwt-monitor"
                ))?;
                ensure!(seen.contains("EMITTED"), "busctl emit to {name} failed:\n{seen}");
                let record = seen
                    .lines()
                    .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                    .find(|r| {
                        r["type"] == "signal"
                            && r["path"] == "/org/freedesktop/DBus"
                            && r["interface"] == "org.freedesktop.DBus"
                            && r["member"] == "NameOwnerChanged"
                            && r["destination"] == *name
                            && r["sender"].as_str().is_some_and(|s| s != "org.freedesktop.DBus")
                            && r["payload"]["type"] == "sss"
                            && r["payload"]["data"] == serde_json::json!(["org.freedesktop.systemd1", owner, ""])
                    });
                ensure!(record.is_some(), "the bus shows the forged signal to {name}:\n{seen}");
                eprintln!("{}: the bus shows the forged NameOwnerChanged to {name}", m.name());
            }
            std::thread::sleep(Duration::from_secs(5));
            let log = daemon_log(m, &since)?;
            ensure!(
                !log.contains("the system manager is not reachable"),
                "a peer's signal made the manager unreachable:\n{log}"
            );
            let s = guest_status(m)?;
            ensure!(
                service_entry(&s, "pwt-a.service")["attachment"] == "attached",
                "pwt-a after the forged signal: {}",
                service_entry(&s, "pwt-a.service")
            );
            m.sh("systemctl start pwt-b.service")?;
            wait_service(m, "pwt-b.service", "attachment", "attached")?;
            ensure!(
                !unit_journal(m, "pwt-b.service")?.contains("starts without its group"),
                "pwt-b after the forged signal: {}",
                unit_journal(m, "pwt-b.service")?
            );
            Ok(())
        },
    );
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn as88_full_control_group_ids_on_the_32_bit_kernel() {
    // AS-88 on a 32-bit kernel, where every control group ID exceeds 32
    // bits (its upper half a generation): a slice's group is attached and
    // pinned under its full ID, the one systemd reports (`ControlGroupId`),
    // and adopted by that ID after a restart (the same pin, no second
    // attachment); a registered service is attached by its handshake.
    each_where(
        "as88_full_control_group_ids_on_the_32_bit_kernel",
        |c| c.arch == Arch::Armv7,
        |m, c| {
            // Without flow offload and without the routing check: on the
            // emulated machine nft runs exceed their 10 s deadline, which
            // with offload took PolyWAN's start past the unit's 90 s start
            // timeout, and without it left the table unapplied (`apply_failed`)
            // while the routing check ran (both measured 2026-11-13; the emulation's timing
            // says nothing about real armv7 boards). The case is about
            // control group IDs.
            let off = "flow_offload = \"off\"\n";
            let spec = install_polywan_unchecked(m, c, off)?;
            write_units(
                m,
                &[
                    ("pwt-s.service", sleeping_service("Slice=pwt.slice\n")),
                    ("pwt-a.service", sleeping_service("")),
                ],
            )?;
            let config = polywan_config_routing(&[Uplink::A, Uplink::B], spec.host, off)
                + &terminal_slice_policy()
                + &unit_policy("a", "pwt-a.service", "balance");
            m.op::<_, ()>("installed.configure", &Configure { config, enable: true })?;
            m.sh("systemctl start pwt-s.service pwt-a.service")?;
            let s = wait_status(m, "the slice attached", Duration::from_secs(120), |s| {
                group_entry(s, "unit:pwt.slice")["attached"]["entries"][0]["cgroup"] == "/pwt.slice"
            })?;
            wait_service(m, "pwt-a.service", "attachment", "attached")?;
            let n = group_entry(&s, "unit:pwt.slice")["number"]
                .as_u64()
                .context("the slice's number")?;
            let id: u64 = unit_property(m, "pwt.slice", "ControlGroupId")?.parse()?;
            ensure!(id > u64::from(u32::MAX), "pwt.slice's ID {id:#x} on the 32-bit kernel");
            let pin = format!("g{n:02}-{id:x}");
            let pins = guest_pins(m)?;
            ensure!(pins.contains(&pin), "{pin} among {pins:?}");
            let inode = m.sh(&format!("stat -c %i /sys/fs/bpf/polywan/{pin}"))?;
            m.sh("systemctl restart polywan")?;
            let s = wait_status(m, "the slice adopted", Duration::from_secs(120), |s| {
                group_entry(s, "unit:pwt.slice")["attached"]["entries"][0]["cgroup"] == "/pwt.slice"
            })?;
            let after = m.sh(&format!("stat -c %i /sys/fs/bpf/polywan/{pin}"))?;
            ensure!(after == inode, "the pin was replaced: inode {inode} then {after}");
            let ours: Vec<String> = guest_pins(m)?
                .into_iter()
                .filter(|p| p.starts_with(&format!("g{n:02}-")))
                .collect();
            ensure!(
                ours == vec![pin.clone()],
                "the slice's pins after the restart: {ours:?}"
            );
            // The attachment's field bears the code's name.
            ensure!(
                group_entry(&s, "unit:pwt.slice")["attached"]["entries"][0]
                    [::polywan::doc::Code::CoverageUnknown.as_str()]
                    == false,
                "{}",
                group_entry(&s, "unit:pwt.slice")
            );
            eprintln!("{}: pwt.slice {id:#x}, pin {pin} adopted", m.name());
            Ok(())
        },
    );
}

/// The marks a launched program's sockets get (AS-90, vm): one script with
/// a mode per cell, run as the test user through the launcher.
const MARK_SCRIPT: &str = r#"import os, socket, sys, time
SO_MARK = getattr(socket, "SO_MARK", 36)
def mark(s=None):
    s = s or socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    return s.getsockopt(socket.SOL_SOCKET, SO_MARK) & 0xffffffff
def put(out, text):
    with open(out + ".tmp", "w") as f:
        f.write(text)
    os.rename(out + ".tmp", out)
mode = sys.argv[1]
if mode == "first":
    print(mark())
elif mode == "child":
    pid = os.fork()
    if pid == 0:
        print(mark(), flush=True)
        os._exit(0)
    os.waitpid(pid, 0)
elif mode == "daemon":
    if os.fork():
        sys.exit(0)
    os.setsid()
    if os.fork():
        os._exit(0)
    time.sleep(1)
    put(sys.argv[2], str(mark()))
elif mode == "inherit":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.set_inheritable(True)
    os.execvp(sys.argv[2], sys.argv[2:] + [str(s.fileno())])
elif mode == "fd":
    print(mark(socket.socket(fileno=int(sys.argv[2]))), mark())
elif mode == "wait":
    while not os.path.exists(sys.argv[2] + ".go"):
        time.sleep(0.1)
    put(sys.argv[2], str(mark()))
elif mode == "probe":
    while True:
        if os.path.exists(sys.argv[2] + ".go"):
            os.remove(sys.argv[2] + ".go")
            put(sys.argv[2], str(mark()))
        time.sleep(0.1)
"#;

/// A single-instance program (a stand-in for a browser or a GApplication
/// program: a `Gio.Application`), whose activation, also one forwarded by
/// a second instance, appends its new socket's mark to a file.
const GAPP_SCRIPT: &str = r#"import socket, sys
from gi.repository import Gio
SO_MARK = getattr(socket, "SO_MARK", 36)
def activate(app):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with open(sys.argv[1], "a") as f:
        f.write("%d\n" % (s.getsockopt(socket.SOL_SOCKET, SO_MARK) & 0xffffffff))
    app.hold()
flags = getattr(Gio.ApplicationFlags, "DEFAULT_FLAGS", Gio.ApplicationFlags.FLAGS_NONE)
app = Gio.Application(application_id="org.polywan.Pwt", flags=flags)
app.connect("activate", activate)
sys.exit(app.run([sys.argv[0]]))
"#;

/// Runs `cmd` as `user` in their home, with their own runtime directory
/// and session bus (a desktop user's environment).
fn as_user(m: &Machine, user: &str, cmd: &str) -> Result<std::process::Output> {
    m.ssh(&format!(
        "u=$(id -u {user}); cd /home/{user} && runuser -u {user} -- env XDG_RUNTIME_DIR=/run/user/$u DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$u/bus {cmd}"
    ))
}

/// [`as_user`], its standard output when it succeeds.
fn as_user_ok(m: &Machine, user: &str, cmd: &str) -> Result<String> {
    let out = as_user(m, user, cmd)?;
    ensure!(
        out.status.success(),
        "{cmd} as {user}: {}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Waits for the file `path` in the guest; its contents.
fn wait_file(m: &Machine, path: &str) -> Result<String> {
    m.wait_for(path, Duration::from_secs(15), Duration::from_millis(300), || {
        let t = m.sh(&format!("cat {path} 2>/dev/null || true"))?;
        Ok((!t.trim().is_empty()).then(|| t.trim().to_owned()))
    })
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn as90_launches_in_a_desktop_session() {
    // AS-90 (vm, desktop sessions: the cells the namespace cases cannot
    // reach). PolyWAN installed in host mode, a launcher group `work`; the
    // test user alice (lingering, her user manager and session bus as the
    // desktop provides them, a member of `api.group`) launches through her
    // own manager. The first socket of PROGRAM, of its child and of a
    // double-forked daemon carry the group's mark, and a launched program's
    // connections leave through the group's selection; a socket inherited from
    // the launcher's parent does not, a new one does; a process started
    // through `systemd-run --user --scope` inside the launch escapes
    // (documented); a single-instance program already running outside the
    // group takes the launch over and its socket is unmarked (documented;
    // a Gio.Application stands in for a browser, where python's gi is
    // installed); the launch scope's pin is removed once it ends; a
    // PROGRAM that does not exist exits with 127; alice's launch with
    // root's `XDG_RUNTIME_DIR` (as `sudo -u` leaves it) reaches her own
    // bus; `attach --pid` marks alice's running process when alice asks,
    // and bob is refused (`not_permitted`). Substitutes, recorded: the
    // user's commands run through `runuser` from root's SSH session, not
    // from her graphical session; `uwsm-app` (Omarchy's launcher) is not
    // exercised, `systemd-run --scope` being the same escape.
    each_where(
        "as90_launches_in_a_desktop_session",
        |c| c.desktop && c.users,
        |m, c| {
            let spec = install_polywan(m, c)?;
            m.sh("usermod -aG polywan alice && usermod -aG polywan bob")?;
            m.sh(&format!("cat > /usr/local/bin/pwt-mark.py <<'EOS'\n{MARK_SCRIPT}EOS\n"))?;
            m.sh(&format!("cat > /usr/local/bin/pwt-gapp.py <<'EOS'\n{GAPP_SCRIPT}EOS\n"))?;
            let policy = "\n[[policy]]\nname = \"work\"\nscope = \"local\"\nlauncher = \"work\"\nuplink = \"b\"\nfallback = \"balance\"\n";
            m.op::<_, ()>(
                "installed.configure",
                &Configure {
                    config: polywan_config(&[Uplink::A, Uplink::B], spec.host) + policy,
                    enable: true,
                },
            )?;
            let s = wait_status(m, "the launcher group", Duration::from_secs(30), |s| {
                group_entry(s, "launcher:work")["number"].as_u64().is_some()
            })?;
            let n = group_entry(&s, "launcher:work")["number"].as_u64().unwrap_or_default();
            let want = group_mark(&s, "launcher:work")?.to_string();
            let launch = |rest: &str| format!("polywan launch work -- python3 /usr/local/bin/pwt-mark.py {rest}");

            let first = as_user_ok(m, "alice", &launch("first"))?;
            ensure!(first == want, "PROGRAM's first socket: {first} (want {want})");
            let child = as_user_ok(m, "alice", &launch("child"))?;
            ensure!(child == want, "its child's: {child} (want {want})");
            as_user_ok(m, "alice", &launch("daemon /home/alice/pwt-daemon"))?;
            let daemon = wait_file(m, "/home/alice/pwt-daemon")?;
            ensure!(daemon == want, "a double-forked daemon's: {daemon} (want {want})");
            let inherited = as_user_ok(
                m,
                "alice",
                "python3 /usr/local/bin/pwt-mark.py inherit polywan launch work -- python3 /usr/local/bin/pwt-mark.py fd",
            )?;
            ensure!(
                inherited == format!("0 {want}"),
                "an inherited socket, then a new one: {inherited} (want 0 {want})"
            );
            let escaped = as_user_ok(
                m,
                "alice",
                "polywan launch work -- systemd-run --user --scope --quiet python3 /usr/local/bin/pwt-mark.py first",
            )?;
            ensure!(
                escaped == "0",
                "a process escaped through systemd-run --scope: {escaped}"
            );
            eprintln!(
                "{}: marks: first {first}, child {child}, daemon {daemon}, inherited/new {inherited}, escaped {escaped}",
                m.name()
            );
            // AS-61 under the packaged unit: a launched program's own
            // connections, unbound, leave through the group's selection, to
            // destinations that ordinary traffic reaches through A.
            let dsts = ordinary_through_a(m, &spec.families())?;
            let list: Vec<String> = dsts.iter().map(ToString::to_string).collect();
            let out = as_user_ok(
                m,
                "alice",
                &format!(
                    "polywan launch work -- {GUEST_BIN} agent connect --count {} --timeout-ms 3000 {}",
                    4 * dsts.len(),
                    list.join(" ")
                ),
            )?;
            let routed: Vec<ConnResult> =
                serde_json::from_str(&out).with_context(|| format!("the launch's results: {out}"))?;
            eprintln!("{}: launched connections: {}", m.name(), connections_text(&routed));
            group_through_b(m, "the launched program", &routed, &dsts, 4)?;

            // The ended launches' scopes are gone: their pins removed.
            let prefix = format!("g{n:02}-");
            m.wait_for(
                "the ended launches' pins removed",
                Duration::from_secs(20),
                Duration::from_millis(500),
                || Ok(guest_pins(m)?.iter().all(|p| !p.starts_with(&prefix)).then_some(())),
            )?;

            // A PROGRAM that does not exist, after an attached answer.
            let missing = as_user(m, "alice", "polywan launch work -- /nonexistent/pwt")?;
            ensure!(
                missing.status.code() == Some(127),
                "a missing PROGRAM: {} {}",
                missing.status,
                String::from_utf8_lossy(&missing.stderr)
            );
            // Root's runtime directory left in the environment.
            let sudo = as_user_ok(m, "alice", &format!("XDG_RUNTIME_DIR=/run/user/0 {}", launch("first")))?;
            ensure!(sudo == want, "with root's XDG_RUNTIME_DIR: {sudo}");

            // A single-instance program already running outside the group.
            if m.sh("python3 -c 'import gi; from gi.repository import Gio' && echo yes || true")?
                .contains("yes")
            {
                as_user_ok(
                    m,
                    "alice",
                    "systemd-run --user --quiet --unit=pwt-gapp python3 /usr/local/bin/pwt-gapp.py /home/alice/pwt-gapp",
                )?;
                wait_file(m, "/home/alice/pwt-gapp")?;
                as_user_ok(
                    m,
                    "alice",
                    "polywan launch work -- python3 /usr/local/bin/pwt-gapp.py /home/alice/pwt-gapp",
                )?;
                let lines = m.wait_for(
                    "the handed-off activation",
                    Duration::from_secs(15),
                    Duration::from_millis(300),
                    || {
                        let t = m.sh("cat /home/alice/pwt-gapp")?;
                        Ok((t.lines().count() >= 2).then_some(t))
                    },
                )?;
                ensure!(
                    lines.lines().nth(1) == Some("0"),
                    "the running instance's socket after the hand-off: {lines}"
                );
                as_user(m, "alice", "systemctl --user stop pwt-gapp")?;
                eprintln!("{}: a single-instance program took the launch over, unmarked", m.name());
            } else {
                eprintln!(
                    "{}: no python gi: the single-instance hand-off is not exercised",
                    m.name()
                );
            }

            // attach --pid: alice's own running process; bob refused.
            as_user_ok(
                m,
                "alice",
                "systemd-run --user --quiet --unit=pwt-wait python3 /usr/local/bin/pwt-mark.py wait /home/alice/pwt-wait",
            )?;
            let pid = as_user_ok(m, "alice", "systemctl --user show -P MainPID pwt-wait")?;
            let bob = as_user(m, "bob", &format!("polywan attach work --pid {pid}"))?;
            ensure!(
                bob.status.code() == Some(1)
                    && String::from_utf8_lossy(&bob.stderr).contains("belongs to another user"),
                "bob attaching alice's process: {} {}",
                bob.status,
                String::from_utf8_lossy(&bob.stderr)
            );
            as_user_ok(m, "alice", &format!("polywan attach work --pid {pid}"))?;
            m.sh("touch /home/alice/pwt-wait.go")?;
            let attached = wait_file(m, "/home/alice/pwt-wait")?;
            ensure!(attached == want, "alice's attached process: {attached} (want {want})");
            Ok(())
        },
    );
}

/// The mark of a new socket of the process running [`MARK_SCRIPT`]'s
/// `probe` mode on `file`, asked now.
fn probe_mark(m: &Machine, file: &str) -> Result<u64> {
    m.sh(&format!("rm -f {file} && touch {file}.go"))?;
    let t = wait_file(m, file)?;
    t.parse().with_context(|| format!("{file}: {t}"))
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn as105_user_slice_takes_precedence_on_a_desktop() {
    // AS-105 (vm, a desktop session: the cell the namespace case leaves,
    // since on its host `user.slice` holds the suite's own session). On a
    // desktop `user.slice` holds every user's session, the graphical one
    // included. A terminal `unit` policy on it (A, `block`) beside an
    // `application` policy (`org.polywan.Cov`, B) and a `launcher`
    // policy (`web`, B, `block`); alice's scope under the application's
    // id in her user manager (`app-org.polywan.Cov-1.scope`, alive from
    // before PolyWAN's groups to the end) answers probes with a new
    // socket's mark, and so does another of her processes (a user service,
    // for `attach --pid`). In order: a start with the three policies and no
    // pins; a reload that removes the slice's policy; a reload that adds it
    // again; a restart that finds the pins; a reload that removes it again.
    // With the slice's policy the slice is attached, never in conflict, the
    // scope covered (`group_covered_by_unit`, no `group_conflict`, no
    // `group_attachment_failed`), its new sockets carry the slice's value,
    // and a launch and `attach --pid` are refused with `covered_by_unit`
    // before the program runs. Without it the application is attached in
    // place (its value: the case's own control of the marks), a launch and
    // `attach --pid` carry the launcher's value, and after the last removal
    // the attachment `--pid` made before the slice's policy is not made
    // again. The slice's attachment failing once is the namespace case's
    // (a fault the packaged unit cannot inject). Substitute, recorded:
    // alice's commands run through `runuser` from root's SSH session, in
    // her own manager's scopes as from her graphical session.
    each_where(
        "as105_user_slice_takes_precedence_on_a_desktop",
        |c| c.desktop && c.users,
        |m, c| {
            let spec = install_polywan(m, c)?;
            m.sh("usermod -aG polywan alice")?;
            m.sh(&format!("cat > /usr/local/bin/pwt-mark.py <<'EOS'\n{MARK_SCRIPT}EOS\n"))?;
            let uid = m.sh("id -u alice")?.trim().to_owned();
            let (slice_key, app_key, web_key) = ("unit:user.slice", "application:org.polywan.Cov", "launcher:web");
            let scope =
                format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/app-org.polywan.Cov-1.scope");
            let policy = |name: &str, who: &str, uplink: &str, fallback: &str| {
                format!(
                    "\n[[policy]]\nname = \"{name}\"\nscope = \"local\"\n{who}\nuplink = \"{uplink}\"\nfallback = \"{fallback}\"\n"
                )
            };
            let config = |with_slice: bool| {
                let mut p = polywan_config(&[Uplink::A, Uplink::B], spec.host)
                    + &policy("app", "application = \"org.polywan.Cov\"", "b", "balance")
                    + &policy("web", "launcher = \"web\"", "b", "block");
                if with_slice {
                    p += &policy("everyone", "unit = \"user.slice\"", "a", "block");
                }
                p
            };
            // Alice's processes, before PolyWAN's groups.
            as_user_ok(
                m,
                "alice",
                "systemd-run --user --quiet --scope --unit=app-org.polywan.Cov-1.scope setsid -f \
                 python3 /usr/local/bin/pwt-mark.py probe /home/alice/pwt-cov > /dev/null 2>&1 < /dev/null",
            )?;
            as_user_ok(
                m,
                "alice",
                "systemd-run --user --quiet --unit=pwt-other python3 /usr/local/bin/pwt-mark.py probe /home/alice/pwt-other",
            )?;
            let other_pid = as_user_ok(m, "alice", "systemctl --user show -P MainPID pwt-other")?;
            ensure!(
                probe_mark(m, "/home/alice/pwt-cov")? == 0,
                "alice's scope before the groups"
            );
            let covered = |s: &serde_json::Value, key: &str| -> Vec<(String, String)> {
                group_entry(s, key)["covered"]["entries"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|c| Some((c["cgroup"].as_str()?.to_owned(), c["by"].as_str()?.to_owned())))
                    .collect()
            };
            let ran = "/home/alice/pwt-ran";
            let slice_wins = |when: &str| -> Result<()> {
                let s = wait_status(
                    m,
                    &format!("{when}: the slice attached, the scope covered"),
                    Duration::from_secs(45),
                    |s| {
                        attached_to(s, slice_key).iter().any(|c| c == "/user.slice")
                            && covered(s, app_key).contains(&(scope.clone(), slice_key.to_owned()))
                            && attached_to(s, app_key).is_empty()
                            && has_code(s, ::polywan::doc::Code::GroupCoveredByUnit.as_str())
                    },
                )?;
                ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::GroupCoveredByUnit);
                for code in [
                    ::polywan::doc::Code::GroupConflict,
                    ::polywan::doc::Code::GroupAttachmentFailed,
                ] {
                    ensure!(
                        !has_code(&s, code.as_str()),
                        "{when}: {} shown: {}",
                        code.as_str(),
                        s["findings"]["entries"]
                    );
                }
                let want = group_mark(&s, slice_key)?;
                let got = probe_mark(m, "/home/alice/pwt-cov")?;
                ensure!(
                    got == want,
                    "{when}: the scope's new socket {got:#x} (want the slice's {want:#x})"
                );
                // A launch and an attachment inside the slice: refused
                // before the program runs.
                m.sh(&format!("rm -f {ran}"))?;
                let out = as_user(m, "alice", &format!("polywan launch web -- touch {ran}"))?;
                let err = String::from_utf8_lossy(&out.stderr).into_owned();
                ensure!(
                    out.status.code() == Some(1)
                        && err.contains("covered_by_unit")
                        && m.sh(&format!("test -e {ran} && echo ran || true"))?.trim().is_empty(),
                    "{when}: launch: {} {err}",
                    out.status
                );
                let out = as_user(m, "alice", &format!("polywan attach web --pid {other_pid}"))?;
                let err = String::from_utf8_lossy(&out.stderr).into_owned();
                ensure!(
                    out.status.code() == Some(1) && err.contains("covered_by_unit") && err.contains("user.slice"),
                    "{when}: attach --pid: {} {err}",
                    out.status
                );
                eprintln!(
                    "{}: {when}: the slice's value {want:#x} on alice's scope; launch and attach refused",
                    m.name()
                );
                Ok(())
            };
            let app_in_place = |when: &str| -> Result<serde_json::Value> {
                let s = wait_status(
                    m,
                    &format!("{when}: the application attached in place"),
                    Duration::from_secs(45),
                    |s| {
                        group_entry(s, app_key)["attached"]["entries"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .any(|a| a["cgroup"] == scope.as_str() && a["in_place"] == true)
                            && covered(s, app_key).is_empty()
                            && attached_to(s, slice_key).is_empty()
                            && !has_code(s, ::polywan::doc::Code::GroupCoveredByUnit.as_str())
                    },
                )?;
                let want = group_mark(&s, app_key)?;
                let got = probe_mark(m, "/home/alice/pwt-cov")?;
                ensure!(
                    got == want,
                    "{when}: the scope's new socket {got:#x} (want the application's {want:#x})"
                );
                Ok(s)
            };

            // A start with the three policies and no pins.
            m.op::<_, ()>(
                "installed.configure",
                &Configure {
                    config: config(true),
                    enable: true,
                },
            )?;
            slice_wins("a start without pins")?;

            // The slice's policy removed: the application in place; a
            // launch and `attach --pid` carry the launcher's value.
            write_guest_config(m, &config(false))?;
            ensure!(
                guest_reload(m)?["result"] == "applied",
                "the reload without the slice's policy"
            );
            let s = app_in_place("the slice's policy removed")?;
            let web = group_mark(&s, web_key)?;
            let launched = as_user_ok(
                m,
                "alice",
                "polywan launch web -- python3 /usr/local/bin/pwt-mark.py first",
            )?;
            ensure!(
                launched == web.to_string(),
                "a launch: {launched} (want the launcher's {web})"
            );
            as_user_ok(m, "alice", &format!("polywan attach web --pid {other_pid}"))?;
            wait_attached_to(m, web_key, "/pwt-other.service")?;
            let got = probe_mark(m, "/home/alice/pwt-other")?;
            ensure!(got == web, "attached by --pid: {got:#x} (want the launcher's {web:#x})");

            // A reload that adds the slice's policy: the attachments inside
            // the slice removed, the launcher's too.
            write_guest_config(m, &config(true))?;
            ensure!(
                guest_reload(m)?["result"] == "applied",
                "the reload with the slice's policy"
            );
            slice_wins("a reload that adds the slice's policy")?;
            let s = guest_status(m)?;
            ensure!(
                attached_to(&s, web_key).is_empty()
                    && covered(&s, web_key)
                        .iter()
                        .any(|(c, by)| c.ends_with("/pwt-other.service") && by == slice_key),
                "the launcher's attachment covered: {}",
                s["groups"]
            );

            // A restart that finds the pins.
            m.sh(&format!("systemctl restart {}", testbed::installed::UNIT))?;
            slice_wins("a restart with pins")?;

            // Removed again: the application in place, the attachment
            // `--pid` made not made again.
            write_guest_config(m, &config(false))?;
            ensure!(
                guest_reload(m)?["result"] == "applied",
                "the second reload without the slice's policy"
            );
            let s = app_in_place("the slice's policy removed again")?;
            ensure!(
                attached_to(&s, web_key).is_empty(),
                "the launcher's attachment made again: {}",
                s["groups"]
            );
            let got = probe_mark(m, "/home/alice/pwt-other")?;
            ensure!(got == 0, "the formerly attached process after the removal: {got:#x}");
            as_user(m, "alice", "systemctl --user stop pwt-other")?;
            end_processes(m, "alice", "pwt-mark.py probe")?;
            Ok(())
        },
    );
}

/// Holds every connection it accepts on 127.0.0.1:PORT without answering,
/// so that a real program's connections stay open for `ss`.
const HOLD_SCRIPT: &str = r#"import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(64)
held = []
while True:
    held.append(s.accept()[0])
"#;

/// The port of [`HOLD_SCRIPT`] in the desktop cases.
const HOLD_PORT: u16 = 8765;

/// The connections to 127.0.0.1:`port`, as `ss` shows them: the process,
/// the socket's mark (0 when it has none) and its control group.
fn marks_to(m: &Machine, port: u16) -> Result<Vec<(String, u64, String)>> {
    let out = m.sh(&format!("ss -tnpeH dst 127.0.0.1:{port} || true"))?;
    Ok(out
        .lines()
        .filter_map(|l| {
            let process = l.split("users:((\"").nth(1)?.split('"').next()?.to_owned();
            let mark = l
                .split(" fwmark:0x")
                .nth(1)
                .and_then(|r| u64::from_str_radix(r.split_whitespace().next()?, 16).ok())
                .unwrap_or(0);
            let cgroup = l.split(" cgroup:").nth(1)?.split_whitespace().next()?.to_owned();
            Some((process, mark, cgroup))
        })
        .collect())
}

/// Waits for connections to [`HOLD_PORT`] whose process name or control
/// group contains `from`; their marks.
fn wait_marks(m: &Machine, from: &str) -> Result<Vec<u64>> {
    m.wait_for(
        &format!("connections from {from}"),
        Duration::from_secs(45),
        Duration::from_millis(500),
        || {
            let marks: Vec<u64> = marks_to(m, HOLD_PORT)?
                .into_iter()
                .filter(|(p, _, c)| p.contains(from) || c.contains(from))
                .map(|(_, mark, _)| mark)
                .collect();
            Ok((!marks.is_empty()).then_some(marks))
        },
    )
}

/// The control groups the status shows attached to the group `key`.
fn attached_to(s: &serde_json::Value, key: &str) -> Vec<String> {
    group_entry(s, key)["attached"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| a["cgroup"].as_str().map(str::to_owned))
        .collect()
}

/// Waits until a control group whose path contains `scope` is attached to
/// the group `key`; its path.
fn wait_attached_to(m: &Machine, key: &str, scope: &str) -> Result<String> {
    let s = wait_status(m, &format!("{scope} attached to {key}"), Duration::from_secs(45), |s| {
        attached_to(s, key).iter().any(|c| c.contains(scope))
    })?;
    Ok(attached_to(&s, key)
        .into_iter()
        .find(|c| c.contains(scope))
        .unwrap_or_default())
}

/// The group `key`'s value in a socket's mark (`0xa0 + g` in the field).
fn group_mark(s: &serde_json::Value, key: &str) -> Result<u64> {
    let n = group_entry(s, key)["number"]
        .as_u64()
        .with_context(|| format!("{key} has no number: {}", s["groups"]))?;
    Ok((0xa0 + n) << 24)
}

/// Ends `user`'s processes whose command line contains `pattern`, and
/// waits until they are gone.
fn end_processes(m: &Machine, user: &str, pattern: &str) -> Result<()> {
    m.sh(&format!("pkill -u {user} -f -- '{pattern}' || true"))?;
    m.wait_for(
        &format!("{user}'s {pattern} ended"),
        Duration::from_secs(30),
        Duration::from_millis(500),
        || {
            let left = m.sh(&format!("pgrep -u {user} -f -- '{pattern}' || true"))?;
            if left.trim().is_empty() {
                return Ok(Some(()));
            }
            m.sh(&format!("pkill -9 -u {user} -f -- '{pattern}' || true"))?;
            Ok(None)
        },
    )
}

/// Starts `user`'s graphical Hyprland session under uwsm through SDDM's
/// automatic login, where the machine has one (Omarchy); whether it runs.
fn hyprland_session(m: &Machine, user: &str) -> Result<bool> {
    let has = m.sh(
        "command -v uwsm-app >/dev/null && command -v Hyprland >/dev/null && test -e /usr/share/wayland-sessions/hyprland-uwsm.desktop && systemctl -q is-enabled sddm && echo yes || true",
    )?;
    if !has.contains("yes") {
        return Ok(false);
    }
    m.sh(&format!(
        "mkdir -p /etc/sddm.conf.d && printf '[Autologin]\\nUser={user}\\nSession=hyprland-uwsm\\n' > /etc/sddm.conf.d/zz-polywan-test.conf && systemctl restart sddm"
    ))?;
    m.wait_for(
        &format!("{user}'s Hyprland session"),
        Duration::from_secs(120),
        Duration::from_secs(1),
        || {
            let out = m.ssh(&format!(
                "pgrep -u {user} -f 'uwsm aux app-daemon' >/dev/null && {}",
                hyprctl(user, "monitors")
            ))?;
            Ok(out.status.success().then_some(()))
        },
    )?;
    Ok(true)
}

/// A shell command running `hyprctl ARGS` as `user`, in their session.
fn hyprctl(user: &str, args: &str) -> String {
    format!(
        "(u=$(id -u {user}); H=$(ls /run/user/$u/hypr 2>/dev/null | head -1); [ -n \"$H\" ] && runuser -u {user} -- env XDG_RUNTIME_DIR=/run/user/$u HYPRLAND_INSTANCE_SIGNATURE=$H hyprctl {args})"
    )
}

/// Runs `cmd` in `user`'s Hyprland session as a key binding does (the
/// compositor's own exec, the session's environment). `cmd` holds no
/// quotes.
fn hypr_exec(m: &Machine, user: &str, cmd: &str) -> Result<()> {
    let lua = m.sh(&format!(
        "{} 2>&1 || true",
        hyprctl(user, &format!("dispatch 'hl.dsp.exec_cmd(\"{cmd}\")'"))
    ))?;
    if lua.trim() == "ok" {
        return Ok(());
    }
    // Hyprland before its Lua configuration (0.5x): `dispatch exec`.
    let out = m.sh(&format!("{} 2>&1", hyprctl(user, &format!("dispatch exec -- {cmd}"))))?;
    ensure!(out.trim() == "ok", "hyprctl exec {cmd}: {lua} / {out}");
    Ok(())
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn as91_applications_and_following_on_desktops() {
    // AS-91 and AS-99 (vm, desktop targets), and AS-90's cells owed to a
    // real graphical session. PolyWAN installed in host mode with a
    // launcher group `work` and an application group `pwt-mark` (an id
    // with a hyphen, which systemd escapes as \x2d), both through line B.
    // Real programs' marks are read by `ss` on their connections to a
    // local server that holds them open. Per target, what it offers:
    //
    // - Snap Firefox (ubuntu2604-desktop): `application =
    //   "snap.firefox.firefox"` attaches its `snap.firefox.firefox-UUID
    //   .scope` and marks its connections; launched through `polywan
    //   launch` while that policy exists, the moved scope stays in the
    //   application group and the launch is reported not followed
    //   (`group_conflict`, one control group, one group); once a reload
    //   removes the policy, PolyWAN's retry follows it into the launcher
    //   group; a fresh launch is followed and its connections marked.
    // - A Flatpak application installed (fedora44-workstation's snapshot
    //   has Neovim from Flathub, run headless): `flatpak run` gives
    //   `app-flatpak-ID-NUMBER.scope`, whose number is no PID, listed with
    //   the kind `flatpak` and followed from a launch by its processes.
    // - A Hyprland session under uwsm (omarchy; the installing user's
    //   session, started by SDDM's automatic login, with Omarchy's own
    //   configuration): a program started by the compositor's exec through
    //   `uwsm-app`, as Omarchy's bindings do, gets
    //   `app-Hyprland-pwt\x2dmark-RANDOM.scope` and the application group
    //   (escaped id parsed before unescaping); `polywan launch` from the
    //   session marks its program (AS-90); a program started through
    //   `uwsm-app` inside a launch leaves the launch scope, so it gets the
    //   application group's value, not the launcher's (AS-90, documented);
    //   real Chromium and Obsidian (Electron) launched through `polywan
    //   launch` move to `app-org.chromium.Chromium-PID.scope` and
    //   `app-md.obsidian.Obsidian-PID.scope` and are followed, Chromium's
    //   connections marked; Chromium started by a wrapper that exits
    //   before the move is an unmatched scope, not attached; a launch
    //   handed off to a Chromium already running outside the group is not
    //   followed and its page's connection is unmarked (AS-90,
    //   documented).
    // - Every desktop target (AS-99): `polywan applications --json`, run
    //   by bob, lists the applications of alice and bob with their kinds
    //   and groups, and the id listed for each is the one its policy uses.
    //
    // Substitutes, recorded: bob's systemd-scheme application is started
    // by `systemd-run --user --scope` (GNOME's own `app-gnome-ID-PID
    // .scope` needs a user's GNOME session, which these targets do not
    // log in); Snap Firefox and the Flatpak run headless from root's SSH
    // session through `runuser` (they move into their own scopes in the
    // user's manager either way); on omarchy the session is the
    // installing user's (`ftr`), with SDDM's automatic login added for
    // the case.
    each_where(
        "as91_applications_and_following_on_desktops",
        |c| c.desktop && c.users,
        |m, c| {
            let spec = install_polywan(m, c)?;
            m.sh("usermod -aG polywan alice && usermod -aG polywan bob && usermod -aG polywan ftr")?;
            m.sh(&format!("cat > /usr/local/bin/pwt-mark.py <<'EOS'\n{MARK_SCRIPT}EOS\n"))?;
            m.sh(&format!("cat > /usr/local/bin/pwt-hold.py <<'EOS'\n{HOLD_SCRIPT}EOS\n"))?;
            // `pwt-mark FILE`: a program whose name gives uwsm-app the id
            // `pwt-mark` (its socket's mark written, it stays for the
            // status to show its scope); `pwt-wrap PROGRAM...`: a wrapper that starts
            // PROGRAM in the background and exits at once.
            m.sh(
                "printf '#!/bin/sh\\npython3 /usr/local/bin/pwt-mark.py daemon \"$1\"\\nexec sleep 600\\n' > /usr/local/bin/pwt-mark && \
                 printf '#!/bin/sh\\n\"$@\" > /dev/null 2>&1 &\\n' > /usr/local/bin/pwt-wrap && \
                 chmod 755 /usr/local/bin/pwt-mark /usr/local/bin/pwt-wrap",
            )?;
            m.sh(&format!(
                "setsid -f python3 /usr/local/bin/pwt-hold.py {HOLD_PORT} > /dev/null 2>&1 < /dev/null"
            ))?;
            let base = polywan_config(&[Uplink::A, Uplink::B], spec.host);
            let policy = |name: &str, who: &str| {
                format!(
                    "\n[[policy]]\nname = \"{name}\"\nscope = \"local\"\n{who}\nuplink = \"b\"\nfallback = \"balance\"\n"
                )
            };
            let common = policy("work", "launcher = \"work\"") + &policy("pwt", "application = \"pwt-mark\"");
            let snap_policy = policy("firefox", "application = \"snap.firefox.firefox\"");
            let first = if c.firefox_snap {
                format!("{common}{snap_policy}")
            } else {
                common.clone()
            };
            m.op::<_, ()>(
                "installed.configure",
                &Configure {
                    config: base.clone() + &first,
                    enable: true,
                },
            )?;
            let s = wait_status(m, "the groups", Duration::from_secs(30), |s| {
                group_entry(s, "launcher:work")["number"].as_u64().is_some()
                    && group_entry(s, "application:pwt-mark")["number"].as_u64().is_some()
            })?;
            let work = group_mark(&s, "launcher:work")?;
            let app = group_mark(&s, "application:pwt-mark")?;
            let url = |path: &str| format!("http://127.0.0.1:{HOLD_PORT}/{path}");
            let mut listed: Vec<(&str, &str, String)> = Vec::new();

            // bob's systemd-scheme application, for the listing.
            as_user_ok(
                m,
                "bob",
                "systemd-run --user --quiet --scope --unit=app-pwt\\\\x2dmark-$$.scope setsid -f sh -c 'python3 /usr/local/bin/pwt-mark.py wait /home/bob/pwt-app; exec sleep 600' > /dev/null 2>&1 < /dev/null",
            )?;
            m.sh("touch /home/bob/pwt-app.go")?;
            let bobs = wait_file(m, "/home/bob/pwt-app")?;
            ensure!(
                bobs == app.to_string(),
                "bob's pwt-mark application: {bobs} (want {app})"
            );
            listed.push(("bob", "pwt-mark", "systemd".into()));

            if c.firefox_snap {
                let key = "application:snap.firefox.firefox";
                let snap = group_mark(&guest_status(m)?, key)?;
                let firefox = |rest: &str| {
                    format!(
                        "HOME=/home/alice setsid -f {rest} --headless {} > /dev/null 2>&1 < /dev/null",
                        url("ff")
                    )
                };
                // Selected by its id, from alice's shell.
                as_user_ok(m, "alice", &firefox("firefox"))?;
                let scope = wait_attached_to(m, key, "/snap.firefox.firefox-")?;
                let marks = wait_marks(m, "/snap.firefox.firefox-")?;
                ensure!(
                    marks.iter().all(|&x| x == snap),
                    "Snap Firefox's connections: {marks:x?} (want {snap:x})"
                );
                eprintln!("{}: Snap Firefox in {scope}, marks {marks:x?}", m.name());
                listed.push(("alice", "snap.firefox.firefox", "snap".into()));
                let apps: serde_json::Value =
                    serde_json::from_str(&as_user_ok(m, "bob", "polywan applications --json")?)?;
                check_listed(&apps, &listed, |id| match id {
                    "pwt-mark" => Some("application:pwt-mark".into()),
                    "snap.firefox.firefox" => Some(key.into()),
                    _ => None,
                })?;
                end_processes(m, "alice", "/snap/firefox/")?;

                // Launched while the application policy claims the scope.
                as_user_ok(m, "alice", &firefox("polywan launch work -- firefox"))?;
                let s = wait_status(m, "the launch not followed", Duration::from_secs(45), |s| {
                    s["groups"]["launches_not_followed"]["entries"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|n| {
                            n["scope"]
                                .as_str()
                                .is_some_and(|x| x.contains("/snap.firefox.firefox-"))
                                && n["reason"] == ::polywan::doc::Code::GroupConflict.as_str()
                        })
                        && has_code(s, ::polywan::doc::Code::LaunchNotFollowed.as_str())
                })?;
                ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::LaunchNotFollowed);
                let moved = attached_to(&s, key)
                    .into_iter()
                    .find(|x| x.contains("/snap.firefox.firefox-"));
                ensure!(moved.is_some(), "the moved scope stays in {key}: {}", s["groups"]);
                // The policy removed: the retry follows the scope.
                write_guest_config(m, &(base.clone() + &common))?;
                let r = guest_reload(m)?;
                ensure!(r["result"] == "applied", "reload without the Snap policy: {r}");
                let followed = wait_attached_to(m, "launcher:work", "/snap.firefox.firefox-")?;
                let s = guest_status(m)?;
                ensure!(
                    s["groups"]["launches_not_followed"]["entries"]
                        .as_array()
                        .is_none_or(Vec::is_empty),
                    "still not followed: {}",
                    s["groups"]
                );
                eprintln!(
                    "{}: the conflict reported, then {followed} followed by the retry",
                    m.name()
                );
                end_processes(m, "alice", "/snap/firefox/")?;
                // A fresh launch: followed, its connections marked.
                as_user_ok(m, "alice", &firefox("polywan launch work -- firefox"))?;
                let followed = wait_attached_to(m, "launcher:work", "/snap.firefox.firefox-")?;
                let marks = wait_marks(m, "/snap.firefox.firefox-")?;
                ensure!(
                    marks.iter().all(|&x| x == work),
                    "the followed Firefox's connections: {marks:x?} (want {work:x})"
                );
                eprintln!(
                    "{}: launched Snap Firefox followed into {followed}, marks {marks:x?}",
                    m.name()
                );
                end_processes(m, "alice", "/snap/firefox/")?;
            }

            let flatpak_app = if c.flatpak {
                m.sh("flatpak list --app --columns=application 2>/dev/null | head -1")?
                    .trim()
                    .to_owned()
            } else {
                String::new()
            };
            if flatpak_app.is_empty() {
                eprintln!(
                    "{}: no Flatpak application installed: the Flatpak cells are not exercised",
                    m.name()
                );
            } else {
                // Launched: `flatpak run` moves the application into
                // `app-flatpak-ID-NUMBER.scope`, which is followed.
                as_user_ok(
                    m,
                    "alice",
                    &format!(
                        "HOME=/home/alice setsid -f polywan launch work -- flatpak run {flatpak_app} --headless > /dev/null 2>&1 < /dev/null"
                    ),
                )?;
                let scope = format!("/app-flatpak-{}-", flatpak_app.replace('-', "\\x2d"));
                let followed = wait_attached_to(m, "launcher:work", &scope)?;
                eprintln!("{}: Flatpak {flatpak_app} followed into {followed}", m.name());
                listed.push(("alice", flatpak_app.as_str(), "flatpak".into()));
                let apps: serde_json::Value =
                    serde_json::from_str(&as_user_ok(m, "bob", "polywan applications --json")?)?;
                check_listed(&apps, &listed, |id| match id {
                    "pwt-mark" => Some("application:pwt-mark".into()),
                    _ if id == flatpak_app => Some("launcher:work".into()),
                    _ => None,
                })?;
            }

            if hyprland_session(m, "ftr")? {
                // A binding's program through uwsm-app: the application.
                hypr_exec(m, "ftr", "uwsm-app -- pwt-mark /home/ftr/pwt-bind")?;
                let bound = wait_file(m, "/home/ftr/pwt-bind")?;
                ensure!(bound == app.to_string(), "a binding's pwt-mark: {bound} (want {app})");
                let scope = wait_attached_to(m, "application:pwt-mark", "/app-Hyprland-pwt\\x2dmark-")?;
                // polywan launch from the session (AS-90).
                hypr_exec(
                    m,
                    "ftr",
                    "polywan launch work -- python3 /usr/local/bin/pwt-mark.py daemon /home/ftr/pwt-gui",
                )?;
                let gui = wait_file(m, "/home/ftr/pwt-gui")?;
                ensure!(
                    gui == work.to_string(),
                    "launched from the session: {gui} (want {work})"
                );
                // uwsm-app inside a launch leaves it (AS-90, documented).
                hypr_exec(
                    m,
                    "ftr",
                    "polywan launch work -- uwsm-app -- pwt-mark /home/ftr/pwt-esc",
                )?;
                let esc = wait_file(m, "/home/ftr/pwt-esc")?;
                ensure!(
                    esc == app.to_string(),
                    "uwsm-app inside a launch: {esc} (want the application's {app})"
                );
                eprintln!(
                    "{}: binding {bound} in {scope}, session launch {gui}, uwsm-app escape {esc}",
                    m.name()
                );

                if m.sh("command -v chromium || true")?.contains("chromium") {
                    // Real Chromium launched: its browser process moves and
                    // is followed; its connections are marked.
                    hypr_exec(
                        m,
                        "ftr",
                        &format!(
                            "polywan launch work -- chromium --no-first-run --user-data-dir=/home/ftr/pwt-cr1 {}",
                            url("cr")
                        ),
                    )?;
                    let followed = wait_attached_to(m, "launcher:work", "/app-org.chromium.Chromium-")?;
                    let marks = wait_marks(m, "chromium")?;
                    ensure!(
                        marks.iter().all(|&x| x == work),
                        "the followed Chromium's connections: {marks:x?} (want {work:x})"
                    );
                    eprintln!("{}: Chromium followed into {followed}, marks {marks:x?}", m.name());
                    listed.push(("ftr", "org.chromium.Chromium", "systemd".into()));
                    let apps: serde_json::Value =
                        serde_json::from_str(&as_user_ok(m, "bob", "polywan applications --json")?)?;
                    check_listed(&apps, &listed, |id| match id {
                        "pwt-mark" => Some("application:pwt-mark".into()),
                        "org.chromium.Chromium" => Some("launcher:work".into()),
                        _ => None,
                    })?;
                    end_processes(m, "ftr", "pwt-cr1")?;

                    // A wrapper that exits before the move: unmatched.
                    hypr_exec(
                        m,
                        "ftr",
                        "polywan launch work -- pwt-wrap chromium --no-first-run --user-data-dir=/home/ftr/pwt-cr2 about:blank",
                    )?;
                    let s = wait_status(m, "the unmatched scope", Duration::from_secs(45), |s| {
                        s["groups"]["unmatched_scopes"]["entries"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .any(|u| {
                                u["scope"]
                                    .as_str()
                                    .is_some_and(|x| x.contains("/app-org.chromium.Chromium-"))
                            })
                            && has_code(s, ::polywan::doc::Code::UnmatchedScope.as_str())
                    })?;
                    ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::UnmatchedScope);
                    ensure!(
                        !attached_to(&s, "launcher:work")
                            .iter()
                            .any(|x| x.contains("/app-org.chromium.Chromium-")),
                        "the unmatched scope was attached: {}",
                        s["groups"]
                    );
                    end_processes(m, "ftr", "pwt-cr2")?;

                    // A launch handed off to a running Chromium (AS-90).
                    hypr_exec(
                        m,
                        "ftr",
                        "uwsm-app -- chromium --no-first-run --user-data-dir=/home/ftr/pwt-cr3 about:blank",
                    )?;
                    m.wait_for("the running Chromium", Duration::from_secs(30), Duration::from_millis(500), || {
                        let s = m.sh("ls -d /sys/fs/cgroup/user.slice/*/*/app.slice/app-org.chromium.Chromium-* 2>/dev/null || true")?;
                        Ok((!s.trim().is_empty()).then_some(()))
                    })?;
                    hypr_exec(
                        m,
                        "ftr",
                        &format!(
                            "polywan launch work -- chromium --no-first-run --user-data-dir=/home/ftr/pwt-cr3 {}",
                            url("handoff")
                        ),
                    )?;
                    let marks = wait_marks(m, "chromium")?;
                    ensure!(
                        marks.iter().all(|&x| x == 0),
                        "the handed-off page's connections: {marks:x?} (want unmarked)"
                    );
                    let s = guest_status(m)?;
                    ensure!(
                        !attached_to(&s, "launcher:work")
                            .iter()
                            .any(|x| x.contains("/app-org.chromium.Chromium-")),
                        "the running Chromium was attached: {}",
                        s["groups"]
                    );
                    eprintln!("{}: the hand-off to a running Chromium is unmarked", m.name());
                    end_processes(m, "ftr", "pwt-cr3")?;
                }
                if m.sh("command -v obsidian || true")?.contains("obsidian") {
                    // A real Electron program launched: followed.
                    hypr_exec(m, "ftr", "polywan launch work -- obsidian")?;
                    let followed = wait_attached_to(m, "launcher:work", "/app-md.obsidian.Obsidian-")?;
                    eprintln!("{}: Obsidian followed into {followed}", m.name());
                    end_processes(m, "ftr", "obsidian")?;
                }
            } else {
                eprintln!(
                    "{}: no Hyprland session under uwsm: those cells are not exercised",
                    m.name()
                );
            }

            // AS-99: the listing, as bob, of both users' applications.
            let apps: serde_json::Value = serde_json::from_str(&as_user_ok(m, "bob", "polywan applications --json")?)?;
            ensure!(apps["groups_known"] == true, "the listing read no status: {apps}");
            check_listed(&apps, &listed[..1], |_| Some("application:pwt-mark".into()))?;
            let text = as_user_ok(m, "bob", "polywan applications")?;
            ensure!(
                text.contains("pwt-mark") && text.contains("bob"),
                "the listing's text: {text}"
            );
            Ok(())
        },
    );
}

/// Whether the status has a finding of `code`.
fn has_code(s: &serde_json::Value, code: &str) -> bool {
    !findings_with(s, code).is_empty()
}

/// Checks that `polywan applications --json` lists each (user, id, kind)
/// of `want`, with the group `group(id)` when one is given.
fn check_listed(
    apps: &serde_json::Value,
    want: &[(&str, &str, String)],
    group: impl Fn(&str) -> Option<String>,
) -> Result<()> {
    let list = apps["applications"].as_array().cloned().unwrap_or_default();
    for (user, id, kind) in want {
        let found = list
            .iter()
            .find(|a| a["user"] == *user && a["id"] == *id && a["kind"] == kind.as_str());
        let Some(found) = found else {
            bail!("{user}'s {id} ({kind}) is not listed: {apps}");
        };
        if let Some(g) = group(id) {
            ensure!(
                found["group"] == g.as_str(),
                "{user}'s {id}: group {} (want {g})",
                found["group"]
            );
        }
    }
    Ok(())
}

/// The kernel canary's cases (`tests/vm/kernel-canary.cases`, built into
/// the executable so that a copied build runs its own revision's list):
/// (test executable, filter), in order.
fn canary_cases() -> Vec<(String, Option<String>)> {
    include_str!("../../../tests/vm/kernel-canary.cases")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut w = l.split_whitespace();
            let exe = w.next().unwrap_or_default().to_owned();
            (exe, w.next().map(str::to_owned))
        })
        .collect()
}

/// The programs the canary's cases need in the guest (the namespace
/// suite's tools, as ci.yml installs them), checked before they run so
/// that a missing tool is reported as such, not as the kernel's failure.
const CANARY_TOOLS: &[&str] = &[
    "ip",
    "nft",
    "dnsmasq",
    "pppd",
    "pppoe-server",
    "udhcpc",
    "kea-dhcp6",
    "dhcpcd",
    "conntrack",
    "tcpdump",
    "wg",
    "ping",
    "setpriv",
    "unshare",
    "jq",
    "iptables-nft",
    "ip6tables-nft",
    "iptables-nft-save",
    "ip6tables-nft-save",
];

/// The resource regression check's baseline (SPEC.md §14.1 item 5): for
/// each target that measures it, the release whose revision recorded it,
/// the environment's identity and every value.
const PERF_BASELINE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/perf/baseline.toml");

#[derive(Debug, Default, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct PerfBaseline {
    #[serde(default)]
    targets: std::collections::BTreeMap<String, PerfEntry>,
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct PerfEntry {
    /// The version of the release whose revision measured the values.
    release: String,
    /// That revision: the release candidate's (run-vm.sh --release records
    /// it in CANDIDATE), else POLYWAN_VM_REVISION's.
    revision: String,
    /// The host's processor and kernel, the machine's image, kernel and
    /// processors, and the workloads' parameters.
    identity: std::collections::BTreeMap<String, String>,
    /// Each run's or phase's value: CPU time and times in ms, memory in kB.
    values: std::collections::BTreeMap<String, u64>,
}

fn perf_baseline() -> Result<PerfBaseline> {
    let text = std::fs::read_to_string(PERF_BASELINE).with_context(|| format!("reading {PERF_BASELINE}"))?;
    toml::from_str(&text).with_context(|| format!("parsing {PERF_BASELINE}"))
}

/// The targets `POLYWAN_PERF_RECORD` names (comma separated): measured
/// without a baseline of their own, to record one.
fn perf_recording() -> Vec<String> {
    std::env::var("POLYWAN_PERF_RECORD")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The programs the workloads need in the guest besides a shell's.
const PERF_TOOLS: &[&str] = &[
    "ip",
    "nft",
    "python3",
    "conntrack",
    "systemd-run",
    "sha256sum",
    "getconf",
];

/// The local policies the IMPL-12 workload puts on units (on the 31
/// groups), the rest on users: as in the design of the release validation.
const PERF_UNIT_POLICIES: u32 = 31;

/// The number in `line` that ends just before the first (or, with
/// `last`, the last) occurrence of `marker`.
fn number_before(line: &str, marker: &str, last: bool) -> Option<u64> {
    let end = if last { line.rfind(marker)? } else { line.find(marker)? };
    let token = line[..end].rsplit([' ', '(']).next()?;
    token.parse().ok()
}

/// The line of `text` that starts with `prefix`.
fn line_starting<'a>(text: &'a str, prefix: &str) -> Result<&'a str> {
    text.lines()
        .find(|l| l.starts_with(prefix))
        .with_context(|| format!("no line \"{prefix}…\" in the report"))
}

/// IMPL-9's workload (tests/perf/impl9.sh: four uplinks, both families,
/// default settings, 600 s after a 60 s warm-up) on the release's binary:
/// CPU time over the window, end and peak resident memory.
fn perf_impl9(m: &Machine, run: u32) -> Result<std::collections::BTreeMap<String, u64>> {
    let out = m.ssh_bounded(
        "cd /root/perf && ./impl9.sh /root/perf/polywan 600 2>&1",
        Duration::from_secs(1200),
    )?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    std::fs::write(m.results().join(format!("impl9-{run}.txt")), &text)?;
    ensure!(out.status.success(), "impl9.sh, run {run}: {}\n{text}", out.status);
    let measured = line_starting(&text, "measured:")?;
    ensure!(
        measured.ends_with("8 of 8 paths up and active at the end"),
        "impl9.sh, run {run}: {measured}"
    );
    let cpu = line_starting(&text, "CPU:")?;
    let memory = line_starting(&text, "memory:")?;
    let parsed = (|| {
        let ticks = number_before(cpu, " ticks at ", false)?;
        let hz = number_before(cpu, " Hz)", false)?;
        Some([
            ("impl9_cpu_ms", ticks * 1000 / hz),
            ("impl9_rss_kb", number_before(memory, " kB), peak", false)?),
            ("impl9_hwm_kb", number_before(memory, " kB);", false)?),
        ])
    })()
    .with_context(|| format!("impl9.sh, run {run}: unreadable report\n{text}"))?;
    let values: std::collections::BTreeMap<String, u64> = parsed.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
    // IMPL-9's limit, on every run.
    let rss = values["impl9_rss_kb"];
    ensure!(
        rss <= 30 * 1024,
        "IMPL-9's end VmRSS {rss} kB exceeds 30 MiB (run {run})"
    );
    Ok(values)
}

/// watchdog.sh's phases, each measured on every run.
const PERF_PHASES: &[&str] = &["start", "steady", "reloads", "saturate", "probers", "offload"];

/// IMPL-12's workloads (tests/perf/watchdog.sh: the largest configuration,
/// every phase) on the release's binary: the time from the launch to
/// readiness, each phase's longest keep-alive gap (the bound of L), CPU
/// time from readiness, end and peak resident memory. A run the script
/// finds failed (L above 10 s, a start beyond 90 s) or invalid (the load
/// did not happen as requested) is an error.
fn perf_watchdog(m: &Machine, run: u32) -> Result<std::collections::BTreeMap<String, u64>> {
    let out = m.ssh_bounded(
        &format!("cd /root/perf && UNIT_POLICIES={PERF_UNIT_POLICIES} ./watchdog.sh /root/perf/polywan /root/perf/wd-{run} 2>&1"),
        Duration::from_secs(2400),
    )?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    std::fs::write(m.results().join(format!("watchdog-{run}.txt")), &text)?;
    ensure!(
        out.status.success(),
        "watchdog.sh, run {run}: {} (1: failed, 2: invalid)\n{text}",
        out.status
    );
    let mut values = std::collections::BTreeMap::new();
    // Times in nanoseconds, as the script measured them (the 125%
    // comparison on rounded milliseconds would let 500.4 pass 400.0).
    let start = line_starting(&text, "start: READY=1 ")?;
    values.insert(
        "wd_ready_ns".to_owned(),
        number_before(start, " ns after the launch", false).with_context(|| format!("run {run}: {start}"))?,
    );
    // "PHASE: N s, K gaps, longest G ms = G' ns (L at most that)", exactly
    // one for each phase of every run.
    for l in text.lines().filter(|l| l.contains(" gaps, longest ")) {
        let (phase, _) = l.split_once(':').context("a phase's line")?;
        let gap = number_before(l, " ns (L at most that)", false).with_context(|| format!("run {run}: {l}"))?;
        ensure!(
            values.insert(format!("wd_{phase}_l_ns"), gap).is_none(),
            "watchdog.sh, run {run}: the phase {phase} twice\n{text}"
        );
    }
    let phases: Vec<&str> = PERF_PHASES
        .iter()
        .copied()
        .filter(|p| !values.contains_key(&format!("wd_{p}_l_ns")))
        .collect();
    ensure!(
        phases.is_empty() && values.len() == PERF_PHASES.len() + 1,
        "watchdog.sh, run {run}: phases missing {phases:?} or unknown (every one of {PERF_PHASES:?} is required)\n{text}"
    );
    let last = line_starting(&text, "CPU: ")?;
    let parsed = (|| {
        Some([
            ("wd_cpu_ms", number_before(last, " ms after READY=1", false)?),
            ("wd_rss_kb", number_before(last, " kB), peak", false)?),
            ("wd_hwm_kb", number_before(last, " kB)", true)?),
        ])
    })()
    .with_context(|| format!("watchdog.sh, run {run}: {last}"))?;
    values.extend(parsed.into_iter().map(|(k, v)| (k.to_owned(), v)));
    Ok(values)
}

/// The environment's identity: the host's processor and kernel (from the
/// Proxmox node's status), the machine's configured processors and
/// memory, its image and kernel as the guest sees them.
fn perf_identity(m: &Machine) -> Result<std::collections::BTreeMap<String, String>> {
    let cfg = config();
    let Some(testbed::machine::Target::Proxmox(p)) = cfg.targets.get(m.name()) else {
        bail!("{}: the regression check runs on a Proxmox target", m.name());
    };
    let pc = cfg.proxmox.as_ref().context("a [proxmox] section")?;
    let api = testbed::machine::proxmox::Api::new(pc, Heartbeat::new(None))?;
    let node = api.get(&format!("/nodes/{}/status", pc.node))?;
    let vm = api.config(p.vmid)?;
    let text = |v: Option<&serde_json::Value>| match v {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => "(none)".to_owned(),
    };
    let guest = |c: &str| -> Result<String> { Ok(m.sh(c)?.trim().to_owned()) };
    let mut id = std::collections::BTreeMap::new();
    id.insert("host_cpu".into(), text(node.pointer("/cpuinfo/model")));
    id.insert("host_cpus".into(), text(node.pointer("/cpuinfo/cpus")));
    id.insert("host_kernel".into(), text(node.get("kversion")));
    id.insert("vm_cpu_type".into(), text(vm.get("cpu")));
    id.insert("vm_cores".into(), text(vm.get("cores")));
    id.insert("vm_sockets".into(), text(vm.get("sockets")));
    id.insert("vm_memory_mib".into(), text(vm.get("memory")));
    // The image restored: the clean snapshot's name and creation time
    // (another snapshot of the same release and kernel is another image; a
    // machine created again has another). The machine's id is not
    // recorded: the baseline is public.
    let snapshots = api.get(&format!("/nodes/{}/qemu/{}/snapshot", pc.node, p.vmid))?;
    let taken = snapshots
        .as_array()
        .and_then(|a| {
            a.iter()
                .find(|s| s.get("name").and_then(|n| n.as_str()) == Some(p.snapshot.as_str()))
        })
        .and_then(|s| s.get("snaptime"))
        .with_context(|| format!("{}: the snapshot {} and its time", m.name(), p.snapshot))?;
    id.insert("vm_snapshot".into(), format!("{} {}", p.snapshot, text(Some(taken))));
    id.insert("image".into(), guest(". /etc/os-release && echo \"$PRETTY_NAME\"")?);
    id.insert("kernel".into(), guest("uname -r")?);
    id.insert("cpus".into(), guest("nproc")?);
    id.insert(
        "cpu_model".into(),
        guest("awk -F': ' '/^model name/ {print $2; exit}' /proc/cpuinfo")?,
    );
    id.insert(
        "workloads".into(),
        format!("impl9.sh 600 s; watchdog.sh UNIT_POLICIES={PERF_UNIT_POLICIES}, every phase"),
    );
    Ok(id)
}

/// The release's feature series: "2.1" of "2.1.0" or "2.1.3-rc.1".
fn feature_series(version: &str) -> String {
    version.split(['.', '-']).take(2).collect::<Vec<_>>().join(".")
}

/// The values of `now` above 125% of their baseline, compared unrounded.
fn over_baseline(
    now: &std::collections::BTreeMap<String, u64>,
    base: &std::collections::BTreeMap<String, u64>,
) -> Result<Vec<String>> {
    let (only_now, only_base): (Vec<&String>, Vec<&String>) = (
        now.keys().filter(|k| !base.contains_key(*k)).collect(),
        base.keys().filter(|k| !now.contains_key(*k)).collect(),
    );
    ensure!(
        only_now.is_empty() && only_base.is_empty(),
        "the values measured differ from the baseline's: {only_now:?} measured only now, {only_base:?} only in the baseline"
    );
    let mut over = Vec::new();
    for (k, &b) in base {
        let &v = now
            .get(k)
            .with_context(|| format!("{k}: measured in the baseline, not now"))?;
        if u128::from(v) * 4 > u128::from(b) * 5 {
            over.push(k.clone());
        }
    }
    Ok(over)
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_resource_regression() {
    // SPEC.md §14.1 item 5's regression check: IMPL-9's and IMPL-12's
    // workloads (tests/perf/impl9.sh, watchdog.sh) on the release's static
    // binary in one machine under fixed conditions (one machine at a time
    // on the host, the level's lock). Every release fails, on any run, when
    // IMPL-9's end VmRSS exceeds 30 MiB or L exceeds 10 s in a phase
    // (watchdog.sh's verdict), or a phase is missing. A corrective release
    // (x.y.z, z > 0) also needs its feature series' baseline for the
    // target, and fails when a value exceeds 125% of it on the first run
    // and again on a second one; the baseline, in tests/perf/baseline.toml,
    // is the feature release's, recorded after its one-time validation with
    // its revision and the environment's identity, which must still match
    // (a new environment records its own by running that revision).
    // A target runs the check when the baseline has an entry for it or
    // POLYWAN_PERF_RECORD names it; every run writes the entry it would
    // record to the results (baseline-entry.toml).
    let baseline = perf_baseline().unwrap_or_else(|e| panic!("{e:#}"));
    let recording = perf_recording();
    let eligible = |t: &str, c: &Capabilities| {
        c.arch == Arch::X86_64 && (baseline.targets.contains_key(t) || recording.iter().any(|r| r == t))
    };
    // A release run that measures nothing proves nothing; a run filtered
    // by POLYWAN_VM_TARGETS (a developer's) says so when it skips them all.
    let m = manifest();
    if !targets().iter().any(|t| m.target(t).is_ok_and(|c| eligible(t, c))) {
        assert!(
            std::env::var_os("POLYWAN_VM_TARGETS").is_some(),
            "no target of the configuration has a baseline in {PERF_BASELINE} (or POLYWAN_PERF_RECORD)"
        );
        eprintln!(
            "vm_resource_regression: SKIPPED: none of the targets POLYWAN_VM_TARGETS names has a baseline in {PERF_BASELINE} (or POLYWAN_PERF_RECORD)"
        );
        return;
    }
    each_named("vm_resource_regression", eligible, |m, _| {
        let missing = m.sh(&format!(
            "for t in {}; do command -v $t >/dev/null || printf '%s ' $t; done",
            PERF_TOOLS.join(" ")
        ))?;
        ensure!(
            missing.trim().is_empty(),
            "programs missing in the guest: {}",
            missing.trim()
        );
        m.sh("rm -rf /root/perf && mkdir -p /root/perf")?;
        let perf = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/perf"));
        for script in ["impl9.sh", "watchdog.sh"] {
            m.push(&perf.join(script), &format!("/root/perf/{script}"))?;
        }
        m.push(&testbed::polywan::daemon_bin()?, "/root/perf/polywan")?;
        m.sh("chmod 0755 /root/perf/impl9.sh /root/perf/watchdog.sh /root/perf/polywan")?;
        let version = m.sh("/root/perf/polywan --version")?;
        let release = version
            .split_whitespace()
            .nth(1)
            .with_context(|| format!("a version in {version:?}"))?
            .to_owned();
        // The commit the release's files were built from (run-vm.sh
        // --release reads it from their provenance), else
        // POLYWAN_VM_REVISION's: an entry without one cannot be recorded.
        let revision = packages()
            .and_then(|p| std::fs::read_to_string(p.join("CANDIDATE")).ok())
            .and_then(|c| {
                c.lines()
                    .find_map(|l| l.strip_prefix("assets revision: ").map(str::to_owned))
            })
            .or_else(|| std::env::var("POLYWAN_VM_REVISION").ok())
            .filter(|r| r.len() == 40 && r.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        let identity = perf_identity(m)?;
        let mut values = perf_impl9(m, 1)?;
        values.extend(perf_watchdog(m, 1)?);
        eprintln!("vm_resource_regression: {} {release}: {values:?}", m.name());
        // A feature release (x.y.0 and its candidates) is held to the
        // limits (checked above, on every run) and records its baseline; a
        // corrective release (x.y.z, z > 0) to its series' baseline in
        // this environment too, which it cannot do without.
        let corrective = release
            .split(['.', '-'])
            .nth(2)
            .and_then(|z| z.parse::<u64>().ok())
            .is_some_and(|z| z > 0);
        if !corrective {
            // Only a feature release's entry can become the baseline.
            let recording_here = recording.iter().any(|r| r == m.name());
            let Some(revision) = revision else {
                ensure!(
                    !recording_here,
                    "POLYWAN_PERF_RECORD names {}, but the files' revision is unknown: run tests/vm/run-vm.sh --release with the release's files",
                    m.name()
                );
                eprintln!(
                    "vm_resource_regression: {}: the files' revision is unknown: no baseline entry",
                    m.name()
                );
                return Ok(());
            };
            let mut record = PerfBaseline::default();
            record.targets.insert(
                m.name().to_owned(),
                PerfEntry {
                    release: release.clone(),
                    revision,
                    identity: identity.clone(),
                    values: values.clone(),
                },
            );
            std::fs::write(m.results().join("baseline-entry.toml"), toml::to_string(&record)?)?;
            eprintln!(
                "vm_resource_regression: {}: {release} is a feature release: the limits only; its baseline, once its one-time validation is done, is {}",
                m.name(),
                m.results().join("baseline-entry.toml").display()
            );
            return Ok(());
        }
        let base = baseline.targets.get(m.name()).with_context(|| {
            format!(
                "{release} is a corrective release: {PERF_BASELINE} has no baseline for {}",
                m.name()
            )
        })?;
        let base_patch = base
            .release
            .split(['.', '-'])
            .nth(2)
            .and_then(|z| z.parse::<u64>().ok());
        ensure!(
            feature_series(&base.release) == feature_series(&release) && base_patch == Some(0),
            "{release} is a corrective release of {}, and {PERF_BASELINE}'s baseline for {} is {}'s, not that feature release's",
            feature_series(&release),
            m.name(),
            base.release
        );
        let changed: Vec<String> = base
            .identity
            .iter()
            .filter(|(k, v)| identity.get(*k) != Some(*v))
            .map(|(k, v)| format!("{k}: {v:?} then, {:?} now", identity.get(k)))
            .collect();
        ensure!(
            changed.is_empty() && base.identity.len() == identity.len(),
            "the environment is not the baseline's ({}): a new environment records its baseline \
             by running {}'s revision under the same conditions",
            changed.join("; "),
            base.release
        );
        let over = over_baseline(&values, &base.values)?;
        if over.is_empty() {
            return Ok(());
        }
        eprintln!("vm_resource_regression: above 125% of the baseline on the first run: {over:?}; a second run");
        let mut second = std::collections::BTreeMap::new();
        if over.iter().any(|k| k.starts_with("impl9_")) {
            second.extend(perf_impl9(m, 2)?);
        }
        if over.iter().any(|k| k.starts_with("wd_")) {
            second.extend(perf_watchdog(m, 2)?);
        }
        let mut again = Vec::new();
        for k in &over {
            let &v = second
                .get(k)
                .with_context(|| format!("{k}: not measured on the second run"))?;
            if u128::from(v) * 4 > u128::from(base.values[k]) * 5 {
                again.push(format!("{k}: {} and {v} against {}", values[k], base.values[k]));
            }
        }
        ensure!(
            again.is_empty(),
            "above 125% of the baseline ({}) on both runs:\n{}",
            base.release,
            again.join("\n")
        );
        Ok(())
    });
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_kernel_canary() {
    // The kernel canary: the kernel
    // packages in POLYWAN_CANARY_KERNEL (local .deb files, space separated:
    // a stable release of a supported series or a mainline release
    // candidate, one release) are installed on each x86_64 dpkg target
    // with dpkg (no package mirror: dependencies are not fetched), booted,
    // and the cases of tests/vm/kernel-canary.cases run there from the
    // namespace suite's build in POLYWAN_CANARY_SUITE
    // (tests/vm/run-suite.sh --build-only); the lease's restoration takes
    // the kernel away. Without POLYWAN_CANARY_KERNEL, nothing runs: the
    // level's other runs skip it. tests/vm/kernel-canary.sh drives it.
    let Ok(kernel) = std::env::var("POLYWAN_CANARY_KERNEL") else {
        eprintln!("vm_kernel_canary: POLYWAN_CANARY_KERNEL not set, skipped");
        return;
    };
    let debs: Vec<PathBuf> = kernel.split_whitespace().map(PathBuf::from).collect();
    let suite = PathBuf::from(std::env::var("POLYWAN_CANARY_SUITE").expect("POLYWAN_CANARY_SUITE"));
    let cases = canary_cases();
    assert!(!debs.is_empty() && !cases.is_empty(), "no kernel package or no case");
    let eligible = |c: &Capabilities| c.arch == Arch::X86_64 && c.package == PackageFormat::Deb;
    // A run that skips every target proves nothing.
    let m = manifest();
    assert!(
        targets().iter().any(|t| m.target(t).is_ok_and(eligible)),
        "no x86_64 dpkg target among {:?}",
        targets()
    );
    each_where("vm_kernel_canary", eligible, |m, _| {
        m.sh("rm -rf /root/canary && mkdir -p /root/canary/debs")?;
        for d in &debs {
            let name = d.file_name().context("a package file")?.to_string_lossy().into_owned();
            m.push(d, &format!("/root/canary/debs/{name}"))?;
        }
        // The one release the image packages carry.
        let releases = m.sh("for d in /root/canary/debs/*.deb; do dpkg-deb -c \"$d\"; done \
             | sed -n 's|.*\\./boot/vmlinuz-||p' | sort -u")?;
        let releases: Vec<&str> = releases.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        let [release] = releases[..] else {
            bail!("the packages must carry one kernel release, not {releases:?}");
        };
        let release = release.to_owned();
        // dpkg, not apt: the targets have no route to a package mirror,
        // and a dependency the cases never use (Ubuntu's modules want
        // wireless-regdb) must not stop the run; the snapshot's
        // restoration undoes the installation anyway.
        let installed = m.ssh_bounded(
            "DEBIAN_FRONTEND=noninteractive dpkg -i --force-depends /root/canary/debs/*.deb 2>&1",
            Duration::from_secs(900),
        )?;
        ensure!(
            installed.status.success(),
            "installing the kernel: {}",
            String::from_utf8_lossy(&installed.stdout)
        );
        // Booted by default through GRUB's entry for the release: inside the
        // "advanced options" submenu when the menu has one, at the top
        // otherwise (GRUB_DISABLE_SUBMENU); the menu written must name it as
        // its default before the reboot.
        m.sh(&format!(
            "root=$(grub-probe --target=fs_uuid /) && child=\"gnulinux-{release}-advanced-$root\" && cfg=/boot/grub/grub.cfg && \
             grep -q \"menuentry .*'$child'\" $cfg && \
             if grep -q \"^submenu .*'gnulinux-advanced-$root'\" $cfg; then entry=\"gnulinux-advanced-$root>$child\"; else entry=\"$child\"; fi && \
             grep -q '^GRUB_DEFAULT=' /etc/default/grub && \
             sed -i \"s/^GRUB_DEFAULT=.*/GRUB_DEFAULT=\\\"$entry\\\"/\" /etc/default/grub && \
             update-grub 2>&1 && grep -qF \"set default=\\\"$entry\\\"\" $cfg"
        ))
        .context("GRUB's entry for the kernel")?;
        m.reboot()?;
        let running = m.sh("uname -r")?;
        ensure!(
            running.trim() == release,
            "booted {} instead of {release}",
            running.trim()
        );
        eprintln!("vm_kernel_canary: {} runs {release}", m.name());
        // udhcpc is busybox's applet where its package is absent.
        m.sh("command -v udhcpc >/dev/null || { b=$(command -v busybox) && ln -s \"$b\" /usr/local/sbin/udhcpc; } || true")?;
        let missing = m.sh(&format!(
            "for t in {}; do command -v $t >/dev/null || printf '%s ' $t; done; \
             grep -q ' /sys/fs/bpf bpf ' /proc/mounts || printf 'bpffs '; \
             grep -q ' /sys/fs/cgroup cgroup2 ' /proc/mounts || printf 'cgroup2 '",
            CANARY_TOOLS.join(" ")
        ))?;
        ensure!(
            missing.trim().is_empty(),
            "prerequisites missing in the guest: {}",
            missing.trim()
        );
        for exe in ["polywan", "polywan-testbed"]
            .into_iter()
            .chain(cases.iter().map(|(e, _)| e.as_str()))
        {
            let remote = format!("/root/canary/{exe}");
            if m.ssh(&format!("test -x {remote}"))?.status.success() {
                continue;
            }
            m.push(&suite.join(exe), &remote)?;
            m.sh(&format!("chmod 0755 {remote}"))?;
        }
        let mut failed = Vec::new();
        for (i, (exe, filter)) in cases.iter().enumerate() {
            let filter = filter.as_deref().unwrap_or("");
            // The daemon's kernel tests change rules and routes: each in a
            // private network namespace, as run-suite.sh runs them.
            let command = if exe.starts_with("kernel_") {
                format!("cd /tmp && unshare -n /root/canary/{exe} --ignored --test-threads=1 {filter} 2>&1")
            } else {
                format!(
                    "cd /tmp && env POLYWAN_TESTBED_BIN=/root/canary/polywan-testbed \
                     POLYWAN_DAEMON_BIN=/root/canary/polywan POLYWAN_TEST_FWMARK_MASK=0x00ff0000 \
                     /root/canary/{exe} --ignored --test-threads=1 {filter} 2>&1"
                )
            };
            let out = m.ssh_bounded(&command, Duration::from_secs(1800))?;
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            std::fs::write(m.results().join(format!("canary-{i}-{exe}.log")), &text)?;
            let summary = text
                .lines()
                .rev()
                .find(|l| l.starts_with("test result:"))
                .unwrap_or("no test result")
                .to_owned();
            eprintln!("vm_kernel_canary: {exe} {filter}: {summary}");
            // A filter that matches nothing proves nothing.
            if !out.status.success() || !summary.contains("test result: ok") || summary.contains(" 0 passed;") {
                failed.push(format!("{exe} {filter}: {summary}"));
            }
        }
        ensure!(failed.is_empty(), "on {release}:\n{}", failed.join("\n"));
        Ok(())
    });
}
