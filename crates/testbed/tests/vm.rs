//! The vm level's own cases (package 8): the machinery every scenario's
//! `vm` case relies on, checked on real target machines before any
//! scenario is written against it.
//!
//! They need root on the driving host, the level's configuration
//! (`POLYWAN_VM_CONFIG`, `tests/vm/machines.example.toml`) and the static
//! testbed binary, which also goes into the guests (`POLYWAN_TESTBED_BIN`,
//! or this build's when it is static). `POLYWAN_VM_TARGETS` (comma
//! separated) chooses the targets, every Proxmox target of the
//! configuration by default. One test thread: one machine runs at a time.
//!
//! The cases with PolyWAN installed (D8 4 and 5, the fixture's own case)
//! also need the static `polywan` binary built without the test hooks
//! (`POLYWAN_DAEMON_BIN`), installed by the installed-binary path, and take
//! the `.deb` (`POLYWAN_VM_DEB`) on the targets that have dpkg.
//!
//! The Wi-Fi case runs on the desktop targets only (the others are
//! skipped): the fixture's simulated access points, the station in the
//! machine's own NetworkManager, a roam and injected carrier losses.
//!
//! What these cases leave to later packages: the capability manifest's
//! functional checks (D8 1), the packages of every target (D8 6: `.rpm`,
//! the AUR package, PPPoE and netplan lines), the armv7 machine (D8 7).

use std::io::BufRead;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use testbed::machine::case::{Configure, FixtureStatus, Installed, Package, ServiceStatus, Teardown, Traffic, Wait};
use testbed::machine::fixture::{self, Phase, Spec};
use testbed::machine::lease::{self, State};
use testbed::machine::lines::{Configured, Lines};
use testbed::machine::op::{Clocks, FileWrite, Identity, Mac, Message, NicInfo, PathInput, PermanentAddress};
use testbed::machine::wifi;
use testbed::machine::{Config, GUEST_BIN, Heartbeat, Lease, Machine, Nic, SuspendedHotplug, Target};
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
        Err(_) => config()
            .targets
            .iter()
            .filter(|(_, t)| matches!(t, Target::Proxmox(_)))
            .map(|(n, _)| n.clone())
            .collect(),
    }
}

fn acquire(target: &str, case: &str) -> Result<Lease> {
    assert!(testbed::is_root(), "the vm level needs root on the driving host");
    Lease::acquire(&config_path(), target, case, &bin())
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

/// [`each`] on the targets `keep` accepts (the others are named and
/// skipped).
fn each_where(case: &str, keep: impl Fn(&str) -> bool, f: impl Fn(&mut Lease) -> Result<()>) {
    let mut failures = Vec::new();
    for t in targets() {
        if !keep(&t) {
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

/// Whether PolyWAN runs on `target` as a host (the machine's own traffic
/// over its uplinks), as on the desktops, rather than as the router of a
/// LAN.
fn desktop(target: &str) -> bool {
    ["workstation", "desktop", "omarchy"].iter().any(|k| target.contains(k))
}

/// The static `polywan` binary to install, built without the test hooks.
fn daemon_bin() -> Result<PathBuf> {
    std::env::var_os("POLYWAN_DAEMON_BIN")
        .map(PathBuf::from)
        .context("POLYWAN_DAEMON_BIN must name the static polywan binary to install")
}

/// PolyWAN's configuration for the fixture's uplinks A and B, both
/// families; in host mode without the downlink and without IPv6
/// translation (a host translates nothing, FR-CFG-11).
fn polywan_config(host: bool) -> String {
    let uplinks: Vec<UplinkSpec> = [Uplink::A, Uplink::B]
        .into_iter()
        .map(|u| {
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
/// alone), PolyWAN installed (the `.deb` where dpkg is, else the
/// installed-binary path), the lines A, B (and the LAN) configured by the
/// machine's network manager, PolyWAN made to require the fixture,
/// configured, enabled and started, and routing checked ([`routes`]).
fn install_polywan(m: &Machine) -> Result<Spec> {
    let spec = Spec::pairs(true, true, desktop(m.name()));
    let st: fixture::State = m.op("fixture.install", &spec)?;
    ensure!(st.phase == Phase::Ready, "the fixture: {st:?}");
    let i = install_package(m)?;
    let l: Configured = m.op(
        "lines.configure",
        &Lines {
            uplinks: vec![Uplink::A, Uplink::B],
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
            config: polywan_config(spec.host),
            enable: true,
        },
    )?;
    routes(m, "after the installation")?;
    Ok(spec)
}

/// PolyWAN's package: the `.deb` where dpkg is (and the driver has one),
/// else the installed-binary path.
fn install_package(m: &Machine) -> Result<Installed> {
    let dir = std::path::Path::new(GUEST_BIN)
        .parent()
        .context("guest path")?
        .display()
        .to_string();
    let deb = std::env::var_os("POLYWAN_VM_DEB").map(PathBuf::from);
    let package = match deb.filter(|_| m.ssh("command -v dpkg").is_ok_and(|o| o.status.success())) {
        Some(d) => {
            let remote = format!("{dir}/polywan.deb");
            m.push(&d, &remote)?;
            Package {
                deb: Some(remote),
                binary: None,
            }
        }
        None => {
            let remote = format!("{dir}/polywan");
            m.push(&daemon_bin()?, &remote)?;
            Package {
                deb: None,
                binary: Some(remote),
            }
        }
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
    let st: fixture::State = m.op("fixture.wait", &Wait { timeout_s: 180 })?;
    ensure!(st.phase == Phase::Ready, "the fixture {when}: {st:?}");
    let s = routes(m, when)?;
    ensure!(s.active == "active/running", "PolyWAN {when}: {s:?}");
    Ok(())
}

#[test]
#[ignore = "vm level (POLYWAN_VM_CONFIG)"]
fn vm_targets_match_their_description() {
    // D8 1: each target boots from its clean snapshot as its environment
    // record describes it, with management only on its address, the NIC
    // pairs present, SELinux enforcing where it is, and the kernel's log
    // reaching the driving host over netconsole (PK8-D14).
    let address = config().ssh.address;
    each("vm_targets_match_their_description", |m| {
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
        if let Some(s) = &id.selinux {
            ensure!(s == "enforcing", "SELinux {s}");
        }
        let global = m.sh("ip -o addr show scope global | awk '{print $4}'")?;
        ensure!(
            global.split_whitespace().collect::<Vec<_>>() == [format!("{address}/24")],
            "global addresses: {global:?}"
        );
        let defaults = m.sh("ip route show default; ip -6 route show default")?;
        ensure!(defaults.trim().is_empty(), "default routes on management: {defaults}");
        pairs(m)?;
        // The console receives (and netconsole sends) the levels below the
        // console log level, as the distribution ships it: Fedora
        // Workstation's 3 passes levels 0 to 2, Omarchy's 0 nothing. The
        // marker goes at level 3 where that passes (Ubuntu's 4 does), lower
        // where needed, never at 0 (journald would broadcast it to
        // terminals).
        let level = match id.console_loglevel {
            Some(l) if l >= 2 => l.min(4) - 1,
            other => {
                eprintln!("{}: console log level {other:?}, netconsole not checked", m.name());
                return Ok(());
            }
        };
        let marker = format!("polywan-vmlevel-marker-{}", m.run_id());
        m.sh(&format!("echo '<{level}>{marker}' > /dev/kmsg"))?;
        let log = m.results().join("netconsole.log");
        m.wait_for(
            "netconsole marker in the collector's log",
            Duration::from_secs(10),
            Duration::from_millis(500),
            || {
                Ok(std::fs::read_to_string(&log)
                    .is_ok_and(|t| t.contains(&marker))
                    .then_some(()))
            },
        )
    });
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
    each("vm_nic_unplug_replug_and_another_port", |m| {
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
    });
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
    each("vm_suspend_and_resume", |m| {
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
    });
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
        let spec = Spec::pairs(true, true, desktop(m.name()));
        let st: fixture::State = m.op("fixture.install", &spec)?;
        ensure!(st.phase == Phase::Ready, "{st:?}");
        for p in [
            "provider A reaches the test server",
            "provider A answers DHCPv4",
            "provider A answers Router Solicitations",
            "provider B answers DHCPv4",
            "provider B answers Router Solicitations",
            "provider C reaches the test server",
            "provider C answers PPPoE discovery",
        ] {
            ensure!(st.probes.iter().any(|x| x == p), "probe {p:?} missing: {:?}", st.probes);
        }
        ensure!(st.helpers.len() == 4, "helpers: {:?}", st.helpers);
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

/// The simulated Wi-Fi's targets: the desktops, where hwsim, hostapd and
/// the station's network manager are provisioned (pkg8-design.md PK8-D29).
fn wifi_target(target: &str) -> bool {
    desktop(target)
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
    each_where("vm_wifi_roams_and_survives_a_carrier_loss", wifi_target, |m| {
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
                uplinks: vec![Uplink::A, Uplink::B],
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
        let config = polywan_config(true)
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
    });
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
