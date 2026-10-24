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
//! What these cases leave to later packages: the fixture across boots, the
//! installed package's unit surviving a suspend and routing over the NIC
//! pairs after a power cut (D8 4 and 5's daemon parts), the capability
//! manifest's functional checks (D8 1), the armv7 machine (D8 7).

use std::io::BufRead;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use testbed::machine::lease::{self, State};
use testbed::machine::op::{Clocks, FileWrite, Identity, Mac, Message, NicInfo, PathInput, PermanentAddress};
use testbed::machine::{Config, Heartbeat, Lease, Machine, Nic, SuspendedHotplug, Target};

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
    let mut failures = Vec::new();
    for t in targets() {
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
    // D8 4 (PK8-D7): a 10 s suspend to RAM is deep sleep in the same boot
    // (the proof is `Machine::suspend`'s: sleep state `deep`, the kernel's
    // entry and exit, CLOCK_BOOTTIME - CLOCK_MONOTONIC grown by 9 s or
    // more); the NIC pairs come back as they were; hot-plug is refused for
    // the rest of the boot.
    each("vm_suspend_and_resume", |m| {
        let before = shape(&pairs(m)?);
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
            "NIC pairs back as before the suspend",
            Duration::from_secs(15),
            Duration::from_secs(1),
            || Ok((shape(&pairs(m)?) == before).then_some(())),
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
    // D8 5 (PK8-D7, PK8-D12): data written and synced (its directory too)
    // before a power cut survives it; each power cut, reboot and reset
    // gives a new boot identifier; the journal shows the cut and the reset boots
    // ended without a shutdown, the rebooted one with it.
    each("vm_power_loss_and_reboot", |m| {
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
        m.reboot()?;
        let reset = boot(m)?;
        ensure!(ended_cleanly(m, &rebooted)?, "the rebooted boot was not shut down");
        m.reset()?;
        ensure!(!ended_cleanly(m, &reset)?, "the reset boot was shut down");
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
