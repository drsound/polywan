//! Package 14 acceptance scenarios (SPEC.md §14.3): group programs on
//! control groups of real system units (AS-88's namespace cases), with the
//! daemon under test (`POLYWAN_DAEMON_BIN`) in the router namespace and
//! groups selected by `unit`: transient services (`sleep infinity`,
//! delegated) and slices of this run, started on the host's systemd, which
//! the daemon reaches through the system message bus. The local processes
//! whose sockets are marked join a unit's control group, or one below it,
//! from the host side and connect from the router namespace
//! (`Topology::connect_as`): the uplink a connection leaves through says
//! which group's value its socket carries. Each run keeps its pins in its
//! own directory (`Polywan::use_groups`). The programs a control group
//! runs are read with `bpftool`.
//!
//! They need root, systemd as PID 1 with a system message bus, `bpftool`
//! and the harness tools: `tests/vm/run-suite.sh`.

mod common;

use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use testbed::plan::{self, Family, Node, Uplink};
use testbed::polywan::{self, HealthSpec, Polywan, succeeded};
use testbed::{Local, Topology};

use common::*;

/// A local policy sending the sockets of `unit`'s group through `uplink`.
fn unit_policy(name: &str, unit: &str, uplink: &str) -> String {
    format!(
        "[[policy]]\nname = \"{name}\"\nscope = \"local\"\nunit = \"{unit}\"\nuplink = \"{uplink}\"\nfallback = \"block\"\n"
    )
}

fn config(policies: &[String]) -> String {
    polywan::config(&abc(), &[Family::V4], &HealthSpec::fast(), "", &policies.concat())
}

/// The daemon prepared for groups and started, its desired state applied.
fn start_groups(t: &Topology, config: &str) -> Result<Polywan> {
    let mut f = t.prepare_polywan(config)?;
    f.use_groups(t)?;
    f.set_env("POLYWAN_LOG", "debug");
    f.start(t)?;
    f.wait_installed(t)?;
    Ok(f)
}

/// The uplinks that connections from a process in `cgroup` (a control
/// group as systemd names it) leave through, `None` for one that failed.
fn uplinks_from(t: &Topology, cgroup: &str) -> Result<Vec<Option<Uplink>>> {
    let dsts: Vec<String> = plan::servers(Family::V4, 2)
        .into_iter()
        .map(|a| std::net::SocketAddr::new(a, plan::TCP_PORT).to_string())
        .collect();
    let local = Local {
        uid: 0,
        gid: 0,
        cgroup: Some(cgroup.to_owned()),
    };
    Ok(t.connect_as(
        Node::Router,
        &local,
        &dsts,
        2,
        false,
        Duration::from_secs(2),
        &Default::default(),
    )?
    .iter()
    .map(|c| c.uplink())
    .collect())
}

/// Asserts that every connection from `cgroup` leaves through `uplink`.
fn assert_through(t: &Topology, cgroup: &str, uplink: Uplink, when: &str) -> Result<()> {
    let seen = uplinks_from(t, cgroup)?;
    anyhow::ensure!(
        !seen.is_empty() && seen.iter().all(|u| *u == Some(uplink)),
        "{when}: connections from {cgroup} left through {seen:?}, not {uplink:?}"
    );
    Ok(())
}

/// The `cgroup/sock_create` programs attached to `cgroup` (systemd's name).
fn sock_create_programs(cgroup: &str) -> Result<Vec<u64>> {
    let dir = testbed::local::system_cgroup(cgroup)?;
    let out = std::process::Command::new("bpftool")
        .args(["-j", "cgroup", "show"])
        .arg(&dir)
        .output()
        .context("running bpftool")?;
    anyhow::ensure!(
        out.status.success(),
        "bpftool: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let list: serde_json::Value = if text.trim().is_empty() {
        serde_json::json!([])
    } else {
        serde_json::from_str(&text)?
    };
    Ok(list
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["attach_type"].as_str().is_some_and(|a| a.ends_with("sock_create")))
        .filter_map(|p| p["id"].as_u64())
        .collect())
}

/// Asserts that `cgroup` runs exactly one socket-creation program.
fn assert_one_program(cgroup: &str, when: &str) -> Result<u64> {
    let ids = sock_create_programs(cgroup)?;
    let raw = std::process::Command::new("bpftool")
        .args(["-j", "cgroup", "show"])
        .arg(testbed::local::system_cgroup(cgroup)?)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    anyhow::ensure!(ids.len() == 1, "{when}: {cgroup} runs {ids:?} ({raw})");
    Ok(ids[0])
}

/// The file names in the run's pin directory.
fn pins(t: &Topology) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(t.pin_dir())
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn group_pins(t: &Topology) -> Vec<String> {
    pins(t).into_iter().filter(|p| p.starts_with('g')).collect()
}

/// The control groups the status shows attached for `key`.
fn attached(s: &serde_json::Value, key: &str) -> Vec<String> {
    s["groups"]["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|g| g["key"] == key)
        .flat_map(|g| g["attached"].as_array().cloned().unwrap_or_default())
        .filter_map(|a| a["cgroup"].as_str().map(str::to_owned))
        .collect()
}

fn has_finding(s: &serde_json::Value, code: &str) -> bool {
    s["findings"]
        .as_array()
        .is_some_and(|a| a.iter().any(|f| f["code"] == code))
}

/// Waits until the status shows `cgroup` attached for `key`.
fn wait_attached(t: &Topology, f: &Polywan, key: &str, cgroup: &str) -> Result<()> {
    f.wait_status(
        t,
        &format!("{cgroup} attached for {key}"),
        Duration::from_secs(10),
        |s| attached(s, key).iter().any(|c| c == cgroup),
    )
    .map(drop)
    .with_context(|| {
        format!(
            "status: {}\n{}",
            f.status().map(|s| s["groups"].to_string()).unwrap_or_default(),
            log_tail(f)
        )
    })
}

/// The daemon's last log lines about groups, warnings and errors.
fn log_tail(f: &Polywan) -> String {
    let log = f.log();
    let lines: Vec<&str> = log
        .lines()
        .filter(|l| {
            ["group", "pin", "manager", "bus", "attach", "cgroup", "WARN", "ERROR"]
                .iter()
                .any(|n| l.contains(n))
        })
        .collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}

/// AS-88: a service's and a slice's control groups attached; sockets
/// created in them, below them and in a service of the slice carry their
/// group's value; one program per control group, kept across a stop
/// (`on_shutdown = "keep"`, the default), a `kill -9` and the following
/// starts, which adopt the pins without a second program; marking goes on
/// while the daemon is absent.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as88_unit_groups_mark_across_the_daemons_absence() -> Result<()> {
    let t = build();
    let slice = t.slice_name("g");
    let svc_cg = t.start_service("svc", None)?;
    let inner_cg = t.start_service("inner", Some(&slice))?;
    let svc = t.service_name("svc");
    let slice_cg = t.control_group(&slice)?;
    let f = &mut start_groups(
        &t,
        &config(&[unit_policy("svc", &svc, "b"), unit_policy("slice", &slice, "c")]),
    )?;
    let (svc_key, slice_key) = (format!("unit:{svc}"), format!("unit:{slice}"));
    wait_attached(&t, f, &svc_key, &svc_cg)?;
    wait_attached(&t, f, &slice_key, &slice_cg)?;
    let child = format!("{svc_cg}/child");
    let check = |when: &str| -> Result<(u64, u64)> {
        assert_through(&t, &svc_cg, Uplink::B, when)?;
        assert_through(&t, &child, Uplink::B, when)?;
        assert_through(&t, &inner_cg, Uplink::C, when)?;
        Ok((assert_one_program(&svc_cg, when)?, assert_one_program(&slice_cg, when)?))
    };
    let first = check("attached")?;
    assert_eq!(group_pins(&t).len(), 2, "{:?}", pins(&t));
    assert!(
        sock_create_programs(&child)?.is_empty(),
        "a descendant runs no program of its own"
    );

    // A stop keeps the attachments; marking goes on; a start adopts them.
    let status = f.stop()?;
    assert!(status.success(), "stop: {status}");
    assert_eq!(check("stopped")?, first, "the stop changed the programs");
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_attached(&t, f, &svc_key, &svc_cg)?;
    wait_attached(&t, f, &slice_key, &slice_cg)?;
    assert_eq!(
        check("restarted")?,
        first,
        "the start attached again instead of adopting"
    );

    // A crash: the same.
    f.kill()?;
    assert_eq!(check("killed")?, first, "the crash changed the programs");
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_attached(&t, f, &svc_key, &svc_cg)?;
    assert_eq!(check("after the crash")?, first);
    assert_eq!(group_pins(&t).len(), 2, "{:?}", pins(&t));
    Ok(())
}

/// AS-88: a control group recreated at the same path is attached anew,
/// while the daemon runs (the manager reports the restart) and while it
/// was stopped (the start removes the stale pin, whose link no longer
/// designates the control group).
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as88_a_recreated_control_group_is_attached_anew() -> Result<()> {
    let t = build();
    let cg = t.start_service("svc", None)?;
    let svc = t.service_name("svc");
    let key = format!("unit:{svc}");
    let f = &mut start_groups(&t, &config(&[unit_policy("svc", &svc, "b")]))?;
    wait_attached(&t, f, &key, &cg)?;
    let before = group_pins(&t);
    t.systemctl("restart", &svc)?;
    f.wait_status(&t, "the new control group attached", Duration::from_secs(10), |_| {
        group_pins(&t) != before && group_pins(&t).len() == 1
    })
    .with_context(|| format!("{:?}\n{}", pins(&t), log_tail(f)))?;
    assert_through(&t, &cg, Uplink::B, "after the service's restart")?;
    assert_one_program(&cg, "after the service's restart")?;

    // Recreated while the daemon is stopped.
    f.stop()?;
    let stale = group_pins(&t);
    t.systemctl("restart", &svc)?;
    assert!(
        sock_create_programs(&cg)?.is_empty(),
        "the new control group starts bare"
    );
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "the stale pin replaced", Duration::from_secs(10), |_| {
        let now = group_pins(&t);
        now.len() == 1 && now != stale
    })
    .with_context(|| format!("{:?}\n{}", pins(&t), log_tail(f)))?;
    assert_through(&t, &cg, Uplink::B, "after the restart while stopped")?;
    assert_one_program(&cg, "after the restart while stopped")?;
    Ok(())
}

/// AS-88: a foreign file in the pin directory is left and reported;
/// `cleanup` removes every group pin, with and without a manifest, and
/// leaves the foreign file; the control groups run no program after it.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as88_foreign_file_and_cleanup() -> Result<()> {
    let t = build();
    let cg = t.start_service("svc", None)?;
    let svc = t.service_name("svc");
    let key = format!("unit:{svc}");
    let f = &mut start_groups(&t, &config(&[unit_policy("svc", &svc, "b")]))?;
    wait_attached(&t, f, &key, &cg)?;
    f.stop()?;
    // A foreign object (the BPF file system holds pins and directories
    // only): a map pinned by another program.
    let foreign = t.pin_dir().join("someone-else");
    let out = std::process::Command::new("bpftool")
        .args(["map", "create"])
        .arg(&foreign)
        .args([
            "type", "array", "key", "4", "value", "4", "entries", "1", "name", "foreign",
        ])
        .output()?;
    anyhow::ensure!(
        out.status.success(),
        "bpftool map create: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "foreign_bpf_pin", Duration::from_secs(10), |s| {
        has_finding(s, "foreign_bpf_pin")
    })?;
    assert!(foreign.exists(), "the foreign file was removed");
    wait_attached(&t, f, &key, &cg)?;
    f.stop()?;
    succeeded(f.cli_config(&["cleanup"])?)?;
    assert!(group_pins(&t).is_empty(), "{:?}", pins(&t));
    assert!(foreign.exists(), "cleanup removed the foreign file");
    assert!(sock_create_programs(&cg)?.is_empty(), "the program survived cleanup");

    // Without a manifest (a lost state directory): the pins still go.
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_attached(&t, f, &key, &cg)?;
    f.stop()?;
    remove_manifest(&f.state)?;
    succeeded(f.cli_config(&["cleanup"])?)?;
    assert!(group_pins(&t).is_empty(), "{:?}", pins(&t));
    assert!(
        sock_create_programs(&cg)?.is_empty(),
        "the program survived cleanup without a manifest"
    );
    Ok(())
}

fn remove_manifest(state: &Path) -> Result<()> {
    let manifest = state.join(::polywan::state::MANIFEST);
    fs::remove_file(&manifest).with_context(|| format!("removing {}", manifest.display()))
}

/// AS-88: `forget group` online and offline removes the group's pins
/// before it releases the number; a policy removed while another policy of
/// the same group stays keeps the attachment.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as88_forget_group_online_and_offline() -> Result<()> {
    let t = build();
    let (cg1, cg2) = (t.start_service("one", None)?, t.start_service("two", None)?);
    let (one, two) = (t.service_name("one"), t.service_name("two"));
    let (k1, k2) = (format!("unit:{one}"), format!("unit:{two}"));
    let both = config(&[
        unit_policy("one", &one, "b"),
        unit_policy("one-again", &one, "b"),
        unit_policy("two", &two, "c"),
    ]);
    let f = &mut start_groups(&t, &both)?;
    wait_attached(&t, f, &k1, &cg1)?;
    wait_attached(&t, f, &k2, &cg2)?;
    let program = assert_one_program(&cg1, "attached")?;
    // One of the shared group's two policies removed: kept.
    succeeded(f.reload_with(&config(&[unit_policy("one", &one, "b"), unit_policy("two", &two, "c")]))?)?;
    assert_eq!(assert_one_program(&cg1, "a shared policy removed")?, program);

    // Online: the group of `one` leaves the configuration, its
    // attachment goes, its number stays reserved until `forget`.
    succeeded(f.reload_with(&config(&[unit_policy("two", &two, "c")]))?)?;
    f.wait_status(&t, "the removed group detached", Duration::from_secs(10), |s| {
        attached(s, &k1).is_empty()
    })?;
    assert!(
        sock_create_programs(&cg1)?.is_empty(),
        "the removed group's program stayed"
    );
    let socket = f.control_socket().display().to_string();
    let out = succeeded(f.cli_config(&["forget", "group", &k1, "--json", "--socket", &socket])?)?;
    let answer: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(answer["result"], "released", "{answer}");
    assert_eq!(group_pins(&t).len(), 1, "{:?}", pins(&t));

    // Offline: stopped with its attachment kept, the group removed from
    // the file, `forget` removes the pin first.
    f.stop()?;
    f.write_config(&config(&[]))?;
    assert_eq!(group_pins(&t).len(), 1, "{:?}", pins(&t));
    let out = succeeded(f.cli_config(&["forget", "group", &k2, "--json"])?)?;
    let answer: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(answer["result"], "released", "{answer}");
    assert!(group_pins(&t).is_empty(), "{:?}", pins(&t));
    assert!(
        sock_create_programs(&cg2)?.is_empty(),
        "the forgotten group's program stayed"
    );
    Ok(())
}

/// AS-88: two groups made nested at runtime by `Slice=` (a service of one
/// group started again in another group's slice): the existing attachment
/// stays, the nesting one is not made, `group_conflict` names both; the
/// service's sockets carry the slice's value.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as88_a_slice_move_makes_a_runtime_conflict() -> Result<()> {
    let t = build();
    let slice = t.slice_name("g");
    t.start_service("anchor", Some(&slice))?;
    let slice_cg = t.control_group(&slice)?;
    let cg = t.start_service("svc", None)?;
    let svc = t.service_name("svc");
    let (svc_key, slice_key) = (format!("unit:{svc}"), format!("unit:{slice}"));
    let f = &mut start_groups(
        &t,
        &config(&[unit_policy("svc", &svc, "b"), unit_policy("slice", &slice, "c")]),
    )?;
    wait_attached(&t, f, &svc_key, &cg)?;
    wait_attached(&t, f, &slice_key, &slice_cg)?;
    assert_through(&t, &cg, Uplink::B, "before the move")?;

    // The service moved into the slice: a transient unit started again.
    t.systemctl("stop", &svc)?;
    let moved = t.start_service("svc", Some(&slice))?;
    assert!(moved.starts_with(&slice_cg), "{moved} is not below {slice_cg}");
    f.wait_status(&t, "group_conflict", Duration::from_secs(10), |s| {
        has_finding(s, "group_conflict")
    })
    .with_context(|| log_tail(f))?;
    let s = f.status()?;
    let conflict = s["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|x| x["code"] == "group_conflict")
        .cloned()
        .unwrap_or_default()
        .to_string();
    assert!(conflict.contains(&svc) && conflict.contains(&slice), "{conflict}");
    assert!(
        attached(&s, &svc_key).is_empty(),
        "the nesting attachment was made: {}",
        s["groups"]
    );
    assert_eq!(attached(&s, &slice_key), [slice_cg]);
    assert!(sock_create_programs(&moved)?.is_empty());
    assert_through(&t, &moved, Uplink::C, "after the move")?;
    Ok(())
}

/// AS-88: 31 group numbers allocated; the first group removed (its
/// number reserved) and a new key refused, naming the reserved key and its
/// `forget` command; accepted after `forget`. The units need not exist (an
/// unknown service is a warning).
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as88_31_group_numbers() -> Result<()> {
    let t = build();
    let name = |i: usize| t.service_name(&format!("n{i}"));
    let policies = |range: std::ops::Range<usize>| -> Vec<String> {
        range.map(|i| unit_policy(&format!("p{i}"), &name(i), "b")).collect()
    };
    let f = &mut start_groups(&t, &config(&policies(0..31)))?;
    f.wait_settled(&t)?;
    succeeded(f.reload_with(&config(&policies(1..31)))?)?;
    f.write_config(&config(&policies(1..32)))?;
    let out = f.reload_cli()?;
    let text = polywan::output_text(&out);
    let reserved = format!("unit:{}", name(0));
    assert!(
        !out.status.success() && text.contains(&reserved) && text.contains("polywan forget group"),
        "{text}"
    );
    let socket = f.control_socket().display().to_string();
    succeeded(f.cli_config(&["forget", "group", &reserved, "--socket", &socket])?)?;
    succeeded(f.reload_with(&config(&policies(1..32)))?)?;
    Ok(())
}

/// The `attachment` the status shows for the registered service `unit`.
fn service_attachment(s: &serde_json::Value, unit: &str) -> Option<String> {
    s["groups"]["services"]
        .as_array()?
        .iter()
        .find(|v| v["unit"] == unit)
        .and_then(|v| v["attachment"].as_str().map(str::to_owned))
}

/// Waits until the status shows `unit`'s attachment as `want`.
fn wait_service(t: &Topology, f: &Polywan, unit: &str, want: &str) -> Result<()> {
    f.wait_status(t, &format!("{unit} {want}"), Duration::from_secs(10), |s| {
        service_attachment(s, unit).as_deref() == Some(want)
    })
    .map(drop)
    .with_context(|| {
        format!(
            "status: {}\n{}",
            f.status().map(|s| s["groups"].to_string()).unwrap_or_default(),
            log_tail(f)
        )
    })
}

/// The generated handshake's command line for `unit` (FR-GRP-2), with the
/// run's control socket.
fn handshake(f: &Polywan, unit: &str, fail_closed: bool) -> Result<String> {
    Ok(format!(
        "+{} attach --unit {unit} --socket {}{}",
        polywan::daemon_bin()?.display(),
        f.control_socket().display(),
        if fail_closed { " --fail-closed" } else { "" }
    ))
}

/// `unit`'s journal.
fn journal(unit: &str) -> String {
    std::process::Command::new("journalctl")
        // Recent entries only: the whole journal of a test host is slow to
        // read.
        .args(["-q", "--no-pager", "-o", "cat", "--since", "-3min", "-u", unit])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// AS-89's namespace cases: a registered service's `ExecStartPre=+`
/// handshake attaches its control group before its main process, at every
/// start, with one program (not "in place"); the peer's unit decides
/// (`attach --unit` naming another unit is refused, and changes nothing of
/// that unit's status); a name no policy writes is refused; with the
/// daemon stopped (`polywan.service` not loaded), `attach` decides at once:
/// the service starts unattached with a warning in its journal, and with
/// `--fail-closed` it does not start; the next start of the daemon
/// attaches the running service in place.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as89_the_handshake_attaches_before_the_main_process() -> Result<()> {
    let t = build();
    let (svc, fc, other, free) = (
        t.service_name("svc"),
        t.service_name("fc"),
        t.service_name("other"),
        t.service_name("free"),
    );
    let f = &mut start_groups(
        &t,
        &config(&[unit_policy("svc", &svc, "b"), unit_policy("fc", &fc, "c")]),
    )?;
    let cg = t.start_service_with("svc", None, &[handshake(f, &svc, false)?])?;
    wait_service(&t, f, &svc, "attached")?;
    assert_through(&t, &cg, Uplink::B, "after the handshake")?;
    let first = assert_one_program(&cg, "after the handshake")?;
    // Every start: the restart's new control group attached by its
    // handshake.
    t.systemctl("restart", &svc)?;
    wait_service(&t, f, &svc, "attached")?;
    assert_through(&t, &cg, Uplink::B, "after the restart")?;
    let second = assert_one_program(&cg, "after the restart")?;
    assert_eq!(first, second, "one program per value is loaded once");
    assert_eq!(group_pins(&t).len(), 1, "{:?}", pins(&t));

    // The peer's unit decides: another service naming svc is refused.
    let refused = t.start_service_with("other", None, &[handshake(f, &svc, false)?]);
    anyhow::ensure!(refused.is_err(), "{other} started with svc's handshake");
    assert!(
        journal(&other).contains("peer_mismatch"),
        "{other}'s journal: {}",
        journal(&other)
    );
    // A name no policy writes.
    let refused = t.start_service_with("free", None, &[handshake(f, &free, false)?]);
    anyhow::ensure!(refused.is_err(), "{free} started without a policy");
    assert!(journal(&free).contains("not_registered"), "{free}: {}", journal(&free));
    let s = f.status()?;
    assert_eq!(
        service_attachment(&s, &svc).as_deref(),
        Some("attached"),
        "{}",
        s["groups"]
    );

    // The daemon stopped: decided at once.
    f.stop()?;
    let started = std::time::Instant::now();
    t.systemctl("restart", &svc)?;
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "attach waited {:?} for a daemon that is not loaded",
        started.elapsed()
    );
    assert!(
        journal(&svc).contains("starts without its group"),
        "{svc}: {}",
        journal(&svc)
    );
    let refused = t.start_service_with("fc", None, &[handshake(f, &fc, true)?]);
    anyhow::ensure!(refused.is_err(), "{fc} started with --fail-closed and no daemon");
    assert!(journal(&fc).contains("does not start"), "{fc}: {}", journal(&fc));

    // The next start attaches the running service in place.
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_service(&t, f, &svc, "attached_in_place")?;
    assert_through(&t, &cg, Uplink::B, "attached in place")?;
    assert_one_program(&cg, "attached in place")?;
    Ok(())
}

/// [`unit_policy`] with `fallback`: `"balance"` falls through, `"block"` is
/// terminal.
fn unit_policy_with(name: &str, unit: &str, uplink: &str, fallback: &str) -> String {
    format!(
        "[[policy]]\nname = \"{name}\"\nscope = \"local\"\nunit = \"{unit}\"\nuplink = \"{uplink}\"\nfallback = \"{fallback}\"\n"
    )
}

/// The `handshake` the status shows for the registered service `unit`.
fn service_handshake(s: &serde_json::Value, unit: &str) -> Option<String> {
    s["groups"]["services"]
        .as_array()?
        .iter()
        .find(|v| v["unit"] == unit)
        .and_then(|v| v["handshake"].as_str().map(str::to_owned))
}

/// AS-89's effective handshakes, in the namespace: at the daemon's start,
/// the status shows each registered service's
/// handshake (`effective`, `missing` for a service without one, `ignored`
/// with the `-` flag), mismatches degrade it, and online check-config
/// reports them against the candidate; a reload that makes a group
/// terminal is answered `partial`, naming under `handshake_mismatch` the
/// service it changed whose handshake does not match (not the others).
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as89_effective_handshakes_are_checked() -> Result<()> {
    let t = build();
    let (good, plain, minus) = (t.service_name("good"), t.service_name("plain"), t.service_name("minus"));
    let policies = |minus_fallback: &str| {
        config(&[
            unit_policy("good", &good, "b"),
            unit_policy_with("plain", &plain, "c", "balance"),
            unit_policy_with("minus", &minus, "c", minus_fallback),
        ])
    };
    let f = &mut start_groups(&t, &policies("balance"))?;
    t.start_service_with("good", None, &[handshake(f, &good, true)?])?;
    t.start_service("plain", None)?;
    let ignored = handshake(f, &minus, false)?.replacen('+', "-+", 1);
    t.start_service_with("minus", None, &[ignored])?;
    wait_service(&t, f, &good, "attached")?;
    // The next start reads them (a host daemon-reload would serve as well,
    // but systemd 252 drops a transient unit's ExecStartPre= at a reload:
    // it writes them as ExecStartPreEx=, which its unit files do not take).
    f.stop()?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "the handshakes read", Duration::from_secs(15), |s| {
        service_handshake(s, &minus).is_some() && service_handshake(s, &plain).is_some()
    })
    .with_context(|| {
        format!(
            "{}\n{}",
            f.status().map(|s| s["groups"].to_string()).unwrap_or_default(),
            log_tail(f)
        )
    })?;
    let s = f.status()?;
    assert_eq!(
        service_handshake(&s, &good).as_deref(),
        Some("effective"),
        "{}",
        s["groups"]
    );
    assert_eq!(
        service_handshake(&s, &plain).as_deref(),
        Some("missing"),
        "{}",
        s["groups"]
    );
    assert_eq!(
        service_handshake(&s, &minus).as_deref(),
        Some("ignored"),
        "{}",
        s["groups"]
    );
    assert!(has_finding(&s, "handshake_mismatch"), "{}", s["findings"]);
    assert_eq!(s["status"], "degraded", "{}", s["findings"]);
    // Online check-config reports them too, against the candidate.
    let out = f.cli_config(&["check-config", "--json"])?;
    let check: serde_json::Value =
        serde_json::from_slice(&out.stdout).with_context(|| String::from_utf8_lossy(&out.stderr).into_owned())?;
    let warned: Vec<&str> = check["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|x| x["code"] == "handshake_mismatch")
        .filter_map(|x| x["object"]["name"].as_str())
        .collect();
    assert!(
        warned.contains(&plain.as_str()) && warned.contains(&minus.as_str()),
        "{check}"
    );
    assert!(!warned.contains(&good.as_str()), "{check}");

    // A reload changing a handshake's arguments: answered partial.
    f.write_config(&policies("block"))?;
    let socket = f.control_socket().display().to_string();
    let out = f.cli(&["reload", "--json", "--socket", &socket])?;
    let answer: serde_json::Value = serde_json::from_slice(&out.stdout)
        .with_context(|| format!("{}\n{}", String::from_utf8_lossy(&out.stderr), log_tail(f)))?;
    assert_eq!(answer["result"], "partial", "{answer}");
    let named: Vec<&str> = answer["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|x| x["code"] == "handshake_mismatch")
        .filter_map(|x| x["object"]["name"].as_str())
        .collect();
    // Only the service the reload changed: plain's mismatch, which it did
    // not cause, stays in the status.
    assert_eq!(named, vec![minus.as_str()], "{answer}");
    let s = f.status()?;
    assert_eq!(
        service_handshake(&s, &minus).as_deref(),
        Some("wrong_arguments"),
        "{}",
        s["groups"]
    );
    Ok(())
}

/// Runs the binary as `polywan-generator` (a symbolic link of that name)
/// with `config` as its configuration (the test hook) and returns the
/// drop-ins written, by service, from its normal output directory.
fn generate(t: &Topology, config: &Path) -> Result<std::collections::BTreeMap<String, String>> {
    let dir = t.exec_dir()?.join("generator");
    let _ = fs::remove_dir_all(&dir);
    let out = dir.join("normal");
    fs::create_dir_all(&out)?;
    let link = dir.join("polywan-generator");
    std::os::unix::fs::symlink(polywan::daemon_bin()?, &link)?;
    let status = std::process::Command::new(&link)
        .args([&out, &dir.join("early"), &dir.join("late")])
        .env("POLYWAN_TEST_GENERATOR_CONFIG", config)
        .status()?;
    anyhow::ensure!(status.success(), "the generator failed: {status}");
    let mut found = std::collections::BTreeMap::new();
    for e in fs::read_dir(&out)?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(unit) = name.strip_suffix(".d") {
            found.insert(
                unit.to_owned(),
                fs::read_to_string(e.path().join("polywan-attach.conf"))?,
            );
        }
    }
    Ok(found)
}

/// The kernel log's lines of the generator naming `token`.
fn kernel_log(token: &str) -> String {
    std::process::Command::new("dmesg")
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter(|l| l.contains("polywan-generator") && l.contains(token))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

/// AS-89's generator, in the namespace harness: a drop-in per registered
/// service with `After=polywan.service` and the handshake (the binary's
/// own path, `--fail-closed` for a terminal group, `--socket` for a
/// non-default `api.socket`), none for a slice or a service of the
/// documented list (`systemd-resolved.service`), and nothing for an
/// invalid configuration or without the file, the reason in the kernel
/// log. The generated command line, given to a transient service, is an
/// effective handshake that attaches it.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as89_the_generator_writes_the_handshakes() -> Result<()> {
    let t = build();
    let (svc, open) = (t.service_name("svc"), t.service_name("open"));
    let slice = t.slice_name("g");
    let text = config(&[
        unit_policy("svc", &svc, "b"),
        unit_policy_with("open", &open, "c", "balance"),
        unit_policy("slice", &slice, "c"),
    ]);
    let f = &mut start_groups(&t, &text)?;
    let bin = polywan::daemon_bin()?.canonicalize()?;
    let socket = f.control_socket().display().to_string();
    // The generator's file: the daemon's, with a service of the documented
    // list (which online validation refuses, so the daemon never runs it).
    let generated = f.config.with_file_name("generator.toml");
    fs::write(
        &generated,
        fs::read_to_string(&f.config)? + &unit_policy_with("resolved", "systemd-resolved.service", "c", "balance"),
    )?;
    let drop_ins = generate(&t, &generated)?;
    // Online validation refuses that service, with the `user` remedy.
    let out = f.cli(&["check-config", "--json", "--config", &generated.display().to_string()])?;
    let check: serde_json::Value =
        serde_json::from_slice(&out.stdout).with_context(|| String::from_utf8_lossy(&out.stderr).into_owned())?;
    assert_eq!(check["result"], "rejected", "{check}");
    assert!(
        check["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|x| x["code"] == "service_ordering_cycle"
                && x["detail"].as_str().unwrap_or_default().contains("systemd-resolve")
                || x["code"] == "service_ordering_cycle"
                    && x["summary"].as_str().unwrap_or_default().contains("systemd-resolve")),
        "{check}"
    );
    assert_eq!(
        drop_ins.keys().cloned().collect::<Vec<_>>(),
        vec![open.clone(), svc.clone()],
        "{drop_ins:?}"
    );
    let line = |unit: &str, closed: bool| {
        format!(
            "ExecStartPre=+{} attach --unit {unit} --socket {socket}{}",
            bin.display(),
            if closed { " --fail-closed" } else { "" }
        )
    };
    assert!(drop_ins[&svc].contains(&line(&svc, true)), "{}", drop_ins[&svc]);
    assert!(drop_ins[&open].contains(&line(&open, false)), "{}", drop_ins[&open]);
    assert!(
        drop_ins[&svc].contains("[Unit]\nAfter=polywan.service\n"),
        "{}",
        drop_ins[&svc]
    );
    assert!(!drop_ins[&svc].contains("Wants=") && !drop_ins[&svc].contains("Requires="));

    // The generated line is an effective handshake.
    let pre = line(&svc, true).trim_start_matches("ExecStartPre=").to_owned();
    t.start_service_with("svc", None, &[pre])?;
    wait_service(&t, f, &svc, "attached")?;

    // Invalid: nothing, and why in the kernel log; no file: nothing.
    let bad = t.exec_dir()?.join("bad.toml");
    fs::write(&bad, "this is not toml")?;
    assert!(generate(&t, &bad)?.is_empty());
    assert!(
        !kernel_log(&bad.display().to_string()).is_empty(),
        "no kernel log line for {}",
        bad.display()
    );
    assert!(generate(&t, &t.exec_dir()?.join("absent.toml"))?.is_empty());
    Ok(())
}
