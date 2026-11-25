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
        .flat_map(|g| g["attached"]["entries"].as_array().cloned().unwrap_or_default())
        .filter_map(|a| a["cgroup"].as_str().map(str::to_owned))
        .collect()
}

fn has_finding(s: &serde_json::Value, code: &str) -> bool {
    s["findings"]["entries"]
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
            [
                "group",
                "pin",
                "manager",
                "bus",
                "attach",
                "cgroup",
                "scope",
                "follow",
                "handshake",
                "watched",
                "WARN",
                "ERROR",
            ]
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
    if skip_without_group_links() {
        return Ok(());
    }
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
    if skip_without_group_links() {
        return Ok(());
    }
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
    if skip_without_group_links() {
        return Ok(());
    }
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
    f.wait_status(
        &t,
        ::polywan::doc::Code::ForeignBpfPin.as_str(),
        Duration::from_secs(10),
        |s| has_finding(s, ::polywan::doc::Code::ForeignBpfPin.as_str()),
    )?;
    ::polywan::doc::testing::expect_code(&f.status()?, ::polywan::doc::Code::ForeignBpfPin);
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

/// AS-47 (IMPL-6), a missing manifest with only pinned group links
/// surviving: the daemon stopped with a group attached, its manifest lost,
/// its other artifacts (tagged rules and routes, the `inet polywan` table)
/// gone. Startup, with and without `--reset-state`, fails with 78 naming
/// the pins and the clean-start procedure, and leaves them; `cleanup`
/// without a manifest removes them, the control group runs no program
/// after it, and the next start attaches the group again.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as47_a_missing_manifest_with_only_pinned_group_links() -> Result<()> {
    if skip_without_group_links() {
        return Ok(());
    }
    let t = build();
    let cg = t.start_service("svc", None)?;
    let svc = t.service_name("svc");
    let key = format!("unit:{svc}");
    let f = &mut start_groups(&t, &config(&[unit_policy("svc", &svc, "b")]))?;
    wait_attached(&t, f, &key, &cg)?;
    f.stop()?;
    remove_manifest(&f.state)?;
    // Only the pins: the tagged rules and routes and the table removed.
    let r = t.router();
    for fam in ["-4", "-6"] {
        r.ip(&format!("{fam} rule flush protocol 249"))?;
        r.ip(&format!("{fam} route flush table all protocol 249"))?;
    }
    let _ = r.run("nft", ["delete", "table", "inet", "polywan"]);
    assert_eq!(tagged(&t, "249")?, 0, "tagged objects left");
    assert!(
        r.run("nft", ["list", "table", "inet", "polywan"]).is_err(),
        "the table is left"
    );
    let left = group_pins(&t);
    assert!(!left.is_empty(), "no pin survived the stop");
    for options in [&[][..], &["--reset-state"]] {
        let out = f.run_refused(options)?;
        refused(&out, 78, "pinned group links exist")?;
        refused(&out, 78, "polywan cleanup")?;
        assert_eq!(group_pins(&t), left, "{options:?}: the pins are left");
        assert!(
            !sock_create_programs(&cg)?.is_empty(),
            "{options:?}: the program is left"
        );
    }
    succeeded(f.cli_config(&["cleanup"])?)?;
    assert!(group_pins(&t).is_empty(), "{:?}", pins(&t));
    assert!(sock_create_programs(&cg)?.is_empty(), "the program survived cleanup");
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_attached(&t, f, &key, &cg)?;
    assert_through(&t, &cg, Uplink::B, "after the clean start")?;
    Ok(())
}

/// The last `n` lines of `text` that are not debug lines.
fn last_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().filter(|l| !l.contains(" DEBUG ")).collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

/// AS-56 (FR-CFG-15, FR-GRP-*), groups unavailable for a missing feature:
/// the daemon and its CLI run with the packaged unit's capabilities except
/// `CAP_BPF`. Falling-through policies on a service and a launcher group
/// followed by a matching `user` policy: `check-config` reports
/// `groups_unavailable` as startup does, the daemon starts `degraded` with
/// it and attaches nothing, and the sockets of user 1001 in the service's
/// control group follow the `user` policy (A). A terminal policy on a
/// registered service: the daemon starts, the service already running is
/// shown unattached, and a start with its handshake is refused. A terminal
/// `application` policy, then a terminal policy on a slice: `check-config`
/// fails and startup exits with 78, naming the missing feature.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as56_groups_unavailable_without_bpf() -> Result<()> {
    use ::polywan::doc::Code;
    use ::polywan::doc::testing::expect_code_in_log;
    if skip_without_group_links() {
        return Ok(());
    }
    let t = build();
    let svc = t.service_name("svc");
    let cg = t.start_service("svc", None)?;
    let prepare = |policies: &str| -> Result<Polywan> {
        let mut f = t.prepare_polywan(&config(&[policies.to_owned()]))?;
        f.use_groups_without_bpf(&t)?;
        f.set_env("POLYWAN_LOG", "debug");
        Ok(f)
    };
    let unavailable = |s: &serde_json::Value| has_finding(s, Code::GroupsUnavailable.as_str());

    // Falling-through group policies, then a matching user policy.
    let falling = format!(
        "[[policy]]\nname = \"svc\"\nscope = \"local\"\nunit = \"{svc}\"\nuplink = \"b\"\n\
         [[policy]]\nname = \"web\"\nscope = \"local\"\nlauncher = \"web\"\nuplink = \"c\"\n\
         [[policy]]\nname = \"u1\"\nscope = \"local\"\nuser = 1001\nuplink = \"a\"\n"
    );
    // An accepted configuration: check-config passes with the warning.
    let accepted = |f: &Polywan, what: &str| -> Result<()> {
        let check = f.cli_config(&["check-config"])?;
        let text = polywan::output_text(&check);
        assert!(
            check.status.success() && text.contains("warning groups_unavailable"),
            "{what}: check-config {}: {}",
            check.status,
            last_lines(&text, 30)
        );
        Ok(())
    };
    let f = &mut prepare(&falling)?;
    accepted(f, "falling-through group policies")?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "groups unavailable", Duration::from_secs(15), |s| {
        unavailable(s) && s["status"]["state"] == "degraded"
    })?;
    let s = f.status()?;
    assert!(group_pins(&t).is_empty(), "pins without CAP_BPF: {:?}", pins(&t));
    assert!(
        attached(&s, &format!("unit:{svc}")).is_empty(),
        "attached without CAP_BPF"
    );
    let local = Local {
        uid: 1001,
        gid: 1001,
        cgroup: Some(cg.clone()),
    };
    let r = t.connect_as(
        Node::Router,
        &local,
        &servers(Family::V4, 1, 10, plan::TCP_PORT),
        10,
        false,
        Duration::from_secs(2),
        &Default::default(),
    )?;
    assert!(
        r.iter().all(|c| c.uplink() == Some(Uplink::A)),
        "the group's sockets to the user policy: {r:?}"
    );
    f.stop()?;

    // A terminal policy on a registered service: the running one shown
    // unattached, a start with its handshake refused.
    let new = t.service_name("new");
    let f = &mut prepare(&format!(
        "{}{}",
        unit_policy("svc", &svc, "b"),
        unit_policy("new", &new, "b")
    ))?;
    accepted(f, "a terminal registered service")?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "groups unavailable", Duration::from_secs(15), unavailable)?;
    wait_service(&t, f, &svc, "unattached")?;
    let refused = t.start_service_with("new", None, &[handshake(f, &new, false)?]);
    let said = journal_with(&new, &["groups_unavailable", "groups are unavailable"]);
    anyhow::ensure!(
        refused.is_err() && (said.contains("groups_unavailable") || said.contains("groups are unavailable")),
        "{new} started without its group, or failed for another reason: {said}"
    );
    f.stop()?;

    // Terminal `application` and slice policies: refused.
    let slice = t.slice_name("s");
    for (what, named, policy) in [
        (
            "application",
            "the application org.example.App".to_owned(),
            app_policy("app", "org.example.App", "b"),
        ),
        (
            "slice",
            slice.clone(),
            format!(
                "[[policy]]\nname = \"slice\"\nscope = \"local\"\nunit = \"{slice}\"\nuplink = \"b\"\nfallback = \"block\"\n"
            ),
        ),
    ] {
        let f = prepare(&policy)?;
        succeeded(f.cli_config(&["cleanup"])?)?;
        let check = f.cli_config(&["check-config"])?;
        let text = polywan::output_text(&check);
        let out = f.run_refused(&[])?;
        let started = polywan::output_text(&out);
        let names = |t: &str| t.contains(named.as_str()) && t.contains("CAP_BPF");
        assert!(
            !check.status.success()
                && names(&text)
                && out.status.code() == Some(78)
                && started.contains("need groups (FR-CFG-15)")
                && names(&started),
            "{what}: check-config {}, startup {:?}\ncheck-config: {}\nstartup: {}",
            check.status,
            out.status.code(),
            last_lines(&text, 30),
            last_lines(&started, 30)
        );
        expect_code_in_log(&text, Code::GroupsUnavailable);
        expect_code_in_log(&started, Code::GroupsUnavailable);
    }
    Ok(())
}

/// AS-88: `forget group` online and offline removes the group's pins
/// before it releases the number; a policy removed while another policy of
/// the same group stays keeps the attachment.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as88_forget_group_online_and_offline() -> Result<()> {
    if skip_without_group_links() {
        return Ok(());
    }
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
    f.reload_with(&config(&[unit_policy("one", &one, "b"), unit_policy("two", &two, "c")]))?;
    assert_eq!(assert_one_program(&cg1, "a shared policy removed")?, program);

    // Online: the group of `one` leaves the configuration, its
    // attachment goes, its number stays reserved until `forget`.
    f.reload_with(&config(&[unit_policy("two", &two, "c")]))?;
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
    if skip_without_group_links() {
        return Ok(());
    }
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
    f.wait_status(
        &t,
        ::polywan::doc::Code::GroupConflict.as_str(),
        Duration::from_secs(10),
        |s| has_finding(s, ::polywan::doc::Code::GroupConflict.as_str()),
    )
    .with_context(|| log_tail(f))?;
    let s = f.status()?;
    ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::GroupConflict);
    let conflict = s["findings"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|x| x["code"] == ::polywan::doc::Code::GroupConflict.as_str())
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

/// AS-88, night decision 40 (c): a slice that holds the daemon itself,
/// accepted because the system manager did not answer startup's check in
/// time (`POLYWAN_TEST_GROUPS_CHECK_MS=0`), is never attached: the pin a
/// former run left on it is removed, no program runs on it, and the status
/// is `degraded` with `config_invalid` naming the group.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as88_a_slice_holding_polywan_is_never_attached() -> Result<()> {
    if skip_without_group_links() {
        return Ok(());
    }
    let t = build();
    let slice = t.slice_name("own");
    t.start_service("anchor", Some(&slice))?;
    let slice_cg = t.control_group(&slice)?;
    let key = format!("unit:{slice}");
    // A former run outside the slice attached it, and left its pin.
    let f = &mut start_groups(&t, &config(&[unit_policy_with("own", &slice, "b", "balance")]))?;
    wait_attached(&t, f, &key, &slice_cg)?;
    f.stop()?;
    assert_eq!(group_pins(&t).len(), 1, "the former run's pin");

    // Started inside the slice, its check unanswered in time.
    f.run_in_slice(&t, &slice)?;
    f.set_env("POLYWAN_TEST_GROUPS_CHECK_MS", "0");
    f.start(&t)?;
    f.wait_installed(&t)?;
    let pid = f.pid().context("the daemon's process")?;
    let own = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
    assert!(
        own.trim().starts_with(&format!("0::{slice_cg}/")),
        "the daemon runs in {own}, not below {slice_cg}"
    );
    f.wait_status(
        &t,
        ::polywan::doc::Code::ConfigInvalid.as_str(),
        Duration::from_secs(10),
        |s| has_finding(s, ::polywan::doc::Code::ConfigInvalid.as_str()),
    )
    .with_context(|| log_tail(f))?;
    let s = f.status()?;
    ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::ConfigInvalid);
    assert_eq!(s["status"]["state"], "degraded", "{}", s["findings"]["entries"]);
    let finding = s["findings"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|x| x["code"] == ::polywan::doc::Code::ConfigInvalid.as_str())
        .cloned()
        .unwrap_or_default();
    assert_eq!(finding["object"]["kind"], "group", "{finding}");
    assert_eq!(finding["object"]["name"], key.as_str(), "{finding}");
    assert!(attached(&s, &key).is_empty(), "{}", s["groups"]);
    assert!(
        group_pins(&t).is_empty(),
        "the pin on the slice is removed: {:?}",
        group_pins(&t)
    );
    assert!(sock_create_programs(&slice_cg)?.is_empty());
    assert!(
        f.log().contains("did not answer within 0 s"),
        "the startup check was not cut short: {}",
        log_tail(f)
    );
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
    f.reload_with(&config(&policies(1..31)))?;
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
    f.reload_with(&config(&policies(1..32)))?;
    Ok(())
}

/// AS-62 (FR-POL-6), a terminal group policy: a transient service's group
/// to B with `fallback = "block"`, over A, B and the point-to-point C, both
/// families. The unbound connections of a process of user 1001 in its
/// control group leave through B; bound to A's address, to wana or to
/// ppp0, and to a destination on A's connected network, they are rejected
/// (TCP `ECONNREFUSED`, UDP `EPERM`). The same user outside the group is
/// not concerned (bound to wana, it leaves through A). With the selection
/// empty (B's probes fail) and B without an IPv6 route or global address,
/// the group's IPv6 connections take the kernel's retry with a
/// non-member's address and meet the filter, or are rejected by routing.
/// Counted on the providers' side: nothing of the group reaches A or C.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as62c_a_terminal_group_policy_keeps_off_other_lines() -> Result<()> {
    use testbed::agent::Binding;
    use testbed::traffic::ConnResult;
    const EPERM: i32 = 1;
    const ENETUNREACH: i32 = 101;
    const ECONNREFUSED: i32 = 111;
    if skip_without_group_links() {
        return Ok(());
    }
    let families = Family::ALL;
    let t = build();
    let cg = t.start_service("svc", None)?;
    let svc = t.service_name("svc");
    let config = polywan::config(
        &abc(),
        &families,
        &HealthSpec::fast(),
        "",
        &unit_policy("svc", &svc, "b"),
    );
    let f = &mut start_groups(&t, &config)?;
    wait_attached(&t, f, &format!("unit:{svc}"), &cg)?;
    for fam in families {
        wait_members(&t, fam, &["ppp0", "wana", "wanb"], Duration::from_secs(10))?;
    }
    // An address on A's connected network: provider A's own (IPv4: A's
    // gateway; IPv6: its global address, the gateway being link-local).
    let on_a = |fam: Family| -> Result<String> {
        Ok(match fam {
            Family::V4 => gateway(&t, fam, Uplink::A)?,
            Family::V6 => "2001:db8:a:ffff::1".to_owned(),
        })
    };
    // The providers' side: anything of the group's destinations (test
    // servers 170 to 179, and A's address above) that reaches A or C.
    let mut rules = String::new();
    for fam in families {
        rules += &format!(
            "    {} daddr {{ {}-{}, {} }} meta l4proto {{ tcp, udp }} counter name c\n",
            ip(fam),
            plan::server(fam, 170),
            plan::server(fam, 179),
            on_a(fam)?
        );
    }
    for p in [Node::IspA, Node::IspC] {
        t.ns(p).nft(&format!(
            "table inet t_as62 {{\n  counter c {{}}\n  chain pre {{\n    type filter hook prerouting priority -500; policy accept;\n{rules}  }}\n}}\n"
        ))?;
    }
    let reached = || -> Result<u64> {
        Ok(t.ns(Node::IspA).counter("inet", "t_as62", "c")? + t.ns(Node::IspC).counter("inet", "t_as62", "c")?)
    };
    let local = |cgroup: Option<&str>| Local {
        uid: 1001,
        gid: 1001,
        cgroup: cgroup.map(str::to_owned),
    };
    let in_group = local(Some(&cg));
    let port = |udp: bool| if udp { plan::UDP_PORT } else { plan::TCP_PORT };
    let to_servers = |fam: Family, udp: bool| servers(fam, 170, 10, port(udp));
    let conns = |who: &Local, dsts: &[String], udp: bool, b: &Binding| {
        t.connect_as(Node::Router, who, dsts, 10, udp, Duration::from_secs(2), b)
    };
    // A rejection by FR-POL-6's filter, as programs see it.
    let filtered = |udp: bool, c: &ConnResult| {
        if udp {
            c.errno == Some(EPERM)
        } else {
            c.outcome == testbed::Outcome::Refused && c.errno == Some(ECONNREFUSED)
        }
    };
    let unbound = Binding::default();
    let device = |name: &str| Binding {
        source: None,
        device: Some(name.to_owned()),
    };

    for fam in families {
        // Member egress; the same user outside the group, bound to wana,
        // through A.
        for udp in [false, true] {
            let r = conns(&in_group, &to_servers(fam, udp), udp, &unbound)?;
            assert!(
                r.iter().all(|c| c.uplink() == Some(Uplink::B)),
                "{fam}: the group through B, udp {udp}: {r:?}"
            );
            let r = conns(&local(None), &servers(fam, 180, 10, port(udp)), udp, &device("wana"))?;
            assert!(
                r.iter().all(|c| c.uplink() == Some(Uplink::A)),
                "{fam}: user 1001 outside the group bound to wana, udp {udp}: {r:?}"
            );
        }
        assert_eq!(reached()?, 0, "{fam}: the group through B only");

        // Bound to a non-member's address and interfaces.
        let a_addr: std::net::IpAddr = address(&t, fam, Uplink::A)?.parse()?;
        for (what, b) in [
            (
                "A's address",
                Binding {
                    source: Some(a_addr),
                    device: None,
                },
            ),
            ("wana", device("wana")),
            ("ppp0", device("ppp0")),
        ] {
            for udp in [false, true] {
                let r = conns(&in_group, &to_servers(fam, udp), udp, &b)?;
                assert!(
                    r.iter().all(|c| filtered(udp, c)),
                    "{fam}: bound to {what}, udp {udp}: {r:?}"
                );
            }
        }
        // A destination on A's connected network, which the main table
        // routes through wana (FR-POL-6: the group loses it).
        for udp in [false, true] {
            let r = conns(&in_group, &[endpoint(&on_a(fam)?, port(udp))], udp, &unbound)?;
            assert!(
                r.iter().all(|c| filtered(udp, c)),
                "{fam}: A's connected network, udp {udp}: {r:?}"
            );
        }
        assert_eq!(reached()?, 0, "{fam}: nothing bound or on-link reaches A or C");
    }

    // The selection empty, and B without an IPv6 route or global address:
    // the kernel's retry selects another interface's address, a
    // non-member's (A or C: the filter) or the downlink's (no source rule:
    // routing).
    let fam = Family::V6;
    let b_addr = address(&t, fam, Uplink::B)?;
    // The group's selection (uplink:b, number 1: table T + 64 + 1) empty
    // by health first, while B keeps its route and address.
    assert_eq!(table_members(&t, fam, 1065)?, ["wanb"], "the group's selection");
    t.drop_probe_echoes(Uplink::B, 1)?;
    t.wait_for("the group's IPv6 selection empty", Duration::from_secs(10), || {
        Ok(table_members(&t, fam, 1065)?.is_empty())
    })?;
    assert!(!address(&t, fam, Uplink::B)?.is_empty(), "B still has its address");
    let r = t.router();
    r.sysctl(&["net.ipv6.conf.wanb.accept_ra_defrtr=0"])?;
    r.ip("-6 route del default dev wanb")?;
    r.sysctl(&["net.ipv6.conf.wanb.autoconf=0", "net.ipv6.conf.wanb.accept_ra=0"])?;
    r.ip("-6 addr flush dev wanb scope global")?;
    let mut seen = Vec::new();
    for udp in [false, true] {
        for c in conns(&in_group, &to_servers(fam, udp), udp, &unbound)? {
            let source = c.local.map(|l| l.ip().to_string()).unwrap_or_default();
            let routed = c.outcome == testbed::Outcome::Unreachable && c.errno == Some(ENETUNREACH);
            assert!(routed || filtered(udp, &c), "{fam}: selection empty: {c:?}");
            assert_ne!(source, b_addr, "B's address is gone: {c:?}");
            seen.push((udp, filtered(udp, &c)));
        }
    }
    eprintln!("selection empty ({fam}): {seen:?}");
    assert!(seen.iter().any(|(_, f)| *f), "no retry met the filter: {seen:?}");
    assert_eq!(reached()?, 0, "{fam}: nothing of the retries reaches A or C");
    Ok(())
}

/// The number of the group `key` in the status.
fn group_number(s: &serde_json::Value, key: &str) -> Option<u8> {
    s["groups"]["groups"]
        .as_array()?
        .iter()
        .find(|g| g["key"] == key)
        .and_then(|g| g["number"].as_u64())
        .and_then(|n| u8::try_from(n).ok())
}

/// AS-61 (FR-POL-4, FR-POL-5, INV-2, INV-4), non-terminal group policies
/// with destination, protocol and port selectors, over A, B and the
/// point-to-point C, both families: a registered service's group (a
/// transient service with its handshake) to B and a launcher group to C,
/// then a `user` policy of user 1001 to A.
/// Root's connections from each group to servers 160–175 on the echo port
/// take its uplink; from neither group, they are balanced over more than
/// one member. Then in each family: each selector left unmatched (another port,
/// another destination; UDP to the same destinations and port, counted at
/// the providers) leaves a group's connections balanced, and user 1001's
/// to the later `user` policy; bound to A's address or to wana, a group's
/// connections take their binding. An established connection of the
/// service's group keeps B while a reload moves its policies to C, whose
/// new connections take C. A forwarded connection whose packets carry the
/// service's group value, written by a foreign rule before PolyWAN's
/// prerouting, never matches the group's policy: balanced. The service's
/// policies removed by reload: sockets of user 1001 created in its group
/// before the reload and connected after it follow the later `user`
/// policy (A), and with that policy removed too the default stage
/// (balanced), each of the 16 sockets seen carrying the value in the
/// router's output; new sockets in the former group carry no value. The 39
/// slots and the 40th policy are as61a's references.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as61b_group_policies_with_selectors_route_what_they_match() -> Result<()> {
    use testbed::agent::Binding;
    use testbed::traffic::{ConnResult, tally};
    if skip_without_group_links() {
        return Ok(());
    }
    let families = Family::ALL;
    let t = build();
    let svc = t.service_name("svc");
    let svc_key = format!("unit:{svc}");
    let prefix = |fam: Family| match fam {
        Family::V4 => format!("{}/28", plan::server(fam, 160)),
        Family::V6 => format!("{}/124", plan::server(fam, 160)),
    };
    // One policy per family for each group: a destination implies its
    // family.
    let selected = |name: &str, who: &str, uplink: &str| -> String {
        families
            .iter()
            .map(|fam| {
                format!(
                    "[[policy]]\nname = \"{name}-{fam}\"\nscope = \"local\"\n{who}\ndestination = \"{}\"\nprotocol = \"tcp\"\ndestination_port = {}\nuplink = \"{uplink}\"\n",
                    prefix(*fam),
                    plan::TCP_PORT
                )
            })
            .collect()
    };
    let svc_policies = |uplink: &str| selected("svc", &format!("unit = \"{svc}\""), uplink);
    let web_policies = selected("web", "launcher = \"web\"", "c");
    let user_policy = "[[policy]]\nname = \"u1\"\nscope = \"local\"\nuser = 1001\nuplink = \"a\"\n";
    let base = |policies: &str| polywan::config(&abc(), &families, &HealthSpec::fast(), "", policies);
    let f = &mut start_launchers(
        &t,
        &base(&format!("{}{web_policies}{user_policy}", svc_policies("b"))),
        "root",
    )?;
    let api = f.api_table("root", None);
    let reload = |f: &Polywan, policies: &str| f.reload_with(&format!("{}{api}", base(policies)));
    // A registered service: started with its handshake, as the generator
    // writes it (without it, every reload reports `handshake_mismatch`).
    let cg = traced(
        f,
        &svc,
        t.start_service_with("svc", None, &[handshake(f, &svc, false)?]),
    )?;
    wait_attached(&t, f, &svc_key, &cg)?;
    let (_sleeper, scope) = launch_sleeper(&t, f, None, "web")?;
    wait_attached(&t, f, "launcher:web", &scope)?;
    for fam in families {
        wait_members(&t, fam, &["ppp0", "wana", "wanb"], Duration::from_secs(10))?;
    }

    let local = |uid: u32, cgroup: Option<&str>| Local {
        uid,
        gid: uid,
        cgroup: cgroup.map(str::to_owned),
    };
    let unbound = Binding::default();
    let conns = |who: &Local, dsts: &[String], udp: bool, b: &Binding| {
        t.connect_as(Node::Router, who, dsts, dsts.len(), udp, Duration::from_secs(2), b)
    };
    let all_through = |r: &[ConnResult], u: Uplink| {
        !r.is_empty()
            && r.iter()
                .all(|c| c.outcome == testbed::Outcome::Ok && c.uplink() == Some(u))
    };
    // Balanced: every connection succeeds through a member, and more than
    // one member carries them (ten or more destinations over three
    // members: all on one by chance is 3 × 3^-10).
    let all = [Uplink::A, Uplink::B, Uplink::C];
    let spread = |r: &[ConnResult]| {
        let used: std::collections::BTreeSet<Uplink> = r.iter().filter_map(|c| c.uplink()).collect();
        r.iter()
            .all(|c| c.outcome == testbed::Outcome::Ok && c.uplink().is_some_and(|u| all.contains(&u)))
            && used.len() > 1
    };
    let matching = |fam: Family| servers(fam, 160, 10, plan::TCP_PORT);
    let in_svc = local(0, Some(&cg));
    let in_web = local(0, Some(&scope));

    // Matching connections through each group's selection; root outside
    // the groups balanced.
    for fam in families {
        let r = conns(&in_svc, &matching(fam), false, &unbound)?;
        assert!(
            all_through(&r, Uplink::B),
            "{fam}: the service's group through B: {:?}",
            tally(&r)
        );
        let r = conns(&in_web, &matching(fam), false, &unbound)?;
        assert!(
            all_through(&r, Uplink::C),
            "{fam}: the launcher group through C: {:?}",
            tally(&r)
        );
        let r = conns(&local(0, None), &matching(fam), false, &unbound)?;
        assert!(spread(&r), "{fam}: outside the groups balanced: {:?}", tally(&r));
    }

    // The rest in each family, from the starting policies.
    let number = group_number(&f.status()?, &svc_key).context("the service's group number")?;
    let mask = polywan::mask();
    let value = polywan::encode(0xa0 | number);
    for fam in families {
        reload(f, &format!("{}{web_policies}{user_policy}", svc_policies("b")))?;
        wait_attached(&t, f, &svc_key, &cg)?;
        let ipf = ip(fam);
        let table = format!("t_as61_{fam}");

        // Each selector unmatched.
        let unmatched = [
            ("another port", servers(fam, 160, 10, plan::TCP_PORT_HTTPS)),
            ("another destination", servers(fam, 180, 10, plan::TCP_PORT)),
        ];
        for (what, dsts) in &unmatched {
            for (group, who) in [("service", &in_svc), ("launcher", &in_web)] {
                let r = conns(who, dsts, false, &unbound)?;
                assert!(
                    spread(&r),
                    "{fam}, {what}: the {group}'s group balanced: {:?}",
                    tally(&r)
                );
            }
            let r = conns(&local(1001, Some(&cg)), dsts, false, &unbound)?;
            assert!(
                all_through(&r, Uplink::A),
                "{fam}, {what}: user 1001 in the service's group to the later user policy: {:?}",
                tally(&r)
            );
        }
        // UDP to the policies' destinations and port, where no server
        // answers: counted where each provider receives them.
        let providers = [Node::IspA, Node::IspB, Node::IspC];
        for p in providers {
            t.ns(p).nft(&format!(
                "table inet {table} {{\n  counter c {{}}\n  chain pre {{\n    type filter hook prerouting priority -500; policy accept;\n    {ipf} daddr {} udp dport {} counter name c\n  }}\n}}\n",
                prefix(fam),
                plan::TCP_PORT
            ))?;
        }
        for (group, who) in [("service", &in_svc), ("launcher", &in_web)] {
            let before: Vec<u64> = providers
                .iter()
                .map(|p| t.ns(*p).counter("inet", &table, "c"))
                .collect::<Result<_>>()?;
            let _ = conns(who, &matching(fam), true, &unbound)?;
            let udp: Vec<u64> = providers
                .iter()
                .zip(&before)
                .map(|(p, b)| Ok(t.ns(*p).counter("inet", &table, "c")? - b))
                .collect::<Result<_>>()?;
            assert!(
                udp.iter().sum::<u64>() >= 10 && udp.iter().filter(|n| **n > 0).count() > 1,
                "{fam}: UDP from the {group}'s group: balanced, per provider A, B, C: {udp:?}"
            );
        }

        // Bound connections take their binding.
        let a_addr: std::net::IpAddr = address(&t, fam, Uplink::A)?.parse()?;
        for (what, b) in [
            (
                "A's address",
                Binding {
                    source: Some(a_addr),
                    device: None,
                },
            ),
            (
                "wana",
                Binding {
                    source: None,
                    device: Some("wana".to_owned()),
                },
            ),
        ] {
            for (group, who) in [("service", &in_svc), ("launcher", &in_web)] {
                let r = conns(who, &matching(fam), false, &b)?;
                assert!(
                    all_through(&r, Uplink::A),
                    "{fam}: the {group}'s group bound to {what}: {:?}",
                    tally(&r)
                );
            }
        }

        // An established connection keeps its path while the selection
        // moves.
        let established = t.start_flow_as(
            Node::Router,
            &in_svc,
            std::net::SocketAddr::new(plan::server(fam, 165), plan::TCP_PORT),
            Duration::from_millis(50),
        )?;
        reload(f, &format!("{}{web_policies}{user_policy}", svc_policies("c")))?;
        t.wait_for(
            &format!("{fam}: the service's new connections through C"),
            Duration::from_secs(10),
            || {
                Ok(all_through(
                    &conns(&in_svc, &matching(fam), false, &unbound)?,
                    Uplink::C,
                ))
            },
        )?;
        std::thread::sleep(Duration::from_secs(2));
        let report = established.stop()?;
        assert_eq!(
            report.uplink(),
            Some(Uplink::B),
            "{fam}: the established connection kept B: {report:?}"
        );
        assert!(report.continuous(Duration::from_secs(1)), "{fam}: {report:?}");

        // A forwarded packet carrying the service's group value, written by
        // a foreign rule before PolyWAN's prerouting chain (−150): no local
        // policy matches it.
        t.router().nft(&format!(
            "table inet {table} {{\n  chain pre {{\n    type filter hook prerouting priority -300; policy accept;\n    iifname \"lan\" meta mark set meta mark & {:#x} | {value:#x} counter\n  }}\n}}\n",
            !mask
        ))?;
        let r = t.connect_to(
            Node::Client,
            &servers(fam, 160, 16, plan::TCP_PORT),
            16,
            false,
            Duration::from_secs(2),
        )?;
        let marked = t.router().run("nft", ["list", "table", "inet", &table])?;
        assert!(
            counters(&marked).first().is_some_and(|n| *n > 0),
            "{fam}: the foreign rule marked the forwarded packets: {marked}"
        );
        assert!(
            spread(&r),
            "{fam}: forwarded with the group's value: balanced: {:?}",
            tally(&r)
        );
        t.router().run("nft", ["delete", "table", "inet", &table])?;

        // The service's policies removed with sockets of its group open:
        // they keep its value (FR-POL-4) and follow the later user policy,
        // then, with it removed too, the default stage.
        let removed = |f: &Polywan, policies: &str| -> Result<()> {
            reload(f, policies)?;
            f.wait_status(&t, "the service's group detached", Duration::from_secs(10), |s| {
                attached(s, &svc_key).is_empty()
            })
            .map(drop)
        };
        // In the router's output, before PolyWAN's chains, the first packets
        // to the policies' servers: the destinations of those carrying the
        // group's value, and the count of those carrying any value.
        t.router().nft(&format!(
            "table inet {table} {{\n  counter other {{}}\n  set carried {{\n    type {};\n    flags dynamic;\n  }}\n  chain out {{\n    type filter hook output priority -300; policy accept;\n    {ipf} daddr {} tcp flags & (syn | ack) == syn meta mark & {mask:#x} == {value:#x} update @carried {{ {ipf} daddr }}\n    {ipf} daddr {} tcp flags & (syn | ack) == syn meta mark & {mask:#x} != 0 counter name other\n  }}\n}}\n",
            addr_type(fam),
            prefix(fam),
            prefix(fam)
        ))?;
        let carried = || -> Result<usize> {
            let set = t.router().run("nft", ["list", "set", "inet", &table, "carried"])?;
            Ok(set.split_once("elements = {").map_or(0, |(_, e)| {
                e.split(',')
                    .filter(|x| !x.trim().trim_end_matches('}').trim().is_empty())
                    .count()
            }))
        };
        let other = || t.router().counter("inet", &table, "other");
        for (later_policies, expect) in [(user_policy, Some(Uplink::A)), ("", None)] {
            reload(f, &format!("{}{web_policies}{user_policy}", svc_policies("c")))?;
            wait_attached(&t, f, &svc_key, &cg)?;
            assert_eq!(
                group_number(&f.status()?, &svc_key),
                Some(number),
                "the key comes back to its number"
            );
            let opened = t.connect_as_later(
                Node::Router,
                &local(1001, Some(&cg)),
                &servers(fam, 160, 16, plan::TCP_PORT),
                16,
                false,
                Duration::from_secs(2),
                &unbound,
            )?;
            let r = conns(&local(1001, Some(&cg)), &matching(fam), false, &unbound)?;
            assert!(
                all_through(&r, Uplink::C),
                "{fam}: user 1001 in the service's group through C: {:?}",
                tally(&r)
            );
            removed(f, &format!("{web_policies}{later_policies}"))?;
            t.router().run("nft", ["flush", "set", "inet", &table, "carried"])?;
            let r = opened.connect()?;
            let n = carried()?;
            assert_eq!(n, 16, "{fam}: the 16 sockets carried the removed group's value");
            match expect {
                Some(u) => assert!(
                    all_through(&r, u),
                    "{fam}: the removed group's sockets to the user policy: {:?}",
                    tally(&r)
                ),
                None => assert!(
                    spread(&r),
                    "{fam}: the removed group's sockets to the default stage: {:?}",
                    tally(&r)
                ),
            }
            // New sockets in the former group carry no value.
            let before = other()?;
            let r = conns(&in_svc, &servers(fam, 160, 16, plan::TCP_PORT), false, &unbound)?;
            assert!(
                spread(&r),
                "{fam}: new sockets in the former group balanced: {:?}",
                tally(&r)
            );
            assert_eq!(
                other()?,
                before,
                "{fam}: new sockets in the former group carry no value"
            );
        }
        t.router().run("nft", ["delete", "table", "inet", &table])?;
    }
    Ok(())
}

/// The `attachment` the status shows for the registered service `unit`.
fn service_attachment(s: &serde_json::Value, unit: &str) -> Option<String> {
    s["groups"]["services"]["entries"]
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

/// `r`, with `unit`'s journal and the daemon's log when it failed: a
/// handshake's failure stays traced after the fixture removes the run's
/// directory.
fn traced<T>(f: &Polywan, unit: &str, r: Result<T>) -> Result<T> {
    r.with_context(|| {
        format!(
            "{unit}'s journal:\n{}\nthe daemon's log:\n{}",
            journal(unit),
            log_tail(f)
        )
    })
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

/// `unit`'s journal once it holds one of `needles`, or after 5 s: the
/// manager's lines of a refused start can reach the journal after the
/// start's failure is reported (AS-56 and AS-89 read it empty or without
/// the line once, in the full suite of 2026-11-23, and with it a moment
/// later).
fn journal_with(unit: &str, needles: &[&str]) -> String {
    let until = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let text = journal(unit);
        if needles.iter().any(|n| text.contains(n)) || std::time::Instant::now() >= until {
            return text;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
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
    if skip_without_group_links() {
        return Ok(());
    }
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
    let cg = traced(
        f,
        &svc,
        t.start_service_with("svc", None, &[handshake(f, &svc, false)?]),
    )?;
    wait_service(&t, f, &svc, "attached")?;
    assert_through(&t, &cg, Uplink::B, "after the handshake")?;
    let first = assert_one_program(&cg, "after the handshake")?;
    // Every start: the restart's new control group attached by its
    // handshake.
    traced(f, &svc, t.systemctl("restart", &svc))?;
    wait_service(&t, f, &svc, "attached")?;
    assert_through(&t, &cg, Uplink::B, "after the restart")?;
    let second = assert_one_program(&cg, "after the restart")?;
    assert_eq!(first, second, "one program per value is loaded once");
    assert_eq!(group_pins(&t).len(), 1, "{:?}", pins(&t));

    // The peer's unit decides: another service naming svc is refused.
    let refused = t.start_service_with("other", None, &[handshake(f, &svc, false)?]);
    anyhow::ensure!(refused.is_err(), "{other} started with svc's handshake");
    assert!(
        journal_with(&other, &["peer_mismatch"]).contains("peer_mismatch"),
        "{other}'s journal: {}",
        journal(&other)
    );
    // A name no policy writes.
    let refused = t.start_service_with("free", None, &[handshake(f, &free, false)?]);
    anyhow::ensure!(refused.is_err(), "{free} started without a policy");
    assert!(
        journal_with(&free, &["not_registered"]).contains("not_registered"),
        "{free}: {}",
        journal(&free)
    );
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
    traced(f, &svc, t.systemctl("restart", &svc))?;
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "attach waited {:?} for a daemon that is not loaded",
        started.elapsed()
    );
    assert!(
        journal_with(&svc, &["starts without its group"]).contains("starts without its group"),
        "{svc}: {}",
        journal(&svc)
    );
    let refused = t.start_service_with("fc", None, &[handshake(f, &fc, true)?]);
    anyhow::ensure!(refused.is_err(), "{fc} started with --fail-closed and no daemon");
    assert!(
        journal_with(&fc, &["does not start"]).contains("does not start"),
        "{fc}: {}",
        journal(&fc)
    );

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
    s["groups"]["services"]["entries"]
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
    if skip_without_group_links() {
        return Ok(());
    }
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
    traced(
        f,
        &good,
        t.start_service_with("good", None, &[handshake(f, &good, true)?]),
    )?;
    t.start_service("plain", None)?;
    let ignored = handshake(f, &minus, false)?.replacen('+', "-+", 1);
    traced(f, &minus, t.start_service_with("minus", None, &[ignored]))?;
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
    ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::HandshakeMismatch);
    assert_eq!(s["status"]["state"], "degraded", "{}", s["findings"]["entries"]);
    // Online check-config reports them too, against the candidate.
    let out = f.cli_config(&["check-config", "--json"])?;
    let check: serde_json::Value =
        serde_json::from_slice(&out.stdout).with_context(|| String::from_utf8_lossy(&out.stderr).into_owned())?;
    let warned: Vec<&str> = check["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|x| x["code"] == ::polywan::doc::Code::HandshakeMismatch.as_str())
        .filter_map(|x| x["object"]["name"].as_str())
        // A service's name carries its manager (FR-API-7).
        .filter_map(|n| n.strip_prefix("system/"))
        .collect();
    assert!(
        warned.contains(&plain.as_str()) && warned.contains(&minus.as_str()),
        "{check}"
    );
    assert!(!warned.contains(&good.as_str()), "{check}");
    ::polywan::doc::testing::expect_code(&check, ::polywan::doc::Code::HandshakeMismatch);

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
        .filter(|x| x["code"] == ::polywan::doc::Code::HandshakeMismatch.as_str())
        .filter_map(|x| x["object"]["name"].as_str())
        // A service's name carries its manager (FR-API-7).
        .filter_map(|n| n.strip_prefix("system/"))
        .collect();
    // Only the service the reload changed: plain's mismatch, which it did
    // not cause, stays in the status.
    assert_eq!(named, vec![minus.as_str()], "{answer}");
    ::polywan::doc::testing::expect_code(&answer, ::polywan::doc::Code::HandshakeMismatch);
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
    if skip_without_group_links() {
        return Ok(());
    }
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
        check["findings"].as_array().into_iter().flatten().any(|x| x["code"]
            == ::polywan::doc::Code::ServiceOrderingCycle.as_str()
            && x["detail"].as_str().unwrap_or_default().contains("systemd-resolve")
            || x["code"] == ::polywan::doc::Code::ServiceOrderingCycle.as_str()
                && x["summary"].as_str().unwrap_or_default().contains("systemd-resolve")),
        "{check}"
    );
    ::polywan::doc::testing::expect_code(&check, ::polywan::doc::Code::ServiceOrderingCycle);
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
    traced(f, &svc, t.start_service_with("svc", None, &[pre]))?;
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

// AS-90's namespace cases (package 15): the launcher and `attach NAME
// --pid`, with real scopes of the host's managers. A root launcher asks the
// system manager over the system bus; a user's launcher needs the user's
// message bus, which server installs lack (they show the remedy) and
// Ubuntu 26.04 has. The test user `p15u` must exist (`useradd -m p15u`).

/// A local policy sending the launcher group `group` through `uplink`.
fn launcher_policy(name: &str, group: &str, uplink: &str, fallback: &str) -> String {
    format!(
        "[[policy]]\nname = \"{name}\"\nscope = \"local\"\nlauncher = \"{group}\"\nuplink = \"{uplink}\"\nfallback = \"{fallback}\"\n"
    )
}

/// The daemon prepared for groups with `config` and the control socket's
/// group `api_group`, started.
fn start_launchers(t: &Topology, config: &str, api_group: &str) -> Result<Polywan> {
    let mut f = t.prepare_polywan(config)?;
    f.write_config(&format!("{config}{}", f.api_table(api_group, None)))?;
    f.use_groups(t)?;
    f.set_env("POLYWAN_LOG", "debug");
    f.start(t)?;
    f.wait_installed(t)?;
    Ok(f)
}

/// The polywan binary where every user can run it.
fn public_polywan(t: &Topology) -> Result<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let path = t.exec_dir()?.join("polywan");
    if !path.exists() {
        let bin = polywan::daemon_bin()?;
        if fs::hard_link(&bin, &path).is_err() {
            fs::copy(&bin, &path)?;
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(path)
}

/// The connect agent's command line: two connections to the test servers.
fn connect_program(t: &Topology) -> Result<Vec<String>> {
    let mut v = vec![
        t.public_agent()?.display().to_string(),
        "agent".into(),
        "connect".into(),
        "--count".into(),
        "2".into(),
        "--timeout-ms".into(),
        "2000".into(),
    ];
    v.extend(
        plan::servers(Family::V4, 2)
            .into_iter()
            .map(|a| std::net::SocketAddr::new(a, plan::TCP_PORT).to_string()),
    );
    Ok(v)
}

/// The uplinks in the connect agent's output.
fn uplinks_in(out: &std::process::Output) -> Vec<Option<Uplink>> {
    serde_json::from_slice::<Vec<testbed::ConnResult>>(&out.stdout)
        .map(|v| v.iter().map(|c| c.uplink()).collect())
        .unwrap_or_default()
}

/// `polywan launch GROUP -- PROGRAM` in the router's namespace, as root or
/// as the user `user` (uid, gid), with `env` added.
fn launch_command(
    t: &Topology,
    f: &Polywan,
    user: Option<(u32, u32)>,
    env: &[(&str, &str)],
    group: &str,
    program: &[String],
) -> Result<std::process::Command> {
    let mut c = t.ns(Node::Router).command("setpriv");
    match user {
        Some((uid, gid)) => c.args([
            format!("--reuid={uid}"),
            format!("--regid={gid}"),
            "--init-groups".into(),
        ]),
        None => c.args(["--reuid=0", "--regid=0", "--keep-groups"]),
    };
    c.arg("env");
    for (k, v) in env {
        c.arg(format!("{k}={v}"));
    }
    c.arg(public_polywan(t)?)
        .args(["launch", group, "--socket"])
        .arg(f.control_socket())
        .arg("--")
        .args(program);
    Ok(c)
}

fn launch(
    t: &Topology,
    f: &Polywan,
    user: Option<(u32, u32)>,
    env: &[(&str, &str)],
    group: &str,
    program: &[String],
) -> Result<std::process::Output> {
    Ok(launch_command(t, f, user, env, group, program)?
        .stdin(std::process::Stdio::null())
        .output()?)
}

/// A child killed when the case ends, passed or not.
struct Running(std::process::Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A launched `sleep infinity` and its scope, once the launcher replaced
/// itself with it.
fn launch_sleeper(t: &Topology, f: &Polywan, user: Option<(u32, u32)>, group: &str) -> Result<(Running, String)> {
    let mut c = launch_command(t, f, user, &[], group, &["sleep".into(), "infinity".into()])?;
    let child = Running(c.stdin(std::process::Stdio::null()).spawn()?);
    let pid = child.0.id();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let cg = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
        let exe = fs::read_link(format!("/proc/{pid}/exe")).unwrap_or_default();
        if let Some(path) = cg.lines().find_map(|l| l.strip_prefix("0::"))
            && path.contains(&format!("/polywan-{group}-"))
            && exe.file_name().is_some_and(|n| n == "sleep")
        {
            return Ok((child, path.to_owned()));
        }
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "the launched program did not start in a scope of its own: {cg}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Waits until the status shows the group `key` (the groups task has
/// published) with nothing attached, and no group pin is left.
fn wait_detached(t: &Topology, f: &Polywan, key: &str, when: &str) -> Result<()> {
    let known = |s: &serde_json::Value| {
        s["groups"]["groups"]
            .as_array()
            .is_some_and(|a| a.iter().any(|g| g["key"] == key))
    };
    f.wait_status(t, &format!("{key} detached ({when})"), Duration::from_secs(10), |s| {
        known(s) && attached(s, key).is_empty() && group_pins(t).is_empty()
    })
    .map(drop)
    .with_context(|| {
        format!(
            "pins {:?}\nstatus: {}\n{}",
            pins(t),
            f.status().map(|s| s["groups"].to_string()).unwrap_or_default(),
            log_tail(f)
        )
    })
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// AS-90: a root launch's program marked from its first socket; five
/// concurrent launches each in a scope of its own; a long-lived launch's
/// attachment, one program, adopted across a stop and a crash of the
/// daemon; the scope gone, its pin removed while the daemon runs (the
/// watcher) and when it was stopped (the start).
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as90_root_launches_are_marked_adopted_and_collected() -> Result<()> {
    if skip_without_group_links() {
        return Ok(());
    }
    let t = build();
    let f = &mut start_launchers(&t, &config(&[launcher_policy("web", "web", "b", "block")]), "root")?;
    let key = "launcher:web";
    let program = connect_program(&t)?;
    let out = launch(&t, f, None, &[], "web", &program)?;
    let seen = uplinks_in(&out);
    anyhow::ensure!(
        out.status.success() && !seen.is_empty() && seen.iter().all(|u| *u == Some(Uplink::B)),
        "the launched program's connections left through {seen:?} ({}): {}",
        out.status,
        stderr(&out)
    );
    // Five at once: each attached, all marked.
    let children: Vec<std::process::Child> = (0..5)
        .map(|_| {
            launch_command(&t, f, None, &[], "web", &program).and_then(|mut c| {
                Ok(c.stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()?)
            })
        })
        .collect::<Result<_>>()?;
    for c in children {
        let out = c.wait_with_output()?;
        let seen = uplinks_in(&out);
        anyhow::ensure!(
            out.status.success() && !seen.is_empty() && seen.iter().all(|u| *u == Some(Uplink::B)),
            "a concurrent launch: {seen:?} ({}): {}",
            out.status,
            stderr(&out)
        );
    }

    let (sleeper, scope) = launch_sleeper(&t, f, None, "web")?;
    wait_attached(&t, f, key, &scope)?;
    assert_through(&t, &scope, Uplink::B, "launched")?;
    let first = assert_one_program(&scope, "launched")?;
    f.stop()?;
    assert_through(&t, &scope, Uplink::B, "the daemon stopped")?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_attached(&t, f, key, &scope)?;
    assert_eq!(
        assert_one_program(&scope, "restarted")?,
        first,
        "adopted, not attached again"
    );
    f.kill()?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_attached(&t, f, key, &scope)?;
    assert_eq!(assert_one_program(&scope, "after a crash")?, first);
    // The scope ends: its pin goes while the daemon runs.
    drop(sleeper);
    wait_detached(&t, f, key, "the scope ended")?;
    // … and at the start when it ended meanwhile.
    let (sleeper, scope) = launch_sleeper(&t, f, None, "web")?;
    wait_attached(&t, f, key, &scope)?;
    f.stop()?;
    drop(sleeper);
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_detached(&t, f, key, "the scope ended while the daemon was stopped")?;
    Ok(())
}

/// AS-90: refusals and failures come before the program runs (exit status
/// 1 with the reason): a group no policy names; a user without a message
/// bus (no user manager on the bus here), and root without the system bus,
/// both naming the remedy; a program that cannot be executed exits 127.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as90_refusals_come_before_the_program_runs() -> Result<()> {
    if skip_without_group_links() {
        return Ok(());
    }
    let t = build();
    let f = &mut start_launchers(&t, &config(&[launcher_policy("web", "web", "b", "block")]), "root")?;
    let marker = t.exec_dir()?.join("ran");
    let program = vec!["/usr/bin/touch".to_owned(), marker.display().to_string()];
    let not_run = |out: &std::process::Output, want: &str, when: &str| -> Result<()> {
        anyhow::ensure!(
            out.status.code() == Some(1) && stderr(out).contains(want) && !marker.exists(),
            "{when}: {} {:?} (the program ran: {})",
            out.status,
            stderr(out),
            marker.exists()
        );
        Ok(())
    };
    not_run(
        &launch(&t, f, None, &[], "mail", &program)?,
        "unknown_launcher",
        "unknown group",
    )?;
    not_run(
        &launch(&t, f, Some((65534, 65534)), &[], "web", &program)?,
        "dbus-user-session",
        "a user without a message bus",
    )?;
    not_run(
        &launch(
            &t,
            f,
            None,
            &[("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent/bus")],
            "web",
            &program,
        )?,
        "D-Bus",
        "root without the system bus",
    )?;
    let out = launch(&t, f, None, &[], "web", &["/nonexistent/program".into()])?;
    anyhow::ensure!(out.status.code() == Some(127), "{}: {}", out.status, stderr(&out));
    Ok(())
}

/// The test user's uid and gid.
fn test_user() -> Result<(u32, u32)> {
    let id = |flag: &str| -> Result<u32> {
        let out = std::process::Command::new("id").args([flag, "p15u"]).output()?;
        anyhow::ensure!(out.status.success(), "AS-90 needs the test user p15u (useradd -m p15u)");
        Ok(String::from_utf8_lossy(&out.stdout).trim().parse()?)
    };
    Ok((id("-u")?, id("-g")?))
}

/// The cases sharing the test user's manager run one at a time: a case's
/// stop of the manager would end the other's scopes. In this process by
/// the mutex, across processes (the suite runs the fwmark masks in
/// parallel) by a file lock on the host.
static USER_MANAGER: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The test user's manager, started for the case and stopped after it,
/// held by one case at a time, of every process on the host.
struct UserManager(
    u32,
    #[allow(dead_code)] std::sync::MutexGuard<'static, ()>,
    #[allow(dead_code)] fs::File,
);

impl UserManager {
    fn start(uid: u32) -> Result<UserManager> {
        let guard = USER_MANAGER.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(format!("/run/polywan-testbed-user-{uid}.lock"))?;
        lock.lock()?;
        // The cases of the three masks start and stop the manager in turn,
        // faster than systemd's start limit allows (`start-limit-hit` of
        // user-runtime-dir@, seen on Debian 12 under the gate): its
        // counters reset first.
        let units = [format!("user-runtime-dir@{uid}.service"), format!("user@{uid}.service")];
        let _ = testbed::netns::host("systemctl", ["reset-failed", &units[0], &units[1]]);
        testbed::netns::host("systemctl", ["start", &units[1]])?;
        Ok(UserManager(uid, guard, lock))
    }
}

impl Drop for UserManager {
    fn drop(&mut self) {
        let _ = testbed::netns::host("systemctl", ["stop", &format!("user@{}.service", self.0)]);
    }
}

/// `polywan attach GROUP --pid PID` as `user` (root when `None`), with
/// supplementary `groups` for a user.
fn attach_pid(
    t: &Topology,
    f: &Polywan,
    user: Option<(u32, u32)>,
    group: &str,
    pid: &str,
) -> Result<std::process::Output> {
    let mut c = t.ns(Node::Router).command("setpriv");
    match user {
        Some((uid, gid)) => c.args([
            format!("--reuid={uid}"),
            format!("--regid={gid}"),
            "--init-groups".into(),
        ]),
        None => c.args(["--reuid=0", "--regid=0", "--keep-groups"]),
    };
    // `self` targets the client's own process.
    let script = format!(
        "exec \"$0\" attach {group} --pid {} --socket \"$1\"",
        if pid == "self" { "$$" } else { pid }
    );
    c.args(["sh", "-c", &script])
        .arg(public_polywan(t)?)
        .arg(f.control_socket());
    Ok(in_system_scope(t, &c)?.stdin(std::process::Stdio::null()).output()?)
}

/// `c` in a transient scope of the system manager, as a login session's
/// processes are: a client targeting its own process meets the same
/// refusal wherever the suite runs (a session, or a system service such
/// as a CI runner's, which would be refused as a service's instead).
/// The command is a file root's shell runs: systemd 259 expands `$$` to
/// `$` in the command line `systemd-run --scope` is given (Ubuntu 26.04),
/// and 252 has no `--expand-environment=no`.
fn in_system_scope(t: &Topology, c: &std::process::Command) -> Result<std::process::Command> {
    static CALLS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let quote = |w: &std::ffi::OsStr| format!("'{}'", w.to_string_lossy().replace('\'', r"'\''"));
    let line: Vec<String> = std::iter::once(c.get_program())
        .chain(c.get_args())
        .map(quote)
        .collect();
    let n = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let file = t.dir().join(format!("in-system-scope-{n}.sh"));
    fs::write(&file, format!("exec {}\n", line.join(" ")))?;
    let mut s = std::process::Command::new("systemd-run");
    s.args(["--scope", "--quiet", "--collect", "--", "sh"]).arg(file);
    Ok(s)
}

/// AS-90: `attach NAME --pid` on the caller's process in a scope of its
/// own manager (attached in place, marked); the same scope refused for
/// another group (it holds an attachment); another user's process refused,
/// a process that does not exist, a system service's (naming `unit =`),
/// the caller's process outside its user manager, and a caller without
/// one.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as90_attach_pid_within_the_callers_own_manager() -> Result<()> {
    if skip_without_group_links() {
        return Ok(());
    }
    let t = build();
    let user = test_user()?;
    let (uid, gid) = user;
    let _manager = UserManager::start(uid)?;
    let f = &mut start_launchers(
        &t,
        &config(&[
            launcher_policy("web", "web", "b", "block"),
            launcher_policy("mail", "mail", "c", "block"),
        ]),
        "p15u",
    )?;
    let refused = |out: &std::process::Output, code: &str, when: &str| -> Result<()> {
        anyhow::ensure!(
            out.status.code() == Some(1) && stderr(out).contains(code),
            "{when}: {} {}",
            out.status,
            stderr(out)
        );
        Ok(())
    };
    // A scope of the user's manager (its private socket: no user bus is
    // needed to create it).
    let unit = format!("pwt-{}-sleep.scope", std::process::id());
    let mut c = std::process::Command::new("setpriv");
    c.args([
        format!("--reuid={uid}"),
        format!("--regid={gid}"),
        "--init-groups".into(),
    ])
    .arg("env")
    .arg(format!("XDG_RUNTIME_DIR=/run/user/{uid}"))
    .args(["systemd-run", "--user", "--scope", "--collect", "--quiet"])
    .arg(format!("--unit={unit}"))
    .args(["sleep", "infinity"])
    .stdin(std::process::Stdio::null());
    let sleeper = Running(c.spawn()?);
    let scope = format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}");
    let pid = sleeper.0.id();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .unwrap_or_default()
        .contains(&scope)
    {
        anyhow::ensure!(std::time::Instant::now() < deadline, "{unit} did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    let out = attach_pid(&t, f, Some(user), "web", &pid.to_string())?;
    anyhow::ensure!(out.status.success(), "attach --pid: {} {}", out.status, stderr(&out));
    wait_attached(&t, f, "launcher:web", &scope)?;
    assert_through(&t, &scope, Uplink::B, "attached by --pid")?;
    let s = f.status()?;
    let in_place = s["groups"]["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|g| g["attached"]["entries"].as_array().cloned().unwrap_or_default())
        .any(|a| a["cgroup"] == scope.as_str() && a["in_place"] == true);
    assert!(in_place, "attached in place: {}", s["groups"]);
    refused(
        &attach_pid(&t, f, None, "mail", &pid.to_string())?,
        "invalid_scope",
        "another group's scope",
    )?;
    refused(
        &attach_pid(&t, f, Some(user), "web", &std::process::id().to_string())?,
        "not_permitted",
        "another user's process",
    )?;
    refused(
        &attach_pid(&t, f, None, "web", "4194303")?,
        "target_changed",
        "no such process",
    )?;
    t.start_service("svc", None)?;
    let main = t.systemctl("show", &t.service_name("svc"))?;
    let main = main
        .lines()
        .find_map(|l| l.strip_prefix("MainPID="))
        .unwrap_or("0")
        .to_owned();
    let out = attach_pid(&t, f, None, "web", &main)?;
    refused(&out, "system_service", "a system service's process")?;
    assert!(stderr(&out).contains("unit = "), "{}", stderr(&out));
    refused(
        &attach_pid(&t, f, Some(user), "web", "self")?,
        "invalid_scope",
        "outside its manager",
    )?;
    let mut c = t.ns(Node::Router).command("setpriv");
    c.args(["--reuid=65534", "--regid=65534", "--groups=p15u", "sh", "-c"])
        .arg("exec \"$0\" attach web --pid $$ --socket \"$1\"")
        .arg(public_polywan(&t)?)
        .arg(f.control_socket());
    let out = in_system_scope(&t, &c)?.stdin(std::process::Stdio::null()).output()?;
    refused(&out, "no_user_manager", "a caller without a user manager")?;
    drop(sleeper);
    wait_detached(&t, f, "launcher:web", "the scope ended")?;
    Ok(())
}

/// AS-90: a user's launch over its own message bus, where the system has
/// one (Ubuntu 26.04's desktop packages): marked from the program's first
/// socket, also with the invoking user's `XDG_RUNTIME_DIR` kept (as `sudo
/// -u` and `runuser` keep it); where it has none (server installs), the
/// launch fails before the program runs with the `dbus-user-session`
/// remedy.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as90_a_users_launch_over_its_message_bus() -> Result<()> {
    if skip_without_group_links() {
        return Ok(());
    }
    let t = build();
    let user = test_user()?;
    let _manager = UserManager::start(user.0)?;
    let f = &mut start_launchers(&t, &config(&[launcher_policy("web", "web", "b", "block")]), "p15u")?;
    let program = connect_program(&t)?;
    let bus = Path::new("/run/user").join(user.0.to_string()).join("bus");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !bus.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    if !bus.exists() {
        let out = launch(&t, f, Some(user), &[], "web", &program)?;
        anyhow::ensure!(
            out.status.code() == Some(1) && stderr(&out).contains("dbus-user-session") && out.stdout.is_empty(),
            "no user bus: {} {}",
            out.status,
            stderr(&out)
        );
        return Ok(());
    }
    for env in [&[][..], &[("XDG_RUNTIME_DIR", "/run/user/0")][..]] {
        let out = launch(&t, f, Some(user), env, "web", &program)?;
        let seen = uplinks_in(&out);
        anyhow::ensure!(
            out.status.success() && !seen.is_empty() && seen.iter().all(|u| *u == Some(Uplink::B)),
            "{env:?}: {seen:?} ({}): {}",
            out.status,
            stderr(&out)
        );
    }
    let (sleeper, scope) = launch_sleeper(&t, f, Some(user), "web")?;
    anyhow::ensure!(
        scope.starts_with(&format!("/user.slice/user-{}.slice/user@{}.service/", user.0, user.0)),
        "{scope}"
    );
    wait_attached(&t, f, "launcher:web", &scope)?;
    drop(sleeper);
    wait_detached(&t, f, "launcher:web", "the user's scope ended")?;
    Ok(())
}

// AS-91's namespace cases (package 16, first part): the applications of
// the test user's manager, the tree PolyWAN watches, and the following of
// moved scopes. The user's units are started through its manager's private
// socket (`systemd-run --user`), which needs no user bus; a user's launch
// needs one, so the following case returns early where there is none. Of
// the test VMs, Ubuntu 26.04 has one out of the box; Debian 13 (cur) has
// one only because `dbus-user-session` was installed there on purpose (a
// substitute: Debian server installs lack it, as on Debian 12, min), so
// that following also runs on a Debian. The status's findings for
// following and watch limits come with package 16b: these cases read the
// attachments and the daemon's log.

/// A local policy sending the `application` group `id` through `uplink`.
fn app_policy(name: &str, id: &str, uplink: &str) -> String {
    format!(
        "[[policy]]\nname = \"{name}\"\nscope = \"local\"\napplication = \"{id}\"\nuplink = \"{uplink}\"\nfallback = \"block\"\n"
    )
}

fn manager_of(uid: u32) -> String {
    format!("/user.slice/user-{uid}.slice/user@{uid}.service")
}

/// `program` run as the test user, with its runtime directory.
fn as_user(user: (u32, u32), program: &str) -> std::process::Command {
    let mut c = std::process::Command::new("setpriv");
    c.args([
        format!("--reuid={}", user.0),
        format!("--regid={}", user.1),
        "--init-groups".into(),
    ])
    .arg("env")
    .arg(format!("XDG_RUNTIME_DIR=/run/user/{}", user.0))
    .arg(program)
    .stdin(std::process::Stdio::null());
    c
}

/// Waits until the process `pid` is in the control group `path`.
fn wait_in(pid: u32, path: &str) -> Result<()> {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let cg = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
        if cg.lines().any(|l| l.strip_prefix("0::") == Some(path)) {
            return Ok(());
        }
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "process {pid} is not in {path}: {cg}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A scope `unit` of the test user's manager running `args`, once its
/// process is in it, and its control group.
fn user_scope(user: (u32, u32), unit: &str, args: &[&str]) -> Result<(Running, String)> {
    let mut c = as_user(user, "systemd-run");
    c.args(["--user", "--scope", "--collect", "--quiet"])
        .arg(format!("--unit={unit}"))
        .args(args);
    let child = Running(c.spawn()?);
    let path = format!("{}/app.slice/{unit}", manager_of(user.0));
    wait_in(child.0.id(), &path)?;
    Ok((child, path))
}

/// A service `unit` of the test user's manager in `slice` (below
/// `app.slice`, N4), started; its control group.
fn user_service(user: (u32, u32), unit: &str, slice: &str) -> Result<String> {
    let out = as_user(user, "systemd-run")
        .args(["--user", "--collect", "--quiet"])
        .arg(format!("--unit={unit}"))
        .arg(format!("--slice={slice}"))
        .args(["sleep", "infinity"])
        .output()?;
    anyhow::ensure!(out.status.success(), "systemd-run {unit}: {}", stderr(&out));
    Ok(format!("{}/app.slice/{slice}/{unit}", manager_of(user.0)))
}

/// AS-91: applications attached by the id their unit names give, parsed
/// before unescaping (an escaped hyphen inside the id; a hyphen that is a
/// separator; a shape that is no application's), a program that sends at
/// once and exits (nothing left behind), scopes and a
/// D-Bus-activated service in its nested slice; a user logging in after
/// the daemon started (the manager found by its creation) and the manager
/// restarted (its attachments gone with its units, the new incarnation
/// watched).
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as91_applications_are_attached_by_their_id() -> Result<()> {
    if skip_without_group_links() {
        return Ok(());
    }
    let t = build();
    let user = test_user()?;
    let uid = user.0;
    let f = &mut start_launchers(
        &t,
        &config(&[
            app_policy("app", "org.test.App", "b"),
            app_policy("dash", "foo-bar", "c"),
        ]),
        "root",
    )?;
    // The user logs in after the daemon started.
    let _manager = UserManager::start(uid)?;
    let key = "application:org.test.App";
    let (s1, scope) = user_scope(user, "app-org.test.App-a1b2.scope", &["sleep", "infinity"])?;
    wait_attached(&t, f, key, &scope)?;
    assert_through(&t, &scope, Uplink::B, "an application's scope")?;
    // A program that sends at once and exits (FR-GRP-4: it may not be
    // marked, documented): its short life leaves nothing behind, neither an
    // attachment nor a failure.
    let quick_unit = "app-org.test.App-quick.scope";
    let quick = format!("{}/app.slice/{quick_unit}", manager_of(uid));
    let out = as_user(user, "systemd-run")
        .args(["--user", "--scope", "--collect", "--quiet"])
        .arg(format!("--unit={quick_unit}"))
        .args(["bash", "-c", "echo x > /dev/udp/192.0.2.1/9"])
        .output()?;
    anyhow::ensure!(out.status.success(), "the quick program: {}", stderr(&out));
    let cg = Path::new("/sys/fs/cgroup").join(quick.trim_start_matches('/'));
    f.wait_status(
        &t,
        "the quick program's scope gone, nothing left",
        Duration::from_secs(10),
        |s| {
            !cg.exists()
                && !attached(s, key).contains(&quick)
                && !has_finding(s, ::polywan::doc::Code::GroupAttachmentFailed.as_str())
        },
    )
    .with_context(|| log_tail(f))?;
    let (s2, escaped) = user_scope(user, r"app-test-foo\x2dbar-1234.scope", &["sleep", "infinity"])?;
    let (s3, separated) = user_scope(user, "app-foo-bar-77.scope", &["sleep", "infinity"])?;
    let (s4, unparsed) = user_scope(user, "app-a-b-c-d.scope", &["sleep", "infinity"])?;
    wait_attached(&t, f, "application:foo-bar", &escaped)?;
    assert_through(&t, &escaped, Uplink::C, "an id with an escaped hyphen")?;
    let s = f.status()?;
    for p in [&separated, &unparsed] {
        anyhow::ensure!(
            !attached(&s, "application:foo-bar").contains(p) && !attached(&s, key).contains(p),
            "{p} is no application of these ids: {}",
            s["groups"]
        );
    }
    let dbus = user_service(
        user,
        "dbus-:1.9-org.test.App@0.service",
        r"app-dbus\x2d:1.9\x2dorg.test.App.slice",
    )?;
    wait_attached(&t, f, key, &dbus)?;
    assert_through(&t, &dbus, Uplink::B, "a D-Bus-activated application")?;
    // AS-99: `polywan applications`, run by the user, lists what the
    // daemon attaches, with the groups from the status socket, and the
    // unparsed name apart (the host's namespace: `ip netns exec` hides the
    // control group mount).
    let out = as_user(user, &public_polywan(&t)?.display().to_string())
        .args(["applications", "--json", "--socket"])
        .arg(f.status_socket())
        .output()?;
    anyhow::ensure!(out.status.success(), "applications: {} {}", out.status, stderr(&out));
    let l: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let entry = |cg: &str| {
        l["applications"]
            .as_array()
            .and_then(|a| a.iter().find(|u| u["cgroup"] == cg).cloned())
            .unwrap_or_default()
    };
    for (cg, id, group) in [
        (&scope, "org.test.App", key),
        (&escaped, "foo-bar", "application:foo-bar"),
        (&dbus, "org.test.App", key),
    ] {
        let e = entry(cg);
        anyhow::ensure!(
            e["id"] == id && e["group"] == group && e["uid"] == uid && e["kind"] == "systemd",
            "{cg}: {e} in {l}"
        );
    }
    anyhow::ensure!(
        entry(&separated)["id"] == "bar" && entry(&separated).get("group").is_none(),
        "{l}"
    );
    anyhow::ensure!(
        l["groups_known"] == true
            && l["unparsed"]
                .as_array()
                .is_some_and(|a| a.iter().any(|u| u["cgroup"] == unparsed.as_str())),
        "{l}"
    );
    // The manager restarted (N5).
    drop((s1, s2, s3, s4));
    testbed::netns::host("systemctl", ["restart", &format!("user@{uid}.service")])?;
    f.wait_status(
        &t,
        "the former manager's attachments removed",
        Duration::from_secs(10),
        |s| attached(s, key).is_empty() && attached(s, "application:foo-bar").is_empty(),
    )
    .with_context(|| log_tail(f))?;
    let (s5, again) = user_scope(user, "app-org.test.App-c3d4.scope", &["sleep", "infinity"])?;
    wait_attached(&t, f, key, &again)?;
    drop(s5);
    Ok(())
}

/// Restores a sysctl when the case ends.
struct Sysctl(&'static str, String);

impl Sysctl {
    fn set(path: &'static str, value: &str) -> Result<Sysctl> {
        let old = fs::read_to_string(path)?.trim().to_owned();
        fs::write(path, value)?;
        Ok(Sysctl(path, old))
    }
}

impl Drop for Sysctl {
    fn drop(&mut self) {
        let _ = fs::write(self.0, &self.1);
    }
}

/// Directories made in the control group file system, removed when the
/// case ends.
struct Dirs(Vec<std::path::PathBuf>);

impl Drop for Dirs {
    fn drop(&mut self) {
        for d in self.0.iter().rev() {
            let _ = fs::remove_dir(d);
        }
    }
}

/// AS-91: a watch queue overflow (the daemon's queue lowered to 16 events,
/// a burst of 400 directories in `app.slice`) recovered by a walk: the
/// application's scope created inside the burst is attached.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as91_an_overflow_is_recovered_by_a_walk() -> Result<()> {
    if skip_without_group_links() {
        return Ok(());
    }
    let t = build();
    let user = test_user()?;
    let uid = user.0;
    let _manager = UserManager::start(uid)?;
    let queue = Sysctl::set("/proc/sys/fs/inotify/max_queued_events", "16")?;
    let f = &mut start_launchers(&t, &config(&[app_policy("app", "org.test.App", "b")]), "root")?;
    // Its watcher keeps the queue it was created with.
    drop(queue);
    // `app.slice` exists once the manager runs a unit there (not at once
    // on systemd 252).
    let (sleeper, _) = user_scope(user, "pwt-burst.scope", &["sleep", "infinity"])?;
    let apps = Path::new("/sys/fs/cgroup")
        .join(manager_of(uid).trim_start_matches('/'))
        .join("app.slice");
    let mut made = Dirs(Vec::new());
    for i in 0..400 {
        let name = if i == 200 {
            "app-org.test.App-burst.scope".to_owned()
        } else {
            format!("pwt-burst-{i}")
        };
        let d = apps.join(name);
        fs::create_dir(&d)?;
        made.0.push(d);
    }
    let scope = format!("{}/app.slice/app-org.test.App-burst.scope", manager_of(uid));
    wait_attached(&t, f, "application:org.test.App", &scope)?;
    anyhow::ensure!(
        f.log().contains("queue overflowed"),
        "no overflow: the case proves nothing\n{}",
        log_tail(f)
    );
    // Its links go with the directories, before the manager stops.
    f.stop()?;
    drop(made);
    drop(sleeper);
    Ok(())
}

/// AS-91 (package review, Codex's view 10, security H1): a manager's watch
/// quota (64) exceeded by slices made in `app.slice` is shown as
/// `scope_watch_limit`, and an application started in a slice that is not
/// watched is found by the walk every 30 s; a slice nested deeper than
/// 16 levels is not looked into (logged once).
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as91_a_managers_watch_quota_is_shown_and_walked() -> Result<()> {
    if skip_without_group_links() {
        return Ok(());
    }
    let t = build();
    let user = test_user()?;
    let uid = user.0;
    let _manager = UserManager::start(uid)?;
    let f = &mut start_launchers(&t, &config(&[app_policy("app", "org.test.App", "b")]), "root")?;
    // `app.slice` exists once the manager runs a unit there.
    let (sleeper, _) = user_scope(user, "pwt-quota.scope", &["sleep", "infinity"])?;
    let apps = Path::new("/sys/fs/cgroup")
        .join(manager_of(uid).trim_start_matches('/'))
        .join("app.slice");
    let mut made = Dirs(Vec::new());
    for i in 0..70 {
        let d = apps.join(format!("pwt-q{i:02}.slice"));
        fs::create_dir(&d)?;
        made.0.push(d);
    }
    f.wait_status(&t, "the manager's quota shown", Duration::from_secs(10), |s| {
        has_finding(s, ::polywan::doc::Code::ScopeWatchLimit.as_str())
    })
    .with_context(|| log_tail(f))?;
    ::polywan::doc::testing::expect_code(&f.status()?, ::polywan::doc::Code::ScopeWatchLimit);
    // The last slices sort last: not watched; an application started there.
    let scope_dir = apps.join("pwt-q69.slice/app-org.test.App-q.scope");
    fs::create_dir(&scope_dir)?;
    made.0.push(scope_dir);
    let scope = format!("{}/app.slice/pwt-q69.slice/app-org.test.App-q.scope", manager_of(uid));
    let took = f
        .wait_status(&t, "attached by the walk", Duration::from_secs(45), |s| {
            attached(s, "application:org.test.App").contains(&scope)
        })
        .with_context(|| log_tail(f))?;
    eprintln!("attached by the walk after {took:?}");
    // Nested 17 levels: not looked into.
    let mut deep = apps.clone();
    for i in 0..17 {
        deep = deep.join(format!("pwt-d{i}.slice"));
        fs::create_dir(&deep)?;
        made.0.push(deep.clone());
    }
    let hidden = deep.join("app-org.test.App-deep.scope");
    fs::create_dir(&hidden)?;
    made.0.push(hidden);
    f.wait_log(&t, "nested more than 16 levels", 1, Duration::from_secs(45))
        .with_context(|| log_tail(f))?;
    anyhow::ensure!(
        !attached(&f.status()?, "application:org.test.App")
            .iter()
            .any(|c| c.ends_with("app-org.test.App-deep.scope")),
        "a scope below too deep a slice was attached"
    );
    // The links go with the directories, before the manager stops.
    f.stop()?;
    drop(made);
    drop(sleeper);
    Ok(())
}

/// AS-91: an application and a launcher never share a scope: a launcher's
/// `attach --pid` on an application's scope is refused; an application
/// group added by a reload for a scope a launcher holds waits, shown as a
/// group conflict.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as91_an_application_and_a_launcher_never_share_a_scope() -> Result<()> {
    if skip_without_group_links() {
        return Ok(());
    }
    let t = build();
    let user = test_user()?;
    let _manager = UserManager::start(user.0)?;
    let policies = |more: &[String]| {
        let mut p = vec![
            app_policy("app", "org.test.App", "b"),
            launcher_policy("web", "web", "c", "block"),
        ];
        p.extend_from_slice(more);
        config(&p)
    };
    let f = &mut start_launchers(&t, &policies(&[]), "p15u")?;
    let (s1, scope) = user_scope(user, "app-org.test.App-e5f6.scope", &["sleep", "infinity"])?;
    wait_attached(&t, f, "application:org.test.App", &scope)?;
    let out = attach_pid(&t, f, Some(user), "web", &s1.0.id().to_string())?;
    anyhow::ensure!(
        out.status.code() == Some(1) && stderr(&out).contains("invalid_scope"),
        "attach --pid on an application's scope: {} {}",
        out.status,
        stderr(&out)
    );
    let (s2, other) = user_scope(user, "app-other.App-a7.scope", &["sleep", "infinity"])?;
    let out = attach_pid(&t, f, Some(user), "web", &s2.0.id().to_string())?;
    anyhow::ensure!(out.status.success(), "attach --pid: {} {}", out.status, stderr(&out));
    wait_attached(&t, f, "launcher:web", &other)?;
    let config = policies(&[app_policy("other", "other.App", "b")]);
    f.reload_with(&format!("{config}{}", f.api_table("p15u", None)))?;
    f.wait_status(&t, "the application's conflict shown", Duration::from_secs(10), |s| {
        has_finding(s, ::polywan::doc::Code::GroupConflict.as_str())
            && !attached(s, "application:other.App").contains(&other)
    })
    .with_context(|| log_tail(f))?;
    ::polywan::doc::testing::expect_code(&f.status()?, ::polywan::doc::Code::GroupConflict);
    anyhow::ensure!(
        attached(&f.status()?, "launcher:web").contains(&other),
        "the launcher's stays"
    );
    drop((s1, s2));
    Ok(())
}

/// AS-105 (the namespace cases): a slice's policy takes precedence over an
/// `application` and a launcher policy inside it, once the slice is
/// attached. The slice is the test user's own (`user-UID.slice`): on the
/// test host `user.slice` itself holds root's session, where the suite and
/// the daemon under test run, so the desktop case (vm) carries that one.
/// A scope under the application's id kept alive by the user, across a
/// start without pins, a reload that removes the slice's policy and one
/// that adds it again, a start that finds the application's pin while the
/// slice cannot be attached (the daemon run inside it: it holds PolyWAN),
/// a start that finds the pins with the slice attachable, and a restart in
/// the settled state; a launch and `attach --pid` before and after. Where
/// the slice can be attached it is, in every order, never in conflict; the
/// scopes' new sockets then carry its value; launches are refused with
/// `covered_by_unit` before the program runs; `group_covered_by_unit` is
/// shown, never `group_conflict` or a failed attachment; after the removal
/// the application is attached in place and the launcher's attachment is
/// not made again. While the slice cannot be attached, the application's
/// pin is adopted and kept, nothing is covered, and `attach --pid` is
/// accepted.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as105_a_slice_takes_precedence_over_applications_and_launches() -> Result<()> {
    use ::polywan::doc::Code;
    if skip_without_group_links() {
        return Ok(());
    }
    let t = build();
    let user = test_user()?;
    let uid = user.0;
    let _manager = UserManager::start(uid)?;
    let slice = format!("user-{uid}.slice");
    let slice_cg = format!("/user.slice/{slice}");
    let slice_key = format!("unit:{slice}");
    let (app_key, web_key) = ("application:org.test.Cov", "launcher:web");
    let policies = |with_slice: bool| {
        let mut p = vec![
            app_policy("app", "org.test.Cov", "b"),
            launcher_policy("web", "web", "b", "block"),
        ];
        if with_slice {
            p.push(unit_policy("all", &slice, "c"));
        }
        config(&p)
    };
    // What any user can do: a scope under the application's id, alive
    // before PolyWAN starts; and another scope, for the launcher.
    let (s1, scope) = user_scope(user, "app-org.test.Cov-1.scope", &["sleep", "infinity"])?;
    let (s2, other) = user_scope(
        user,
        &format!("pwt-{}-cov.scope", std::process::id()),
        &["sleep", "infinity"],
    )?;
    let covered = |s: &serde_json::Value, key: &str| -> Vec<(String, String)> {
        s["groups"]["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|g| g["key"] == key)
            .flat_map(|g| g["covered"]["entries"].as_array().cloned().unwrap_or_default())
            .filter_map(|c| Some((c["cgroup"].as_str()?.to_owned(), c["by"].as_str()?.to_owned())))
            .collect()
    };
    // The slice attached and the application's scope covered: no conflict,
    // no failed attachment, one program on the slice and none on the scope,
    // whose new sockets carry the slice's value.
    let slice_wins = |f: &Polywan, when: &str| -> Result<()> {
        wait_attached(&t, f, &slice_key, &slice_cg)?;
        f.wait_status(
            &t,
            &format!("{when}: the application covered"),
            Duration::from_secs(10),
            |s| {
                covered(s, app_key).contains(&(scope.clone(), slice_key.clone()))
                    && attached(s, app_key).is_empty()
                    && has_finding(s, Code::GroupCoveredByUnit.as_str())
            },
        )
        .with_context(|| {
            format!(
                "status: {}\n{}",
                f.status().map(|s| s["groups"].to_string()).unwrap_or_default(),
                log_tail(f)
            )
        })?;
        let s = f.status()?;
        ::polywan::doc::testing::expect_code(&s, Code::GroupCoveredByUnit);
        let finding = s["findings"]["entries"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|x| x["code"] == Code::GroupCoveredByUnit.as_str() && x["object"]["name"] == app_key)
            .cloned()
            .unwrap_or_default();
        anyhow::ensure!(
            finding["severity"] == "info" && finding["object"]["kind"] == "group",
            "{when}: {finding} in {}",
            s["findings"]["entries"]
        );
        for code in [Code::GroupConflict, Code::GroupAttachmentFailed] {
            anyhow::ensure!(
                !has_finding(&s, code.as_str()),
                "{when}: {} shown: {}",
                code.as_str(),
                s["findings"]["entries"]
            );
        }
        let failed: Vec<String> = f
            .events()?
            .into_iter()
            .filter(|(_, kind, _)| kind == ::polywan::doc::EventType::GroupAttachmentFailed.as_str())
            .map(|(_, _, line)| line)
            .collect();
        anyhow::ensure!(failed.is_empty(), "{when}: {failed:?}");
        assert_one_program(&slice_cg, when)?;
        anyhow::ensure!(
            sock_create_programs(&scope)?.is_empty(),
            "{when}: a program on the covered scope"
        );
        assert_through(&t, &scope, Uplink::C, when)
    };
    // A launch and an attachment inside the slice: refused before the
    // program runs, with the remedy.
    let bus = Path::new("/run/user").join(uid.to_string()).join("bus");
    let marker = t.exec_dir()?.join("as105-ran");
    let refused = |f: &Polywan, when: &str| -> Result<()> {
        let out = attach_pid(&t, f, Some(user), "web", &s2.0.id().to_string())?;
        anyhow::ensure!(
            out.status.code() == Some(1) && stderr(&out).contains("covered_by_unit") && stderr(&out).contains(&slice),
            "{when}: attach --pid: {} {}",
            out.status,
            stderr(&out)
        );
        if bus.exists() {
            let program = ["/usr/bin/touch".to_owned(), marker.display().to_string()];
            let out = launch(&t, f, Some(user), &[], "web", &program)?;
            anyhow::ensure!(
                out.status.code() == Some(1)
                    && stderr(&out).contains("covered_by_unit")
                    && stderr(&out).contains("without polywan launch")
                    && !marker.exists(),
                "{when}: launch: {} {} (the program ran: {})",
                out.status,
                stderr(&out),
                marker.exists()
            );
        }
        Ok(())
    };
    let in_place = |s: &serde_json::Value, key: &str, cgroup: &str| {
        s["groups"]["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|g| g["key"] == key)
            .flat_map(|g| g["attached"]["entries"].as_array().cloned().unwrap_or_default())
            .any(|a| a["cgroup"] == cgroup && a["in_place"] == true)
    };
    // The slice's policy removed: the application attached, in place.
    let app_attached = |f: &Polywan, when: &str| -> Result<()> {
        f.wait_status(
            &t,
            &format!("{when}: the application attached in place"),
            Duration::from_secs(10),
            |s| in_place(s, app_key, &scope) && covered(s, app_key).is_empty() && attached(s, &slice_key).is_empty(),
        )
        .with_context(|| {
            format!(
                "status: {}\n{}",
                f.status().map(|s| s["groups"].to_string()).unwrap_or_default(),
                log_tail(f)
            )
        })?;
        anyhow::ensure!(
            !has_finding(&f.status()?, Code::GroupCoveredByUnit.as_str()),
            "{when}: the finding stays"
        );
        anyhow::ensure!(
            sock_create_programs(&slice_cg)?.is_empty(),
            "{when}: the slice's program stays"
        );
        assert_through(&t, &scope, Uplink::B, when)
    };
    let api = |f: &Polywan, with_slice: bool| format!("{}{}", policies(with_slice), f.api_table("p15u", None));

    // A start without pins, the scope alive (review A1's sequence).
    let f = &mut start_launchers(&t, &policies(true), "p15u")?;
    slice_wins(f, "a start without pins")?;
    refused(f, "a start without pins")?;

    // check-config, offline: `user.slice` beside these policies is
    // accepted, with a warning for each of them (the names establish it).
    let everyone = t.dir().join("as105-user-slice.toml");
    fs::write(
        &everyone,
        config(&[
            app_policy("app", "org.test.Cov", "b"),
            launcher_policy("web", "web", "b", "block"),
            unit_policy("everyone", "user.slice", "c"),
        ]),
    )?;
    let out = succeeded(f.cli(&[
        "check-config",
        "--offline",
        "--json",
        "--config",
        &everyone.display().to_string(),
    ])?)?;
    let answer: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    ::polywan::doc::testing::expect_code(&answer, Code::GroupCoveredByUnit);
    for key in [app_key, web_key] {
        anyhow::ensure!(
            answer["findings"].as_array().into_iter().flatten().any(|x| {
                x["code"] == Code::GroupCoveredByUnit.as_str()
                    && x["severity"] == "warning"
                    && x["object"]["name"] == key
            }),
            "no warning for {key}: {answer:#}"
        );
    }

    // The slice's policy removed: the application in place, and a
    // launcher's attachment made.
    f.reload_with(&api(f, false))?;
    app_attached(f, "the slice's policy removed")?;
    let out = attach_pid(&t, f, Some(user), "web", &s2.0.id().to_string())?;
    anyhow::ensure!(out.status.success(), "attach --pid: {} {}", out.status, stderr(&out));
    wait_attached(&t, f, web_key, &other)?;
    assert_through(&t, &other, Uplink::B, "attached by --pid before the slice's policy")?;

    // A reload that adds the slice's policy: the slice attached first, the
    // attachments inside it removed, in the reload's first pass.
    f.reload_with(&api(f, true))?;
    slice_wins(f, "a reload that adds the slice's policy")?;
    let s = f.status()?;
    anyhow::ensure!(
        attached(&s, web_key).is_empty() && covered(&s, web_key).contains(&(other.clone(), slice_key.clone())),
        "the launcher's scope is covered: {}",
        s["groups"]
    );
    assert_through(&t, &other, Uplink::C, "the launcher's scope under the slice's policy")?;
    anyhow::ensure!(
        sock_create_programs(&other)?.is_empty(),
        "a program on the covered scope"
    );
    anyhow::ensure!(
        f.log()
            .contains(&format!("{slice} is attached: removed 2 attachments inside it")),
        "{}",
        log_tail(f)
    );
    refused(f, "a reload that adds the slice's policy")?;

    // Removed again: the application attached in place, the launcher's
    // attachment not made again.
    f.reload_with(&api(f, false))?;
    app_attached(f, "the slice's policy removed again")?;
    let s = f.status()?;
    anyhow::ensure!(
        attached(&s, web_key).is_empty() && covered(&s, web_key).is_empty(),
        "the launcher's attachment is not made again: {}",
        s["groups"]
    );

    // A start that finds the application's pin while the slice cannot be
    // attached: this daemon runs in a scope of the user's slice, which
    // therefore holds PolyWAN itself (its startup check cut short, as when
    // the system manager does not answer in time). Only the slice's own
    // attachment covers: the pin is adopted and kept, the application stays
    // in its group, nothing is covered, and a launcher's attachment is
    // accepted.
    f.stop()?;
    assert_eq!(group_pins(&t).len(), 1, "the application's pin: {:?}", pins(&t));
    // A second handle on the run's daemon, kept to the end: dropping it
    // would remove the run's directory.
    let h = &mut t.prepare_polywan(&api(f, true))?;
    h.use_groups(&t)?;
    h.set_env("POLYWAN_LOG", "debug");
    h.set_env("POLYWAN_TEST_GROUPS_CHECK_MS", "0");
    h.run_in_slice(&t, &slice)?;
    h.start(&t)?;
    h.wait_installed(&t)?;
    let when = "a start with the application's pin, the slice holding PolyWAN";
    wait_attached(&t, h, app_key, &scope)?;
    h.wait_status(
        &t,
        &format!("{when}: the slice left unattached"),
        Duration::from_secs(10),
        |s| has_finding(s, Code::ConfigInvalid.as_str()),
    )
    .with_context(|| log_tail(h))?;
    let s = h.status()?;
    anyhow::ensure!(
        attached(&s, &slice_key).is_empty()
            && covered(&s, app_key).is_empty()
            && !has_finding(&s, Code::GroupCoveredByUnit.as_str()),
        "{when}: {}\n{}",
        s["groups"],
        s["findings"]["entries"]
    );
    anyhow::ensure!(
        sock_create_programs(&slice_cg)?.is_empty(),
        "{when}: a program on the slice"
    );
    assert_eq!(group_pins(&t).len(), 1, "{when}: the pin is kept: {:?}", pins(&t));
    assert_one_program(&scope, when)?;
    assert_through(&t, &scope, Uplink::B, when)?;
    let out = attach_pid(&t, h, Some(user), "web", &s2.0.id().to_string())?;
    anyhow::ensure!(
        out.status.success(),
        "{when}: attach --pid: {} {}",
        out.status,
        stderr(&out)
    );
    wait_attached(&t, h, web_key, &other)?;
    assert_through(&t, &other, Uplink::B, when)?;
    h.stop()?;
    assert_eq!(group_pins(&t).len(), 2, "both pins: {:?}", pins(&t));

    // A start that finds both pins, the slice attachable: they are adopted,
    // then removed after the slice's attachment.
    f.write_config(&api(f, true))?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    slice_wins(f, "a start with the pins")?;
    f.wait_status(&t, "the launcher's scope covered", Duration::from_secs(10), |s| {
        attached(s, web_key).is_empty() && covered(s, web_key).contains(&(other.clone(), slice_key.clone()))
    })
    .with_context(|| log_tail(f))?;
    assert_eq!(group_pins(&t).len(), 1, "the slice's pin alone: {:?}", pins(&t));
    assert_through(
        &t,
        &other,
        Uplink::C,
        "the launcher's scope after the start with the pins",
    )?;

    // A restart in the settled state (the slice's pin, the scope covered):
    // the pin is no precedence until it is adopted, so the scope may be
    // attached meanwhile; once the pin is adopted the scope is covered
    // again, and nothing is reported as a failed attachment. A launch
    // scope is listed for the run that removed its attachment only.
    f.stop()?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    slice_wins(f, "a restart in the settled state")?;
    assert_eq!(group_pins(&t).len(), 1, "the slice's pin alone: {:?}", pins(&t));
    anyhow::ensure!(
        covered(&f.status()?, web_key).is_empty(),
        "launch scopes are listed for the run that removed them"
    );
    drop((s1, s2));
    Ok(())
}

/// AS-91's report window for unmatched scopes (`POLYWAN_TEST_UNMATCHED_WITHIN_MS`).
const UNMATCHED_WITHIN: Duration = Duration::from_secs(10);

/// AS-91 (following, where the user has a message bus): a launched
/// program moving itself to `app-ID-PID.scope` (Chromium's way) and a
/// descendant moving, followed and marked; a launch adopted across a
/// restart of the daemon, its program moving afterwards, followed; a
/// wrapper that exits before its child moves, and a scope no launch
/// explains, not followed and reported as unmatched in the status; a
/// scope started after the report window, while a launch scope lives,
/// not reported (owner's decision 46).
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as91_moved_scopes_are_followed() -> Result<()> {
    if skip_without_group_links() {
        return Ok(());
    }
    let t = build();
    let user = test_user()?;
    let uid = user.0;
    let _manager = UserManager::start(uid)?;
    let f = &mut start_launchers(&t, &config(&[launcher_policy("web", "web", "b", "block")]), "p15u")?;
    let bus = Path::new("/run/user").join(uid.to_string()).join("bus");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !bus.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    if !bus.exists() {
        // A server install without `dbus-user-session` (min): no user
        // launch (AS-90 checks its remedy, here and on every VM).
        eprintln!("AS-91 following: no user message bus here, not run");
        return Ok(());
    }
    let key = "launcher:web";
    let apps = format!("{}/app.slice", manager_of(uid));
    // The shell's own process moved to a scope `name` of the manager,
    // keeping its PID, as Chromium moves itself (`StartTransientUnit` with
    // its PID), then sleeping.
    let mv = |name: &str| format!("exec systemd-run --user --scope --quiet --collect --unit={name} sleep infinity");
    let runtime = format!("/run/user/{uid}");
    let env = [("XDG_RUNTIME_DIR", runtime.as_str())];
    let spawn = |program: String| -> Result<Running> {
        let mut c = launch_command(&t, f, Some(user), &env, "web", &["sh".into(), "-c".into(), program])?;
        Ok(Running(c.spawn()?))
    };
    let attached_like = |s: &serde_json::Value, part: &str| attached(s, key).into_iter().find(|c| c.contains(part));

    // The launched process moves itself.
    let chr = spawn(mv("app-chr-$$.scope"))?;
    let scope = format!("{apps}/app-chr-{}.scope", chr.0.id());
    wait_attached(&t, f, key, &scope)?;
    assert_through(&t, &scope, Uplink::B, "a launched process moved to its own scope")?;
    // A descendant moves; its parent stays in the launch scope.
    let desc = spawn(format!("sh -c '{}' & wait", mv("app-d-$$.scope")))?;
    f.wait_status(&t, "the descendant's scope followed", Duration::from_secs(10), |s| {
        attached_like(s, "/app-d-").is_some()
    })
    .with_context(|| log_tail(f))?;
    let moved = attached_like(&f.status()?, "/app-d-").expect("found above");
    assert_through(&t, &moved, Uplink::B, "a descendant moved")?;
    // A restart of the daemon before a later move.
    let trigger = t.exec_dir()?.join(format!("move-now-{}", std::process::id()));
    let _ = fs::remove_file(&trigger);
    let late = spawn(format!(
        "while [ ! -e {} ]; do sleep 0.1; done; {}",
        trigger.display(),
        mv("app-r-$$.scope")
    ))?;
    let pid = late.0.id();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let launch_scope = loop {
        let cg = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
        if let Some(p) = cg
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .filter(|p| p.contains("/polywan-web-"))
        {
            break p.to_owned();
        }
        anyhow::ensure!(std::time::Instant::now() < deadline, "the launch did not start: {cg}");
        std::thread::sleep(Duration::from_millis(50));
    };
    wait_attached(&t, f, key, &launch_scope)?;
    // From the restart on, unmatched scopes are reported within 10 s of a
    // launch instead of a minute (owner's decision 46; following's unit
    // tests cover the minute).
    f.set_env(
        "POLYWAN_TEST_UNMATCHED_WITHIN_MS",
        &UNMATCHED_WITHIN.as_millis().to_string(),
    );
    f.stop()?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_attached(&t, f, key, &launch_scope)?;
    fs::write(&trigger, "")?;
    wait_attached(&t, f, key, &format!("{apps}/app-r-{pid}.scope"))?;
    // A wrapper that exits before its child moves: nothing guessed.
    let out = launch(
        &t,
        f,
        Some(user),
        &env,
        "web",
        &[
            "sh".into(),
            "-c".into(),
            format!("sh -c 'sleep 0.5; {}' >/dev/null 2>&1 & exit 0", mv("app-w-$$.scope")),
        ],
    )?;
    anyhow::ensure!(out.status.success(), "the wrapper: {} {}", out.status, stderr(&out));
    let last_launch = std::time::Instant::now();
    // A scope no launch explains, while launches await following (a
    // shell of the user's own, outside any launch).
    let mut c = as_user(user, "sh");
    c.args(["-c", &mv("app-u-$$.scope")]);
    let unrelated = Running(c.spawn()?);
    let unmatched = |s: &serde_json::Value, part: &str| {
        s["groups"]["unmatched_scopes"]["entries"].as_array().is_some_and(|a| {
            a.iter()
                .any(|u| u["scope"].as_str().is_some_and(|x| x.contains(part)) && u["uid"] == uid)
        })
    };
    f.wait_status(
        &t,
        "the lost chains listed as unmatched",
        Duration::from_secs(10),
        |s| {
            unmatched(s, "/app-w-")
                && unmatched(s, "/app-u-")
                && has_finding(s, ::polywan::doc::Code::UnmatchedScope.as_str())
        },
    )
    .with_context(|| log_tail(f))?;
    let s = f.status()?;
    ::polywan::doc::testing::expect_code(&s, ::polywan::doc::Code::UnmatchedScope);
    anyhow::ensure!(
        s["groups"]["launches_not_followed"]["entries"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "an unproven chain is never a launch's: {}",
        s["groups"]
    );
    anyhow::ensure!(
        attached_like(&s, "/app-w-").is_none() && attached_like(&s, "/app-u-").is_none(),
        "lost chains are never followed: {}",
        s["groups"]
    );
    // Past the window, with the descendant's launch scope alive (a
    // launched browser left open): a scope of the user's own is not
    // reported (owner's decision 46).
    std::thread::sleep(
        (last_launch + UNMATCHED_WITHIN + Duration::from_secs(1)).saturating_duration_since(std::time::Instant::now()),
    );
    let mut c = as_user(user, "sh");
    c.args(["-c", &mv("app-v-$$.scope")]);
    let outside = Running(c.spawn()?);
    let scope_v = format!("{apps}/app-v-{}.scope", outside.0.id());
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !Path::new("/sys/fs/cgroup")
        .join(scope_v.trim_start_matches('/'))
        .exists()
    {
        anyhow::ensure!(std::time::Instant::now() < deadline, "{scope_v} did not appear");
        std::thread::sleep(Duration::from_millis(50));
    }
    // Its judgement's last recheck comes 2 s after it is found.
    std::thread::sleep(Duration::from_secs(3));
    let s = f.status()?;
    anyhow::ensure!(
        !unmatched(&s, "/app-v-") && unmatched(&s, "/app-u-"),
        "only scopes started in the window after a launch are unmatched: {}",
        s["groups"]
    );
    drop((chr, desc, late, unrelated, outside));
    let _ = fs::remove_file(&trigger);
    Ok(())
}

/// AS-91 (FR-GRP-5, FR-API-3): a launch whose record cannot be written is
/// still acknowledged, its program runs marked, and the launcher warns
/// that its following cannot continue after a restart; where the user has
/// a message bus, a user's launch is listed as not followable
/// (`unrecorded`) while the record cannot be written.
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as91_a_launch_whose_record_cannot_be_written_is_acknowledged() -> Result<()> {
    if skip_without_group_links() {
        return Ok(());
    }
    let t = build();
    let user = test_user()?;
    let _manager = UserManager::start(user.0)?;
    let f = &mut start_launchers(&t, &config(&[launcher_policy("web", "web", "b", "block")]), "p15u")?;
    // The record's atomic replacement fails on a directory at its path.
    let record = t.polywan_dir().join("attachments.json");
    let _ = fs::remove_file(&record);
    fs::create_dir(&record)?;
    let checked = (|| -> Result<()> {
        let out = launch(&t, f, None, &[], "web", &connect_program(&t)?)?;
        let seen = uplinks_in(&out);
        anyhow::ensure!(
            out.status.success()
                && !seen.is_empty()
                && seen.iter().all(|u| *u == Some(Uplink::B))
                && stderr(&out).contains("could not record this launch"),
            "{seen:?} ({}): {}",
            out.status,
            stderr(&out)
        );
        let bus = Path::new("/run/user").join(user.0.to_string()).join("bus");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !bus.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        if !bus.exists() {
            return Ok(());
        }
        let (sleeper, scope) = launch_sleeper(&t, f, Some(user), "web")?;
        f.wait_status(
            &t,
            "the user's launch listed as not followable",
            Duration::from_secs(10),
            |s| {
                s["groups"]["launches_not_followable"]["entries"]
                    .as_array()
                    .is_some_and(|a| {
                        a.iter().any(|n| {
                            n["launch"] == scope.as_str() && n["reason"] == "unrecorded" && n["group"] == "launcher:web"
                        })
                    })
                    && has_finding(s, ::polywan::doc::Code::LaunchNotFollowable.as_str())
            },
        )
        .with_context(|| log_tail(f))?;
        ::polywan::doc::testing::expect_code(&f.status()?, ::polywan::doc::Code::LaunchNotFollowable);
        drop(sleeper);
        Ok(())
    })();
    fs::remove_dir(&record)?;
    checked
}

/// AS-99 (`polywan interfaces`, design note 16 D10), in the router's
/// namespace, without the daemon: the uplinks and the downlink with the
/// roles the configuration gives them and `interface = "…"` (veth devices
/// have no permanent address), a bridge, a VLAN, a WireGuard device and a
/// dummy device with a locally administered address and an IP address,
/// each with its kind; the main table's default route through its uplink.
/// The permanent-address cells (a randomised Wi-Fi address, a dock) need
/// hardware: recorded on the test laptop.
#[test]
#[ignore = "needs root: run with tests/vm/run-suite.sh"]
fn as99_interfaces_list_kinds_roles_and_identities() -> Result<()> {
    let t = build();
    let f = t.prepare_polywan(&config(&[]))?;
    let r = t.ns(Node::Router);
    r.ip("link add pwbr0 type bridge")?;
    r.ip("link add link wana name wana.7 type vlan id 7")?;
    r.ip("link add pwd0 address 06:11:22:33:44:55 type dummy")?;
    r.ip("addr add 198.51.100.9/32 dev pwd0")?;
    r.ip("link set pwd0 up")?;
    let wireguard = r.ip("link add pwwg0 type wireguard").is_ok();
    r.ip("route replace default via 198.18.0.1 dev wana metric 7").ok();
    let config = f.config.display().to_string();
    let out = f.cli(&["interfaces", "--json", "--config", &config])?;
    anyhow::ensure!(out.status.success(), "interfaces: {} {}", out.status, stderr(&out));
    let l: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let by = |n: &str| {
        l["interfaces"]
            .as_array()
            .and_then(|a| a.iter().find(|i| i["name"] == n).cloned())
            .unwrap_or_default()
    };
    anyhow::ensure!(l["config"]["state"] == "read", "{l}");
    let wana = by("wana");
    anyhow::ensure!(
        wana["role"] == "uplink a" && wana["line"] == "interface = \"wana\"" && wana["kind"] == "other",
        "wana: {wana}"
    );
    anyhow::ensure!(by("lan")["role"] == "downlink", "lan: {}", by("lan"));
    anyhow::ensure!(by("pwbr0")["kind"] == "bridge", "{}", by("pwbr0"));
    anyhow::ensure!(by("wana.7")["kind"] == "vlan", "{}", by("wana.7"));
    if wireguard {
        anyhow::ensure!(by("pwwg0")["kind"] == "wireguard", "{}", by("pwwg0"));
    }
    let d = by("pwd0");
    anyhow::ensure!(
        d["kind"] == "other"
            && d["kernel_kind"] == "dummy"
            && d["address"] == "06:11:22:33:44:55"
            && d["address_note"] == "no_permanent_address"
            && d["addresses"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x == "198.51.100.9/32")),
        "pwd0: {d}"
    );
    // The default routes of main through an uplink, if the topology has one.
    let routes = r.ip("-4 route show table main default")?;
    if routes.contains("dev wana") {
        anyhow::ensure!(
            wana["default_routes"].as_array().is_some_and(|a| !a.is_empty()),
            "wana's default route: {wana} ({routes})"
        );
    }
    // The text names the kinds and the lines.
    let text = f.cli(&["interfaces", "--config", &config])?;
    let text = String::from_utf8_lossy(&text.stdout);
    anyhow::ensure!(
        text.contains("pwbr0  bridge") && text.contains("to identify it: interface = \"wana\""),
        "{text}"
    );
    Ok(())
}

/// FR-GRP-1, FR-CFG-8: online `check-config` with no daemon running tests
/// groups itself, with its own privileges rather than polywan.service's
/// sandbox, and says so with a warning (`groups_check_incomplete`).
#[test]
#[ignore = "needs root and systemd: run with tests/vm/run-suite.sh"]
fn as88_online_check_config_without_a_running_daemon() -> Result<()> {
    let t = build();
    t.start_service("svc", None)?;
    let svc = t.service_name("svc");
    let mut f = t.prepare_polywan(&config(&[unit_policy("svc", &svc, "b")]))?;
    f.use_groups(&t)?;
    let out = f.cli_config(&["check-config", "--json"])?;
    let check: serde_json::Value =
        serde_json::from_slice(&out.stdout).with_context(|| String::from_utf8_lossy(&out.stderr).into_owned())?;
    ::polywan::doc::testing::expect_code(&check, ::polywan::doc::Code::GroupsCheckIncomplete);
    assert_eq!(check["result"], "accepted", "a warning only: {check}");
    assert!(
        check["findings"].as_array().into_iter().flatten().any(|x| x["code"]
            == ::polywan::doc::Code::GroupsCheckIncomplete.as_str()
            && x["summary"]
                .as_str()
                .is_some_and(|s| s.contains("outside polywan.service's sandbox"))),
        "the test outside the service's sandbox: {check}"
    );
    Ok(())
}
