//! Package 17 acceptance scenarios (SPEC.md §14.3): the status document
//! and its findings (AS-92, FR-API-6 to FR-API-8), with the daemon under
//! test (`POLYWAN_DAEMON_BIN`) in the router namespace.
//!
//! A finding is checked against its code's row of FR-API-8 as the
//! registry holds it (`polywan::doc`): its runtime severity, an object of
//! its kinds, the feature of its heading, a one-line summary, a detail and
//! `since`; the status around it against FR-API-7: `degraded` exactly
//! while a degraded finding is active, each code once among the reasons,
//! the features that its findings reduce, the per-code counts. A runtime
//! finding is provoked, read from the status as soon as its lifecycle
//! event is out (the status is published before its events), and its end
//! observed in the status.
//!
//! They need root and the harness tools: `tests/vm/run-suite.sh`.

mod common;

use std::os::unix::net::UnixDatagram;
use std::time::Duration;

use ::polywan::doc::testing::{expect_code, expect_code_in_log, has_code};
use ::polywan::doc::{Code, Severity};
use anyhow::{Context, Result};
use serde_json::Value;
use testbed::Topology;
use testbed::plan::{Family, Uplink};
use testbed::polywan::{self, HealthSpec, Polywan, UplinkSpec, succeeded};
use testbed::sendmail::Stub;

use common::*;

/// FR-API-6's sections, every one present whatever the configuration.
const SECTIONS: [&str; 18] = [
    "daemon",
    "status",
    "features",
    "findings",
    "paths",
    "uplinks",
    "downlinks",
    "active_sets",
    "selections",
    "overlays",
    "vpn_default",
    "kill_switch",
    "offload",
    "udp_recovery",
    "portal_login",
    "groups",
    "bindings",
    "notifications",
];

/// FR-API-6's features.
const FEATURES: [&str; 6] = [
    "offload",
    "udp_recovery",
    "kill_switch",
    "overlays",
    "groups",
    "notifications",
];

/// A registry value as the documents write it.
fn word<T: serde::Serialize>(v: T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

/// An RFC 3339 time in UTC as the daemon writes them.
fn is_time(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        let b = s.as_bytes();
        b.len() >= 20 && b[4] == b'-' && b[7] == b'-' && b[10] == b'T' && s.ends_with('Z')
    })
}

thread_local! {
    /// The codes whose findings had no detail beyond their summary,
    /// seen by this test's thread: collected, so that one run lists them
    /// all, and failed at the end by [`two_level_texts`].
    static SINGLE_TEXT: std::cell::RefCell<std::collections::BTreeSet<String>> = Default::default();
}

/// FR-API-7's two levels: every finding this test saw had a detail that
/// adds to its summary.
fn two_level_texts() -> Result<()> {
    let codes = SINGLE_TEXT.with(|s| s.borrow().clone());
    anyhow::ensure!(codes.is_empty(), "findings whose detail is their summary: {codes:?}");
    Ok(())
}

/// FR-API-7's fields of a finding of `code`, against its row of FR-API-8.
fn check_finding(x: &Value, code: Code) -> Result<()> {
    let meta = code.meta();
    anyhow::ensure!(x["code"] == code.as_str(), "not {}: {x:#}", code.as_str());
    let severity = *meta
        .runtime
        .iter()
        .find(|s| word(**s) == x["severity"])
        .with_context(|| format!("severity not among {:?}: {x:#}", meta.runtime))?;
    let kind = &x["object"]["kind"];
    anyhow::ensure!(
        meta.objects.is_empty() || meta.objects.iter().any(|k| word(*k) == *kind),
        "object kind not among {:?}: {x:#}",
        meta.objects
    );
    anyhow::ensure!(
        x["object"]["name"].as_str().is_some_and(|n| !n.is_empty()),
        "object without a name: {x:#}"
    );
    anyhow::ensure!(
        x["feature"] == word(code.feature(severity)),
        "feature, expected {:?}: {x:#}",
        code.feature(severity)
    );
    let summary = x["summary"].as_str().unwrap_or_default();
    anyhow::ensure!(
        !summary.is_empty() && !summary.contains('\n'),
        "summary, one line: {x:#}"
    );
    let detail = x["detail"].as_str().unwrap_or_default();
    anyhow::ensure!(!detail.is_empty(), "detail: {x:#}");
    // The constructors' check (FR-API-7), on what the daemon published.
    if ::polywan::doc::finding::two_level(summary, detail).is_err() {
        SINGLE_TEXT.with(|s| s.borrow_mut().insert(code.as_str().to_owned()));
    }
    anyhow::ensure!(is_time(&x["since"]), "since: {x:#}");
    Ok(())
}

/// The active findings of a status document.
fn entries(s: &Value) -> Vec<Value> {
    s["findings"]["entries"].as_array().cloned().unwrap_or_default()
}

/// The active finding of `code` whose object's name contains `object`.
fn finding_of(s: &Value, code: Code, object: &str) -> Option<Value> {
    entries(s)
        .into_iter()
        .find(|x| x["code"] == code.as_str() && x["object"]["name"].as_str().is_some_and(|n| n.contains(object)))
}

/// The active findings of `code`.
fn count_of(s: &Value, code: Code) -> usize {
    entries(s).iter().filter(|x| x["code"] == code.as_str()).count()
}

/// FR-API-7 on a whole status document: every finding has its fields and
/// codes of the registry; `degraded` exactly while a degraded finding is
/// active, its reasons those codes, each once; a feature is `reduced`
/// exactly while a degraded or warning finding names it (unless it is
/// `off`), with those codes, and listed among the reduced features; the
/// per-code counts are the findings' (with nothing omitted).
fn check_status(s: &Value) -> Result<()> {
    validate("StatusDocument", s)?;
    for k in SECTIONS {
        anyhow::ensure!(s.get(k).is_some(), "section {k} missing");
    }
    let all = entries(s);
    for x in &all {
        let code = Code::ALL
            .iter()
            .copied()
            .find(|c| x["code"] == c.as_str())
            .with_context(|| format!("unknown code: {x:#}"))?;
        check_finding(x, code)?;
    }
    let degraded: std::collections::BTreeSet<&str> = all
        .iter()
        .filter(|x| x["severity"] == word(Severity::Degraded))
        .filter_map(|x| x["code"].as_str())
        .collect();
    let state = &s["status"]["state"];
    anyhow::ensure!(
        (*state == "degraded") == !degraded.is_empty(),
        "state {state} with degraded findings {degraded:?}"
    );
    let reasons: Vec<&str> = s["status"]["reasons"]
        .as_array()
        .context("reasons")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut sorted = reasons.clone();
    sorted.sort_unstable();
    sorted.dedup();
    anyhow::ensure!(sorted.len() == reasons.len(), "a reason twice: {reasons:?}");
    if s["findings"]["omitted"] == 0 {
        anyhow::ensure!(
            sorted.iter().copied().collect::<std::collections::BTreeSet<_>>() == degraded,
            "reasons {reasons:?}, degraded findings {degraded:?}"
        );
        let counts = s["features"]["counts"].as_object().context("counts")?;
        for (code, n) in counts {
            anyhow::ensure!(
                n.as_u64() == Some(all.iter().filter(|x| x["code"] == *code).count() as u64),
                "count of {code}: {n}"
            );
        }
        for x in &all {
            let code = x["code"].as_str().unwrap_or_default();
            anyhow::ensure!(counts.contains_key(code), "no count for {code}");
        }
    }
    let reduced = s["features"]["reduced"].to_string();
    for feature in FEATURES {
        let row = &s["features"][feature];
        let naming: std::collections::BTreeSet<&str> = all
            .iter()
            .filter(|x| x["feature"] == feature)
            .filter_map(|x| x["code"].as_str())
            .collect();
        if row["state"] == "off" {
            continue;
        }
        let codes: std::collections::BTreeSet<&str> = row["codes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if naming.is_empty() {
            anyhow::ensure!(row["state"] == "full", "{feature}: {row} without a finding naming it");
        } else {
            anyhow::ensure!(
                row["state"] == "reduced" && codes == naming && is_time(&row["since"]),
                "{feature}: {row}, findings naming it {naming:?}"
            );
            anyhow::ensure!(reduced.contains(feature), "{feature} not among {reduced}");
        }
    }
    Ok(())
}

/// Whether an event's `old` or `new` says the finding is active: the word,
/// or an object with its `state`.
fn active(v: &Value) -> bool {
    *v == "active" || v["state"] == "active"
}

/// Waits for the lifecycle event of `code` (its row of FR-API-8) after
/// `after` reporting the finding's appearance, about the object whose
/// name contains `object` (an operation's event names its code).
fn appearance_event(t: &Topology, f: &Polywan, after: u64, code: Code, object: &str) -> Result<Value> {
    let kind = word(code.meta().lifecycle.context("a runtime code has a lifecycle event")?);
    let mut found = None;
    t.wait_for(
        &format!("the {kind} event of {}", code.as_str()),
        Duration::from_secs(20),
        || {
            f.ensure_running()?;
            found = f.events_json(after)?.into_iter().find(|e| {
                e["type"] == kind
                    && has_code(e, code)
                    && (kind != "detection_changed"
                        || (active(&e["new"]) && e["object"]["name"].as_str().is_some_and(|n| n.contains(object))))
            });
            Ok(found.is_some())
        },
    )
    .with_context(|| f.log())?;
    found.context("the event")
}

/// The finding of `code` about `object` that `act` provokes: in the
/// status once its lifecycle event is out (FR-API-7: at the latest with
/// its event), with its fields, in a consistent status.
fn appears(t: &Topology, f: &Polywan, code: Code, object: &str, act: impl FnOnce() -> Result<()>) -> Result<Value> {
    let cursor = f.latest_event()?;
    act()?;
    appeared_after(t, f, cursor, code, object)
}

/// [`appears`] for a finding provoked before `after` (0: since the start).
fn appeared_after(t: &Topology, f: &Polywan, after: u64, code: Code, object: &str) -> Result<Value> {
    let event = appearance_event(t, f, after, code, object)?;
    let s = f.status()?;
    let x = finding_of(&s, code, object)
        .with_context(|| format!("not in the status after its event {event:#}: {:#}", s["findings"]))?;
    expect_code(&s, code);
    check_status(&s).with_context(|| format!("{:#}", s["findings"]))?;
    if x["severity"] == word(Severity::Degraded) {
        expect_code(&s["status"], code);
    }
    Ok(x)
}

/// The end of the finding of `code` about `object` once `act` removes its
/// cause, observed in the status; an ended degraded finding is among the
/// incidents with its times and count, and the per-code count of
/// appearances keeps it.
fn ends(t: &Topology, f: &Polywan, code: Code, object: &str, act: impl FnOnce() -> Result<()>) -> Result<Value> {
    let was = finding_of(&f.status()?, code, object).context("active before its end")?;
    ends_after(t, f, &was, code, object, act)
}

/// [`ends`] of the finding `was`, as [`appears`] returned it: one the daemon
/// may end at once by itself (a repair) need not be active any more.
fn ends_after(
    t: &Topology,
    f: &Polywan,
    was: &Value,
    code: Code,
    object: &str,
    act: impl FnOnce() -> Result<()>,
) -> Result<Value> {
    act()?;
    let mut last = Value::Null;
    f.wait_status(
        t,
        &format!("the end of {} about {object}", code.as_str()),
        Duration::from_secs(30),
        |s| {
            last = s.clone();
            finding_of(s, code, object).is_none()
        },
    )
    .with_context(|| format!("{:#}\n{}", last["findings"], f.log()))?;
    let s = f.status()?;
    check_status(&s).with_context(|| format!("{:#}", s["findings"]))?;
    if was["severity"] == word(Severity::Degraded) {
        let incidents = &s["findings"]["incidents"];
        let i = incidents["entries"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|i| i["code"] == code.as_str() && i["object"] == was["object"])
            .with_context(|| format!("no incident for {was:#}: {incidents:#}"))?;
        anyhow::ensure!(
            i["count"].as_u64().is_some_and(|n| n >= 1)
                && is_time(&i["first"])
                && is_time(&i["last"])
                && i["first"].as_str() <= i["last"].as_str()
                && i["first"] == was["since"],
            "incident {i:#} of {was:#}"
        );
        anyhow::ensure!(
            incidents["appearances"][code.as_str()].as_u64().is_some_and(|n| n >= 1),
            "{incidents:#}"
        );
    }
    Ok(s)
}

/// The latest `STATUS=` the daemon sent to a datagram socket standing in
/// for systemd's (IMPL-10), read as it arrives.
struct Notifications {
    socket: UnixDatagram,
    seen: Vec<String>,
}

impl Notifications {
    fn new(f: &mut Polywan) -> Result<Notifications> {
        let path = f.dir.join("notify");
        let _ = std::fs::remove_file(&path);
        let socket = UnixDatagram::bind(&path)?;
        socket.set_nonblocking(true)?;
        f.set_env("NOTIFY_SOCKET", &path.display().to_string());
        // Without systemd also when the suite runs under the unit.
        f.direct();
        Ok(Notifications {
            socket,
            seen: Vec::new(),
        })
    }

    fn latest(&mut self) -> Option<String> {
        let mut buf = vec![0u8; 8192];
        while let Ok(n) = self.socket.recv(&mut buf) {
            self.seen.push(String::from_utf8_lossy(&buf[..n]).into_owned());
        }
        self.seen
            .iter()
            .flat_map(|n| n.lines())
            .rfind(|l| l.starts_with("STATUS="))
            .map(|l| l["STATUS=".len()..].to_owned())
    }
}

/// An uplink `d` whose interface does not exist: its path never starts a
/// round.
const ABSENT_UPLINK: &str = "[[uplink]]\nname = \"d\"\ninterface = \"wand\"\n[uplink.ipv4]\n";

/// AS-92's configuration using every feature, IPv4: uplinks A and B and an
/// uplink whose device is absent, the downlink, a strategy, local policies
/// with a launcher group and a strategy, the WireGuard overlay wg0 with the
/// kill switch, offload (the default), UDP recovery, email through
/// `sendmail` and a hook.
fn every_feature(sendmail: &std::path::Path, hook: &RecordingHook) -> String {
    let extra = format!(
        "{ABSENT_UPLINK}[[overlay]]\ninterface = \"wg0\"\n\
         [[strategy]]\nname = \"a-first\"\ntiers = [[\"a\"], [\"b\"]]\nlast_resort = \"block\"\n\
         [[policy]]\nname = \"web\"\nscope = \"local\"\nlauncher = \"web\"\nuplink = \"b\"\nfallback = \"block\"\n\
         [[policy]]\nname = \"u1\"\nscope = \"local\"\nuser = 1001\nstrategy = \"a-first\"\n\
         {}{}",
        notify_email(sendmail, "", &["ops@example.com"], ""),
        hook.table(None)
    );
    polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "overlay_kill_switch = true\nudp_recovery = true",
        &extra,
    )
}

/// The daemon with `config`, prepared for groups, started and installed.
fn start_grouped(t: &Topology, config: &str) -> Result<Polywan> {
    let mut f = t.prepare_polywan(config)?;
    f.use_groups(t)?;
    f.start(t)?;
    f.wait_installed(t)?;
    Ok(f)
}

/// The path of `uplink` and `family` in a status document.
fn path_row<'a>(s: &'a Value, uplink: &str, family: &str) -> Option<&'a Value> {
    s["paths"]
        .as_array()?
        .iter()
        .find(|p| p["uplink"] == uplink && p["family"] == family)
}

/// AS-92 (FR-API-6, FR-API-2): the configuration using every feature. The
/// status validates against the published schema and has every section;
/// every feature is in effect, `full` unless a finding reduces it; the
/// path of the uplink whose device is absent has had no round: no last
/// round and every statistic `null`; no configuration contents,
/// notification addresses or hook arguments appear. The kill switch's
/// table removed: `kill_switch_compromised` (degraded, feature
/// `kill_switch`) appears and ends with its repair, listed among the
/// incidents.
#[test]
#[ignore = "needs root and network namespaces"]
fn as92_every_feature_in_the_status_document() -> Result<()> {
    let t = build();
    wg_quick(&t, Family::V4, None)?;
    let stub = Stub::new(&t, "sendmail")?;
    let hook = RecordingHook::new(&t, "hook")?;
    let f = start_grouped(&t, &every_feature(&stub.path, &hook))?;
    let mut last = Value::Null;
    f.wait_status(&t, "the overlay derived", Duration::from_secs(15), |s| {
        last = s.clone();
        s["overlays"][0]["derivation"] == "derived" && s["kill_switch"]["state"] == "on"
    })
    .with_context(|| format!("{:#}", last["overlays"]))?;
    let s = f.status()?;
    check_status(&s).with_context(|| format!("{s:#}"))?;
    for feature in FEATURES {
        let state = &s["features"][feature]["state"];
        assert!(*state == "full" || *state == "reduced", "{feature}: {state}\n{s:#}");
    }
    assert_eq!(s["daemon"]["mode"], "router");
    // Where the loader cannot create links (Raspberry Pi OS), the daemon
    // reports groups unavailable with that reason and runs the rest.
    match group_links_unavailable() {
        None => assert_eq!(s["groups"]["availability"]["state"], "available", "{:#}", s["groups"]),
        Some(_) => {
            let a = &s["groups"]["availability"];
            assert_eq!(a["state"], "unavailable", "{:#}", s["groups"]);
            let reason = a["reason"].as_str().unwrap_or_default();
            assert!(
                reason.starts_with(::polywan::groups::avail::Missing::Loader.remedy()),
                "{:#}",
                s["groups"]
            );
        }
    }
    assert_eq!(s["offload"]["state"], "active", "{:#}", s["offload"]);
    assert_eq!(s["udp_recovery"]["state"], "active", "{:#}", s["udp_recovery"]);
    assert!(s["notifications"]["email"].is_object(), "{:#}", s["notifications"]);
    // The path that has had no round.
    let d = path_row(&s, "d", "ipv4").with_context(|| format!("{:#}", s["paths"]))?;
    assert_eq!(d["ready"], false, "{d:#}");
    assert!(d["probing"]["last_round"].is_null(), "{d:#}");
    assert_eq!(d["statistics"]["samples"], 0, "{d:#}");
    for k in ["loss", "rtt_seconds", "jitter_seconds"] {
        assert!(d["statistics"][k].is_null(), "{k}: {d:#}");
    }
    // FR-API-2: no configuration contents, notification addresses or
    // hook arguments.
    let text = s.to_string();
    for secret in [
        "ops@example.com",
        "router@example.com",
        &stub.path.display().to_string(),
        "/bin/sh",
        "cat >",
    ] {
        assert!(!text.contains(secret), "{secret} in the status");
    }

    // The kill switch's table removed and repaired. The repair is at once:
    // the finding may have ended before the status is read (seen on a
    // GitHub runner), and then its incident is the evidence.
    let r = t.router();
    let code = Code::KillSwitchCompromised;
    let appearances = |s: &Value| {
        s["findings"]["incidents"]["appearances"][code.as_str()]
            .as_u64()
            .unwrap_or(0)
    };
    let before = appearances(&f.status()?);
    let cursor = f.latest_event()?;
    r.run("nft", ["delete", "table", "inet", "polywan"])?;
    // Its own event, whatever other finding about the daemon is active
    // (FR-API-7: the daemon's findings are one incident per code).
    let event = appearance_event(&t, &f, cursor, code, "polywan")?;
    expect_code(&event, Code::KillSwitchCompromised);
    assert_eq!(event["code"], code.as_str(), "{event:#}");
    // No related code (the field is left out when empty).
    assert!(event["related"].is_null(), "{event:#}");
    let mut seen = None;
    t.wait_for(
        "kill_switch_compromised, active or ended",
        Duration::from_secs(20),
        || {
            f.ensure_running()?;
            let s = f.status()?;
            seen = match finding_of(&s, code, "polywan") {
                Some(x) => Some(Ok(x)),
                None if appearances(&s) > before => Some(Err(s)),
                None => None,
            };
            Ok(seen.is_some())
        },
    )
    .with_context(|| f.log())?;
    match seen.context("the finding or its incident")? {
        Ok(x) => {
            expect_code(&x, code);
            assert_eq!(x["feature"], "kill_switch", "{x:#}");
            ends_after(&t, &f, &x, code, "polywan", || Ok(()))?;
        }
        Err(s) => {
            check_status(&s).with_context(|| format!("{:#}", s["findings"]))?;
            let incidents = &s["findings"]["incidents"];
            let i = incidents["entries"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|i| i["code"] == code.as_str() && i["object"]["kind"] == "daemon")
                .with_context(|| format!("no incident of {}: {incidents:#}", code.as_str()))?;
            anyhow::ensure!(
                i["count"].as_u64().is_some_and(|n| n >= 1) && is_time(&i["first"]) && is_time(&i["last"]),
                "incident {i:#}"
            );
        }
    }
    two_level_texts()
}

/// AS-92 (FR-API-6, FR-CFG-11): the configuration using every feature in
/// host mode (without the downlink): the daemon says `host`; offload and
/// UDP recovery are `inactive` for `host_mode` and their features `off`,
/// the others in effect. Then the configuration with every feature off
/// (offload and UDP recovery turned off, no overlay, kill switch, group or
/// notification): every section present, saying so, every feature `off`.
#[test]
#[ignore = "needs root and network namespaces"]
fn as92_host_mode_and_features_off() -> Result<()> {
    let t = build();
    wg_quick(&t, Family::V4, None)?;
    let stub = Stub::new(&t, "sendmail")?;
    let hook = RecordingHook::new(&t, "hook")?;
    let host = every_feature(&stub.path, &hook).replace("[[downlink]]\ninterface = \"lan\"\n", "");
    let mut f = start_grouped(&t, &host)?;
    let s = f.status()?;
    check_status(&s).with_context(|| format!("{s:#}"))?;
    assert_eq!(s["daemon"]["mode"], "host");
    for (section, feature) in [("offload", "offload"), ("udp_recovery", "udp_recovery")] {
        assert_eq!(s[section]["state"], "inactive", "{:#}", s[section]);
        assert_eq!(s[section]["reason"], "host_mode", "{:#}", s[section]);
        assert_eq!(s["features"][feature]["state"], "off", "{:#}", s["features"]);
    }
    for feature in ["kill_switch", "overlays", "groups", "notifications"] {
        assert_ne!(s["features"][feature]["state"], "off", "{feature}: {:#}", s["features"]);
    }
    assert_eq!(s["downlinks"], serde_json::json!([]));
    f.stop()?;
    succeeded(f.cli_config(&["cleanup"])?)?;

    let off = polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "flow_offload = \"off\"\nudp_recovery = false",
        "",
    );
    f.write_config(&off)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let s = f.status()?;
    check_status(&s).with_context(|| format!("{s:#}"))?;
    for feature in FEATURES {
        assert_eq!(s["features"][feature]["state"], "off", "{feature}: {:#}", s["features"]);
    }
    assert_eq!(s["features"]["reduced"], serde_json::json!([]));
    assert_eq!(s["daemon"]["mode"], "router");
    assert_eq!(s["offload"]["state"], "inactive", "{:#}", s["offload"]);
    assert_eq!(s["offload"]["reason"], "off", "{:#}", s["offload"]);
    assert_eq!(s["udp_recovery"]["state"], "inactive", "{:#}", s["udp_recovery"]);
    assert_eq!(s["udp_recovery"]["reason"], "off", "{:#}", s["udp_recovery"]);
    assert_eq!(s["kill_switch"]["state"], "off", "{:#}", s["kill_switch"]);
    assert_eq!(s["overlays"], serde_json::json!([]));
    assert!(s["notifications"]["email"].is_null(), "{:#}", s["notifications"]);
    two_level_texts()
}

/// A local policy `name` for the user `uid` through `uplink`.
fn user_policy(name: &str, uid: u32, uplink: &str) -> String {
    format!(
        "[[policy]]\nname = \"{name}\"\nscope = \"local\"\nuser = {uid}\nuplink = \"{uplink}\"\nfallback = \"block\"\n"
    )
}

/// AS-92 (FR-API-7, FR-API-8, IMPL-10): the runtime findings a namespace
/// can provoke, provoked and removed in turn, each in the status with its
/// fields at the latest with its event, its end observed: a foreign rule
/// before PolyWAN's range (a warning: the status stays `ok`); a foreign
/// rule inside the range and a foreign route in a PolyWAN table,
/// overlapping (both reasons, each once; the rule's end leaves the
/// route's); a failed flowtable inspection (a warning reducing offload); a
/// failed step (`apply_failed`); a failed local policy rewrite
/// (`policy_transition`); repeated deletions (`ownership_conflict`). Then
/// more than 32 incidents: two foreign rules after the guard, then 32 more
/// together, each set removed: the incidents keep the 32 most recently
/// ended, the others counted as omitted, the per-code appearances count
/// all 34; while the 32 are active, the summary line names the first
/// three and how many more, within its bound, and equals `STATUS=`.
#[test]
#[ignore = "needs root and network namespaces"]
fn as92_runtime_findings_appear_and_end_in_turn() -> Result<()> {
    let t = build();
    let r = t.router();
    let config = |policies: &[String], firewall: &str| {
        polywan::config(
            &ab(),
            &[Family::V4],
            &HealthSpec::fast(),
            "reconcile_interval = \"10s\"",
            &format!("{}{firewall}", policies.concat()),
        )
    };
    let mut f = t.prepare_polywan(&config(&[], ""))?;
    let (wrapper, flag) = nft_wrapper(&t, &f, &["list ruleset", "list flowtables"], NFT_FAILS)?;
    let firewall = format!("[firewall]\nnft_path = \"{}\"\n", wrapper.display());
    let before = config(&[user_policy("u1", 1001, "a"), user_policy("u2", 1002, "b")], &firewall);
    // Every slot changes: the rewrite needs the transition guard.
    let after = config(&[user_policy("u2", 1002, "a"), user_policy("u1", 1001, "b")], &firewall);
    f.write_config(&before)?;
    let faults = Faults::new(&mut f);
    let mut notified = Notifications::new(&mut f)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    let s = f.status()?;
    check_status(&s).with_context(|| format!("{s:#}"))?;
    assert_eq!(s["status"]["state"], "ok", "{:#}", s["findings"]);

    // A warning: the status stays ok.
    let x = appears(&t, &f, Code::ForeignRuleBeforeRange, "ipv4 priority 500", || {
        r.ip("rule add from 10.99.0.0/16 table 300 priority 500").map(|_| ())
    })?;
    expect_code(&x, Code::ForeignRuleBeforeRange);
    assert_eq!(x["severity"], "warning");
    assert_eq!(f.status()?["status"]["state"], "ok");
    ends(&t, &f, Code::ForeignRuleBeforeRange, "ipv4 priority 500", || {
        r.ip("rule del priority 500").map(|_| ())
    })?;

    // Two degraded findings overlapping.
    let x = appears(&t, &f, Code::ForeignRuleInRange, "ipv4 priority 1650", || {
        r.ip("rule add from 10.98.0.0/16 table 300 priority 1650").map(|_| ())
    })?;
    expect_code(&x, Code::ForeignRuleInRange);
    let x = appears(&t, &f, Code::ForeignRouteInRange, "ipv4 table 1050", || {
        r.ip("route add 10.97.0.0/16 dev wana table 1050").map(|_| ())
    })?;
    expect_code(&x, Code::ForeignRouteInRange);
    let s = f.status()?;
    let reasons: std::collections::BTreeSet<String> = s["status"]["reasons"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x.as_str().map(str::to_owned))
        .collect();
    assert_eq!(
        reasons,
        [Code::ForeignRouteInRange.as_str(), Code::ForeignRuleInRange.as_str()]
            .map(str::to_owned)
            .into(),
        "{:#}",
        s["status"]
    );
    let s = ends(&t, &f, Code::ForeignRuleInRange, "ipv4 priority 1650", || {
        r.ip("rule del priority 1650").map(|_| ())
    })?;
    assert_eq!(s["status"]["state"], "degraded", "{:#}", s["status"]);
    assert_eq!(
        s["status"]["reasons"],
        serde_json::json!([Code::ForeignRouteInRange.as_str()]),
        "the other's reason left"
    );
    let s = ends(&t, &f, Code::ForeignRouteInRange, "ipv4 table 1050", || {
        r.ip("route del 10.97.0.0/16 dev wana table 1050").map(|_| ())
    })?;
    assert_eq!(s["status"]["state"], "ok", "{:#}", s["status"]);

    // A failed flowtable inspection: a warning reducing offload.
    let x = appears(&t, &f, Code::FlowtableInspectionFailed, "polywan", || {
        std::fs::write(&flag, "")?;
        r.sh("nft add table inet as92x").map(|_| ())
    })?;
    expect_code(&x, Code::FlowtableInspectionFailed);
    assert_eq!(x["feature"], "offload", "{x:#}");
    ends(&t, &f, Code::FlowtableInspectionFailed, "polywan", || {
        std::fs::remove_file(&flag)?;
        r.sh("nft delete table inet as92x").map(|_| ())
    })?;

    // A failed step: a drain whose balancing route cannot be replaced.
    let failed_from = f.latest_event()?;
    let x = appears(&t, &f, Code::ApplyFailed, "", || {
        faults.arm_matching("route of table 1000")?;
        let _ = f.drain("b", true, false)?;
        Ok(())
    })
    .with_context(|| format!("steps: {:?}", faults.steps()))?;
    expect_code(&x, Code::ApplyFailed);
    // AS-93: the operation event names its code; `extack` is present,
    // `null` when the kernel gave none.
    let op = f
        .events_json(failed_from)?
        .into_iter()
        .find(|e| e["type"] == Code::ApplyFailed.as_str())
        .context("the apply_failed event")?;
    assert!(
        op["code"] == Code::ApplyFailed.as_str()
            && op["kind"] == "route"
            && op["operation"].is_string()
            && op.get("extack").is_some(),
        "{op:#}"
    );
    ends(&t, &f, Code::ApplyFailed, "", || {
        faults.disarm()?;
        let _ = f.drain("b", false, false)?;
        Ok(())
    })?;

    // A local policy rewrite whose first lookup rule fails: the guard
    // stays, degraded with `policy_transition`, until the failure ends.
    let x = appears(&t, &f, Code::PolicyTransition, "", || {
        faults.arm_matching("(LocalPolicyLookup(0))")?;
        f.write_config(&after)?;
        f.reload()
    })
    .with_context(|| format!("steps: {:?}", faults.steps()))?;
    expect_code(&x, Code::PolicyTransition);
    ends(&t, &f, Code::PolicyTransition, "", || faults.disarm())?;
    f.wait_status(&t, "the failed steps' end", Duration::from_secs(30), |s| {
        count_of(s, Code::ApplyFailed) == 0
    })?;

    // Repeated deletions of the final guard: the fourth within five
    // minutes is a conflict, which the trial 5 s later ends.
    let x = appears(&t, &f, Code::OwnershipConflict, "", || {
        let rules = polywan_rules(&t, Family::V4)?;
        for n in 1..=4 {
            r.ip("-4 rule del pref 1699")?;
            if n < 4 {
                t.wait_for("the final guard back", Duration::from_secs(5), || {
                    Ok(polywan_rules(&t, Family::V4)? == rules)
                })?;
            }
        }
        Ok(())
    })?;
    expect_code(&x, Code::OwnershipConflict);
    ends(&t, &f, Code::OwnershipConflict, "", || Ok(()))?;

    // More than 32 incidents: foreign rules after the guard, at distinct
    // priorities; first two, then 32 together.
    let groups = |s: &Value| -> u64 {
        let i = &s["findings"]["incidents"];
        i["entries"].as_array().map_or(0, Vec::len) as u64 + i["omitted"].as_u64().unwrap_or(0)
    };
    let earlier = groups(&f.status()?);
    let rules = |op: &str, from: u32, to: u32| {
        let suffix = if op == "add" {
            " from 10.92.0.0/16 lookup 300"
        } else {
            ""
        };
        r.sh(&format!(
            "for p in $(seq {from} {to}); do ip rule {op} priority $p{suffix}; done"
        ))
        .map(|_| ())
    };
    let code = Code::ForeignRuleAfterGuard;
    let active_after_guard = |n: usize| {
        let mut last = Value::Null;
        f.wait_status(
            &t,
            &format!("{n} rules after the guard"),
            Duration::from_secs(15),
            |s| {
                last = s["findings"].clone();
                count_of(s, code) == n
            },
        )
        .with_context(|| format!("{last:#}"))
    };
    rules("add", 20000, 20001)?;
    active_after_guard(2)?;
    rules("del", 20000, 20001)?;
    active_after_guard(0)?;
    rules("add", 20002, 20033)?;
    active_after_guard(32)?;
    let s = f.status()?;
    check_status(&s).with_context(|| format!("{:#}", s["findings"]))?;
    expect_code(&s["status"], Code::ForeignRuleAfterGuard);
    let summary = s["status"]["summary"].as_str().context("summary")?.to_owned();
    assert!(summary.len() <= 1024, "{} bytes: {summary}", summary.len());
    assert!(summary.starts_with("status degraded: "), "{summary}");
    assert!(
        summary.contains("; and 29 more"),
        "three summaries, then how many more: {summary}"
    );
    assert_eq!(summary.matches("comes after PolyWAN's rules").count(), 3, "{summary}");
    t.wait_for("STATUS= equal to the summary line", Duration::from_secs(10), || {
        Ok(notified.latest().as_deref() == Some(summary.as_str()))
    })
    .with_context(|| format!("{summary:?}, sent {:?}", notified.latest()))?;
    rules("del", 20002, 20033)?;
    active_after_guard(0)?;
    let s = f.status()?;
    check_status(&s).with_context(|| format!("{:#}", s["findings"]))?;
    let incidents = &s["findings"]["incidents"];
    let shown = incidents["entries"].as_array().context("incidents")?;
    assert_eq!(shown.len(), 32, "{incidents:#}");
    assert_eq!(incidents["omitted"].as_u64(), Some(earlier + 34 - 32), "{incidents:#}");
    // The 32 most recently ended: the second set.
    let mut priorities: Vec<u32> = shown
        .iter()
        .map(|i| {
            assert_eq!(i["code"], code.as_str(), "{i:#}");
            i["object"]["name"]
                .as_str()
                .and_then(|n| n.strip_prefix("ipv4 priority "))
                .and_then(|p| p.parse().ok())
                .unwrap_or_default()
        })
        .collect();
    priorities.sort_unstable();
    assert_eq!(priorities, (20002..=20033).collect::<Vec<u32>>(), "{incidents:#}");
    assert_eq!(incidents["appearances"][code.as_str()], 34, "{incidents:#}");
    assert_eq!(s["status"]["state"], "ok", "{:#}", s["status"]);
    two_level_texts()
}

/// AS-92 (FR-API-8: `ra_observation_unavailable`, `gateway_nexthop_group`,
/// `ipv6_gateway_missing`), dual-stack: the Router Advertisement listener
/// refused by the daemon's test hook (`POLYWAN_TEST_RA_FAIL_FILE`); A's
/// only IPv4 default route through a nexthop group (also in online
/// `check-config`); B without IPv6 default route nor advertisements, the
/// warning after 3 s (`POLYWAN_TEST_GATEWAY_WARNING_MS`). Each in the
/// status from startup at the latest with its event, then ended: the
/// listener opens at its next try, A's plain default route back, B's
/// advertisements back.
#[test]
#[ignore = "needs root and network namespaces"]
fn as92_discovery_findings_appear_and_end() -> Result<()> {
    let t = build();
    let r = t.router();
    let gw = gateway(&t, Family::V4, Uplink::A)?;
    let original: String = r
        .ip("-4 route show default")?
        .lines()
        .find(|l| l.contains("dev wana"))
        .with_context(|| r.ip("-4 route show default").unwrap_or_default())?
        .to_owned();
    r.ip(&format!("-4 route del {original}"))?;
    r.ip(&format!("nexthop add id 92 via {gw} dev wana"))?;
    r.ip("nexthop add id 93 group 92")?;
    r.ip("-4 route add default nhid 93")?;
    r.sysctl(&["net.ipv6.conf.wanb.accept_ra=0"])?;
    for _ in 0..8 {
        if !r
            .output("ip", ["-6", "route", "del", "default", "proto", "ra", "dev", "wanb"])?
            .status
            .success()
        {
            break;
        }
    }
    let mut f = t.prepare_polywan(&polywan::config(&ab(), &Family::ALL, &HealthSpec::fast(), "", ""))?;
    let check = polywan::output_text(&f.cli_config(&["check-config"])?);
    expect_code_in_log(&check, Code::GatewayNexthopGroup);
    let refuse = f.dir.join("ra-refused");
    std::fs::write(&refuse, "")?;
    f.set_env("POLYWAN_TEST_RA_FAIL_FILE", &refuse.display().to_string());
    f.set_env("POLYWAN_TEST_RA_RETRY_MS", "500");
    f.set_env("POLYWAN_TEST_GATEWAY_WARNING_MS", "3000");
    f.start(&t)?;
    f.wait_installed(&t)?;
    let x = appeared_after(&t, &f, 0, Code::RaObservationUnavailable, "polywan")?;
    expect_code(&x, Code::RaObservationUnavailable);
    let x = appeared_after(&t, &f, 0, Code::GatewayNexthopGroup, "a/ipv4")?;
    expect_code(&x, Code::GatewayNexthopGroup);
    let x = appeared_after(&t, &f, 0, Code::Ipv6GatewayMissing, "b/ipv6")?;
    expect_code(&x, Code::Ipv6GatewayMissing);
    let s = f.status()?;
    assert_eq!(
        path_row(&s, "a", "ipv4").map(|p| &p["ready"]),
        Some(&Value::Bool(false))
    );

    ends(&t, &f, Code::RaObservationUnavailable, "polywan", || {
        Ok(std::fs::remove_file(&refuse)?)
    })?;
    ends(&t, &f, Code::GatewayNexthopGroup, "a/ipv4", || {
        r.ip("-4 route del default nhid 93")?;
        r.ip(&format!("-4 route add {original}")).map(|_| ())
    })?;
    // The carrier toggled from the provider's side (IPv6 starts over at
    // its return): an administrative `down` of wanb would delete its
    // connected route, which ends B's IPv4 last gateway for good when the
    // daemon reads the link between the two (FR-DISC-3, PK12-D5; seen in a
    // slower machine), not what a line's carrier loss does.
    ends(&t, &f, Code::Ipv6GatewayMissing, "b/ipv6", || {
        r.sysctl(&["net.ipv6.conf.wanb.accept_ra=2"])?;
        let provider = t.ns(Uplink::B.provider());
        provider.ip("link set wan down")?;
        provider.ip("link set wan up").map(|_| ())
    })?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(20)).with_context(|| f.log())?;
    wait_members(&t, Family::V6, &["wana", "wanb"], Duration::from_secs(20)).with_context(|| f.log())?;
    two_level_texts()
}

/// AS-92 (FR-API-8: `external_ruleset_missing`, FR-FW-2): in external
/// firewall mode without the administrator's ruleset, degraded from
/// startup at the latest with its event; loading `export-nft`'s output
/// ends it.
#[test]
#[ignore = "needs root and network namespaces"]
fn as92_external_ruleset_missing_appears_and_ends() -> Result<()> {
    let t = build();
    let f = t.start_polywan(&with("[firewall]\nmode = \"external\"\n"))?;
    f.wait_log(&t, "applied", 1, Duration::from_secs(20))?;
    let x = appeared_after(&t, &f, 0, Code::ExternalRulesetMissing, "polywan")?;
    expect_code(&x, Code::ExternalRulesetMissing);
    assert_eq!(x["severity"], "degraded", "{x:#}");
    ends(&t, &f, Code::ExternalRulesetMissing, "polywan", || {
        let out = f.cli_config(&["export-nft"])?;
        t.router().nft(&String::from_utf8_lossy(&out.stdout)).map(|_| ())
    })?;
    two_level_texts()
}

/// AS-92 (FR-OFL-7, FR-API-6): bridge filtering on the bridge downlink
/// `lan` while a second downlink, a veth, stays accelerated:
/// `offload_bridge_filter` on `lan`'s row and in the findings, offload
/// `active` with its flowtable; the filtering removed, it ends.
#[test]
#[ignore = "needs root and network namespaces"]
fn as92_a_bridge_suspension_leaves_offload_active() -> Result<()> {
    let t = build_with(testbed::Options {
        downlink: testbed::Downlink::Bridge,
        ..testbed::Options::default()
    });
    let r = t.router();
    for c in [
        "link add lan2 type veth peer name lan2p",
        "link set lan2 up",
        "link set lan2p up",
        "addr add 10.92.0.1/24 dev lan2",
    ] {
        r.ip(c)?;
    }
    let f = t.start_polywan(&with("[[downlink]]\ninterface = \"lan2\"\n"))?;
    f.wait_installed(&t)?;
    let row = |s: &Value, name: &str| {
        s["downlinks"]
            .as_array()
            .and_then(|a| a.iter().find(|d| d["interface"] == name).cloned())
            .unwrap_or_default()
    };
    let x = appears(&t, &f, Code::OffloadBridgeFilter, "lan", || {
        r.sh("nft add table bridge t && nft add chain bridge t f '{ type filter hook forward priority 0; }' && nft add rule bridge t f ether type ip udp dport 9 drop")
            .map(|_| ())
    })?;
    expect_code(&x, Code::OffloadBridgeFilter);
    assert_eq!(x["object"]["name"], "lan", "{x:#}");
    let s = f.status()?;
    assert_eq!(s["offload"]["state"], "active", "{:#}", s["offload"]);
    let lan = row(&s, "lan");
    assert!(
        lan["offload"]["suspended"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x["code"] == Code::OffloadBridgeFilter.as_str())),
        "{lan:#}"
    );
    let lan2 = row(&s, "lan2");
    assert!(
        lan2["offload"]["eligible"] == true && lan2["offload"]["suspended"].as_array().is_none_or(Vec::is_empty),
        "{lan2:#}"
    );
    // The suspension changed the flowtable's devices: a retirement removes
    // the flowtable and creates it again with the new list, two
    // transactions (FR-OFL-5), the status changing with the decision. The
    // flowtable may be absent in between (116 ms on min under the gate's
    // load, the gate at 69b6dfe), or still the old one: wait for the new
    // list, without the suspended bridge and its ports, with lan2 and the
    // lines.
    let suspended: Vec<String> = std::iter::once("lan".to_owned())
        .chain(r.sh("ip -o link show master lan")?.lines().filter_map(|l| {
            l.split(": ")
                .nth(1)
                .map(|n| n.split('@').next().unwrap_or(n).to_owned())
        }))
        .collect();
    let devices = || -> Result<Vec<String>> {
        let out = r.sh("nft list flowtables")?;
        Ok(out
            .lines()
            .find_map(|l| l.trim().strip_prefix("devices = {"))
            .map(|l| {
                l.trim_end_matches('}')
                    .split(',')
                    .map(|d| d.trim().trim_matches('"').to_owned())
                    .filter(|d| !d.is_empty())
                    .collect()
            })
            .unwrap_or_default())
    };
    let started = std::time::Instant::now();
    t.wait_for("the flowtable's new devices", Duration::from_secs(5), || {
        let d = devices()?;
        Ok(["lan2", "wana", "wanb"].iter().all(|x| d.iter().any(|y| y == x))
            && !d.iter().any(|y| suspended.contains(y)))
    })
    .with_context(|| {
        format!(
            "the other interfaces stay accelerated: the flowtable's devices {:?} (suspended {suspended:?}); offload {:#}\nthe daemon's log, last lines:\n{}",
            devices().unwrap_or_default(),
            f.status().map(|s| s["offload"].clone()).unwrap_or_default(),
            f.log().lines().rev().take(30).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n")
        )
    })?;
    eprintln!(
        "MEASURE as92: the flowtable's new devices after {:?}",
        started.elapsed()
    );
    ends(&t, &f, Code::OffloadBridgeFilter, "lan", || {
        r.sh("nft delete table bridge t").map(|_| ())
    })?;
    two_level_texts()
}

/// The findings of `check-config --json` (FR-CFG-8), validated.
fn checked(f: &Polywan) -> Result<(bool, Value)> {
    let out = f.cli_config(&["check-config", "--json"])?;
    let answer: Value = serde_json::from_slice(&out.stdout).with_context(|| polywan::output_text(&out))?;
    validate("CheckAnswer", &answer)?;
    Ok((out.status.success(), answer))
}

/// The finding of `code` in a `check-config` answer, with `severity`.
fn check_has(answer: &Value, code: Code, severity: &str) -> Result<Value> {
    expect_code(answer, code);
    answer["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|x| x["code"] == code.as_str() && x["severity"] == severity)
        .cloned()
        .with_context(|| format!("no {} {severity}: {answer:#}", code.as_str()))
}

/// AS-92 (FR-API-8's Where column): the startup and `check-config` codes
/// of other requirements where FR-API-8 places them. In online
/// `check-config` only (C): `uid0_policy` (a local policy for uid 0),
/// `notrack_rules`, `foreign_nat` (another table's source NAT to a fixed
/// address where PolyWAN masquerades), warnings that refuse nothing. In
/// `check-config` and the startup log (C, L): `sysctl_changes_planned` with
/// `manage_sysctls = true` (one information for every setting PolyWAN will
/// change, one line in the human `check-config`, the settings in its
/// detail, one startup log line at information level), `sysctl_differs`
/// with `manage_sysctls = false` (a warning for each differing setting);
/// refusals: `platform_unsupported` (a kernel release the test hook
/// reports, `POLYWAN_TEST_OSRELEASE`) and `networkd_manages_foreign` (a
/// systemd-networkd process in the namespace, run as its account), each
/// failing `check-config` and refusing `run` with status 1. In the startup
/// log only (L): `listener_failed`, an occupied control socket path,
/// refusing `run` with status 78.
#[test]
#[ignore = "needs root and network namespaces"]
fn as92_startup_and_check_config_codes() -> Result<()> {
    let t = build();
    let r = t.router();
    let mut f = t.prepare_polywan(&with(&user_policy("root", 0, "a")))?;
    r.sysctl(&["net.ipv4.conf.wanb.rp_filter=0"])?;
    r.nft(
        "table inet as92nt {\n  chain pre {\n    type filter hook prerouting priority -300; policy accept;\n    udp dport 5060 notrack\n  }\n}\n",
    )?;
    r.nft(
        "table ip as92nat {\n  chain post {\n    type nat hook postrouting priority 100; policy accept;\n    oifname \"wana\" snat to 192.0.2.99\n  }\n}\n",
    )?;
    let (ok, answer) = checked(&f)?;
    assert!(ok, "warnings refuse nothing: {answer:#}");
    expect_code(&check_has(&answer, Code::Uid0Policy, "warning")?, Code::Uid0Policy);
    expect_code(&check_has(&answer, Code::NotrackRules, "warning")?, Code::NotrackRules);
    expect_code(&check_has(&answer, Code::ForeignNat, "warning")?, Code::ForeignNat);
    // §4.6 with manage_sysctls = true (the default): the settings PolyWAN
    // will change as one information, none as a warning.
    let planned = check_has(&answer, Code::SysctlChangesPlanned, "info")?;
    expect_code(&planned, Code::SysctlChangesPlanned);
    assert_eq!(planned["object"]["name"], "routing.manage_sysctls", "{planned:#}");
    let detail = planned["detail"].as_str().unwrap_or_default();
    assert!(
        detail.contains("rp_filter from 0 to") && detail.contains("wanb"),
        "every setting in the detail: {planned:#}"
    );
    assert!(!has_code(&answer, Code::SysctlDiffers), "{answer:#}");
    let human = polywan::output_text(&f.cli_config(&["check-config"])?);
    let lines: Vec<&str> = human
        .lines()
        .filter(|l| l.contains("rp_filter") || l.contains(Code::SysctlChangesPlanned.as_str()))
        .collect();
    assert!(
        matches!(lines[..], [l] if l.starts_with(&format!("info {}: PolyWAN will change ", Code::SysctlChangesPlanned.as_str()))),
        "one line, the detail in --json only: {human}"
    );
    // The startup log: one line at information level, and none of the
    // C-only codes.
    f.start(&t)?;
    f.wait_installed(&t)?;
    let log = f.log();
    expect_code_in_log(&log, Code::SysctlChangesPlanned);
    let logged: Vec<&str> = log
        .lines()
        .filter(|l| l.contains(Code::SysctlChangesPlanned.as_str()))
        .collect();
    assert!(matches!(logged[..], [l] if l.contains(" INFO ")), "{log}");
    for c in [Code::NotrackRules, Code::ForeignNat, Code::Uid0Policy] {
        let s = f.status()?;
        assert!(!has_code(&s, c), "{} is check-config's only", c.as_str());
    }
    f.stop()?;

    // With manage_sysctls = false: a warning for each differing setting,
    // in check-config and in the startup log.
    f.write_config(&polywan::config(
        &ab(),
        &[Family::V4],
        &HealthSpec::fast(),
        "manage_sysctls = false",
        &user_policy("root", 0, "a"),
    ))?;
    r.sysctl(&["net.ipv4.conf.wana.rp_filter=0", "net.ipv4.conf.wanb.rp_filter=0"])?;
    let (ok, answer) = checked(&f)?;
    assert!(ok, "warnings refuse nothing: {answer:#}");
    expect_code(
        &check_has(&answer, Code::SysctlDiffers, "warning")?,
        Code::SysctlDiffers,
    );
    for name in ["net.ipv4.conf.wana.rp_filter", "net.ipv4.conf.wanb.rp_filter"] {
        assert!(
            answer["findings"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|x| x["code"] == Code::SysctlDiffers.as_str()
                    && x["severity"] == "warning"
                    && x["object"]["name"] == name),
            "{name}: {answer:#}"
        );
    }
    assert!(!has_code(&answer, Code::SysctlChangesPlanned), "{answer:#}");
    f.start(&t)?;
    f.wait_installed(&t)?;
    expect_code_in_log(&f.log(), Code::SysctlDiffers);
    f.stop()?;

    // An occupied control socket path.
    std::fs::write(f.control_socket(), "")?;
    let out = f.run_refused(&[])?;
    refused(&out, 78, Code::ListenerFailed.as_str())?;
    expect_code_in_log(&polywan::output_text(&out), Code::ListenerFailed);
    std::fs::remove_file(f.control_socket())?;

    // systemd-networkd in the namespace, as its account.
    let account = std::process::Command::new("id")
        .args(["-u", "systemd-network"])
        .output()?;
    anyhow::ensure!(account.status.success(), "the account systemd-network is needed");
    // A copy of the shell under networkd's name (the kernel names a
    // process after its file, cut to 15 bytes), kept running by a command
    // after `sleep` so that it does not replace itself; not `sleep` itself,
    // a multi-call binary on Ubuntu (uutils) that dispatches by its name.
    let program = t.exec_dir()?.join("systemd-networkd");
    std::fs::copy("/bin/sh", &program)?;
    let mut networkd = r.spawn(
        "setpriv",
        [
            "--reuid=systemd-network",
            "--regid=systemd-network",
            "--clear-groups",
            &program.display().to_string(),
            "-c",
            "sleep 300; :",
        ],
        &t.dir().join("networkd.log"),
    )?;
    // The process of this run (the host may run networkd too).
    let comm = format!("/proc/{}/comm", networkd.id());
    t.wait_for("the networkd process", Duration::from_secs(5), || {
        Ok(std::fs::read_to_string(&comm).is_ok_and(|c| c.trim() == "systemd-network"))
    })?;
    let (ok, answer) = checked(&f)?;
    assert!(!ok, "{answer:#}");
    expect_code(
        &check_has(&answer, Code::NetworkdManagesForeign, "error")?,
        Code::NetworkdManagesForeign,
    );
    let out = f.run_refused(&[])?;
    refused(&out, 1, Code::NetworkdManagesForeign.as_str())?;
    expect_code_in_log(&polywan::output_text(&out), Code::NetworkdManagesForeign);
    let _ = networkd.kill();
    let _ = networkd.wait();

    // A kernel release below PLAT-1's floor.
    f.set_env("POLYWAN_TEST_OSRELEASE", "5.15.0");
    let (ok, answer) = checked(&f)?;
    assert!(!ok, "{answer:#}");
    expect_code(
        &check_has(&answer, Code::PlatformUnsupported, "error")?,
        Code::PlatformUnsupported,
    );
    let out = f.run_refused(&[])?;
    refused(&out, 1, Code::PlatformUnsupported.as_str())?;
    expect_code_in_log(&polywan::output_text(&out), Code::PlatformUnsupported);
    Ok(())
}

/// The metrics scrape at `addr` (`HOST:PORT`).
fn scrape(t: &Topology, addr: &str) -> Result<String> {
    let (code, text) = t.http(std::path::Path::new(&format!("tcp:{addr}")), "GET", "/metrics")?;
    anyhow::ensure!(code == 200, "metrics: {code} {text}");
    Ok(text)
}

/// The labels of a sample line, in order.
fn labels(series: &str) -> (&str, Vec<(&str, &str)>) {
    match series.split_once('{') {
        Some((name, l)) => (
            name,
            l.trim_end_matches('}')
                .split("\",")
                .filter_map(|p| p.split_once("=\""))
                .map(|(k, v)| (k, v.trim_end_matches('"')))
                .collect(),
        ),
        None => (series, Vec::new()),
    }
}

/// AS-95 (FR-MET-2, FR-MET-3): every metric of FR-MET-2 is rendered, each
/// sample with its labels in order and only §10's values of an enumerated
/// label; no label but `target` carries an address, and none a device.
fn check_scrape(text: &str) -> Result<()> {
    use ::polywan::doc::{METRICS, MetricKind};
    for m in METRICS {
        let kind = match m.kind {
            MetricKind::Gauge => "gauge",
            MetricKind::Counter => "counter",
        };
        anyhow::ensure!(
            text.lines().any(|l| l == format!("# TYPE {} {kind}", m.name)),
            "{} missing\n{text}",
            m.name
        );
    }
    for line in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let series = line.rsplit_once(' ').context("a value")?.0;
        let (name, pairs) = labels(series);
        let m = METRICS
            .iter()
            .find(|m| m.name == name)
            .with_context(|| format!("{line}: not a metric of §10"))?;
        let keys: Vec<&str> = pairs.iter().map(|(k, _)| *k).collect();
        anyhow::ensure!(keys == m.labels, "{line}: labels {keys:?}, §10 {:?}", m.labels);
        for (k, v) in pairs {
            if let Some((_, values)) = m.values.iter().find(|(l, _)| *l == k) {
                anyhow::ensure!(values.contains(&v), "{line}: {k}={v:?} is not a value of §10");
            }
            anyhow::ensure!(
                k == "target" || v.parse::<std::net::IpAddr>().is_err(),
                "{line}: an address in {k}"
            );
            anyhow::ensure!(!["wana", "wanb", "lan"].contains(&v), "{line}: a device in {k}");
        }
    }
    Ok(())
}

/// The number of active findings of each code `polywan_findings` gives.
fn findings_metric(text: &str) -> std::collections::BTreeMap<String, u64> {
    let mut out = std::collections::BTreeMap::new();
    for line in text.lines().filter(|l| l.starts_with("polywan_findings{")) {
        let Some((series, n)) = line.rsplit_once(' ') else {
            continue;
        };
        let (_, pairs) = labels(series);
        if let (Some((_, code)), Ok(n)) = (pairs.first(), n.parse::<u64>())
            && n > 0
        {
            *out.entry((*code).to_owned()).or_default() += n;
        }
    }
    out
}

/// AS-95 (FR-MET-2, FR-MET-3) with AS-93's `config_reloaded`: a scrape of
/// AS-92's configuration has every metric with only §10's label values,
/// and `polywan_findings` matches the status's findings by code; a reload
/// that removes an uplink, a strategy and a group: `config_reloaded`
/// names them (applied, the digests), and the scrapes served after it
/// have no series for the removed names.
#[test]
#[ignore = "needs root and network namespaces"]
fn as95_metrics_follow_the_status_and_a_reload() -> Result<()> {
    let t = build();
    wg_quick(&t, Family::V4, None)?;
    let stub = Stub::new(&t, "sendmail")?;
    let hook = RecordingHook::new(&t, "as95")?;
    let listen = "127.0.0.1:9763";
    let metrics = format!("[metrics]\nlisten = \"{listen}\"\n");
    let config = every_feature(&stub.path, &hook) + &metrics;
    let f = start_grouped(&t, &config)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    let mut text = String::new();
    t.wait_for(
        "findings in the scrape as in the status",
        Duration::from_secs(15),
        || {
            let s = f.status()?;
            text = scrape(&t, listen)?;
            let mut shown = std::collections::BTreeMap::new();
            for x in entries(&s) {
                *shown
                    .entry(x["code"].as_str().unwrap_or_default().to_owned())
                    .or_default() += 1u64;
            }
            Ok(s["findings"]["omitted"] == 0 && findings_metric(&text) == shown)
        },
    )
    .with_context(|| text.clone())?;
    check_scrape(&text)?;
    for line in [
        "polywan_kill_switch_enabled 1",
        "polywan_selection_member{selection=\"a-first\",uplink=\"a\",family=\"ipv4\"} 1",
        "polywan_selection_member{selection=\"a-first\",uplink=\"b\",family=\"ipv4\"} 0",
    ] {
        anyhow::ensure!(text.lines().any(|l| l == line), "{line}\n{text}");
    }
    anyhow::ensure!(text.contains("polywan_group_cgroups{group=\"launcher:web\"}"), "{text}");

    // B, the strategy and the launcher group removed.
    let extra = format!(
        "{ABSENT_UPLINK}[[overlay]]\ninterface = \"wg0\"\n{}{}{metrics}",
        notify_email(&stub.path, "", &["ops@example.com"], ""),
        hook.table(None)
    );
    let smaller = polywan::config(
        &[UplinkSpec::new(Uplink::A)],
        &[Family::V4],
        &HealthSpec::fast(),
        "overlay_kill_switch = true\nudp_recovery = true",
        &extra,
    );
    let old_digest = f.status()?["daemon"]["config_digest"].clone();
    let cursor = f.latest_event()?;
    f.reload_with(&smaller)?;
    f.wait_event(cursor, "config_reloaded", "", 1, Duration::from_secs(15))?;
    let e = f
        .events_json(cursor)?
        .into_iter()
        .find(|e| e["type"] == "config_reloaded")
        .context("config_reloaded")?;
    anyhow::ensure!(
        e["reason"] == "applied"
            && e["removed"]["uplinks"] == serde_json::json!(["b"])
            && e["removed"]["selections"]
                .as_array()
                .is_some_and(|v| v.contains(&"a-first".into()))
            && e["removed"]["groups"] == serde_json::json!(["launcher:web"])
            && e["added"]["uplinks"] == serde_json::json!([])
            && e["handed_back"] == serde_json::json!([])
            && e["old"] != e["new"]
            && (old_digest.is_null() || e["old"] == old_digest),
        "{e:#}"
    );
    let text = scrape(&t, listen)?;
    check_scrape(&text)?;
    for gone in ["uplink=\"b\"", "selection=\"a-first\"", "group=\"launcher:web\""] {
        anyhow::ensure!(!text.contains(gone), "{gone} after the reload\n{text}");
    }
    Ok(())
}

/// AS-93 (FR-EV-1 as amended; Codex PK17B-1, PK17B-7): `config_reloaded`
/// follows each committed reload's application. With the Reconciler's
/// kernel operation stalled, a first reload's route change is in flight
/// (its generation set) and every later pass waits for it; a second reload
/// committed meanwhile is taken by no pass, so a third one commits before
/// it: the second is `superseded`, never `applied`; once the operation
/// ends the first and the third are `applied`, and the digests chain. The
/// third reads the same bytes as the first: the status's `last_reload` is
/// the third's (a reload's identity is not its digest).
#[test]
#[ignore = "needs root and network namespaces"]
fn as93_a_reload_committed_before_any_pass_is_superseded() -> Result<()> {
    let t = build();
    let config = |weight: u16, routing: &str| {
        let mut uplinks = ab();
        uplinks[0].weight = weight;
        polywan::config(&uplinks, &[Family::V4], &HealthSpec::fast(), routing, "")
    };
    let mut f = t.prepare_polywan(&config(1, ""))?;
    let stall = Stall::new(&mut f)?;
    f.start(&t)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    let cursor = f.latest_event()?;
    let committed = "the reloaded configuration is committed";
    // The first reload changes the multipath route's weights: its
    // operation stalls in flight (well within its 5 s deadline).
    stall.set("reconciler-op")?;
    std::thread::sleep(Duration::from_millis(200));
    f.write_config(&config(2, ""))?;
    f.reload()?;
    f.wait_log(&t, "stalled by the test hook", 1, Duration::from_secs(5))
        .with_context(|| f.log())?;
    // Two more while it is in flight.
    for (n, routing) in [(2, "reconcile_interval = \"301s\""), (3, "")] {
        f.write_config(&config(2, routing))?;
        f.reload()?;
        f.wait_log(&t, committed, n, Duration::from_secs(5))?;
    }
    std::thread::sleep(Duration::from_millis(300));
    let early: Vec<Value> = f
        .events_json(cursor)?
        .into_iter()
        .filter(|e| e["type"] == "config_reloaded")
        .collect();
    stall.clear()?;
    f.wait_event(cursor, "config_reloaded", "", 3, Duration::from_secs(20))
        .with_context(|| f.log())?;
    let reloaded: Vec<Value> = f
        .events_json(cursor)?
        .into_iter()
        .filter(|e| e["type"] == "config_reloaded")
        .collect();
    let reasons: Vec<&str> = reloaded.iter().filter_map(|e| e["reason"].as_str()).collect();
    anyhow::ensure!(
        early.len() == 1 && early[0]["reason"] == "superseded",
        "while stalled, only the second reload ends: {early:#?}\nafterwards: {reasons:?}\n{}",
        f.log()
    );
    anyhow::ensure!(reasons == ["superseded", "applied", "applied"], "{reloaded:#?}");
    let (second, first, third) = (&reloaded[0], &reloaded[1], &reloaded[2]);
    anyhow::ensure!(
        first["new"] == second["old"]
            && second["new"] == third["old"]
            && first["old"] != first["new"]
            && third["new"] == first["new"],
        "the digests chain: {reloaded:#?}"
    );
    let last = &f.status()?["daemon"]["last_reload"];
    anyhow::ensure!(
        last["result"] == "applied" && last["digest"] == third["new"],
        "{last:#}"
    );
    f.stop()?;
    Ok(())
}

/// AS-93 (FR-EV-1, FR-EV-2, FR-HOOK-2), the contents package 17 added: a
/// rejected reload's `reload_failed` names its codes; a carrier loss is a
/// `path_state_changed` with both link states, its return (the path
/// ready, still `down` until its rounds pass) a `path_link_changed`; the
/// stop's `daemon_stopping`, which the hook receives, names the signal
/// and `on_shutdown`.
#[test]
#[ignore = "needs root and network namespaces"]
fn as93_reload_link_and_stop_events() -> Result<()> {
    let t = build();
    let hook = RecordingHook::new(&t, "as93")?;
    let config = polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", &hook.table(None));
    let mut f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;

    // A rejected reload.
    let cursor = f.latest_event()?;
    f.write_config("[[uplink]]\nname = \"a\"\nnmae = 1\n")?;
    anyhow::ensure!(
        !f.reload_cli()?.status.success(),
        "the invalid configuration was accepted"
    );
    f.wait_event(cursor, "reload_failed", "", 1, Duration::from_secs(10))?;
    let e = f
        .events_json(cursor)?
        .into_iter()
        .find(|e| e["type"] == "reload_failed")
        .context("reload_failed")?;
    anyhow::ensure!(
        e["codes"]
            .as_array()
            .is_some_and(|c| !c.is_empty() && c.iter().all(Value::is_string))
            && e["object"]["kind"] == "daemon",
        "{e:#}"
    );
    f.write_config(&config)?;

    // The carrier lost: a health transition with both link states.
    let cursor = f.latest_event()?;
    t.carrier_down(Uplink::B)?;
    f.wait_event(cursor, "path_state_changed", "uplink b", 1, Duration::from_secs(10))?;
    let e = f
        .events_json(cursor)?
        .into_iter()
        .find(|e| e["type"] == "path_state_changed" && e["object"]["uplink"] == "b")
        .context("path_state_changed")?;
    let link = &e["link"];
    anyhow::ensure!(
        e["old"] == "up"
            && e["new"] == "down"
            && link["old"]["ready"] == true
            && link["old"]["carrier"] == true
            && link["new"]["ready"] == false
            && link["new"]["carrier"] == false
            && link["new"]["reason"] == "carrier_lost"
            && link["old"]["ifindex"] == link["new"]["ifindex"],
        "{e:#}"
    );
    // Back: ready again without a transition (still `down`).
    let cursor = f.latest_event()?;
    t.carrier_up(Uplink::B)?;
    f.wait_event(cursor, "path_link_changed", "uplink b", 1, Duration::from_secs(10))?;
    let e = f
        .events_json(cursor)?
        .into_iter()
        .find(|e| e["type"] == "path_link_changed" && e["object"]["uplink"] == "b")
        .context("path_link_changed")?;
    anyhow::ensure!(
        e["old"]["carrier"] == false && e["new"]["carrier"] == true && e["new"]["ifindex"].is_u64(),
        "{e:#}"
    );

    // The stop: the hook receives `daemon_stopping`.
    f.stop()?;
    t.wait_for("the hook's daemon_stopping", Duration::from_secs(10), || {
        Ok(!hook.of("daemon_stopping")?.is_empty())
    })?;
    let r = hook.of("daemon_stopping")?.remove(0);
    anyhow::ensure!(
        r.event["signal"] == "TERM" && r.event["on_shutdown"] == "keep",
        "{:#}",
        r.event
    );
    Ok(())
}

/// A CLI command through the control socket.
fn ctl(f: &Polywan, args: &[&str]) -> Result<std::process::Output> {
    let socket = f.control_socket().display().to_string();
    let mut v = args.to_vec();
    v.extend(["--socket", &socket]);
    f.cli(&v)
}

/// The one JSON object a `--json` command printed (§9), valid against the
/// schema's `name`.
fn printed(out: &std::process::Output, name: &str) -> Result<Value> {
    let text = String::from_utf8_lossy(&out.stdout);
    anyhow::ensure!(
        text.trim().lines().count() == 1,
        "one JSON object expected:\n{}",
        polywan::output_text(out)
    );
    let v: Value = serde_json::from_str(text.trim()).with_context(|| polywan::output_text(out))?;
    validate(name, &v)?;
    Ok(v)
}

/// A refusal's error body of FR-API-3, straight from the socket.
fn error_body(r: (u16, String), status: u16, code: &str) -> Result<()> {
    let v: Value = serde_json::from_str(&r.1).with_context(|| format!("{r:?}"))?;
    validate("ErrorBody", &v)?;
    anyhow::ensure!(
        r.0 == status && v["error"]["code"] == code,
        "{status} {code} expected: {r:?}"
    );
    Ok(())
}

/// A request whose head exceeds FR-API-4's bounds (`fields` header fields,
/// or one field of `bytes`): the status and the body.
fn oversized_head(socket: &std::path::Path, fields: usize, bytes: usize) -> Result<(u16, String)> {
    use std::io::{Read, Write};
    let mut s = std::os::unix::net::UnixStream::connect(socket)?;
    s.set_read_timeout(Some(Duration::from_secs(15)))?;
    let mut head = "GET /v1/status HTTP/1.1\r\nHost: polywan\r\n".to_owned();
    for i in 0..fields {
        head += &format!("X-Field-{i}: 1\r\n");
    }
    head += &format!("X-Large: {}\r\n\r\n", "x".repeat(bytes));
    // The server may answer and close before reading everything.
    let _ = s.write_all(head.as_bytes());
    let mut text = String::new();
    let _ = s.read_to_string(&mut text);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .with_context(|| format!("no status line: {text:?}"))?;
    Ok((status, text.split_once("\r\n\r\n").map_or("", |(_, b)| b).to_owned()))
}

/// AS-94 (FR-API-3, FR-API-4, §9), the uplink endpoints: drain and undrain
/// answer, the last candidate is refused naming its family, an unknown
/// uplink is 404 and a name the CLI rejects a usage error (2); the
/// portal-login window opens, a second uplink's is refused naming the
/// open one, an invalid duration and a drained uplink are refused, `--end`
/// without a window succeeds and says so. Every CLI refusal exits with 1
/// and its message; with `--json` the body printed is the answer or the
/// error body as received, valid against the schema, and nothing is
/// printed on standard output without it. Straight on the socket: a
/// malformed body, an unknown field, a body on an endpoint without one, a
/// mixed attach body, a body over 64 KiB, a wrong method and an unknown
/// path have their codes; an oversized head is the HTTP layer's 431
/// without a body. No refusal changed anything.
#[test]
#[ignore = "needs root and network namespaces"]
fn as94_uplink_endpoints_answer_and_refuse() -> Result<()> {
    let t = build();
    let f = t.start_polywan(&polywan::ipv4(&ab()))?;
    f.wait_installed(&t)?;
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(10))?;
    // Drain and undrain.
    let out = succeeded(ctl(&f, &["drain", "a", "--json"])?)?;
    assert_eq!(printed(&out, "DrainAnswer")?["result"], "applied");
    // The last candidate of the default stage.
    let out = ctl(&f, &["drain", "b", "--json"])?;
    refused(&out, 1, "last_candidate")?;
    let v = printed(&out, "ErrorBody")?;
    assert_eq!(v["error"]["code"], "last_candidate");
    assert!(text_of(&v["error"]["message"]).contains("ipv4"), "{v}");
    let out = ctl(&f, &["drain", "b"])?;
    refused(&out, 1, "last_candidate")?;
    assert!(out.stdout.is_empty(), "{}", polywan::output_text(&out));
    let out = succeeded(ctl(&f, &["undrain", "a"])?)?;
    assert!(polywan::output_text(&out).contains("uplink a undrained"));
    // Unknown and invalid names.
    let out = ctl(&f, &["undrain", "zz", "--json"])?;
    refused(&out, 1, "not_found")?;
    assert_eq!(printed(&out, "ErrorBody")?["error"]["code"], "not_found");
    refused(&ctl(&f, &["drain", "Not-A-Name"])?, 2, "not an uplink name")?;
    // The portal-login window.
    let out = succeeded(ctl(&f, &["portal-login", "a", "--for", "1m", "--json"])?)?;
    let v = printed(&out, "PortalLoginAnswer")?;
    assert_eq!(v["uplink"], "a", "{v}");
    let out = ctl(&f, &["portal-login", "b", "--json"])?;
    refused(&out, 1, "window_open")?;
    assert!(
        text_of(&printed(&out, "ErrorBody")?["error"]["message"]).contains("open on a"),
        "{}",
        polywan::output_text(&out)
    );
    refused(&ctl(&f, &["portal-login", "a", "--for", "5s"])?, 1, "invalid_duration")?;
    let out = succeeded(ctl(&f, &["portal-login", "a", "--end", "--json"])?)?;
    assert_eq!(printed(&out, "PortalLoginEndAnswer")?["ended"], true);
    let out = succeeded(ctl(&f, &["portal-login", "a", "--end"])?)?;
    assert!(polywan::output_text(&out).contains("no portal-login window was open on a"));
    let out = succeeded(ctl(&f, &["portal-login", "a", "--end", "--json"])?)?;
    assert_eq!(printed(&out, "PortalLoginEndAnswer")?["ended"], false);
    succeeded(ctl(&f, &["drain", "a"])?)?;
    refused(&ctl(&f, &["portal-login", "a"])?, 1, "uplink_drained")?;
    succeeded(ctl(&f, &["undrain", "a"])?)?;
    // Bodies, methods and paths, straight on the socket.
    let control = f.control_socket();
    let http = |method: &str, path: &str, body: &str| testbed::agent::http(&control, method, path, body);
    error_body(http("POST", "/v1/uplinks/a/drain", "{nope")?, 400, "invalid_body")?;
    error_body(
        http("POST", "/v1/uplinks/a/drain", r#"{"force": true, "extra": 1}"#)?,
        400,
        "invalid_body",
    )?;
    error_body(http("POST", "/v1/uplinks/a/undrain", "{}")?, 400, "invalid_body")?;
    error_body(
        http(
            "POST",
            "/v1/attach",
            r#"{"unit": "x.service", "launcher": "web", "pid": 1}"#,
        )?,
        400,
        "invalid_body",
    )?;
    error_body(
        http("POST", "/v1/uplinks/a/drain", &" ".repeat(70 * 1024))?,
        413,
        "too_large",
    )?;
    error_body(http("GET", "/v1/reload", "")?, 405, "method_not_allowed")?;
    error_body(http("POST", "/v1/nothing", "")?, 404, "not_found")?;
    for (fields, bytes) in [(70, 0), (0, 9000)] {
        let (status, body) = oversized_head(&control, fields, bytes)?;
        assert_eq!((status, body.as_str()), (431, ""), "{fields} fields, {bytes} bytes");
    }
    // Nothing changed: both lines active, a not drained, no window.
    let s = f.status()?;
    assert!(
        s["uplinks"]
            .as_array()
            .is_some_and(|u| u.iter().all(|u| u["drained"] == false)),
        "{}",
        s["uplinks"]
    );
    assert!(s["portal_login"].is_null(), "{}", s["portal_login"]);
    wait_members(&t, Family::V4, &["wana", "wanb"], Duration::from_secs(5))?;
    Ok(())
}

fn text_of(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

/// AS-94 (FR-API-3, FR-CFG-8, FR-CFG-9, FR-MARK-4, FR-MAIL-4, §9), the
/// other answers: a rejected reload (409, FR-CFG-8's object with its
/// findings) and a stale `if_digest` (`digest_mismatch`, the digest of the
/// bytes captured) exit with 1, with and without `--json`; a digest the
/// CLI rejects is a usage error; the matching digest applies. `forget` of
/// a key in use is refused (`in_use`), of an unknown key 404. `notify-test`
/// without a channel prints its report and exits with 1. `check-config`
/// exits with 0 with only warnings and with 1 with an error, its findings
/// with FR-API-8's codes and severities. The partial reload, launch and
/// attach with each answer, the interrupted `forget uplink` and the reset's
/// entries are AS-94's cases in m11, m6, m7 and the vm suite.
#[test]
#[ignore = "needs root and network namespaces"]
fn as94_reload_forget_and_cli_answers() -> Result<()> {
    let t = build();
    let config = polywan::ipv4(&ab());
    let f = t.start_polywan(&config)?;
    f.wait_installed(&t)?;
    // A rejected reload.
    f.write_config("[[uplink]\nbroken")?;
    let out = ctl(&f, &["reload", "--json"])?;
    refused(&out, 1, "rejected")?;
    let v = printed(&out, "ReloadAnswer")?;
    assert_eq!(v["result"], "rejected");
    expect_code(&v, Code::ConfigInvalid);
    let out = ctl(&f, &["reload"])?;
    refused(&out, 1, Code::ConfigInvalid.as_str())?;
    assert!(out.stdout.is_empty(), "{}", polywan::output_text(&out));
    // A stale digest, then the matching one.
    f.write_config(&config)?;
    let out = succeeded(f.cli_config(&["check-config", "--offline", "--json"])?)?;
    let digest = printed(&out, "CheckAnswer")?["digest"]
        .as_str()
        .context("digest")?
        .to_owned();
    let stale = "0".repeat(64);
    let out = ctl(&f, &["reload", "--if-digest", &stale, "--json"])?;
    refused(&out, 1, "rejected")?;
    let v = printed(&out, "ReloadAnswer")?;
    expect_code(&v, Code::DigestMismatch);
    assert_eq!(v["digest"].as_str(), Some(digest.as_str()), "{v}");
    refused(&ctl(&f, &["reload", "--if-digest", "xyz"])?, 2, "SHA-256")?;
    let out = succeeded(ctl(&f, &["reload", "--if-digest", &digest, "--json"])?)?;
    assert_eq!(printed(&out, "ReloadAnswer")?["result"], "applied");
    // forget: in use, unknown.
    let out = ctl(&f, &["forget", "uplink", "a", "--json"])?;
    refused(&out, 1, "in_use")?;
    assert_eq!(printed(&out, "ErrorBody")?["error"]["code"], "in_use");
    let out = ctl(&f, &["forget", "uplink", "nosuch", "--json"])?;
    refused(&out, 1, "not_found")?;
    printed(&out, "ErrorBody")?;
    // notify-test without a channel.
    let out = ctl(&f, &["notify-test", "--json"])?;
    refused(&out, 1, "no notification channel")?;
    let v = printed(&out, "NotifyTestAnswer")?;
    assert_eq!(v["channels"].as_array().map(Vec::len), Some(0), "{v}");
    // check-config: warnings only, then an error.
    let candidate = f.dir.join("candidate.toml");
    std::fs::write(
        &candidate,
        "[[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n",
    )?;
    let path = candidate.display().to_string();
    let out = succeeded(f.cli(&["check-config", "--offline", "--json", "--config", &path])?)?;
    let v = printed(&out, "CheckAnswer")?;
    assert_eq!(v["result"], "accepted");
    expect_code(&v, Code::NoDefaultLines);
    assert!(
        v["findings"]
            .as_array()
            .is_some_and(|f| f.iter().all(|f| f["severity"] == "warning")),
        "{v}"
    );
    succeeded(f.cli(&["check-config", "--offline", "--config", &path])?)?;
    std::fs::write(
        &candidate,
        "[[uplink]]\nname = \"a\"\ninterface = \"wana\"\nprioriy = 1\n[uplink.ipv4]\n",
    )?;
    let out = f.cli(&["check-config", "--offline", "--json", "--config", &path])?;
    refused(&out, 1, Code::ConfigInvalid.as_str())?;
    let v = printed(&out, "CheckAnswer")?;
    assert_eq!(v["result"], "rejected");
    assert!(
        v["findings"].as_array().is_some_and(|f| f
            .iter()
            .any(|f| f["code"] == Code::ConfigInvalid.as_str() && f["severity"] == "error")),
        "{v}"
    );
    expect_code(&v, Code::ConfigInvalid);
    refused(&f.cli(&["check-config", "--offline", "--config", &path])?, 1, "invalid")?;
    Ok(())
}

/// AS-101's WireGuard-style key, in a comment of the configuration.
const AS101_KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

/// AS-101's configuration: probe targets on the internet (one written with
/// an escape), a policy to one of them, an email channel, a hook whose
/// arguments are a secret-looking token, a multiline string and a short
/// word, a comment holding a mail address and a key; `overlay` with the
/// kill switch when given.
fn as101_config(sendmail: &std::path::Path, overlay: Option<&str>) -> String {
    let health = HealthSpec::fast()
        .with("[health.ipv4]\ntargets = [\"icmp:8.8.8.8\", \"icmp:\\u0039.9.9.9\", \"icmp:1.1.1.1\"]\n");
    let mut extra = String::from("[[policy]]\nname = \"dns\"\ndestination = \"8.8.8.8/32\"\nuplink = \"a\"\n");
    let mut routing = String::new();
    if let Some(o) = overlay {
        extra += &format!("[[overlay]]\ninterface = \"{o}\"\n");
        routing += "overlay_kill_switch = true";
    }
    extra += &notify_email(sendmail, "", &["ops@example.org"], "");
    extra += "[[notify.hook]]\ncommand = [\"/bin/true\", \"--token=s3cr3t-T0ken-4711\", \"\"\"multi\nline-arg-73\"\"\", \"on\"]\nevents = [\"config_reloaded\"]\n";
    format!(
        "# Office router; contact admin@example.org, peer key {AS101_KEY}\n{}",
        polywan::config(&ab(), &[Family::V4], &health, &routing, &extra)
    )
}

/// `polywan bug-report` in the router namespace, in a UTS namespace of its
/// own whose host name is `host` (the VM's stays as it is), as root or as
/// `nobody` without groups, with this run's lock and socket.
fn bug_report(
    t: &Topology,
    f: &Polywan,
    host: &str,
    nobody: bool,
    config: &std::path::Path,
    args: &[&str],
) -> Result<std::process::Output> {
    use std::os::unix::fs::PermissionsExt;
    let bin = t.exec_dir()?.join("polywan");
    if !bin.exists() {
        std::fs::copy(polywan::daemon_bin()?, &bin)?;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755))?;
    }
    let script = format!("echo {host} > /proc/sys/kernel/hostname && exec \"$@\"");
    let mut c = t.router().command("unshare");
    c.args(["--uts", "--", "sh", "-c", &script, "sh"]);
    if nobody {
        c.args(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups"]);
    }
    c.arg(&bin)
        .arg("--lock")
        .arg(&f.lock)
        .args(["bug-report", "--config"])
        .arg(config)
        .arg("--socket")
        .arg(f.status_socket())
        .args(args);
    Ok(c.current_dir("/").output()?)
}

/// The text of the report's section `name`, its heading included.
fn report_section<'a>(report: &'a str, name: &str) -> &'a str {
    let Some(start) = report.find(&format!("== {name} ==\n")) else {
        return "";
    };
    let rest = &report[start + 1..];
    &report[start..start + 1 + rest.find("\n== ").unwrap_or(rest.len())]
}

/// FR-API-9's sections, in order.
const REPORT_SECTIONS: [&str; 10] = [
    "Report",
    "Versions",
    "Status",
    "Recent events",
    "Configuration check",
    "Configuration",
    "Interfaces",
    "Rules and routes",
    "nftables",
    "Journal",
];

/// Every section present, in order, each with a line under its heading.
fn every_section(report: &str) -> Result<()> {
    let mut at = 0;
    for name in REPORT_SECTIONS {
        let heading = format!("== {name} ==\n");
        let i = report[at..]
            .find(&heading)
            .with_context(|| format!("section {name} in order:\n{report}"))?;
        at += i + heading.len();
        anyhow::ensure!(
            report[at..].lines().next().is_some_and(|l| !l.trim().is_empty()),
            "section {name} says nothing:\n{report}"
        );
    }
    Ok(())
}

/// The fenced JSON blocks of a section, each line or block valid JSON.
fn json_blocks(section: &str) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    let mut rest = section;
    while let Some(i) = rest.find("```json\n") {
        let body = &rest[i + 8..];
        let end = body.find("\n```").context("an unterminated block")?;
        let block = &body[..end];
        match serde_json::from_str::<Value>(block) {
            Ok(v) => out.push(v),
            Err(_) => {
                for l in block.lines() {
                    out.push(serde_json::from_str(l).with_context(|| format!("not JSON: {l}"))?);
                }
            }
        }
        rest = &body[end..];
    }
    Ok(out)
}

/// The router's hardware addresses other than all-zero and broadcast.
fn router_macs(t: &Topology) -> Result<Vec<String>> {
    let links = t.router().run("ip", ["-o", "link"])?;
    let words: Vec<&str> = links.split_whitespace().collect();
    Ok(words
        .windows(2)
        .filter(|w| w[0].starts_with("link/"))
        .map(|w| w[1].to_owned())
        .filter(|m| m.len() == 17 && m != "00:00:00:00:00:00" && m != "ff:ff:ff:ff:ff:ff")
        .collect())
}

/// AS-101 (FR-API-9), as root with the daemon running (cases: a report as
/// root with the daemon running; the server name changed after its
/// finding, the old one only in the events; an existing `--output`;
/// `--output -`; `--keep-addresses`). The testbed's uplinks have
/// documentation addresses, which the report keeps: the public addresses
/// are the probe targets (one written with an escape) and a policy's
/// destination; 8.8.8.8 made an address of the router at run time gives
/// `probe_target_local`, whose summary names it, in the status and the
/// events. The host name is the overlay's interface name, so that it
/// appears in the status, the events and the interfaces, where an
/// interface name is otherwise kept. Every section present; none of the
/// seeded secrets, hook arguments, mail addresses, public addresses,
/// hardware addresses, host name or server names anywhere; private
/// addresses and interface names present; one placeholder for 8.8.8.8 in
/// the status, the events, the configuration and the rules; the JSON
/// blocks valid; mode 0600; exit 0.
#[test]
#[ignore = "needs root and network namespaces"]
fn as101_a_report_as_root_redacts_every_section() -> Result<()> {
    let t = build();
    let run: String = t
        .dir()
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("x")
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(6)
        .collect();
    let overlay = format!("wgr{run}");
    let (old, new) = (
        format!("srv1-{run}.vpn.example.net"),
        format!("srv2-{run}.vpn.example.net"),
    );
    let file = WgQuickFile::write(&overlay, &format!("{old}:51820"))?;
    let stub = Stub::new(&t, "sendmail")?;
    let f = t.start_polywan(&as101_config(&stub.path, Some(&overlay)))?;
    f.wait_installed(&t)?;
    f.wait_status(&t, "the server given by name", Duration::from_secs(10), |s| {
        finding(s, Code::WireguardEndpointName).is_some_and(|x| x.to_string().contains(&old))
    })?;
    // The server's name changes; a reload reads the file again.
    drop(file);
    let _file = WgQuickFile::write(&overlay, &format!("{new}:51820"))?;
    succeeded(f.reload_cli()?)?;
    f.wait_status(&t, "the new server name", Duration::from_secs(10), |s| {
        finding(s, Code::WireguardEndpointName).is_some_and(|x| x.to_string().contains(&new))
    })?;
    // A probe target that becomes an address of the router, and a route to
    // it in the main table (the policy's destination is an nftables rule:
    // the routes would hold no public address otherwise).
    t.router().run("ip", ["addr", "add", "8.8.8.8/32", "dev", "lo"])?;
    t.router()
        .run("ip", ["route", "add", "8.8.8.8/32", "dev", "wana", "metric", "500"])?;
    f.wait_status(&t, "the local probe target", Duration::from_secs(15), |s| {
        finding(s, Code::ProbeTargetLocal).is_some()
    })?;
    // IP tunnels with public local addresses: their link-layer address is
    // that address (4 bytes for sit, 16 for ip6tnl), which the interfaces
    // section shows as an address, so that it is redacted.
    let (sit, ip6) = (format!("sit{run}"), format!("t6{run}"));
    t.router().run(
        "ip",
        [
            "tunnel",
            "add",
            &sit,
            "mode",
            "sit",
            "local",
            "149.112.112.112",
            "remote",
            "192.0.2.250",
        ],
    )?;
    t.router().run(
        "ip",
        [
            "-6",
            "tunnel",
            "add",
            &ip6,
            "mode",
            "ip6ip6",
            "local",
            "2620:fe::fe",
            "remote",
            "2001:db8::250",
        ],
    )?;
    let s = f.status()?;
    expect_code(&s, Code::WireguardEndpointName);
    expect_code(&s, Code::ProbeTargetLocal);
    let events = f.events_json(0)?;
    assert!(
        events.iter().any(|e| e.to_string().contains(&old)),
        "the old name is in the events"
    );

    let out_path = f.dir.join("report.txt");
    let out = bug_report(
        &t,
        &f,
        &overlay,
        false,
        &f.config,
        &["--output", &out_path.display().to_string()],
    )?;
    let note = polywan::output_text(&out);
    assert!(out.status.success(), "{note}");
    assert!(
        note.contains("The report is in") && note.contains("Read it before sharing"),
        "{note}"
    );
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&out_path)?.permissions().mode() & 0o7777, 0o600);
    }
    let report = std::fs::read_to_string(&out_path)?;
    every_section(&report)?;
    let mut secrets = vec![
        "admin@example.org".to_owned(),
        AS101_KEY.to_owned(),
        "s3cr3t-T0ken-4711".to_owned(),
        "line-arg-73".to_owned(),
        "router@example.com".to_owned(),
        "ops@example.org".to_owned(),
        "8.8.8.8".to_owned(),
        "9.9.9.9".to_owned(),
        "1.1.1.1".to_owned(),
        "\\u0039".to_owned(),
        "149.112.112.112".to_owned(),
        "95:70:70:70".to_owned(),
        "2620:fe::fe".to_owned(),
        "26:20:00:fe".to_owned(),
        old.clone(),
        new.clone(),
        overlay.clone(),
        "Office router".to_owned(),
    ];
    secrets.extend(router_macs(&t)?);
    for s in &secrets {
        assert!(!report.contains(s.as_str()), "{s} in the report:\n{report}");
    }
    assert!(report.contains("192.0.2."), "documentation addresses are kept");
    let interfaces = report_section(&report, "Interfaces");
    for (name, placeholder) in [(&sit, "<ipv4-"), (&ip6, "<ipv6-")] {
        // The entry: its name's line and the indented lines below it.
        let entry: Vec<&str> = interfaces
            .lines()
            .skip_while(|l| !l.starts_with(&format!("{name}  ")))
            .enumerate()
            .take_while(|(i, l)| *i == 0 || l.starts_with("  "))
            .map(|(_, l)| l)
            .collect();
        assert!(
            entry
                .iter()
                .any(|l| l.trim_start().starts_with(&format!("tunnel address {placeholder}"))),
            "{name}:\n{interfaces}"
        );
    }
    assert!(report.contains("lan"), "interface names are kept");
    assert!(report.contains("<hostname>") && report.contains("<name-"), "{report}");
    // One placeholder for 8.8.8.8: the first target of the configuration.
    let conf = report_section(&report, "Configuration");
    let line = conf
        .lines()
        .find(|l| l.starts_with("targets = "))
        .context("the targets line")?;
    let p = &line[line.find("icmp:").context("icmp:")? + 5..];
    let p = &p[..p.find('"').context("quote")?];
    assert!(p.starts_with("<ipv4-"), "{line}");
    for name in [
        "Status",
        "Recent events",
        "Configuration",
        "Rules and routes",
        "nftables",
    ] {
        assert!(report_section(&report, name).contains(p), "{p} in {name}:\n{report}");
    }
    // The hook's arguments, the program kept.
    assert!(conf.contains("\"/bin/true\", \"<argument removed>\""), "{conf}");
    for name in ["Status", "Recent events"] {
        let blocks = json_blocks(report_section(&report, name))?;
        anyhow::ensure!(!blocks.is_empty(), "no JSON in {name}");
    }
    assert!(report_section(&report, "nftables").contains("table inet polywan"));
    assert!(report.contains("the daemon runs this configuration"));

    // An existing path is refused and left as it is.
    let before = std::fs::read(&out_path)?;
    let out = bug_report(
        &t,
        &f,
        &overlay,
        false,
        &f.config,
        &["--output", &out_path.display().to_string()],
    )?;
    assert_eq!(out.status.code(), Some(1), "{}", polywan::output_text(&out));
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
    assert_eq!(std::fs::read(&out_path)?, before);
    // To standard output, the note on standard error.
    let out = bug_report(&t, &f, &overlay, false, &f.config, &["--output", "-"])?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    every_section(&stdout)?;
    assert!(String::from_utf8_lossy(&out.stderr).contains("The report was written to standard output"));
    assert!(!stdout.contains("Read it before sharing"));
    // --keep-addresses keeps the public addresses only.
    let out = bug_report(
        &t,
        &f,
        &overlay,
        false,
        &f.config,
        &["--output", "-", "--keep-addresses"],
    )?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));
    let kept = String::from_utf8_lossy(&out.stdout);
    assert!(kept.contains("8.8.8.8"), "{kept}");
    // The escaped spelling hides only an address, kept now.
    for s in secrets
        .iter()
        .filter(|s| !s.starts_with(char::is_numeric) && s.as_str() != "\\u0039")
    {
        assert!(!kept.contains(s.as_str()), "{s} with --keep-addresses");
    }
    Ok(())
}

/// AS-101 (FR-API-9), the other cases: as an unprivileged user (the
/// journal and the nftables table denied, check-config offline, the
/// closing note asking for sudo), with the daemon stopped (the status and
/// the events saying why, exit 0), a configuration that is not valid TOML
/// (its contents left out, the error's line and column given), and the
/// configuration's line numbers matching check-config's after a multiline
/// string.
#[test]
#[ignore = "needs root and network namespaces"]
fn as101_unprivileged_stopped_and_invalid_configurations() -> Result<()> {
    let t = build();
    let host = "rpt-as101-host";
    let stub = Stub::new(&t, "sendmail")?;
    let mut f = t.start_polywan(&as101_config(&stub.path, None))?;
    f.wait_installed(&t)?;
    let secrets = [
        "s3cr3t-T0ken-4711",
        "line-arg-73",
        "ops@example.org",
        "admin@example.org",
        "8.8.8.8",
        host,
    ];
    // As nobody: what it may read, and why not the rest.
    let out = bug_report(&t, &f, host, true, &f.config, &["--output", "-"])?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));
    let report = String::from_utf8_lossy(&out.stdout).into_owned();
    every_section(&report)?;
    for s in secrets {
        assert!(!report.contains(s), "{s} in the report:\n{report}");
    }
    assert!(report.contains("run as: uid 65534"), "{report}");
    assert!(report_section(&report, "Configuration check").contains("check-config --offline"));
    // Without journald (the virtme-ng guest's init is not systemd) there
    // is no journal to be denied: the report says it has no entries.
    let journal = if std::path::Path::new("/run/systemd/journal/socket").exists() {
        "permission denied"
    } else {
        "no entries of polywan.service"
    };
    assert!(report_section(&report, "Journal").contains(journal), "{report}");
    assert!(report_section(&report, "nftables").contains("permission denied: run it with sudo"));
    assert!(
        !json_blocks(report_section(&report, "Status"))?.is_empty(),
        "the status socket serves everyone"
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("sudo"));

    // The daemon stopped.
    f.stop()?;
    let out = bug_report(&t, &f, host, false, &f.config, &["--output", "-"])?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));
    let report = String::from_utf8_lossy(&out.stdout).into_owned();
    every_section(&report)?;
    for name in ["Status", "Recent events"] {
        assert!(
            report_section(&report, name).contains("is not answering"),
            "{name}:\n{report}"
        );
    }
    assert!(report.contains("which configuration the daemon runs is unknown"));

    // Not valid TOML: the contents left out.
    let broken = f.dir.join("broken.toml");
    std::fs::write(&broken, "[[uplink]\nname = \"s3cr3t-in-a-broken-file\"\n")?;
    let out = bug_report(&t, &f, host, false, &broken, &["--output", "-"])?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));
    let report = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(!report.contains("s3cr3t-in-a-broken-file"), "{report}");
    assert!(
        report_section(&report, "Configuration").contains("not valid TOML (line 1, column"),
        "{report}"
    );
    expect_code_in_log(report_section(&report, "Configuration check"), Code::ConfigInvalid);

    // Line numbers after a multiline string: check-config's line holds
    // the key in the configuration section.
    let candidate = f.dir.join("candidate.toml");
    let text = std::fs::read_to_string(&f.config)?.replacen(
        "events = [\"config_reloaded\"]\n",
        "events = [\"config_reloaded\"]\nprioriy = 1\n",
        1,
    );
    anyhow::ensure!(text.contains("prioriy"), "the candidate");
    std::fs::write(&candidate, &text)?;
    let n = text[..text.find("prioriy").context("prioriy")?].matches('\n').count() + 1;
    anyhow::ensure!(
        text[..text.find("prioriy").unwrap_or(0)].contains("\"\"\"multi\nline-arg-73\"\"\""),
        "a multiline string before the key"
    );
    let out = bug_report(&t, &f, host, false, &candidate, &["--output", "-"])?;
    assert!(out.status.success(), "{}", polywan::output_text(&out));
    let report = String::from_utf8_lossy(&out.stdout).into_owned();
    let check = report_section(&report, "Configuration check");
    assert!(
        check.contains(&format!("line {n}, key <unknown key>")),
        "line {n}:\n{check}"
    );
    let conf = report_section(&report, "Configuration");
    let body = &conf[conf.find("```toml\n").context("the file")? + 8..];
    assert_eq!(body.lines().nth(n - 1), Some("prioriy = 1"), "{conf}");
    Ok(())
}
