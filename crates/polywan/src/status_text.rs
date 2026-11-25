//! The human form of `polywan status` (§9, FR-API-6, FR-API-7): the
//! summary line; the active `degraded` and `warning` findings, grouped
//! under the reduced feature they concern; the paths, the uplinks and the
//! selections; the sections the configuration uses (overlays, VPN
//! default, kill switch, portal-login window, groups, notifications); the
//! `info` findings last, then where each code is explained when any
//! finding is shown. `--details` adds each finding's detail and the
//! other sections (bindings, offload, UDP recovery, incidents).
//!
//! It reads the document as JSON, so that a client tolerates fields and
//! values it does not know (FR-API-5).

use std::fmt::Write as _;
use std::time::SystemTime;

use serde_json::Value;

/// Prints the status document `s` in its human form, ages counted to `now`.
pub fn print(s: &Value, details: bool, now: SystemTime) {
    crate::say!("{}", render(s, details, now).trim_end());
}

/// A string field, empty when absent.
fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

/// The entries of a list, bounded (`{entries, omitted}`) or plain.
fn entries(v: &Value) -> &[Value] {
    v.get("entries").unwrap_or(v).as_array().map_or(&[][..], Vec::as_slice)
}

/// How many entries a bounded list left out.
fn omitted(v: &Value) -> u64 {
    v["omitted"].as_u64().unwrap_or(0)
}

/// How many entries a bounded list has in all.
fn total(v: &Value) -> u64 {
    entries(v).len() as u64 + omitted(v)
}

/// A word of the document in plain words (`udp_recovery`: `udp recovery`).
fn words(v: &Value) -> String {
    plain(text(v))
}

/// [`words`] of a string already read.
fn plain(s: &str) -> String {
    s.replace('_', " ")
}

/// The words of a list of strings, joined with `, `.
fn list(v: &Value) -> String {
    entries(v).iter().map(text).collect::<Vec<_>>().join(", ")
}

/// `since T (AGE ago)`, the age when it can be computed.
fn since(v: &Value, now: SystemTime) -> String {
    let t = text(v);
    match crate::events::parse_rfc3339(t).and_then(|at| now.duration_since(at).ok()) {
        Some(age) => format!("since {t} ({} ago)", age_text(age.as_secs())),
        None if t.is_empty() => String::new(),
        None => format!("since {t}"),
    }
}

/// An age in the largest units that keep it short.
fn age_text(s: u64) -> String {
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min", s / 60),
        3600..86_400 => format!("{} h {} min", s / 3600, s % 3600 / 60),
        _ => format!("{} d {} h", s / 86_400, s % 86_400 / 3600),
    }
}

pub(crate) fn render(s: &Value, details: bool, now: SystemTime) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "{}", text(&s["status"]["summary"]));
    let d = &s["daemon"];
    let _ = writeln!(
        o,
        "polywan {}, up {}, {} mode, configuration {} (generation desired {}, applied {})",
        text(&d["version"]),
        age_text(d["uptime_seconds"].as_u64().unwrap_or(0)),
        text(&d["mode"]),
        text(&d["config_digest"]).get(..12).unwrap_or(""),
        d["generation"]["desired"],
        d["generation"]["applied"]
    );
    if let r @ Value::Object(_) = &d["last_reload"] {
        let _ = writeln!(o, "last reload: {} at {}", text(&r["result"]), text(&r["at"]));
    }
    let findings = entries(&s["findings"]);
    let finding = |o: &mut String, f: &Value, indent: &str| {
        let _ = writeln!(
            o,
            "{indent}{}: {} ({}, {})",
            text(&f["severity"]),
            text(&f["summary"]),
            text(&f["code"]),
            since(&f["since"], now)
        );
        if details {
            for l in text(&f["detail"]).lines() {
                let _ = writeln!(o, "{indent}    {l}");
            }
        }
    };
    let shown = |f: &&Value| matches!(text(&f["severity"]), "degraded" | "warning");
    // FR-API-7: the reduced features right after the summary line, each
    // with its findings and since when.
    let reduced = entries(&s["features"]["reduced"]);
    for feature in reduced {
        let name = text(feature);
        let _ = writeln!(
            o,
            "reduced: {} {}",
            words(feature),
            since(&s["features"][name]["since"], now)
        );
        for f in findings.iter().filter(shown).filter(|f| text(&f["feature"]) == name) {
            finding(&mut o, f, "  ");
        }
    }
    // The other degraded and warning findings.
    let others: Vec<&Value> = findings
        .iter()
        .filter(shown)
        .filter(|f| !reduced.iter().any(|r| text(r) == text(&f["feature"])))
        .collect();
    if !others.is_empty() {
        let _ = writeln!(o, "findings:");
        for f in others {
            finding(&mut o, f, "  ");
        }
    }
    if omitted(&s["findings"]) > 0 {
        let _ = writeln!(
            o,
            "  ({} more findings not listed; polywan status --json counts them per code)",
            omitted(&s["findings"])
        );
    }
    paths(&mut o, s, now);
    for u in entries(&s["uplinks"]) {
        let mut l = format!("uplink {}", text(&u["name"]));
        match &u["device"] {
            dev @ Value::Object(_) => {
                let _ = write!(l, ": device {}", text(&dev["name"]));
            }
            _ => {
                let _ = write!(l, ": no device ({})", words(&u["unmatched"]));
            }
        }
        if u["drained"] == true {
            l += ", drained";
        }
        let _ = writeln!(o, "{l}");
    }
    for sel in entries(&s["selections"]) {
        let Some(families) = sel["families"].as_object() else {
            continue;
        };
        for (family, f) in families {
            let what = match text(&f["reason"]) {
                "empty" => format!("empty: {}", list(&f["when_empty"])),
                reason => format!("tier {}: {} ({})", f["tier"], list(&f["members"]), plain(reason)),
            };
            let _ = writeln!(o, "selection {} {family}: {what}", text(&sel["key"]));
        }
    }
    overlays(&mut o, s);
    vpn_default(&mut o, s);
    kill_switch(&mut o, s, details);
    portal_login(&mut o, s);
    groups(&mut o, s);
    notifications(&mut o, s);
    if details {
        bindings(&mut o, s);
        offload(&mut o, s);
        udp_recovery(&mut o, s);
        incidents(&mut o, s);
    }
    // `info` findings last, then where each code is explained.
    for f in findings.iter().filter(|f| text(&f["severity"]) == "info") {
        finding(&mut o, f, "");
    }
    if !findings.is_empty() {
        let _ = writeln!(o, "Each code is explained at {}", crate::cli::codes_documentation());
    }
    o
}

/// Every path: its health and reason, readiness, active set, role and
/// cadence, the age of its last round, its measurements.
fn paths(o: &mut String, s: &Value, now: SystemTime) {
    for p in entries(&s["paths"]) {
        let mut l = format!(
            "path {}/{}: {} ({}) {}, ",
            text(&p["uplink"]),
            text(&p["family"]),
            text(&p["state"]),
            words(&p["reason"]),
            since(&p["since"], now)
        );
        if p["ready"] == true {
            l += "ready";
        } else {
            let _ = write!(l, "not ready ({})", words(&p["readiness_reason"]));
        }
        l += if p["active"] == true {
            ", active"
        } else {
            ", not active"
        };
        let probing = &p["probing"];
        if let Some(role) = probing["role"].as_str() {
            let _ = write!(l, ", {}", plain(role));
        }
        if let Some(cadence) = probing["cadence"].as_str() {
            let _ = write!(l, ", {cadence} cadence");
        }
        let age = probing["last_round"]
            .as_str()
            .and_then(crate::events::parse_rfc3339)
            .and_then(|t| now.duration_since(t).ok());
        if let Some(age) = age {
            let _ = write!(l, ", last round {} ago", age_text(age.as_secs()));
        }
        if let Some(src) = p["source"].as_str() {
            let _ = write!(l, ", source {src}");
        }
        if let Some(gw) = p["gateway"].as_str() {
            let _ = write!(l, " via {gw}");
        }
        let st = &p["statistics"];
        if let Some(rtt) = st["rtt_seconds"].as_f64() {
            let _ = write!(l, ", rtt {:.1} ms", rtt * 1000.0);
        }
        if let Some(j) = st["jitter_seconds"].as_f64() {
            let _ = write!(l, ", jitter {:.1} ms", j * 1000.0);
        }
        if let Some(loss) = st["loss"].as_f64() {
            let _ = write!(l, ", loss {:.0}%", loss * 100.0);
        }
        let _ = writeln!(o, "{l}");
    }
}

fn overlays(o: &mut String, s: &Value) {
    for v in entries(&s["overlays"]) {
        let mut l = format!("overlay {}", text(&v["interface"]));
        if let Some(t) = v["type"].as_str() {
            let _ = write!(l, " ({t})");
        }
        match text(&v["derivation"]) {
            "derived" => {
                let _ = write!(l, ": derived, transport {}", text(&v["selector"]));
            }
            other => {
                let _ = write!(l, ": {}", plain(other));
                if let Some(f) = v["finding"].as_str() {
                    let _ = write!(l, " ({f})");
                }
            }
        }
        if let Some(families) = v["families"].as_object() {
            for (family, f) in families {
                let _ = write!(
                    l,
                    "; {family} coverage {}, default route {}",
                    words(&f["coverage"]),
                    words(&f["default_route"])
                );
            }
        }
        if let Some(k) = v["waiting"].as_str() {
            let _ = write!(l, "; {}", plain(k));
        }
        let _ = writeln!(o, "{l}");
    }
}

fn vpn_default(o: &mut String, s: &Value) {
    let Some(families) = s["vpn_default"].as_object() else {
        return;
    };
    for (family, v) in families {
        match text(&v["state"]) {
            "none" => {}
            "in_use" => {
                let _ = writeln!(
                    o,
                    "vpn default {family}: in use through {} ({})",
                    text(&v["interface"]),
                    list(&v["prefixes"])
                );
            }
            state => {
                let _ = writeln!(o, "vpn default {family}: {} ({})", plain(state), list(&v["findings"]));
            }
        }
    }
}

fn kill_switch(o: &mut String, s: &Value, details: bool) {
    let k = &s["kill_switch"];
    if k["state"] != "on" {
        return;
    }
    let mut l = "kill switch on".to_owned();
    if let Some(stages) = k["stages"].as_object() {
        // FR-KS-2's order, then any stage this client does not know.
        let known = ["forward", "output", "final"];
        let counts: Vec<String> = known
            .iter()
            .filter_map(|n| stages.get(*n).map(|c| format!("{n} {c}")))
            .chain(
                stages
                    .iter()
                    .filter(|(n, _)| !known.contains(&n.as_str()))
                    .map(|(n, c)| format!("{n} {c}")),
            )
            .collect();
        let _ = write!(l, ", packets rejected: {}", counts.join(", "));
    }
    if total(&k["blocked"]) > 0 {
        let _ = write!(l, ", {} destinations blocked", total(&k["blocked"]));
    }
    let _ = writeln!(o, "{l}");
    if let w @ Value::Object(_) = &k["portal_login"] {
        let _ = writeln!(
            o,
            "  direct traffic through {} allowed for the portal-login window until {}",
            text(&w["uplink"]),
            text(&w["until"])
        );
    }
    for b in entries(&k["bootstrap"]) {
        let _ = writeln!(
            o,
            "  bootstrap window of {}: {}",
            text(&b["overlay"]),
            words(&b["state"])
        );
    }
    if let t @ Value::Object(_) = &k["tailscale"] {
        let _ = writeln!(
            o,
            "  tailscale {}: {}, {} packets of tailscaled rejected",
            text(&t["overlay"]),
            text(&t["state"]),
            t["rejected"]
        );
    }
    if details {
        for b in entries(&k["blocked"]) {
            let _ = writeln!(
                o,
                "  blocked {} {}{} through {} ({} packets, last {}){}",
                text(&b["protocol"]),
                text(&b["address"]),
                b["port"].as_u64().map(|p| format!(" port {p}")).unwrap_or_default(),
                text(&b["uplink"]),
                b["packets"],
                text(&b["last"]),
                b["by"].as_str().map(|p| format!(", by {p}")).unwrap_or_default()
            );
        }
    }
}

fn portal_login(o: &mut String, s: &Value) {
    let w @ Value::Object(_) = &s["portal_login"] else {
        return;
    };
    let mut l = format!(
        "portal-login window on {} until {}",
        text(&w["uplink"]),
        text(&w["end"])
    );
    let routed = list(&w["routed"]);
    if !routed.is_empty() {
        let _ = write!(l, ", routing {routed}");
    }
    for f in entries(&w["suspended"]) {
        let _ = write!(l, ", {} suspended ({})", text(&f["family"]), words(&f["reason"]));
    }
    if let Some(d) = w["direct_traffic"].as_str() {
        let _ = write!(l, "; {d}");
    }
    let _ = writeln!(o, "{l}");
}

fn groups(o: &mut String, s: &Value) {
    let g = &s["groups"];
    let configured = entries(&g["groups"]);
    let services = entries(&g["services"]);
    if configured.is_empty() && services.is_empty() {
        return;
    }
    let a = &g["availability"];
    let mut l = format!("groups {}", words(&a["state"]));
    if let Some(r) = a["reason"].as_str() {
        let _ = write!(l, " ({r})");
    }
    let _ = writeln!(o, "{l}");
    for group in configured {
        let mut l = format!(
            "  group {}: {} attached",
            text(&group["key"]),
            total(&group["attached"])
        );
        for (what, n) in [
            ("pending", total(&group["pending"])),
            ("failed", total(&group["failed"])),
        ] {
            if n > 0 {
                let _ = write!(l, ", {n} {what}");
            }
        }
        // FR-GRP-1's precedence: what a slice's or service's policy covers.
        let covered = entries(&group["covered"]);
        if let Some(first) = covered.first() {
            let _ = write!(
                l,
                ", {} covered by {}, not attached",
                total(&group["covered"]),
                text(&first["by"])
            );
        }
        let _ = writeln!(o, "{l}");
    }
    for svc in services {
        let mut l = format!(
            "  service {}: {}, handshake {}",
            text(&svc["unit"]),
            words(&svc["attachment"]),
            words(&svc["handshake"])
        );
        if let Some(r) = svc["reason"].as_str() {
            let _ = write!(l, " ({})", plain(r));
        }
        let _ = writeln!(o, "{l}");
    }
}

fn notifications(o: &mut String, s: &Value) {
    let n = &s["notifications"];
    if let e @ Value::Object(_) = &n["email"] {
        let mut l = format!("email: {} delayed", e["delayed"]);
        if let Some(t) = e["failing_since"].as_str() {
            let _ = write!(l, ", failing since {t}");
        }
        if e["state_persisted"] == false {
            l += ", state not persisted";
        }
        let _ = writeln!(o, "{l}");
    }
    if let out @ Value::Object(_) = &n["outage"] {
        let _ = writeln!(
            o,
            "outage since {}, paths down: {}",
            text(&out["start"]),
            list(&out["down"])
        );
    }
    if let Some(dropped) = n["dropped"].as_object() {
        for (notifier, count) in dropped.iter().filter(|(_, c)| c.as_u64() > Some(0)) {
            let _ = writeln!(o, "notifier {notifier}: {count} events dropped");
        }
    }
}

fn bindings(o: &mut String, s: &Value) {
    for k in entries(&s["bindings"]["kinds"]) {
        let _ = writeln!(
            o,
            "bindings {}: {} used, {} reserved, {} free",
            text(&k["kind"]),
            k["used"],
            k["reserved"],
            k["free"]
        );
        for key in entries(&k["keys"]) {
            let reserved = if key["in_use"] == true { "" } else { " (reserved)" };
            let _ = writeln!(o, "  {} = {}{reserved}", text(&key["key"]), key["number"]);
        }
    }
    for c in entries(&s["bindings"]["pending_clears"]) {
        let _ = writeln!(
            o,
            "  label clear of uplink {} (number {}) pending since {}",
            text(&c["uplink"]),
            c["number"],
            text(&c["since"])
        );
    }
}

fn offload(o: &mut String, s: &Value) {
    let f = &s["offload"];
    let mut l = format!("offload {}", text(&f["state"]));
    if let Some(r) = f["reason"].as_str() {
        let _ = write!(l, " ({})", plain(r));
    }
    let reasons: Vec<&str> = entries(&f["reasons"]).iter().map(|r| text(&r["code"])).collect();
    if !reasons.is_empty() {
        let _ = write!(l, ": {}", reasons.join(", "));
    }
    let _ = writeln!(o, "{l}");
    if let t @ Value::Object(_) = &f["flowtable"] {
        let _ = writeln!(
            o,
            "  flowtable: {} connections, {} packets, {} bytes",
            t["connections"], t["packets"], t["bytes"]
        );
    }
    if let last @ Value::Object(_) = &f["retirements"]["last"] {
        let failed = if last["succeeded"] == false { ", failed" } else { "" };
        let _ = writeln!(
            o,
            "  last retirement: {} at {}{failed}",
            text(&last["cause"]),
            text(&last["at"])
        );
    }
}

fn udp_recovery(o: &mut String, s: &Value) {
    let u = &s["udp_recovery"];
    let mut l = format!("udp recovery {}", text(&u["state"]));
    if let Some(r) = u["reason"].as_str() {
        let _ = write!(l, " ({})", plain(r));
    }
    let _ = writeln!(o, "{l}");
    for r in entries(&u["refused"]) {
        let _ = writeln!(
            o,
            "  {} {}: {} accelerated entries awaiting a retry",
            text(&r["uplink"]),
            text(&r["family"]),
            r["entries"]
        );
    }
}

fn incidents(o: &mut String, s: &Value) {
    let i = &s["findings"]["incidents"];
    if entries(i).is_empty() {
        return;
    }
    let _ = writeln!(o, "incidents (degraded findings that ended):");
    for e in entries(i) {
        let _ = writeln!(
            o,
            "  {} ({}): {} times, first {}, last {}",
            text(&e["summary"]),
            text(&e["code"]),
            e["count"],
            text(&e["first"]),
            text(&e["last"])
        );
    }
    if omitted(i) > 0 {
        let _ = writeln!(o, "  ({} older incidents not listed)", omitted(i));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn document() -> Value {
        json!({
            "daemon": {"version": "2.1.0", "uptime_seconds": 3720, "mode": "router",
                "config_digest": "0123456789abcdef", "generation": {"desired": 4, "applied": 4},
                "last_reload": null},
            "status": {"state": "degraded", "summary": "degraded: kill switch compromised; ipv4: a, b"},
            "features": {"reduced": ["kill_switch"],
                "kill_switch": {"state": "reduced", "codes": ["kill_switch_compromised"], "since": "2026-11-14T10:00:00.000Z"}},
            "findings": {"entries": [
                {"code": "kill_switch_compromised", "severity": "degraded", "feature": "kill_switch",
                 "summary": "kill switch compromised", "detail": "Remove the rule.\nWhy: it accepts.", "since": "2026-11-14T10:00:00.000Z"},
                {"code": "sysctl_differs", "severity": "warning", "feature": null,
                 "summary": "rp_filter differs", "detail": "Set it.", "since": "2026-11-14T10:00:00.000Z"},
                {"code": "portal_detected", "severity": "info", "feature": null,
                 "summary": "wifi is behind a login page", "detail": "Run polywan portal-login wifi.", "since": "2026-11-14T10:00:00.000Z"}
            ], "omitted": 0, "incidents": {"entries": [
                {"code": "apply_failed", "summary": "applying failed", "count": 2, "first": "a", "last": "b"}], "omitted": 0}},
            "paths": [
                {"uplink": "a", "family": "ipv4", "state": "up", "reason": "probes_recovered", "since": "2026-11-14T10:00:00.000Z",
                 "ready": true, "active": true, "probing": {"role": "in_use", "cadence": "normal", "last_round": "2026-11-14T10:59:58.000Z"},
                 "statistics": {"rtt_seconds": 0.0123, "loss": 0.0}},
                {"uplink": "b", "family": "ipv4", "state": "down", "reason": "carrier_lost", "since": "2026-11-14T10:00:00.000Z",
                 "ready": false, "readiness_reason": "carrier_lost", "active": false, "probing": {}, "statistics": {}}
            ],
            "uplinks": [{"name": "a", "device": {"name": "wana"}, "drained": false},
                        {"name": "b", "device": null, "unmatched": "no_device", "drained": true}],
            "selections": [{"key": "fast", "number": 1, "families": {"ipv4": {"reason": "healthy", "tier": 1, "members": ["a"]}}}],
            "overlays": [],
            "vpn_default": {"ipv4": {"state": "none"}},
            "kill_switch": {"state": "on", "stages": {"forward": 3, "output": 0, "final": 1}, "blocked": {"entries": [], "omitted": 0}},
            "offload": {"state": "inactive", "reason": "off", "reasons": {"entries": [], "omitted": 0}, "retirements": {"last": null}},
            "udp_recovery": {"state": "active", "refused": []},
            "portal_login": null,
            "groups": {"availability": {"state": "not_tested"}, "groups": [], "services": {"entries": [], "omitted": 0}},
            "bindings": {"kinds": [{"kind": "uplink", "used": 2, "reserved": 0, "free": 61,
                "keys": [{"key": "a", "number": 1, "in_use": true}]}], "pending_clears": []},
            "notifications": {"email": null, "outage": null, "dropped": {}}
        })
    }

    fn now() -> SystemTime {
        crate::events::parse_rfc3339("2026-11-14T11:00:00.000Z").unwrap()
    }

    /// FR-API-5: fields the document leaves out (optional ones, or those of
    /// another version) are tolerated: email working, without
    /// `failing_since` (AS-101 found the human form panicking there), and
    /// every object the form reads present with no field at all.
    #[test]
    fn absent_fields_are_tolerated() {
        let mut d = document();
        d["notifications"]["email"] = json!({"delayed": 0, "last_attempt_failed": false, "state_persisted": true});
        let t = render(&d, true, now());
        assert!(t.contains("email: 0 delayed\n"), "{t}");
        for (path, value) in [
            ("/daemon/last_reload", json!({})),
            ("/uplinks/0/device", json!({})),
            ("/kill_switch/portal_login", json!({})),
            ("/kill_switch/tailscale", json!({})),
            ("/portal_login", json!({})),
            ("/notifications/email", json!({})),
            ("/notifications/outage", json!({})),
            ("/offload/flowtable", json!({})),
            ("/offload/retirements/last", json!({})),
        ] {
            let mut d = document();
            let (parent, key) = path.rsplit_once('/').unwrap_or_default();
            match d.pointer_mut(parent).unwrap_or_else(|| panic!("{path}")) {
                Value::Object(o) => {
                    o.insert(key.to_owned(), value);
                }
                Value::Array(a) => a[key.parse::<usize>().unwrap_or_default()] = value,
                other => panic!("{path}: {other}"),
            }
            render(&d, true, now());
        }
    }

    /// §9: the summary line first, the reduced feature with its finding,
    /// the other warnings, the paths with readiness and active set, the
    /// sections the configuration uses, the info findings last, then where
    /// each code is explained; the
    /// details and the other sections only with `--details`.
    #[test]
    fn the_human_form_follows_section_9() {
        let t = render(&document(), false, now());
        let at = |needle: &str| t.find(needle).unwrap_or_else(|| panic!("{needle:?} missing in\n{t}"));
        assert!(t.starts_with("degraded: kill switch compromised; ipv4: a, b\n"), "{t}");
        assert!(at("reduced: kill switch since") < at("  degraded: kill switch compromised (kill_switch_compromised"));
        assert!(at("findings:\n  warning: rp_filter differs") > at("reduced: kill switch"));
        assert!(
            t.contains("path a/ipv4: up (probes recovered) since 2026-11-14T10:00:00.000Z (1 h 0 min ago), ready, active, in use, normal cadence, last round 2 s ago"),
            "{t}"
        );
        assert!(t.contains("not ready (carrier lost), not active"), "{t}");
        assert!(t.contains("uplink b: no device (no device), drained"), "{t}");
        assert!(t.contains("selection fast ipv4: tier 1: a (healthy)"), "{t}");
        assert!(
            at("kill switch on, packets rejected: forward 3, output 0, final 1")
                < at("info: wifi is behind a login page")
        );
        let mut last = t.trim_end().lines().rev();
        assert!(
            last.next().unwrap().starts_with("Each code is explained at https://"),
            "{t}"
        );
        assert!(last.next().unwrap().starts_with("info: "), "{t}");
        for absent in [
            "Remove the rule.",
            "bindings uplink",
            "incidents",
            "groups",
            "email",
            "vpn default",
        ] {
            assert!(!t.contains(absent), "{absent:?} in\n{t}");
        }
        let d = render(&document(), true, now());
        for needle in [
            "      Remove the rule.\n      Why: it accepts.",
            "bindings uplink: 2 used, 0 reserved, 61 free",
            "offload inactive (off)",
            "udp recovery active",
            "applying failed (apply_failed): 2 times",
        ] {
            assert!(d.contains(needle), "{needle:?} missing in\n{d}");
        }
        assert!(d.find("incidents").unwrap() < d.find("info: wifi").unwrap(), "{d}");
    }
    /// AS-105, FR-GRP-1's precedence: a group's control groups that a
    /// `unit` group covers are counted on its line, with the group that
    /// covers them.
    #[test]
    fn as105_covered_control_groups_are_shown_on_their_groups_line() {
        let mut d = document();
        d["groups"]["groups"] = json!([
            {"key": "unit:user.slice", "number": 1, "unit": "user.slice",
             "attached": {"entries": [{"cgroup": "/user.slice"}], "omitted": 0},
             "pending": {"entries": [], "omitted": 0}, "failed": {"entries": [], "omitted": 0},
             "covered": {"entries": [], "omitted": 0}},
            {"key": "application:org.chromium.Chromium", "number": 2,
             "attached": {"entries": [], "omitted": 0},
             "pending": {"entries": [], "omitted": 0}, "failed": {"entries": [], "omitted": 0},
             "covered": {"entries": [{"cgroup": "/user.slice/x.scope", "by": "unit:user.slice"}], "omitted": 1}}
        ]);
        let t = render(&d, true, now());
        assert!(t.contains("  group unit:user.slice: 1 attached\n"), "{t}");
        assert!(
            t.contains(
                "  group application:org.chromium.Chromium: 0 attached, 2 covered by unit:user.slice, not attached\n"
            ),
            "{t}"
        );
    }
}
