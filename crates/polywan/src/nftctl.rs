//! Running `nft` (IMPL-3): atomic application with a deadline and bounded
//! stderr capture, JSON listings and their normalisation (FR-REC-6).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use ipnet::IpNet;

use crate::model::Family;
use crate::nft::{self, TABLE};

pub const DEADLINE: Duration = Duration::from_secs(10);

/// How long the pid of an `nft` child stays recognised as PolyWAN's after
/// its start: longer than [`DEADLINE`], so that every transaction it
/// committed is attributed to it (FR-OFL-5, design note 7 D10).
const OWN_FOR: Duration = Duration::from_secs(60);

/// The pids of PolyWAN's recent `nft` children, with their start.
static OWN: std::sync::Mutex<Vec<(u32, std::time::Instant)>> = std::sync::Mutex::new(Vec::new());

/// Records an `nft` child before it can commit anything: it reads its
/// transaction from the standard input written after this.
fn own(pid: u32) {
    let now = std::time::Instant::now();
    if let Ok(mut v) = OWN.lock() {
        v.retain(|(_, t)| now.duration_since(*t) < OWN_FOR);
        v.push((pid, now));
    }
}

/// Where PolyWAN's ended `nft` children go (the Observer, PK7-D15).
static RETIRE: std::sync::OnceLock<tokio::sync::mpsc::UnboundedSender<u32>> = std::sync::OnceLock::new();

/// The ended `nft` children, from now on: the Observer forwards their
/// transactions, then the State forgets them ([`retire`]). Without a
/// receiver (the CLI) they are forgotten after [`OWN_FOR`].
pub fn retirements() -> tokio::sync::mpsc::UnboundedReceiver<u32> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let _ = RETIRE.set(tx);
    rx
}

/// Forgets an ended `nft` child, whose transactions were attributed.
pub fn retire(pid: u32) {
    if let Ok(mut v) = OWN.lock() {
        v.retain(|(p, _)| *p != pid);
    }
}

/// Whether a transaction committed by the process `pid` (initial pid
/// namespace) through the netlink port `port` (assigned from the process
/// id in its own pid namespace, which is the id PolyWAN knows its children
/// by when it runs in a container) is one of PolyWAN's recent `nft`
/// children's (FR-OFL-5, FR-KS-8). A child is forgotten once its
/// transaction is observed, so that a later process with a reused id is
/// never taken for it (PK7-D15).
pub fn is_own(port: u32, pid: u32) -> bool {
    let now = std::time::Instant::now();
    let Ok(mut v) = OWN.lock() else { return false };
    v.retain(|(_, t)| now.duration_since(*t) < OWN_FOR);
    match v.iter().position(|(p, _)| *p == pid || *p == port) {
        Some(i) => {
            v.remove(i);
            true
        }
        None => false,
    }
}

/// Runs `nft` with arguments and optional standard input; returns stdout.
/// The binary's trust is verified right before each execution (FR-CFG-5).
pub async fn run(nft: &Path, args: &[&str], input: Option<&str>) -> Result<String, String> {
    let trust = crate::checks::executable(nft, "firewall.nft_path");
    if trust.has_errors() {
        return Err(trust.errors().join("; "));
    }
    let mut child = Command::new(nft)
        .args(args)
        // IMPL-10: only the daemon notifies systemd.
        .env_remove(crate::sdnotify::VARIABLE)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("cannot run {}: {e}", nft.display()))?;
    let child_pid = child.id();
    if let Some(pid) = child_pid {
        own(pid);
    }
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let work = async {
        if let (Some(mut i), Some(text)) = (stdin.take(), input) {
            i.write_all(text.as_bytes())
                .await
                .map_err(|e| format!("writing to nft: {e}"))?;
        }
        let mut out = Vec::new();
        let mut err = crate::subprocess::Captured::default();
        let read_out = async {
            if let Some(o) = stdout.as_mut() {
                let _ = o.read_to_end(&mut out).await;
            }
        };
        // Drained to its end, the first 64 KiB kept: a verbose nft never
        // blocks on a full pipe until the deadline.
        let read_err = async {
            crate::subprocess::drain(stderr.take(), &mut err).await;
        };
        tokio::join!(read_out, read_err);
        let status = child.wait().await.map_err(|e| format!("waiting for nft: {e}"))?;
        Ok::<_, String>((status, out, err.data))
    };
    let outcome = tokio::time::timeout(DEADLINE, work).await;
    if let (Some(pid), Some(tx)) = (child_pid, RETIRE.get()) {
        let _ = tx.send(pid);
    }
    match outcome {
        Err(_) => Err(format!("nft did not finish within {} s", DEADLINE.as_secs())),
        Ok(Err(e)) => Err(e),
        Ok(Ok((status, out, err))) if status.success() => {
            let _ = err;
            Ok(String::from_utf8_lossy(&out).into_owned())
        }
        Ok(Ok((status, _, err))) => Err(format!(
            "nft failed ({status}): {}",
            String::from_utf8_lossy(&err).trim()
        )),
    }
}

/// Applies a transaction (`nft -f -`).
pub async fn apply(nft: &Path, transaction: &str) -> Result<(), String> {
    run(nft, &["-f", "-"], Some(transaction)).await.map(|_| ())
}

/// A listing of PolyWAN's table, split for the comparisons of FR-REC-6:
/// the structure, compared with the listing recorded after the last
/// replacement, and the elements of the runtime sets, compared with the
/// desired elements (design D10).
#[derive(Clone, Debug, PartialEq)]
pub struct Listing {
    pub structure: Value,
    pub elements: BTreeMap<String, Vec<Value>>,
}

/// The normalised listing of PolyWAN's table, `None` if it does not exist.
pub async fn table(nft: &Path) -> Result<Option<Listing>, String> {
    match run(nft, &["-j", "list", "table", "inet", TABLE], None).await {
        Ok(text) => {
            let v: Value = serde_json::from_str(&text).map_err(|e| format!("nft JSON: {e}"))?;
            Ok(Some(split(normalize(v))))
        }
        Err(e) if e.contains("No such file or directory") || e.contains("does not exist") => Ok(None),
        Err(e) => Err(e),
    }
}

/// The JSON listing of the flowtables only (FR-CT-2 runtime inspection): the
/// same objects as in the ruleset, without dumping large sets.
pub async fn flowtables(nft: &Path) -> Result<Value, String> {
    json(nft, &["-j", "list", "flowtables"]).await
}

/// The JSON listing of the whole ruleset without the sets' elements
/// (read-only checks of the rules).
pub async fn ruleset(nft: &Path) -> Result<Value, String> {
    json(nft, &["-j", "-t", "list", "ruleset"]).await
}

/// The JSON listing of PolyWAN's named counters (FR-FW-7, FR-KS-6).
pub async fn counters(nft: &Path) -> Result<Value, String> {
    json(nft, &["-j", "list", "counters", "table", "inet", TABLE]).await
}

/// The JSON listing of every chain, without rules (FR-FW-7).
pub async fn chains(nft: &Path) -> Result<Value, String> {
    json(nft, &["-j", "list", "chains"]).await
}

async fn json(nft: &Path, args: &[&str]) -> Result<Value, String> {
    let text = run(nft, args, None).await?;
    serde_json::from_str(&text).map_err(|e| format!("nft JSON: {e}"))
}

/// Removes the `metainfo` object and every `handle` (S2 F9) and zeroes the
/// counters (FR-REC-6): the listing of an identical table then compares
/// equal across replacements and while traffic flows.
pub fn normalize(mut v: Value) -> Value {
    fn strip(v: &mut Value) {
        match v {
            Value::Object(m) => {
                m.remove("handle");
                if let Some(Value::Object(c)) = m.get_mut("counter") {
                    for k in ["packets", "bytes"] {
                        if let Some(x) = c.get_mut(k) {
                            *x = Value::from(0);
                        }
                    }
                }
                for x in m.values_mut() {
                    strip(x);
                }
            }
            Value::Array(a) => {
                a.retain(|x| x.get("metainfo").is_none());
                for x in a {
                    strip(x);
                }
            }
            _ => {}
        }
    }
    strip(&mut v);
    v
}

/// Moves the elements of the runtime sets (FR-FW-5) out of the structure.
pub fn split(mut v: Value) -> Listing {
    let mut elements = BTreeMap::new();
    for o in v
        .get_mut("nftables")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        let Some(Value::Object(set)) = o.get_mut("set") else {
            continue;
        };
        let Some(name) = set.get("name").and_then(Value::as_str).map(str::to_owned) else {
            continue;
        };
        if nft::runtime_set(&name) {
            let e = match set.remove("elem") {
                Some(Value::Array(a)) => a,
                Some(x) => vec![x],
                None => Vec::new(),
            };
            elements.insert(name, e);
        }
    }
    Listing { structure: v, elements }
}

/// A listed element in a comparable form: a mark, a family, or an address
/// interval (nft lists an interval set's elements as addresses, prefixes or
/// ranges, and may merge them).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Canonical {
    Mark(u64),
    Word(String),
    Interval(u128, u128),
}

fn address(v: &Value) -> Option<(u128, bool)> {
    let a: IpAddr = v.as_str()?.parse().ok()?;
    Some(match a {
        IpAddr::V4(a) => (u128::from(u32::from(a)), true),
        IpAddr::V6(a) => (u128::from(a), false),
    })
}

fn interval(net: &IpNet) -> (u128, u128) {
    match net {
        IpNet::V4(n) => (u128::from(u32::from(n.network())), u128::from(u32::from(n.broadcast()))),
        IpNet::V6(n) => (u128::from(n.network()), u128::from(n.broadcast())),
    }
}

/// A listed window element: its family and its timeout in seconds, `None`
/// for a permanent element.
fn window_element(v: &Value) -> Option<(String, Option<u64>)> {
    match v.get("elem") {
        Some(e) => Some((
            e.get("val")?.as_str()?.to_owned(),
            e.get("timeout").and_then(Value::as_u64),
        )),
        None => Some((v.as_str()?.to_owned(), None)),
    }
}

fn canonical(v: &Value) -> Option<Canonical> {
    if let Some(inner) = v.get("elem") {
        return canonical(inner.get("val").unwrap_or(inner));
    }
    if let Some(n) = v.as_u64() {
        return Some(Canonical::Mark(n));
    }
    if let Some(p) = v.get("prefix") {
        let (a, v4) = address(&p["addr"])?;
        let len = u32::try_from(p["len"].as_u64()?).ok()?;
        let host = if v4 { 32 } else { 128 };
        let span = if len >= host { 0 } else { (1u128 << (host - len)) - 1 };
        return Some(Canonical::Interval(a & !span, a | span));
    }
    if let Some([a, b]) = v.get("range").and_then(Value::as_array).map(Vec::as_slice) {
        return Some(Canonical::Interval(address(a)?.0, address(b)?.0));
    }
    if let Some((a, _)) = address(v) {
        return Some(Canonical::Interval(a, a));
    }
    v.as_str().map(|s| Canonical::Word(s.to_owned()))
}

/// Adjacent and overlapping intervals merged, as nft may list them.
fn merged(mut v: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    v.sort_unstable();
    let mut out: Vec<(u128, u128)> = Vec::new();
    for (a, b) in v {
        match out.last_mut() {
            Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

/// The runtime sets whose listed elements differ from the desired ones of
/// `desired` at `now_ms` (FR-REC-6, design D10): an element not desired is
/// drift (a third party opening a window included), a desired one missing
/// too, except a window element past its deadline (FR-KS-7), which the
/// kernel may still list or have removed.
pub fn element_drift(desired: &nft::Table, listed: &BTreeMap<String, Vec<Value>>, now_ms: u64) -> Vec<String> {
    let mut out = Vec::new();
    for set in desired.sets.iter().filter(|s| s.kind.runtime()) {
        let got: Option<Vec<Canonical>> = listed
            .get(&set.name)
            .map_or(Some(Vec::new()), |l| l.iter().map(canonical).collect());
        let Some(got) = got else {
            out.push(set.name.clone());
            continue;
        };
        let same = match set.kind {
            nft::SetKind::Window => {
                // A window element is its family and its timeout; only the
                // remaining time (`expires`) changes as it runs. An element
                // without the desired timeout (a permanent one, a longer
                // window) is drift (PK6-F2).
                let listed: Option<Vec<(String, Option<u64>)>> = listed
                    .get(&set.name)
                    .map_or(Some(Vec::new()), |l| l.iter().map(window_element).collect());
                let desired: Vec<(Family, u64, u64)> = set
                    .elements
                    .iter()
                    .filter_map(|e| match e {
                        nft::Element::Window {
                            family,
                            timeout_ms,
                            deadline_ms,
                        } => Some((*family, *timeout_ms, *deadline_ms)),
                        _ => None,
                    })
                    .collect();
                let matches = |(word, timeout): &(String, Option<u64>), (f, t, _): &(Family, u64, u64)| {
                    word == f.key() && timeout.is_some_and(|s| (s * 1000).abs_diff(*t) < 1000)
                };
                listed.is_some_and(|listed| {
                    listed.iter().all(|l| desired.iter().any(|d| matches(l, d)))
                        && desired
                            .iter()
                            .filter(|(_, _, deadline)| *deadline > now_ms)
                            .all(|d| listed.iter().any(|l| matches(l, d)))
                })
            }
            nft::SetKind::Addresses(_) => {
                let want = merged(
                    set.elements
                        .iter()
                        .filter_map(|e| match e {
                            nft::Element::Net(n) => Some(interval(n)),
                            _ => None,
                        })
                        .collect(),
                );
                let have = got.iter().map(|c| match c {
                    Canonical::Interval(a, b) => Some((*a, *b)),
                    _ => None,
                });
                have.collect::<Option<Vec<_>>>().is_some_and(|h| merged(h) == want)
            }
            nft::SetKind::Mark | nft::SetKind::Ifname => {
                let want: BTreeSet<Canonical> = set
                    .elements
                    .iter()
                    .filter_map(|e| match e {
                        nft::Element::Mark(m) => Some(Canonical::Mark(u64::from(*m))),
                        _ => None,
                    })
                    .collect();
                got.into_iter().collect::<BTreeSet<_>>() == want
            }
        };
        if !same {
            out.push(set.name.clone());
        }
    }
    out
}

/// Whether a table listing assigns a path value: a rule that matches
/// `meta nfproto` `family` and `oifname` `interface` and sets the conntrack
/// mark to `value` within the mark field (FR-FW-2). nft rewrites the mask of
/// the operation, so only the value set is compared.
pub fn assigns(listing: &Value, family: &str, interface: &str, value: u32) -> bool {
    let matches = |expr: &Value, key: &str, right: &str| {
        expr["match"]["left"]["meta"]["key"] == key && expr["match"]["right"] == right
    };
    listing["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| o["rule"]["expr"].as_array())
        .any(|exprs| {
            exprs.iter().any(|e| matches(e, "nfproto", family))
                && exprs.iter().any(|e| matches(e, "oifname", interface))
                && exprs.iter().any(|e| {
                    e["mangle"]["key"]["ct"]["key"] == "mark" && e["mangle"]["value"]["|"][1] == u64::from(value)
                })
        })
}

/// Interfaces listed by flowtables, by table (FR-CT-2). A single device is
/// a string in the JSON listing, several are an array (S2 F14).
pub fn flowtable_devices(ruleset: &Value) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for o in ruleset.get("nftables").and_then(Value::as_array).into_iter().flatten() {
        let Some(ft) = o.get("flowtable") else { continue };
        let name = format!(
            "{} {} {}",
            ft.get("family").and_then(Value::as_str).unwrap_or("?"),
            ft.get("table").and_then(Value::as_str).unwrap_or("?"),
            ft.get("name").and_then(Value::as_str).unwrap_or("?")
        );
        match ft.get("dev") {
            Some(Value::String(d)) => v.push((name, d.clone())),
            Some(Value::Array(a)) => v.extend(a.iter().filter_map(Value::as_str).map(|d| (name.clone(), d.to_owned()))),
            _ => {}
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assignments_are_recognised_by_their_mark_not_by_a_name() {
        // As nftables 1.1 lists an assignment and a NAT rule (S2).
        let listing: Value = serde_json::from_str(
            r#"{"nftables":[{"rule":{"chain":"mark","expr":[{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"wana"}},{"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":"original"}},{"mangle":{"key":{"ct":{"key":"mark"}},"value":{"|":[{"&":[{"ct":{"key":"mark"}},4278321151]},65536]}}},{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"|":[{"&":[{"meta":{"key":"mark"}},4278321151]},65536]}}},{"return":null}]}},{"rule":{"chain":"nat","expr":[{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":{"set":["dnat","lan"]}}},{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"lan2"}},{"masquerade":null}]}}]}"#,
        )
        .unwrap();
        assert!(assigns(&listing, "ipv4", "wana", 0x10000));
        assert!(!assigns(&listing, "ipv4", "wana", 0x20000), "another uplink's value");
        assert!(!assigns(&listing, "ipv6", "wana", 0x10000), "another family");
        assert!(!assigns(&listing, "ipv4", "lan2", 0x20000), "named only by a NAT rule");
    }

    /// FR-REC-6, design D10: counters never make a listing differ; the
    /// runtime sets' elements leave the structure.
    #[test]
    fn normalisation_zeroes_counters_and_splits_runtime_elements() {
        let listing = |packets: u64, elem: &str| -> Value {
            serde_json::from_str(&format!(
                r#"{{"nftables":[{{"counter":{{"family":"inet","name":"ks_post_1_ipv4","table":"polywan","handle":3,"packets":{packets},"bytes":{}}}}},{{"set":{{"family":"inet","name":"uplinks","table":"polywan","type":"ifname","handle":4,"elem":["wana"]}}}},{{"set":{{"family":"inet","name":"portal_1","table":"polywan","type":"nf_proto","flags":["timeout"],"handle":5{elem}}}}},{{"rule":{{"chain":"c","handle":9,"expr":[{{"counter":{{"packets":{packets},"bytes":7}}}},{{"return":null}}]}}}}]}}"#,
                packets * 60
            ))
            .unwrap()
        };
        let a = split(normalize(listing(0, "")));
        let b = split(normalize(listing(
            42,
            r#","elem":[{"elem":{"val":"ipv4","timeout":120,"expires":95}}]"#,
        )));
        assert_eq!(a.structure, b.structure);
        assert_eq!(a.elements["portal_1"], Vec::<Value>::new());
        assert_eq!(b.elements["portal_1"].len(), 1);
        // A structural set keeps its elements: a rename replaces the table.
        assert!(a.structure.to_string().contains(r#""elem":["wana"]"#));
    }

    fn table_with(sets: Vec<nft::Set>) -> nft::Table {
        nft::Table {
            mask: crate::model::FwMask::DEFAULT,
            counters: Vec::new(),
            sets,
            chains: Vec::new(),
        }
    }

    fn set(name: &str, kind: nft::SetKind, elements: Vec<nft::Element>) -> nft::Set {
        nft::Set {
            name: name.into(),
            kind,
            comment: String::new(),
            elements,
        }
    }

    fn listed(json: &str) -> BTreeMap<String, Vec<Value>> {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn element_drift_compares_with_the_desired_elements() {
        let window = |family, deadline_ms| nft::Element::Window {
            family,
            timeout_ms: 120_000,
            deadline_ms,
        };
        let t = table_with(vec![
            set(
                "transport_00ffffff",
                nft::SetKind::Mark,
                vec![nft::Element::Mark(0xca6c)],
            ),
            set(
                "local_1_v4",
                nft::SetKind::Addresses(Family::V4),
                vec![
                    nft::Element::Net("192.168.1.0/25".parse().unwrap()),
                    nft::Element::Net("192.168.1.128/25".parse().unwrap()),
                    nft::Element::Net("10.0.0.1/32".parse().unwrap()),
                ],
            ),
            set(
                "portal_1",
                nft::SetKind::Window,
                vec![window(Family::V4, 5000), window(Family::V6, 5000)],
            ),
            set("portal_2", nft::SetKind::Window, Vec::new()),
        ]);
        let ok = r#"{"transport_00ffffff":[51820],
            "local_1_v4":[{"prefix":{"addr":"192.168.1.0","len":24}},"10.0.0.1"],
            "portal_1":[{"elem":{"val":"ipv4","timeout":120,"expires":3}},{"elem":{"val":"ipv6","timeout":120,"expires":3}}],
            "portal_2":[]}"#;
        assert_eq!(element_drift(&t, &listed(ok), 1000), Vec::<String>::new());
        // Merged or split, a range is the same interval.
        let ranges = ok.replace(
            r#"{"prefix":{"addr":"192.168.1.0","len":24}}"#,
            r#"{"range":["192.168.1.0","192.168.1.255"]}"#,
        );
        assert!(element_drift(&t, &listed(&ranges), 1000).is_empty());
        // Past the deadline, the kernel may have removed the elements.
        let expired = ok.replace(
            r#"{"elem":{"val":"ipv4","timeout":120,"expires":3}},{"elem":{"val":"ipv6","timeout":120,"expires":3}}"#,
            "",
        );
        assert_eq!(element_drift(&t, &listed(&expired), 1000), ["portal_1"]);
        assert!(element_drift(&t, &listed(&expired), 5000).is_empty());
        // A third party opening a window, a missing transport, a foreign
        // local network: drift.
        let opened = ok.replace(
            r#""portal_2":[]"#,
            r#""portal_2":[{"elem":{"val":"ipv4","timeout":60}}]"#,
        );
        assert_eq!(element_drift(&t, &listed(&opened), 1000), ["portal_2"]);
        // A window replaced by a permanent element or a longer one (PK6-R1).
        let permanent = ok.replace(r#"{"elem":{"val":"ipv4","timeout":120,"expires":3}}"#, r#""ipv4""#);
        assert_eq!(element_drift(&t, &listed(&permanent), 1000), ["portal_1"]);
        let longer = ok.replace(
            r#""timeout":120,"expires":3}},{"elem":{"val":"ipv6""#,
            r#""timeout":600,"expires":3}},{"elem":{"val":"ipv6""#,
        );
        assert_eq!(element_drift(&t, &listed(&longer), 1000), ["portal_1"]);
        assert_eq!(
            element_drift(&t, &listed(&permanent), 6000),
            ["portal_1"],
            "also past the deadline"
        );
        let missing = ok.replace("[51820]", "[]");
        assert_eq!(element_drift(&t, &listed(&missing), 1000), ["transport_00ffffff"]);
        let wider = ok.replace(r#""addr":"192.168.1.0","len":24"#, r#""addr":"192.168.0.0","len":23"#);
        assert_eq!(element_drift(&t, &listed(&wider), 1000), ["local_1_v4"]);
        // A set the listing lacks entirely holds no element.
        assert_eq!(
            element_drift(&t, &listed(r#"{"local_1_v4":[]}"#), 1000),
            ["transport_00ffffff", "local_1_v4", "portal_1"]
        );
    }

    #[test]
    fn normalisation_removes_handles_and_metainfo() {
        let a: Value = serde_json::from_str(
            r#"{"nftables":[{"metainfo":{"version":"1.1.3"}},{"table":{"family":"inet","name":"t","handle":7}},{"rule":{"chain":"c","handle":3,"expr":[{"return":null}]}}]}"#,
        )
        .unwrap();
        let b: Value = serde_json::from_str(
            r#"{"nftables":[{"metainfo":{"version":"1.0.6","json_schema_version":1}},{"table":{"family":"inet","name":"t","handle":9}},{"rule":{"chain":"c","handle":4,"expr":[{"return":null}]}}]}"#,
        )
        .unwrap();
        assert_eq!(normalize(a), normalize(b));
    }

    #[test]
    fn flowtable_devices_in_both_json_forms() {
        let r: Value = serde_json::from_str(
            r#"{"nftables":[{"flowtable":{"family":"inet","table":"f","name":"ft","dev":"wan0"}},{"flowtable":{"family":"inet","table":"f","name":"ft2","dev":["lan","wan1"]}}]}"#,
        )
        .unwrap();
        let d = flowtable_devices(&r);
        assert_eq!(
            d.iter().map(|(_, x)| x.as_str()).collect::<Vec<_>>(),
            ["wan0", "lan", "wan1"]
        );
        assert_eq!(d[0].0, "inet f ft");
    }
}
