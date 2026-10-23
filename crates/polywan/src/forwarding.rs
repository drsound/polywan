//! Forwarding blocked by another firewall (SPEC.md FR-FW-7, design D9):
//! PolyWAN's counters of the first packets of new forwarded connections,
//! per downlink and family, seen in prerouting (`fw_seen`), reaching
//! postrouting (`fw_left`) and rejected by the kill switch's forward stage
//! (`fw_ks`), read every [`READ_EVERY`]. The finding is a suspicion, never
//! a proven cause.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value;

use crate::model::Family;
use crate::nftscan::ForwardChains;

/// How often the State reads the counters while there are downlinks.
pub const READ_EVERY: Duration = Duration::from_secs(10);

/// How long new connections must arrive without leaving, and leave again,
/// for the finding to be raised and cleared.
pub const WINDOW_MS: u64 = 60_000;

/// The named counters' packets from `nft -j list counters`, by name.
pub fn packets(listing: &Value) -> BTreeMap<String, u64> {
    listing
        .get("nftables")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|o| o.get("counter"))
        .filter_map(|c| Some((c.get("name")?.as_str()?.to_owned(), c.get("packets")?.as_u64()?)))
        .collect()
}

/// One reading of a downlink's counters in a family.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub seen: u64,
    pub left: u64,
    pub ks: u64,
}

impl Counts {
    /// Every counter at least `before`'s: the same baseline.
    fn follows(&self, before: &Counts) -> bool {
        self.seen >= before.seen && self.left >= before.left && self.ks >= before.ks
    }

    /// New connections that the kill switch did not reject, since `before`.
    fn passed_since(&self, before: &Counts) -> u64 {
        (self.seen - before.seen).saturating_sub(self.ks - before.ks)
    }
}

/// The counts of each downlink (its index in the configuration) and
/// family that `packets` holds (`fw_ks_*` exists only with the kill
/// switch, and counts zero without it).
pub fn counts(packets: &BTreeMap<String, u64>) -> BTreeMap<(usize, Family), Counts> {
    let mut out: BTreeMap<(usize, Family), Counts> = BTreeMap::new();
    for (name, n) in packets {
        let Some(rest) = name.strip_prefix("fw_") else { continue };
        let mut parts = rest.split('_');
        let (Some(which), Some(k), Some(f), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let (Ok(k), Some(f)) = (k.parse::<usize>(), Family::ALL.into_iter().find(|x| x.key() == f)) else {
            continue;
        };
        let c = out.entry((k, f)).or_default();
        match which {
            "seen" => c.seen = *n,
            "left" => c.left = *n,
            "ks" => c.ks = *n,
            _ => {}
        }
    }
    out
}

#[derive(Clone, Debug, Default)]
struct Track {
    /// The previous reading since the baseline, at milliseconds.
    last: Option<(u64, Counts)>,
    /// The first reading of the current run in which new connections
    /// arrived and none left; `None` once one leaves.
    blocked_since: Option<u64>,
    raised: bool,
    /// While raised: when connections first left again.
    leaving_since: Option<u64>,
}

/// The state of FR-FW-7's finding for every downlink and family.
#[derive(Clone, Debug, Default)]
pub struct Watch {
    tracks: BTreeMap<(usize, Family), Track>,
}

impl Watch {
    /// A table replacement resets the counters: every baseline restarts
    /// (a raised finding stays until connections leave again).
    pub fn restart(&mut self) {
        for t in self.tracks.values_mut() {
            t.last = None;
            t.blocked_since = None;
            t.leaving_since = None;
        }
    }

    /// A reading at `now` (milliseconds); `up`: whether a path of the
    /// family is `up`. Raised when new connections that the kill switch did
    /// not reject arrived at the start and at the end of at least
    /// [`WINDOW_MS`] in which none left; cleared when connections left in
    /// the last reading and [`WINDOW_MS`] after they first left again.
    /// Returns whether a finding was raised or cleared.
    pub fn read(&mut self, now: u64, counts: &BTreeMap<(usize, Family), Counts>, up: impl Fn(Family) -> bool) -> bool {
        let before: Vec<(usize, Family)> = self.raised().collect();
        self.tracks.retain(|k, _| counts.contains_key(k));
        for (key, c) in counts {
            let t = self.tracks.entry(*key).or_default();
            // A value lower than the previous one: the table was replaced.
            if t.last.is_some_and(|(_, last)| !c.follows(&last)) {
                t.last = None;
                t.blocked_since = None;
                t.leaving_since = None;
            }
            let (passed, left_grew) = match t.last {
                Some((_, last)) => (c.passed_since(&last) > 0, c.left > last.left),
                None => (false, false),
            };
            t.last = Some((now, *c));
            if left_grew {
                t.blocked_since = None;
            } else if passed {
                t.blocked_since.get_or_insert(now);
            }
            let blocked = passed && t.blocked_since.is_some_and(|since| now - since >= WINDOW_MS);
            // Raised only while a path of the family is up; once raised, it
            // clears only when connections leave again.
            if blocked && up(key.1) {
                t.raised = true;
                t.leaving_since = None;
            } else if t.raised && left_grew {
                let since = *t.leaving_since.get_or_insert(now);
                if now - since >= WINDOW_MS {
                    t.raised = false;
                    t.leaving_since = None;
                }
            }
        }
        self.raised().collect::<Vec<_>>() != before
    }

    /// The downlinks and families whose finding is raised.
    pub fn raised(&self) -> impl Iterator<Item = (usize, Family)> + '_ {
        self.tracks.iter().filter(|(_, t)| t.raised).map(|(k, _)| *k)
    }

    /// Whether the next reading should list the chains, for the finding's
    /// text: a finding is raised, or new connections arrive and none
    /// leaves.
    pub fn suspect(&self) -> bool {
        self.tracks.values().any(|t| t.raised || t.blocked_since.is_some())
    }
}

/// The finding's two levels (FR-FW-7): the status line and the detail,
/// remedy first, naming the forward-hook chains with policy `drop` of the
/// family and Docker's settings only when Docker's chains exist.
pub fn texts(downlink: &str, family: Family, chains: &ForwardChains) -> (String, String) {
    let fam = family.title();
    let summary = format!("{downlink}: new {fam} connections do not leave the router; check the forwarding rules");
    let drops: Vec<String> = chains
        .drop
        .iter()
        .filter(|c| c.covers(family))
        .map(|c| c.describe())
        .collect();
    let docker = chains.docker.contains(&family);
    let mut d = format!(
        "Check the forwarding rules for {downlink}: new connections from {downlink} reached PolyWAN but none left the router. "
    );
    if drops.is_empty() {
        d.push_str(&format!(
            "A rule of another firewall may drop them: allow {downlink}'s traffic there."
        ));
    } else {
        let (verb, list) = match drops.as_slice() {
            [one] => ("drops", one.clone()),
            [init @ .., last] => ("drop", format!("{} and {last}", init.join(", "))),
            [] => unreachable!(),
        };
        let mut list = list;
        if let Some(first) = list.get_mut(..1) {
            first.make_ascii_uppercase();
        }
        d.push_str(&format!("{list} {verb} by default"));
        if docker {
            d.push_str(" (Docker sets this when it enables forwarding itself)");
        }
        d.push_str(&format!(": allow {downlink}'s traffic there"));
        if docker {
            d.push_str(
                ", for example in Docker's DOCKER-USER chain; Docker's ip-forward-no-drop setting prevents the change at Docker's next start",
            );
        }
        d.push('.');
    }
    d.push_str(" Why: PolyWAN routes this traffic but never accepts it on behalf of the administrator.");
    (summary, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nftscan::DropChain;

    fn reading(seen: u64, left: u64) -> BTreeMap<(usize, Family), Counts> {
        BTreeMap::from([((0, Family::V4), Counts { seen, left, ks: 0 })])
    }

    /// Readings every 10 s from `start`, `step` new connections each,
    /// leaving or not.
    fn run(w: &mut Watch, start: u64, n: u64, from: Counts, step: u64, leave: bool) -> (u64, Counts) {
        let mut c = from;
        let mut t = start;
        for _ in 0..n {
            t += 10_000;
            c.seen += step;
            if leave {
                c.left += step;
            }
            w.read(t, &BTreeMap::from([((0, Family::V4), c)]), |_| true);
        }
        (t, c)
    }

    #[test]
    fn counters_are_read_by_downlink_and_family() {
        let l: Value = serde_json::from_str(
            r#"{"nftables":[{"metainfo":{}},{"counter":{"name":"fw_seen_0_ipv4","packets":7,"bytes":1}},{"counter":{"name":"fw_left_0_ipv4","packets":5,"bytes":1}},{"counter":{"name":"fw_ks_0_ipv4","packets":2,"bytes":1}},{"counter":{"name":"ks_post_1_ipv4","packets":9,"bytes":1}}]}"#,
        )
        .unwrap();
        let c = counts(&packets(&l));
        assert_eq!(c.len(), 1);
        assert_eq!(
            c[&(0, Family::V4)],
            Counts {
                seen: 7,
                left: 5,
                ks: 2
            }
        );
    }

    /// Raised after 60 s of new connections that never leave, measured from
    /// the first reading that saw them, cleared after 60 s of leaving
    /// again, not before.
    #[test]
    fn raised_after_60_s_and_cleared_after_60_s() {
        let mut w = Watch::default();
        w.read(0, &reading(0, 0), |_| true);
        let (t, c) = run(&mut w, 0, 6, Counts::default(), 3, false);
        assert_eq!(w.raised().count(), 0, "50 s since the first reading that saw them");
        assert!(w.suspect());
        let (t, c) = run(&mut w, t, 1, c, 3, false);
        assert_eq!(w.raised().collect::<Vec<_>>(), [(0, Family::V4)]);
        // Leaving again: still raised for 60 s.
        let (t, c) = run(&mut w, t, 6, c, 3, true);
        assert_eq!(w.raised().count(), 1, "50 s since the first growth");
        run(&mut w, t, 1, c, 3, true);
        assert_eq!(w.raised().count(), 0);
        assert!(!w.suspect());
    }

    /// A quiet downlink, then blocked connections: 60 s from when they
    /// start; one blocked attempt in a quiet minute is not enough.
    #[test]
    fn quiet_time_is_not_blocked_time() {
        let mut w = Watch::default();
        let (t, c) = run(&mut w, 0, 30, Counts::default(), 0, false);
        let (t, c) = run(&mut w, t, 6, c, 2, false);
        assert_eq!(w.raised().count(), 0, "blocked for 50 s");
        run(&mut w, t, 1, c, 2, false);
        assert_eq!(w.raised().count(), 1);
        let mut w = Watch::default();
        let (t, c) = run(&mut w, 0, 2, Counts::default(), 1, false);
        run(&mut w, t, 8, c, 0, false);
        assert_eq!(w.raised().count(), 0, "attempts only at the start");
    }

    /// Some connections leaving beside dropped ones never raise it.
    #[test]
    fn a_host_dropped_beside_working_ones_does_not_raise_it() {
        let mut w = Watch::default();
        w.read(0, &reading(0, 0), |_| true);
        let mut c = Counts::default();
        for i in 1..=20 {
            c.seen += 5;
            c.left += u64::from(i % 3 == 0);
            w.read(i * 10_000, &BTreeMap::from([((0, Family::V4), c)]), |_| true);
        }
        assert_eq!(w.raised().count(), 0);
    }

    /// Connections the kill switch rejects never count; no path up, no
    /// finding; a lower value restarts the baseline.
    #[test]
    fn kill_switch_rejections_paths_down_and_baselines() {
        let mut w = Watch::default();
        let mut c = Counts::default();
        for i in 0..=8 {
            c.seen += 4;
            c.ks += 4;
            w.read(i * 10_000, &BTreeMap::from([((0, Family::V4), c)]), |_| true);
        }
        assert_eq!(w.raised().count(), 0, "all rejected by the kill switch");
        let mut down = Watch::default();
        down.read(0, &reading(0, 0), |_| false);
        let mut c = Counts::default();
        for i in 1..=8 {
            c.seen += 3;
            down.read(i * 10_000, &BTreeMap::from([((0, Family::V4), c)]), |_| false);
        }
        assert_eq!(down.raised().count(), 0, "no path of the family up");
        // Once raised, losing the paths does not clear it (PK6-R6).
        let mut w = Watch::default();
        w.read(0, &reading(0, 0), |_| true);
        let (t, c) = run(&mut w, 0, 7, Counts::default(), 3, false);
        assert_eq!(w.raised().count(), 1);
        w.read(t + 10_000, &reading(c.seen + 3, c.left), |_| false);
        assert_eq!(w.raised().count(), 1);
        // A replacement after 50 s: the new baseline, then 60 s more.
        let mut w = Watch::default();
        let (t, _) = run(&mut w, 0, 6, Counts::default(), 3, false);
        let (t, c) = run(&mut w, t, 1, Counts::default(), 1, false);
        let (t, c) = run(&mut w, t, 6, c, 1, false);
        assert_eq!(w.raised().count(), 0);
        run(&mut w, t, 1, c, 1, false);
        assert_eq!(w.raised().count(), 1);
        w.restart();
        assert_eq!(w.raised().count(), 1, "a restart keeps a raised finding");
    }

    #[test]
    fn texts_name_the_chains_and_docker_only_with_its_chains() {
        let filter = DropChain {
            family: "ip".into(),
            table: "filter".into(),
            chain: "FORWARD".into(),
        };
        let docker = ForwardChains {
            drop: vec![filter.clone()],
            docker: vec![Family::V4],
        };
        let (s, d) = texts("br-lan", Family::V4, &docker);
        assert_eq!(
            s,
            "br-lan: new IPv4 connections do not leave the router; check the forwarding rules"
        );
        assert_eq!(
            d,
            "Check the forwarding rules for br-lan: new connections from br-lan reached PolyWAN but none left the router. The FORWARD chain of table filter drops by default (Docker sets this when it enables forwarding itself): allow br-lan's traffic there, for example in Docker's DOCKER-USER chain; Docker's ip-forward-no-drop setting prevents the change at Docker's next start. Why: PolyWAN routes this traffic but never accepts it on behalf of the administrator."
        );
        let plain = ForwardChains {
            drop: vec![filter],
            docker: Vec::new(),
        };
        let (_, d) = texts("br-lan", Family::V4, &plain);
        assert!(d.contains("The FORWARD chain of table filter drops by default: allow br-lan's traffic there."));
        assert!(!d.contains("Docker"));
        let (_, d) = texts("br-lan", Family::V6, &plain);
        assert!(d.contains("A rule of another firewall may drop them"));
    }
}
