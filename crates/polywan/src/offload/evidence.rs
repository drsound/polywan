//! The evidence sets and the flowtable in the status (FR-OFL-4, FR-API-6,
//! design note 11 D12): the failed updates of each set from its failure
//! counter, read with FR-FW-7's counters every 10 s, the sustained pressure
//! they show (`offload_evidence_pressure`, with hysteresis), and the sample
//! of the sets' occupancy and of the entries the flowtable holds, taken
//! every [`SAMPLE_EVERY`] while PolyWAN's flowtable is applied (owner
//! 2026-10-30: the status is never empty or waiting; a sample costs the
//! kernel milliseconds, about 60 ms for a full set measured on 7.1).

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use crate::nft;

/// The consecutive readings with failed updates that raise
/// `offload_evidence_pressure` (30 s at FR-FW-7's 10 s).
pub const PRESSURE_READINGS: u32 = 3;

/// How long without failed updates clears it.
pub const PRESSURE_CLEAR_MS: u64 = 300_000;

/// The evidence sets of the applied flowtable, built once per pair of its
/// inputs and families: the status reads them at every publication and
/// the sampler at every sample, and only a change of the flowtable's inputs
/// (whose positions name the kernel's sets) or families changes them.
#[derive(Debug, Default)]
pub struct SetCache {
    inputs: Vec<String>,
    families: Vec<crate::model::Family>,
    sets: Vec<nft::EvidenceSet>,
}

impl SetCache {
    /// Builds the sets again when `ft`'s inputs or families changed.
    pub fn refresh(&mut self, ft: &nft::Flowtable) {
        if self.inputs != ft.inputs || self.families != ft.families {
            self.inputs.clone_from(&ft.inputs);
            self.families.clone_from(&ft.families);
            self.sets = nft::evidence_sets(&ft.inputs, &ft.families);
        }
    }

    /// The sets of `ft`: the cached ones when they are its, else built.
    pub fn of(&self, ft: &nft::Flowtable) -> std::borrow::Cow<'_, [nft::EvidenceSet]> {
        if self.inputs == ft.inputs && self.families == ft.families {
            std::borrow::Cow::Borrowed(&self.sets)
        } else {
            std::borrow::Cow::Owned(nft::evidence_sets(&ft.inputs, &ft.families))
        }
    }
}

/// How often the sample is taken.
pub const SAMPLE_EVERY: Duration = Duration::from_secs(30);

/// How soon after the last one began a sample is taken again when a change
/// of the sets (a retirement, a replacement, a removal) discarded it.
pub const SAMPLE_AGAIN: Duration = Duration::from_secs(5);

/// How long after a retirement's completion a sample waits: the returned
/// connections enter the new flowtable only at their next packets in both
/// directions, so a sample taken at once counts fewer than the flowtable
/// soon holds again (Fable PK11B-F-T10).
pub const SAMPLE_SETTLE: Duration = Duration::from_secs(1);

/// How long a sample's dumps may take, each set's and the conntrack
/// table's: past it the value is unavailable.
pub const SAMPLE_DEADLINE: Duration = Duration::from_secs(5);

/// The failed updates of the evidence sets.
#[derive(Clone, Debug, Default)]
pub struct Failures {
    /// Each failure counter's last value.
    last: BTreeMap<String, u64>,
    /// The failures counted since the start, by evidence set.
    by_set: BTreeMap<String, u64>,
    total: u64,
    /// Consecutive readings in which some counter grew, and when one last
    /// grew (milliseconds).
    growing: u32,
    last_growth: Option<u64>,
    pressure: bool,
}

impl Failures {
    /// Counters `names` created anew by a change of the offload objects
    /// alone (Codex PK11B-T90): the next reading counts them from zero; the
    /// others keep their baselines.
    pub fn renew<'a>(&mut self, names: impl IntoIterator<Item = &'a String>) {
        for n in names.into_iter().filter(|n| set_of(n).is_some()) {
            self.last.insert(n.clone(), 0);
        }
    }

    /// A table replacement with the counters `names` resets them: the next
    /// reading counts from zero, also for counters the table adds.
    pub fn restart<'a>(&mut self, names: impl IntoIterator<Item = &'a String>) {
        self.last = names
            .into_iter()
            .filter(|n| set_of(n).is_some())
            .map(|n| (n.clone(), 0))
            .collect();
    }

    /// A reading of PolyWAN's counters at `now` (milliseconds); a value
    /// lower than the previous one is a replaced table's. Returns whether
    /// the pressure was raised or cleared.
    pub fn read(&mut self, now: u64, packets: &BTreeMap<String, u64>) -> bool {
        let mut grew = false;
        for (name, n) in packets {
            let Some(set) = set_of(name) else { continue };
            let new = match self.last.insert(name.clone(), *n) {
                Some(before) if *n >= before => *n - before,
                // After a replacement, anything counted is new.
                Some(_) => *n,
                // The first reading is a baseline.
                None => 0,
            };
            if new > 0 {
                grew = true;
                *self.by_set.entry(set).or_default() += new;
                self.total += new;
            }
        }
        if grew {
            self.growing += 1;
            self.last_growth = Some(now);
        } else {
            self.growing = 0;
        }
        let before = self.pressure;
        if self.growing >= PRESSURE_READINGS {
            self.pressure = true;
        } else if self
            .last_growth
            .is_none_or(|t| now.saturating_sub(t) >= PRESSURE_CLEAR_MS)
        {
            self.pressure = false;
        }
        self.pressure != before
    }

    pub fn pressure(&self) -> bool {
        self.pressure
    }

    /// The failures since the start, of every set.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// The failures since the start of the set `name`.
    pub fn of(&self, name: &str) -> u64 {
        self.by_set.get(name).copied().unwrap_or(0)
    }
}

/// The evidence set whose failure counter is `counter`.
fn set_of(counter: &str) -> Option<String> {
    let set = format!("ofl_{}", counter.strip_prefix("ofl_f_")?);
    nft::evidence_set(&set).then_some(set)
}

/// A sample of the evidence sets' occupancy and of the flowtable's
/// connections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sample {
    pub at: SystemTime,
    /// The elements of each set, by name; a set whose dump failed is
    /// absent.
    pub elements: BTreeMap<String, u64>,
    /// `None` when the conntrack dump failed.
    pub offloaded: Option<crate::netlink::conntrack::Offloaded>,
    /// `net.netfilter.nf_conntrack_acct`; `None` when unreadable.
    pub accounting: Option<bool>,
}

/// Takes a sample of the sets `sets` of PolyWAN's table.
pub async fn sample(sets: Vec<String>) -> Sample {
    use crate::netlink::{conntrack, nftables};
    let mut elements = BTreeMap::new();
    for set in sets {
        let deadline = tokio::time::Instant::now() + SAMPLE_DEADLINE;
        match nftables::count_elements(nft::TABLE, &set, deadline).await {
            Ok(n) => {
                elements.insert(set, n);
            }
            Err(e) => tracing::debug!("counting the elements of {set} failed: {e}"),
        }
    }
    let offloaded = conntrack::offloaded(SAMPLE_DEADLINE)
        .await
        .inspect_err(|e| tracing::debug!("counting the offloaded connections failed: {e}"))
        .ok();
    Sample {
        at: SystemTime::now(),
        elements,
        offloaded,
        accounting: super::netfilter_sysctl("nf_conntrack_acct").map(|v| v != 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(n: u64) -> BTreeMap<String, u64> {
        BTreeMap::from([("ofl_f_o_0_4tcp".to_owned(), n), ("fw_seen_0_ipv4".to_owned(), 99)])
    }

    #[test]
    fn failures_count_from_the_first_reading_and_across_a_replacement() {
        let mut f = Failures::default();
        f.read(0, &reading(5));
        assert_eq!(f.total(), 0, "the first reading is a baseline");
        f.read(10_000, &reading(7));
        assert_eq!((f.total(), f.of("ofl_o_0_4tcp")), (2, 2));
        // A lower value: the table was replaced.
        f.read(20_000, &reading(1));
        assert_eq!(f.total(), 3);
        f.restart(&["ofl_f_o_0_4tcp".to_owned(), "fw_seen_0_ipv4".to_owned()]);
        f.read(30_000, &reading(4));
        assert_eq!(f.total(), 7, "counted from zero after a replacement");
    }

    /// Codex PK11B-T90: a counter re-created by a change of the objects
    /// alone counts from zero, above its old value too; the others keep
    /// their baselines.
    #[test]
    fn a_renewed_counter_counts_from_zero_the_others_keep_their_baseline() {
        let mut f = Failures::default();
        let two = |a: u64, b: u64| BTreeMap::from([("ofl_f_o_0_4tcp".to_owned(), a), ("ofl_f_o_1_4tcp".to_owned(), b)]);
        f.read(0, &two(100, 50));
        f.renew(&["ofl_f_o_1_4tcp".to_owned()]);
        f.read(10_000, &two(103, 120));
        assert_eq!((f.of("ofl_o_0_4tcp"), f.of("ofl_o_1_4tcp")), (3, 120));
    }

    #[test]
    fn pressure_after_three_growing_readings_cleared_after_five_minutes() {
        let mut f = Failures::default();
        let mut n = 0;
        let mut at = 0;
        f.read(at, &reading(n));
        for i in 0..PRESSURE_READINGS {
            n += 1;
            at += 10_000;
            let changed = f.read(at, &reading(n));
            assert_eq!(changed, i + 1 == PRESSURE_READINGS);
        }
        assert!(f.pressure());
        // Readings without growth keep it until five minutes passed.
        let grew_at = at;
        while at < grew_at + PRESSURE_CLEAR_MS - 10_000 {
            at += 10_000;
            assert!(!f.read(at, &reading(n)));
        }
        assert!(f.pressure());
        // One growth in between restarts the five minutes, not the raise.
        at += 10_000;
        assert!(!f.read(at, &reading(n + 1)));
        at += PRESSURE_CLEAR_MS;
        assert!(f.read(at, &reading(n + 1)));
        assert!(!f.pressure());
    }

    #[test]
    fn two_growing_readings_raise_nothing() {
        let mut f = Failures::default();
        f.read(0, &reading(0));
        assert!(!f.read(10_000, &reading(1)));
        assert!(!f.read(20_000, &reading(2)));
        assert!(!f.read(30_000, &reading(2)));
        assert!(!f.read(40_000, &reading(3)));
        assert!(!f.pressure());
    }
}
