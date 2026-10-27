//! Operations on conntrack entries (design note 10): the label clear of
//! `forget uplink` (FR-MARK-4) and `reset-udp-flows` (FR-UDP-6). They run
//! in the conntrack lane, or in the command line for an offline `forget`,
//! over [`crate::netlink::conntrack`], and stop between batches when their
//! job is cancelled.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ipnet::IpNet;

use crate::doc::event::ResetCounts;
use crate::model::Family;
use crate::netlink::conntrack::{
    Batch, Dump, EBUSY, ENOENT, ENOSPC, Entry, Filter, IPPROTO_UDP, Mutator, Outcome, Tuple,
};

/// The kernel's conntrack hash size: an enumeration is complete only when
/// it did not change meanwhile (PK10-D1).
const BUCKETS: &str = "/proc/sys/net/netfilter/nf_conntrack_buckets";

/// A job's cancellation, set by the State, read by the lane before each
/// batch (PK10-D7): a batch already sent completes.
#[derive(Clone, Debug, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// What a clear did: the entries whose bit it cleared, and why it is
/// incomplete when it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cleared {
    pub cleared: u64,
    /// `None` when the clear completed: every entry carrying the bit was
    /// enumerated and cleared, or is gone.
    pub incomplete: Option<String>,
}

/// The hash size, `None` without conntrack in the kernel (no entry can
/// exist): the sysctl and the module are both absent, since a hidden
/// sysctl must not pass for an empty table.
fn buckets() -> Result<Option<String>, String> {
    match std::fs::read_to_string(BUCKETS) {
        Ok(s) => Ok(Some(s.trim().to_owned())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !Path::new("/sys/module/nf_conntrack").exists() => {
            Ok(None)
        }
        Err(e) => Err(format!("{BUCKETS}: {e}")),
    }
}

/// Why rules still write `bit`, from the whole ruleset (PK10-D16).
fn writers(ruleset: &serde_json::Value, bit: u8) -> Option<String> {
    let w = crate::nftscan::bit_writers(ruleset, bit);
    if !w.chains.is_empty() {
        return Some(format!(
            "rules in {} still set its label bit {bit}; the uplink's rules are removed when a configuration without it is applied (reload, or start PolyWAN), and other software must not write PolyWAN's bits",
            w.chains.join(", ")
        ));
    }
    if !w.unresolved.is_empty() {
        return Some(format!(
            "rules in {} write conntrack labels that PolyWAN cannot read as bit numbers, so it cannot tell whether they set bit {bit}",
            w.unresolved.join(", ")
        ));
    }
    None
}

/// Clears label bit `bit` (64 + the uplink's id) on every entry carrying
/// it (FR-MARK-4): only when no rule of the ruleset can set it, over one
/// complete enumeration of every entry, with masked updates; an entry gone
/// or without labels meanwhile is done.
pub async fn clear(bit: u8, nft: &Path, cancel: &Cancel) -> Cleared {
    let mut out = Cleared::default();
    if let Err(why) = clear_into(bit, nft, cancel, &mut out).await {
        out.incomplete = Some(why);
    }
    out
}

/// Fails when no rule may write `bit`: before the dump, and after it, so
/// that a rule loaded meanwhile keeps the clear pending.
async fn quiescent(bit: u8, nft: &Path) -> Result<(), String> {
    let ruleset = crate::nftctl::ruleset(nft)
        .await
        .map_err(|e| format!("the ruleset could not be listed: {e}"))?;
    writers(&ruleset, bit).map_or(Ok(()), Err)
}

async fn clear_into(bit: u8, nft: &Path, cancel: &Cancel, out: &mut Cleared) -> Result<(), String> {
    let cancelled = || {
        if cancel.cancelled() {
            Err("cancelled".to_owned())
        } else {
            Ok(())
        }
    };
    cancelled()?;
    quiescent(bit, nft).await?;
    let Some(before) = buckets()? else {
        return Ok(());
    };
    let mut m = Mutator::new().map_err(|e| format!("conntrack: {e}"))?;
    let mut dump = Dump::start(Filter::All).map_err(|e| format!("conntrack dump: {e}"))?;
    let mut failed = 0u64;
    let mut unknown = 0u64;
    while let Some(entries) = dump.next().await.map_err(|e| format!("conntrack dump: {e}"))? {
        // A cancelled clear stops at the next datagram, entries carrying
        // the bit or not (a reload waits for it).
        cancelled()?;
        let carrying: Vec<&Entry> = entries
            .iter()
            .filter(|e| e.labels.is_some_and(|l| l.has(bit)))
            .collect();
        for chunk in carrying.chunks(m.batch()) {
            cancelled()?;
            let batch: Batch = m.clear_bit(chunk, bit).await.map_err(|e| format!("conntrack: {e}"))?;
            for o in &batch.outcomes {
                match o {
                    Some(Ok(())) => out.cleared += 1,
                    Some(Err(e)) if e.errno == ENOENT || e.errno == ENOSPC => {}
                    Some(Err(e)) => {
                        failed += 1;
                        tracing::warn!("clearing label bit {bit}: {e}");
                    }
                    None => unknown += 1,
                }
            }
            if let Some(e) = batch.error {
                return Err(format!("conntrack: {e} ({unknown} updates unacknowledged)"));
            }
        }
    }
    if failed > 0 {
        return Err(format!("{failed} entries could not be updated"));
    }
    if buckets()?.as_ref() != Some(&before) {
        return Err("the conntrack table was resized during the clear".into());
    }
    quiescent(bit, nft).await
}

/// The candidates a dry run lists per uplink (FR-UDP-6).
pub const LISTED: usize = 10_000;

/// The entries remembered so that a dump that repeats one never selects it
/// twice (PK10-D2); beyond them, a repeated entry is counted again.
const REMEMBERED: usize = 65_536;

/// Why a reset stopped when the State cancelled it (PK10-R1).
const CANCELLED: &str = "cancelled by a reload that turned UDP recovery off or changed the uplinks, downlinks or translations the reset judges; run it again if needed";

/// What a reset judges, frozen when it is queued (design note 10 D9).
#[derive(Clone, Debug)]
pub struct ResetPlan {
    pub paths: Vec<ResetPath>,
    /// Every address of the router.
    pub router: BTreeSet<IpAddr>,
    /// The downlinks' interface indexes.
    pub downlinks: BTreeSet<u32>,
    /// The interfaces of the view's nexthop objects (a group's members'),
    /// for routes that carry only `RTA_NH_ID` (`nexthop_compat_mode` 0);
    /// empty for an object that routes through no known interface.
    pub nexthops: BTreeMap<u32, Vec<u32>>,
    pub dry_run: bool,
}

/// One uplink's path value and its translation per family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResetPath {
    /// The uplink's name, or a reserved id's key.
    pub uplink: String,
    /// The mark-filtered dump of its path value.
    pub value: u32,
    pub mask: u32,
    /// Whether the uplink translates IPv4 and IPv6; `None` when its last
    /// setting is unknown, which excludes the family's entries (IMPL-5).
    pub translates: [Option<bool>; 2],
}

/// One uplink's part of a reset.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UplinkReset {
    pub uplink: String,
    pub counts: ResetCounts,
    /// A dry run's candidates, at most [`LISTED`].
    pub listed: Vec<Tuple>,
}

/// What a reset did: the uplinks done, and why it stopped when it did not
/// examine every one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reset {
    pub uplinks: Vec<UplinkReset>,
    pub error: Option<String>,
}

/// The main table's answer to "is this source routed through a
/// downlink?" (FR-UDP-6's direction test), by longest match; a prefix whose
/// routes carry selectors (a source prefix, a TOS) is ambiguous and
/// answers no.
#[derive(Debug, Default)]
pub struct MainRoutes {
    /// By truncated prefix: the lowest metric's answer, or `None` when
    /// ambiguous.
    prefixes: HashMap<IpNet, (u32, Option<bool>)>,
    lengths: BTreeSet<(bool, u8)>,
}

impl MainRoutes {
    pub fn add(
        &mut self,
        r: &crate::netlink::msg::ObservedRoute,
        downlinks: &BTreeSet<u32>,
        nexthops: &BTreeMap<u32, Vec<u32>>,
    ) {
        use std::collections::hash_map::Entry;
        let net = crate::detect::prefix(r);
        let selected = r.source_prefix.is_some() || r.tos != 0;
        let interfaces: Vec<u32> = match r.nexthop_id {
            Some(id) if r.nexthops.is_empty() => nexthops.get(&id).cloned().unwrap_or_default(),
            _ => r.nexthops.iter().map(|h| h.ifindex).collect(),
        };
        let through = r.kind == netlink_packet_route::route::RouteType::Unicast
            && !interfaces.is_empty()
            && interfaces.iter().all(|i| downlinks.contains(i));
        self.lengths.insert((net.addr().is_ipv4(), net.prefix_len()));
        match self.prefixes.entry(net) {
            Entry::Vacant(v) => {
                v.insert((r.metric, (!selected).then_some(through)));
            }
            Entry::Occupied(mut o) => {
                let slot = o.get_mut();
                match slot.1 {
                    _ if selected => slot.1 = None,
                    None => {}
                    Some(_) if r.metric < slot.0 => *slot = (r.metric, Some(through)),
                    // Routes of one metric through several interfaces: all
                    // must be downlinks.
                    Some(t) if r.metric == slot.0 => slot.1 = Some(t && through),
                    Some(_) => {}
                }
            }
        }
    }

    /// Whether the longest match of `a` goes through a downlink.
    pub fn through_downlink(&self, a: IpAddr) -> bool {
        let v4 = a.is_ipv4();
        self.lengths
            .iter()
            .rev()
            .filter(|(f, _)| *f == v4)
            .find_map(|(_, len)| {
                let net = IpNet::new(a, *len).ok()?.trunc();
                self.prefixes.get(&net)
            })
            .is_some_and(|(_, through)| *through == Some(true))
    }
}

/// The main table of both families, read by the job itself: the view keeps
/// neither the private prefixes routed through a router behind a downlink
/// nor the routes through the uplinks (design note 9 D2).
async fn main_routes(plan: &ResetPlan) -> Result<MainRoutes, String> {
    use crate::netlink::msg::{ObservedRoute, TABLE_MAIN, route_dump};
    let client = crate::netlink::Client::new().map_err(|e| format!("netlink socket: {e}"))?;
    let mut main = MainRoutes::default();
    for f in Family::ALL {
        let d = crate::observer::dump(&client, route_dump(f, Some(TABLE_MAIN)))
            .await
            .map_err(|e| format!("the main table could not be read: {e}"))?;
        if d.interrupted {
            return Err("the main table changed during its read".into());
        }
        for m in d.routing() {
            if let netlink_packet_route::RouteNetlinkMessage::NewRoute(m) = m
                && let Some(r) = ObservedRoute::parse(m)
                && r.table == TABLE_MAIN
            {
                main.add(&r, &plan.downlinks, &plan.nexthops);
            }
        }
    }
    Ok(main)
}

/// Whether an entry is a reset's candidate on its path (FR-UDP-6), once it
/// is UDP and carries the path value.
fn candidate(e: &Entry, path: &ResetPath, plan: &ResetPlan, main: &MainRoutes) -> bool {
    let src = e.original.src;
    let family = usize::from(!e.is_ipv4());
    e.default_zone()
        && !e.labels.is_some_and(|l| l.any_polywan())
        && !e.destination_nat()
        && e.helper.is_none()
        && !e.expected()
        && !plan.router.contains(&src)
        && main.through_downlink(src)
        && match path.translates[family] {
            Some(true) => e.source_nat(),
            Some(false) => true,
            None => false,
        }
}

/// Adds a deletion's outcome to the counts (FR-UDP-4's results).
fn tally(counts: &mut ResetCounts, outcome: &Option<Outcome>) {
    match outcome {
        Some(Ok(())) => counts.deleted += 1,
        Some(Err(e)) if e.errno == ENOENT => counts.ended += 1,
        Some(Err(e)) if e.errno == EBUSY => counts.refused += 1,
        Some(Err(_)) | None => counts.failed += 1,
    }
}

/// `reset-udp-flows` (FR-UDP-6): one mark-filtered dump per path value,
/// the candidates deleted by original tuple and id straight from it, in
/// batches, or listed by a dry run.
pub async fn reset(plan: &ResetPlan, cancel: &Cancel) -> Reset {
    let mut out = Reset::default();
    if let Err(why) = reset_into(plan, cancel, &mut out).await {
        out.error = Some(why);
    }
    out
}

async fn reset_into(plan: &ResetPlan, cancel: &Cancel, out: &mut Reset) -> Result<(), String> {
    let main = main_routes(plan).await?;
    let mut m = Mutator::new().map_err(|e| format!("conntrack: {e}"))?;
    let mut seen = HashSet::new();
    for path in &plan.paths {
        out.uplinks.push(UplinkReset {
            uplink: path.uplink.clone(),
            ..UplinkReset::default()
        });
        let done = out.uplinks.last_mut().expect("pushed");
        if cancel.cancelled() {
            return Err(CANCELLED.into());
        }
        let filter = Filter::Mark {
            value: path.value,
            mask: path.mask,
        };
        let mut dump = Dump::start(filter).map_err(|e| format!("conntrack dump: {e}"))?;
        while let Some(entries) = dump.next().await.map_err(|e| format!("conntrack dump: {e}"))? {
            let mut selected = Vec::new();
            for e in entries.iter().filter(|e| e.original.protocol == IPPROTO_UDP) {
                if !candidate(e, path, plan, &main) {
                    done.counts.excluded += 1;
                    continue;
                }
                let id = e.identity();
                let repeated = if seen.len() < REMEMBERED {
                    !seen.insert(id)
                } else {
                    seen.contains(&id)
                };
                if repeated {
                    continue;
                }
                done.counts.selected += 1;
                if plan.dry_run {
                    if done.listed.len() < LISTED {
                        done.listed.push(e.original);
                    }
                } else {
                    selected.push(e);
                }
            }
            for chunk in selected.chunks(m.batch()) {
                if cancel.cancelled() {
                    return Err(CANCELLED.into());
                }
                let batch: Batch = m.delete(chunk).await.map_err(|e| format!("conntrack: {e}"))?;
                for o in &batch.outcomes {
                    tally(&mut done.counts, o);
                }
                if let Some(e) = batch.error {
                    return Err(format!("conntrack: {e}"));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writers_keep_the_clear_from_starting() {
        let ruleset = |expr: &str| -> serde_json::Value {
            serde_json::from_str(&format!(
                r#"{{"nftables":[{{"rule":{{"family":"inet","table":"polywan","chain":"pre","expr":{expr}}}}}]}}"#
            ))
            .unwrap()
        };
        let own = ruleset(r#"[{"mangle":{"key":{"ct":{"key":"label"}},"value":65}}]"#);
        assert!(writers(&own, 65).unwrap().contains("inet polywan pre"));
        assert_eq!(writers(&own, 66), None);
        let named = ruleset(r#"[{"mangle":{"key":{"ct":{"key":"label"}},"value":"vpn"}}]"#);
        assert!(writers(&named, 66).unwrap().contains("cannot tell"));
    }

    fn route(dst: &str, ifindex: u32, metric: u32) -> crate::netlink::msg::ObservedRoute {
        use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteMessage, RouteType};
        let n: IpNet = dst.parse().unwrap();
        let mut m = RouteMessage::default();
        m.header.address_family = if n.addr().is_ipv4() {
            netlink_packet_route::AddressFamily::Inet
        } else {
            netlink_packet_route::AddressFamily::Inet6
        };
        m.header.kind = RouteType::Unicast;
        m.header.destination_prefix_length = n.prefix_len();
        m.attributes
            .push(RouteAttribute::Table(crate::netlink::msg::TABLE_MAIN));
        if n.prefix_len() > 0 {
            m.attributes.push(RouteAttribute::Destination(match n.addr() {
                IpAddr::V4(a) => RouteAddress::Inet(a),
                IpAddr::V6(a) => RouteAddress::Inet6(a),
            }));
        }
        m.attributes.push(RouteAttribute::Oif(ifindex));
        m.attributes.push(RouteAttribute::Priority(metric));
        crate::netlink::msg::ObservedRoute::parse(&m).unwrap()
    }

    /// FR-UDP-6's direction test: the longest match through a downlink
    /// (interface 3 here), a router behind it included.
    #[test]
    fn the_longest_match_decides_the_direction() {
        let downlinks = BTreeSet::from([3]);
        let mut main = MainRoutes::default();
        for r in [
            route("0.0.0.0/0", 2, 0),
            route("192.168.1.0/24", 3, 0),
            route("10.50.0.0/16", 3, 0),
            route("10.50.7.0/24", 2, 0),
            route("172.16.0.0/16", 3, 10),
            route("172.16.0.0/16", 2, 5),
            route("2001:db8:1::/64", 3, 256),
            route("::/0", 2, 1024),
        ] {
            main.add(&r, &downlinks, &BTreeMap::new());
        }
        let through = |a: &str| main.through_downlink(a.parse().unwrap());
        assert!(through("192.168.1.20"), "a downlink's network");
        assert!(through("10.50.1.1"), "a network behind a downlink router");
        assert!(!through("10.50.7.1"), "a longer route through an uplink");
        assert!(!through("8.8.8.8"), "the default route");
        assert!(!through("172.16.1.1"), "the lower metric through an uplink");
        assert!(through("2001:db8:1::5"));
        assert!(!through("2001:db8:2::5"));
        let mut both = MainRoutes::default();
        both.add(&route("10.9.0.0/16", 3, 0), &downlinks, &BTreeMap::new());
        both.add(&route("10.9.0.0/16", 2, 0), &downlinks, &BTreeMap::new());
        assert!(
            !both.through_downlink("10.9.0.1".parse().unwrap()),
            "one metric, an uplink among them"
        );
    }

    /// With `nexthop_compat_mode` 0 a route through a nexthop object carries
    /// only its id (PK10-R4).
    #[test]
    fn nexthop_objects_answer_by_their_interfaces() {
        let downlinks = BTreeSet::from([3]);
        let objects = BTreeMap::from([(7, vec![3]), (8, vec![3, 2]), (9, Vec::new())]);
        let mut main = MainRoutes::default();
        for (dst, id) in [
            ("10.7.0.0/16", 7),
            ("10.8.0.0/16", 8),
            ("10.9.0.0/16", 9),
            ("10.10.0.0/16", 10),
        ] {
            let mut r = route(dst, 3, 0);
            r.nexthops.clear();
            r.nexthop_id = Some(id);
            main.add(&r, &downlinks, &objects);
        }
        let through = |a: &str| main.through_downlink(a.parse().unwrap());
        assert!(through("10.7.0.1"), "an object through a downlink");
        assert!(!through("10.8.0.1"), "a group with an uplink member");
        assert!(!through("10.9.0.1"), "an object through no known interface");
        assert!(!through("10.10.0.1"), "an object the view lacks");
    }

    #[test]
    fn candidates_pass_every_test() {
        use crate::netlink::conntrack::{Labels, Ports};
        let downlinks = BTreeSet::from([3]);
        let mut main = MainRoutes::default();
        main.add(&route("192.168.1.0/24", 3, 0), &downlinks, &BTreeMap::new());
        main.add(&route("0.0.0.0/0", 2, 0), &downlinks, &BTreeMap::new());
        let plan = ResetPlan {
            paths: Vec::new(),
            router: BTreeSet::from(["192.168.1.1".parse().unwrap()]),
            downlinks,
            nexthops: BTreeMap::new(),
            dry_run: false,
        };
        let path = |v4: Option<bool>| ResetPath {
            uplink: "a".into(),
            value: 0x0100_0000,
            mask: 0xff00_0000,
            translates: [v4, Some(false)],
        };
        let entry = |src: &str, labels: Option<Labels>| {
            Entry::for_tests(
                Tuple {
                    src: src.parse().unwrap(),
                    dst: "198.51.100.7".parse().unwrap(),
                    protocol: IPPROTO_UDP,
                    ports: Ports::Ports { src: 5000, dst: 53 },
                },
                9,
                0x0100_0000,
                labels,
            )
        };
        let host = entry("192.168.1.20", None);
        assert!(candidate(&host, &path(Some(false)), &plan, &main));
        assert!(
            !candidate(&host, &path(Some(true)), &plan, &main),
            "a translated family needs a translated entry"
        );
        assert!(!candidate(&host, &path(None), &plan, &main), "an unknown translation");
        let mut nat = host.clone();
        nat.status = 1 << 4;
        assert!(candidate(&nat, &path(Some(true)), &plan, &main));
        assert!(
            candidate(
                &entry("192.168.1.20", Some(Labels::of([5, 62]))),
                &path(Some(false)),
                &plan,
                &main
            ),
            "foreign labels only"
        );
        for (e, why) in [
            (entry("192.168.1.20", Some(Labels::of([64]))), "R"),
            (entry("192.168.1.20", Some(Labels::of([64 + 2]))), "M without R"),
            (entry("192.168.1.1", None), "the router's address"),
            (entry("203.0.113.9", None), "a source routed through an uplink"),
        ] {
            assert!(!candidate(&e, &path(Some(false)), &plan, &main), "{why}");
        }
        let mut dnat = host.clone();
        dnat.status = 1 << 5;
        assert!(!candidate(&dnat, &path(Some(false)), &plan, &main), "destination NAT");
        let mut helper = host.clone();
        helper.helper = Some("sip".into());
        assert!(!candidate(&helper, &path(Some(false)), &plan, &main), "a helper");
        let mut expected = host.clone();
        expected.master = true;
        assert!(!candidate(&expected, &path(Some(false)), &plan, &main), "expected");
        let mut zoned = host;
        zoned.zone = 4;
        assert!(!candidate(&zoned, &path(Some(false)), &plan, &main), "a zone");
    }

    #[test]
    fn a_cancel_is_seen_by_every_copy() {
        let c = Cancel::default();
        let lane = c.clone();
        assert!(!lane.cancelled());
        c.cancel();
        assert!(lane.cancelled());
    }
}
