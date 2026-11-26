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
    BIT_W, Batch, Dump, EBUSY, ENOENT, ENOSPC, Entry, Filter, IPPROTO_TCP, IPPROTO_UDP, Identity, Mutator, Outcome,
    Tuple,
};

/// The kernel's conntrack hash size, a setting below `/proc/sys`: an
/// enumeration is complete only when it did not change meanwhile
/// (PK10-D1).
const BUCKETS: &str = "net/netfilter/nf_conntrack_buckets";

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
    match crate::sysctl::read(BUCKETS) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !Path::new("/sys/module/nf_conntrack").exists() => {
            Ok(None)
        }
        Err(e) => Err(format!("/proc/sys/{BUCKETS}: {e}")),
    }
}

/// The mutation socket, its failure as the jobs report it.
fn mutator() -> Result<Mutator, String> {
    Mutator::new().map_err(|e| format!("conntrack: {e}"))
}

/// A dump of `filter`, its failure as the jobs report it.
fn start(filter: Filter) -> Result<Dump, String> {
    Dump::start(filter).map_err(|e| format!("conntrack dump: {e}"))
}

/// The entries of `dump`'s next datagram, its failure as the jobs report
/// it.
async fn next(dump: &mut Dump) -> Result<Option<Vec<Entry>>, String> {
    dump.next().await.map_err(|e| format!("conntrack dump: {e}"))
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
    let mut m = mutator()?;
    let mut dump = start(Filter::All)?;
    let mut failed = 0u64;
    let mut unknown = 0u64;
    while let Some(entries) = next(&mut dump).await? {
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
const CANCELLED: &str = "cancelled by a reload that turned UDP recovery off or changed the uplinks, downlinks or translations the reset judges, or by a change of the loaded table that may have removed its label rules; run it again if needed";

/// What a reset judges, frozen when it is queued (design note 10 D9).
#[derive(Clone, Debug)]
pub struct ResetPlan {
    pub paths: Vec<ResetPath>,
    pub direction: Direction,
    pub dry_run: bool,
}

/// What FR-UDP-6's direction test reads besides the main table, frozen
/// with the job.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Direction {
    /// Every address of the router.
    pub router: BTreeSet<IpAddr>,
    /// The downlinks' interface indexes.
    pub downlinks: BTreeSet<u32>,
    /// The other configured interfaces' indexes: the uplinks' and the
    /// overlays' (a flow from one is never "undeclared", FR-UDP-5).
    pub configured: BTreeSet<u32>,
    /// The interfaces of the view's nexthop objects (a group's members'),
    /// for routes that carry only `RTA_NH_ID` (`nexthop_compat_mode` 0);
    /// empty for an object that routes through no known interface.
    pub nexthops: BTreeMap<u32, Vec<u32>>,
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

/// Where a prefix's routes of the main table go.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Via {
    /// Through these interfaces (several routes of one metric, or a
    /// multipath route).
    Interfaces(BTreeSet<u32>),
    /// Through no known interface, or not unicast.
    Nothing,
    /// Routes with selectors (a source prefix, a TOS): no answer.
    Ambiguous,
}

/// The main table's longest matches (FR-UDP-6's direction test, FR-UDP-3's
/// "reselected the failed path").
#[derive(Debug, Default)]
pub struct MainRoutes {
    /// By truncated prefix: the lowest metric and where its routes go.
    prefixes: HashMap<IpNet, (u32, Via)>,
    lengths: BTreeSet<(bool, u8)>,
}

impl MainRoutes {
    pub fn add(&mut self, r: &crate::netlink::msg::ObservedRoute, nexthops: &BTreeMap<u32, Vec<u32>>) {
        use std::collections::hash_map::Entry;
        let net = crate::detect::prefix(r);
        let interfaces: BTreeSet<u32> = match r.nexthop_id {
            Some(id) if r.nexthops.is_empty() => nexthops.get(&id).into_iter().flatten().copied().collect(),
            _ => r.nexthops.iter().map(|h| h.ifindex).collect(),
        };
        let via = if r.source_prefix.is_some() || r.tos != 0 {
            Via::Ambiguous
        } else if r.kind == netlink_packet_route::route::RouteType::Unicast && !interfaces.is_empty() {
            Via::Interfaces(interfaces)
        } else {
            Via::Nothing
        };
        self.lengths.insert((net.addr().is_ipv4(), net.prefix_len()));
        match self.prefixes.entry(net) {
            Entry::Vacant(v) => {
                v.insert((r.metric, via));
            }
            Entry::Occupied(mut o) => {
                let slot = o.get_mut();
                slot.1 = match (std::mem::replace(&mut slot.1, Via::Nothing), via) {
                    (Via::Ambiguous, _) | (_, Via::Ambiguous) => Via::Ambiguous,
                    (_, via) if r.metric < slot.0 => {
                        slot.0 = r.metric;
                        via
                    }
                    (old, _) if r.metric > slot.0 => old,
                    (Via::Interfaces(mut a), Via::Interfaces(b)) => {
                        a.extend(b);
                        Via::Interfaces(a)
                    }
                    _ => Via::Nothing,
                };
            }
        }
    }

    /// Where the longest match of `a` among prefixes longer than `min` goes.
    fn longest(&self, a: IpAddr, min: Option<u8>) -> Option<&Via> {
        let v4 = a.is_ipv4();
        self.lengths
            .iter()
            .rev()
            .filter(|(f, len)| *f == v4 && min.is_none_or(|m| *len > m))
            .find_map(|(_, len)| {
                let net = IpNet::new(a, *len).ok()?.trunc();
                self.prefixes.get(&net).map(|(_, via)| via)
            })
    }

    /// Whether the longest match of `a` goes through downlinks only.
    pub fn through_downlink(&self, a: IpAddr, downlinks: &BTreeSet<u32>) -> bool {
        matches!(self.longest(a, None), Some(Via::Interfaces(i)) if i.is_subset(downlinks))
    }

    /// The interface the longest match of `a` goes through when it goes
    /// through interfaces none of which is in `downlinks` or `configured`
    /// (the lowest index of several).
    pub fn through_undeclared(&self, a: IpAddr, downlinks: &BTreeSet<u32>, configured: &BTreeSet<u32>) -> Option<u32> {
        match self.longest(a, None) {
            Some(Via::Interfaces(i)) if i.iter().all(|x| !downlinks.contains(x) && !configured.contains(x)) => {
                i.first().copied()
            }
            _ => None,
        }
    }

    /// Whether the main bypass (INV-1: routes longer than `/1` or `/7`)
    /// routes `a` through `ifindex` alone.
    pub fn bypass_through(&self, a: IpAddr, ifindex: u32) -> bool {
        let min = Family::of(a).short_len();
        matches!(self.longest(a, Some(min)), Some(Via::Interfaces(i)) if i.len() == 1 && i.contains(&ifindex))
    }
}

/// The main table of both families, read by the job itself: the view keeps
/// neither the private prefixes routed through a router behind a downlink
/// nor the routes through the uplinks (design note 9 D2).
async fn main_routes(direction: &Direction) -> Result<MainRoutes, String> {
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
                main.add(&r, &direction.nexthops);
            }
        }
    }
    Ok(main)
}

/// Whether an entry is a reset's candidate on its path (FR-UDP-6), once it
/// is UDP and carries the path value.
fn candidate(e: &Entry, path: &ResetPath, direction: &Direction, main: &MainRoutes) -> bool {
    let src = e.original.src;
    let family = usize::from(!e.is_ipv4());
    e.movable()
        && !e.labels.is_some_and(|l| l.any_polywan())
        && !direction.router.contains(&src)
        && main.through_downlink(src, &direction.downlinks)
        && match path.translates[family] {
            Some(true) => e.source_nat(),
            Some(false) => true,
            None => false,
        }
}

/// The interface an entry's flow comes from when it is not a declared one
/// (FR-UDP-5 as amended, the owner's decision after the home-lab
/// inventory): UDP, movable, no PolyWAN label bit, its original source
/// not the router's and routed by the main table through interfaces that
/// are neither downlinks, uplinks nor overlays (a container engine's or a
/// hypervisor's bridge left undeclared, a router behind such an
/// interface). Recovery cannot judge such a flow, and a reset never
/// selects it.
fn undeclared(e: &Entry, direction: &Direction, main: &MainRoutes) -> Option<u32> {
    let src = e.original.src;
    if e.original.protocol != IPPROTO_UDP
        || !e.movable()
        || e.labels.is_some_and(|l| l.any_polywan())
        || direction.router.contains(&src)
    {
        return None;
    }
    main.through_undeclared(src, &direction.downlinks, &direction.configured)
}

/// A deletion's result (FR-UDP-4).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Deletion {
    Deleted,
    /// The entry ended meanwhile.
    Ended,
    /// Refused: accelerated (PLAT-6).
    Refused,
    Failed,
}

fn deletion(outcome: &Option<Outcome>) -> Deletion {
    match outcome {
        Some(Ok(())) => Deletion::Deleted,
        Some(Err(e)) if e.errno == ENOENT => Deletion::Ended,
        Some(Err(e)) if e.errno == EBUSY => Deletion::Refused,
        Some(Err(_)) | None => Deletion::Failed,
    }
}

/// The count of a deletion's result among `deleted`, `ended`, `refused`
/// and `failed`.
fn tally(d: Deletion, [deleted, ended, refused, failed]: [&mut u64; 4]) {
    *match d {
        Deletion::Deleted => deleted,
        Deletion::Ended => ended,
        Deletion::Refused => refused,
        Deletion::Failed => failed,
    } += 1;
}

/// Whether `id` is selected for the first time (PK10-D2): beyond
/// [`REMEMBERED`] entries, a repeated one is counted again.
fn first_seen(seen: &mut HashSet<Identity>, id: Identity) -> bool {
    if seen.len() < REMEMBERED {
        seen.insert(id)
    } else {
        !seen.contains(&id)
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
    let main = main_routes(&plan.direction).await?;
    let mut m = mutator()?;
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
        let mut dump = start(filter)?;
        while let Some(entries) = next(&mut dump).await? {
            let mut selected = Vec::new();
            for e in entries.iter().filter(|e| e.original.protocol == IPPROTO_UDP) {
                if !candidate(e, path, &plan.direction, &main) {
                    done.counts.excluded += 1;
                    continue;
                }
                if !first_seen(&mut seen, e.identity()) {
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
                    let c = &mut done.counts;
                    tally(
                        deletion(o),
                        [&mut c.deleted, &mut c.ended, &mut c.refused, &mut c.failed],
                    );
                }
                if let Some(e) = batch.error {
                    return Err(format!("conntrack: {e}"));
                }
            }
        }
    }
    Ok(())
}

/// What a recovery evaluation judges, frozen when it is queued (design
/// note 10 D8): one uplink's path value, its evaluated families, and the
/// inputs of the unlabelled count.
#[derive(Clone, Debug)]
pub struct RecoveryPlan {
    /// The uplink's path value and translations, as a reset sees them
    /// (FR-UDP-5's unlabelled candidates are the reset's).
    pub path: ResetPath,
    pub families: Vec<RecoveryFamily>,
    pub direction: Direction,
}

/// One evaluated family: H, D, the failed path's interface, and whether
/// anything may be deleted (not when every path of the family is
/// unhealthy, FR-UDP-3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryFamily {
    pub family: Family,
    pub healthy: BTreeSet<crate::model::UplinkId>,
    pub fallthrough: crate::recovery::Fallthrough,
    pub delete: bool,
    /// The failed path's interface, for FR-UDP-3's "reselected".
    pub ifindex: Option<u32>,
}

/// One family's outcome.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FamilyRecovered {
    pub counts: crate::doc::event::RecoveryCounts,
    pub reselected: u64,
    /// The reset's candidates on the path (FR-UDP-5).
    pub unlabelled: u64,
    /// UDP flows from interfaces that are not declared, by interface
    /// index (FR-UDP-5 as amended).
    pub undeclared: BTreeMap<u32, u64>,
}

/// What an evaluation did, per family in the plan's order, and why it
/// stopped when its dump did not complete.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recovered {
    pub families: Vec<FamilyRecovered>,
    pub error: Option<String>,
}

/// Why an evaluation stopped when the State cancelled it (PK10-D7).
const SUPERSEDED: &str = "cancelled: its inputs changed";

/// UDP recovery's evaluation of one failed uplink (FR-UDP-3, FR-UDP-4):
/// one dump filtered by its path value for every evaluated family, the
/// entries FR-UDP-3 selects deleted by original tuple and id straight
/// from it, in batches; the unlabelled candidates counted.
pub async fn recover(plan: &RecoveryPlan, cancel: &Cancel) -> Recovered {
    let mut out = Recovered {
        families: vec![FamilyRecovered::default(); plan.families.len()],
        error: None,
    };
    if let Err(why) = recover_into(plan, cancel, &mut out).await {
        out.error = Some(why);
    }
    out
}

async fn recover_into(plan: &RecoveryPlan, cancel: &Cancel, out: &mut Recovered) -> Result<(), String> {
    let main = main_routes(&plan.direction).await?;
    let mut m = mutator()?;
    let mut seen = HashSet::new();
    let filter = Filter::Mark {
        value: plan.path.value,
        mask: plan.path.mask,
    };
    let mut dump = start(filter)?;
    while let Some(entries) = next(&mut dump).await? {
        if cancel.cancelled() {
            return Err(SUPERSEDED.into());
        }
        // Per entry selected: its family's index and whether its
        // destination returns to the failed path.
        let mut selected: Vec<(&Entry, usize, bool)> = Vec::new();
        for e in &entries {
            let family = Family::of(e.original.src);
            let Some(i) = plan.families.iter().position(|f| f.family == family) else {
                continue;
            };
            let f = &plan.families[i];
            let done = &mut out.families[i];
            done.counts.examined += 1;
            if e.mark & plan.path.mask != plan.path.value {
                continue;
            }
            if f.delete && crate::recovery::deletes(e, &f.healthy, f.fallthrough) {
                if first_seen(&mut seen, e.identity()) {
                    let back = f.ifindex.is_some_and(|x| main.bypass_through(e.original.dst, x));
                    selected.push((e, i, back));
                }
            } else if e.original.protocol == IPPROTO_UDP && candidate(e, &plan.path, &plan.direction, &main) {
                done.unlabelled += 1;
            } else if let Some(i) = undeclared(e, &plan.direction, &main) {
                *done.undeclared.entry(i).or_default() += 1;
            }
        }
        for chunk in selected.chunks(m.batch()) {
            if cancel.cancelled() {
                return Err(SUPERSEDED.into());
            }
            let entries: Vec<&Entry> = chunk.iter().map(|(e, ..)| *e).collect();
            let batch: Batch = m.delete(&entries).await.map_err(|e| format!("conntrack: {e}"))?;
            for ((_, i, back), o) in chunk.iter().zip(&batch.outcomes) {
                let done = &mut out.families[*i];
                let d = deletion(o);
                done.reselected += u64::from(d == Deletion::Deleted && *back);
                let c = &mut done.counts;
                tally(d, [&mut c.deleted, &mut c.ended, &mut c.refused, &mut c.failed]);
            }
            if let Some(e) = batch.error {
                return Err(format!("conntrack: {e}"));
            }
        }
    }
    Ok(())
}

/// What a portal-login window's sweep did, and why it is incomplete when
/// it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Swept {
    pub deleted: u64,
    pub ended: u64,
    pub incomplete: Option<String>,
}

/// The sweep of an ended portal-login window (FR-KS-4): one dump filtered
/// by the uplink's path value (`value` under `mask`), every entry that
/// carries W and is not TCP deleted by original tuple and id straight from
/// it, in batches, so that its next packet opens a new connection the
/// policies and the VPN classify. TCP connections are left to the kill
/// switch's reset. Complete only when the dump completed and every deletion
/// succeeded or found the entry gone.
pub async fn sweep(value: u32, mask: u32, cancel: &Cancel) -> Swept {
    let mut out = Swept::default();
    if let Err(why) = sweep_into(value, mask, cancel, &mut out).await {
        out.incomplete = Some(why);
    }
    out
}

async fn sweep_into(value: u32, mask: u32, cancel: &Cancel, out: &mut Swept) -> Result<(), String> {
    let mut m = mutator()?;
    let mut seen = HashSet::new();
    let mut dump = start(Filter::Mark { value, mask })?;
    let mut failed = 0u64;
    while let Some(entries) = next(&mut dump).await? {
        if cancel.cancelled() {
            return Err("cancelled: a window opened on the line".into());
        }
        let selected: Vec<&Entry> = entries
            .iter()
            .filter(|e| {
                e.mark & mask == value
                    && e.original.protocol != IPPROTO_TCP
                    && e.labels.is_some_and(|l| l.has(BIT_W))
                    && first_seen(&mut seen, e.identity())
            })
            .collect();
        for chunk in selected.chunks(m.batch()) {
            if cancel.cancelled() {
                return Err("cancelled: a window opened on the line".into());
            }
            let batch: Batch = m.delete(chunk).await.map_err(|e| format!("conntrack: {e}"))?;
            for o in &batch.outcomes {
                let (mut refused, mut f) = (0, 0);
                tally(deletion(o), [&mut out.deleted, &mut out.ended, &mut refused, &mut f]);
                failed += refused + f;
            }
            if let Some(e) = batch.error {
                return Err(format!("conntrack: {e}"));
            }
        }
    }
    if failed > 0 {
        return Err(format!("{failed} deletions failed"));
    }
    Ok(())
}

/// The transport entries of a WireGuard device (design note 10 D13,
/// PK10-D14): per family and endpoint port (peers usually share one), a
/// dump filtered in the kernel by UDP and the ports in the original
/// direction, the destination addresses compared here (6.1 to 7.1 compare
/// IPv6 addresses inverted), the source among the router's addresses (a
/// LAN host's flow on the same ports is not the transport); each entry's
/// default zone and mark, kept while streaming. Every dump must complete.
pub async fn transport(
    listen_port: u16,
    endpoints: &[std::net::SocketAddr],
    router: &BTreeSet<IpAddr>,
    cancel: &Cancel,
) -> Result<Vec<(bool, u32)>, String> {
    tokio::time::timeout(
        TRANSPORT_BUDGET,
        transport_dumps(listen_port, endpoints, router, cancel),
    )
    .await
    .unwrap_or_else(|_| Err("the lookup exceeded its time".into()))
}

/// A transport lookup's bounds (PK10-R25): it never holds the conntrack
/// lane for long, and a device with more endpoint ports is not looked up
/// (its line stays unnamed).
const TRANSPORT_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);
const TRANSPORT_PORTS: usize = 8;

async fn transport_dumps(
    listen_port: u16,
    endpoints: &[std::net::SocketAddr],
    router: &BTreeSet<IpAddr>,
    cancel: &Cancel,
) -> Result<Vec<(bool, u32)>, String> {
    let mut by_port: BTreeMap<(bool, u16), BTreeSet<IpAddr>> = BTreeMap::new();
    for e in endpoints {
        by_port.entry((e.is_ipv6(), e.port())).or_default().insert(e.ip());
    }
    if by_port.len() > TRANSPORT_PORTS {
        return Err(format!("more than {TRANSPORT_PORTS} endpoint ports"));
    }
    let mut out = Vec::new();
    for ((ipv6, port), addresses) in by_port {
        let filter = Filter::Ports {
            ipv6,
            protocol: IPPROTO_UDP,
            src: listen_port,
            dst: port,
        };
        let mut dump = start(filter)?;
        while let Some(entries) = next(&mut dump).await? {
            if cancel.cancelled() {
                return Err("cancelled for a clear or a reset".into());
            }
            out.extend(
                entries
                    .iter()
                    .filter(|x| addresses.contains(&x.original.dst) && router.contains(&x.original.src))
                    .map(|x| (x.default_zone(), x.mark)),
            );
        }
    }
    Ok(out)
}

/// The uplink a transport's entries all leave through (FR-KS-13, design
/// note 10 D13): at least one entry, every one in the default zone with
/// the same uplink's path value; `uplinks` gives each configured uplink's
/// path value under the mask. An inference, documented: WireGuard's
/// socket may live in another namespace, a local flow may match.
pub fn transport_line<'a>(
    entries: &[(bool, u32)],
    mask: u32,
    uplinks: impl IntoIterator<Item = (&'a str, u32)>,
) -> Option<&'a str> {
    let (&(_, first), rest) = entries.split_first()?;
    let value = first & mask;
    if entries.iter().any(|(zone, _)| !zone) || rest.iter().any(|(_, m)| m & mask != value) {
        return None;
    }
    uplinks.into_iter().find(|(_, v)| *v == value).map(|(n, _)| n)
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
            main.add(&r, &BTreeMap::new());
        }
        let through = |a: &str| main.through_downlink(a.parse().unwrap(), &downlinks);
        assert!(through("192.168.1.20"), "a downlink's network");
        assert!(through("10.50.1.1"), "a network behind a downlink router");
        assert!(!through("10.50.7.1"), "a longer route through an uplink");
        assert!(!through("8.8.8.8"), "the default route");
        assert!(!through("172.16.1.1"), "the lower metric through an uplink");
        assert!(through("2001:db8:1::5"));
        assert!(!through("2001:db8:2::5"));
        let mut both = MainRoutes::default();
        both.add(&route("10.9.0.0/16", 3, 0), &BTreeMap::new());
        both.add(&route("10.9.0.0/16", 2, 0), &BTreeMap::new());
        assert!(
            !both.through_downlink("10.9.0.1".parse().unwrap(), &downlinks),
            "one metric, an uplink among them"
        );
        assert!(
            !both.bypass_through("10.9.0.1".parse().unwrap(), 2),
            "not through 2 alone"
        );
        // FR-UDP-3's reselected: the main bypass, longer than /1 or /7.
        assert!(main.bypass_through("10.50.7.1".parse().unwrap(), 2));
        assert!(
            !main.bypass_through("8.8.8.8".parse().unwrap(), 2),
            "the default route is no bypass"
        );
        assert!(!main.bypass_through("2001:db8:2::5".parse().unwrap(), 2));
        assert!(main.bypass_through("172.16.1.1".parse().unwrap(), 2));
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
            main.add(&r, &objects);
        }
        let through = |a: &str| main.through_downlink(a.parse().unwrap(), &downlinks);
        assert!(through("10.7.0.1"), "an object through a downlink");
        assert!(!through("10.8.0.1"), "a group with an uplink member");
        assert!(!through("10.9.0.1"), "an object through no known interface");
        assert!(!through("10.10.0.1"), "an object the view lacks");
    }

    /// FR-UDP-5 as amended: flows from an undeclared bridge are counted by
    /// interface; downlinks', uplinks', overlays', the router's and
    /// labelled flows are not.
    #[test]
    fn undeclared_flows_are_counted_by_interface() {
        use crate::netlink::conntrack::{Labels, Ports};
        let mut main = MainRoutes::default();
        main.add(&route("192.168.1.0/24", 3, 0), &BTreeMap::new());
        main.add(&route("0.0.0.0/0", 2, 0), &BTreeMap::new());
        main.add(&route("172.17.0.0/16", 9, 0), &BTreeMap::new());
        main.add(&route("10.8.0.0/24", 7, 0), &BTreeMap::new());
        let d = Direction {
            router: BTreeSet::from(["192.168.1.1".parse().unwrap(), "172.17.0.1".parse().unwrap()]),
            downlinks: BTreeSet::from([3]),
            configured: BTreeSet::from([2, 7]),
            nexthops: BTreeMap::new(),
        };
        let entry = |src: &str, protocol: u8, labels: Option<Labels>| {
            Entry::for_tests(
                Tuple {
                    src: src.parse().unwrap(),
                    dst: "198.51.100.7".parse().unwrap(),
                    protocol,
                    ports: Ports::Ports { src: 5000, dst: 53 },
                },
                9,
                0x0100_0000,
                labels,
            )
        };
        assert_eq!(undeclared(&entry("172.17.0.2", IPPROTO_UDP, None), &d, &main), Some(9));
        assert_eq!(
            undeclared(&entry("172.17.0.2", IPPROTO_UDP, Some(Labels::of([5]))), &d, &main),
            Some(9),
            "foreign labels only"
        );
        for (e, why) in [
            (entry("172.17.0.2", 6, None), "TCP"),
            (entry("172.17.0.2", IPPROTO_UDP, Some(Labels::of([64]))), "labelled"),
            (entry("172.17.0.1", IPPROTO_UDP, None), "the router's address"),
            (entry("192.168.1.20", IPPROTO_UDP, None), "a downlink"),
            (entry("10.8.0.5", IPPROTO_UDP, None), "an overlay"),
            (entry("203.0.113.9", IPPROTO_UDP, None), "through an uplink"),
        ] {
            assert_eq!(undeclared(&e, &d, &main), None, "{why}");
        }
    }

    #[test]
    fn candidates_pass_every_test() {
        use crate::netlink::conntrack::{Labels, Ports};
        let downlinks = BTreeSet::from([3]);
        let mut main = MainRoutes::default();
        main.add(&route("192.168.1.0/24", 3, 0), &BTreeMap::new());
        main.add(&route("0.0.0.0/0", 2, 0), &BTreeMap::new());
        let plan = Direction {
            router: BTreeSet::from(["192.168.1.1".parse().unwrap()]),
            downlinks,
            configured: BTreeSet::from([2, 7]),
            nexthops: BTreeMap::new(),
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

    /// D13's attribution: one uplink's value on every entry, all in the
    /// default zone.
    #[test]
    fn a_transport_names_its_line_only_when_single() {
        let mask = 0xff00_0000;
        let uplinks = [("a", 0x0100_0000), ("b", 0x0200_0000)];
        assert_eq!(transport_line(&[(true, 0x0100_0000)], mask, uplinks), Some("a"));
        assert_eq!(
            transport_line(&[(true, 0x0200_0012), (true, 0x0200_0000)], mask, uplinks),
            Some("b"),
            "bits outside the field"
        );
        assert_eq!(transport_line(&[], mask, uplinks), None, "none found");
        assert_eq!(
            transport_line(&[(true, 0x0100_0000), (true, 0x0200_0000)], mask, uplinks),
            None,
            "two uplinks"
        );
        assert_eq!(transport_line(&[(false, 0x0100_0000)], mask, uplinks), None, "a zone");
        assert_eq!(
            transport_line(&[(true, 0x0300_0000)], mask, uplinks),
            None,
            "no such uplink"
        );
        assert_eq!(transport_line(&[(true, 0)], mask, uplinks), None, "unpinned");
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
