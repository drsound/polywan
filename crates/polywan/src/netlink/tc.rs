//! Traffic control on the flowtable's devices (FR-OFL-7, owner O7, design
//! note 11 D8): the classifiers that choose a class from the packet mark,
//! which accelerated packets do not receive, read from the qdiscs, classes
//! and filters of each device, and a subscription to `RTNLGRP_TC` that
//! reads them again at every change, apart from the ruleset's inspection
//! (a shaper whose rate a script changes several times a second costs a
//! netlink read per change, not a ruleset listing).
//!
//! Messages are kept raw (`struct tcmsg` and its attributes):
//! netlink-packet-route 0.33 decodes few kinds, and one it failed on would
//! fail the dump. Only the egress side is read: a device's ingress filters
//! run before the flowtable's ingress hook, so accelerated packets meet
//! them exactly as the others; on the way out, an accelerated packet has
//! skipped the rules that set the mark.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use super::{Message, Notification, Subscription, attributes, dump_each, groups};
use crate::groups::tcx::Gate as Tcx;

pub const RTM_NEWQDISC: u16 = 36;
pub const RTM_GETQDISC: u16 = 38;
pub const RTM_NEWTCLASS: u16 = 40;
pub const RTM_GETTCLASS: u16 = 42;
pub const RTM_NEWTFILTER: u16 = 44;
pub const RTM_GETTFILTER: u16 = 46;

/// Whether `kind` is a traffic-control message (qdiscs, classes, filters,
/// chains), which [`Message::Tc`] keeps raw.
pub fn is_tc(kind: u16) -> bool {
    (36..=47).contains(&kind) || (100..=103).contains(&kind)
}

/// The size of `struct tcmsg`.
const TCMSG: usize = 20;

const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;

/// `TC_H_ROOT`, `TC_H_INGRESS`, and clsact's egress minor (`TC_H_MIN_EGRESS`).
const ROOT: u32 = 0xffff_ffff;
const INGRESS: u32 = 0xffff_fff1;
const CLSACT_EGRESS: u32 = 0xffff_fff3;

const TCA_CAKE_FLOW_MODE: u16 = 5;
const TCA_CAKE_NAT: u16 = 11;
const TCA_CAKE_FWMARK: u16 = 18;
/// CAKE's flow modes that isolate hosts (srchost, dsthost, hosts,
/// dual-srchost, dual-dsthost, triple-isolate, its default).
const CAKE_FLOW_HOSTS: [u32; 6] = [1, 2, 3, 5, 6, 7];
const CAKE_FLOW_TRIPLE: u32 = 7;
const TCA_FLOW_KEYS: u16 = 1;
const FLOW_KEY_MARK: u32 = 7;
const TCA_U32_MARK: u16 = 10;
const TCA_BASIC_EMATCHES: u16 = 2;
const TCA_CGROUP_EMATCHES: u16 = 3;
const TCA_EMATCH_TREE_LIST: u16 = 2;
const TCF_EM_META: u16 = 4;
const TCF_EM_IPT: u16 = 9;
const TCA_EM_META_HDR: u16 = 1;
const TCF_META_ID_NFMARK: u16 = 12;
/// `TCA_FLOWER_KEY_CT_STATE` to `TCA_FLOWER_KEY_CT_LABELS_MASK`.
const FLOWER_CT: std::ops::RangeInclusive<u16> = 91..=98;

/// How long a reading of every watched device may take (FR-OFL-8's 1 s
/// verdict, with the coalescing): a device not read within it is
/// "inspection incomplete" (Codex PK11B-T59).
const READ_BUDGET: Duration = Duration::from_millis(800);
/// How long a dump may stay silent.
const IDLE: Duration = Duration::from_secs(1);
/// Readings made again, at most, when a change arrived meanwhile.
const REREADS: usize = 3;
/// `TCM_IFINDEX_MAGIC_BLOCK`: a shared block's filters, dumped or
/// notified without their devices (Codex PK11B-T56).
const MAGIC_BLOCK: u32 = 0xffff_ffff;
/// The `flow` keys of the packet mark and of conntrack (`nfct`, its
/// tuple's addresses and ports), which accelerated packets leave without
/// (Codex PK11B-T57, owner O10).
const FLOW_KEYS_NFCT: std::ops::RangeInclusive<u32> = 8..=12;
/// At most this many qdiscs, classes and filters per device are judged; a
/// device with more is "inspection incomplete".
const OBJECTS_MAX: usize = 4096;
/// Notifications within this time of the first make one read.
const COALESCE: Duration = Duration::from_millis(100);
/// The pause before a failed subscription is opened again.
const RETRY: Duration = Duration::from_secs(5);

/// A traffic-control message as the kernel sent it: its type and its
/// payload (`struct tcmsg` and the attributes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcRaw {
    pub kind: u16,
    pub payload: Vec<u8>,
}

impl TcRaw {
    /// A dump request for `ifindex`'s objects under `parent` (0: all).
    pub fn request(kind: u16, ifindex: u32, parent: u32) -> TcRaw {
        let mut payload = vec![0u8; TCMSG];
        payload[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        payload[12..16].copy_from_slice(&parent.to_ne_bytes());
        TcRaw { kind, payload }
    }

    fn word(&self, at: usize) -> Option<u32> {
        let b = self.payload.get(at..at + 4)?;
        Some(u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn ifindex(&self) -> Option<u32> {
        self.word(4)
    }

    fn handle(&self) -> u32 {
        self.word(8).unwrap_or(0)
    }

    fn parent(&self) -> u32 {
        self.word(12).unwrap_or(0)
    }

    fn info(&self) -> u32 {
        self.word(16).unwrap_or(0)
    }

    fn attribute(&self, kind: u16) -> Result<Option<&[u8]>, String> {
        if self.payload.len() < TCMSG {
            return Err("a short traffic-control message".to_owned());
        }
        for a in attributes(&self.payload, TCMSG) {
            let (k, v) = a?;
            if k == kind {
                return Ok(Some(v));
            }
        }
        Ok(None)
    }

    fn kind_name(&self) -> Result<String, String> {
        let v = self.attribute(TCA_KIND)?.unwrap_or_default();
        let v = v.split(|b| *b == 0).next().unwrap_or_default();
        Ok(String::from_utf8_lossy(v).into_owned())
    }
}

/// A handle as `tc` prints it.
fn handle(h: u32) -> String {
    match h {
        ROOT => "root".to_owned(),
        CLSACT_EGRESS => "egress".to_owned(),
        _ if h & 0xffff == 0 => format!("{:x}:", h >> 16),
        _ => format!("{:x}:{:x}", h >> 16, h & 0xffff),
    }
}

/// What a classifier does that offload cares about.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// It chooses a class from the packet mark or conntrack fields
    /// (`offload_tc_mark_filter`).
    Mark,
    /// PolyWAN cannot tell (`offload_inspection_incomplete`).
    Unknown,
}

/// A qdisc or filter of a device and its verdict.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Classifier {
    /// `qdisc cake 1:` or `filter fw, parent 1:, priority 49152`.
    pub object: String,
    /// What it does: `fwmark 0xff`, `classifies by the packet mark`, …
    pub what: String,
    pub verdict: Verdict,
}

/// A qdisc's verdicts: CAKE with a non-zero `fwmark` mask (owner O7; a
/// qdisc added again without the option shows `fwmark 0`), and CAKE with
/// `nat` and a per-host isolation (owner 2026-11-02: measured on 7.1 and
/// 6.1, per-host fairness behind masquerade went from 50/50 to 80/20 with
/// the flowtable, accelerated packets leaving without their conntrack
/// entry).
pub fn qdisc(m: &TcRaw) -> Result<Vec<Classifier>, String> {
    if m.kind_name()? != "cake" {
        return Ok(Vec::new());
    }
    let Some(options) = m.attribute(TCA_OPTIONS)? else {
        return Ok(Vec::new());
    };
    let object = format!("qdisc cake {}", handle(m.handle()));
    let (mut fwmark, mut nat, mut mode) = (0u32, false, CAKE_FLOW_TRIPLE);
    for a in attributes(options, 0) {
        let (k, v) = a?;
        let word = (v.len() >= 4).then(|| u32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
        match (k, word) {
            (TCA_CAKE_FWMARK, Some(w)) => fwmark = w,
            (TCA_CAKE_NAT, Some(w)) => nat = w != 0,
            (TCA_CAKE_FLOW_MODE, Some(w)) => mode = w,
            _ => {}
        }
    }
    let mut out = Vec::new();
    if fwmark != 0 {
        out.push(Classifier {
            object: object.clone(),
            what: format!("fwmark {fwmark:#x}"),
            verdict: Verdict::Mark,
        });
    }
    if nat && CAKE_FLOW_HOSTS.contains(&mode) {
        out.push(Classifier {
            object,
            what: "nat".to_owned(),
            verdict: Verdict::Mark,
        });
    }
    Ok(out)
}

/// A filter's verdict. `fw` classifies by mark also without entries (its
/// old method uses the mark as the class); `flow` by its keys, `u32` by
/// its mark match, `basic` and `cgroup` by a `meta` ematch on `nf_mark`;
/// flower by its conntrack keys, which accelerated packets leave without
/// (measured on 7.1 and 6.1, owner 2026-11-02); `bpf` and an `ipt` ematch
/// cannot be judged; flower without them, `matchall` and `route` classify
/// by what accelerated packets keep.
pub fn filter(m: &TcRaw) -> Result<Option<Classifier>, String> {
    let kind = m.kind_name()?;
    let at = if m.ifindex() == Some(MAGIC_BLOCK) {
        format!("block {}", m.parent())
    } else {
        format!("parent {}", handle(m.parent()))
    };
    let object = format!("filter {kind}, {at}, priority {}", m.info() >> 16);
    let mark = |what: &str| {
        Some(Classifier {
            object: object.clone(),
            what: what.to_owned(),
            verdict: Verdict::Mark,
        })
    };
    let unknown = |what: String| {
        Some(Classifier {
            object: object.clone(),
            what,
            verdict: Verdict::Unknown,
        })
    };
    let options = m.attribute(TCA_OPTIONS)?;
    let option = |kind: u16| -> Result<Option<&[u8]>, String> {
        for a in attributes(options.unwrap_or_default(), 0) {
            let (k, v) = a?;
            if k == kind {
                return Ok(Some(v));
            }
        }
        Ok(None)
    };
    Ok(match kind.as_str() {
        "fw" => mark("classifies by the packet mark"),
        "flow" => match option(TCA_FLOW_KEYS)? {
            Some(v) if v.len() >= 4 => {
                let keys = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
                if keys & (1 << FLOW_KEY_MARK) != 0 {
                    mark("hashes or maps the packet mark")
                } else if FLOW_KEYS_NFCT.clone().any(|k| keys & (1 << k) != 0) {
                    mark("hashes or maps conntrack fields")
                } else {
                    None
                }
            }
            _ => None,
        },
        "u32" => option(TCA_U32_MARK)?.and_then(|_| mark("matches the packet mark")),
        "basic" | "cgroup" => {
            let key = if kind == "basic" {
                TCA_BASIC_EMATCHES
            } else {
                TCA_CGROUP_EMATCHES
            };
            match option(key)?.map(ematches).transpose()? {
                Some(Some(Verdict::Mark)) => mark("matches the packet mark (meta nf_mark)"),
                Some(Some(Verdict::Unknown)) => unknown("uses an ipt ematch, which PolyWAN cannot classify".to_owned()),
                _ => None,
            }
        }
        "flower" => {
            let mut ct = false;
            for a in attributes(options.unwrap_or_default(), 0) {
                ct |= FLOWER_CT.contains(&a?.0);
            }
            if ct { mark("matches conntrack fields") } else { None }
        }
        "matchall" | "route" => None,
        "" => return Err("a filter without its kind".to_owned()),
        other => unknown(format!("uses the {other} classifier, which PolyWAN cannot classify")),
    })
}

/// The verdict of an ematch tree: a `meta` match on `nf_mark`, or an `ipt`
/// match (xtables matches, the mark's among them).
fn ematches(tree: &[u8]) -> Result<Option<Verdict>, String> {
    let mut verdict = None;
    for a in attributes(tree, 0) {
        let (k, list) = a?;
        if k != TCA_EMATCH_TREE_LIST {
            continue;
        }
        for e in attributes(list, 0) {
            let (_, e) = e?;
            if e.len() < 8 {
                return Err("a short ematch".to_owned());
            }
            let kind = u16::from_ne_bytes([e[2], e[3]]);
            match kind {
                TCF_EM_META => {
                    for m in attributes(&e[8..], 0) {
                        let (k, v) = m?;
                        if k == TCA_EM_META_HDR && v.len() >= 8 {
                            let left = u16::from_ne_bytes([v[0], v[1]]) & 0x7ff;
                            let right = u16::from_ne_bytes([v[4], v[5]]) & 0x7ff;
                            if left == TCF_META_ID_NFMARK || right == TCF_META_ID_NFMARK {
                                return Ok(Some(Verdict::Mark));
                            }
                        }
                    }
                }
                TCF_EM_IPT => verdict = Some(Verdict::Unknown),
                _ => {}
            }
        }
    }
    Ok(verdict)
}

/// The classifiers of a device's dumped qdiscs and filters (in any order).
pub fn classify(messages: &[TcRaw]) -> Result<Vec<Classifier>, String> {
    let mut out = BTreeSet::new();
    for m in messages {
        let c = match m.kind {
            RTM_NEWQDISC => qdisc(m)?,
            RTM_NEWTFILTER => filter(m)?.into_iter().collect(),
            _ => Vec::new(),
        };
        out.extend(c);
    }
    Ok(out.into_iter().collect())
}

/// The parents whose filters run on the way out: every qdisc but the
/// ingress one (clsact: its egress side), and every class.
fn egress_parents(qdiscs: &[TcRaw], classes: &[TcRaw]) -> Result<Vec<u32>, String> {
    let mut parents = BTreeSet::new();
    for q in qdiscs {
        let h = q.handle();
        match q.kind_name()?.as_str() {
            "clsact" => {
                parents.insert(CLSACT_EGRESS);
            }
            _ if q.parent() == INGRESS => {}
            _ if h != 0 => {
                parents.insert(h);
            }
            _ => {}
        }
    }
    parents.extend(classes.iter().map(TcRaw::handle).filter(|h| *h != 0));
    Ok(parents.into_iter().collect())
}

/// Reads `ifindex`'s traffic control on the way out, by then: its qdiscs
/// and classes, then the filters of every egress parent, those of a
/// shared block included (they come with the block's index instead of the
/// device's, Codex PK11B-T56); at most [`OBJECTS_MAX`] objects, counted as
/// they arrive (T62); and its TCX egress programs, which are no
/// traffic-control objects, under `tcx` (limit FW11, design note 14 D12).
pub async fn read(ifindex: u32, until: Instant, tcx: Tcx) -> Result<Vec<Classifier>, String> {
    let mut count = 0usize;
    let mut dump = async |kind: u16, parent: u32| -> Result<Vec<TcRaw>, String> {
        let mut out = Vec::new();
        let mut over = false;
        let left = until.saturating_duration_since(Instant::now());
        let interrupted = tokio::time::timeout(
            left,
            dump_each(Message::Tc(TcRaw::request(kind, ifindex, parent)), IDLE, |m| {
                if let Message::Tc(t) = m
                    && (t.ifindex() == Some(ifindex) || (kind == RTM_GETTFILTER && t.ifindex() == Some(MAGIC_BLOCK)))
                {
                    count += 1;
                    if count > OBJECTS_MAX {
                        over = true;
                        return std::ops::ControlFlow::Break(());
                    }
                    out.push(t);
                }
                std::ops::ControlFlow::Continue(())
            }),
        )
        .await
        .map_err(|_| "not read within the reading's time".to_owned())?
        .map_err(|e| e.to_string())?;
        if over {
            return Err(format!("more than {OBJECTS_MAX} qdiscs, classes and filters"));
        }
        if interrupted {
            return Err("the kernel interrupted the dump".to_owned());
        }
        Ok(out)
    };
    let qdiscs = dump(RTM_GETQDISC, 0).await?;
    let classes = dump(RTM_GETTCLASS, 0).await?;
    let mut all: Vec<TcRaw> = qdiscs.clone();
    for p in egress_parents(&qdiscs, &classes)? {
        all.extend(dump(RTM_GETTFILTER, p).await?);
    }
    let mut found = classify(&all)?;
    found.extend(crate::groups::tcx::egress(ifindex, tcx).await);
    Ok(found)
}

/// One reading of the watched devices, by index.
pub type Reading = BTreeMap<u32, Result<Vec<Classifier>, String>>;

/// Reads every device of `watched` within [`READ_BUDGET`].
async fn read_all(watched: &BTreeSet<u32>, until: Instant, tcx: Tcx) -> Reading {
    let mut out = Reading::new();
    for i in watched {
        out.insert(*i, read(*i, until, tcx).await);
    }
    out
}

/// One reading of `watched` within [`READ_BUDGET`], outside a
/// subscription (online `check-config`).
pub async fn read_once(watched: &BTreeSet<u32>, tcx: Tcx) -> Reading {
    read_all(watched, Instant::now() + READ_BUDGET, tcx).await
}

/// The watched devices a notification queued up to the fence's marker
/// concerns (all of them for a shared block's or a loss).
fn changed_meanwhile(sub: &mut Subscription, watched: &BTreeSet<u32>) -> std::io::Result<BTreeSet<u32>> {
    sub.mark()?;
    let mut changed = BTreeSet::new();
    loop {
        let (notifications, complete) = sub.drain(256)?;
        for n in notifications {
            match &n {
                Notification::Message {
                    message: Message::Tc(t),
                    ..
                } => match t.ifindex() {
                    Some(MAGIC_BLOCK) => changed.extend(watched),
                    Some(i) if watched.contains(&i) => {
                        changed.insert(i);
                    }
                    _ => {}
                },
                Notification::Overrun | Notification::Undecodable(_) => changed.extend(watched),
                Notification::Message { .. } => {}
            }
        }
        if complete {
            return Ok(changed);
        }
    }
}

/// Whether a notification may change a watched device's reading.
fn relevant(n: &Notification, watched: &BTreeSet<u32>) -> bool {
    match n {
        Notification::Message {
            message: Message::Tc(t),
            ..
        } => t.ifindex().is_some_and(|i| i == MAGIC_BLOCK || watched.contains(&i)),
        Notification::Overrun | Notification::Undecodable(_) => true,
        Notification::Message { .. } => false,
    }
}

/// Follows the subscription: a reading at the start, when the watched
/// devices change, and [`COALESCE`] after a change on a watched device or
/// a loss of notifications; notifications that arrive during a reading
/// ask for the next. Returns when `send` fails or the State drops the
/// sender of `watched`.
async fn run<F, Fut>(receive_buffer: usize, mut watched: watch::Receiver<BTreeSet<u32>>, tcx: Tcx, send: F)
where
    F: Fn(Reading) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    loop {
        let mut sub = match Subscription::new(&[groups::TC], receive_buffer) {
            Ok(s) => s,
            Err(e) => {
                let e = format!("traffic-control subscription: {e}");
                let devices = watched.borrow().clone();
                if !send(devices.iter().map(|i| (*i, Err(e.clone()))).collect()).await {
                    return;
                }
                tokio::time::sleep(RETRY).await;
                continue;
            }
        };
        let mut due = Some(Instant::now());
        'follow: loop {
            let wake = due;
            tokio::select! {
                n = sub.next() => match n {
                    Ok(n) => {
                        if relevant(&n, &watched.borrow()) {
                            due.get_or_insert(Instant::now() + COALESCE);
                        }
                    }
                    Err(_) => break,
                },
                changed = watched.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    due = Some(Instant::now());
                }
                () = tokio::time::sleep_until(wake.unwrap_or_else(Instant::now)), if wake.is_some() => {
                    due = None;
                    let devices = watched.borrow_and_update().clone();
                    // Read again the devices a change reached during the
                    // reading (Codex PK11B-T59), within one budget and up to
                    // REREADS times; those still changing are published as
                    // unread, so that their known causes stay, and read
                    // again next (T63).
                    let until = Instant::now() + READ_BUDGET;
                    let mut reading = read_all(&devices, until, tcx).await;
                    let mut lost = false;
                    for attempt in 1..=REREADS {
                        let changed = match changed_meanwhile(&mut sub, &devices) {
                            Ok(c) => c,
                            Err(_) => {
                                lost = true;
                                devices.clone()
                            }
                        };
                        if changed.is_empty() {
                            break;
                        }
                        if attempt == REREADS || lost || Instant::now() >= until {
                            for i in changed {
                                reading.insert(i, Err("its traffic control kept changing while it was read".to_owned()));
                            }
                            due = Some(Instant::now() + COALESCE);
                            break;
                        }
                        reading.extend(read_all(&changed, until, tcx).await);
                    }
                    if !send(reading).await {
                        return;
                    }
                    if lost {
                        break 'follow;
                    }
                }
            }
        }
        tokio::time::sleep(RETRY).await;
    }
}

/// A running subscription, ended when dropped.
pub struct Handle {
    /// Tells its readings from those of a subscription ended before.
    pub generation: u64,
    watched: watch::Sender<BTreeSet<u32>>,
    _task: crate::probe::AbortOnDrop,
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handle").field("generation", &self.generation).finish()
    }
}

impl Handle {
    /// Starts [`run`] on `runtime`, watching `watched`.
    pub fn spawn<F, Fut>(
        runtime: &tokio::runtime::Handle,
        receive_buffer: usize,
        generation: u64,
        watched: BTreeSet<u32>,
        tcx: Tcx,
        send: F,
    ) -> Handle
    where
        F: Fn(Reading) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = bool> + Send + 'static,
    {
        let (tx, rx) = watch::channel(watched);
        Handle {
            generation,
            watched: tx,
            _task: crate::probe::AbortOnDrop(runtime.spawn(run(receive_buffer, rx, tcx, send))),
        }
    }

    /// Changes the watched devices, which reads them at once.
    pub fn watch(&self, watched: BTreeSet<u32>) {
        self.watched.send_replace(watched);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut v = u16::try_from(4 + value.len()).unwrap().to_ne_bytes().to_vec();
        v.extend_from_slice(&kind.to_ne_bytes());
        v.extend_from_slice(value);
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
        v
    }

    fn msg(kind: u16, handle: u32, parent: u32, info: u32, name: &str, options: Option<Vec<u8>>) -> TcRaw {
        let mut m = TcRaw::request(kind, 7, parent);
        m.payload[8..12].copy_from_slice(&handle.to_ne_bytes());
        m.payload[16..20].copy_from_slice(&info.to_ne_bytes());
        m.payload.extend(attr(TCA_KIND, format!("{name}\0").as_bytes()));
        if let Some(o) = options {
            m.payload.extend(attr(TCA_OPTIONS, &o));
        }
        m
    }

    fn meta(left: u16, right: u16) -> Vec<u8> {
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&left.to_ne_bytes());
        hdr.extend_from_slice(&[0, 0]);
        hdr.extend_from_slice(&right.to_ne_bytes());
        hdr.extend_from_slice(&[0, 0]);
        attr(TCA_EM_META_HDR, &hdr)
    }

    fn ematch(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut e = vec![0, 0];
        e.extend_from_slice(&kind.to_ne_bytes());
        e.extend_from_slice(&[0; 4]);
        e.extend_from_slice(data);
        attr(1, &e)
    }

    #[test]
    #[ignore = "rewrites the fuzz seeds: cargo test -p polywan --lib fuzz_seeds -- --ignored"]
    fn fuzz_seeds() {
        let prio = 49152 << 16 | 0x0008;
        let messages = [
            msg(
                RTM_NEWQDISC,
                0x1_0000,
                ROOT,
                0,
                "cake",
                Some(attr(TCA_CAKE_FWMARK, &0xffu32.to_ne_bytes())),
            ),
            msg(
                RTM_NEWTFILTER,
                1,
                0x1_0000,
                prio,
                "flow",
                Some(attr(TCA_FLOW_KEYS, &1u32.to_ne_bytes())),
            ),
            msg(RTM_NEWTFILTER, 1, 0x1_0000, prio, "fw", None),
        ];
        let d: Vec<u8> = messages
            .iter()
            .flat_map(|m| crate::fuzzing::nlmsg(m.kind, 0, 0, 0, &m.payload))
            .collect();
        crate::fuzzing::seed("netlink", "tc", Some(0), &d);
    }

    #[test]
    fn mark_classifiers_and_the_others() {
        let prio = 49152 << 16 | 0x0008;
        let cake = |mask: u32| {
            msg(
                RTM_NEWQDISC,
                0x1_0000,
                ROOT,
                0,
                "cake",
                Some(attr(TCA_CAKE_FWMARK, &mask.to_ne_bytes())),
            )
        };
        let flow = |keys: u32| {
            msg(
                RTM_NEWTFILTER,
                1,
                0x1_0000,
                prio,
                "flow",
                Some(attr(TCA_FLOW_KEYS, &keys.to_ne_bytes())),
            )
        };
        let basic = |em: Vec<u8>| {
            msg(
                RTM_NEWTFILTER,
                1,
                0x1_0000,
                prio,
                "basic",
                Some(attr(TCA_BASIC_EMATCHES, &attr(TCA_EMATCH_TREE_LIST, &em))),
            )
        };
        let nfmark = TCF_META_ID_NFMARK | (2 << 12);
        let cases = [
            (cake(0xff), Some(("qdisc cake 1:", "fwmark 0xff", Verdict::Mark))),
            (cake(0), None),
            (
                msg(
                    RTM_NEWQDISC,
                    0x1_0000,
                    ROOT,
                    0,
                    "cake",
                    Some(
                        [
                            attr(TCA_CAKE_FLOW_MODE, &5u32.to_ne_bytes()),
                            attr(TCA_CAKE_NAT, &1u32.to_ne_bytes()),
                        ]
                        .concat(),
                    ),
                ),
                Some(("qdisc cake 1:", "nat", Verdict::Mark)),
            ),
            (
                msg(
                    RTM_NEWQDISC,
                    0x1_0000,
                    ROOT,
                    0,
                    "cake",
                    Some(
                        [
                            attr(TCA_CAKE_FLOW_MODE, &4u32.to_ne_bytes()),
                            attr(TCA_CAKE_NAT, &1u32.to_ne_bytes()),
                        ]
                        .concat(),
                    ),
                ),
                None,
            ),
            (msg(RTM_NEWQDISC, 0x1_0000, ROOT, 0, "htb", None), None),
            (
                msg(RTM_NEWTFILTER, 0, 0x1_0000, prio, "fw", None),
                Some((
                    "filter fw, parent 1:, priority 49152",
                    "classifies by the packet mark",
                    Verdict::Mark,
                )),
            ),
            (
                flow(1 << FLOW_KEY_MARK | 1),
                Some((
                    "filter flow, parent 1:, priority 49152",
                    "hashes or maps the packet mark",
                    Verdict::Mark,
                )),
            ),
            (flow(0b11), None),
            (
                flow(1 << 9),
                Some((
                    "filter flow, parent 1:, priority 49152",
                    "hashes or maps conntrack fields",
                    Verdict::Mark,
                )),
            ),
            (
                {
                    let mut m = msg(RTM_NEWTFILTER, 0, 7, prio, "fw", None);
                    m.payload[4..8].copy_from_slice(&MAGIC_BLOCK.to_ne_bytes());
                    m
                },
                Some((
                    "filter fw, block 7, priority 49152",
                    "classifies by the packet mark",
                    Verdict::Mark,
                )),
            ),
            (
                msg(
                    RTM_NEWTFILTER,
                    1,
                    0x1_0000,
                    prio,
                    "u32",
                    Some(attr(TCA_U32_MARK, &[0; 12])),
                ),
                Some((
                    "filter u32, parent 1:, priority 49152",
                    "matches the packet mark",
                    Verdict::Mark,
                )),
            ),
            (
                msg(RTM_NEWTFILTER, 1, 0x1_0000, prio, "u32", Some(attr(5, &[0; 16]))),
                None,
            ),
            (
                basic(ematch(TCF_EM_META, &meta(nfmark, 0))),
                Some((
                    "filter basic, parent 1:, priority 49152",
                    "matches the packet mark (meta nf_mark)",
                    Verdict::Mark,
                )),
            ),
            (basic(ematch(TCF_EM_META, &meta(6, 0))), None),
            (
                basic(ematch(TCF_EM_IPT, &[])),
                Some((
                    "filter basic, parent 1:, priority 49152",
                    "uses an ipt ematch, which PolyWAN cannot classify",
                    Verdict::Unknown,
                )),
            ),
            (
                msg(RTM_NEWTFILTER, 1, CLSACT_EGRESS, prio, "bpf", None),
                Some((
                    "filter bpf, parent egress, priority 49152",
                    "uses the bpf classifier, which PolyWAN cannot classify",
                    Verdict::Unknown,
                )),
            ),
            (
                msg(RTM_NEWTFILTER, 1, 0x1_0000, prio, "flower", Some(attr(95, &[0; 4]))),
                Some((
                    "filter flower, parent 1:, priority 49152",
                    "matches conntrack fields",
                    Verdict::Mark,
                )),
            ),
            (
                msg(RTM_NEWTFILTER, 1, 0x1_0000, prio, "flower", Some(attr(5, &[0; 4]))),
                None,
            ),
            (msg(RTM_NEWTFILTER, 1, 0x1_0000, prio, "matchall", None), None),
        ];
        for (m, want) in cases {
            let got = classify(std::slice::from_ref(&m)).unwrap();
            let want: Vec<Classifier> = want
                .into_iter()
                .map(|(o, w, v)| Classifier {
                    object: o.to_owned(),
                    what: w.to_owned(),
                    verdict: v,
                })
                .collect();
            assert_eq!(got, want, "{m:?}");
        }
    }

    #[test]
    fn egress_parents_skip_the_ingress_side() {
        let q = |handle: u32, parent: u32, kind: &str| msg(RTM_NEWQDISC, handle, parent, 0, kind, None);
        let qdiscs = [
            q(0x1_0000, ROOT, "htb"),
            q(0xffff_0000, INGRESS, "ingress"),
            q(0, ROOT, "noqueue"),
            q(0x8001_0000, 0x1_0010, "fq_codel"),
        ];
        let classes = [msg(RTM_NEWTCLASS, 0x1_0010, 0x1_0000, 0, "htb", None)];
        assert_eq!(
            egress_parents(&qdiscs, &classes).unwrap(),
            vec![0x1_0000, 0x1_0010, 0x8001_0000]
        );
        let clsact = [q(0xffff_0000, INGRESS, "clsact")];
        assert_eq!(egress_parents(&clsact, &[]).unwrap(), vec![CLSACT_EGRESS]);
    }

    #[test]
    fn malformed_messages_fail() {
        let mut m = msg(RTM_NEWTFILTER, 1, 0x1_0000, 0, "basic", None);
        m.payload.extend([200, 0, 2, 0]);
        assert!(classify(&[m]).is_err());
        assert!(
            classify(&[TcRaw {
                kind: RTM_NEWQDISC,
                payload: vec![0; 8]
            }])
            .is_err()
        );
    }
}
