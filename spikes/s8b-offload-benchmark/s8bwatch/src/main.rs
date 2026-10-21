//! S8b Q5: a minimal retirement watcher, like the daemon's.
//!
//!   s8bwatch --file RETIRE.nft --delay-ms D --log LOG [--nft PATH]
//!
//! Subscribed to the route, rule and nexthop notifications of both families,
//! link and neighbour notifications (rtnetlink) and nftables notifications
//! (NFNLGRP_NFTABLES). A relevant event starts a retirement D ms later
//! (coalescing: further events before it are answered by the same
//! retirement); a retirement is one `nft -f RETIRE.nft` child (the prepared
//! transaction, as the daemon applies nftables). Events arriving while a
//! retirement runs are kept and answered by one more retirement, D ms after
//! the first of them (at once if that time has passed when the child exits).
//!
//! Relevant: every route, rule, nexthop and link notification; a neighbour
//! notification only when an entry's link-layer address changes (IPv4 and
//! IPv6: per interface and destination; bridge FDB: a MAC address moving to
//! another port), never for state changes; an nftables generation
//! notification (NFT_MSG_NEWGEN, one per committed transaction) unless its
//! NFTA_GEN_PROC_PID is the PID of a child this watcher started (its own
//! transactions, recognised by PID, never by the process name). A lost
//! notification (ENOBUFS) counts as an event (resynchronisation).
//!
//! Messages already queued when a retirement is due are handled first, so the
//! retirement answers every event received before its submission; an event
//! received before the running retirement's submission but handled after it
//! is logged as covered. A failed child (non-zero exit) or a failed spawn
//! leaves the events unanswered: retried 100 ms later (plus the delay). Own
//! children are remembered for 10 s after their exit (bounded), so that
//! their generation notification is recognised before or after the exit.
//!
//! Log, one line per item, CLOCK_MONOTONIC seconds first: "T START", "T READY"
//! (both sockets subscribed), "T EV KIND DETAIL[ covered]", "T OWN nftgen
//! PID", "T SUBMIT PID", "T DONE PID RC[ FAILED]", "T SPAWN-FAILED ERROR",
//! "T OVERRUN SOCKET" (lost notifications: an observation failure; the
//! neighbour and FDB caches are not rebuilt). Not covered (spike): an
//! initial neighbour/FDB dump, a deleted and re-added neighbour with another
//! address (deletion forgets the entry), FDB entries are keyed by MAC and
//! VLAN without the bridge.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, ErrorKind, Write};
use std::process::Command;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::Duration;

use netlink_sys::Socket;
use rustix::time::{ClockId, clock_gettime};

const NETLINK_ROUTE: isize = 0;
const NETLINK_NETFILTER: isize = 12;
// rtnetlink groups (RTNLGRP_*): link, neigh, IPv4 route and rule, IPv6 route and rule, nexthop
const GROUPS: [u32; 7] = [1, 3, 7, 8, 11, 19, 32];
const NFNLGRP_NFTABLES: u32 = 7;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_NEWNEIGH: u16 = 28;
const RTM_DELNEIGH: u16 = 29;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_NEWNEXTHOP: u16 = 104;
const RTM_DELNEXTHOP: u16 = 105;
const NFT_NEWGEN: u16 = (10 << 8) | 15;
const NLMSG_ERROR: u16 = 2;
const AF_INET: u8 = 2;
const AF_BRIDGE: u8 = 7;

fn now() -> f64 {
    let t = clock_gettime(ClockId::Monotonic);
    t.tv_sec as f64 + t.tv_nsec as f64 / 1e9
}

fn usage() -> ! {
    eprintln!("usage: s8bwatch --file RETIRE.nft --delay-ms D --log LOG [--nft PATH]");
    std::process::exit(2)
}

enum Msg {
    Ready,
    Event { t: f64, kind: String, detail: String },
    NftGen { t: f64, pid: u32, name: String },
    Overrun { t: f64, socket: &'static str },
    Done { t: f64, pid: u32, rc: i32 },
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_ne_bytes([b[i], b[i + 1]])
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// Attributes (type, payload) of a netlink/rtnetlink message body from `off`.
fn attrs(b: &[u8], mut off: usize) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while off + 4 <= b.len() {
        let len = u16_at(b, off) as usize;
        if len < 4 || off + len > b.len() {
            break;
        }
        out.push((u16_at(b, off + 2) & 0x3fff, &b[off + 4..off + len]));
        off += (len + 3) & !3;
    }
    out
}

/// Every message of one datagram: (type, body without the 16-byte header).
fn messages(b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 16 <= b.len() {
        let len = u32_at(b, off) as usize;
        if len < 16 || off + len > b.len() {
            break;
        }
        out.push((u16_at(b, off + 4), &b[off + 16..off + len]));
        off += (len + 3) & !3;
    }
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
}

fn subscribe(protocol: isize, groups: &[u32]) -> Socket {
    let mut s = Socket::new(protocol).unwrap_or_else(|e| {
        eprintln!("netlink socket {protocol}: {e}");
        std::process::exit(1)
    });
    s.bind_auto().unwrap_or_else(|e| {
        eprintln!("bind: {e}");
        std::process::exit(1)
    });
    let _ = s.set_rx_buf_sz(4 << 20);
    for g in groups {
        s.add_membership(*g).unwrap_or_else(|e| {
            eprintln!("membership {g}: {e}");
            std::process::exit(1)
        });
    }
    s
}

fn route_thread(tx: Sender<Msg>) {
    let s = subscribe(NETLINK_ROUTE, &GROUPS);
    let _ = tx.send(Msg::Ready);
    // neighbour link-layer addresses: (family, ifindex, destination) -> lladdr;
    // bridge FDB: (lladdr, vlan) -> port ifindex
    let mut neigh: HashMap<(u8, u32, Vec<u8>), Vec<u8>> = HashMap::new();
    let mut fdb: HashMap<(Vec<u8>, Vec<u8>), u32> = HashMap::new();
    let mut buf: Vec<u8> = Vec::with_capacity(1 << 16);
    loop {
        buf.clear();
        match s.recv(&mut buf, 0) {
            Ok(_) => {}
            Err(e) if e.raw_os_error() == Some(105) => {
                let _ = tx.send(Msg::Overrun { t: now(), socket: "route" });
                continue;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("recv route: {e}");
                std::process::exit(1)
            }
        }
        let t = now();
        for (ty, body) in messages(&buf) {
            let ev = |kind: &str, detail: String| Msg::Event { t, kind: kind.to_string(), detail };
            let m = match ty {
                RTM_NEWROUTE | RTM_DELROUTE if !body.is_empty() => {
                    let fam = if body[0] == AF_INET { "route4" } else { "route6" };
                    Some(ev(fam, format!("{} table {}", if ty == RTM_NEWROUTE { "new" } else { "del" }, body.get(4).copied().unwrap_or(0))))
                }
                RTM_NEWRULE | RTM_DELRULE if !body.is_empty() => {
                    let fam = if body[0] == AF_INET { "rule4" } else { "rule6" };
                    Some(ev(fam, (if ty == RTM_NEWRULE { "new" } else { "del" }).to_string()))
                }
                RTM_NEWNEXTHOP | RTM_DELNEXTHOP => Some(ev("nexthop", (if ty == RTM_NEWNEXTHOP { "new" } else { "del" }).to_string())),
                RTM_NEWLINK | RTM_DELLINK if body.len() >= 8 => {
                    Some(ev("link", format!("{} ifindex {}", if ty == RTM_NEWLINK { "new" } else { "del" }, u32_at(body, 4))))
                }
                RTM_NEWNEIGH | RTM_DELNEIGH if body.len() >= 12 => {
                    let fam = body[0];
                    let ifindex = u32_at(body, 4);
                    let a = attrs(body, 12);
                    let get = |k: u16| a.iter().find(|(t, _)| *t == k).map(|(_, v)| v.to_vec());
                    let (dst, ll, vlan) = (get(1), get(2), get(5).unwrap_or_default());
                    if fam == AF_BRIDGE {
                        match (ty, ll) {
                            (RTM_NEWNEIGH, Some(ll)) => {
                                let prev = fdb.insert((ll.clone(), vlan), ifindex);
                                match prev {
                                    Some(p) if p != ifindex => Some(ev("fdb", format!("{} port {p} -> {ifindex}", hex(&ll)))),
                                    _ => None,
                                }
                            }
                            (_, Some(ll)) => {
                                fdb.remove(&(ll, vlan));
                                None
                            }
                            _ => None,
                        }
                    } else {
                        match (ty, dst, ll) {
                            (RTM_NEWNEIGH, Some(dst), Some(ll)) => {
                                let prev = neigh.insert((fam, ifindex, dst.clone()), ll.clone());
                                match prev {
                                    Some(p) if p != ll => Some(ev("neigh", format!("ifindex {ifindex} {} -> {}", hex(&p), hex(&ll)))),
                                    _ => None,
                                }
                            }
                            (RTM_DELNEIGH, Some(dst), _) => {
                                neigh.remove(&(fam, ifindex, dst));
                                None
                            }
                            _ => None,
                        }
                    }
                }
                _ => None,
            };
            if let Some(m) = m
                && tx.send(m).is_err()
            {
                return;
            }
        }
    }
}

fn nft_thread(tx: Sender<Msg>) {
    let s = subscribe(NETLINK_NETFILTER, &[NFNLGRP_NFTABLES]);
    let _ = tx.send(Msg::Ready);
    let mut buf: Vec<u8> = Vec::with_capacity(1 << 16);
    loop {
        buf.clear();
        match s.recv(&mut buf, 0) {
            Ok(_) => {}
            Err(e) if e.raw_os_error() == Some(105) => {
                let _ = tx.send(Msg::Overrun { t: now(), socket: "nft" });
                continue;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("recv nft: {e}");
                std::process::exit(1)
            }
        }
        let t = now();
        for (ty, body) in messages(&buf) {
            if ty == NLMSG_ERROR || ty != NFT_NEWGEN {
                continue;
            }
            // nfgenmsg (4 bytes), then NFTA_GEN_ID (1), NFTA_GEN_PROC_PID (2), NFTA_GEN_PROC_NAME (3)
            let a = attrs(body, 4);
            let pid = a.iter().find(|(k, _)| *k == 2).filter(|(_, v)| v.len() >= 4).map_or(0, |(_, v)| u32::from_be_bytes([v[0], v[1], v[2], v[3]]));
            let name = a
                .iter()
                .find(|(k, _)| *k == 3)
                .map_or(String::new(), |(_, v)| String::from_utf8_lossy(v).trim_end_matches('\0').to_string());
            if tx.send(Msg::NftGen { t, pid, name }).is_err() {
                return;
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opt = |name: &str| -> Option<String> { args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned() };
    let file = opt("--file").unwrap_or_else(|| usage());
    let delay = opt("--delay-ms").and_then(|v| v.parse::<f64>().ok()).unwrap_or_else(|| usage()) / 1000.0;
    let nft = opt("--nft").unwrap_or_else(|| "nft".to_string());
    let mut log = BufWriter::new(File::create(opt("--log").unwrap_or_else(|| usage())).unwrap_or_else(|e| {
        eprintln!("log: {e}");
        std::process::exit(1)
    }));
    let (tx, rx) = mpsc::channel::<Msg>();
    let t1 = tx.clone();
    thread::spawn(move || route_thread(t1));
    let t2 = tx.clone();
    thread::spawn(move || nft_thread(t2));
    let line = |log: &mut BufWriter<File>, s: String| {
        let _ = writeln!(log, "{s}");
        let _ = log.flush();
    };
    line(&mut log, format!("{:.6} START delay_ms {}", now(), delay * 1000.0));
    let mut st = State::default();
    let mut ready = 0;
    loop {
        let msg = match (st.running, st.pending) {
            (None, Some(p)) => {
                let wait = p + delay - now();
                if wait <= 0.0 { Err(RecvTimeoutError::Timeout) } else { rx.recv_timeout(Duration::from_secs_f64(wait)) }
            }
            _ => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        match msg {
            Err(RecvTimeoutError::Timeout) => {
                // The coalescing delay has passed. Messages already queued were
                // received before this submission: handle them first, so that
                // the retirement answers them.
                while let Ok(m) = rx.try_recv() {
                    if let Msg::Ready = m {
                        ready += 1;
                    }
                    st.handle(m, &mut log, &line);
                }
                if st.running.is_some() {
                    continue;
                }
                st.submit_t = now();
                match Command::new(&nft).arg("-f").arg(&file).spawn() {
                    Ok(mut child) => {
                        let pid = child.id();
                        st.children.insert(pid, (st.submit_t, None));
                        st.running = Some(pid);
                        st.pending = None;
                        line(&mut log, format!("{:.6} SUBMIT {pid}", st.submit_t));
                        let txd = tx.clone();
                        thread::spawn(move || {
                            let rc = child.wait().map_or(-1, |s| s.code().unwrap_or(-1));
                            let _ = txd.send(Msg::Done { t: now(), pid, rc });
                        });
                    }
                    Err(e) => {
                        // retried after 100 ms (plus the delay)
                        line(&mut log, format!("{:.6} SPAWN-FAILED {e}", now()));
                        st.pending = Some(now() + 0.1);
                    }
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
            Ok(m) => {
                if let Msg::Ready = m {
                    ready += 1;
                    if ready == 2 {
                        line(&mut log, format!("{:.6} READY", now()));
                    }
                }
                st.handle(m, &mut log, &line);
            }
        }
    }
}

/// The main loop's state: the first unanswered event, the running child,
/// every child of the last 10 s (PID -> submission time, exit time) for
/// recognising its generation notification whether it arrives before or
/// after the child's exit, and the last submission time (events received
/// before it are answered by that submission).
#[derive(Default)]
struct State {
    pending: Option<f64>,
    running: Option<u32>,
    children: HashMap<u32, (f64, Option<f64>)>,
    submit_t: f64,
}

impl State {
    fn event(&mut self, t: f64) -> &'static str {
        if t <= self.submit_t && self.running.is_some() {
            return " covered"; // received before the running retirement was submitted
        }
        self.pending.get_or_insert(t);
        ""
    }
    fn handle(&mut self, m: Msg, log: &mut BufWriter<File>, line: &dyn Fn(&mut BufWriter<File>, String)) {
        let t_now = now();
        // bounded bookkeeping: forget children that exited more than 10 s ago
        self.children.retain(|_, (_, done)| done.is_none_or(|d| t_now - d < 10.0));
        match m {
            Msg::Ready => {}
            Msg::Done { t, pid, rc } => {
                if let Some(c) = self.children.get_mut(&pid) {
                    c.1 = Some(t);
                }
                if self.running == Some(pid) {
                    self.running = None;
                }
                if rc == 0 {
                    line(log, format!("{t:.6} DONE {pid} {rc}"));
                } else {
                    // a failed retirement leaves the events unanswered: retried
                    line(log, format!("{t:.6} DONE {pid} {rc} FAILED"));
                    self.pending.get_or_insert(t + 0.1);
                }
            }
            Msg::NftGen { t, pid, name } => {
                if self.children.contains_key(&pid) {
                    line(log, format!("{t:.6} OWN nftgen {pid}"));
                } else {
                    let c = self.event(t);
                    line(log, format!("{t:.6} EV nftgen pid {pid} {name}{c}"));
                }
            }
            Msg::Event { t, kind, detail } => {
                let c = self.event(t);
                line(log, format!("{t:.6} EV {kind} {detail}{c}"));
            }
            Msg::Overrun { t, socket } => {
                // an observation failure: the caches are not rebuilt (spike);
                // the harness stops the campaign
                let c = self.event(t);
                line(log, format!("{t:.6} OVERRUN {socket}{c}"));
            }
        }
    }
}
