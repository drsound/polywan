//! nftables ruleset notifications (SPEC.md §12.2, FR-FW-1, FR-KS-8,
//! FR-OFL-5): a socket of the `NETLINK_NETFILTER` family subscribed to
//! `NFNLGRP_NFTABLES`, whose only request is its drain's marker (design
//! note 7, D10, PK7-D14).
//!
//! A transaction's object messages (table, chain, rule, set, element list,
//! object, flowtable) carry the requester's port id and name their table in
//! attribute 1; the generation message (`NFT_MSG_NEWGEN`) that ends the
//! transaction carries the same port id and the committing process's pid
//! (`NFTA_GEN_PROC_PID`). Grouping the objects by port id until their
//! generation message attributes each transaction to a process, so that
//! PolyWAN tells its own `nft` children's changes from other software's.
//! Messages with port id 0 come from the kernel itself.

use std::collections::BTreeMap;
use std::io;

use netlink_sys::{AsyncSocket, AsyncSocketExt, TokioSocket, protocols::NETLINK_NETFILTER};

use super::attributes;
use super::conntrack::Error;

/// `NFNLGRP_NFTABLES`.
const GROUP: u32 = 7;
/// `NFNL_SUBSYS_NFTABLES`.
const SUBSYSTEM: u16 = 10;
/// `NFT_MSG_NEWGEN`, `NFT_MSG_GETGEN`.
const NEW_GENERATION: u16 = 15;
const GET_GENERATION: u16 = 16;
/// `NLM_F_REQUEST`.
const REQUEST: u16 = 1;
/// `NFTA_GEN_PROC_PID`.
const GEN_PROC_PID: u16 = 2;
/// `ENOBUFS`.
const ENOBUFS: i32 = 105;
/// `MSG_DONTWAIT` (Linux).
const MSG_DONTWAIT: i32 = 0x40;
/// The netlink header and `struct nfgenmsg`.
const HEADER: usize = 16;
const NFGENMSG: usize = 4;
/// Transactions whose generation message has not arrived yet, at most: the
/// oldest is dropped (its generation message was lost with an overrun).
const OPEN: usize = 64;

/// `NFPROTO_INET`, the family of PolyWAN's table.
pub const INET: u8 = 1;

/// A table some change concerned: its family (`NFPROTO_*`) and name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Table {
    pub family: u8,
    pub name: String,
}

/// What the socket received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A committed transaction: the requester's port id (which the kernel
    /// assigns from the process id in the requester's own pid namespace),
    /// the committing process's id in the initial pid namespace, and the
    /// tables it changed, each once.
    Transaction { port: u32, pid: u32, tables: Vec<Table> },
    /// Changes the kernel made itself (port id 0).
    Kernel(Vec<Table>),
    /// `ENOBUFS`: notifications were lost.
    Overrun,
}

/// One message of the `nf_tables` subsystem.
#[derive(Debug, PartialEq, Eq)]
enum Message {
    Object {
        port: u32,
        table: Table,
    },
    Generation {
        port: u32,
        pid: u32,
    },
    /// The answer to the socket's own request (its port `own`, never 0).
    Answer {
        seq: u32,
    },
}

/// The `nf_tables` messages of `datagram`, in order; other subsystems' and
/// malformed messages are skipped.
fn messages(datagram: &[u8], own: u32) -> Vec<Message> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + HEADER <= datagram.len() {
        let word = |at: usize| {
            u32::from_ne_bytes([
                datagram[off + at],
                datagram[off + at + 1],
                datagram[off + at + 2],
                datagram[off + at + 3],
            ])
        };
        let len = word(0) as usize;
        if len < HEADER || off + len > datagram.len() {
            break;
        }
        let kind = u16::from_ne_bytes([datagram[off + 4], datagram[off + 5]]);
        let seq = word(8);
        let port = word(12);
        let message = &datagram[off..off + len];
        off += (len + 3) & !3;
        if own != 0 && port == own {
            out.push(Message::Answer { seq });
            continue;
        }
        if kind >> 8 != SUBSYSTEM || message.len() < HEADER + NFGENMSG {
            continue;
        }
        let mut attrs = attributes(message, HEADER + NFGENMSG).map_while(Result::ok);
        if kind & 0xff == NEW_GENERATION {
            // A big-endian u32.
            if let Some((_, v)) = attrs.find(|(k, _)| *k == GEN_PROC_PID)
                && let Ok(b) = <[u8; 4]>::try_from(v)
            {
                out.push(Message::Generation {
                    port,
                    pid: u32::from_be_bytes(b),
                });
            }
            continue;
        }
        if let Some((_, v)) = attrs.find(|(k, _)| *k == 1) {
            out.push(Message::Object {
                port,
                table: Table {
                    family: message[HEADER],
                    name: string(v),
                },
            });
        }
    }
    out
}

/// A datagram as a subscription and a rule dump read it
/// (`crate::fuzzing`).
pub(crate) fn fuzz_datagram(datagram: &[u8]) {
    let _ = Transactions {
        own: 7,
        ..Transactions::default()
    }
    .feed(datagram);
    let _ = table_xt(&[datagram.to_vec()], 0x0001_0203);
}

/// Groups messages into transactions by port id (see the module).
#[derive(Debug, Default)]
struct Transactions {
    /// The open transactions by port id, each with its opening number (the
    /// order of its first object message) and its tables.
    open: BTreeMap<u32, (u64, Vec<Table>)>,
    /// The opening number of the next transaction.
    opened: u64,
    /// The socket's port, and the answers to its requests received.
    own: u32,
    answers: Vec<u32>,
}

impl Transactions {
    /// The events that `datagram` completes.
    fn feed(&mut self, datagram: &[u8]) -> Vec<Event> {
        let mut out = Vec::new();
        let mut kernel: Vec<Table> = Vec::new();
        for m in messages(datagram, self.own) {
            match m {
                Message::Object { port: 0, table } => {
                    if !kernel.contains(&table) {
                        kernel.push(table);
                    }
                }
                Message::Object { port, table } => {
                    // Full: the oldest open transaction is dropped, not the
                    // lowest port id, which may be one still running.
                    if !self.open.contains_key(&port)
                        && self.open.len() >= OPEN
                        && let Some(oldest) = self.open.iter().min_by_key(|(_, (n, _))| *n).map(|(p, _)| *p)
                    {
                        self.open.remove(&oldest);
                    }
                    let n = self.opened;
                    self.opened += 1;
                    let (_, tables) = self.open.entry(port).or_insert_with(|| (n, Vec::new()));
                    if !tables.contains(&table) {
                        tables.push(table);
                    }
                }
                Message::Generation { port, pid } => {
                    if let Some((_, tables)) = self.open.remove(&port) {
                        out.push(Event::Transaction { port, pid, tables });
                    }
                }
                Message::Answer { seq } => self.answers.push(seq),
            }
        }
        if !kernel.is_empty() {
            out.push(Event::Kernel(kernel));
        }
        out
    }
}

/// The subscribed socket.
pub struct Subscription {
    socket: TokioSocket,
    transactions: Transactions,
    ready: std::collections::VecDeque<Event>,
    /// The sequence number of the marker awaited, and of the last one sent.
    marker: Option<u32>,
    seq: u32,
    /// The receive buffer, kept across drains.
    buf: Box<[u8]>,
}

impl Subscription {
    pub fn new(receive_buffer: usize) -> io::Result<Subscription> {
        let mut socket = TokioSocket::new(NETLINK_NETFILTER)?;
        let s = socket.socket_mut();
        let own = s.bind_auto()?.port_number();
        super::set_receive_buffer(s, receive_buffer)?;
        s.add_membership(GROUP)?;
        Ok(Subscription {
            socket,
            transactions: Transactions {
                own,
                ..Transactions::default()
            },
            ready: std::collections::VecDeque::new(),
            marker: None,
            seq: 0,
            buf: vec![0u8; 64 << 10].into_boxed_slice(),
        })
    }

    /// Sends the drain's marker: a request for the current generation,
    /// whose answer the kernel queues behind every notification already
    /// queued, so that [`Subscription::drain`] stops there rather than at
    /// an empty socket that sustained changes never leave (PK7-D14). An
    /// answer the full socket drops shows as an overrun.
    pub fn mark(&mut self) -> io::Result<()> {
        self.seq = self.seq.wrapping_add(1);
        // AF_UNSPEC, NFNETLINK_V0, resource id 0.
        let m = super::conntrack::nfnetlink_message(SUBSYSTEM, GET_GENERATION, REQUEST, self.seq, 0, &[]);
        self.socket.socket_ref().send(&m, 0)?;
        self.transactions.answers.clear();
        self.marker = Some(self.seq);
        Ok(())
    }

    /// The events already queued on the socket, without waiting: at least
    /// `limit` unless fewer are queued. The second value says whether the
    /// drain is complete: the socket was found empty, or the marker sent by
    /// [`Subscription::mark`] was reached, or an overrun was met while it
    /// was awaited (its answer may be the one dropped).
    pub fn drain(&mut self, limit: usize) -> io::Result<(Vec<Event>, bool)> {
        loop {
            if self.ready.len() >= limit {
                return Ok((self.ready.drain(..).collect(), false));
            }
            match self.socket.socket_ref().recv(&mut &mut self.buf[..], MSG_DONTWAIT) {
                Ok(n) => {
                    let events = self.transactions.feed(&self.buf[..n]);
                    self.ready.extend(events);
                    let answers = std::mem::take(&mut self.transactions.answers);
                    if self.marker.is_some_and(|m| answers.contains(&m)) {
                        self.marker = None;
                        return Ok((self.ready.drain(..).collect(), true));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.marker = None;
                    return Ok((self.ready.drain(..).collect(), true));
                }
                Err(e) if e.raw_os_error() == Some(ENOBUFS) => {
                    self.transactions.open.clear();
                    self.ready.push_back(Event::Overrun);
                    if self.marker.take().is_some() {
                        return Ok((self.ready.drain(..).collect(), true));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// The next event; an error other than `ENOBUFS` ends the
    /// subscription. After an overrun the open transactions are forgotten.
    pub async fn next(&mut self) -> io::Result<Event> {
        loop {
            if let Some(e) = self.ready.pop_front() {
                return Ok(e);
            }
            match self.socket.recv_from_full().await {
                Ok((datagram, _)) => {
                    let events = self.transactions.feed(&datagram);
                    self.ready.extend(events);
                    // A late marker's answer (its drain ended at an
                    // overrun) is dropped.
                    self.transactions.answers.clear();
                }
                Err(e) if e.raw_os_error() == Some(ENOBUFS) => {
                    self.transactions.open.clear();
                    return Ok(Event::Overrun);
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// `NFT_MSG_NEWSETELEM`, `NFT_MSG_GETSETELEM`.
const NEW_SET_ELEMENTS: u16 = 12;
const GET_SET_ELEMENTS: u16 = 13;
/// `NFTA_SET_ELEM_LIST_TABLE`, `_SET`, `_ELEMENTS`; `NFTA_LIST_ELEM`.
const LIST_TABLE: u16 = 1;
const LIST_SET: u16 = 2;
const LIST_ELEMENTS: u16 = 3;
const LIST_ELEMENT: u16 = 1;

/// The dump request of the elements of `set` in the inet table `table`.
fn elements_request(seq: u32, table: &str, set: &str) -> Vec<u8> {
    use super::conntrack::attribute;
    let mut attrs = Vec::new();
    for (kind, name) in [(LIST_TABLE, table), (LIST_SET, set)] {
        let mut v = name.as_bytes().to_vec();
        v.push(0);
        attribute(&mut attrs, kind, &v);
    }
    super::conntrack::nfnetlink_message(
        SUBSYSTEM,
        GET_SET_ELEMENTS,
        netlink_packet_core::NLM_F_REQUEST | netlink_packet_core::NLM_F_DUMP,
        seq,
        INET,
        &attrs,
    )
}

/// Adds the elements of one datagram of the dump of `seq` to `count`,
/// without decoding them; whether the dump ended. An interrupted dump (the
/// set changed while it was read) fails, like a malformed one.
fn count_datagram(datagram: &[u8], seq: u32, count: &mut u64) -> Result<bool, Error> {
    use netlink_packet_core::{NLM_F_DUMP_INTR, NLMSG_DONE, NLMSG_ERROR, NLMSG_OVERRUN};
    let mut done = false;
    super::conntrack::each_part(datagram, |p| {
        if p.seq != seq || done {
            return Ok(());
        }
        if p.flags & NLM_F_DUMP_INTR != 0 {
            return Err(Error::Interrupted);
        }
        match p.kind {
            NLMSG_DONE => match super::conntrack::done_error(p.payload)? {
                None => done = true,
                Some(e) => return Err(Error::Kernel(e)),
            },
            NLMSG_ERROR => {
                return Err(match super::conntrack::ack_error(p.payload)? {
                    Some(e) => Error::Kernel(e),
                    None => Error::Malformed("an acknowledgement in a dump"),
                });
            }
            NLMSG_OVERRUN => return Err(Error::Io("receive buffer overrun".into())),
            k if k == (SUBSYSTEM << 8) | NEW_SET_ELEMENTS => {
                for a in attributes(p.payload, NFGENMSG) {
                    let (kind, v) = a.map_err(|_| Error::Malformed("element list"))?;
                    if kind != LIST_ELEMENTS {
                        continue;
                    }
                    for e in attributes(v, 0) {
                        let (kind, _) = e.map_err(|_| Error::Malformed("element"))?;
                        *count += u64::from(kind == LIST_ELEMENT);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    })?;
    Ok(done)
}

/// The number of elements of `set` in the inet table `table` (FR-OFL-4's
/// occupancy, design note 11 D12), by a dump of its elements on a socket
/// of its own that must end before `deadline`.
pub async fn count_elements(table: &str, set: &str, deadline: tokio::time::Instant) -> Result<u64, Error> {
    let mut socket = super::conntrack::socket()?;
    let seq = 1;
    socket.socket_ref().send(&elements_request(seq, table, set), 0)?;
    let mut count = 0;
    loop {
        let datagram = super::conntrack::recv(&mut socket, deadline).await?;
        if count_datagram(&datagram, seq, &mut count)? {
            return Ok(count);
        }
    }
}

/// `NFTA_GEN_ID`.
const GEN_ID: u16 = 1;

/// The ruleset's generation (`NFTA_GEN_ID`), on a socket of its own,
/// before `deadline`.
pub async fn generation(deadline: tokio::time::Instant) -> Result<u32, Error> {
    let mut socket = super::conntrack::socket()?;
    let seq = 1;
    let request = super::conntrack::nfnetlink_message(SUBSYSTEM, GET_GENERATION, REQUEST, seq, 0, &[]);
    socket.socket_ref().send(&request, 0)?;
    loop {
        let datagram = super::conntrack::recv(&mut socket, deadline).await?;
        if let Some(g) = generation_of(&datagram, seq)? {
            return Ok(g);
        }
    }
}

fn generation_of(datagram: &[u8], seq: u32) -> Result<Option<u32>, Error> {
    let mut found = None;
    super::conntrack::each_part(datagram, |p| {
        if p.seq != seq {
            return Ok(());
        }
        if p.kind == netlink_packet_core::NLMSG_ERROR {
            return Err(match super::conntrack::ack_error(p.payload)? {
                Some(e) => Error::Kernel(e),
                None => Error::Malformed("an acknowledgement for the generation"),
            });
        }
        if p.kind == (SUBSYSTEM << 8) | NEW_GENERATION {
            for a in attributes(p.payload, NFGENMSG) {
                let (kind, v) = a.map_err(|_| Error::Malformed("generation"))?;
                if kind == GEN_ID {
                    let b = <[u8; 4]>::try_from(v).map_err(|_| Error::Malformed("generation"))?;
                    found = Some(u32::from_be_bytes(b));
                }
            }
            if found.is_none() {
                return Err(Error::Malformed("generation"));
            }
        }
        Ok(())
    })?;
    Ok(found)
}

/// `NFT_MSG_NEWRULE`, `NFT_MSG_GETRULE`.
const NEW_RULE: u16 = 6;
const GET_RULE: u16 = 7;
/// `NFTA_RULE_TABLE`, `_CHAIN`, `_HANDLE`, `_EXPRESSIONS`.
const RULE_TABLE: u16 = 1;
const RULE_CHAIN: u16 = 2;
const RULE_HANDLE: u16 = 3;
const RULE_EXPRESSIONS: u16 = 4;
/// `NFTA_EXPR_NAME`, `NFTA_EXPR_DATA`.
const EXPR_NAME: u16 = 1;
const EXPR_DATA: u16 = 2;
/// `NFTA_MATCH_NAME`, `_REV`, `_INFO`, the numbers of `NFTA_TARGET_*` too.
const XT_NAME: u16 = 1;
const XT_REVISION: u16 = 2;
const XT_INFO: u16 = 3;
/// `NFPROTO_IPV4`, `NFPROTO_IPV6`.
pub const IPV4: u8 = 2;
pub const IPV6: u8 = 10;
/// The sequence number of a rule dump's request.
const RULES_SEQ: u32 = 1;
/// The most a table's rule dump may take, in bytes.
const RULES_LIMIT: usize = 32 << 20;

/// An `xt` expression of iptables-nft (`nft_compat`): an x_tables match or
/// target with its revision and its options' structure (`NFTA_MATCH_INFO`,
/// `NFTA_TARGET_INFO`), as the kernel dumps it: in the kernel's own
/// layout, padded to `XT_ALIGN`, zeroed past the part userspace owns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xt {
    pub target: bool,
    pub name: String,
    pub revision: u32,
    pub info: Vec<u8>,
}

/// The `xt` expressions of a table's rules by (chain, rule handle), each
/// rule's in their order; rules without one are absent.
pub type TableXt = BTreeMap<(String, u64), Vec<Xt>>;

/// The datagrams of a dump of the rules of the table `table` of `family`
/// (`IPV4`, `IPV6`), up to its end, on a socket of its own, before
/// `deadline`; [`table_xt`] reads them.
pub async fn rule_datagrams(family: u8, table: &str, deadline: tokio::time::Instant) -> Result<Vec<Vec<u8>>, Error> {
    use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR};
    let mut socket = super::conntrack::socket()?;
    let mut attrs = Vec::new();
    super::conntrack::attribute(&mut attrs, RULE_TABLE, &[table.as_bytes(), &[0]].concat());
    let request = super::conntrack::nfnetlink_message(
        SUBSYSTEM,
        GET_RULE,
        NLM_F_REQUEST | NLM_F_DUMP,
        RULES_SEQ,
        family,
        &attrs,
    );
    socket.socket_ref().send(&request, 0)?;
    let (mut out, mut size) = (Vec::new(), 0);
    loop {
        let datagram = super::conntrack::recv(&mut socket, deadline).await?;
        size += datagram.len();
        if size > RULES_LIMIT {
            return Err(Error::Refused("the table's rules exceed what is read"));
        }
        let mut end = false;
        super::conntrack::each_part(&datagram, |p| {
            end |= p.seq == RULES_SEQ && (p.kind == NLMSG_DONE || p.kind == NLMSG_ERROR);
            Ok(())
        })?;
        out.push(datagram);
        if end {
            return Ok(out);
        }
    }
}

/// The `xt` expressions of a rule dump ([`rule_datagrams`]) that must
/// show the ruleset at `generation`: every rule's message carries the
/// generation it was read at (its low 16 bits), so a ruleset changed since
/// then, or while it was dumped, fails, like an interrupted, failed,
/// unfinished or malformed dump.
pub fn table_xt(datagrams: &[Vec<u8>], generation: u32) -> Result<TableXt, Error> {
    use netlink_packet_core::{NLM_F_DUMP_INTR, NLMSG_DONE, NLMSG_ERROR, NLMSG_OVERRUN};
    let mut out = TableXt::new();
    let mut done = false;
    for d in datagrams {
        super::conntrack::each_part(d, |p| {
            if p.seq != RULES_SEQ || done {
                return Ok(());
            }
            if p.flags & NLM_F_DUMP_INTR != 0 {
                return Err(Error::Interrupted);
            }
            match p.kind {
                NLMSG_DONE => match super::conntrack::done_error(p.payload)? {
                    None => done = true,
                    Some(e) => return Err(Error::Kernel(e)),
                },
                NLMSG_ERROR => {
                    return Err(match super::conntrack::ack_error(p.payload)? {
                        Some(e) => Error::Kernel(e),
                        None => Error::Malformed("an acknowledgement in a dump"),
                    });
                }
                NLMSG_OVERRUN => return Err(Error::Io("receive buffer overrun".into())),
                k if k == (SUBSYSTEM << 8) | NEW_RULE => {
                    // `struct nfgenmsg`: family, version, the generation's
                    // low 16 bits (big-endian).
                    let id = p.payload.get(2..4).ok_or(Error::Malformed("rule"))?;
                    if u16::from_be_bytes([id[0], id[1]]) != generation as u16 {
                        return Err(Error::Interrupted);
                    }
                    let (key, xts) = rule_xt(p.payload)?;
                    if !xts.is_empty() {
                        out.insert(key, xts);
                    }
                }
                _ => {}
            }
            Ok(())
        })?;
    }
    if done {
        Ok(out)
    } else {
        Err(Error::Malformed("an unfinished dump"))
    }
}

fn string(v: &[u8]) -> String {
    String::from_utf8_lossy(v.split(|b| *b == 0).next().unwrap_or(&[])).into_owned()
}

/// One rule message's (chain, handle) and `xt` expressions.
fn rule_xt(payload: &[u8]) -> Result<((String, u64), Vec<Xt>), Error> {
    let (mut chain, mut handle, mut xts) = (None, None, Vec::new());
    for a in attributes(payload, NFGENMSG) {
        let (kind, v) = a.map_err(|_| Error::Malformed("rule"))?;
        match kind {
            RULE_CHAIN => chain = Some(string(v)),
            RULE_HANDLE => {
                handle = Some(u64::from_be_bytes(
                    <[u8; 8]>::try_from(v).map_err(|_| Error::Malformed("rule"))?,
                ))
            }
            RULE_EXPRESSIONS => {
                for e in attributes(v, 0) {
                    let (_, e) = e.map_err(|_| Error::Malformed("rule"))?;
                    let (mut name, mut data) = (None, None);
                    for x in attributes(e, 0) {
                        let (kind, v) = x.map_err(|_| Error::Malformed("rule"))?;
                        match kind {
                            EXPR_NAME => name = Some(string(v)),
                            EXPR_DATA => data = Some(v),
                            _ => {}
                        }
                    }
                    let target = match name.as_deref() {
                        Some("match") => false,
                        Some("target") => true,
                        _ => continue,
                    };
                    let (mut name, mut revision, mut info) = (None, None, None);
                    for x in attributes(data.ok_or(Error::Malformed("xt expression"))?, 0) {
                        let (kind, v) = x.map_err(|_| Error::Malformed("xt expression"))?;
                        match kind {
                            XT_NAME => name = Some(string(v)),
                            XT_REVISION => {
                                let b = <[u8; 4]>::try_from(v).map_err(|_| Error::Malformed("xt revision"))?;
                                revision = Some(u32::from_be_bytes(b));
                            }
                            XT_INFO => info = Some(v.to_vec()),
                            _ => {}
                        }
                    }
                    match (name, revision, info) {
                        (Some(name), Some(revision), Some(info)) => xts.push(Xt {
                            target,
                            name,
                            revision,
                            info,
                        }),
                        _ => return Err(Error::Malformed("xt expression")),
                    }
                }
            }
            _ => {}
        }
    }
    match (chain, handle) {
        (Some(c), Some(h)) => Ok(((c, h), xts)),
        _ => Err(Error::Malformed("rule")),
    }
}

/// [`generation`] and [`rule_datagrams`] from a runtime of their own, within
/// 5 s (the harness's capture of fixtures, like `conntrack::dump_blocking`).
pub fn generation_blocking() -> Result<u32, Error> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(generation(
        tokio::time::Instant::now() + std::time::Duration::from_secs(5),
    ))
}

pub fn rule_datagrams_blocking(family: u8, table: &str) -> Result<Vec<Vec<u8>>, Error> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(rule_datagrams(
        family,
        table,
        tokio::time::Instant::now() + std::time::Duration::from_secs(5),
    ))
}

/// The `xt` expressions of the rules of `family`'s table `table`, as of
/// `generation`, before `deadline` ([`rule_datagrams`], [`table_xt`]).
pub async fn read_table_xt(
    family: u8,
    table: &str,
    generation: u32,
    deadline: tokio::time::Instant,
) -> Result<TableXt, Error> {
    table_xt(&rule_datagrams(family, table, deadline).await?, generation)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut a = Vec::new();
        a.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
        a.extend_from_slice(&kind.to_ne_bytes());
        a.extend_from_slice(value);
        while !a.len().is_multiple_of(4) {
            a.push(0);
        }
        a
    }

    /// One `nf_tables` message of type `msg` from port `port`.
    fn message(msg: u16, family: u8, port: u32, attrs: &[u8]) -> Vec<u8> {
        let len = (HEADER + NFGENMSG + attrs.len()) as u32;
        let mut m = Vec::new();
        m.extend_from_slice(&len.to_ne_bytes());
        m.extend_from_slice(&((SUBSYSTEM << 8) | msg).to_ne_bytes());
        m.extend_from_slice(&[0; 6]);
        m.extend_from_slice(&port.to_ne_bytes());
        m.extend_from_slice(&[family, 0, 0, 0]);
        m.extend_from_slice(attrs);
        m
    }

    fn object(msg: u16, family: u8, port: u32, table: &str) -> Vec<u8> {
        message(msg, family, port, &attribute(1, &[table.as_bytes(), &[0]].concat()))
    }

    fn generation(port: u32, pid: u32) -> Vec<u8> {
        let attrs = [
            attribute(1, &7u32.to_be_bytes()),
            attribute(GEN_PROC_PID, &pid.to_be_bytes()),
            attribute(3, b"nft\0"),
        ]
        .concat();
        message(NEW_GENERATION, 0, port, &attrs)
    }

    /// A dump's element list with `n` elements, then its end.
    fn element_lists(n: usize) -> Vec<u8> {
        let element = attribute(LIST_ELEMENT | 0x8000, &attribute(1, &[0; 8]));
        let list = attribute(LIST_ELEMENTS | 0x8000, &element.repeat(n));
        let attrs = [
            attribute(LIST_TABLE, b"polywan\0"),
            attribute(LIST_SET, b"ofl_o_0_4tcp\0"),
            list,
        ]
        .concat();
        message(NEW_SET_ELEMENTS, INET, 0, &attrs)
    }

    fn done() -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&20u32.to_ne_bytes());
        m.extend_from_slice(&netlink_packet_core::NLMSG_DONE.to_ne_bytes());
        m.extend_from_slice(&[0; 10]);
        m.extend_from_slice(&0i32.to_ne_bytes());
        m
    }

    #[test]
    fn element_dumps_are_counted_without_decoding_and_interrupted_ones_fail() {
        let mut count = 0;
        assert_eq!(count_datagram(&element_lists(3), 0, &mut count), Ok(false));
        let last = [element_lists(2), done()].concat();
        assert_eq!(count_datagram(&last, 0, &mut count), Ok(true));
        assert_eq!(count, 5);
        // Another sequence's messages are not this dump's.
        let mut other = 0;
        assert_eq!(count_datagram(&element_lists(4), 9, &mut other), Ok(false));
        assert_eq!(other, 0);
        let mut interrupted = element_lists(1);
        interrupted[6..8].copy_from_slice(&netlink_packet_core::NLM_F_DUMP_INTR.to_ne_bytes());
        assert_eq!(count_datagram(&interrupted, 0, &mut count), Err(Error::Interrupted));
        let request = elements_request(7, "polywan", "ofl_o_0_4tcp");
        assert_eq!(
            u16::from_ne_bytes([request[4], request[5]]),
            (SUBSYSTEM << 8) | GET_SET_ELEMENTS
        );
        assert_eq!(request[16], INET);
    }

    fn table(family: u8, name: &str) -> Table {
        Table {
            family,
            name: name.into(),
        }
    }

    #[test]
    #[ignore = "rewrites the fuzz seeds: cargo test -p polywan --lib fuzz_seeds -- --ignored"]
    fn fuzz_seeds() {
        let notifications = [
            object(6, INET, 100, "polywan"),
            object(14, 2, 200, "filter"),
            object(14, INET, 0, "polywan"),
            generation(200, 4242),
            generation(100, 31),
        ]
        .concat();
        crate::fuzzing::seed("netlink", "nftables-notifications", Some(4), &notifications);
        let exprs = [
            ("match", xt_data("conntrack", 3, &[7; 168])),
            ("counter", attribute(1, &[0; 8])),
            ("target", xt_data("MARK", 2, &[1; 8])),
        ];
        let dump = [rule(0x0203, 2, "FORWARD", 4, &exprs), rules_done()].concat();
        crate::fuzzing::seed("netlink", "nftables-rules", Some(4), &dump);
    }

    #[test]
    fn transactions_are_attributed_to_the_committing_process() {
        let mut t = Transactions::default();
        // Two interleaved transactions, their generation messages in a
        // later datagram; a kernel-initiated change.
        let first = [
            object(6, INET, 100, "polywan"),
            object(14, 2, 200, "filter"),
            object(8, INET, 100, "polywan"),
            object(14, INET, 0, "polywan"),
        ]
        .concat();
        assert_eq!(t.feed(&first), [Event::Kernel(vec![table(INET, "polywan")])]);
        let second = [generation(200, 4242), generation(100, 31)].concat();
        assert_eq!(
            t.feed(&second),
            [
                Event::Transaction {
                    port: 200,
                    pid: 4242,
                    tables: vec![table(2, "filter")]
                },
                Event::Transaction {
                    port: 100,
                    pid: 31,
                    tables: vec![table(INET, "polywan")]
                }
            ]
        );
        assert!(t.open.is_empty());
    }

    #[test]
    fn a_full_set_of_open_transactions_drops_the_oldest() {
        let mut t = Transactions::default();
        // Opened from the highest port id down: the lowest is the newest.
        let ports: Vec<u32> = (0..).map(|i| 1000 - i).take(OPEN).collect();
        let opened: Vec<u8> = ports.iter().flat_map(|&p| object(6, INET, p, "polywan")).collect();
        assert!(t.feed(&opened).is_empty());
        assert!(t.feed(&object(6, INET, 2000, "polywan")).is_empty());
        assert_eq!(t.open.len(), OPEN);
        let newest = ports[OPEN - 1];
        assert_eq!(
            t.feed(&generation(newest, 9)),
            [Event::Transaction {
                port: newest,
                pid: 9,
                tables: vec![table(INET, "polywan")]
            }]
        );
        assert!(t.feed(&generation(1000, 9)).is_empty(), "the oldest was dropped");
    }

    #[test]
    fn other_subsystems_and_truncated_messages_are_skipped() {
        let mut other = object(6, INET, 1, "polywan");
        other[4..6].copy_from_slice(&((1u16 << 8) | 6).to_ne_bytes());
        assert!(messages(&other, 0).is_empty(), "conntrack's subsystem");
        let whole = object(0, INET, 1, "polywan");
        assert!(messages(&whole[..whole.len() - 4], 0).is_empty(), "truncated");
        assert_eq!(messages(&whole, 0).len(), 1);
        // A generation message names no table.
        assert_eq!(
            messages(&generation(1, 9), 0),
            [Message::Generation { port: 1, pid: 9 }]
        );
        // The answer to the socket's own marker.
        assert_eq!(messages(&generation(1, 9), 1), [Message::Answer { seq: 0 }]);
    }

    /// A rule dump's message (sequence [`RULES_SEQ`], `flags`), read at a
    /// generation whose low 16 bits are `id`.
    fn dumped(kind: u16, flags: u16, id: u16, attrs: &[u8]) -> Vec<u8> {
        let mut m = message(kind, IPV4, 0, attrs);
        m[6..8].copy_from_slice(&flags.to_ne_bytes());
        m[8..12].copy_from_slice(&RULES_SEQ.to_ne_bytes());
        m[HEADER + 2..HEADER + 4].copy_from_slice(&id.to_be_bytes());
        m
    }

    fn rule(id: u16, flags: u16, chain: &str, handle: u64, exprs: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let list: Vec<u8> = exprs
            .iter()
            .flat_map(|(name, data)| {
                let inner = [
                    attribute(EXPR_NAME, &[name.as_bytes(), &[0]].concat()),
                    attribute(EXPR_DATA | 0x8000, data),
                ]
                .concat();
                attribute(1 | 0x8000, &inner)
            })
            .collect();
        let attrs = [
            attribute(RULE_TABLE, b"filter\0"),
            attribute(RULE_CHAIN, &[chain.as_bytes(), &[0]].concat()),
            attribute(RULE_HANDLE, &handle.to_be_bytes()),
            attribute(RULE_EXPRESSIONS | 0x8000, &list),
        ]
        .concat();
        dumped(NEW_RULE, flags, id, &attrs)
    }

    fn xt_data(name: &str, revision: u32, info: &[u8]) -> Vec<u8> {
        [
            attribute(XT_NAME, &[name.as_bytes(), &[0]].concat()),
            attribute(XT_REVISION, &revision.to_be_bytes()),
            attribute(XT_INFO, info),
        ]
        .concat()
    }

    fn rules_done() -> Vec<u8> {
        let mut d = done();
        d[8..12].copy_from_slice(&RULES_SEQ.to_ne_bytes());
        d
    }

    #[test]
    fn rule_dumps_give_their_xt_expressions_at_the_listed_generation() {
        let generation = 0x0001_0203;
        let id = 0x0203;
        let exprs = [
            ("match", xt_data("conntrack", 3, &[7; 168])),
            ("counter", attribute(1, &[0; 8])),
            ("target", xt_data("MARK", 2, &[1; 8])),
        ];
        let dump = vec![
            [
                rule(id, 2, "FORWARD", 4, &exprs),
                rule(id, 2, "FORWARD", 5, &exprs[1..2]),
            ]
            .concat(),
            rules_done(),
        ];
        let xt = table_xt(&dump, generation).unwrap();
        assert_eq!(xt.len(), 1, "a rule without xt is absent");
        assert_eq!(
            xt[&("FORWARD".to_owned(), 4)],
            [
                Xt {
                    target: false,
                    name: "conntrack".into(),
                    revision: 3,
                    info: vec![7; 168]
                },
                Xt {
                    target: true,
                    name: "MARK".into(),
                    revision: 2,
                    info: vec![1; 8]
                },
            ]
        );
        // The ruleset changed since it was listed.
        assert_eq!(table_xt(&dump, generation + 1), Err(Error::Interrupted));
        // Interrupted, unfinished, failed, malformed.
        let intr = vec![
            rule(id, 2 | netlink_packet_core::NLM_F_DUMP_INTR, "FORWARD", 4, &exprs),
            rules_done(),
        ];
        assert_eq!(table_xt(&intr, generation), Err(Error::Interrupted));
        assert!(matches!(table_xt(&dump[..1], generation), Err(Error::Malformed(_))));
        let mut failed = rules_done();
        failed[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
        assert!(matches!(table_xt(&[failed], generation), Err(Error::Kernel(_))));
        let truncated = [("match", xt_data("conntrack", 3, &[7; 168])[..12].to_vec())];
        let bad = vec![rule(id, 2, "FORWARD", 4, &truncated), rules_done()];
        assert!(matches!(table_xt(&bad, generation), Err(Error::Malformed(_))));
        // Another request's messages are not this dump's.
        let mut other = rule(id + 1, 2, "FORWARD", 9, &exprs);
        other[8..12].copy_from_slice(&7u32.to_ne_bytes());
        assert_eq!(table_xt(&[other, rules_done()], generation), Ok(TableXt::new()));
    }

    #[test]
    fn the_generation_is_read_from_its_answer() {
        let mut m = message(NEW_GENERATION, 0, 0, &attribute(GEN_ID, &0x0102_0304u32.to_be_bytes()));
        m[8..12].copy_from_slice(&1u32.to_ne_bytes());
        assert_eq!(generation_of(&m, 1), Ok(Some(0x0102_0304)));
        assert_eq!(generation_of(&m, 2), Ok(None));
    }
}
