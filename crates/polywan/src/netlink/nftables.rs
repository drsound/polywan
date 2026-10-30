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
/// Transactions whose generation message has not arrived yet, at most: an
/// older one is dropped (its generation message was lost with an overrun).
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
            let name = String::from_utf8_lossy(v.split(|b| *b == 0).next().unwrap_or(&[])).into_owned();
            out.push(Message::Object {
                port,
                table: Table {
                    family: message[HEADER],
                    name,
                },
            });
        }
    }
    out
}

/// Groups messages into transactions by port id (see the module).
#[derive(Debug, Default)]
struct Transactions {
    open: BTreeMap<u32, Vec<Table>>,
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
                    if !self.open.contains_key(&port) && self.open.len() >= OPEN {
                        self.open.pop_first();
                    }
                    let tables = self.open.entry(port).or_default();
                    if !tables.contains(&table) {
                        tables.push(table);
                    }
                }
                Message::Generation { port, pid } => {
                    if let Some(tables) = self.open.remove(&port) {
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
        let mut m = Vec::with_capacity(HEADER + NFGENMSG);
        m.extend_from_slice(&((HEADER + NFGENMSG) as u32).to_ne_bytes());
        m.extend_from_slice(&((SUBSYSTEM << 8) | GET_GENERATION).to_ne_bytes());
        m.extend_from_slice(&REQUEST.to_ne_bytes());
        m.extend_from_slice(&self.seq.to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        // AF_UNSPEC, NFNETLINK_V0, resource id 0.
        m.extend_from_slice(&[0; NFGENMSG]);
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
    let len = HEADER + NFGENMSG + attrs.len();
    let mut m = Vec::with_capacity(len);
    m.extend_from_slice(&(len as u32).to_ne_bytes());
    m.extend_from_slice(&((SUBSYSTEM << 8) | GET_SET_ELEMENTS).to_ne_bytes());
    m.extend_from_slice(&(netlink_packet_core::NLM_F_REQUEST | netlink_packet_core::NLM_F_DUMP).to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&[INET, 0, 0, 0]);
    m.extend_from_slice(&attrs);
    m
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
}
