//! Netlink transport (SPEC.md §12.2, IMPL-2, PLAT-1, spike S3).
//!
//! PolyWAN builds its own rule and route messages ([`msg`]) and sends them with
//! explicit flags through `netlink-proto`. Sockets have one role each:
//! a [`Client`] sends requests (dumps or mutations) and is never subscribed
//! to notifications; the observer's [`Subscription`] receives notifications
//! and sends only its own marker, read without `netlink-proto`, which
//! matches replies by sequence number only (S3).

pub mod conntrack;
pub mod msg;
pub mod neigh;
pub mod nexthop;
mod nfnl;
pub mod nftables;
mod raw;
pub mod sockdiag;
pub mod tc;
pub mod wireguard;
pub mod xfrm;

use std::fmt;
use std::io;

use futures_channel::mpsc::UnboundedReceiver;
use futures_util::StreamExt;
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST, NetlinkMessage,
    NetlinkPayload,
};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_proto::ConnectionHandle;
use netlink_sys::{AsyncSocket, AsyncSocketExt, SocketAddr, protocols::NETLINK_ROUTE};

pub use nexthop::{Message, NexthopMessage};

/// A failed kernel operation: errno and the extended acknowledgement message
/// when the kernel sent one (PLAT-1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelError {
    pub errno: i32,
    pub extack: Option<String>,
}

impl KernelError {
    pub fn transport(e: impl fmt::Display) -> KernelError {
        // EIO stands for a failure of the socket rather than of the request.
        KernelError {
            errno: 5,
            extack: Some(format!("netlink transport failure: {e}")),
        }
    }
}

impl fmt::Display for KernelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = io::Error::from_raw_os_error(self.errno);
        match &self.extack {
            Some(m) => write!(f, "errno {} ({text}), extended acknowledgement \"{m}\"", self.errno),
            None => write!(f, "errno {} ({text}), no extended acknowledgement", self.errno),
        }
    }
}

impl std::error::Error for KernelError {}

pub const ENOENT: i32 = 2;
pub const ESRCH: i32 = 3;
pub const EEXIST: i32 = 17;

/// The netlink attributes (TLVs) of `payload` from `offset`: the type of
/// each, without the nested and byte-order flags, and its value. A
/// malformed attribute yields an error and ends the iteration.
pub fn attributes(payload: &[u8], offset: usize) -> impl Iterator<Item = Result<(u16, &[u8]), String>> {
    let mut off = offset;
    let mut malformed = false;
    std::iter::from_fn(move || {
        if malformed || off + 4 > payload.len() {
            return None;
        }
        let len = usize::from(u16::from_ne_bytes([payload[off], payload[off + 1]]));
        let kind = u16::from_ne_bytes([payload[off + 2], payload[off + 3]]) & 0x3fff;
        if len < 4 || off + len > payload.len() {
            malformed = true;
            return Some(Err(format!("attribute {kind} of length {len} at {off}")));
        }
        let value = &payload[off + 4..off + len];
        off += (len + 3) & !3;
        Some(Ok((kind, value)))
    })
}

/// Extracts `NLMSGERR_ATTR_MSG` from the payload of an error message. With
/// `NETLINK_CAP_ACK` the kernel echoes only the 16-byte header of the
/// request, followed by the TLVs. No crate parses them (S3).
pub fn parse_extack(payload: &[u8]) -> Option<String> {
    extack_at(payload, 16)
}

/// `NLMSGERR_ATTR_MSG` among the TLVs from `offset` (after the echoed
/// header of an error, or the status of `NLMSG_DONE`).
pub fn extack_at(payload: &[u8], offset: usize) -> Option<String> {
    let (_, s) = attributes(payload, offset)
        .map_while(Result::ok)
        .find(|(kind, _)| *kind == 1)?;
    Some(c_string(s))
}

/// A NUL-terminated attribute's text, up to its first NUL (all of it
/// without one), invalid UTF-8 replaced.
fn c_string(v: &[u8]) -> String {
    String::from_utf8_lossy(v.split(|b| *b == 0).next().unwrap_or(&[])).into_owned()
}

/// Kind of mutation, mapped to netlink flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mutation {
    /// `NLM_F_CREATE | NLM_F_EXCL`: rules (never `NLM_F_REPLACE`, which adds
    /// a duplicate rule, FR-REC-6) and new objects.
    Create,
    /// `NLM_F_CREATE | NLM_F_REPLACE`: route replacement (FR-ROUTE-2).
    Replace,
    /// Deletion (the message type is `Del*`).
    Delete,
}

impl Mutation {
    fn flags(self) -> u16 {
        NLM_F_REQUEST
            | NLM_F_ACK
            | match self {
                Mutation::Create => NLM_F_CREATE | NLM_F_EXCL,
                Mutation::Replace => NLM_F_CREATE | NLM_F_REPLACE,
                Mutation::Delete => 0,
            }
    }
}

/// The messages of a dump and whether the kernel flagged it as interrupted.
#[derive(Debug)]
pub struct Dump {
    pub messages: Vec<Message>,
    pub interrupted: bool,
}

impl Dump {
    /// The route netlink messages of the dump (all but nexthop objects).
    pub fn routing(&self) -> impl Iterator<Item = &RouteNetlinkMessage> {
        self.messages.iter().filter_map(|m| match m {
            Message::Route(r) => Some(r),
            _ => None,
        })
    }

    /// The route netlink messages of the dump, moved out of it.
    pub fn into_routing(self) -> impl Iterator<Item = RouteNetlinkMessage> {
        self.messages.into_iter().filter_map(|m| match m {
            Message::Route(r) => Some(r),
            _ => None,
        })
    }
}

/// A request socket: dumps and mutations, never subscribed.
pub struct Client {
    handle: ConnectionHandle<Message>,
    port: u32,
    // Kept open: an unsubscribed socket receives nothing unsolicited, but
    // dropping the receiver would make the connection log warnings.
    _unsolicited: UnboundedReceiver<(NetlinkMessage<Message>, SocketAddr)>,
}

impl Client {
    /// Opens a socket with extended acknowledgements, capped acks and strict
    /// dump checking, and spawns its connection task on the current runtime.
    /// The end of each reply is forwarded (a dump's `NLMSG_DONE`, a
    /// mutation's acknowledgement), so that a reply cut short is never
    /// taken for a complete one and a dump's status is read (19h B L-4).
    pub fn new() -> io::Result<Client> {
        let (mut conn, handle, unsolicited) = netlink_proto::new_connection(NETLINK_ROUTE)?;
        conn.set_forward_done(true);
        conn.set_forward_ack(true);
        let socket = conn.socket_mut().socket_mut();
        let port = socket.bind_auto()?.port_number();
        socket.set_ext_ack(true)?;
        socket.set_cap_ack(true)?;
        socket.set_netlink_get_strict_chk(true)?;
        tokio::spawn(conn);
        Ok(Client {
            handle,
            port,
            _unsolicited: unsolicited,
        })
    }

    /// The socket's port id, which the kernel copies into the notifications
    /// caused by this socket's requests (FR-COEX-3).
    pub fn port(&self) -> u32 {
        self.port
    }

    async fn request(&self, msg: Message, flags: u16) -> Result<Vec<NetlinkMessage<Message>>, KernelError> {
        let mut req = NetlinkMessage::from(msg);
        req.header.flags = flags;
        let mut stream = self
            .handle
            .request(req, SocketAddr::new(0, 0))
            .map_err(KernelError::transport)?;
        let mut out = Vec::new();
        let mut error = None;
        // The reply's end: an acknowledgement, an error or a dump's end.
        let mut ended = false;
        while let Some(m) = stream.next().await {
            match &m.payload {
                NetlinkPayload::Error(e) => {
                    ended = true;
                    if let Some(code) = e.code {
                        error.get_or_insert(KernelError {
                            errno: code.get().wrapping_neg(),
                            extack: parse_extack(&e.header),
                        });
                    }
                }
                NetlinkPayload::Done(d) => {
                    ended = true;
                    // A dump that failed part way reports it here.
                    if d.code < 0 {
                        error.get_or_insert(KernelError {
                            errno: d.code.wrapping_neg(),
                            extack: extack_at(&d.extended_ack, 0),
                        });
                    }
                }
                NetlinkPayload::Overrun(_) => {
                    error.get_or_insert(KernelError::transport("receive buffer overrun"));
                }
                _ => out.push(m),
            }
        }
        if !ended {
            error.get_or_insert(KernelError::transport("the reply ended before the kernel's end of it"));
        }
        match error {
            Some(e) => Err(e),
            None => Ok(out),
        }
    }

    /// Applies one mutation and waits for its acknowledgement.
    pub async fn mutate(&self, msg: RouteNetlinkMessage, kind: Mutation) -> Result<(), KernelError> {
        self.request(Message::Route(msg), kind.flags()).await.map(|_| ())
    }

    /// Runs a dump. With strict checking, the header and attributes of
    /// `filter` select what the kernel returns (S3).
    pub async fn dump(&self, filter: Message) -> Result<Dump, KernelError> {
        let replies = self.request(filter, NLM_F_REQUEST | NLM_F_DUMP).await?;
        let interrupted = replies.iter().any(|m| m.header.flags & NLM_F_DUMP_INTR != 0);
        let messages = replies
            .into_iter()
            .filter_map(|m| match m.payload {
                NetlinkPayload::InnerMessage(i) => Some(i),
                _ => None,
            })
            .collect();
        Ok(Dump { messages, interrupted })
    }
}

/// rtnetlink multicast groups (`RTNLGRP_*`) the observer subscribes to.
pub mod groups {
    pub const LINK: u32 = 1;
    pub const IPV4_IFADDR: u32 = 5;
    pub const IPV4_ROUTE: u32 = 7;
    pub const IPV4_RULE: u32 = 8;
    pub const IPV6_IFADDR: u32 = 9;
    pub const IPV6_ROUTE: u32 = 11;
    pub const IPV6_RULE: u32 = 19;
    pub const NEXTHOP: u32 = 32;
    /// `RTNLGRP_BRVLAN`: the bridge's VLAN notifications, the only ones of
    /// a default PVID's or a VLAN option's change (Codex PK11B-T86, T87).
    pub const BRVLAN: u32 = 33;
    /// `RTNLGRP_NEIGH`: offload's own subscription (design note 11 D6),
    /// not the Observer's.
    pub const NEIGH: u32 = 3;
    /// `RTNLGRP_TC`: offload's traffic-control subscription (FR-OFL-8).
    pub const TC: u32 = 4;
    pub const ALL: [u32; 9] = [
        LINK,
        IPV4_IFADDR,
        IPV4_ROUTE,
        IPV4_RULE,
        IPV6_IFADDR,
        IPV6_ROUTE,
        IPV6_RULE,
        NEXTHOP,
        BRVLAN,
    ];
}

/// A notification, the port id of the request that caused it (0 for the
/// kernel itself) and its header flags (`NLM_F_REPLACE`, `NLM_F_APPEND`).
#[derive(Debug)]
pub enum Notification {
    Message {
        message: Message,
        port: u32,
        flags: u16,
    },
    /// `ENOBUFS`: notifications were lost; the observer must resynchronise.
    Overrun,
    /// The count of other senders' messages of a datagram that could not
    /// be decoded (a non-strict subscription): they may be routes or rules
    /// that the view misses (security review 11a 3b1, I1).
    Undecodable(u64),
}

/// `MSG_DONTWAIT` (Linux).
const MSG_DONTWAIT: i32 = 0x40;

/// `ENOBUFS`: the socket's receive buffer overflowed.
const ENOBUFS: i32 = 105;

/// Sets a subscribed socket's receive buffer: past `net.core.rmem_max`
/// with `SO_RCVBUFFORCE` (the daemon has `CAP_NET_ADMIN`), otherwise within
/// it. Most distributions leave `rmem_max` at 208 KiB, which a large
/// table's replacement overflows with its own notifications.
pub(crate) fn set_receive_buffer(s: &netlink_sys::Socket, size: usize) -> io::Result<()> {
    use nix::sys::socket::{setsockopt, sockopt::RcvBufForce};
    match setsockopt(s, RcvBufForce, &size) {
        Ok(()) => Ok(()),
        Err(_) => s.set_rx_buf_sz(size),
    }
}

/// A subscribed socket. It is read directly, not through a connection
/// task, so that [`Subscription::drain`] sees every notification the
/// kernel has queued: a mutation's notification is queued before the
/// requester's acknowledgement, which the observation fence of the
/// Reconciler's completions relies on (design note 7, D2). Its only
/// request is the fence's marker ([`Subscription::mark`]).
pub struct Subscription {
    socket: netlink_sys::TokioSocket,
    /// Its port id: a message carrying it is the answer to its marker,
    /// never a notification (a notification carries the port of the
    /// request that caused it, and this socket changes nothing).
    port: u32,
    /// The sequence number of the marker awaited, and of the last one sent.
    marker: Option<u32>,
    seq: u32,
    /// Notifications of a datagram not handed out yet.
    pending: std::collections::VecDeque<Notification>,
    /// The receive buffer, kept across drains.
    buf: Box<[u8]>,
    /// Whether a message of another sender that cannot be decoded, which
    /// may be a lost notification, ends the subscription with an error at
    /// once (security review 11a 3b2 I4, Codex PK11A-R27); otherwise it is
    /// skipped.
    strict: bool,
}

impl Subscription {
    pub fn new(groups: &[u32], receive_buffer: usize) -> io::Result<Subscription> {
        let mut socket = netlink_sys::TokioSocket::new(NETLINK_ROUTE)?;
        let s = socket.socket_mut();
        let port = s.bind_auto()?.port_number();
        set_receive_buffer(s, receive_buffer)?;
        for g in groups {
            s.add_membership(*g)?;
        }
        Ok(Subscription {
            socket,
            port,
            marker: None,
            seq: 0,
            pending: std::collections::VecDeque::new(),
            buf: vec![0u8; 64 << 10].into_boxed_slice(),
            strict: false,
        })
    }

    /// Makes an undecodable message end the subscription: [`Subscription::next`]
    /// and [`Subscription::drain`] fail at once (the neighbour subscription,
    /// where it may be a missed move).
    pub fn strict(mut self) -> Subscription {
        self.strict = true;
        self
    }

    fn check_undecodable(&self, n: u64) -> io::Result<()> {
        if self.strict && n > 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a notification could not be decoded",
            ));
        }
        Ok(())
    }

    /// Sends the fence's marker: a request for the loopback link, whose
    /// answer the kernel queues on this socket behind every notification
    /// already queued, so that [`Subscription::drain`] stops there rather
    /// than at an empty socket that sustained notifications never leave
    /// (PK7-D14). An answer the full socket drops shows as an overrun.
    pub fn mark(&mut self) -> io::Result<()> {
        self.seq = self.seq.wrapping_add(1);
        let mut link = netlink_packet_route::link::LinkMessage::default();
        link.header.index = 1;
        let mut m = NetlinkMessage::from(RouteNetlinkMessage::GetLink(link));
        m.header.flags = NLM_F_REQUEST;
        m.header.sequence_number = self.seq;
        m.finalize();
        let mut buf = vec![0u8; m.buffer_len()];
        m.serialize(&mut buf);
        self.socket.socket_ref().send(&buf, 0)?;
        self.marker = Some(self.seq);
        Ok(())
    }

    /// The next notification; an error other than `ENOBUFS` (reported as
    /// [`Notification::Overrun`]) ends the subscription.
    pub async fn next(&mut self) -> io::Result<Notification> {
        loop {
            if let Some(n) = self.pending.pop_front() {
                return Ok(n);
            }
            match self.socket.recv_from_full().await {
                Ok((datagram, _)) => {
                    // A late marker's answer (its fence ended at an
                    // overrun) is dropped.
                    let (notifications, _, undecodable) = decode(&datagram, self.port);
                    self.check_undecodable(undecodable)?;
                    self.pending.extend(notifications);
                    if undecodable > 0 {
                        self.pending.push_back(Notification::Undecodable(undecodable));
                    }
                }
                Err(e) if e.raw_os_error() == Some(ENOBUFS) => return Ok(Notification::Overrun),
                Err(e) => return Err(e),
            }
        }
    }

    /// Notifications already queued, in the socket or decoded, without
    /// waiting: at least `limit` unless fewer are queued (a datagram is
    /// decoded whole, the rest kept for the next call). The second value
    /// says whether the drain is complete: the socket was found empty, or
    /// the marker sent by [`Subscription::mark`] was reached, or an overrun
    /// was met while it was awaited (its answer may be the one dropped).
    pub fn drain(&mut self, limit: usize) -> io::Result<(Vec<Notification>, bool)> {
        loop {
            if self.pending.len() >= limit {
                return Ok((self.pending.drain(..).collect(), false));
            }
            match self.socket.socket_ref().recv(&mut &mut self.buf[..], MSG_DONTWAIT) {
                Ok(n) => {
                    let (notifications, answers, undecodable) = decode(&self.buf[..n], self.port);
                    self.check_undecodable(undecodable)?;
                    self.pending.extend(notifications);
                    if undecodable > 0 {
                        self.pending.push_back(Notification::Undecodable(undecodable));
                    }
                    if self.marker.is_some_and(|m| answers.contains(&m)) {
                        self.marker = None;
                        return Ok((self.pending.drain(..).collect(), true));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.marker = None;
                    return Ok((self.pending.drain(..).collect(), true));
                }
                Err(e) if e.raw_os_error() == Some(ENOBUFS) => {
                    self.pending.push_back(Notification::Overrun);
                    if self.marker.take().is_some() {
                        return Ok((self.pending.drain(..).collect(), true));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// The notifications of one datagram, the sequence numbers of the answers
/// to the socket's own requests (messages carrying its port `own`), and
/// the count of other messages that could not be decoded; a malformed
/// message ends it (the next datagram starts afresh).
fn decode(datagram: &[u8], own: u32) -> (Vec<Notification>, Vec<u32>, u64) {
    let mut out = Vec::new();
    let mut answers = Vec::new();
    let mut undecodable = 0;
    let mut off = 0;
    while off < datagram.len() {
        let Ok(buf) = netlink_packet_core::NetlinkBuffer::new_checked(&datagram[off..]) else {
            undecodable += 1;
            break;
        };
        let len = buf.length() as usize;
        if len == 0 {
            undecodable += 1;
            break;
        }
        if buf.port_number() == own {
            // An answer, possibly an error: never a notification.
            answers.push(buf.sequence_number());
        } else {
            match NetlinkMessage::<Message>::deserialize(&datagram[off..off + len]) {
                Ok(m) => {
                    if let NetlinkPayload::InnerMessage(message) = m.payload {
                        out.push(Notification::Message {
                            message,
                            port: m.header.port_number,
                            flags: m.header.flags,
                        });
                    }
                }
                Err(_) => undecodable += 1,
            }
        }
        off += (len + 3) & !3;
    }
    (out, answers, undecodable)
}

/// A datagram as the Observer's subscription decodes it, each message then
/// applied to a system model as the Observer applies it, and read as the
/// neighbour subscription and traffic control's classification read theirs
/// (`crate::fuzzing`).
pub(crate) fn fuzz_decode(datagram: &[u8]) {
    let mut system = crate::system::System::default();
    let scope = crate::system::Scope::default();
    for n in decode(datagram, 7).0 {
        let Notification::Message { message, .. } = n else {
            continue;
        };
        let _ = system.apply_message(&scope, &message);
        match &message {
            Message::Route(r) => drop(crate::offload::neigh::Entry::parse(r)),
            Message::Tc(t) => drop(tc::classify(std::slice::from_ref(t))),
            _ => {}
        }
    }
}

/// Runs a dump on a socket of its own, read directly, handing each message
/// to `each` as it is decoded, so that its size never costs memory beyond
/// one datagram (security review 11a 3b2, M2); `each` returning `Break`
/// ends it early (closing the socket ends the kernel's dump). Returns
/// whether the kernel flagged the dump as interrupted. A message that
/// cannot be decoded, or no answer for `idle`, fails the dump. With strict
/// checking, the header and attributes of `filter` select what the kernel
/// returns (S3).
pub async fn dump_each(
    filter: Message,
    idle: std::time::Duration,
    mut each: impl FnMut(Message) -> std::ops::ControlFlow<()>,
) -> Result<bool, KernelError> {
    let mut socket = netlink_sys::TokioSocket::new(NETLINK_ROUTE).map_err(KernelError::transport)?;
    let s = socket.socket_mut();
    let port = s.bind_auto().map_err(KernelError::transport)?.port_number();
    s.set_netlink_get_strict_chk(true).map_err(KernelError::transport)?;
    let mut req = NetlinkMessage::from(filter);
    req.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.header.sequence_number = 1;
    req.finalize();
    let mut buf = vec![0u8; req.buffer_len()];
    req.serialize(&mut buf);
    socket.socket_ref().send(&buf, 0).map_err(KernelError::transport)?;
    let mut interrupted = false;
    loop {
        let (datagram, _) = tokio::time::timeout(idle, socket.recv_from_full())
            .await
            .map_err(|_| KernelError::transport(format!("no answer within {} s", idle.as_secs())))?
            .map_err(KernelError::transport)?;
        let mut off = 0;
        while off < datagram.len() {
            let m = NetlinkMessage::<Message>::deserialize(&datagram[off..])
                .map_err(|e| KernelError::transport(format!("an undecodable dump message: {e}")))?;
            let len = m.header.length as usize;
            if len == 0 {
                return Err(KernelError::transport("an empty dump message"));
            }
            off += (len + 3) & !3;
            if m.header.port_number != port || m.header.sequence_number != 1 {
                continue;
            }
            interrupted |= m.header.flags & NLM_F_DUMP_INTR != 0;
            match m.payload {
                NetlinkPayload::Done(d) if d.code < 0 => {
                    return Err(KernelError {
                        errno: d.code.wrapping_neg(),
                        extack: None,
                    });
                }
                NetlinkPayload::Done(_) => return Ok(interrupted),
                NetlinkPayload::Error(e) => {
                    return Err(match e.code {
                        Some(code) => KernelError {
                            errno: code.get().wrapping_neg(),
                            extack: parse_extack(&e.header),
                        },
                        None => KernelError::transport("an unexpected acknowledgement"),
                    });
                }
                NetlinkPayload::Overrun(_) => return Err(KernelError::transport("receive buffer overrun")),
                NetlinkPayload::InnerMessage(i) => {
                    if each(i).is_break() {
                        return Ok(interrupted);
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Codex PK11A-R27: a message of another sender that cannot be decoded
    /// is counted, and a strict subscription fails on it at once.
    #[tokio::test]
    async fn undecodable_messages_fail_a_strict_subscription() {
        // A RTM_NEWNEIGH header whose ndmsg is cut short.
        let mut datagram = Vec::new();
        datagram.extend_from_slice(&20u32.to_ne_bytes());
        datagram.extend_from_slice(&28u16.to_ne_bytes());
        datagram.extend_from_slice(&0u16.to_ne_bytes());
        datagram.extend_from_slice(&0u32.to_ne_bytes());
        datagram.extend_from_slice(&0u32.to_ne_bytes());
        datagram.extend_from_slice(&[0u8; 4]);
        let (notifications, answers, undecodable) = decode(&datagram, 77);
        assert!(notifications.is_empty() && answers.is_empty());
        assert_eq!(undecodable, 1);
        let sub = Subscription::new(&[], 1 << 16).expect("a netlink socket");
        assert!(sub.check_undecodable(1).is_ok(), "counted only");
        assert!(sub.strict().check_undecodable(1).is_err());
    }

    /// A wireless event as the kernel sends it (`rtnetlink_ifinfo_prep`, then
    /// `IFLA_WIRELESS` with a 64-bit SIOCGIWSCAN `iw_event`): decoded, not
    /// counted undecodable, and recognised as a wireless event (Fable
    /// PK19-F2: the attribute's number pinned, not only the variant).
    #[test]
    fn a_wext_scan_event_decodes_as_a_wireless_event() {
        let mut d = Vec::new();
        d.extend_from_slice(&64u32.to_ne_bytes()); // nlmsg_len
        d.extend_from_slice(&16u16.to_ne_bytes()); // RTM_NEWLINK
        d.extend_from_slice(&0u16.to_ne_bytes());
        d.extend_from_slice(&0u32.to_ne_bytes());
        d.extend_from_slice(&0u32.to_ne_bytes()); // from the kernel
        d.extend_from_slice(&[0, 0]); // AF_UNSPEC, padding
        d.extend_from_slice(&1u16.to_ne_bytes()); // ARPHRD_ETHER
        d.extend_from_slice(&7i32.to_ne_bytes());
        d.extend_from_slice(&0x1_1043u32.to_ne_bytes()); // UP BROADCAST RUNNING MULTICAST LOWER_UP
        d.extend_from_slice(&0u32.to_ne_bytes()); // ifi_change
        d.extend_from_slice(&10u16.to_ne_bytes()); // IFLA_IFNAME
        d.extend_from_slice(&3u16.to_ne_bytes());
        d.extend_from_slice(b"wifi0\0\0\0");
        d.extend_from_slice(&20u16.to_ne_bytes()); // IFLA_WIRELESS
        d.extend_from_slice(&11u16.to_ne_bytes());
        d.extend_from_slice(&16u16.to_ne_bytes()); // iw_event.len
        d.extend_from_slice(&0x8b19u16.to_ne_bytes()); // SIOCGIWSCAN
        d.extend_from_slice(&[0u8; 12]);
        assert_eq!(d.len(), 64);
        let (notifications, answers, undecodable) = decode(&d, 77);
        assert!(answers.is_empty() && undecodable == 0, "{answers:?} {undecodable}");
        let [
            Notification::Message {
                message: Message::Route(netlink_packet_route::RouteNetlinkMessage::NewLink(l)),
                ..
            },
        ] = &notifications[..]
        else {
            panic!("one RTM_NEWLINK: {notifications:?}");
        };
        assert_eq!(l.header.index, 7);
        assert!(msg::is_wireless_event(l));
    }

    #[test]
    fn extack_is_parsed_after_the_capped_header() {
        let mut payload = vec![0u8; 16];
        // NLMSGERR_ATTR_MSG "Nexthop has invalid gateway" with padding.
        let msg = b"Nexthop has invalid gateway\0";
        let len = (4 + msg.len()) as u16;
        payload.extend_from_slice(&len.to_ne_bytes());
        payload.extend_from_slice(&1u16.to_ne_bytes());
        payload.extend_from_slice(msg);
        while !payload.len().is_multiple_of(4) {
            payload.push(0);
        }
        assert_eq!(parse_extack(&payload).as_deref(), Some("Nexthop has invalid gateway"));
        assert_eq!(parse_extack(&payload[..16]), None);
    }

    #[test]
    fn errors_say_when_there_is_no_extended_ack() {
        let e = KernelError {
            errno: EEXIST,
            extack: None,
        };
        assert!(e.to_string().starts_with("errno 17 ("));
        assert!(e.to_string().ends_with("no extended acknowledgement"));
    }
}
