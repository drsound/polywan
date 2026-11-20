//! The kernel's socket tables through `NETLINK_SOCK_DIAG` (FR-ROUTE-10,
//! FR-KS-9; design note 9 D9 as amended in round 1, PK9-D10): PolyWAN's
//! own `inet_diag` messages. A read dumps the TCP and UDP sockets of both
//! families whose mark has a bit outside PolyWAN's field, filtered in the
//! kernel (`INET_DIAG_BC_MARK_COND`, which needs `CAP_NET_ADMIN`, as does
//! the mark itself, `INET_DIAG_MARK`). A protocol whose diagnostics module
//! is missing (`tcp_diag`, `udp_diag`; Raspberry Pi OS builds no
//! `udp_diag`) is skipped: the read says so, and the first skip of each
//! protocol is logged once.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use netlink_packet_core::{NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR, NLMSG_OVERRUN};
use netlink_sys::protocols::NETLINK_SOCK_DIAG;
use netlink_sys::{AsyncSocket, AsyncSocketExt, TokioSocket};

use super::{ENOENT, attributes};

const NLMSG_HEADER: usize = 16;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
/// `inet_diag_req_v2`: family, protocol, extensions, padding, states and
/// the 48-byte `inet_diag_sockid`.
const REQUEST: usize = 56;
/// `inet_diag_msg`: family, state, timer, retransmits, the socket id,
/// expires, the queues, the uid and the inode.
const MESSAGE: usize = 72;
const INET_DIAG_REQ_BYTECODE: u16 = 1;
const INET_DIAG_MARK: u16 = 15;
const INET_DIAG_BC_JMP: u8 = 1;
const INET_DIAG_BC_MARK_COND: u8 = 10;

/// How long a read of the four tables may take, and how many bytes their
/// answers may hold.
pub const DEADLINE: Duration = Duration::from_secs(2);
pub const MAX_BYTES: usize = 16 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }

    fn number(self) -> u8 {
        match self {
            Protocol::Tcp => IPPROTO_TCP,
            Protocol::Udp => IPPROTO_UDP,
        }
    }
}

/// A socket of the router whose mark has a bit outside the field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socket {
    pub protocol: Protocol,
    pub local: SocketAddr,
    /// The peer of a connected socket.
    pub remote: Option<SocketAddr>,
    pub uid: u32,
    pub inode: u32,
    pub mark: u32,
}

impl Socket {
    /// As `ss` writes it: `udp 0.0.0.0:1194`, `tcp 10.0.0.2:5000 ->
    /// 192.0.2.7:443`.
    pub fn describe(&self) -> String {
        match self.remote {
            Some(r) => format!("{} {} -> {r}", self.protocol.as_str(), self.local),
            None => format!("{} {}", self.protocol.as_str(), self.local),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    Io(String),
    Kernel(i32),
    Interrupted,
    Malformed(&'static str),
    TooLarge,
    TimedOut,
}

impl From<io::Error> for ReadError {
    fn from(e: io::Error) -> ReadError {
        ReadError::Io(e.to_string())
    }
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::Io(e) => write!(f, "{e}"),
            ReadError::Kernel(e) => write!(f, "{}", io::Error::from_raw_os_error(*e)),
            ReadError::Interrupted => write!(f, "the dump was interrupted"),
            ReadError::Malformed(what) => write!(f, "malformed answer ({what})"),
            ReadError::TooLarge => write!(f, "answer larger than {} MiB", MAX_BYTES >> 20),
            ReadError::TimedOut => write!(f, "no answer within {} s", DEADLINE.as_secs()),
        }
    }
}

/// The request of one table: every state, the bytecode keeping the
/// sockets whose mark has a bit of `outside`.
fn request(seq: u32, family: u8, protocol: u8, outside: u32) -> Vec<u8> {
    let mut bytecode = Vec::with_capacity(16);
    // (mark & outside) == 0: on to the jump, which rejects; otherwise past
    // the end, which accepts. The audit follows the "yes" offsets, which
    // must end exactly at the end.
    bytecode.extend_from_slice(&[INET_DIAG_BC_MARK_COND, 12]);
    bytecode.extend_from_slice(&16u16.to_ne_bytes());
    bytecode.extend_from_slice(&0u32.to_ne_bytes());
    bytecode.extend_from_slice(&outside.to_ne_bytes());
    bytecode.extend_from_slice(&[INET_DIAG_BC_JMP, 4]);
    bytecode.extend_from_slice(&8u16.to_ne_bytes());
    let len = NLMSG_HEADER + REQUEST + 4 + bytecode.len();
    let mut m = Vec::with_capacity(len);
    m.extend_from_slice(&(len as u32).to_ne_bytes());
    m.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    m.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&[family, protocol, 0, 0]);
    m.extend_from_slice(&u32::MAX.to_ne_bytes());
    m.extend_from_slice(&[0u8; 48]);
    m.extend_from_slice(&((4 + bytecode.len()) as u16).to_ne_bytes());
    m.extend_from_slice(&INET_DIAG_REQ_BYTECODE.to_ne_bytes());
    m.extend_from_slice(&bytecode);
    m
}

/// A read of the socket tables: the sockets found, and the protocols whose
/// table the kernel cannot list (no diagnostics module), whose sockets the
/// read could not see.
#[derive(Debug, Default)]
pub struct Marked {
    pub sockets: Vec<Socket>,
    pub unreadable: Vec<Protocol>,
}

/// The TCP and UDP sockets of both families whose mark has a bit of
/// `outside`, within [`DEADLINE`].
pub async fn marked(outside: u32) -> Result<Marked, ReadError> {
    tokio::time::timeout(DEADLINE, read_all(outside))
        .await
        .unwrap_or(Err(ReadError::TimedOut))
}

/// Whether the first skip of TCP, of UDP was logged.
static LOGGED: [std::sync::atomic::AtomicBool; 2] = [
    std::sync::atomic::AtomicBool::new(false),
    std::sync::atomic::AtomicBool::new(false),
];

async fn read_all(outside: u32) -> Result<Marked, ReadError> {
    let mut socket = TokioSocket::new(NETLINK_SOCK_DIAG)?;
    socket.socket_mut().bind_auto()?;
    let mut out = Marked::default();
    let mut bytes = 0usize;
    let mut seq = 0u32;
    for family in [AF_INET, AF_INET6] {
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            seq += 1;
            match dump(&mut socket, seq, family, protocol, outside, &mut bytes).await {
                Ok(v) => out.sockets.extend(v),
                // No diagnostics module for the protocol.
                Err(ReadError::Kernel(ENOENT)) => {
                    if !out.unreadable.contains(&protocol) {
                        out.unreadable.push(protocol);
                    }
                    let logged = &LOGGED[usize::from(protocol == Protocol::Udp)];
                    if !logged.swap(true, std::sync::atomic::Ordering::Relaxed) {
                        let p = protocol.as_str();
                        let up = p.to_uppercase();
                        tracing::info!(
                            "nothing to do for routing: this kernel cannot list {up} sockets (it has no {p}_diag module), so a program that marks its {up} sockets is not reported, a destination of it that the kill switch blocks and nothing else explains is reported as a possible undeclared VPN or as blocked DNS, and polywan forget group cannot tell whether {up} sockets still carry a released number"
                        );
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(out)
}

async fn dump(
    socket: &mut TokioSocket,
    seq: u32,
    family: u8,
    protocol: Protocol,
    outside: u32,
    bytes: &mut usize,
) -> Result<Vec<Socket>, ReadError> {
    socket
        .socket_ref()
        .send(&request(seq, family, protocol.number(), outside), 0)?;
    let mut out = Vec::new();
    loop {
        let (datagram, _) = socket.recv_from_full().await?;
        *bytes += datagram.len();
        if *bytes > MAX_BYTES {
            return Err(ReadError::TooLarge);
        }
        if parse(&datagram, seq, protocol, &mut out)? {
            return Ok(out);
        }
    }
}

/// Parses one datagram of the dump of `seq` into `out`; whether the dump
/// ended.
pub(crate) fn parse(datagram: &[u8], seq: u32, protocol: Protocol, out: &mut Vec<Socket>) -> Result<bool, ReadError> {
    let mut off = 0;
    while off + NLMSG_HEADER <= datagram.len() {
        let word = |at: usize| u32::from_ne_bytes(datagram[off + at..off + at + 4].try_into().expect("four bytes"));
        let len = word(0) as usize;
        if len < NLMSG_HEADER || off + len > datagram.len() {
            return Err(ReadError::Malformed("message length"));
        }
        let kind = u16::from_ne_bytes([datagram[off + 4], datagram[off + 5]]);
        let flags = u16::from_ne_bytes([datagram[off + 6], datagram[off + 7]]);
        let part_seq = word(8);
        let payload = &datagram[off + NLMSG_HEADER..off + len];
        off += (len + 3) & !3;
        if part_seq != seq {
            continue;
        }
        if flags & NLM_F_DUMP_INTR != 0 {
            return Err(ReadError::Interrupted);
        }
        match kind {
            NLMSG_DONE | NLMSG_ERROR => {
                let code = payload
                    .get(..4)
                    .and_then(|b| <[u8; 4]>::try_from(b).ok())
                    .map(i32::from_ne_bytes)
                    .ok_or(ReadError::Malformed("error message"))?;
                return match code.wrapping_neg() {
                    0 => Ok(true),
                    e => Err(ReadError::Kernel(e)),
                };
            }
            NLMSG_OVERRUN => return Err(ReadError::Io("receive buffer overrun".into())),
            SOCK_DIAG_BY_FAMILY => out.extend(socket(payload, protocol)?),
            _ => {}
        }
    }
    Ok(false)
}

/// One `inet_diag_msg` with its mark; `None` without a mark (an answer
/// without `CAP_NET_ADMIN`).
fn socket(m: &[u8], protocol: Protocol) -> Result<Option<Socket>, ReadError> {
    if m.len() < MESSAGE {
        return Err(ReadError::Malformed("short socket message"));
    }
    let family = m[0];
    let port = |at: usize| u16::from_be_bytes([m[at], m[at + 1]]);
    let address = |at: usize| -> Option<IpAddr> {
        match family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::new(m[at], m[at + 1], m[at + 2], m[at + 3]))),
            AF_INET6 => <[u8; 16]>::try_from(&m[at..at + 16])
                .ok()
                .map(|a| IpAddr::V6(Ipv6Addr::from(a))),
            _ => None,
        }
    };
    let word = |at: usize| u32::from_ne_bytes(m[at..at + 4].try_into().expect("four bytes"));
    // The socket id from byte 4: ports (big-endian), then the addresses.
    let (Some(src), Some(dst)) = (address(8), address(24)) else {
        return Err(ReadError::Malformed("address family"));
    };
    let mut mark = None;
    for a in attributes(m, MESSAGE) {
        let (kind, value) = a.map_err(|_| ReadError::Malformed("attribute"))?;
        if kind == INET_DIAG_MARK {
            mark = <[u8; 4]>::try_from(value).ok().map(u32::from_ne_bytes);
        }
    }
    let Some(mark) = mark else {
        return Ok(None);
    };
    let (sport, dport) = (port(4), port(6));
    Ok(Some(Socket {
        protocol,
        local: SocketAddr::new(src, sport),
        remote: (dport != 0).then_some(SocketAddr::new(dst, dport)),
        uid: word(64),
        inode: word(68),
        mark,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer as the kernel writes it: one IPv4 UDP socket bound to
    /// 0.0.0.0:1194 with mark 0x1, uid 0, inode 4242, then the dump's end.
    fn answer(seq: u32, mark: Option<u32>) -> Vec<u8> {
        let mut msg = vec![0u8; MESSAGE];
        msg[0] = AF_INET;
        msg[4..6].copy_from_slice(&1194u16.to_be_bytes());
        msg[68..72].copy_from_slice(&4242u32.to_ne_bytes());
        if let Some(m) = mark {
            msg.extend_from_slice(&8u16.to_ne_bytes());
            msg.extend_from_slice(&INET_DIAG_MARK.to_ne_bytes());
            msg.extend_from_slice(&m.to_ne_bytes());
        }
        let mut d = Vec::new();
        for (kind, payload) in [(SOCK_DIAG_BY_FAMILY, msg), (NLMSG_DONE, 0i32.to_ne_bytes().to_vec())] {
            let len = NLMSG_HEADER + payload.len();
            d.extend_from_slice(&(len as u32).to_ne_bytes());
            d.extend_from_slice(&kind.to_ne_bytes());
            d.extend_from_slice(&0u16.to_ne_bytes());
            d.extend_from_slice(&seq.to_ne_bytes());
            d.extend_from_slice(&0u32.to_ne_bytes());
            d.extend_from_slice(&payload);
            while d.len() % 4 != 0 {
                d.push(0);
            }
        }
        d
    }

    #[test]
    #[ignore = "rewrites the fuzz seeds: cargo test -p polywan --lib fuzz_seeds -- --ignored"]
    fn fuzz_seeds() {
        crate::fuzzing::seed("netlink", "sockdiag-tcp", Some(3), &answer(1, Some(0x0100_0000)));
        crate::fuzzing::seed("netlink", "sockdiag-udp", Some(0x81), &answer(1, None));
    }

    #[test]
    fn an_answer_gives_the_marked_sockets() {
        let mut out = Vec::new();
        assert_eq!(parse(&answer(7, Some(1)), 7, Protocol::Udp, &mut out), Ok(true));
        assert_eq!(
            out,
            [Socket {
                protocol: Protocol::Udp,
                local: "0.0.0.0:1194".parse().unwrap(),
                remote: None,
                uid: 0,
                inode: 4242,
                mark: 1,
            }]
        );
        assert_eq!(out[0].describe(), "udp 0.0.0.0:1194");
        // Another request's parts are skipped; no mark, no socket.
        let mut out = Vec::new();
        assert_eq!(parse(&answer(8, Some(1)), 7, Protocol::Udp, &mut out), Ok(false));
        assert_eq!(parse(&answer(7, None), 7, Protocol::Udp, &mut out), Ok(true));
        assert!(out.is_empty());
    }

    #[test]
    fn the_request_carries_the_mark_filter() {
        let r = request(3, AF_INET6, IPPROTO_TCP, 0x00ff_ffff);
        assert_eq!(r.len(), NLMSG_HEADER + REQUEST + 4 + 16);
        assert_eq!(&r[16..20], &[AF_INET6, IPPROTO_TCP, 0, 0]);
        let bc = &r[NLMSG_HEADER + REQUEST + 4..];
        assert_eq!(bc[0], INET_DIAG_BC_MARK_COND);
        assert_eq!(&bc[8..12], &0x00ff_ffffu32.to_ne_bytes());
        assert_eq!(bc[12], INET_DIAG_BC_JMP);
    }
}
