//! Packet capture per interface (SPEC.md §14.3: results are measured on
//! egress packets, and rejection by the absence of egress packets).
//!
//! The `capture` agent runs inside a namespace with one `AF_PACKET`
//! datagram socket for every protocol, keeps the frames of the interfaces
//! and direction it was given, and appends one JSON line per frame to a
//! file: interface, direction, addresses, protocol, ports, TCP flags, ICMP
//! type and code, and for an ICMP error the packet it quotes. PPPoE session
//! frames are decoded down to the IP packet they carry. The harness talks to
//! it over its standard input: `sync` sends a marker through the
//! namespace's loopback and is answered once the marker left the socket's
//! queue, with the socket's drop counter, so that every frame delivered
//! before it is in the file and a lossy capture is never taken for an
//! absence of traffic; closing standard input ends it.
//!
//! By default a test watches the provider side of the uplinks
//! ([`Topology::capture_uplinks`]): ingress on each provider's `wan`, which
//! sees what really left the router, after every hook of its ruleset.
//! [`Topology::capture`] watches any interfaces of any node, for example
//! the router's egress on an overlay device.
//!
//! A frame is what the kernel hands to packet sockets: on veth devices a
//! GSO aggregate of several segments is one frame. Checks of absence and
//! attribution are exact; counts of TCP segments are not.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Stdio};
use std::str::FromStr;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use nix::time::{ClockId, clock_gettime};
use serde::{Deserialize, Serialize};

use crate::plan::{Family, Node, Prefix, Uplink};
use crate::topology::Topology;

/// Which frames of an interface a capture keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Frames the interface receives.
    In,
    /// Frames the interface sends.
    Out,
    Both,
}

impl Direction {
    fn keeps(self, out: bool) -> bool {
        match self {
            Direction::In => !out,
            Direction::Out => out,
            Direction::Both => true,
        }
    }
}

impl FromStr for Direction {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Direction> {
        match s {
            "in" => Ok(Direction::In),
            "out" => Ok(Direction::Out),
            "both" => Ok(Direction::Both),
            _ => bail!("unknown direction {s:?} (expected in, out or both)"),
        }
    }
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Direction::In => "in",
            Direction::Out => "out",
            Direction::Both => "both",
        })
    }
}

/// What a frame carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Ipv4,
    Ipv6,
    Arp,
    /// PPPoE discovery (PADI, PADO, PADR, PADS, PADT).
    PppoeDiscovery,
    /// PPP's own protocols inside a PPPoE session (LCP, IPCP, IPv6CP).
    PppControl,
    Other,
}

/// The packet an ICMP error quotes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quoted {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
}

/// One captured frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Packet {
    /// Milliseconds from the harness's capture epoch ([`epoch_ns`]) to the
    /// kernel's receive timestamp: one clock for every capture of the
    /// process, so that times of different captures compare.
    pub ms: u64,
    pub iface: String,
    /// The interface's index, which a rename keeps (the name is the one
    /// the interface had when the frame was seen, refreshed while idle).
    pub ifindex: u32,
    /// The interface sent it (rather than received it).
    pub out: bool,
    pub kind: Kind,
    /// The link-layer protocol (ethertype, or PPP protocol inside PPPoE).
    pub ethertype: u16,
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    /// The transport protocol, IPv6 extension headers skipped (6 TCP,
    /// 17 UDP, 1 ICMP, 58 ICMPv6, 2 IGMP).
    pub proto: Option<u8>,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    pub tcp_flags: Option<u8>,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    pub quoted: Option<Quoted>,
    /// Bytes of the frame from the network header on.
    pub len: usize,
    /// The frame was longer than the agent's buffer (decoded from its start).
    pub truncated: bool,
    /// An ARP packet's operation (1 request, 2 reply), its sender's and
    /// target's protocol addresses in `src` and `dst` (Ethernet and IPv4).
    #[serde(default)]
    pub arp_op: Option<u16>,
}

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP: u8 = 1;
pub const ICMPV6: u8 = 58;
pub const IGMP: u8 = 2;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_ACK: u8 = 0x10;

impl Packet {
    pub fn family(&self) -> Option<Family> {
        self.src.map(Family::of)
    }

    pub fn is_tcp(&self) -> bool {
        self.proto == Some(TCP)
    }

    pub fn is_udp(&self) -> bool {
        self.proto == Some(UDP)
    }

    /// A TCP segment opening a connection (SYN without ACK).
    pub fn is_syn(&self) -> bool {
        self.tcp_flags.is_some_and(|f| f & (TCP_SYN | TCP_ACK) == TCP_SYN)
    }

    /// An ICMP or ICMPv6 error (destination unreachable, time exceeded,
    /// parameter problem, packet too big).
    pub fn is_icmp_error(&self) -> bool {
        match (self.proto, self.icmp_type) {
            (Some(ICMP), Some(t)) => matches!(t, 3 | 4 | 5 | 11 | 12),
            (Some(ICMPV6), Some(t)) => t < 128,
            _ => false,
        }
    }

    /// Link plumbing that is not traffic of a connection: ARP, PPPoE
    /// discovery and PPP control, IPv6 neighbour discovery (router and
    /// neighbour solicitations and advertisements, redirects), multicast
    /// listener messages, IGMP, and DHCP client requests (UDP 68 to 67,
    /// 546 to 547). Which of them a scenario may see is the scenario's
    /// business: the predicate only names them.
    pub fn is_plumbing(&self) -> bool {
        match self.kind {
            Kind::Arp | Kind::PppoeDiscovery | Kind::PppControl => true,
            Kind::Ipv4 | Kind::Ipv6 => {
                let icmp6 = self.proto == Some(ICMPV6) && self.icmp_type.is_some_and(|t| matches!(t, 130..=137 | 143));
                let dhcp =
                    self.is_udp() && matches!((self.sport, self.dport), (Some(68), Some(67)) | (Some(546), Some(547)));
                icmp6 || dhcp || self.proto == Some(IGMP)
            }
            Kind::Other => false,
        }
    }

    /// The destination is in `prefix`.
    pub fn to(&self, prefix: &Prefix) -> bool {
        self.dst.is_some_and(|d| prefix.contains(d))
    }

    /// The source is in `prefix`.
    pub fn from(&self, prefix: &Prefix) -> bool {
        self.src.is_some_and(|s| prefix.contains(s))
    }
}

impl fmt::Display for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}ms {} {} {:?}",
            self.ms,
            self.iface,
            if self.out { "out" } else { "in" },
            self.kind
        )?;
        let ep = |a: Option<IpAddr>, p: Option<u16>| match (a, p) {
            (Some(a), Some(p)) => std::net::SocketAddr::new(a, p).to_string(),
            (Some(a), None) => a.to_string(),
            _ => "?".to_owned(),
        };
        if self.src.is_some() {
            write!(
                f,
                " proto {} {} > {}",
                self.proto.unwrap_or(0),
                ep(self.src, self.sport),
                ep(self.dst, self.dport)
            )?;
        } else {
            write!(f, " ethertype {:#06x}", self.ethertype)?;
        }
        if let Some(fl) = self.tcp_flags {
            write!(f, " flags {fl:#04x}")?;
        }
        if let (Some(t), Some(c)) = (self.icmp_type, self.icmp_code) {
            write!(f, " icmp {t}/{c}")?;
        }
        if let Some(q) = &self.quoted {
            write!(
                f,
                " quoting proto {} {} > {}",
                q.proto,
                ep(Some(q.src), q.sport),
                ep(Some(q.dst), q.dport)
            )?;
        }
        write!(f, " len {}", self.len)
    }
}

/// Every packet on its own line, for assertion messages.
pub fn listing<'a>(packets: impl IntoIterator<Item = &'a Packet>) -> String {
    packets.into_iter().map(|p| format!("\n  {p}")).collect()
}

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const ETH_P_ARP: u16 = 0x0806;
const ETH_P_PPP_DISC: u16 = 0x8863;
const ETH_P_PPP_SES: u16 = 0x8864;
const PPP_IP: u16 = 0x0021;
const PPP_IPV6: u16 = 0x0057;
/// `PACKET_OUTGOING` of `sll_pkttype`.
const PACKET_OUTGOING: u8 = 4;

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// Decodes a frame as an `AF_PACKET` datagram socket returns it (no link
/// header; `ethertype` from `sll_protocol`, in host order).
pub fn decode(ethertype: u16, data: &[u8]) -> Packet {
    let mut p = Packet {
        ms: 0,
        iface: String::new(),
        ifindex: 0,
        out: false,
        kind: Kind::Other,
        ethertype,
        src: None,
        dst: None,
        proto: None,
        sport: None,
        dport: None,
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        quoted: None,
        len: data.len(),
        truncated: false,
        arp_op: None,
    };
    match ethertype {
        ETH_P_IP | ETH_P_IPV6 => network(&mut p, ethertype, data),
        ETH_P_ARP => {
            p.kind = Kind::Arp;
            // Hardware type 1 (Ethernet, 6-byte addresses), protocol IPv4
            // (4-byte addresses): sender at 14, target at 24.
            if be16(data, 0) == Some(1) && be16(data, 2) == Some(ETH_P_IP) && data.get(4..6) == Some(&[6, 4]) {
                let ip = |at: usize| data.get(at..at + 4).map(|b| IpAddr::from([b[0], b[1], b[2], b[3]]));
                p.arp_op = be16(data, 6);
                p.src = ip(14);
                p.dst = ip(24);
            }
        }
        ETH_P_PPP_DISC => p.kind = Kind::PppoeDiscovery,
        ETH_P_PPP_SES => {
            // PPPoE header (6 bytes), then the PPP protocol (2 bytes).
            match be16(data, 6) {
                Some(PPP_IP) => network(&mut p, ETH_P_IP, &data[8..]),
                Some(PPP_IPV6) => network(&mut p, ETH_P_IPV6, &data[8..]),
                Some(proto) => {
                    p.kind = Kind::PppControl;
                    p.ethertype = proto;
                }
                None => {}
            }
        }
        _ => {}
    }
    p
}

/// Addresses, transport protocol and the transport header's offset of an
/// IP packet; the offset is `None` for a non-first fragment.
fn ip_header(ethertype: u16, d: &[u8]) -> Option<(IpAddr, IpAddr, u8, Option<usize>)> {
    if ethertype == ETH_P_IP {
        if d.len() < 20 {
            return None;
        }
        let ihl = usize::from(d[0] & 0x0f) * 4;
        let src = Ipv4Addr::new(d[12], d[13], d[14], d[15]);
        let dst = Ipv4Addr::new(d[16], d[17], d[18], d[19]);
        let fragment_offset = be16(d, 6)? & 0x1fff;
        let at = (fragment_offset == 0).then_some(ihl);
        Some((src.into(), dst.into(), d[9], at))
    } else {
        if d.len() < 40 {
            return None;
        }
        let src = Ipv6Addr::from(<[u8; 16]>::try_from(&d[8..24]).ok()?);
        let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&d[24..40]).ok()?);
        let mut next = d[6];
        let mut at = 40;
        loop {
            match next {
                // Hop-by-hop, routing, destination options.
                0 | 43 | 60 => {
                    next = *d.get(at)?;
                    at += (usize::from(*d.get(at + 1)?) + 1) * 8;
                }
                // Authentication header.
                51 => {
                    next = *d.get(at)?;
                    at += (usize::from(*d.get(at + 1)?) + 2) * 4;
                }
                44 => {
                    let first = be16(d, at + 2)? & 0xfff8 == 0;
                    next = *d.get(at)?;
                    at += 8;
                    if !first {
                        return Some((src.into(), dst.into(), next, None));
                    }
                }
                _ => return Some((src.into(), dst.into(), next, Some(at))),
            }
        }
    }
}

fn network(p: &mut Packet, ethertype: u16, d: &[u8]) {
    p.kind = if ethertype == ETH_P_IP { Kind::Ipv4 } else { Kind::Ipv6 };
    p.ethertype = ethertype;
    let Some((src, dst, proto, at)) = ip_header(ethertype, d) else {
        return;
    };
    p.src = Some(src);
    p.dst = Some(dst);
    p.proto = Some(proto);
    let Some(at) = at else { return };
    let l4 = d.get(at..).unwrap_or_default();
    match proto {
        TCP | UDP => {
            p.sport = be16(l4, 0);
            p.dport = be16(l4, 2);
            if proto == TCP {
                p.tcp_flags = l4.get(13).copied();
            }
        }
        ICMP | ICMPV6 => {
            p.icmp_type = l4.first().copied();
            p.icmp_code = l4.get(1).copied();
            if p.is_icmp_error() {
                let inner = l4.get(8..).unwrap_or_default();
                let inner_type = if ethertype == ETH_P_IP { ETH_P_IP } else { ETH_P_IPV6 };
                if let Some((src, dst, proto, at)) = ip_header(inner_type, inner) {
                    let ports = at
                        .filter(|_| matches!(proto, TCP | UDP))
                        .and_then(|at| Some((be16(inner, at)?, be16(inner, at + 2)?)));
                    p.quoted = Some(Quoted {
                        src,
                        dst,
                        proto,
                        sport: ports.map(|p| p.0),
                        dport: ports.map(|p| p.1),
                    });
                }
            }
        }
        _ => {}
    }
}

/// Interface names of the current namespace by index (`/sys/class/net`,
/// which `ip netns exec` mounts for the namespace).
fn interfaces() -> HashMap<u32, String> {
    fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let index = fs::read_to_string(e.path().join("ifindex")).ok()?.trim().parse().ok()?;
            Some((index, name))
        })
        .collect()
}

/// Destination of the agent's synchronisation markers (the discard port on
/// the namespace's loopback).
const MARKER_PORT: u16 = 9;
/// Payload of a synchronisation marker, followed by its number.
const MARKER: &str = "polywan-testbed sync ";
/// The loopback device's index in every network namespace.
const LOOPBACK_INDEX: u32 = 1;

/// The capture epoch of this process (CLOCK_MONOTONIC nanoseconds, taken
/// at its first capture), which every capture's [`Packet::ms`] counts from.
///
/// Frames are stamped by the kernel (`SO_TIMESTAMPNS`, CLOCK_REALTIME) and
/// the agent moves the stamp to CLOCK_MONOTONIC at receipt, with the two
/// clocks' difference read then: a step of the system clock before the
/// frame arrived changes nothing (Codex PK12B-C28); one while the frame
/// waits in the socket's queue (under 0.5 ms, measured) would shift it by
/// the step (C29, a documented limit: the test VMs' clocks step only at
/// boot, then slew). Network namespaces share both clocks, so times of two
/// captures compare to well under a millisecond. Each agent counting from
/// its own start did not: the captures start one after the other, 6 to
/// 11 ms apart in six runs measured and 54 ms in one that failed AS-80's
/// check (two rounds the daemon starts together), while user-space receipt
/// lagged the kernel's stamp by under 0.5 ms.
pub fn epoch_ns() -> u64 {
    static EPOCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *EPOCH.get_or_init(|| clock_ns(ClockId::CLOCK_MONOTONIC))
}

/// Now, in the milliseconds of [`Packet::ms`]: marks to place a test's
/// steps among the frames.
pub fn now_ms() -> u64 {
    clock_ns(ClockId::CLOCK_MONOTONIC).saturating_sub(epoch_ns()) / 1_000_000
}

fn clock_ns(clock: ClockId) -> u64 {
    clock_gettime(clock).map_or(0, |t| ns(&t))
}

/// A time in nanoseconds.
fn ns(t: &nix::sys::time::TimeSpec) -> u64 {
    t.tv_sec() as u64 * 1_000_000_000 + t.tv_nsec() as u64
}

/// The `capture` agent: frames of `ifaces` (every interface but `lo` when
/// empty) in `direction`, appended to `out` as JSON lines, until standard
/// input closes; each frame's time counts from `epoch_ns` (CLOCK_MONOTONIC).
/// Prints [`crate::agent::READY`] once the socket listens.
///
/// Interfaces are followed by index: the names are resolved when the agent
/// starts and again whenever a frame comes from an unknown index (a device
/// created later, such as a new `ppp0`). A renamed device keeps its index,
/// so it stays captured and its frames keep the name it had.
///
/// Each `sync` line on standard input sends a marker datagram through the
/// namespace's loopback; the agent answers `synced DROPS` when the marker
/// comes out of the socket's queue, which is first in, first out across
/// interfaces, so every frame delivered before it has been written. DROPS
/// is the socket's drop counter (`SO_RXQ_OVFL`), cumulative: any value but
/// 0 means frames were lost and absence checks are void.
pub fn agent(out: &Path, ifaces: &[String], direction: Direction, epoch_ns: u64) -> Result<()> {
    use std::io::IoSliceMut;

    use nix::sys::socket::{
        AddressFamily, ControlMessageOwned, LinkAddr, MsgFlags, SockFlag, SockProtocol, SockType, recvmsg, setsockopt,
        socket, sockopt,
    };

    let fd = socket(
        AddressFamily::Packet,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::EthAll,
    )
    .context("packet socket")?;
    // Room for bursts while the agent writes; losses are counted anyway.
    setsockopt(&fd, sockopt::RcvBufForce, &(16 << 20)).context("SO_RCVBUFFORCE")?;
    setsockopt(&fd, sockopt::RxqOvfl, &1).context("SO_RXQ_OVFL")?;
    // The kernel's receive time of every frame (see [`epoch_ns`]).
    setsockopt(&fd, sockopt::ReceiveTimestampns, &true).context("SO_TIMESTAMPNS")?;
    let sock = socket2::Socket::from(fd);
    // Wakes an idle loop to flush the file and notice the end of standard input.
    sock.set_read_timeout(Some(Duration::from_millis(50)))?;
    let marker = std::net::UdpSocket::bind("127.0.0.1:0").context("marker socket")?;
    let marker_port = marker.local_addr()?.port();
    let mut file = BufWriter::new(
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(out)
            .with_context(|| format!("opening {}", out.display()))?,
    );
    let mut names = interfaces();
    let wanted = |names: &HashMap<u32, String>| -> Vec<u32> {
        names
            .iter()
            .filter(|(i, n)| {
                if ifaces.is_empty() {
                    **i != LOOPBACK_INDEX
                } else {
                    ifaces.contains(n)
                }
            })
            .map(|(i, _)| *i)
            .collect()
    };
    let mut kept = wanted(&names);
    let (done, ended) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        let mut n = 0u64;
        for line in std::io::stdin().lock().lines().map_while(std::result::Result::ok) {
            if line.trim() == "sync" {
                n += 1;
                if marker
                    .send_to(format!("{MARKER}{n}").as_bytes(), ("127.0.0.1", MARKER_PORT))
                    .is_err()
                {
                    break;
                }
            }
        }
        drop(done);
    });
    println!("{}", crate::agent::READY);
    std::io::stdout().flush()?;
    let mut buf = vec![0u8; 256 * 1024];
    // Room for both control messages with slack: the kernel adds the drop
    // count only once the socket has dropped frames, and on 32-bit ARM
    // musl's recvmsg may append a converted 64-bit timestamp (not
    // measured; the armv7 agent ended on ENOBUFS, 2026-11-27).
    let mut cmsg = nix::cmsg_space!(u32, nix::libc::timespec, nix::libc::timespec, [u64; 8]);
    let mut drops: u32 = 0;
    // Control data cut short since the last synchronisation: frames kept
    // without their stamp and maybe a drop count missed, so the next
    // synchronisation fails (timing and absence checks would be void).
    let mut ctrl_truncated = false;
    loop {
        if matches!(ended.try_recv(), Err(mpsc::TryRecvError::Disconnected)) {
            file.flush()?;
            return Ok(());
        }
        let mut kernel_ns = 0u64;
        let (n, addr, truncated) = {
            let mut iov = [IoSliceMut::new(&mut buf)];
            match recvmsg::<LinkAddr>(sock.as_raw_fd(), &mut iov, Some(&mut cmsg), MsgFlags::empty()) {
                Ok(msg) => {
                    match msg.cmsgs() {
                        Ok(cmsgs) => {
                            for c in cmsgs {
                                match c {
                                    ControlMessageOwned::RxqOvfl(d) => drops = drops.max(d),
                                    ControlMessageOwned::ScmTimestampns(ts) => {
                                        kernel_ns = ns(&ts);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        // Control data cut short (nix answers ENOBUFS for
                        // MSG_CTRUNC; the emulated armv7 machine, 2026-11-27):
                        // the frame is kept without its stamp, said once per
                        // synchronisation, which then fails.
                        Err(e) => {
                            if !ctrl_truncated {
                                eprintln!("control data truncated ({e}): the next synchronisation fails");
                                ctrl_truncated = true;
                            }
                        }
                    }
                    (msg.bytes, msg.address, msg.flags.contains(MsgFlags::MSG_TRUNC))
                }
                Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => {
                    file.flush()?;
                    continue;
                }
                Err(e) => return Err(e).context("receiving from the packet socket"),
            }
        };
        let Some(addr) = addr else { continue };
        let index = addr.ifindex() as u32;
        let outgoing = addr.pkttype() == PACKET_OUTGOING;
        let frame = &buf[..n.min(buf.len())];
        if index == LOOPBACK_INDEX && outgoing && frame.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()) {
            let p = decode(u16::from_be(addr.protocol()), frame);
            if p.is_udp() && p.sport == Some(marker_port) {
                file.flush()?;
                if std::mem::take(&mut ctrl_truncated) {
                    println!("synced unknown");
                } else {
                    println!("synced {drops}");
                }
                std::io::stdout().flush()?;
                continue;
            }
        }
        if !names.contains_key(&index) {
            names = interfaces();
            // New devices whose names match join; a device kept earlier stays
            // kept, renamed or not.
            for i in wanted(&names) {
                if !kept.contains(&i) {
                    kept.push(i);
                }
            }
        }
        if !direction.keeps(outgoing) || !kept.contains(&index) {
            continue;
        }
        let mut p = decode(u16::from_be(addr.protocol()), frame);
        // The kernel's stamp on CLOCK_MONOTONIC (see [`epoch_ns`]); a frame
        // without it (never seen) gets the time of its receipt.
        let (real, mono) = (clock_ns(ClockId::CLOCK_REALTIME), clock_ns(ClockId::CLOCK_MONOTONIC));
        let at = if kernel_ns == 0 {
            mono
        } else {
            // Its age, on the clock that stamped it.
            mono.saturating_sub(real.saturating_sub(kernel_ns))
        };
        p.ms = at.saturating_sub(epoch_ns) / 1_000_000;
        p.iface = names.get(&index).cloned().unwrap_or_default();
        p.ifindex = index;
        p.out = outgoing;
        p.truncated = truncated;
        serde_json::to_writer(&mut file, &p)?;
        file.write_all(b"\n")?;
    }
}

/// A running capture; dropping it ends the agent.
pub struct Capture {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    file: PathBuf,
    log: PathBuf,
    /// The frames read so far and where the file's next line starts.
    read: Vec<Packet>,
    offset: usize,
}

impl Capture {
    /// Asks the agent for a synchronisation ([`Capture::sync`] in two
    /// halves, so that several captures synchronise at once).
    fn request_sync(&mut self) -> Result<()> {
        let stdin = self.stdin.as_mut().context("capture ended")?;
        if let Err(e) = stdin.write_all(b"sync\n").and_then(|()| stdin.flush()) {
            // The agent ended before the request (a broken pipe): why, from
            // its exit status and its log.
            let status = self.child.try_wait();
            let log = fs::read_to_string(&self.log).unwrap_or_default();
            let tail: Vec<&str> = log.lines().rev().take(10).collect();
            bail!(
                "capture {}: the synchronisation request failed ({e}); the agent's status {status:?}, its log {}: {}",
                self.file.display(),
                self.log.display(),
                tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
            );
        }
        Ok(())
    }

    /// Waits for the answer to [`Capture::request_sync`] and reads the new
    /// frames.
    fn await_sync(&mut self) -> Result<()> {
        let mut line = String::new();
        self.stdout.read_line(&mut line)?;
        let drops: u32 = match line.trim_end().strip_prefix("synced ") {
            Some("unknown") => bail!(
                "capture {}: control data was truncated since the last synchronisation, so its drop count and timestamps are unreliable and its checks are void",
                self.file.display()
            ),
            Some(d) => d.parse().with_context(|| format!("capture agent answered {line:?}"))?,
            None => {
                let status = self.child.try_wait()?;
                bail!(
                    "capture agent answered {line:?} (status {status:?}, log {})",
                    self.log.display()
                );
            }
        };
        if drops > 0 {
            bail!(
                "capture {} lost {drops} frames: its absence checks are void",
                self.file.display()
            );
        }
        let bytes = fs::read(&self.file).with_context(|| format!("reading {}", self.file.display()))?;
        let new = bytes.get(self.offset..).unwrap_or_default();
        // Only whole lines: the agent flushed before answering.
        let end = new.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        for l in new[..end].split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            self.read.push(
                serde_json::from_slice(l).with_context(|| format!("capture line {:?}", String::from_utf8_lossy(l)))?,
            );
        }
        self.offset += end;
        Ok(())
    }

    /// Waits until every frame delivered to the agent so far has been
    /// read. Fails when the agent ended or lost frames: an absence check
    /// over a lossy capture proves nothing.
    ///
    /// This is a reader barrier only: frames still waiting in the kernel
    /// (behind neighbour resolution, a qdisc delay, a retransmission timer)
    /// are not yet delivered. A check of absence stops its traffic, waits
    /// for its outcome and then uses [`Capture::packets_after`] with the
    /// longest delay a late frame can have.
    pub fn sync(&mut self) -> Result<()> {
        self.request_sync()?;
        self.await_sync()
    }

    /// Every frame captured so far.
    pub fn packets(&mut self) -> Result<Vec<Packet>> {
        self.sync()?;
        Ok(self.read.clone())
    }

    /// Every frame captured once `delay` has passed (late frames included).
    pub fn packets_after(&mut self, delay: Duration) -> Result<Vec<Packet>> {
        std::thread::sleep(delay);
        self.packets()
    }

    /// A position in the capture: the number of frames so far.
    pub fn mark(&mut self) -> Result<usize> {
        self.sync()?;
        Ok(self.read.len())
    }

    /// The frames captured after `mark`.
    pub fn since(&mut self, mark: usize) -> Result<Vec<Packet>> {
        self.sync()?;
        Ok(self.read.get(mark..).unwrap_or_default().to_vec())
    }

    /// Ends the capture with a last checked synchronisation and returns
    /// every frame.
    pub fn finish(mut self) -> Result<Vec<Packet>> {
        self.sync()?;
        drop(self.stdin.take());
        let status = self.child.wait()?;
        anyhow::ensure!(
            status.success(),
            "capture agent exited with {status} (log {})",
            self.log.display()
        );
        Ok(std::mem::take(&mut self.read))
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Captures of every uplink, on the provider side.
pub struct Egress {
    captures: Vec<(Uplink, Capture)>,
}

impl Egress {
    /// Synchronises every capture at once.
    fn sync(&mut self) -> Result<()> {
        for (_, c) in &mut self.captures {
            c.request_sync()?;
        }
        for (_, c) in &mut self.captures {
            c.await_sync()?;
        }
        Ok(())
    }

    /// Every frame the providers received from the router so far, with
    /// its uplink.
    pub fn packets(&mut self) -> Result<Vec<(Uplink, Packet)>> {
        self.since(&[])
    }

    /// [`Egress::packets`] once `delay` has passed (late frames included).
    pub fn packets_after(&mut self, delay: Duration) -> Result<Vec<(Uplink, Packet)>> {
        std::thread::sleep(delay);
        self.packets()
    }

    /// A position in every capture.
    pub fn mark(&mut self) -> Result<Vec<usize>> {
        self.sync()?;
        Ok(self.captures.iter().map(|(_, c)| c.read.len()).collect())
    }

    /// The frames received after `mark` (all of them for an empty mark).
    pub fn since(&mut self, mark: &[usize]) -> Result<Vec<(Uplink, Packet)>> {
        self.sync()?;
        let mut all = Vec::new();
        for (i, (u, c)) in self.captures.iter().enumerate() {
            let from = mark.get(i).copied().unwrap_or(0);
            all.extend(c.read.get(from..).unwrap_or_default().iter().map(|p| (*u, p.clone())));
        }
        Ok(all)
    }

    /// The capture of one uplink.
    pub fn uplink(&mut self, uplink: Uplink) -> Option<&mut Capture> {
        self.captures.iter_mut().find(|(u, _)| *u == uplink).map(|(_, c)| c)
    }
}

impl Topology {
    /// Captures the frames of `ifaces` (every interface when empty) of
    /// `node` in `direction`; it listens once this returns.
    pub fn capture(&self, node: Node, ifaces: &[&str], direction: Direction) -> Result<Capture> {
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        // Named by this process too: the agent appends, and a topology
        // attached again by another process (a vm level's guest operation)
        // starts its own count.
        let n = format!(
            "{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let file = self.dir().join(format!("capture-{}-{n}.jsonl", node.short()));
        let mut cmd = self.ns(node).command(self.agent_bin());
        cmd.args(["agent", "capture", "--out"])
            .arg(&file)
            .args(["--direction", &direction.to_string()])
            .args(["--epoch-ns", &epoch_ns().to_string()]);
        for i in ifaces {
            cmd.args(["--iface", i]);
        }
        let log = self.dir().join(format!("capture-{}-{n}.log", node.short()));
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(fs::File::create(&log)?)
            .spawn()
            .context("spawning the capture agent")?;
        let stdin = child.stdin.take();
        let stdout = crate::traffic::read_ready(&mut child, Instant::now() + Duration::from_secs(10))
            .with_context(|| format!("capture agent in {}: see {}", node.short(), log.display()))?;
        Ok(Capture {
            child,
            stdin,
            stdout,
            file,
            log,
            read: Vec::new(),
            offset: 0,
        })
    }

    /// The frames the provider of `uplink` receives from the router
    /// (ingress on its `wan`: PPPoE frames for C, decoded).
    pub fn capture_uplink(&self, uplink: Uplink) -> Result<Capture> {
        self.capture(uplink.provider(), &["wan"], Direction::In)
    }

    /// [`Topology::capture_uplink`] for every uplink of the run.
    pub fn capture_uplinks(&self) -> Result<Egress> {
        let captures = self
            .uplinks()
            .into_iter()
            .map(|u| Ok((u, self.capture_uplink(u)?)))
            .collect::<Result<_>>()?;
        Ok(Egress { captures })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], l4: &[u8]) -> Vec<u8> {
        let mut d = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, proto, 0, 0];
        d.extend(src);
        d.extend(dst);
        d.extend(l4);
        d
    }

    fn ipv6(next: u8, src: Ipv6Addr, dst: Ipv6Addr, rest: &[u8]) -> Vec<u8> {
        let mut d = vec![0x60, 0, 0, 0, 0, 0, next, 64];
        d.extend(src.octets());
        d.extend(dst.octets());
        d.extend(rest);
        d
    }

    fn tcp(sport: u16, dport: u16, flags: u8) -> Vec<u8> {
        let mut t = vec![0u8; 20];
        t[0..2].copy_from_slice(&sport.to_be_bytes());
        t[2..4].copy_from_slice(&dport.to_be_bytes());
        t[12] = 0x50;
        t[13] = flags;
        t
    }

    fn udp(sport: u16, dport: u16) -> Vec<u8> {
        let mut u = vec![0u8; 8];
        u[0..2].copy_from_slice(&sport.to_be_bytes());
        u[2..4].copy_from_slice(&dport.to_be_bytes());
        u
    }

    #[test]
    fn arp_reply() {
        let mut d = vec![0, 1, 8, 0, 6, 4, 0, 2];
        d.extend([2, 0, 0, 0, 0, 1, 10, 67, 0, 1]);
        d.extend([2, 0, 0, 0, 0, 0xfe, 10, 67, 0, 254]);
        let p = decode(ETH_P_ARP, &d);
        assert_eq!(p.kind, Kind::Arp);
        assert_eq!(p.arp_op, Some(2));
        assert_eq!(p.src, Some(IpAddr::from([10, 67, 0, 1])));
        assert_eq!(p.dst, Some(IpAddr::from([10, 67, 0, 254])));
        // Not Ethernet and IPv4: the operation alone is not decoded.
        d[1] = 6;
        assert_eq!(decode(ETH_P_ARP, &d).arp_op, None);
    }

    #[test]
    fn ipv4_tcp_syn() {
        let p = decode(
            ETH_P_IP,
            &ipv4(TCP, [192, 0, 2, 150], [198, 18, 100, 1], &tcp(40000, 7000, TCP_SYN)),
        );
        assert_eq!(p.kind, Kind::Ipv4);
        assert_eq!(p.src, Some("192.0.2.150".parse().unwrap()));
        assert_eq!(p.dst, Some("198.18.100.1".parse().unwrap()));
        assert_eq!((p.sport, p.dport), (Some(40000), Some(7000)));
        assert!(p.is_syn() && !p.is_plumbing());
        assert_eq!(p.family(), Some(Family::V4));
    }

    #[test]
    fn ipv6_extension_headers_and_mld_report() {
        // Hop-by-hop (router alert), then an MLDv2 report.
        let mut rest = vec![ICMPV6, 0, 5, 2, 0, 0, 1, 0];
        rest.extend([143, 0, 0, 0, 0, 0, 0, 0]);
        let p = decode(
            ETH_P_IPV6,
            &ipv6(0, "fe80::2".parse().unwrap(), "ff02::16".parse().unwrap(), &rest),
        );
        assert_eq!((p.proto, p.icmp_type), (Some(ICMPV6), Some(143)));
        assert!(p.is_plumbing());
    }

    #[test]
    fn ipv6_non_first_fragment_has_no_ports() {
        let mut rest = vec![UDP, 0, 0, 0x08, 0, 0, 0, 1];
        rest.extend(udp(1, 2));
        let p = decode(
            ETH_P_IPV6,
            &ipv6(
                44,
                "2001:db8:a:ffff::5".parse().unwrap(),
                "2001:db8:ff00::1".parse().unwrap(),
                &rest,
            ),
        );
        assert_eq!(p.proto, Some(UDP));
        assert_eq!(p.sport, None);
    }

    #[test]
    fn pppoe_session_and_control() {
        let ip = ipv4(UDP, [203, 0, 113, 10], [198, 18, 100, 7], &udp(40000, 7002));
        let mut frame = vec![0x11, 0, 0, 1, 0, 0];
        frame.extend(PPP_IP.to_be_bytes());
        frame.extend(&ip);
        let p = decode(ETH_P_PPP_SES, &frame);
        assert_eq!(p.kind, Kind::Ipv4);
        assert_eq!(p.dport, Some(7002));
        let mut lcp = vec![0x11, 0, 0, 1, 0, 0];
        lcp.extend(0xc021u16.to_be_bytes());
        lcp.extend([9, 1, 0, 8, 0, 0, 0, 0]);
        let p = decode(ETH_P_PPP_SES, &lcp);
        assert_eq!((p.kind, p.ethertype), (Kind::PppControl, 0xc021));
        assert!(p.is_plumbing());
        assert!(decode(ETH_P_PPP_DISC, &[0x11, 0x09, 0, 0, 0, 0]).is_plumbing());
    }

    #[test]
    fn icmp_error_quotes_its_packet() {
        let quoted = ipv4(UDP, [198, 51, 100, 10], [198, 18, 100, 3], &udp(5353, 7001));
        let mut icmp = vec![3, 3, 0, 0, 0, 0, 0, 0];
        icmp.extend(&quoted);
        let p = decode(ETH_P_IP, &ipv4(ICMP, [192, 0, 2, 150], [198, 51, 100, 10], &icmp));
        assert!(p.is_icmp_error());
        let q = p.quoted.expect("quoted packet");
        assert_eq!((q.proto, q.sport, q.dport), (UDP, Some(5353), Some(7001)));
        assert_eq!(q.dst, "198.18.100.3".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn dhcp_and_arp_are_plumbing() {
        let p = decode(ETH_P_IP, &ipv4(UDP, [0, 0, 0, 0], [255, 255, 255, 255], &udp(68, 67)));
        assert!(p.is_plumbing());
        assert!(decode(ETH_P_ARP, &[0; 28]).is_plumbing());
        let echo = decode(
            ETH_P_IP,
            &ipv4(ICMP, [192, 0, 2, 150], [1, 1, 1, 1], &[8, 0, 0, 0, 0, 0, 0, 0]),
        );
        assert!(!echo.is_plumbing() && !echo.is_icmp_error());
    }

    #[test]
    fn truncated_frames_do_not_panic() {
        for n in 0..60 {
            let d = ipv4(TCP, [192, 0, 2, 1], [198, 18, 100, 1], &tcp(1, 2, TCP_SYN));
            let _ = decode(ETH_P_IP, &d[..n.min(d.len())]);
            let d6 = ipv6(0, Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, &[UDP, 200]);
            let _ = decode(ETH_P_IPV6, &d6[..n.min(d6.len())]);
            let _ = decode(ETH_P_PPP_SES, &d[..n.min(d.len())]);
        }
    }
}
