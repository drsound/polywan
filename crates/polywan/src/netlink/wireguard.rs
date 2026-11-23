//! WireGuard devices through generic netlink (FR-ROUTE-7, FR-KS-5,
//! FR-KS-10, FR-KS-13; design note 9 D3, IMPL-2): PolyWAN's own messages.
//! A read resolves the `wireguard` family once (again after the module is
//! reloaded) and dumps one device by its index (`WG_CMD_GET_DEVICE` works
//! only as a dump). The parser reads the device's firewall mark and listen
//! port and, per peer, its endpoint, latest handshake and byte counters;
//! the device's private key and the peers' preshared keys are skipped
//! unread, never copied, and no buffer or attribute is ever formatted into
//! a log line or an error text.
//!
//! A dump spans several messages: the device attributes come in the first
//! part only (Linux 6.1 and later), and a peer whose allowed addresses do
//! not fit continues in the next part with only its public key and the
//! rest of them. A result exists only after `NLMSG_DONE`; an interrupted
//! dump (`NLM_F_DUMP_INTR`) is never published.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::{Duration, SystemTime};

use netlink_packet_core::{
    NLM_F_ACK, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR, NLMSG_OVERRUN,
};
use netlink_sys::protocols::NETLINK_GENERIC;
use netlink_sys::{AsyncSocket, AsyncSocketExt, TokioSocket};

use super::{ENOENT, attributes};

const NLMSG_HEADER: usize = 16;
const GENL_HEADER: usize = 4;

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const WG_GENL_NAME: &[u8] = b"wireguard\0";
const WG_GENL_VERSION: u8 = 1;
const WG_CMD_GET_DEVICE: u8 = 0;
const WGDEVICE_A_IFINDEX: u16 = 1;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_FWMARK: u16 = 7;
const WGDEVICE_A_PEERS: u16 = 8;
const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;

const AF_UNSPEC: u16 = 0;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// How long one read may take, and how many bytes its replies may hold
/// (PK9-D15): a slower or larger read fails.
pub const DEADLINE: Duration = Duration::from_secs(2);
pub const MAX_BYTES: usize = 16 << 20;

/// The device's settings, from the first part of a dump.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// `WGDEVICE_A_FWMARK`: the mark of the tunnel's own packets.
    pub fwmark: u32,
    pub listen_port: u16,
}

/// A peer's public key: not secret, but kept only to tell peers apart
/// across reads and never rendered.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerKey([u8; 32]);

impl PeerKey {
    /// A key of 32 equal bytes.
    #[cfg(test)]
    pub fn for_tests(byte: u8) -> PeerKey {
        PeerKey([byte; 32])
    }
}

impl std::fmt::Debug for PeerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerKey(..)")
    }
}

/// A peer of a complete dump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub key: PeerKey,
    pub endpoint: Option<SocketAddr>,
    /// The latest handshake (`CLOCK_REALTIME`); none before the first.
    pub last_handshake: Option<SystemTime>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// A device as read: its header, and its peers when the read asked for
/// them and the dump completed. A read that stopped after the first part
/// says nothing about the peers (PK9-D15).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub header: Header,
    pub peers: Option<Vec<Peer>>,
}

/// Why a read failed; none of them carries kernel bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// No WireGuard device has that index (`ENODEV`, `EOPNOTSUPP` for a
    /// device of another kind, or the family is not registered: no
    /// WireGuard module).
    Absent,
    /// The kernel refused the request.
    Kernel(i32),
    /// The device changed during the dump (`NLM_F_DUMP_INTR`).
    Interrupted,
    TimedOut,
    TooLarge,
    Malformed(&'static str),
    Io(String),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::Absent => f.write_str("no such WireGuard device"),
            ReadError::Kernel(e) => write!(f, "errno {e} ({})", io::Error::from_raw_os_error(*e)),
            ReadError::Interrupted => f.write_str("the device changed during the read"),
            ReadError::TimedOut => write!(f, "no answer within {} s", DEADLINE.as_secs()),
            ReadError::TooLarge => write!(f, "the answer exceeds {} MiB", MAX_BYTES >> 20),
            ReadError::Malformed(what) => write!(f, "malformed answer: {what}"),
            ReadError::Io(e) => f.write_str(e),
        }
    }
}

/// A generic netlink socket that reads WireGuard devices; the family id
/// is cached and resolved again when a request finds it gone.
pub struct Reader {
    socket: TokioSocket,
    family: Option<u16>,
    seq: u32,
}

impl Reader {
    pub fn new() -> io::Result<Reader> {
        let mut socket = TokioSocket::new(NETLINK_GENERIC)?;
        socket.socket_mut().bind_auto()?;
        Ok(Reader {
            socket,
            family: None,
            seq: 0,
        })
    }

    /// Reads the device of index `ifindex`, with its peers when `peers`
    /// (otherwise the read stops after the first part), within
    /// [`DEADLINE`].
    /// A complete read, or, when it fails for another reason than an
    /// absent device, the settings alone (`peers` `None`) with the
    /// complete read's error: a failure to read the peers never hides the
    /// device's settings (FR-ROUTE-7).
    pub async fn read_or_settings(&mut self, ifindex: u32) -> (Result<Device, ReadError>, Option<ReadError>) {
        match self.read(ifindex, true).await {
            Err(e) if e != ReadError::Absent => (self.read(ifindex, false).await, Some(e)),
            r => (r, None),
        }
    }

    pub async fn read(&mut self, ifindex: u32, peers: bool) -> Result<Device, ReadError> {
        // AS-64: a failed read of the peers, injected.
        #[cfg(feature = "test-hooks")]
        if peers && crate::test_hooks::step("read the WireGuard peers").is_err() {
            return Err(ReadError::Io("failure injected".into()));
        }
        match tokio::time::timeout(DEADLINE, self.read_unbounded(ifindex, peers)).await {
            Ok(r) => r,
            Err(_) => {
                // Late replies of the abandoned request must not be taken
                // for the next one's.
                self.reset()?;
                Err(ReadError::TimedOut)
            }
        }
    }

    /// A fresh socket, the family id kept: what is left of an answer
    /// abandoned on the old one never reaches the next request.
    fn reset(&mut self) -> Result<(), ReadError> {
        let family = self.family;
        *self = Reader::new().map_err(|e| ReadError::Io(e.to_string()))?;
        self.family = family;
        Ok(())
    }

    async fn read_unbounded(&mut self, ifindex: u32, peers: bool) -> Result<Device, ReadError> {
        let family = match self.family {
            Some(f) => f,
            None => self.resolve().await?,
        };
        match self.dump(family, ifindex, peers).await {
            // A reloaded module registers the family under a new id.
            Err(ReadError::Kernel(ENOENT)) => {
                self.family = None;
                let family = self.resolve().await?;
                self.dump(family, ifindex, peers).await
            }
            r => r,
        }
    }

    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    /// `CTRL_CMD_GETFAMILY` for `wireguard`.
    async fn resolve(&mut self) -> Result<u16, ReadError> {
        let seq = self.next_seq();
        let mut attrs = Vec::new();
        attribute(&mut attrs, CTRL_ATTR_FAMILY_NAME, WG_GENL_NAME);
        let request = message(
            GENL_ID_CTRL,
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            CTRL_CMD_GETFAMILY,
            2,
            &attrs,
        );
        self.send(&request)?;
        let mut family = None;
        loop {
            let datagram = self.recv().await?;
            for part in parts(&datagram)? {
                if part.seq != seq {
                    continue;
                }
                match part.kind {
                    NLMSG_ERROR => {
                        return match error_code(part.payload)? {
                            0 => family.ok_or(ReadError::Malformed("no family id")),
                            ENOENT => Err(ReadError::Absent),
                            e => Err(ReadError::Kernel(e)),
                        };
                    }
                    GENL_ID_CTRL => {
                        let body = part.payload.get(GENL_HEADER..).ok_or(ReadError::Malformed("short"))?;
                        for a in attributes(body, 0) {
                            let (kind, value) = a.map_err(|_| ReadError::Malformed("attribute"))?;
                            if kind == CTRL_ATTR_FAMILY_ID
                                && let Ok(v) = <[u8; 2]>::try_from(value)
                            {
                                family = Some(u16::from_ne_bytes(v));
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Some(f) = family {
                self.family = Some(f);
                // The acknowledgement follows; a later request skips it by
                // its sequence number.
                return Ok(f);
            }
        }
    }

    /// `WG_CMD_GET_DEVICE` of `ifindex`, parsed part by part.
    async fn dump(&mut self, family: u16, ifindex: u32, peers: bool) -> Result<Device, ReadError> {
        let seq = self.next_seq();
        let mut attrs = Vec::new();
        attribute(&mut attrs, WGDEVICE_A_IFINDEX, &ifindex.to_ne_bytes());
        let request = message(
            family,
            NLM_F_REQUEST | NLM_F_DUMP,
            seq,
            WG_CMD_GET_DEVICE,
            WG_GENL_VERSION,
            &attrs,
        );
        self.send(&request)?;
        let mut dump = Dump {
            skip_peers: !peers,
            ..Dump::default()
        };
        let mut bytes = 0usize;
        loop {
            let mut datagram = self.recv().await?;
            bytes += datagram.len();
            // Whether the dump is read (completely, or its first part).
            let outcome = if bytes > MAX_BYTES {
                Err(ReadError::TooLarge)
            } else {
                read_datagram(&mut dump, &datagram, seq, family, peers)
            };
            // The answer holds the device's private key: cleared before it
            // is dropped (best effort, without unsafe code).
            datagram.fill(0);
            std::hint::black_box(&datagram);
            match outcome {
                Ok(true) => {
                    // The rest of a dump read in part stays unread.
                    if !peers {
                        self.reset()?;
                    }
                    return dump.finish(peers);
                }
                Ok(false) => {}
                Err(e) => {
                    self.reset()?;
                    return Err(e);
                }
            }
        }
    }

    fn send(&self, request: &[u8]) -> Result<(), ReadError> {
        self.socket
            .socket_ref()
            .send(request, 0)
            .map(|_| ())
            .map_err(|e| ReadError::Io(e.to_string()))
    }

    async fn recv(&mut self) -> Result<Vec<u8>, ReadError> {
        self.socket
            .recv_from_full()
            .await
            .map(|(d, _)| d)
            .map_err(|e| ReadError::Io(e.to_string()))
    }
}

/// A netlink message: header, generic netlink header, attributes.
fn message(kind: u16, flags: u16, seq: u32, cmd: u8, version: u8, attrs: &[u8]) -> Vec<u8> {
    let len = NLMSG_HEADER + GENL_HEADER + attrs.len();
    let mut m = Vec::with_capacity(len);
    m.extend_from_slice(&(len as u32).to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&[cmd, version, 0, 0]);
    m.extend_from_slice(attrs);
    m
}

/// Appends an attribute, padded to four bytes.
fn attribute(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

/// One datagram of a dump of request `seq`: whether the dump is read
/// (completely, or its first part when `peers` is false).
fn read_datagram(dump: &mut Dump, datagram: &[u8], seq: u32, family: u16, peers: bool) -> Result<bool, ReadError> {
    for part in parts(datagram)? {
        if part.seq != seq {
            continue;
        }
        if part.flags & NLM_F_DUMP_INTR != 0 {
            return Err(ReadError::Interrupted);
        }
        match part.kind {
            // The dump's terminal status: an error after
            // earlier parts fails the whole read (PK9-R5).
            NLMSG_DONE => {
                return match error_code(part.payload)? {
                    0 => Ok(true),
                    e => Err(ReadError::Kernel(e)),
                };
            }
            NLMSG_ERROR => {
                return Err(match error_code(part.payload)? {
                    // ENODEV: no device of that index;
                    // EOPNOTSUPP: one of another kind.
                    19 | 95 => ReadError::Absent,
                    e => ReadError::Kernel(e),
                });
            }
            NLMSG_OVERRUN => return Err(ReadError::Io("receive buffer overrun".into())),
            k if k == family => {
                let body = part.payload.get(GENL_HEADER..).ok_or(ReadError::Malformed("short"))?;
                dump.part(body)?;
                if !peers {
                    return Ok(true);
                }
            }
            _ => {}
        }
    }
    Ok(false)
}

/// A datagram of a dump through the reader's parsing (`crate::fuzzing`).
pub(crate) fn fuzz_dump(datagram: &[u8]) {
    let mut dump = Dump::default();
    if let Ok(true) = read_datagram(&mut dump, datagram, 1, 0x20, true) {
        let _ = dump.finish(true);
    }
}

/// One message of a datagram.
struct Part<'a> {
    kind: u16,
    flags: u16,
    seq: u32,
    payload: &'a [u8],
}

fn parts(datagram: &[u8]) -> Result<Vec<Part<'_>>, ReadError> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + NLMSG_HEADER <= datagram.len() {
        let word = |at: usize| u32::from_ne_bytes(datagram[off + at..off + at + 4].try_into().expect("four bytes"));
        let len = word(0) as usize;
        if len < NLMSG_HEADER || off + len > datagram.len() {
            return Err(ReadError::Malformed("message length"));
        }
        out.push(Part {
            kind: u16::from_ne_bytes([datagram[off + 4], datagram[off + 5]]),
            flags: u16::from_ne_bytes([datagram[off + 6], datagram[off + 7]]),
            seq: word(8),
            payload: &datagram[off + NLMSG_HEADER..off + len],
        });
        off += (len + 3) & !3;
    }
    Ok(out)
}

/// The (negative) error code of an `NLMSG_ERROR` or of an `NLMSG_DONE`'s
/// status, as a positive errno.
fn error_code(payload: &[u8]) -> Result<i32, ReadError> {
    let code = payload
        .get(..4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(i32::from_ne_bytes)
        .ok_or(ReadError::Malformed("error message"))?;
    Ok(code.wrapping_neg())
}

fn u16_of(v: &[u8]) -> Option<u16> {
    <[u8; 2]>::try_from(v).ok().map(u16::from_ne_bytes)
}

fn u32_of(v: &[u8]) -> Option<u32> {
    <[u8; 4]>::try_from(v).ok().map(u32::from_ne_bytes)
}

fn u64_of(v: &[u8]) -> Option<u64> {
    <[u8; 8]>::try_from(v).ok().map(u64::from_ne_bytes)
}

/// The parts of one dump, merged.
#[derive(Default)]
struct Dump {
    header: Option<Header>,
    peers: Vec<Peer>,
    /// The keys of `peers`, for continuations.
    keys: std::collections::BTreeSet<PeerKey>,
    /// A read of the first part only: its peer entries are not parsed, so
    /// that a malformed one cannot fail a read of the settings.
    skip_peers: bool,
}

impl Dump {
    /// One message's attributes (after the generic netlink header).
    fn part(&mut self, body: &[u8]) -> Result<(), ReadError> {
        // A first part without the device is an error: only the first
        // leaves no header.
        let first = self.header.is_none();
        let (mut fwmark, mut port) = (None, None);
        for a in attributes(body, 0) {
            let (kind, value) = a.map_err(|_| ReadError::Malformed("device attribute"))?;
            match kind {
                // The device attributes of later parts, if any, are not read:
                // the first part's are the device's (PK9-D15).
                WGDEVICE_A_FWMARK if first => fwmark = Some(u32_of(value).ok_or(ReadError::Malformed("fwmark"))?),
                WGDEVICE_A_LISTEN_PORT if first => {
                    port = Some(u16_of(value).ok_or(ReadError::Malformed("listen port"))?)
                }
                WGDEVICE_A_PEERS if !self.skip_peers => {
                    for p in attributes(value, 0) {
                        let (_, peer) = p.map_err(|_| ReadError::Malformed("peer"))?;
                        self.peer(peer)?;
                    }
                }
                // The private and public keys, the flags, the index and
                // the name: skipped unread.
                _ => {}
            }
        }
        if first {
            self.header = Some(Header {
                fwmark: fwmark.ok_or(ReadError::Malformed("no fwmark in the first part"))?,
                listen_port: port.ok_or(ReadError::Malformed("no listen port in the first part"))?,
            });
        }
        Ok(())
    }

    /// One peer entry; a continuation (the same key as an earlier entry)
    /// carries only allowed addresses and changes nothing.
    fn peer(&mut self, entry: &[u8]) -> Result<(), ReadError> {
        let (mut key, mut endpoint_at, mut last_handshake, mut rx_bytes, mut tx_bytes) = (None, None, None, 0, 0);
        for a in attributes(entry, 0) {
            let (kind, value) = a.map_err(|_| ReadError::Malformed("peer attribute"))?;
            match kind {
                WGPEER_A_PUBLIC_KEY => {
                    key = Some(<[u8; 32]>::try_from(value).map_err(|_| ReadError::Malformed("public key"))?)
                }
                WGPEER_A_ENDPOINT => endpoint_at = endpoint(value)?,
                WGPEER_A_LAST_HANDSHAKE_TIME => last_handshake = handshake(value)?,
                WGPEER_A_RX_BYTES => rx_bytes = u64_of(value).ok_or(ReadError::Malformed("rx bytes"))?,
                WGPEER_A_TX_BYTES => tx_bytes = u64_of(value).ok_or(ReadError::Malformed("tx bytes"))?,
                // The preshared key, the flags, the keepalive interval,
                // the allowed addresses and the protocol version: skipped.
                _ => {}
            }
        }
        let key = PeerKey(key.ok_or(ReadError::Malformed("peer without a public key"))?);
        if self.keys.insert(key) {
            self.peers.push(Peer {
                key,
                endpoint: endpoint_at,
                last_handshake,
                rx_bytes,
                tx_bytes,
            });
        }
        Ok(())
    }

    fn finish(self, peers: bool) -> Result<Device, ReadError> {
        Ok(Device {
            header: self.header.ok_or(ReadError::Malformed("no device in the answer"))?,
            peers: peers.then_some(self.peers),
        })
    }
}

/// `struct sockaddr_in` or `struct sockaddr_in6`; an unspecified family
/// means no endpoint; anything else is malformed, never taken for an
/// absent endpoint (FR-ROUTE-7's wait would move traffic on it).
fn endpoint(v: &[u8]) -> Result<Option<SocketAddr>, ReadError> {
    let malformed = ReadError::Malformed("endpoint");
    let family = u16::from_ne_bytes(v.get(..2).and_then(|b| b.try_into().ok()).ok_or(malformed.clone())?);
    let port = || v.get(2..4).and_then(|b| b.try_into().ok()).map(u16::from_be_bytes);
    match family {
        AF_UNSPEC => Ok(None),
        AF_INET => {
            let a: [u8; 4] = v.get(4..8).and_then(|b| b.try_into().ok()).ok_or(malformed.clone())?;
            Ok(Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(a),
                port().ok_or(malformed)?,
            ))))
        }
        AF_INET6 => {
            let a: [u8; 16] = v.get(8..24).and_then(|b| b.try_into().ok()).ok_or(malformed.clone())?;
            let scope = v
                .get(24..28)
                .and_then(|b| b.try_into().ok())
                .map(u32::from_ne_bytes)
                .ok_or(malformed.clone())?;
            Ok(Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(a),
                port().ok_or(malformed)?,
                0,
                scope,
            ))))
        }
        _ => Err(malformed),
    }
}

/// `struct __kernel_timespec`; zero before the first handshake.
fn handshake(v: &[u8]) -> Result<Option<SystemTime>, ReadError> {
    let bad = ReadError::Malformed("handshake time");
    let (Some(sec), Some(nsec)) = (v.get(..8).and_then(u64_of), v.get(8..16).and_then(u64_of)) else {
        return Err(bad);
    };
    let (sec, nsec) = (sec as i64, nsec as i64);
    if sec == 0 && nsec == 0 {
        return Ok(None);
    }
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(bad);
    }
    Ok(SystemTime::UNIX_EPOCH.checked_add(Duration::new(sec as u64, nsec as u32)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A nested attribute holding `inner`.
    fn nest(kind: u16, inner: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        attribute(&mut out, kind | 0x8000, inner);
        out
    }

    fn peer_entry(index: u16, key: u8, endpoint: Option<&[u8]>, handshake_s: u64, rx: u64) -> Vec<u8> {
        let mut p = Vec::new();
        attribute(&mut p, WGPEER_A_PUBLIC_KEY, &[key; 32]);
        // A preshared key the parser must skip.
        attribute(&mut p, 2, &[0xee; 32]);
        if let Some(e) = endpoint {
            attribute(&mut p, WGPEER_A_ENDPOINT, e);
        }
        let mut ts = handshake_s.to_ne_bytes().to_vec();
        ts.extend_from_slice(&0u64.to_ne_bytes());
        attribute(&mut p, WGPEER_A_LAST_HANDSHAKE_TIME, &ts);
        attribute(&mut p, WGPEER_A_RX_BYTES, &rx.to_ne_bytes());
        attribute(&mut p, WGPEER_A_TX_BYTES, &(rx * 2).to_ne_bytes());
        attribute(&mut p, 9 | 0x8000, &[1, 2, 3, 4]);
        nest(index, &p)
    }

    /// A continuation entry: the key and allowed addresses only.
    fn continuation(index: u16, key: u8) -> Vec<u8> {
        let mut p = Vec::new();
        attribute(&mut p, WGPEER_A_PUBLIC_KEY, &[key; 32]);
        attribute(&mut p, 9 | 0x8000, &[5, 6, 7, 8]);
        nest(index, &p)
    }

    fn sockaddr4(a: [u8; 4], port: u16) -> Vec<u8> {
        let mut v = AF_INET.to_ne_bytes().to_vec();
        v.extend_from_slice(&port.to_be_bytes());
        v.extend_from_slice(&a);
        v.extend_from_slice(&[0; 8]);
        v
    }

    fn first_part(fwmark: u32, peers: &[Vec<u8>]) -> Vec<u8> {
        let mut b = Vec::new();
        attribute(&mut b, WGDEVICE_A_LISTEN_PORT, &51820u16.to_ne_bytes());
        attribute(&mut b, WGDEVICE_A_FWMARK, &fwmark.to_ne_bytes());
        attribute(&mut b, WGDEVICE_A_IFINDEX, &7u32.to_ne_bytes());
        attribute(&mut b, 2, b"wg0\0");
        // The private key, which must never be read.
        attribute(&mut b, 3, &[0xaa; 32]);
        attribute(&mut b, 4, &[0xbb; 32]);
        b.extend(nest(WGDEVICE_A_PEERS, &peers.concat()));
        b
    }

    #[test]
    #[ignore = "rewrites the fuzz seeds: cargo test -p polywan --lib fuzz_seeds -- --ignored"]
    fn fuzz_seeds() {
        // A dump in two parts, then its end (the family the fuzz target
        // reads, 0x20).
        let endpoint = sockaddr4([192, 0, 2, 9], 51820);
        let first = first_part(0xca6c, &[peer_entry(0, 1, Some(&endpoint), 1_700_000_000, 10)]);
        let second = nest(
            WGDEVICE_A_PEERS,
            &[continuation(0, 1), peer_entry(1, 2, None, 0, 0)].concat(),
        );
        let mut d = message(
            0x20,
            netlink_packet_core::NLM_F_MULTIPART,
            1,
            WG_CMD_GET_DEVICE,
            WG_GENL_VERSION,
            &first,
        );
        d.extend(message(
            0x20,
            netlink_packet_core::NLM_F_MULTIPART,
            1,
            WG_CMD_GET_DEVICE,
            WG_GENL_VERSION,
            &second,
        ));
        d.extend(crate::fuzzing::nlmsg(
            NLMSG_DONE,
            netlink_packet_core::NLM_F_MULTIPART,
            1,
            0,
            &0i32.to_ne_bytes(),
        ));
        crate::fuzzing::seed("netlink", "wireguard-dump", Some(1), &d);
    }

    #[test]
    fn a_dump_in_parts_gives_the_header_and_merged_peers() {
        let mut d = Dump::default();
        let endpoint = sockaddr4([192, 0, 2, 9], 51820);
        d.part(&first_part(
            0xca6c,
            &[peer_entry(0, 1, Some(&endpoint), 1_700_000_000, 10)],
        ))
        .unwrap();
        // The next part: no device attributes, peer 1 continued, peer 2
        // without an endpoint and without a handshake.
        let mut second = Vec::new();
        second.extend(nest(
            WGDEVICE_A_PEERS,
            &[continuation(0, 1), peer_entry(1, 2, None, 0, 0)].concat(),
        ));
        d.part(&second).unwrap();
        let dev = d.finish(true).unwrap();
        assert_eq!(
            dev.header,
            Header {
                fwmark: 0xca6c,
                listen_port: 51820
            }
        );
        let peers = dev.peers.unwrap();
        assert_eq!(peers.len(), 2, "the continuation merged into its peer");
        assert_eq!(peers[0].endpoint, Some("192.0.2.9:51820".parse().unwrap()));
        assert_eq!(peers[0].rx_bytes, 10, "the continuation does not reset the counters");
        assert_eq!(
            peers[0].last_handshake,
            Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        );
        assert_eq!((peers[1].endpoint, peers[1].last_handshake), (None, None));
        assert_eq!(format!("{:?}", peers[0].key), "PeerKey(..)", "a key is never rendered");
    }

    #[test]
    fn the_first_part_must_carry_the_device() {
        let mut d = Dump::default();
        let mut b = Vec::new();
        b.extend(nest(WGDEVICE_A_PEERS, &peer_entry(0, 1, None, 0, 0)));
        assert_eq!(d.part(&b), Err(ReadError::Malformed("no fwmark in the first part")));
        // A later part without device attributes does not read as a zero
        // mark.
        let mut d = Dump::default();
        d.part(&first_part(0x10000, &[])).unwrap();
        d.part(&b).unwrap();
        assert_eq!(d.finish(true).unwrap().header.fwmark, 0x10000);
    }

    #[test]
    fn a_read_without_peers_says_nothing_about_them() {
        let mut d = Dump::default();
        d.part(&first_part(0, &[peer_entry(0, 1, None, 0, 0)])).unwrap();
        let dev = d.finish(false).unwrap();
        assert_eq!(dev.peers, None);
        assert_eq!(dev.header.fwmark, 0);
    }

    #[test]
    fn malformed_peers_and_times_are_refused() {
        let mut d = Dump::default();
        let mut p = Vec::new();
        attribute(&mut p, WGPEER_A_PUBLIC_KEY, &[1; 31]);
        assert!(d.part(&first_part(1, &[nest(0, &p)])).is_err());
        let mut ts = (-1i64).to_ne_bytes().to_vec();
        ts.extend_from_slice(&0u64.to_ne_bytes());
        assert!(handshake(&ts).is_err());
        assert!(handshake(&[0; 15]).is_err());
    }

    #[test]
    fn endpoints_of_both_families_and_none() {
        assert_eq!(
            endpoint(&sockaddr4([198, 51, 100, 1], 443)),
            Ok(Some("198.51.100.1:443".parse().unwrap()))
        );
        let mut v6 = AF_INET6.to_ne_bytes().to_vec();
        v6.extend_from_slice(&51820u16.to_be_bytes());
        v6.extend_from_slice(&[0; 4]);
        v6.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        v6.extend_from_slice(&0u32.to_ne_bytes());
        assert_eq!(endpoint(&v6), Ok(Some("[2001:db8::1]:51820".parse().unwrap())));
        assert_eq!(endpoint(&[0; 16]), Ok(None), "AF_UNSPEC: no endpoint");
        // Malformed, never taken for an absent endpoint (Codex NM-I3).
        assert!(endpoint(&sockaddr4([198, 51, 100, 1], 443)[..6]).is_err(), "truncated");
        assert!(endpoint(&v6[..20]).is_err(), "truncated IPv6");
        let mut other = 99u16.to_ne_bytes().to_vec();
        other.extend_from_slice(&[0; 14]);
        assert!(endpoint(&other).is_err(), "an unknown family");
        assert!(endpoint(&[2]).is_err(), "no family");
    }

    #[test]
    fn a_dump_ending_with_an_error_is_refused() {
        // NLMSG_DONE carries the dump's status: 0, or the negative errno.
        let done = |status: i32| {
            let mut m = Vec::new();
            m.extend_from_slice(&20u32.to_ne_bytes());
            m.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
            m.extend_from_slice(&0u16.to_ne_bytes());
            m.extend_from_slice(&3u32.to_ne_bytes());
            m.extend_from_slice(&0u32.to_ne_bytes());
            m.extend_from_slice(&status.to_ne_bytes());
            m
        };
        let ok = done(0);
        let p = parts(&ok).unwrap();
        assert_eq!(error_code(p[0].payload), Ok(0));
        let failed = done(-90);
        let p = parts(&failed).unwrap();
        assert_eq!(error_code(p[0].payload), Ok(90), "EMSGSIZE after earlier parts");
        assert!(error_code(&[]).is_err(), "a status that is missing is malformed");
    }

    #[test]
    fn requests_are_well_formed() {
        let mut attrs = Vec::new();
        attribute(&mut attrs, WGDEVICE_A_IFINDEX, &7u32.to_ne_bytes());
        let m = message(0x1b, NLM_F_REQUEST | NLM_F_DUMP, 9, WG_CMD_GET_DEVICE, 1, &attrs);
        assert_eq!(m.len(), 28);
        let p = parts(&m).unwrap();
        assert_eq!((p[0].kind, p[0].flags, p[0].seq), (0x1b, 0x301, 9));
        let mut name = Vec::new();
        attribute(&mut name, CTRL_ATTR_FAMILY_NAME, WG_GENL_NAME);
        assert_eq!(name.len(), 16, "padded to four bytes");
    }
}
