//! The radio medium of the `vm` level's simulated Wi-Fi ([`super::wifi`]):
//! `polywan-testbed vm fixture medium`, a helper of the fixture that
//! registers with `mac80211_hwsim` over generic netlink (its "wmediumd"
//! mode) and carries every frame between the radios itself.
//!
//! Why: with hwsim's built-in medium a frame's signal is the sender's
//! transmit power minus 50 dB, and mac80211 takes no transmit power below
//! 0 dBm, so an access point turned down still arrives at -50 dBm or more.
//! wpa_supplicant (2.11, 2.12) does not roam away from a network that
//! strong ("current BSS has good SNR", above 25 dB over its -89 dBm noise
//! floor), and no `clean` target can lower hwsim's base level instead (its
//! debugfs file is closed by the kernel lockdown of Secure Boot). Here the
//! signal of a frame is the sender's transmit power minus [`PATH_LOSS_DB`]:
//! an access point at 20 dBm arrives at -57 dBm, turned down to 0 dBm at
//! -77 dBm, where the station's own supplicant decides to roam, as a
//! laptop walking away from an access point does.
//!
//! The control file ([`CONTROL`], written by the fixture's operations)
//! holds each radio's transmit power and the radios silenced until a time:
//! a silenced radio's frames reach nobody and nothing reaches it (the
//! injected carrier loss, [`super::wifi::carrier_loss`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, bind, recv, sendto, setsockopt, socket,
    sockopt,
};
use nix::sys::time::TimeVal;
use serde::{Deserialize, Serialize};

/// The medium's control file.
pub const CONTROL: &str = "/run/polywan-testbed/wifi-medium.json";
/// What the medium writes to its log once registered.
pub const READY: &str = "medium: registered";
/// A frame's loss between any two radios.
pub const PATH_LOSS_DB: i32 = 77;
/// A radio's transmit power until the control file says otherwise.
pub const DEFAULT_TX_POWER_DBM: i32 = 20;

/// What the fixture's operations tell the medium.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Control {
    /// Transmit power (dBm) by radio index.
    pub tx_power_dbm: BTreeMap<u8, i32>,
    /// Radios silenced until a time (milliseconds since the epoch).
    pub silenced_until_ms: BTreeMap<u8, u64>,
    /// Radios to silence for a time (milliseconds) from the moment a
    /// disassociation or deauthentication frame goes out, so that the
    /// frame itself still reaches them.
    #[serde(default)]
    pub silence_after_disassociation_ms: BTreeMap<u8, u64>,
}

impl Control {
    pub fn read() -> Control {
        fs::read_to_string(CONTROL)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    /// Replaces the control file at once.
    pub fn write(&self) -> Result<()> {
        let path = Path::new(CONTROL);
        let dir = path.parent().context("control path")?;
        fs::create_dir_all(dir)?;
        let tmp = dir.join(format!(".wifi-medium.{}", std::process::id()));
        fs::write(&tmp, serde_json::to_vec(self)?)?;
        fs::rename(&tmp, path).with_context(|| format!("writing {CONTROL}"))
    }

    fn tx_power(&self, radio: u8) -> i32 {
        self.tx_power_dbm.get(&radio).copied().unwrap_or(DEFAULT_TX_POWER_DBM)
    }

    fn silenced(&self, radio: u8, now_ms: u64) -> bool {
        self.silenced_until_ms.get(&radio).is_some_and(|&t| now_ms < t)
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// The address hwsim knows radio `idx` by on its netlink interface (its
/// second address: the first with the locally administered bit 0x40).
pub fn medium_addr(idx: u8) -> [u8; 6] {
    [0x42, 0, 0, 0, idx, 0]
}

/// The radio of a medium address, among `radios`.
fn radio_of(addr: &[u8], radios: u8) -> Option<u8> {
    (addr.len() == 6 && addr[0] == 0x42 && addr[1..4] == [0, 0, 0] && addr[5] == 0 && addr[4] < radios).then(|| addr[4])
}

/// The radio whose own (first) address is `mac` (a frame's receiver).
fn radio_of_mac(mac: &[u8], radios: u8) -> Option<u8> {
    (mac.len() == 6 && mac[0] == 0x02 && mac[1..4] == [0, 0, 0] && mac[5] == 0 && mac[4] < radios).then(|| mac[4])
}

// Netlink and generic netlink (linux/netlink.h, linux/genetlink.h).
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
// mac80211_hwsim.h.
const HWSIM_CMD_REGISTER: u8 = 1;
const HWSIM_CMD_FRAME: u8 = 2;
const HWSIM_CMD_TX_INFO_FRAME: u8 = 3;
const HWSIM_ATTR_ADDR_RECEIVER: u16 = 1;
const HWSIM_ATTR_ADDR_TRANSMITTER: u16 = 2;
const HWSIM_ATTR_FRAME: u16 = 3;
const HWSIM_ATTR_FLAGS: u16 = 4;
const HWSIM_ATTR_RX_RATE: u16 = 5;
const HWSIM_ATTR_SIGNAL: u16 = 6;
const HWSIM_ATTR_TX_INFO: u16 = 7;
const HWSIM_ATTR_COOKIE: u16 = 8;
const HWSIM_ATTR_FREQ: u16 = 19;
const HWSIM_TX_CTL_NO_ACK: u32 = 1 << 1;
const HWSIM_TX_STAT_ACK: u32 = 1 << 2;

/// A generic netlink message under construction.
struct Msg {
    buf: Vec<u8>,
}

impl Msg {
    fn new(family: u16, flags: u16, seq: u32, cmd: u8) -> Msg {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&family.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&[cmd, 2, 0, 0]);
        Msg { buf }
    }

    fn attr(mut self, ty: u16, data: &[u8]) -> Msg {
        let len = 4 + data.len();
        self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(data);
        self.buf.resize(self.buf.len().next_multiple_of(4), 0);
        self
    }

    fn u32(self, ty: u16, v: u32) -> Msg {
        self.attr(ty, &v.to_ne_bytes())
    }

    fn done(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

/// One received netlink message: its type, flags and payload (after the
/// 16-byte header).
struct Received<'a> {
    ty: u16,
    payload: &'a [u8],
    /// The whole message, its header included.
    raw: &'a [u8],
}

fn messages(mut buf: &[u8]) -> Vec<Received<'_>> {
    let mut v = Vec::new();
    while buf.len() >= 16 {
        let len = u32::from_ne_bytes(buf[..4].try_into().unwrap_or_default()) as usize;
        if len < 16 || len > buf.len() {
            break;
        }
        v.push(Received {
            ty: u16::from_ne_bytes([buf[4], buf[5]]),
            payload: &buf[16..len],
            raw: &buf[..len],
        });
        buf = &buf[len.next_multiple_of(4).min(buf.len())..];
    }
    v
}

/// The attributes of a generic netlink payload (after its 4-byte header).
fn attrs(payload: &[u8]) -> BTreeMap<u16, &[u8]> {
    let mut m = BTreeMap::new();
    let mut b = payload.get(4..).unwrap_or_default();
    while b.len() >= 4 {
        let len = u16::from_ne_bytes([b[0], b[1]]) as usize;
        let ty = u16::from_ne_bytes([b[2], b[3]]) & 0x3fff;
        if len < 4 || len > b.len() {
            break;
        }
        m.insert(ty, &b[4..len]);
        b = &b[len.next_multiple_of(4).min(b.len())..];
    }
    m
}

fn u32_of(a: Option<&&[u8]>) -> Option<u32> {
    a.and_then(|b| b.get(..4))
        .map(|b| u32::from_ne_bytes(b.try_into().unwrap_or_default()))
}

struct Socket {
    fd: OwnedFd,
    seq: u32,
}

impl Socket {
    fn open() -> Result<Socket> {
        let fd = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC,
            SockProtocol::NetlinkGeneric,
        )
        .context("a generic netlink socket")?;
        bind(fd.as_raw_fd(), &NetlinkAddr::new(0, 0)).context("binding the netlink socket")?;
        // Frames come in bursts (every beacon of every radio): room for them.
        let _ = setsockopt(&fd, sockopt::RcvBufForce, &(8 << 20));
        let _ = setsockopt(&fd, sockopt::SndBufForce, &(8 << 20));
        setsockopt(&fd, sockopt::ReceiveTimeout, &TimeVal::new(0, 10_000))?;
        Ok(Socket { fd, seq: 1 })
    }

    fn send(&self, msg: &[u8]) -> Result<()> {
        sendto(self.fd.as_raw_fd(), msg, &NetlinkAddr::new(0, 0), MsgFlags::empty())?;
        Ok(())
    }

    /// The radios whose delivery (`wanted`: sequence number to radio, sent
    /// with an acknowledgement asked) the kernel accepted. The kernel
    /// answers within the send; other messages read meanwhile go to
    /// `pending`, in order. An answer lost (a receive buffer overrun) or
    /// late counts as a refusal.
    fn delivered(&self, wanted: &BTreeMap<u32, u8>, pending: &mut VecDeque<Vec<u8>>) -> BTreeSet<u8> {
        let mut left: BTreeSet<u32> = wanted.keys().copied().collect();
        let mut accepted = BTreeSet::new();
        let deadline = std::time::Instant::now() + Duration::from_millis(200);
        let mut buf = vec![0u8; 1 << 17];
        while !left.is_empty() && std::time::Instant::now() < deadline {
            let n = match recv(self.fd.as_raw_fd(), &mut buf, MsgFlags::empty()) {
                Ok(n) => n,
                Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR | nix::errno::Errno::ENOBUFS) => continue,
                Err(_) => break,
            };
            let mut other = Vec::new();
            for r in messages(&buf[..n]) {
                // An answer: the error, then the request's header (its
                // sequence number at byte 8).
                let answer = (r.ty == NLMSG_ERROR)
                    .then(|| r.payload.get(..4).zip(r.payload.get(12..16)))
                    .flatten()
                    .map(|(e, q)| {
                        (
                            i32::from_ne_bytes(e.try_into().unwrap_or_default()),
                            u32::from_ne_bytes(q.try_into().unwrap_or_default()),
                        )
                    });
                match answer {
                    Some((err, seq)) if left.remove(&seq) => {
                        if err == 0
                            && let Some(radio) = wanted.get(&seq)
                        {
                            accepted.insert(*radio);
                        }
                    }
                    _ => {
                        other.extend_from_slice(r.raw);
                        other.resize(other.len().next_multiple_of(4), 0);
                    }
                }
            }
            if !other.is_empty() {
                pending.push_back(other);
            }
        }
        accepted
    }

    /// Sends a request with an acknowledgement asked, and returns the
    /// replies up to it (an error if the kernel refused).
    fn request(&mut self, family: u16, cmd: u8, attrs: &[(u16, &[u8])]) -> Result<Vec<Vec<u8>>> {
        self.seq += 1;
        let mut m = Msg::new(family, NLM_F_REQUEST | NLM_F_ACK, self.seq, cmd);
        for (t, d) in attrs {
            m = m.attr(*t, d);
        }
        self.send(&m.done())?;
        let mut replies = Vec::new();
        let mut buf = vec![0u8; 65536];
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            ensure!(
                std::time::Instant::now() < deadline,
                "no netlink acknowledgement in 5 s"
            );
            let n = match recv(self.fd.as_raw_fd(), &mut buf, MsgFlags::empty()) {
                Ok(n) => n,
                Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => continue,
                Err(e) => return Err(e.into()),
            };
            for r in messages(&buf[..n]) {
                if r.ty == NLMSG_ERROR {
                    let err = r
                        .payload
                        .get(..4)
                        .map_or(0, |b| i32::from_ne_bytes(b.try_into().unwrap_or_default()));
                    if err != 0 {
                        bail!("{}", std::io::Error::from_raw_os_error(-err));
                    }
                    return Ok(replies);
                }
                replies.push(r.payload.to_vec());
            }
        }
    }

    fn family(&mut self, name: &str) -> Result<u16> {
        let mut n = name.as_bytes().to_vec();
        n.push(0);
        let replies = self
            .request(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, &[(CTRL_ATTR_FAMILY_NAME, &n)])
            .with_context(|| format!("the generic netlink family {name} (is the module loaded?)"))?;
        replies
            .iter()
            .find_map(|p| {
                attrs(p)
                    .get(&CTRL_ATTR_FAMILY_ID)
                    .and_then(|b| b.get(..2))
                    .map(|b| u16::from_ne_bytes([b[0], b[1]]))
            })
            .with_context(|| format!("no identifier for {name}"))
    }
}

/// `polywan-testbed vm fixture medium RADIOS`: registers as hwsim's medium
/// and carries frames until killed.
pub fn run(radios: u8) -> Result<()> {
    let mut s = Socket::open()?;
    let family = s.family("MAC80211_HWSIM")?;
    s.request(family, HWSIM_CMD_REGISTER, &[])
        .context("registering as mac80211_hwsim's medium")?;
    eprintln!("{READY} for {radios} radios");
    let mut control = Control::read();
    let mut stamp = fs::metadata(CONTROL).and_then(|m| m.modified()).ok();
    let mut checked = std::time::Instant::now();
    let mut buf = vec![0u8; 1 << 17];
    let mut frames: u64 = 0;
    // Silences started by a disassociation (the control's
    // `silence_after_disassociation_ms`), by radio.
    let mut started: BTreeMap<u8, u64> = BTreeMap::new();
    // The addresses each radio's frames came from (a station's may be
    // randomised), for the acknowledgements.
    let mut learned: BTreeMap<[u8; 6], u8> = BTreeMap::new();
    // Messages read while waiting for deliveries' answers, not handled yet.
    let mut pending: VecDeque<Vec<u8>> = VecDeque::new();
    loop {
        if checked.elapsed() >= Duration::from_millis(5) {
            checked = std::time::Instant::now();
            let now = fs::metadata(CONTROL).and_then(|m| m.modified()).ok();
            if now != stamp {
                stamp = now;
                control = Control::read();
                eprintln!("medium: control {control:?}");
                started.retain(|r, _| control.silence_after_disassociation_ms.contains_key(r));
            }
        }
        let batch = match pending.pop_front() {
            Some(b) => b,
            None => match recv(s.fd.as_raw_fd(), &mut buf, MsgFlags::empty()) {
                Ok(n) => buf[..n].to_vec(),
                // The timeout (the control file is read again), a signal,
                // or more frames than the buffer held: hwsim retries
                // nothing, the senders' upper layers do.
                Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR | nix::errno::Errno::ENOBUFS) => continue,
                Err(e) => return Err(e).context("receiving from mac80211_hwsim"),
            },
        };
        for r in messages(&batch) {
            if r.ty != family || r.payload.first() != Some(&HWSIM_CMD_FRAME) {
                // Answers to nothing waited for (a status's refusal).
                continue;
            }
            frames += 1;
            if frames.is_multiple_of(100_000) {
                eprintln!("medium: {frames} frames");
            }
            let mut effective = control.clone();
            for (r, until) in &started {
                let u = effective.silenced_until_ms.entry(*r).or_default();
                *u = (*u).max(*until);
            }
            let a = attrs(r.payload);
            if let (Some(t), Some(f)) = (a.get(&HWSIM_ATTR_ADDR_TRANSMITTER), a.get(&HWSIM_ATTR_FRAME))
                && let (Some(radio), Some(addr2)) = (radio_of(t, radios), f.get(10..16))
                && let Ok(addr2) = <[u8; 6]>::try_from(addr2)
            {
                learned.insert(addr2, radio);
            }
            if let Err(e) = carry(&mut s, family, &a, radios, &effective, &learned, &mut pending) {
                eprintln!("medium: a frame not carried: {e:#}");
            }
            if a.get(&HWSIM_ATTR_FRAME).is_some_and(|f| disassociation(f)) {
                for (r, ms) in &control.silence_after_disassociation_ms {
                    if !started.contains_key(r) {
                        eprintln!("medium: radio {r} silenced for {ms} ms from a disassociation");
                        started.insert(*r, now_ms() + ms);
                    }
                }
            }
        }
    }
}

/// Whether `frame` is a disassociation or a deauthentication (management
/// frame, subtype 10 or 12).
fn disassociation(frame: &[u8]) -> bool {
    frame
        .first()
        .is_some_and(|&fc| (fc >> 2) & 3 == 0 && matches!(fc >> 4, 10 | 12))
}

/// Delivers one transmitted frame to every other radio in reach, and tells
/// the sender whether its unicast frame was acknowledged.
fn carry(
    s: &mut Socket,
    family: u16,
    a: &BTreeMap<u16, &[u8]>,
    radios: u8,
    control: &Control,
    learned: &BTreeMap<[u8; 6], u8>,
    pending: &mut VecDeque<Vec<u8>>,
) -> Result<()> {
    let transmitter = *a.get(&HWSIM_ATTR_ADDR_TRANSMITTER).context("no transmitter")?;
    let frame = *a.get(&HWSIM_ATTR_FRAME).context("no frame")?;
    let flags = u32_of(a.get(&HWSIM_ATTR_FLAGS)).unwrap_or(0);
    let freq = u32_of(a.get(&HWSIM_ATTR_FREQ));
    let tx_info = *a.get(&HWSIM_ATTR_TX_INFO).context("no transmission information")?;
    let cookie = *a.get(&HWSIM_ATTR_COOKIE).context("no cookie")?;
    let from = radio_of(transmitter, radios).context("a transmitter outside the radios")?;
    let now = now_ms();
    let signal = control.tx_power(from) - PATH_LOSS_DB;
    let from_silenced = control.silenced(from, now);
    // The first rate tried (struct hwsim_tx_rate: s8 index, u8 count).
    let rate = tx_info.first().map_or(0, |&i| (i as i8).max(0) as u32);
    // Each delivery asks for the kernel's answer: hwsim refuses a frame
    // for a radio that is stopped, idle or on another channel.
    let mut deliveries = BTreeMap::new();
    if !from_silenced {
        for to in (0..radios).filter(|&r| r != from && !control.silenced(r, now)) {
            s.seq = s.seq.wrapping_add(1);
            let mut m = Msg::new(family, NLM_F_REQUEST | NLM_F_ACK, s.seq, HWSIM_CMD_FRAME)
                .attr(HWSIM_ATTR_ADDR_RECEIVER, &medium_addr(to))
                .attr(HWSIM_ATTR_FRAME, frame)
                .u32(HWSIM_ATTR_RX_RATE, rate)
                .u32(HWSIM_ATTR_SIGNAL, signal as u32);
            if let Some(f) = freq {
                m = m.u32(HWSIM_ATTR_FREQ, f);
            }
            s.send(&m.done())?;
            deliveries.insert(s.seq, to);
        }
    }
    let delivered = s.delivered(&deliveries, pending);
    // A unicast frame is acknowledged when its receiver got it: the radio
    // of its address (its own, or one its frames came from) accepted the
    // delivery. An address no radio has is acknowledged by nobody.
    let receiver = frame.get(4..10).unwrap_or_default();
    let unicast = receiver.first().is_some_and(|b| b & 1 == 0);
    let known = radio_of_mac(receiver, radios).or_else(|| {
        <[u8; 6]>::try_from(receiver)
            .ok()
            .and_then(|r| learned.get(&r).copied())
    });
    let acked = flags & HWSIM_TX_CTL_NO_ACK == 0 && unicast && known.is_some_and(|r| delivered.contains(&r));
    let status = Msg::new(family, NLM_F_REQUEST, 0, HWSIM_CMD_TX_INFO_FRAME)
        .attr(HWSIM_ATTR_ADDR_TRANSMITTER, transmitter)
        .u32(HWSIM_ATTR_FLAGS, if acked { flags | HWSIM_TX_STAT_ACK } else { flags })
        .attr(HWSIM_ATTR_COOKIE, cookie)
        .u32(HWSIM_ATTR_SIGNAL, signal as u32)
        .attr(HWSIM_ATTR_TX_INFO, tx_info);
    s.send(&status.done())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_and_attributes_round_trip() {
        let m = Msg::new(0x1d, NLM_F_REQUEST, 7, HWSIM_CMD_FRAME)
            .attr(HWSIM_ATTR_ADDR_TRANSMITTER, &medium_addr(2))
            .u32(HWSIM_ATTR_FLAGS, 5)
            .attr(HWSIM_ATTR_FRAME, &[1, 2, 3])
            .done();
        assert_eq!(m.len() % 4, 0);
        let r = messages(&m);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].ty, 0x1d);
        assert_eq!(r[0].payload[0], HWSIM_CMD_FRAME);
        let a = attrs(r[0].payload);
        assert_eq!(a[&HWSIM_ATTR_ADDR_TRANSMITTER], &medium_addr(2));
        assert_eq!(u32_of(a.get(&HWSIM_ATTR_FLAGS)), Some(5));
        assert_eq!(a[&HWSIM_ATTR_FRAME], &[1, 2, 3]);
    }

    #[test]
    fn radios_are_known_by_both_addresses() {
        assert_eq!(radio_of(&medium_addr(3), 4), Some(3));
        assert_eq!(radio_of(&medium_addr(4), 4), None);
        assert_eq!(radio_of_mac(&[2, 0, 0, 0, 1, 0], 4), Some(1));
        assert_eq!(radio_of_mac(&[0x42, 0, 0, 0, 1, 0], 4), None);
    }

    #[test]
    fn the_control_decides_power_and_silence() {
        let mut c = Control::default();
        assert_eq!(c.tx_power(0) - PATH_LOSS_DB, -57);
        c.tx_power_dbm.insert(0, 0);
        assert_eq!(c.tx_power(0) - PATH_LOSS_DB, -77);
        c.silenced_until_ms.insert(2, 1_000);
        assert!(c.silenced(2, 999) && !c.silenced(2, 1_000) && !c.silenced(1, 0));
    }

    #[test]
    fn disassociations_and_deauthentications_are_recognised() {
        // Frame control's first byte: protocol version, type, subtype.
        assert!(disassociation(&[0xa0, 0]) && disassociation(&[0xc0, 0]));
        // A beacon, an authentication, a data frame.
        assert!(!disassociation(&[0x80, 0]) && !disassociation(&[0xb0, 0]) && !disassociation(&[0x08, 1]));
    }
}
