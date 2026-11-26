//! FR-OFL-3's identification of PPP devices (owner O6, design note 11
//! PK11-D12..D15): whether a PPP device is a kernel-mode PPPoE line, and
//! over which device. The kernel does not tie a PPPoE session to its PPP
//! device, so the answer comes from the program that started the line, in
//! this order: NetworkManager (an activated PPPoE connection with the
//! device as its current interface, `managers`), then the live pppd of the
//! device (its kernel-mode PPPoE plugin on a device `/proc/net/pppoe`
//! lists, [`super::pppd`]); otherwise the device is unidentified and not
//! eligible. This module holds the decision and the `/proc/net/pppoe`
//! reader.

use std::collections::BTreeSet;

/// Where `/proc/net/pppoe` lists the namespace's PPPoE sessions.
pub const PPPOE_SESSIONS: &str = "/proc/net/pppoe";

/// What PolyWAN concluded about a PPP device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PppIdentity {
    /// A kernel-mode PPPoE line over `parent`, its Ethernet device or VLAN,
    /// as `source` told.
    Pppoe { parent: String, source: Source },
    /// Another PPP link: a serial line, L2TP, PPTP, or PPPoE run by a
    /// user-mode client.
    NotPppoe,
    /// No source could tell.
    Unidentified,
}

/// The source that identified a PPPoE line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    NetworkManager,
    Pppd,
}

impl std::fmt::Display for PppIdentity {
    /// How the daemon's log names the identification of a PPP device.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PppIdentity::Pppoe {
                parent,
                source: Source::NetworkManager,
            } => write!(f, "a PPPoE line over {parent}, as NetworkManager's connection says"),
            PppIdentity::Pppoe {
                parent,
                source: Source::Pppd,
            } => write!(f, "a PPPoE line over {parent}, as its pppd's options say"),
            PppIdentity::NotPppoe => f.write_str("a PPP link other than kernel-mode PPPoE"),
            PppIdentity::Unidentified => f.write_str("a PPP link neither NetworkManager nor a pppd process identifies"),
        }
    }
}

/// What one source says about a PPP device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    /// A kernel-mode PPPoE line over `device`, its Ethernet device or VLAN
    /// (NetworkManager's parent as applied, pppd's plugin operand).
    Pppoe { device: String },
    /// Another kind of PPP link.
    NotPppoe,
    /// The source does not know the device, or cannot be read or trusted.
    Unknown,
}

/// The identification of a PPP device from NetworkManager's finding, then
/// pppd's (FR-OFL-3): the first source that knows the device decides; pppd's
/// PPPoE plugin counts only on a device `/proc/net/pppoe` lists.
pub fn identify(network_manager: &Finding, pppd: &Finding, listed: &BTreeSet<String>) -> PppIdentity {
    match network_manager {
        Finding::Pppoe { device } => {
            return PppIdentity::Pppoe {
                parent: device.clone(),
                source: Source::NetworkManager,
            };
        }
        Finding::NotPppoe => return PppIdentity::NotPppoe,
        Finding::Unknown => {}
    }
    match pppd {
        Finding::Pppoe { device } if listed.contains(device) => PppIdentity::Pppoe {
            parent: device.clone(),
            source: Source::Pppd,
        },
        Finding::Pppoe { .. } | Finding::Unknown => PppIdentity::Unidentified,
        Finding::NotPppoe => PppIdentity::NotPppoe,
    }
}

/// The devices of `/proc/net/pppoe`'s sessions (`Id Address Device`, one
/// session per line after the header). `None` when the text is not that
/// table: then no PPP device's stack can be listed.
pub fn session_devices(text: &str) -> Option<BTreeSet<String>> {
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next()?.split_whitespace().collect();
    if header != ["Id", "Address", "Device"] {
        return None;
    }
    let mut devices = BTreeSet::new();
    for line in lines.filter(|l| !l.trim().is_empty()) {
        let [id, address, device] = line.split_whitespace().collect::<Vec<_>>()[..] else {
            return None;
        };
        let valid = u32::from_str_radix(id, 16).is_ok()
            && address.len() == 17
            && address
                .split(':')
                .all(|b| b.len() == 2 && u8::from_str_radix(b, 16).is_ok());
        if !valid {
            return None;
        }
        devices.insert(device.to_owned());
    }
    Some(devices)
}

/// The most bytes of `/proc/net/pppoe` read: about 1 500 sessions. Any
/// local user can add sessions (no capability is needed to connect a
/// PPPoE socket), so the read is bounded; beyond it, the sessions last
/// read are kept (Mythos L11).
const SESSIONS_MAX_BYTES: u64 = 64 * 1024;

/// [`session_devices`] of the running namespace: empty when the file is
/// missing (no `pppoe` module, no session), `None` when it cannot be read
/// or parsed, or is larger than [`SESSIONS_MAX_BYTES`].
pub fn read_session_devices() -> Option<BTreeSet<String>> {
    use std::io::Read as _;
    let file = match std::fs::File::open(PPPOE_SESSIONS) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(BTreeSet::new()),
        Err(_) => return None,
    };
    let mut text = String::new();
    file.take(SESSIONS_MAX_BYTES + 1).read_to_string(&mut text).ok()?;
    if text.len() as u64 > SESSIONS_MAX_BYTES {
        return None;
    }
    session_devices(&text)
}
