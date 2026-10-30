//! FR-OFL-3's identification of PPP devices (owner O6, design note 11
//! PK11-D12..D15): whether a PPP device is a kernel-mode PPPoE line. The
//! kernel does not tie a PPPoE session to its PPP device, so the answer
//! comes from the program that started the line, in this order:
//! NetworkManager (an activated PPPoE connection with the device as its
//! current interface), then the live pppd of the device (its kernel-mode
//! PPPoE plugin on a device `/proc/net/pppoe` lists); otherwise the device
//! is unidentified and not eligible. This module holds the decision and
//! the `/proc/net/pppoe` reader; the NetworkManager and pppd readers
//! supply [`Finding`]s.

use std::collections::BTreeSet;

/// Where `/proc/net/pppoe` lists the namespace's PPPoE sessions.
pub const PPPOE_SESSIONS: &str = "/proc/net/pppoe";

/// What PolyWAN concluded about a PPP device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PppIdentity {
    /// A kernel-mode PPPoE line.
    Pppoe,
    /// Another PPP link: a serial line, L2TP, PPTP, or PPPoE run by a
    /// user-mode client.
    NotPppoe,
    /// No source could tell.
    Unidentified,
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
        Finding::Pppoe { .. } => return PppIdentity::Pppoe,
        Finding::NotPppoe => return PppIdentity::NotPppoe,
        Finding::Unknown => {}
    }
    match pppd {
        Finding::Pppoe { device } if listed.contains(device) => PppIdentity::Pppoe,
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

/// [`session_devices`] of the running namespace: empty when the file is
/// missing (no `pppoe` module, no session), `None` when it cannot be read
/// or parsed.
pub fn read_session_devices() -> Option<BTreeSet<String>> {
    match std::fs::read_to_string(PPPOE_SESSIONS) {
        Ok(text) => session_devices(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(BTreeSet::new()),
        Err(_) => None,
    }
}
