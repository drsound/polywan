//! Identification (FR-DISC-1, FR-CFG-12): which device each uplink and
//! downlink matches in the observed links, the conflicts that only the
//! running system shows, and the hints offered for a configuration to be
//! edited. A pure function of the configured identities and the links, run
//! again whenever a link changes; the configured identity, the matched
//! device and the installed assignment are three different things (design
//! note 12, PK12-D1): only this one says which device a block has now.

use std::collections::{BTreeMap, BTreeSet};

use crate::config::{Identity, MacAddr, Resolved};
use crate::model::UplinkId;
use crate::netlink::msg::{ObservedAddress, ObservedLink};

/// A block that names a device: an uplink, or a downlink by its index in
/// the configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Block {
    Uplink(UplinkId),
    Downlink(usize),
}

/// A device, by its index, with its current name and its permanent
/// address.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Device {
    pub index: u32,
    pub name: String,
    pub permanent_address: Option<Vec<u8>>,
}

impl Device {
    fn of(l: &ObservedLink) -> Device {
        Device {
            index: l.index,
            name: l.name.clone(),
            permanent_address: l.permanent_address.clone(),
        }
    }

    /// Its permanent address as text (colon-separated pairs).
    pub fn permanent_text(&self) -> Option<String> {
        self.permanent_address.as_deref().map(address_text)
    }
}

/// A link-layer address as colon-separated pairs of lower-case hexadecimal
/// digits.
pub fn address_text(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// What a block matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Match {
    Device(Device),
    /// No device has the block's name or permanent address.
    Absent,
    /// The block is part of an identity conflict and matches no device.
    Conflict,
}

/// A conflict only the running system shows (FR-DISC-1): the blocks
/// concerned match no device until it ends.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Conflict {
    /// Several devices have the permanent address one block configures.
    SharedAddress {
        block: Block,
        address: MacAddr,
        devices: Vec<Device>,
    },
    /// One device is named by several blocks (one by `interface`, another
    /// by its permanent address, which FR-CFG-12's refusal cannot see).
    SharedDevice { device: Device, blocks: Vec<Block> },
}

/// A hint, never used for matching (FR-DISC-1).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hint {
    /// A device whose current address is the block's configured permanent
    /// address while its own permanent address is zero or different (a
    /// bond, bridge or VLAN that inherits an adapter's address, or an
    /// address the administrator set): identify it with `interface`. Only
    /// while the block has no device: a matched device that is a port is
    /// reported as a [`Port`] (FR-CFG-12).
    InheritedAddress { block: Block, device: Device },
    /// The block has no device while a device has the name its device
    /// last had, with another permanent address (a replaced adapter).
    Replaced { block: Block, device: Device },
}

/// A port (§9 `interfaces`, FR-CFG-12): a device whose master is not a
/// VRF (a bridge, a bond, a team, Open vSwitch's datapath, a virtual
/// function's paired device), whose traffic goes through the device it
/// belongs to; with the device to name instead.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Port {
    /// The immediate master's name (`port_of`).
    pub master: String,
    pub instead: Instead,
}

/// The device to name instead of a port.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Instead {
    /// The first device up the chain of masters that is not itself a port
    /// (the bridge over a bond, not the bond), and the VLAN devices over
    /// it that have an address of broader scope than link-local (§9), one
    /// of which may carry the line's.
    Device { top: String, vlans: Vec<String> },
    /// A port of Open vSwitch, whose master (the datapath) is not the
    /// bridge: the internal interface of its bridge that carries the line's
    /// addresses, often the bridge's own. The kernel does not say which
    /// bridge a port belongs to (`ovs-vsctl iface-to-br` does), so none is
    /// named.
    OpenVswitch,
}

/// The kernel's kind of Open vSwitch's devices, the datapath and the
/// internal interfaces alike.
const OPENVSWITCH: &str = "openvswitch";

/// The indexes of the devices that have an address of broader scope than
/// link-local (§9 `interfaces`): global or site, not link-local or host,
/// which a device may have without carrying a line.
pub fn addressed<'a>(addresses: impl IntoIterator<Item = &'a ObservedAddress>) -> BTreeSet<u32> {
    addresses
        .into_iter()
        .filter(|a| a.routable())
        .map(|a| a.index)
        .collect()
}

/// Whether an address of `l` can change what a port's block should name
/// instead ([`port_of`]): a VLAN device's.
pub fn may_be_named_instead(l: &ObservedLink) -> bool {
    l.stack.vlan.is_some()
}

/// Whether `l` is a port, and the device to name instead (§9
/// `interfaces`, FR-CFG-12); `addressed` from [`addressed`]. An Open
/// vSwitch internal interface is not a port: it is where the addresses go.
/// A master not in the view leaves the device undescribed (not a port).
pub fn port_of(l: &ObservedLink, links: &BTreeMap<u32, ObservedLink>, addressed: &BTreeSet<u32>) -> Option<Port> {
    let vrf = |m: &ObservedLink| m.kind.as_deref() == Some("vrf");
    let ovs = |m: &ObservedLink| m.kind.as_deref() == Some(OPENVSWITCH);
    if ovs(l) {
        return None;
    }
    let master = links.get(&l.stack.master?).filter(|m| !vrf(m))?;
    // Up the chain while the device is itself a port; bounded, so that a
    // view caught mid-change can never loop.
    let mut top = master;
    for _ in 0..8 {
        match top.stack.master.and_then(|m| links.get(&m)) {
            Some(m) if !vrf(m) && !ovs(top) => top = m,
            _ => break,
        }
    }
    let instead = if ovs(top) {
        Instead::OpenVswitch
    } else {
        let mut vlans: Vec<String> = links
            .values()
            .filter(|d| {
                d.stack.vlan.is_some()
                    && d.stack.link == Some(top.index)
                    && !d.stack.link_elsewhere
                    && addressed.contains(&d.index)
            })
            .map(|d| d.name.clone())
            .collect();
        vlans.sort();
        Instead::Device {
            top: top.name.clone(),
            vlans,
        }
    };
    Some(Port {
        master: master.name.clone(),
        instead,
    })
}

impl Port {
    /// The devices to identify instead, the top of the masters first; none
    /// for Open vSwitch.
    pub fn names(&self) -> Vec<&str> {
        match &self.instead {
            Instead::Device { top, vlans } => std::iter::once(top).chain(vlans).map(String::as_str).collect(),
            Instead::OpenVswitch => Vec::new(),
        }
    }

    /// The one device to identify instead, when there is no choice.
    pub fn target(&self) -> Option<&str> {
        match &self.instead {
            Instead::Device { top, vlans } if vlans.is_empty() => Some(top),
            _ => None,
        }
    }

    /// The remedy in words, for `interfaces` and `interface_is_port`:
    /// "identify … instead". `port` is the port's name.
    pub fn advice(&self, port: &str) -> String {
        match &self.instead {
            Instead::Device { top, vlans } if vlans.is_empty() => format!("identify {top} instead"),
            Instead::Device { top, vlans } => {
                let list = match vlans.as_slice() {
                    [rest @ .., last] if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
                    _ => vlans.join(""),
                };
                format!(
                    "identify {top}, or the VLAN device over it that carries the line's addresses ({list}), instead"
                )
            }
            Instead::OpenVswitch => format!(
                "identify the Open vSwitch internal interface of its bridge that carries the line's addresses instead, often the bridge's own (ovs-vsctl iface-to-br {} names the bridge)",
                shell_word(port)
            ),
        }
    }
}

/// `name` as one shell word: bare when the configuration accepts it as an
/// interface name (no character a shell treats specially), else quoted.
fn shell_word(name: &str) -> String {
    if crate::config::check_interface_name(name).is_ok() {
        name.to_owned()
    } else {
        format!("'{}'", name.replace('\'', "'\\''"))
    }
}

/// Whether a link has exactly the configured permanent address: six bytes,
/// equal (PK12-D3); never its current address.
fn has_permanent(l: &ObservedLink, mac: &MacAddr) -> bool {
    l.permanent_address.as_deref() == Some(&mac.0[..])
}

/// The matcher, shared by [`identify`] and the Observer's scope (Fable
/// PK12-F2): each block's match and the conflicts. A device that several
/// blocks claim, those of a shared permanent address included, is matched
/// by none of them, so that the devices of a shared address stay unused
/// whichever block names them.
pub fn matches<'a>(
    blocks: impl IntoIterator<Item = (Block, &'a Identity)>,
    links: &BTreeMap<u32, ObservedLink>,
) -> (BTreeMap<Block, Match>, Vec<Conflict>) {
    let mut conflicts = Vec::new();
    let mut candidates: BTreeMap<Block, Vec<&ObservedLink>> = BTreeMap::new();
    for (block, identity) in blocks {
        let found: Vec<&ObservedLink> = links
            .values()
            .filter(|l| match identity {
                Identity::Interface(n) => &l.name == n,
                Identity::PermanentMac(m) => has_permanent(l, m),
            })
            .collect();
        if let (Identity::PermanentMac(m), true) = (identity, found.len() > 1) {
            conflicts.push(Conflict::SharedAddress {
                block,
                address: *m,
                devices: found.iter().map(|l| Device::of(l)).collect(),
            });
        }
        candidates.insert(block, found);
    }
    let mut claims: BTreeMap<u32, Vec<Block>> = BTreeMap::new();
    for (block, found) in &candidates {
        for l in found {
            claims.entry(l.index).or_default().push(*block);
        }
    }
    for (index, blocks) in &claims {
        if blocks.len() > 1 {
            conflicts.push(Conflict::SharedDevice {
                device: Device::of(&links[index]),
                blocks: blocks.clone(),
            });
        }
    }
    let matched = candidates
        .into_iter()
        .map(|(block, found)| {
            let m = match found.as_slice() {
                [] => Match::Absent,
                // A name the configuration would refuse is never written
                // into the ruleset (a quote or `*` would change what
                // nftables reads, 19h B L-3): the device is not used
                // until it is renamed. Only `permanent_mac` can match one.
                [l] if crate::config::check_interface_name(&l.name).is_err() => {
                    warn_unusable_name(l);
                    Match::Absent
                }
                [l] if claims[&l.index].len() == 1 => Match::Device(Device::of(l)),
                _ => Match::Conflict,
            };
            (block, m)
        })
        .collect();
    conflicts.sort();
    (matched, conflicts)
}

/// Warns once per device and name that a device matched by its permanent
/// address has a name PolyWAN cannot use.
fn warn_unusable_name(l: &ObservedLink) {
    static WARNED: std::sync::Mutex<BTreeSet<(u32, String)>> = std::sync::Mutex::new(BTreeSet::new());
    let mut warned = WARNED.lock().unwrap_or_else(|e| e.into_inner());
    // Bounded: devices created and renamed without end warn again.
    if warned.len() >= 64 {
        warned.clear();
    }
    if warned.insert((l.index, l.name.clone())) {
        tracing::warn!(
            "Rename network device {:?}: its permanent address matches a configured interface, but PolyWAN uses only names of 1 to 15 characters among A-Z a-z 0-9 _ - . : +, so the device is treated as absent",
            l.name
        );
    }
}

/// The configured identities of the uplinks and downlinks, as blocks.
pub fn blocks(cfg: &Resolved) -> Vec<(Block, Identity)> {
    let uplinks = cfg.uplinks.iter().map(|u| (Block::Uplink(u.id), u.identity.clone()));
    let downlinks = cfg
        .downlinks
        .iter()
        .enumerate()
        .map(|(k, d)| (Block::Downlink(k), d.identity.clone()));
    uplinks.chain(downlinks).collect()
}

/// The identities of a configuration not resolved against bindings
/// (cleanup's): uplinks numbered in declaration order, which only tells
/// the blocks apart.
pub fn blocks_of(config: &crate::config::Config) -> Vec<(Block, Identity)> {
    let uplinks = config.uplinks.iter().enumerate().filter_map(|(i, u)| {
        Some((
            Block::Uplink(UplinkId::new(u8::try_from(i + 1).ok()?)?),
            u.identity.clone(),
        ))
    });
    let downlinks = config
        .downlinks
        .iter()
        .enumerate()
        .map(|(k, d)| (Block::Downlink(k), d.identity.clone()));
    uplinks.chain(downlinks).collect()
}

/// Why a device of a declared uplink's identity conflict is left out of
/// the kill switch's guard (FR-KS-1, the owner's choice of 2026-11-26).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unguarded {
    /// A downlink also claims it: guarding it would cut the router off
    /// that network.
    Downlink,
    /// Its name is one the configuration would refuse, never written into
    /// the ruleset.
    Name,
}

/// One block's identity and match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub identity: Identity,
    pub matched: Match,
}

/// The identification of a configuration in a view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identification {
    pub entries: BTreeMap<Block, Entry>,
    pub conflicts: Vec<Conflict>,
    pub hints: Vec<Hint>,
    /// The blocks whose matched device is a port: filled by [`identify_in`]
    /// for what reports findings (startup, the status, online
    /// `check-config`); empty from [`identify`], whose callers only match.
    pub ports: BTreeMap<Block, Port>,
}

/// Identifies `cfg`'s uplinks and downlinks in `links` (FR-DISC-1).
/// `last_names` is the manifest's last matched name by permanent address,
/// read for the replaced-device hint only.
pub fn identify(
    cfg: &Resolved,
    links: &BTreeMap<u32, ObservedLink>,
    last_names: &BTreeMap<String, String>,
) -> Identification {
    let blocks = blocks(cfg);
    let (mut matched, conflicts) = matches(blocks.iter().map(|(b, i)| (*b, i)), links);
    let mut hints = Vec::new();
    for (block, identity) in &blocks {
        let Identity::PermanentMac(mac) = identity else {
            continue;
        };
        // Only while the block has no device: never for a VLAN on an
        // adapter that works (the owner's choice, 2026-11-05); a matched
        // device that is a port is a [`Port`] (FR-CFG-12).
        let deviceless = !matches!(matched.get(block), Some(Match::Device(_)));
        for l in links.values() {
            if deviceless && l.stack.address.as_slice() == &mac.0[..] && !has_permanent(l, mac) {
                hints.push(Hint::InheritedAddress {
                    block: *block,
                    device: Device::of(l),
                });
            }
        }
        if matched.get(block) == Some(&Match::Absent) {
            let last = last_names.get(&mac.to_string());
            let replaced = last.and_then(|n| links.values().find(|l| &l.name == n));
            if let Some(l) = replaced.filter(|l| l.permanent_address.is_some()) {
                hints.push(Hint::Replaced {
                    block: *block,
                    device: Device::of(l),
                });
            }
        }
    }
    hints.sort();
    let entries = blocks
        .into_iter()
        .map(|(block, identity)| {
            let matched = matched.remove(&block).unwrap_or(Match::Absent);
            (block, Entry { identity, matched })
        })
        .collect();
    Identification {
        entries,
        conflicts,
        hints,
        ports: BTreeMap::new(),
    }
}

/// [`identify`] with the ports among the matched devices (FR-CFG-12),
/// which read the system's addresses: what the status, startup and online
/// `check-config` report.
pub fn identify_in(
    cfg: &Resolved,
    system: &crate::system::System,
    last_names: &BTreeMap<String, String>,
) -> Identification {
    let mut i = identify(cfg, &system.links, last_names);
    let enslaved: Vec<(Block, &ObservedLink)> = i
        .entries
        .iter()
        .filter_map(|(b, e)| match &e.matched {
            Match::Device(d) => Some((*b, system.links.get(&d.index)?)),
            Match::Absent | Match::Conflict => None,
        })
        .filter(|(_, l)| l.stack.master.is_some())
        .collect();
    // The addresses only when a matched device has a master (rare).
    if !enslaved.is_empty() {
        let addressed = addressed(system.addresses.values());
        i.ports = enslaved
            .into_iter()
            .filter_map(|(b, l)| Some((b, port_of(l, &system.links, &addressed)?)))
            .collect();
    }
    i
}

impl Identification {
    /// The identification without a view: what offline commands and the
    /// tables generated before any dump use. Blocks identified by
    /// `interface` have their configured name, those identified by
    /// `permanent_mac` none.
    pub fn configured(cfg: &Resolved) -> Identification {
        identify(cfg, &BTreeMap::new(), &BTreeMap::new())
    }

    /// The device a block matches now.
    pub fn device(&self, block: Block) -> Option<&Device> {
        match &self.entries.get(&block)?.matched {
            Match::Device(d) => Some(d),
            Match::Absent | Match::Conflict => None,
        }
    }

    /// The name PolyWAN uses for a block's device (FR-CFG-12): the matched
    /// device's current name; for a block identified by `interface` that
    /// has no device, its configured name (an absent device's name in the
    /// ruleset is harmless, FR-FW-5); none for a block in a conflict, or
    /// identified by `permanent_mac` without a device.
    pub fn name(&self, block: Block) -> Option<&str> {
        let e = self.entries.get(&block)?;
        match (&e.matched, &e.identity) {
            (Match::Device(d), _) => Some(&d.name),
            (Match::Absent, Identity::Interface(n)) => Some(n),
            _ => None,
        }
    }

    pub fn uplink(&self, id: UplinkId) -> Option<&str> {
        self.name(Block::Uplink(id))
    }

    pub fn downlink(&self, k: usize) -> Option<&str> {
        self.name(Block::Downlink(k))
    }

    /// The current names of the downlinks that have one, by index.
    pub fn downlinks(&self) -> impl Iterator<Item = (usize, &str)> {
        self.entries.keys().filter_map(|b| match b {
            Block::Downlink(k) => Some((*k, self.name(*b)?)),
            Block::Uplink(_) => None,
        })
    }

    /// The current names of the downlinks that have one.
    pub fn downlink_names(&self) -> Vec<String> {
        self.downlinks().map(|(_, n)| n.to_owned()).collect()
    }

    /// Whether a block is in an identity conflict.
    pub fn in_conflict(&self, block: Block) -> bool {
        self.entries.get(&block).is_some_and(|e| e.matched == Match::Conflict)
    }

    /// The uplink whose matched device has index `index`.
    pub fn uplink_on(&self, index: u32) -> Option<UplinkId> {
        self.entries.iter().find_map(|(b, e)| match (b, &e.matched) {
            (Block::Uplink(id), Match::Device(d)) if d.index == index => Some(*id),
            _ => None,
        })
    }

    /// The uplink whose current name is `name`.
    pub fn uplink_named(&self, name: &str) -> Option<UplinkId> {
        self.entries.keys().find_map(|b| match b {
            Block::Uplink(id) if self.name(*b) == Some(name) => Some(*id),
            _ => None,
        })
    }

    /// Whether `name` is the current name of an uplink or a downlink.
    pub fn names(&self, name: &str) -> bool {
        self.entries.keys().any(|b| self.name(*b) == Some(name))
    }

    /// The devices of the declared uplinks' identity conflicts (FR-KS-1,
    /// FR-DISC-1): each device that matches a declared uplink's identity
    /// while it is in a conflict, by name, with the first uplink in
    /// configuration order that claims it; and the names of those left
    /// unguarded because a downlink also claims them (guarding them would
    /// cut the router off that network). A name the configuration would
    /// refuse is never written into the ruleset: such a device stays
    /// unguarded, as when it alone matches (FR-KS-1's boundary).
    pub fn conflicted(&self, cfg: &Resolved) -> (BTreeMap<String, UplinkId>, BTreeMap<String, Unguarded>) {
        let rank = |id: &UplinkId| cfg.uplinks.iter().position(|u| u.id == *id);
        let mut claims: BTreeMap<&Device, BTreeSet<Block>> = BTreeMap::new();
        for c in &self.conflicts {
            match c {
                Conflict::SharedAddress { block, devices, .. } => {
                    for d in devices {
                        claims.entry(d).or_default().insert(*block);
                    }
                }
                Conflict::SharedDevice { device, blocks } => {
                    claims.entry(device).or_default().extend(blocks.iter().copied());
                }
            }
        }
        let mut guarded = BTreeMap::new();
        let mut unguarded = BTreeMap::new();
        for (device, blocks) in claims {
            let first = blocks
                .iter()
                .filter_map(|b| match b {
                    Block::Uplink(id) => Some(*id),
                    Block::Downlink(_) => None,
                })
                .min_by_key(rank);
            let Some(id) = first else { continue };
            if crate::config::check_interface_name(&device.name).is_err() {
                unguarded.insert(device.name.clone(), Unguarded::Name);
            } else if blocks.iter().any(|b| matches!(b, Block::Downlink(_))) {
                unguarded.insert(device.name.clone(), Unguarded::Downlink);
            } else {
                guarded.insert(device.name.clone(), id);
            }
        }
        (guarded, unguarded)
    }

    /// The names to record in the manifest (FR-DISC-1, IMPL-5): the
    /// current name of each block identified by `permanent_mac` that
    /// matches a device, by the address in its canonical form.
    pub fn last_names(&self) -> impl Iterator<Item = (String, &str)> {
        self.entries.values().filter_map(|e| match (&e.identity, &e.matched) {
            (Identity::PermanentMac(m), Match::Device(d)) => Some((m.to_string(), d.name.as_str())),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests;
