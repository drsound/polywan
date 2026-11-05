//! Identification (FR-DISC-1, FR-CFG-12): which device each uplink and
//! downlink matches in the observed links, the conflicts that only the
//! running system shows, and the hints offered for a configuration to be
//! edited. A pure function of the configured identities and the links, run
//! again whenever a link changes; the configured identity, the matched
//! device and the installed assignment are three different things (design
//! note 12, PK12-D1): only this one says which device a block has now.

use std::collections::BTreeMap;

use crate::config::{Identity, MacAddr, Resolved};
use crate::model::UplinkId;
use crate::netlink::msg::ObservedLink;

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
    /// while the block has no device, or its device is a port of that one.
    InheritedAddress { block: Block, device: Device },
    /// The block has no device while a device has the name its device
    /// last had, with another permanent address (a replaced adapter).
    Replaced { block: Block, device: Device },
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
                [l] if claims[&l.index].len() == 1 => Match::Device(Device::of(l)),
                _ => Match::Conflict,
            };
            (block, m)
        })
        .collect();
    conflicts.sort();
    (matched, conflicts)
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
        // Only while the block has no device, or its device is a port of
        // the one that inherited its address (a bond or bridge took the
        // adapter in): never for a VLAN on an adapter that works (the
        // owner's choice, 2026-11-05).
        let matched_device = match matched.get(block) {
            Some(Match::Device(d)) => links.get(&d.index),
            _ => None,
        };
        for l in links.values() {
            let relevant = matched_device.is_none_or(|m| m.stack.master == Some(l.index));
            if relevant && l.stack.address.as_slice() == &mac.0[..] && !has_permanent(l, mac) {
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
    }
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
