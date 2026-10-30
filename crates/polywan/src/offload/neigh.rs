//! FR-OFL-5's neighbour and forwarding-database trigger (design note 11
//! D6, owner O2): a cache of the link-layer address of each neighbour
//! `(ifindex, address)` and of the port of each forwarding-database entry
//! `(bridge, MAC address, VLAN)` on the listed stacks. A different
//! link-layer address, or an entry on another port, retires; state
//! changes, refreshes and ageing do not. Entries are kept after their
//! deletion (FR-OFL-11: a bridge keeps the last port after ageing), each
//! kind bounded at [`CAPACITY`], the oldest deleted entries evicted first.
//! Once an entry has been evicted since the last retirement, a new entry
//! for an address the cache does not know also retires (O2): it may be an
//! evicted client back on another port. Startup and resynchronisation
//! dumps fill the cache without retiring.

use std::collections::BTreeMap;
use std::net::IpAddr;

use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::neighbour::{NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage};

/// The most entries kept per kind (neighbours, forwarding database).
pub const CAPACITY: usize = 16_384;

/// The entries evicted at once from a full kind.
const EVICT: usize = CAPACITY / 16;

/// A neighbour or forwarding-database entry as a notification or a dump
/// shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// An IPv4 or IPv6 neighbour of a device, with its link-layer address.
    Neighbour {
        ifindex: u32,
        address: IpAddr,
        lladdr: Vec<u8>,
    },
    /// A bridge's forwarding-database entry: the port that reaches `mac`.
    Fdb {
        bridge: u32,
        port: u32,
        mac: Vec<u8>,
        vlan: u16,
    },
}

impl Entry {
    /// The device whose stack must be listed for the entry to count: the
    /// neighbour's device, the bridge.
    pub fn device(&self) -> u32 {
        match self {
            Entry::Neighbour { ifindex, .. } => *ifindex,
            Entry::Fdb { bridge, .. } => *bridge,
        }
    }

    /// The entry of a neighbour message and whether it is a deletion;
    /// `None` for messages without what the cache compares (a neighbour
    /// without a link-layer address, being resolved or failed; a
    /// forwarding-database entry of no bridge, such as a device's own
    /// `self` entries).
    pub fn parse(m: &RouteNetlinkMessage) -> Option<(Entry, bool)> {
        let (n, deleted) = match m {
            RouteNetlinkMessage::NewNeighbour(n) => (n, false),
            RouteNetlinkMessage::DelNeighbour(n) => (n, true),
            _ => return None,
        };
        Entry::of(n).map(|e| (e, deleted))
    }

    fn of(n: &NeighbourMessage) -> Option<Entry> {
        let mut lladdr = None;
        let mut destination = None;
        let mut master = None;
        let mut vlan = 0;
        for a in &n.attributes {
            match a {
                NeighbourAttribute::LinkLayerAddress(l) => lladdr = Some(l.clone()),
                NeighbourAttribute::Destination(NeighbourAddress::Inet(a)) => destination = Some(IpAddr::V4(*a)),
                NeighbourAttribute::Destination(NeighbourAddress::Inet6(a)) => destination = Some(IpAddr::V6(*a)),
                NeighbourAttribute::Controller(m) => master = Some(*m),
                NeighbourAttribute::Vlan(v) => vlan = *v,
                _ => {}
            }
        }
        let lladdr = lladdr.filter(|l| !l.is_empty())?;
        if n.header.family == netlink_packet_route::AddressFamily::Bridge {
            // A `self` entry belongs to the device, not to a bridge's
            // forwarding database.
            if n.header.flags.contains(NeighbourFlags::Own) {
                return None;
            }
            return Some(Entry::Fdb {
                bridge: master?,
                port: n.header.ifindex,
                mac: lladdr,
                vlan,
            });
        }
        Some(Entry::Neighbour {
            ifindex: n.header.ifindex,
            address: destination?,
            lladdr,
        })
    }
}

/// What the cache keeps of an entry.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Kept<V> {
    value: V,
    /// The order of the deletion that left it, `None` while it exists.
    deleted: Option<u64>,
    /// The order of its last change: the oldest live entries go after
    /// every deleted one.
    changed: u64,
}

/// One kind's entries.
#[derive(Clone, Debug)]
struct Kind<K, V> {
    entries: BTreeMap<K, Kept<V>>,
}

impl<K, V> Default for Kind<K, V> {
    fn default() -> Self {
        Kind {
            entries: BTreeMap::new(),
        }
    }
}

/// What an entry did to the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// Unchanged, refreshed, aged out or deleted: no retirement.
    Kept,
    /// Another link-layer address, another port: a retirement.
    Moved,
    /// An address the cache does not know.
    New,
}

impl<K: Ord + Clone, V: PartialEq + Clone> Kind<K, V> {
    fn observe(&mut self, key: K, value: V, deleted: bool, order: u64) -> (Outcome, bool) {
        if let Some(kept) = self.entries.get_mut(&key) {
            if deleted {
                kept.deleted.get_or_insert(order);
                return (Outcome::Kept, false);
            }
            let moved = kept.value != value;
            kept.value = value;
            kept.deleted = None;
            kept.changed = order;
            return (if moved { Outcome::Moved } else { Outcome::Kept }, false);
        }
        if deleted {
            return (Outcome::Kept, false);
        }
        let evicted = self.entries.len() >= CAPACITY && self.evict(EVICT);
        self.entries.insert(
            key,
            Kept {
                value,
                deleted: None,
                changed: order,
            },
        );
        (Outcome::New, evicted)
    }

    /// Evicts `n` entries, the oldest deleted ones first, then the least
    /// recently changed: one pass for many insertions, so that a full
    /// cache under churn costs little per entry.
    fn evict(&mut self, n: usize) -> bool {
        let mut ranked: Vec<((bool, u64), K)> = self
            .entries
            .iter()
            .map(|(key, k)| ((k.deleted.is_none(), k.deleted.unwrap_or(k.changed)), key.clone()))
            .collect();
        let n = n.min(ranked.len());
        if n == 0 {
            return false;
        }
        ranked.select_nth_unstable_by_key(n - 1, |(rank, _)| *rank);
        for (_, key) in ranked.into_iter().take(n) {
            self.entries.remove(&key);
        }
        true
    }
}

/// The neighbour and forwarding-database cache.
#[derive(Clone, Debug, Default)]
pub struct Cache {
    neighbours: Kind<(u32, IpAddr), Vec<u8>>,
    fdb: Kind<(u32, Vec<u8>, u16), u32>,
    /// An entry was evicted since the last retirement (O2).
    evicted: bool,
    order: u64,
}

impl Cache {
    /// Records `entry` (a deletion when `deleted`); `dump`: from a startup
    /// or resynchronisation dump. Returns whether it retires (FR-OFL-5).
    pub fn observe(&mut self, entry: Entry, deleted: bool, dump: bool) -> bool {
        self.order += 1;
        let (outcome, evicted) = match entry {
            Entry::Neighbour {
                ifindex,
                address,
                lladdr,
            } => self.neighbours.observe((ifindex, address), lladdr, deleted, self.order),
            Entry::Fdb {
                bridge,
                port,
                mac,
                vlan,
            } => self.fdb.observe((bridge, mac, vlan), port, deleted, self.order),
        };
        let retires = !dump && (outcome == Outcome::Moved || (outcome == Outcome::New && self.evicted));
        self.evicted |= evicted;
        retires
    }

    /// A retirement completed: evicted addresses no longer matter.
    pub fn retired(&mut self) {
        self.evicted = false;
    }

    /// The entries kept per kind (neighbours, forwarding database).
    #[cfg(test)]
    fn len(&self) -> (usize, usize) {
        (self.neighbours.entries.len(), self.fdb.entries.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn neighbour(ifindex: u32, last: u8, mac: u8) -> Entry {
        Entry::Neighbour {
            ifindex,
            address: IpAddr::from([192, 168, (last as u16 / 256) as u8, last]),
            lladdr: vec![2, 0, 0, 0, 0, mac],
        }
    }

    fn fdb(port: u32, mac: u8) -> Entry {
        Entry::Fdb {
            bridge: 5,
            port,
            mac: vec![2, 0, 0, 0, 0, mac],
            vlan: 0,
        }
    }

    /// A new link-layer address or another port retires; refreshes,
    /// deletions (ageing) and dumps do not; a deleted entry keeps its last
    /// value (FR-OFL-11).
    #[test]
    fn moves_retire_and_ageing_does_not() {
        let mut c = Cache::default();
        assert!(!c.observe(neighbour(2, 1, 1), false, true), "a dump fills");
        assert!(!c.observe(neighbour(2, 1, 1), false, false), "a refresh");
        assert!(c.observe(neighbour(2, 1, 9), false, false), "another address");
        assert!(!c.observe(neighbour(2, 1, 9), true, false), "a deletion");
        assert!(c.observe(neighbour(2, 1, 1), false, false), "back with another address");
        assert!(!c.observe(fdb(3, 7), false, false), "a new entry, nothing evicted");
        assert!(!c.observe(fdb(3, 7), true, false), "aged out");
        assert!(!c.observe(fdb(3, 7), false, false), "learnt again on the same port");
        assert!(c.observe(fdb(4, 7), false, false), "moved to another port");
        assert!(!c.observe(fdb(9, 8), true, false), "an unknown deletion");
        assert_eq!(c.len(), (1, 1));
    }

    /// O2: the bound evicts a chunk, the oldest deleted entries first; once one was
    /// evicted, an unknown address retires until the next retirement.
    #[test]
    fn evictions_make_unknown_addresses_retire() {
        let mut c = Cache::default();
        for i in 0..CAPACITY as u32 {
            c.observe(
                Entry::Fdb {
                    bridge: 5,
                    port: 3,
                    mac: i.to_be_bytes().to_vec(),
                    vlan: 0,
                },
                false,
                false,
            );
        }
        let old = Entry::Fdb {
            bridge: 5,
            port: 3,
            mac: 100u32.to_be_bytes().to_vec(),
            vlan: 0,
        };
        assert!(!c.observe(old.clone(), true, false), "aged out, kept");
        assert!(
            !c.observe(fdb(4, 1), false, false),
            "the first eviction: no retirement yet"
        );
        assert_eq!(c.len().1, CAPACITY - EVICT + 1, "a chunk evicted at once");
        // The deleted entry went first: learnt again it is unknown.
        assert!(c.observe(old, false, false), "unknown after an eviction: retires");
        c.retired();
        assert!(
            !c.observe(fdb(4, 2), false, false),
            "nothing evicted since the retirement"
        );
    }
}
