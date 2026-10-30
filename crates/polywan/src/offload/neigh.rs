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
    /// Its device is in a listed stack (as last observed): such entries
    /// are evicted after every other one (Fable PK11A-F27).
    listed: bool,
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
    fn observe(&mut self, key: K, value: V, deleted: bool, order: u64, listed: bool) -> (Outcome, bool) {
        if let Some(kept) = self.entries.get_mut(&key) {
            kept.listed = listed;
            if deleted {
                kept.deleted.get_or_insert(order);
                return (Outcome::Kept, false);
            }
            let moved = kept.value != value;
            // A refresh keeps the rank; a new value or a return after the
            // deletion is a change (Codex PK11A-R22).
            if moved || kept.deleted.is_some() {
                kept.changed = order;
            }
            kept.value = value;
            kept.deleted = None;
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
                listed,
            },
        );
        (Outcome::New, evicted)
    }

    /// Evicts `n` entries: those of devices outside the listed stacks
    /// first, then the oldest deleted ones, then the least recently
    /// changed; one pass for many insertions, so that a full cache under
    /// churn costs little per entry. Returns whether an entry of a listed
    /// device went (only that can hide a client's move, O2).
    fn evict(&mut self, n: usize) -> bool {
        let mut ranked: Vec<((bool, bool, u64), K)> = self
            .entries
            .iter()
            .map(|(key, k)| {
                (
                    (k.listed, k.deleted.is_none(), k.deleted.unwrap_or(k.changed)),
                    key.clone(),
                )
            })
            .collect();
        let n = n.min(ranked.len());
        if n == 0 {
            return false;
        }
        ranked.select_nth_unstable_by_key(n - 1, |(rank, _)| *rank);
        let mut listed = false;
        for ((l, ..), key) in ranked.into_iter().take(n) {
            listed |= l;
            self.entries.remove(&key);
        }
        listed
    }
}

/// The neighbour and forwarding-database cache.
#[derive(Clone, Debug, Default)]
pub struct Cache {
    neighbours: Kind<(u32, IpAddr), Vec<u8>>,
    fdb: Kind<(u32, Vec<u8>, u16), u32>,
    /// Evictions so far, and how many of them a successful retirement
    /// dispatched after them covered (O2; Codex PK11A-R20: an eviction
    /// after a retirement's dispatch is not covered by it).
    evictions: u64,
    covered: u64,
    order: u64,
}

impl Cache {
    /// Records `entry` (a deletion when `deleted`); `dump`: from a startup
    /// or resynchronisation dump; `listed`: its device is in a listed
    /// stack. Returns whether it retires (FR-OFL-5): only a listed
    /// device's entry does.
    pub fn observe(&mut self, entry: Entry, deleted: bool, dump: bool, listed: bool) -> bool {
        self.order += 1;
        let (outcome, evicted) = match entry {
            Entry::Neighbour {
                ifindex,
                address,
                lladdr,
            } => self
                .neighbours
                .observe((ifindex, address), lladdr, deleted, self.order, listed),
            Entry::Fdb {
                bridge,
                port,
                mac,
                vlan,
            } => self.fdb.observe((bridge, mac, vlan), port, deleted, self.order, listed),
        };
        let uncovered = self.evictions > self.covered;
        let retires = listed && !dump && (outcome == Outcome::Moved || (outcome == Outcome::New && uncovered));
        self.evictions += u64::from(evicted);
        retires
    }

    /// The listed devices changed (Codex PK11A-R23): every entry's mark is
    /// set again from `listed` (a neighbour's device, an FDB's bridge), so
    /// that eviction never trusts a mark taken before the change.
    pub fn relist(&mut self, listed: &std::collections::BTreeSet<u32>) {
        for ((ifindex, _), k) in &mut self.neighbours.entries {
            k.listed = listed.contains(ifindex);
        }
        for ((bridge, ..), k) in &mut self.fdb.entries {
            k.listed = listed.contains(bridge);
        }
    }

    /// The evictions so far: what a retirement dispatched now covers.
    pub fn mark(&self) -> u64 {
        self.evictions
    }

    /// A retirement dispatched at `mark` completed: the addresses evicted
    /// before its dispatch no longer matter.
    pub fn retired(&mut self, mark: u64) {
        self.covered = self.covered.max(mark);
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
        assert!(!c.observe(neighbour(2, 1, 1), false, true, true), "a dump fills");
        assert!(!c.observe(neighbour(2, 1, 1), false, false, true), "a refresh");
        assert!(c.observe(neighbour(2, 1, 9), false, false, true), "another address");
        assert!(!c.observe(neighbour(2, 1, 9), true, false, true), "a deletion");
        assert!(
            c.observe(neighbour(2, 1, 1), false, false, true),
            "back with another address"
        );
        assert!(
            !c.observe(fdb(3, 7), false, false, true),
            "a new entry, nothing evicted"
        );
        assert!(!c.observe(fdb(3, 7), true, false, true), "aged out");
        assert!(
            !c.observe(fdb(3, 7), false, false, true),
            "learnt again on the same port"
        );
        assert!(c.observe(fdb(4, 7), false, false, true), "moved to another port");
        assert!(!c.observe(fdb(9, 8), true, false, true), "an unknown deletion");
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
                true,
            );
        }
        let old = Entry::Fdb {
            bridge: 5,
            port: 3,
            mac: 100u32.to_be_bytes().to_vec(),
            vlan: 0,
        };
        assert!(!c.observe(old.clone(), true, false, true), "aged out, kept");
        assert!(
            !c.observe(fdb(4, 1), false, false, true),
            "the first eviction: no retirement yet"
        );
        assert_eq!(c.len().1, CAPACITY - EVICT + 1, "a chunk evicted at once");
        // The deleted entry went first: learnt again it is unknown.
        assert!(c.observe(old, false, false, true), "unknown after an eviction: retires");
        // A retirement dispatched before a later eviction does not cover it.
        let mark = c.mark();
        c.evictions += 1;
        c.retired(mark);
        assert!(
            c.observe(fdb(4, 3), false, false, true),
            "an eviction after the dispatch still counts"
        );
        c.retired(c.mark());
        assert!(
            !c.observe(fdb(4, 2), false, false, true),
            "nothing evicted since the retirement"
        );
    }

    /// Fable PK11A-F27: entries of devices outside the listed stacks go
    /// first, and their eviction never makes unknown addresses retire.
    #[test]
    fn unlisted_entries_are_evicted_first() {
        let mut c = Cache::default();
        for i in 0..CAPACITY as u32 {
            let e = Entry::Fdb {
                bridge: 7,
                port: 3,
                mac: i.to_be_bytes().to_vec(),
                vlan: 0,
            };
            assert!(!c.observe(e, false, false, false));
        }
        assert!(!c.observe(fdb(4, 1), false, false, true));
        assert_eq!(c.mark(), 0, "only unlisted entries went");
        assert!(
            !c.observe(fdb(4, 2), false, false, true),
            "no eviction of a listed entry"
        );
        assert!(
            !c.observe(fdb(5, 1), false, false, false),
            "an unlisted move never retires"
        );
    }

    /// Codex PK11A-R23: entries cached before their device was listed are
    /// marked again when the listed devices change, so that their eviction
    /// arms O2.
    #[test]
    fn relisting_marks_cached_entries() {
        let mut c = Cache::default();
        for i in 0..CAPACITY as u32 {
            let e = Entry::Fdb {
                bridge: 5,
                port: 3,
                mac: i.to_be_bytes().to_vec(),
                vlan: 0,
            };
            c.observe(e, false, true, false);
        }
        c.relist(&[5].into());
        c.observe(fdb(4, 1), false, false, true);
        assert_eq!(c.mark(), 1, "a listed entry went");
    }
}
