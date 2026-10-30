//! FR-OFL-5's neighbour and forwarding-database trigger (design note 11
//! D6, owner O2): a cache of the link-layer address of each neighbour
//! `(ifindex, address)` and of the port of each forwarding-database entry
//! `(bridge, MAC address, VLAN)` of the watched devices (every device of an
//! eligible stack, and of a flowtable installed or being installed). A
//! different link-layer address, or an entry on another port, retires;
//! state changes, refreshes and ageing do not. Entries are kept after their
//! deletion (FR-OFL-11: a bridge keeps the last port after ageing), each
//! kind bounded at [`CAPACITY`], the oldest deleted entries evicted first.
//! Once an entry has been evicted since the last retirement, a new entry
//! for an address the cache does not know also retires (O2): it may be an
//! evicted client back on another port. An unknown address also retires
//! while the cache may miss an entry the kernel has: after a live entry's
//! eviction or a dump that did not fit, until a dump fits (security review
//! 11a 3b2, M1(a)), and on a device no dump has read yet. Dumps fill the
//! cache without retiring.

use std::collections::{BTreeMap, BTreeSet};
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
    /// The order of its last observation: the live entries seen least
    /// recently go first, after every deleted one, so that the active
    /// clients stay (Fable PK11A-F31).
    seen: u64,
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

/// What an insertion evicted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Evicted {
    any: bool,
    /// An entry the kernel still has.
    live: bool,
}

impl<K: Ord + Clone, V: PartialEq + Clone> Kind<K, V> {
    fn observe(&mut self, key: K, value: V, deleted: bool, order: u64) -> (Outcome, Evicted) {
        if let Some(kept) = self.entries.get_mut(&key) {
            if deleted {
                kept.deleted.get_or_insert(order);
                return (Outcome::Kept, Evicted::default());
            }
            let moved = kept.value != value;
            kept.value = value;
            kept.deleted = None;
            kept.seen = order;
            return (if moved { Outcome::Moved } else { Outcome::Kept }, Evicted::default());
        }
        if deleted {
            return (Outcome::Kept, Evicted::default());
        }
        let evicted = if self.entries.len() >= CAPACITY {
            self.evict(EVICT)
        } else {
            Evicted::default()
        };
        self.entries.insert(
            key,
            Kept {
                value,
                deleted: None,
                seen: order,
            },
        );
        (Outcome::New, evicted)
    }

    /// Evicts `n` entries: the oldest deleted ones first, then the live
    /// ones seen least recently; one pass for many insertions, so that a
    /// full cache under churn costs little per entry.
    fn evict(&mut self, n: usize) -> Evicted {
        let mut ranked: Vec<((bool, u64), K)> = self
            .entries
            .iter()
            .map(|(key, k)| ((k.deleted.is_none(), k.deleted.unwrap_or(k.seen)), key.clone()))
            .collect();
        let n = n.min(ranked.len());
        if n == 0 {
            return Evicted::default();
        }
        ranked.select_nth_unstable_by_key(n - 1, |(rank, _)| *rank);
        let mut evicted = Evicted { any: true, live: false };
        for ((live, _), key) in ranked.into_iter().take(n) {
            evicted.live |= live;
            self.entries.remove(&key);
        }
        evicted
    }

    fn retain(&mut self, keep: impl Fn(&K) -> bool) {
        self.entries.retain(|k, _| keep(k));
    }
}

/// The neighbour and forwarding-database cache of the watched devices
/// (the subscription forwards no other).
#[derive(Clone, Debug, Default)]
pub struct Cache {
    neighbours: Kind<(u32, IpAddr), Vec<u8>>,
    fdb: Kind<(u32, Vec<u8>, u16), u32>,
    /// Evictions so far, and how many of them a successful retirement
    /// dispatched after them covered (O2; Codex PK11A-R20: an eviction
    /// after a retirement's dispatch is not covered by it).
    evictions: u64,
    covered: u64,
    /// A live entry was evicted, or a dump did not fit, since the last
    /// dump that fitted began: the cache may miss an entry the kernel has,
    /// whose later move would look new, so every unknown address retires
    /// until a dump fits again (security review 11a 3b2, M1(a)); and the
    /// same since the current dump began.
    incomplete: bool,
    incomplete_in_dump: bool,
    /// The devices whose entries the last dump read: an unknown address of
    /// another device retires (a device watched since, Fable PK11A-F29).
    seeded: BTreeSet<u32>,
    /// A dump is wanted.
    reseed: bool,
    order: u64,
}

impl Cache {
    /// Records `entry` (a deletion when `deleted`); `dump`: from a dump.
    /// Returns whether it retires (FR-OFL-5).
    pub fn observe(&mut self, entry: Entry, deleted: bool, dump: bool) -> bool {
        self.order += 1;
        let device = entry.device();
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
        let unknown_retires = self.evictions > self.covered || self.incomplete || !self.seeded.contains(&device);
        let retires = !dump && (outcome == Outcome::Moved || (outcome == Outcome::New && unknown_retires));
        self.evictions += u64::from(evicted.any);
        if evicted.live {
            self.incomplete = true;
            self.incomplete_in_dump = true;
            self.reseed = true;
        }
        retires
    }

    /// A dump begins.
    pub fn dump_begins(&mut self) {
        self.incomplete_in_dump = false;
    }

    /// A dump of the devices `watched` completed; `complete`: every entry
    /// of theirs fitted. The entries of other devices go.
    pub fn synced(&mut self, watched: &BTreeSet<u32>, complete: bool) {
        self.neighbours.retain(|(ifindex, _)| watched.contains(ifindex));
        self.fdb.retain(|(bridge, ..)| watched.contains(bridge));
        self.seeded = watched.clone();
        self.incomplete = !complete || self.incomplete_in_dump;
        self.reseed |= self.incomplete;
    }

    /// Whether a dump is wanted, once.
    pub fn take_reseed(&mut self) -> bool {
        std::mem::take(&mut self.reseed)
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

    fn many(bridge: u32, n: u32) -> impl Iterator<Item = Entry> {
        (0..n).map(move |i| Entry::Fdb {
            bridge,
            port: 3,
            mac: i.to_be_bytes().to_vec(),
            vlan: 0,
        })
    }

    /// A cache whose dump read devices 2 and 5.
    fn seeded() -> Cache {
        let mut c = Cache::default();
        c.dump_begins();
        c.synced(&[2, 5].into(), true);
        c
    }

    /// A new link-layer address or another port retires; refreshes,
    /// deletions (ageing) and dumps do not; a deleted entry keeps its last
    /// value (FR-OFL-11).
    #[test]
    fn moves_retire_and_ageing_does_not() {
        let mut c = seeded();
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

    /// O2: the bound evicts a chunk, the oldest deleted entries first; once
    /// one was evicted, an unknown address retires until the next
    /// retirement dispatched after it.
    #[test]
    fn evictions_make_unknown_addresses_retire() {
        let mut c = seeded();
        for e in many(5, CAPACITY as u32) {
            c.observe(e, false, true);
        }
        for e in many(5, EVICT as u32) {
            assert!(!c.observe(e, true, false), "aged out, kept");
        }
        assert!(
            !c.observe(fdb(4, 1), false, false),
            "the first eviction: no retirement yet"
        );
        assert_eq!(c.len().1, CAPACITY - EVICT + 1, "a chunk evicted at once");
        assert!(!c.take_reseed(), "only deleted entries went");
        // The deleted entries went first: learnt again, one is unknown.
        let old = many(5, 1).next().unwrap();
        assert!(c.observe(old, false, false), "unknown after an eviction: retires");
        // A retirement dispatched before a later eviction does not cover it.
        let mark = c.mark();
        c.evictions += 1;
        c.retired(mark);
        assert!(
            c.observe(fdb(4, 3), false, false),
            "an eviction after the dispatch still counts"
        );
        c.retired(c.mark());
        assert!(
            !c.observe(fdb(4, 2), false, false),
            "nothing evicted since the retirement"
        );
    }

    /// Security review 11a 3b2, M1(a): a live entry's eviction makes every
    /// unknown address retire, whatever retirement follows, until a dump
    /// that fits, during which no live entry went.
    #[test]
    fn a_live_eviction_holds_until_a_dump_fits() {
        let mut c = seeded();
        for e in many(5, CAPACITY as u32) {
            c.observe(e, false, true);
        }
        c.observe(fdb(4, 1), false, false);
        assert!(c.take_reseed(), "a dump is wanted");
        c.retired(c.mark());
        assert!(
            c.observe(fdb(4, 2), false, false),
            "the retirement does not restore the coverage"
        );
        c.dump_begins();
        c.observe(fdb(4, 3), false, true);
        c.synced(&[2, 5].into(), false);
        assert!(c.take_reseed(), "a dump that did not fit wants another");
        assert!(c.observe(fdb(4, 4), false, false), "still incomplete");
        c.dump_begins();
        for e in many(5, CAPACITY as u32 + 1) {
            c.observe(e, false, true);
        }
        c.synced(&[2, 5].into(), true);
        assert!(c.observe(fdb(4, 5), false, false), "a live entry went during the dump");
        c.dump_begins();
        c.synced(&[2, 5].into(), true);
        c.retired(c.mark());
        assert!(
            !c.observe(fdb(4, 6), false, false),
            "a dump fitted and the retirement covers the rest"
        );
    }

    /// Fable PK11A-F29: a device no dump has read retires on an unknown
    /// address; a dump drops the devices no longer watched.
    #[test]
    fn unread_devices_retire_on_unknown_addresses() {
        let mut c = seeded();
        c.observe(neighbour(2, 1, 1), false, true);
        assert!(c.observe(neighbour(7, 1, 1), false, false), "device 7 was never read");
        c.dump_begins();
        c.synced(&[5, 7].into(), true);
        assert!(!c.observe(neighbour(7, 2, 1), false, false));
        assert_eq!(c.len(), (2, 0), "device 2's entry went");
        assert!(
            c.observe(neighbour(2, 1, 1), false, false),
            "device 2 is not read any more"
        );
    }

    /// Fable PK11A-F31: the live entries seen least recently go first, so
    /// that an active client stays.
    #[test]
    fn active_entries_stay() {
        let mut c = seeded();
        for e in many(5, CAPACITY as u32) {
            c.observe(e, false, true);
        }
        let first = many(5, 1).next().unwrap();
        c.observe(first.clone(), false, false);
        c.observe(fdb(4, 1), false, false);
        let Entry::Fdb { mac, .. } = first else { unreachable!() };
        assert!(c.fdb.entries.contains_key(&(5, mac, 0)), "seen last, kept");
        assert!(!c.fdb.entries.contains_key(&(5, 1u32.to_be_bytes().to_vec(), 0)));
    }
}
