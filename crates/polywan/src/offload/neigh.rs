//! FR-OFL-5's neighbour and forwarding-database trigger: a cache of the
//! link-layer address of each neighbour
//! `(ifindex, address)` and of the port of each forwarding-database entry
//! `(bridge, MAC address, VLAN)` of the watched devices (every device of an
//! eligible stack, and of a flowtable installed or being installed). A
//! different link-layer address, or an entry on another port, retires;
//! state changes, refreshes and ageing do not. Entries are kept after their
//! deletion (FR-OFL-11: a bridge keeps the last port after ageing), each
//! kind bounded at [`CAPACITY`], the oldest deleted entries evicted first.
//! A notified entry the cache does not know also retires: it may be a
//! client evicted earlier, back on another port, or one a dump missed
//! (a dump under changes can skip entries without saying so). Dumps fill
//! the cache without retiring, except where they find another value than
//! the cache's; a notification since a dump began
//! is newer than what the dump says.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState,
};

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

    /// The neighbour a message says has no usable link-layer address any
    /// more: deleted (collected with its address, or removed by hand
    /// without it), or failed to resolve.
    pub fn unresolved(m: &RouteNetlinkMessage) -> Option<(u32, IpAddr)> {
        let n = match m {
            RouteNetlinkMessage::NewNeighbour(n) if n.header.state == NeighbourState::Failed => n,
            RouteNetlinkMessage::DelNeighbour(n) => n,
            _ => return None,
        };
        let address = n.attributes.iter().find_map(|a| match a {
            NeighbourAttribute::Destination(NeighbourAddress::Inet(a)) => Some(IpAddr::V4(*a)),
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(a)) => Some(IpAddr::V6(*a)),
            _ => None,
        })?;
        // A forwarding-database entry's destination is a tunnel's peer.
        (n.header.family != netlink_packet_route::AddressFamily::Bridge).then_some((n.header.ifindex, address))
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
    /// clients stay.
    seen: u64,
    /// The order of its last notification (0: none): a dump that began
    /// before it knows less.
    noted: u64,
}

/// One kind's entries.
#[derive(Clone, Debug)]
struct Kind<K, V> {
    entries: BTreeMap<K, Kept<V>>,
    /// The keys notified since the current dump began, kept also when
    /// their entry is evicted, up to [`CAPACITY`]; past
    /// that, `touched_full`, and a dump's entry counts only where the cache
    /// still holds it.
    touched: BTreeSet<K>,
    touched_full: bool,
}

impl<K, V> Default for Kind<K, V> {
    fn default() -> Self {
        Kind {
            entries: BTreeMap::new(),
            touched: BTreeSet::new(),
            touched_full: false,
        }
    }
}

/// What an entry did to the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// Unchanged, refreshed, aged out, deleted, or older than what a
    /// notification said: no retirement.
    Kept,
    /// Another link-layer address, another port: a retirement.
    Moved,
    /// An address the cache does not know.
    New,
}

impl<K: Ord + Clone, V: PartialEq + Clone> Kind<K, V> {
    /// Records an entry of a notification, or of a dump that began at
    /// `epoch`; `dumping`: a dump is running. Returns what it did and
    /// whether a live entry was evicted.
    fn observe(
        &mut self,
        key: K,
        value: V,
        deleted: bool,
        order: u64,
        dump: Option<u64>,
        dumping: bool,
    ) -> (Outcome, bool) {
        if dump.is_some() {
            let unsafe_new = self.touched_full && !self.entries.contains_key(&key);
            if unsafe_new || self.touched.contains(&key) {
                return (Outcome::Kept, false);
            }
        } else if dumping && !self.touched.contains(&key) {
            if self.touched.len() < CAPACITY {
                self.touched.insert(key.clone());
            } else {
                self.touched_full = true;
            }
        }
        if let Some(kept) = self.entries.get_mut(&key) {
            match dump {
                Some(epoch) if kept.noted >= epoch => return (Outcome::Kept, false),
                Some(_) => {}
                None => kept.noted = order,
            }
            if deleted {
                kept.deleted.get_or_insert(order);
                return (Outcome::Kept, false);
            }
            let moved = kept.value != value;
            kept.value = value;
            kept.deleted = None;
            kept.seen = order;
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
                seen: order,
                noted: if dump.is_some() { 0 } else { order },
            },
        );
        (Outcome::New, evicted)
    }

    /// Evicts `n` entries: the oldest deleted ones first, then the live
    /// ones seen least recently; one pass for many insertions, so that a
    /// full cache under churn costs little per entry. Returns whether a
    /// live entry went.
    fn evict(&mut self, n: usize) -> bool {
        let mut ranked: Vec<((bool, u64), K)> = self
            .entries
            .iter()
            .map(|(key, k)| ((k.deleted.is_none(), k.deleted.unwrap_or(k.seen)), key.clone()))
            .collect();
        let n = n.min(ranked.len());
        if n == 0 {
            return false;
        }
        ranked.select_nth_unstable_by_key(n - 1, |(rank, _)| *rank);
        let mut live = false;
        for ((l, _), key) in ranked.into_iter().take(n) {
            live |= l;
            self.entries.remove(&key);
        }
        live
    }

    fn retain(&mut self, keep: impl Fn(&K) -> bool) {
        self.entries.retain(|k, _| keep(k));
    }

    fn forget_touched(&mut self) {
        self.touched.clear();
        self.touched_full = false;
    }
}

/// The neighbour and forwarding-database cache of the watched devices
/// (the subscription forwards no other).
#[derive(Clone, Debug, Default)]
pub struct Cache {
    neighbours: Kind<(u32, IpAddr), Vec<u8>>,
    fdb: Kind<(u32, Vec<u8>, u16), u32>,
    /// The order at which the current dump began, and whether one runs.
    epoch: u64,
    dumping: bool,
    /// The devices no longer watched since the current dump began: its
    /// entries of theirs are older than their unwatched interval.
    dropped: BTreeSet<u32>,
    /// The watched devices have more live entries than the cache keeps: a
    /// live entry was evicted, or a dump did not fit, since the last dump
    /// that fitted began; and the same since the current dump began.
    overflow: bool,
    overflow_in_dump: bool,
    /// The overflow may have started, ended or moved to another device
    /// since [`Cache::take_overflow_change`] (the device is not searched at every entry).
    overflow_changed: bool,
    /// A dump is wanted (to tell when the overflow ends).
    reseed: bool,
    order: u64,
}

impl Cache {
    /// Records `entry` (a deletion when `deleted`); `dump`: from the
    /// current dump. Returns whether it retires (FR-OFL-5): another value
    /// than the cache's, also when a dump finds it, or a
    /// notified entry the cache does not know: a new client, one evicted,
    /// or one a dump missed, which a dump never proves absent.
    pub fn observe(&mut self, entry: Entry, deleted: bool, dump: bool) -> bool {
        self.order += 1;
        if dump && self.dropped.contains(&entry.device()) {
            return false;
        }
        let dump = dump.then_some(self.epoch);
        let (outcome, evicted_live) = match entry {
            Entry::Neighbour {
                ifindex,
                address,
                lladdr,
            } => self
                .neighbours
                .observe((ifindex, address), lladdr, deleted, self.order, dump, self.dumping),
            Entry::Fdb {
                bridge,
                port,
                mac,
                vlan,
            } => self
                .fdb
                .observe((bridge, mac, vlan), port, deleted, self.order, dump, self.dumping),
        };
        if evicted_live {
            self.overflow_changed |= !self.overflow;
            self.overflow = true;
            self.overflow_in_dump = true;
            self.reseed = true;
        }
        match outcome {
            Outcome::Kept => false,
            Outcome::Moved => true,
            Outcome::New => dump.is_none(),
        }
    }

    /// A dump begins.
    pub fn dump_begins(&mut self) {
        self.epoch = self.order + 1;
        self.dumping = true;
        self.dropped.clear();
        self.overflow_in_dump = false;
        self.neighbours.forget_touched();
        self.fdb.forget_touched();
    }

    /// Forgets everything (lost notifications: a dump that misses an entry
    /// then leaves it unknown, never stale).
    pub fn reset(&mut self) {
        let overflow = self.overflow;
        *self = Cache::default();
        self.overflow_changed = overflow;
    }

    /// Forgets the entries of devices not in `watched`.
    fn retain_watched(&mut self, watched: &BTreeSet<u32>) {
        self.neighbours.retain(|(ifindex, _)| watched.contains(ifindex));
        self.fdb.retain(|(bridge, ..)| watched.contains(bridge));
    }

    /// The `devices` are no longer watched: their entries go, and the
    /// current dump's never come back.
    pub fn unwatch<'a>(&mut self, devices: impl IntoIterator<Item = &'a u32>) {
        let devices: BTreeSet<u32> = devices.into_iter().copied().collect();
        self.neighbours.retain(|(ifindex, _)| !devices.contains(ifindex));
        self.fdb.retain(|(bridge, ..)| !devices.contains(bridge));
        if self.dumping {
            self.dropped.extend(devices);
        }
    }

    /// A dump of the devices `watched` completed; `complete`: every entry
    /// of theirs fitted. The entries of other devices go.
    pub fn synced(&mut self, watched: &BTreeSet<u32>, complete: bool) {
        self.retain_watched(watched);
        self.overflow_changed = true;
        self.dumping = false;
        self.neighbours.forget_touched();
        self.fdb.forget_touched();
        self.overflow = !complete || self.overflow_in_dump;
        self.reseed |= self.overflow;
    }

    /// When the overflow may have changed since the last call: whether the
    /// watched devices have more entries than the cache keeps, and then the
    /// device with the most entries kept.
    pub fn take_overflow_change(&mut self) -> Option<Option<u32>> {
        std::mem::take(&mut self.overflow_changed).then(|| self.overflow())
    }

    fn overflow(&self) -> Option<u32> {
        if !self.overflow {
            return None;
        }
        let mut count: BTreeMap<u32, usize> = BTreeMap::new();
        for (ifindex, _) in self.neighbours.entries.keys() {
            *count.entry(*ifindex).or_default() += 1;
        }
        for (bridge, ..) in self.fdb.entries.keys() {
            *count.entry(*bridge).or_default() += 1;
        }
        count.into_iter().max_by_key(|(_, n)| *n).map(|(d, _)| d)
    }

    /// Whether a dump is wanted, once.
    pub fn take_reseed(&mut self) -> bool {
        std::mem::take(&mut self.reseed)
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

    /// A neighbour is unresolved once deleted, with its link-layer address
    /// (collected) or without it, or failed; not in any other state, and
    /// never a forwarding-database entry.
    #[test]
    fn a_deleted_or_failed_neighbour_is_unresolved() {
        use netlink_packet_route::AddressFamily;
        let address = IpAddr::from([192, 168, 1, 10]);
        let message = |family, state| {
            let mut m = NeighbourMessage::default();
            m.header.family = family;
            m.header.ifindex = 3;
            m.header.state = state;
            m.attributes = vec![
                NeighbourAttribute::Destination(NeighbourAddress::Inet([192, 168, 1, 10].into())),
                NeighbourAttribute::LinkLayerAddress(vec![2, 0, 0, 0, 0, 1]),
            ];
            m
        };
        let new = |state| Entry::unresolved(&RouteNetlinkMessage::NewNeighbour(message(AddressFamily::Inet, state)));
        let del = |family, state| Entry::unresolved(&RouteNetlinkMessage::DelNeighbour(message(family, state)));
        assert_eq!(new(NeighbourState::Failed), Some((3, address)));
        assert_eq!(new(NeighbourState::Stale), None);
        assert_eq!(del(AddressFamily::Inet, NeighbourState::Stale), Some((3, address)));
        assert_eq!(del(AddressFamily::Inet, NeighbourState::Failed), Some((3, address)));
        assert_eq!(del(AddressFamily::Bridge, NeighbourState::Stale), None);
        let mut bare = message(AddressFamily::Inet, NeighbourState::Failed);
        bare.attributes.pop();
        let bare = Entry::unresolved(&RouteNetlinkMessage::DelNeighbour(bare));
        assert_eq!(bare, Some((3, address)));
    }

    fn many(bridge: u32, n: u32) -> impl Iterator<Item = Entry> {
        (0..n).map(move |i| Entry::Fdb {
            bridge,
            port: 3,
            mac: i.to_be_bytes().to_vec(),
            vlan: 0,
        })
    }

    /// A cache filled by a dump of `entries`.
    fn dumped(entries: impl IntoIterator<Item = Entry>) -> Cache {
        let mut c = Cache::default();
        c.dump_begins();
        for e in entries {
            c.observe(e, false, true);
        }
        c.synced(&[2, 5].into(), true);
        c
    }

    /// A new link-layer address or another port retires; refreshes,
    /// deletions (ageing) and dumps do not; a deleted entry keeps its last
    /// value (FR-OFL-11); a notified unknown entry retires.
    #[test]
    fn moves_retire_and_ageing_does_not() {
        let mut c = dumped([neighbour(2, 1, 1)]);
        assert!(!c.observe(neighbour(2, 1, 1), false, false), "a refresh");
        assert!(c.observe(neighbour(2, 1, 9), false, false), "another address");
        assert!(!c.observe(neighbour(2, 1, 9), true, false), "a deletion");
        assert!(c.observe(neighbour(2, 1, 1), false, false), "back with another address");
        assert!(c.observe(fdb(3, 7), false, false), "an unknown entry");
        assert!(!c.observe(fdb(3, 7), true, false), "aged out");
        assert!(!c.observe(fdb(3, 7), false, false), "learnt again on the same port");
        assert!(c.observe(fdb(4, 7), false, false), "moved to another port");
        assert!(!c.observe(fdb(9, 8), true, false), "an unknown deletion");
        assert_eq!(c.len(), (1, 1));
    }

    /// A notification since a dump began is newer than
    /// the dump; a dump that finds another value than the cache's retires.
    #[test]
    fn a_dump_takes_only_what_no_notification_touched() {
        let mut c = dumped([fdb(3, 1), fdb(3, 2)]);
        c.dump_begins();
        assert!(c.observe(fdb(4, 1), false, false), "moved during the dump");
        assert!(!c.observe(fdb(3, 1), false, true), "the dump's older port is ignored");
        assert!(c.observe(fdb(4, 2), false, true), "the dump finds a move first");
        c.synced(&[5].into(), true);
        assert!(!c.observe(fdb(4, 1), false, false), "the cache kept the notified port");
        assert!(
            !c.observe(fdb(4, 2), false, false),
            "the notification of the move the dump found"
        );
    }

    /// A key notified during a dump stays newer than the
    /// dump after its entry's eviction; past the bound of such keys, a
    /// dump adds nothing the cache does not hold.
    #[test]
    fn a_dump_never_restores_an_evicted_notified_entry() {
        let mut c = dumped([fdb(3, 1)]);
        c.dump_begins();
        assert!(c.observe(fdb(4, 1), false, false), "moved during the dump");
        // Its entry evicted meanwhile.
        c.fdb.entries.clear();
        assert!(!c.observe(fdb(3, 1), false, true), "the dump's older port is ignored");
        assert_eq!(c.len().1, 0, "not restored");
        c.fdb.touched_full = true;
        assert!(
            !c.observe(fdb(3, 2), false, true),
            "an unsafe new dump entry is dropped"
        );
        assert_eq!(c.len().1, 0);
        c.synced(&[5].into(), true);
        assert!(c.observe(fdb(3, 1), false, false), "unknown again: retires");
        c.dump_begins();
        assert!(!c.observe(fdb(3, 2), false, true), "a new dump starts afresh");
        assert_eq!(c.len().1, 2);
    }

    /// A full cache evicts a chunk, the oldest deleted entries first; an
    /// evicted entry notified again retires; a live entry's eviction
    /// is an overflow until a dump fits, which asks for a dump.
    #[test]
    fn evictions_and_overflow() {
        let mut c = dumped(many(5, CAPACITY as u32));
        for e in many(5, EVICT as u32) {
            assert!(!c.observe(e, true, false), "aged out, kept");
        }
        c.observe(fdb(4, 1), false, false);
        assert_eq!(c.len().1, CAPACITY - EVICT + 1, "a chunk evicted at once");
        assert_eq!(c.take_overflow_change().flatten(), None, "only deleted entries went");
        assert!(!c.take_reseed());
        let old = many(5, 1).next().unwrap();
        assert!(c.observe(old, false, false), "evicted, back: retires");
        let mut c = dumped(many(5, CAPACITY as u32));
        c.observe(fdb(4, 1), false, false);
        assert_eq!(c.take_overflow_change().flatten(), Some(5), "a live entry went");
        assert!(c.take_reseed(), "a dump is wanted");
        c.dump_begins();
        c.synced(&[5].into(), false);
        assert_eq!(c.take_overflow_change().flatten(), Some(5), "a dump that did not fit");
        c.dump_begins();
        c.synced(&[5].into(), true);
        assert_eq!(c.take_overflow_change().flatten(), None, "a dump fitted");
    }

    /// A dump drops the devices no longer watched.
    #[test]
    fn a_dump_drops_unwatched_devices() {
        let mut c = dumped([neighbour(2, 1, 1), neighbour(7, 1, 1)]);
        assert_eq!(c.len(), (1, 0), "device 7 is not watched");
        c.dump_begins();
        c.synced(&[7].into(), true);
        assert_eq!(c.len(), (0, 0));
        assert!(c.observe(neighbour(2, 1, 1), false, false), "unknown again");
    }

    /// After lost notifications
    /// nothing stale stays known; the overflow's end is reported.
    #[test]
    fn a_reset_forgets_everything() {
        let mut c = dumped(many(5, CAPACITY as u32));
        c.observe(fdb(4, 1), false, false);
        assert_eq!(c.take_overflow_change(), Some(Some(5)));
        assert_eq!(c.take_overflow_change(), None, "reported once");
        c.reset();
        assert_eq!(c.take_overflow_change(), Some(None), "the overflow ended");
        assert!(c.observe(fdb(4, 1), false, false), "unknown again: retires");
    }

    /// A device dropped from the watched ones during a
    /// dump, then watched again, takes nothing from that dump.
    #[test]
    fn a_device_dropped_during_a_dump_takes_nothing_from_it() {
        let mut c = dumped([fdb(3, 1)]);
        c.dump_begins();
        c.unwatch(&[5]);
        assert_eq!(c.len().1, 0, "its entries went at once");
        assert!(!c.observe(fdb(3, 1), false, true), "the older dump's entry is dropped");
        assert_eq!(c.len().1, 0);
        c.synced(&[5].into(), true);
        c.dump_begins();
        assert!(!c.observe(fdb(3, 1), false, true), "a new dump fills again");
        assert_eq!(c.len().1, 1);
    }

    /// The live entries seen least recently go first, so
    /// that an active client stays.
    #[test]
    fn active_entries_stay() {
        let mut c = dumped(many(5, CAPACITY as u32));
        let first = many(5, 1).next().unwrap();
        c.observe(first.clone(), false, false);
        c.observe(fdb(4, 1), false, false);
        let Entry::Fdb { mac, .. } = first else { unreachable!() };
        assert!(c.fdb.entries.contains_key(&(5, mac, 0)), "seen last, kept");
        assert!(!c.fdb.entries.contains_key(&(5, 1u32.to_be_bytes().to_vec(), 0)));
    }
}
