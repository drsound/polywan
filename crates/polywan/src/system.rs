//! The observed system: links, addresses, routes and rules as the kernel
//! reports them through dumps and notifications (SPEC.md §12.2 Observer).
//! Only what PolyWAN needs is kept ([`Scope::keeps`]): every route of
//! PolyWAN's tables and of the tables of other software, the routes of
//! `main` that discovery, the VPN default, the local networks and the
//! detections read, and every rule.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Instant;

use netlink_packet_core::{NLM_F_APPEND, NLM_F_REPLACE};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use crate::model::Family;
use crate::netlink::msg::{ObservedAddress, ObservedLink, ObservedRoute, ObservedRule, TABLE_MAIN};
use crate::netlink::{Message, NexthopMessage};

/// A route's identity in the kernel: (family, table, destination, metric,
/// next hop, shape). Outside PolyWAN's tables, routes with the same
/// destination and metric coexist when their next hops differ: IPv6 keeps
/// the Router Advertisement default routes of every interface, `fe80::/64`
/// of every interface and routes using different nexthop objects; and when
/// their source prefix or TOS differ.
pub type RouteKey = (Family, u32, Option<(IpAddr, u8)>, u32, Via, Shape);

/// The selectors of a route besides its destination: a source
/// prefix and a TOS. PolyWAN's own routes have neither.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Shape {
    pub source: Option<(IpAddr, u8)>,
    pub tos: u8,
}

/// The next-hop part of a route's identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Via {
    /// PolyWAN's tables hold one route each (§4.3): a replacement changes the
    /// next hops of the same route.
    Table,
    /// A nexthop object (`RTA_NH_ID`).
    Object(u32),
    /// A single next hop: interface and gateway.
    Hop(u32, Option<IpAddr>),
    /// Several next hops, or none (unreachable, blackhole…).
    Other,
}

/// Which routes the model keeps.
#[derive(Clone, Debug, Default)]
pub struct Scope {
    /// PolyWAN's table ranges: the configured layout's, and for cleanup the
    /// installed one's too (IMPL-7).
    pub polywan_tables: Vec<std::ops::RangeInclusive<u32>>,
    /// The configured identities of the uplinks and downlinks, and the
    /// uplinks' devices in the view last resolved ([`Scope::resolve`]) by
    /// the identification's matcher (FR-DISC-1): routes of
    /// `main` with a gateway through an uplink are not kept, so that a
    /// router carrying a full routing table on its lines keeps its view
    /// small. An uplink in an identity conflict has no device here either.
    pub identities: Vec<(crate::identify::Block, crate::config::Identity)>,
    pub uplink_indexes: BTreeSet<u32>,
    /// The declared overlays' interface names and indexes: their routes of
    /// `main` are kept whatever their next hop, so that FR-KS-12 cuts the
    /// prefixes they carry out of the local networks.
    pub overlays: Vec<String>,
    pub overlay_indexes: BTreeSet<u32>,
    /// Every route of `main` (online `check-config`'s one-shot view, whose
    /// FR-POL-6 lists read the routes through uplinks).
    pub all_main: bool,
}

/// The `local` table, whose routes PolyWAN never reads.
const TABLE_LOCAL: u32 = 255;

impl Scope {
    pub fn is_polywan(&self, table: u32) -> bool {
        self.polywan_tables.iter().any(|t| t.contains(&table))
    }

    /// The scope of a configuration: its layout's tables and its uplinks'
    /// and downlinks' identities, not resolved yet.
    pub fn of(cfg: &crate::config::Resolved) -> Scope {
        Scope {
            polywan_tables: vec![crate::plan::Layout::of(cfg).tables()],
            identities: crate::identify::blocks(cfg),
            overlays: cfg.overlays.iter().map(|o| o.interface.clone()).collect(),
            ..Scope::default()
        }
    }

    /// Resolves the uplinks' identities and the overlays' names against
    /// `links`; whether the indexes changed, which calls for a re-read of
    /// `main`.
    pub fn resolve(&mut self, links: &BTreeMap<u32, ObservedLink>) -> bool {
        use crate::identify::{Block, Match};
        let (matched, _) = crate::identify::matches(self.identities.iter().map(|(b, i)| (*b, i)), links);
        let uplinks: BTreeSet<u32> = matched
            .iter()
            .filter_map(|(b, m)| match (b, m) {
                (Block::Uplink(_), Match::Device(d)) => Some(d.index),
                _ => None,
            })
            .collect();
        let overlays: BTreeSet<u32> = links
            .values()
            .filter(|l| self.overlays.contains(&l.name))
            .map(|l| l.index)
            .collect();
        let changed = uplinks != self.uplink_indexes || overlays != self.overlay_indexes;
        self.uplink_indexes = uplinks;
        self.overlay_indexes = overlays;
        changed
    }

    /// The routes the view keeps: those of PolyWAN's
    /// tables and of every table but `local` and `main` (overlays' own
    /// tables, other software's); of `main`, the default routes and those of
    /// `/1` or shorter (`/7` for IPv6) whatever their next hop (discovery,
    /// the VPN default, FR-ROUTE-10), the routes without a gateway (local
    /// networks, connected destinations), those through a nexthop object
    /// (whose gateway can change without a route notification), and those
    /// with a gateway towards global destinations not through an uplink
    /// (FR-KS-1's interfaces outside the kill switch), those through a
    /// declared overlay (FR-KS-12's cut), those with a TOS (FR-OFL-7's
    /// routing causes), and host routes through an uplink (FR-DISC-3's cold-start diagnostic
    /// offers the gateway of a VPN client's route to its server).
    pub fn keeps(&self, r: &ObservedRoute) -> bool {
        match r.table {
            TABLE_LOCAL => false,
            TABLE_MAIN => {
                self.all_main
                    || r.short()
                    || r.nexthop_id.is_some()
                    || r.nexthops.iter().all(|h| h.gateway.is_none())
                    || (crate::detect::global_prefix(r)
                        && r.nexthops.iter().all(|h| !self.uplink_indexes.contains(&h.ifindex)))
                    || r.nexthops.iter().any(|h| self.overlay_indexes.contains(&h.ifindex))
                    || r.tos != 0
                    || (r
                        .destination
                        .is_some_and(|(a, len)| len == crate::netlink::msg::host_len(a))
                        && r.nexthops.iter().any(|h| self.uplink_indexes.contains(&h.ifindex)))
            }
            _ => true,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct System {
    pub links: BTreeMap<u32, ObservedLink>,
    /// Keyed by (ifindex, address).
    pub addresses: BTreeMap<(u32, IpAddr), ObservedAddress>,
    pub routes: BTreeMap<RouteKey, ObservedRoute>,
    /// The gateways of every route read or notified, those of the routes
    /// the view does not keep included ([`Scope::keeps`]), by device. A
    /// deleted route's stays until the next full reading.
    pub gateways: BTreeSet<(u32, IpAddr)>,
    /// The keys of the routes with a TOS, kept with `routes` by the
    /// methods that change it: FR-OFL-7's check at every pass reads these
    /// instead of every route (a full table in another table holds 100 000).
    pub tos_routes: BTreeSet<RouteKey>,
    pub rules: Vec<ObservedRule>,
    /// Nexthop objects by id (FR-DISC-3).
    pub nexthops: BTreeMap<u32, NexthopMessage>,
    /// The VLANs of bridge ports and bridges, by index, from the bridge
    /// family's messages (FR-OFL-3).
    pub bridge_vlans: BTreeMap<u32, crate::netlink::msg::BridgeVlans>,
}

/// What a notification changed, for the consumers that react to events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Link(u32),
    Address(u32),
    Route { family: Family, table: u32, removed: bool },
    Rule { family: Family, removed: bool },
    Nexthop { removed: bool },
    None,
}

/// The smallest key of a family, table, destination and metric: `Via::Table`
/// and the default shape sort first, so that a range from it holds every
/// route of that destination and metric (and of the tables that follow).
fn first_key(family: Family, table: u32, destination: Option<(IpAddr, u8)>, metric: u32) -> RouteKey {
    (family, table, destination, metric, Via::Table, Shape::default())
}

fn route_key(scope: &Scope, r: &ObservedRoute) -> RouteKey {
    let shape = Shape {
        source: r.source_prefix,
        tos: r.tos,
    };
    let via = if scope.is_polywan(r.table) {
        Via::Table
    } else if let Some(id) = r.nexthop_id {
        Via::Object(id)
    } else if let [h] = r.nexthops.as_slice() {
        Via::Hop(h.ifindex, h.gateway)
    } else {
        Via::Other
    };
    (r.family, r.table, r.destination, r.metric, via, shape)
}

impl System {
    pub fn link_by_name(&self, name: &str) -> Option<&ObservedLink> {
        self.links.values().find(|l| l.name == name)
    }

    /// Applies a dumped or notified message, nexthop objects included.
    pub fn apply_message(&mut self, scope: &Scope, m: &Message) -> Change {
        match m {
            Message::Route(r) => self.apply(scope, r),
            Message::NewNexthop(n) => {
                self.nexthops.insert(n.id, n.clone());
                Change::Nexthop { removed: false }
            }
            Message::DelNexthop(n) => {
                self.nexthops.remove(&n.id);
                Change::Nexthop { removed: true }
            }
            Message::BridgeVlan(v) => {
                let entry = self.bridge_vlans.entry(v.index).or_default();
                let old = entry.clone();
                entry.apply(v);
                if *entry == old {
                    Change::None
                } else {
                    Change::Link(v.index)
                }
            }
            Message::GetNexthops | Message::Tc(_) => Change::None,
        }
    }

    /// Applies a dumped or notified route netlink message.
    pub fn apply(&mut self, scope: &Scope, m: &RouteNetlinkMessage) -> Change {
        match m {
            // The bridge's own messages about its ports (`AF_BRIDGE`, the
            // "master br0 state …" of `ip monitor`, sent on a port's
            // addition, removal and state changes) carry no link kind and
            // are no link's whole state: the device's own message
            // (`AF_UNSPEC`) follows every change PolyWAN observes. They do
            // carry the device's VLANs, which its bridge's eligibility reads
            // (FR-OFL-3): the bridge's VLAN API notifies an addition as
            // RTM_SETLINK and a deletion as RTM_DELLINK, each with the list
            // that remains, so the three are read alike. A
            // message listing none removes the entry only when it is a
            // deletion (the last VLAN gone, or the port leaving its
            // bridge); otherwise it is a driver's own message and changes
            // nothing (fail closed: a port left without VLANs forwards
            // nothing).
            RouteNetlinkMessage::NewLink(l) | RouteNetlinkMessage::SetLink(l) | RouteNetlinkMessage::DelLink(l)
                if l.header.interface_family == AddressFamily::Bridge =>
            {
                let i = l.header.index;
                let changed = match (crate::netlink::msg::BridgeVlans::parse(l), m) {
                    (Some(v), _) => self.bridge_vlans.insert(i, v.clone()) != Some(v),
                    (None, RouteNetlinkMessage::DelLink(_)) => self.bridge_vlans.remove(&i).is_some(),
                    (None, _) => false,
                };
                if changed { Change::Link(i) } else { Change::None }
            }
            // A wireless event (WEXT, `IFLA_WIRELESS`: a Wi-Fi scan's
            // results, an association's IEs) is no link's state: the kernel
            // sends it with the name, index, type and flags only, without
            // the addresses, MTU or link information (net/wireless/
            // wext-core.c, `rtnetlink_ifinfo_prep`). Taken as the link's
            // state it would drop the permanent address a `permanent_mac`
            // line is matched by, and its device's stack (2.0.0's issue
            // #29). The kernel notifies every change PolyWAN
            // observes (carrier, address, name) in the device's own
            // message.
            RouteNetlinkMessage::NewLink(l) if crate::netlink::msg::is_wireless_event(l) => Change::None,
            RouteNetlinkMessage::NewLink(l) => match ObservedLink::parse(l) {
                Some(l) => {
                    let i = l.index;
                    self.links.insert(i, l);
                    Change::Link(i)
                }
                None => Change::None,
            },
            RouteNetlinkMessage::DelLink(l) => {
                let i = l.header.index;
                self.links.remove(&i);
                self.bridge_vlans.remove(&i);
                self.addresses.retain(|(idx, _), _| *idx != i);
                Change::Link(i)
            }
            RouteNetlinkMessage::NewAddress(a) => match ObservedAddress::parse(a) {
                // The same address again: every Router Advertisement with
                // prefix information renews its lifetimes, and nothing that
                // PolyWAN observes changed.
                Some(a) if self.addresses.get(&(a.index, a.address)) == Some(&a) => Change::None,
                Some(a) => {
                    let i = a.index;
                    self.addresses.insert((i, a.address), a);
                    Change::Address(i)
                }
                None => Change::None,
            },
            RouteNetlinkMessage::DelAddress(a) => match ObservedAddress::parse(a) {
                Some(a) => {
                    self.addresses.remove(&(a.index, a.address));
                    Change::Address(a.index)
                }
                None => Change::None,
            },
            RouteNetlinkMessage::NewRoute(r) => {
                ObservedRoute::parse(r).map_or(Change::None, |r| self.apply_route(scope, r, false))
            }
            RouteNetlinkMessage::DelRoute(r) => {
                ObservedRoute::parse(r).map_or(Change::None, |r| self.apply_route(scope, r, true))
            }
            RouteNetlinkMessage::NewRule(r) => match ObservedRule::parse(r) {
                Some(r) => {
                    // The same rule arrives from a dump, from PolyWAN's own
                    // mutation and from its notification, with slightly
                    // different attributes: one entry per identity.
                    let family = r.family;
                    self.rules.retain(|o| !same_rule(o, &r));
                    self.rules.push(r);
                    Change::Rule { family, removed: false }
                }
                None => Change::None,
            },
            RouteNetlinkMessage::DelRule(r) => match ObservedRule::parse(r) {
                Some(r) => {
                    self.rules.retain(|o| !same_rule(o, &r));
                    Change::Rule {
                        family: r.family,
                        removed: true,
                    }
                }
                None => Change::None,
            },
            _ => Change::None,
        }
    }

    /// Applies a parsed route, dumped or notified: an addition, or a
    /// deletion when `deleted`.
    pub fn apply_route(&mut self, scope: &Scope, mut r: ObservedRoute, deleted: bool) -> Change {
        if !deleted {
            self.note_gateways(&r);
        }
        if !scope.keeps(&r) {
            return Change::None;
        }
        let (family, table) = (r.family, r.table);
        let key = route_key(scope, &r);
        if deleted {
            self.routes.remove(&key);
            self.tos_routes.remove(&key);
        } else {
            keep_expiry(self.routes.get(&key).and_then(|o| o.expires_at), &mut r);
            self.put_route(key, r);
        }
        Change::Route {
            family,
            table,
            removed: deleted,
        }
    }

    /// Replaces every route of a family and table with a fresh dump (the
    /// re-reads of §12.2).
    pub fn replace_table(&mut self, scope: &Scope, family: Family, table: u32, dump: &[RouteNetlinkMessage]) {
        let mut expiries: BTreeMap<RouteKey, Instant> = BTreeMap::new();
        self.routes.retain(|k, r| {
            let keep = !(k.0 == family && k.1 == table);
            if !keep && let Some(t) = r.expires_at {
                expiries.insert(*k, t);
            }
            keep
        });
        self.tos_routes.retain(|k| !(k.0 == family && k.1 == table));
        for m in dump {
            if let RouteNetlinkMessage::NewRoute(r) = m
                && let Some(mut r) = ObservedRoute::parse(r)
                && r.family == family
                && r.table == table
                && {
                    self.note_gateways(&r);
                    scope.keeps(&r)
                }
            {
                let key = route_key(scope, &r);
                keep_expiry(expiries.get(&key).copied(), &mut r);
                self.put_route(key, r);
            }
        }
    }

    /// Gives the routes of a new view, built from a full dump, the expiries
    /// that `old` knows and the dump showed as none (see [`keep_expiry`]).
    pub fn keep_expiries(&mut self, old: &System) {
        for (k, r) in &mut self.routes {
            keep_expiry(old.routes.get(k).and_then(|o| o.expires_at), r);
        }
    }

    /// Adds a route as a dump would.
    #[cfg(test)]
    pub fn insert_route(&mut self, scope: &Scope, r: ObservedRoute) {
        let key = route_key(scope, &r);
        self.put_route(key, r);
    }

    fn note_gateways(&mut self, r: &ObservedRoute) {
        for h in &r.nexthops {
            if let Some(g) = h.gateway {
                self.gateways.insert((h.ifindex, g));
            }
        }
    }

    /// Whether a route uses `neighbour`, a device and address, as its
    /// gateway: its own, or its nexthop object's, which the kernel does not
    /// always repeat on the route.
    pub fn is_gateway(&self, neighbour: &(u32, IpAddr)) -> bool {
        self.gateways.contains(neighbour)
            || self.nexthops.values().any(|n| {
                n.ifindex == Some(neighbour.0) && n.gateway == Some(neighbour.1) && !self.nexthop_users(n.id).is_empty()
            })
    }

    /// Stores a route, with the `tos_routes` index.
    fn put_route(&mut self, key: RouteKey, r: ObservedRoute) {
        if key.5.tos != 0 {
            self.tos_routes.insert(key);
        }
        self.routes.insert(key, r);
    }

    /// The table to re-read after a route notification that can leave a
    /// stale entry in the view, outside PolyWAN's tables (which hold one route
    /// each): a replacement when the view holds another route with the same
    /// destination and metric, which the kernel may have dropped without a
    /// deletion notification (in both families; replacing the route of the
    /// same identity is captured exactly by applying the notification); an
    /// append, which merges into an existing route; a deletion that matches
    /// no entry (one member of a multipath route). It must be evaluated
    /// against the view before the notification is applied.
    pub fn stale_after(&self, scope: &Scope, r: &ObservedRoute, deleted: bool, flags: u16) -> Option<(Family, u32)> {
        if scope.is_polywan(r.table) {
            return None;
        }
        let key = route_key(scope, r);
        let stale = if deleted {
            scope.keeps(r) && !self.routes.contains_key(&key)
        } else if flags & NLM_F_APPEND != 0 {
            scope.keeps(r)
        } else if flags & NLM_F_REPLACE != 0 {
            // The replaced route has the same destination and metric; only
            // an entry of the new route's identity is replaced exactly, and
            // only when the new route is kept.
            let kept = scope.keeps(r);
            // The routes of that destination and metric: a range of the
            // map, whose keys start with them (`Via::Table` and the default
            // shape sort first).
            self.routes
                .range(first_key(key.0, key.1, key.2, key.3)..)
                .take_while(|(k, _)| (k.0, k.1, k.2, k.3) == (key.0, key.1, key.2, key.3))
                .any(|(k, _)| k.5 == key.5 && (*k != key || !kept))
        } else {
            false
        };
        stale.then_some((r.family, r.table))
    }

    /// The family and table of every route of the view that uses a nexthop
    /// object, directly or through a group that the view knows contains it.
    pub fn nexthop_users(&self, id: u32) -> BTreeSet<(Family, u32)> {
        self.routes
            .values()
            .filter(|r| {
                r.nexthop_id
                    .is_some_and(|n| n == id || self.nexthops.get(&n).is_some_and(|g| g.group.contains(&id)))
            })
            .map(|r| (r.family, r.table))
            .collect()
    }

    /// The routes of one table, in key order.
    pub fn routes_in(&self, family: Family, table: u32) -> impl Iterator<Item = &ObservedRoute> {
        self.routes_in_tables(family, table..=table)
    }

    /// The routes of one table of a family with their keys, in key order.
    pub fn table_routes(&self, family: Family, table: u32) -> impl Iterator<Item = (&RouteKey, &ObservedRoute)> {
        self.routes
            .range(first_key(family, table, None, 0)..)
            .take_while(move |(k, _)| k.0 == family && k.1 == table)
    }

    /// The routes of a family's table `table` to exactly `destination` (a
    /// network address and its length), found by key.
    pub fn routes_to(
        &self,
        family: Family,
        table: u32,
        destination: (IpAddr, u8),
    ) -> impl Iterator<Item = &ObservedRoute> {
        self.routes
            .range(first_key(family, table, Some(destination), 0)..)
            .take_while(move |(k, _)| k.0 == family && k.1 == table && k.2 == Some(destination))
            .map(|(_, r)| r)
    }

    /// The routes of a family's tables `tables`, in key order: a range of
    /// the map, whose keys start with the family and the table, so that the
    /// other tables' routes cost nothing.
    pub fn routes_in_tables(
        &self,
        family: Family,
        tables: std::ops::RangeInclusive<u32>,
    ) -> impl Iterator<Item = &ObservedRoute> {
        let last = *tables.end();
        self.routes
            .range(first_key(family, *tables.start(), None, 0)..)
            .take_while(move |(k, _)| k.0 == family && k.1 <= last)
            .map(|(_, r)| r)
    }
}

/// `rta_expires` is 0 both for a route without expiry and within a clock
/// tick of its expiry: a route read again at that moment keeps the expiry
/// already known when it is due within a second (FR-DISC-5).
fn keep_expiry(old: Option<Instant>, new: &mut ObservedRoute) {
    if new.expires_at.is_none()
        && let Some(t) = old
        && t <= Instant::now() + std::time::Duration::from_secs(1)
    {
        new.expires_at = Some(t);
    }
}

/// Rule identity: the selectors and action PolyWAN's rules use, plus the
/// protocol; rules of other shapes are compared by their whole message.
fn same_rule(a: &ObservedRule, b: &ObservedRule) -> bool {
    match (&a.shape, &b.shape) {
        (Some(x), Some(y)) => a.family == b.family && a.priority == b.priority && a.protocol == b.protocol && x == y,
        _ => a.message == b.message,
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_route::AddressFamily;
    use netlink_packet_route::route::{RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteType};
    use netlink_packet_route::rule::RuleAttribute;

    use super::*;
    use crate::netlink::msg;
    use crate::plan::{Action, Rule, RuleKind};

    /// The bridge's messages about a port (`AF_BRIDGE`, no link kind)
    /// neither replace nor remove the port's link: a bond port stays a bond, a port leaving the
    /// bridge stays in the view.
    #[test]
    fn bridge_family_link_messages_leave_the_link_alone() {
        use netlink_packet_route::link::{InfoKind, LinkAttribute, LinkInfo, LinkMessage};
        let scope = Scope::default();
        let mut sys = System::default();
        let message = |family: AddressFamily, kind: bool| {
            let mut m = LinkMessage::default();
            m.header.index = 5;
            m.header.interface_family = family;
            m.attributes.push(LinkAttribute::IfName("bond0".into()));
            m.attributes.push(LinkAttribute::Controller(9));
            if kind {
                m.attributes
                    .push(LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::Bond)]));
            }
            m
        };
        let own = message(AddressFamily::Unspec, true);
        assert_eq!(sys.apply(&scope, &RouteNetlinkMessage::NewLink(own)), Change::Link(5));
        let bridge = message(AddressFamily::Bridge, false);
        assert_eq!(
            sys.apply(&scope, &RouteNetlinkMessage::NewLink(bridge.clone())),
            Change::None
        );
        assert_eq!(sys.links[&5].kind.as_deref(), Some("bond"));
        assert_eq!(sys.apply(&scope, &RouteNetlinkMessage::DelLink(bridge)), Change::None);
        assert!(sys.links.contains_key(&5));
    }

    /// A wireless event (WEXT: a scan's results) carries the name, index,
    /// type and flags without the addresses: it neither replaces the link
    /// (whose permanent address identifies a `permanent_mac` line) nor
    /// counts as a change (2.0.0's issue #29).
    #[test]
    fn a_wireless_event_leaves_the_link_alone() {
        use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkMessage, WirelessEvent};
        let scope = Scope::default();
        let mut sys = System::default();
        let mac = vec![0x02, 0, 0, 0, 0x01, 0];
        let mut full = LinkMessage::default();
        full.header.index = 7;
        full.header.flags = LinkFlags::Up | LinkFlags::LowerUp | LinkFlags::Running;
        full.attributes.push(LinkAttribute::IfName("wifi0".into()));
        full.attributes.push(LinkAttribute::Address(mac.clone()));
        full.attributes.push(LinkAttribute::PermAddress(mac.clone()));
        full.attributes.push(LinkAttribute::Mtu(1500));
        assert_eq!(sys.apply(&scope, &RouteNetlinkMessage::NewLink(full)), Change::Link(7));
        let before = sys.links[&7].clone();
        assert_eq!(before.permanent_address.as_deref(), Some(&mac[..]));
        // What `rtnetlink_ifinfo_prep` fills in, then the event (its flags
        // read at the event, sent later: never applied, even when they
        // differ).
        let scan = |index: u32, flags: LinkFlags| {
            let mut m = LinkMessage::default();
            m.header.index = index;
            m.header.flags = flags;
            m.attributes.push(LinkAttribute::IfName("wifi0".into()));
            let mut event = vec![16, 0, 0x19, 0x8b];
            event.resize(16, 0);
            m.attributes.push(LinkAttribute::Wireless(WirelessEvent::Other(event)));
            RouteNetlinkMessage::NewLink(m)
        };
        assert_eq!(
            sys.apply(&scope, &scan(7, LinkFlags::Up | LinkFlags::Running)),
            Change::None
        );
        assert_eq!(sys.links[&7], before, "the link as the device's own message gave it");
        // An index the view does not know: no link made of it.
        assert_eq!(sys.apply(&scope, &scan(9, LinkFlags::Up)), Change::None);
        assert!(!sys.links.contains_key(&9));
    }

    /// FR-OFL-3: the bridge family's VLANs of a device. Every message that
    /// lists them replaces them, whatever its type (the VLAN API notifies
    /// RTM_SETLINK and RTM_DELLINK); one listing none
    /// changes nothing unless it is a deletion; only a change re-plans.
    #[test]
    fn a_devices_bridge_vlans_follow_the_bridges_messages() {
        use crate::netlink::msg::BridgeVlans;
        use netlink_packet_route::link::{
            AfSpecBridge, BridgeVlanInfo, BridgeVlanInfoFlags as F, LinkAttribute, LinkMessage,
        };
        let scope = Scope::default();
        let mut sys = System::default();
        let message = |vlans: &[(F, u16)]| {
            let mut m = LinkMessage::default();
            m.header.index = 5;
            m.header.interface_family = AddressFamily::Bridge;
            if !vlans.is_empty() {
                m.attributes.push(LinkAttribute::AfSpecBridge(
                    vlans
                        .iter()
                        .map(|(flags, vid)| {
                            AfSpecBridge::VlanInfo(BridgeVlanInfo {
                                flags: *flags,
                                vid: *vid,
                            })
                        })
                        .collect(),
                ));
            }
            m
        };
        let pvid1 = (F::Pvid | F::Untagged, 1);
        // Proxmox's trunk: 1 untagged PVID, 2 to 4094 tagged (compressed).
        let trunk = [pvid1, (F::RangeBegin, 2), (F::RangeEnd, 4094)];
        let mut apply = |m: RouteNetlinkMessage| sys.apply(&scope, &m);
        assert_eq!(apply(RouteNetlinkMessage::NewLink(message(&trunk))), Change::Link(5));
        assert_eq!(
            apply(RouteNetlinkMessage::NewLink(message(&trunk))),
            Change::None,
            "unchanged"
        );
        assert_eq!(
            apply(RouteNetlinkMessage::NewLink(message(&[]))),
            Change::None,
            "a driver's own"
        );
        assert_eq!(
            apply(RouteNetlinkMessage::SetLink(message(&[pvid1, (F::empty(), 10)]))),
            Change::Link(5),
            "the VLAN API's addition"
        );
        assert_eq!(
            apply(RouteNetlinkMessage::DelLink(message(&[pvid1]))),
            Change::Link(5),
            "the VLAN API's deletion, with what remains"
        );
        assert_eq!(
            sys.bridge_vlans[&5],
            BridgeVlans {
                pvid: Some(1),
                tagged: vec![]
            }
        );
        sys.apply(&scope, &RouteNetlinkMessage::NewLink(message(&trunk)));
        assert!(sys.bridge_vlans[&5].sends_tagged(4094) && !sys.bridge_vlans[&5].sends_tagged(1));
        assert_eq!(
            sys.apply(&scope, &RouteNetlinkMessage::DelLink(message(&[]))),
            Change::Link(5),
            "the last VLAN gone, or the port gone"
        );
        assert!(sys.bridge_vlans.is_empty());
    }

    /// A raw VLAN notification as the kernel sends it (`br_vlan_notify`):
    /// a `br_vlan_msg`, then per entry a nested `BRIDGE_VLANDB_ENTRY` with
    /// its information, its range when it has one, and its state.
    fn vlan_notification(kind: u16, index: u32, entries: &[(u16, u16, Option<u16>)]) -> Message {
        let attr = |kind: u16, value: &[u8]| {
            let mut v = u16::try_from(4 + value.len()).unwrap().to_ne_bytes().to_vec();
            v.extend_from_slice(&kind.to_ne_bytes());
            v.extend_from_slice(value);
            while !v.len().is_multiple_of(4) {
                v.push(0);
            }
            v
        };
        let mut p = vec![7u8, 0, 0, 0];
        p.extend_from_slice(&index.to_ne_bytes());
        for (flags, vid, range) in entries {
            let mut info = flags.to_ne_bytes().to_vec();
            info.extend_from_slice(&vid.to_ne_bytes());
            let mut nested = attr(1, &info);
            if let Some(r) = range {
                nested.extend(attr(2, &r.to_ne_bytes()));
            }
            nested.extend(attr(3, &[3]));
            p.extend(attr(1 | 0x8000, &nested));
        }
        let mut header = netlink_packet_core::NetlinkHeader::default();
        header.message_type = kind;
        <Message as netlink_packet_core::NetlinkDeserializable>::deserialize(&header, &p).unwrap()
    }

    /// The VLAN notifications keep a device's VLANs
    /// (as measured on 7.1: a default PVID's change notifies the bridge's
    /// new PVID alone, a state change the port's entry with its flags): a
    /// flagged entry sets the PVID, an unflagged one at the PVID clears it,
    /// a range covering it further in (an option change) keeps it, a
    /// deletion removes VLANs; an option change alone changes nothing the
    /// view holds.
    #[test]
    fn a_devices_bridge_vlans_follow_the_vlan_notifications() {
        use crate::netlink::msg::{BridgeVlans, RTM_DELVLAN, RTM_NEWVLAN};
        const PVID: u16 = 2;
        const UNTAGGED: u16 = 4;
        let scope = Scope::default();
        let mut sys = System::default();
        let mut apply = |m: Message| sys.apply_message(&scope, &m);
        // The bridge's default PVID moved from 1 to 30.
        assert_eq!(
            apply(vlan_notification(RTM_NEWVLAN, 5, &[(PVID | UNTAGGED, 30, None)])),
            Change::Link(5)
        );
        // A port with 1 untagged PVID gains 2 to 4094 tagged, in two parts.
        apply(vlan_notification(RTM_NEWVLAN, 6, &[(PVID | UNTAGGED, 1, None)]));
        apply(vlan_notification(RTM_NEWVLAN, 6, &[(0, 2, Some(29))]));
        apply(vlan_notification(RTM_NEWVLAN, 6, &[(0, 30, Some(4094))]));
        assert_eq!(
            apply(vlan_notification(RTM_NEWVLAN, 6, &[(0, 30, None)])),
            Change::None,
            "VLAN 30 blocked: its options only"
        );
        let v = |sys: &System, i| sys.bridge_vlans[&i].clone();
        assert_eq!(
            v(&sys, 5),
            BridgeVlans {
                pvid: Some(30),
                tagged: vec![]
            }
        );
        assert_eq!(
            v(&sys, 6),
            BridgeVlans {
                pvid: Some(1),
                tagged: vec![(2, 4094)]
            }
        );
        let mut apply = |m: Message| sys.apply_message(&scope, &m);
        // VLAN 41 deleted, 30 made untagged.
        apply(vlan_notification(RTM_DELVLAN, 6, &[(0, 41, None)]));
        apply(vlan_notification(RTM_NEWVLAN, 6, &[(UNTAGGED, 30, None)]));
        assert_eq!(v(&sys, 6).tagged, vec![(2, 29), (31, 40), (42, 4094)]);
        // An option range from 1 that starts at the PVID carries its flag
        // and no range; one covering it further in keeps it.
        let mut apply = |m: Message| sys.apply_message(&scope, &m);
        apply(vlan_notification(RTM_NEWVLAN, 5, &[(UNTAGGED, 20, Some(40))]));
        assert_eq!(v(&sys, 5).pvid, Some(30), "kept");
        let mut apply = |m: Message| sys.apply_message(&scope, &m);
        // 30 re-added without the PVID flag: the bridge has none.
        apply(vlan_notification(RTM_NEWVLAN, 5, &[(UNTAGGED, 30, None)]));
        assert_eq!(v(&sys, 5).pvid, None);
        let mut apply = |m: Message| sys.apply_message(&scope, &m);
        apply(vlan_notification(RTM_DELVLAN, 6, &[(0, 1, None)]));
        assert_eq!(v(&sys, 6).pvid, None, "the PVID deleted");
        // A dump's list compares equal with one built from notifications.
        let mut d = BridgeVlans {
            pvid: None,
            tagged: vec![(2, 29), (31, 40), (42, 4094)],
        };
        d.apply(&crate::netlink::msg::BridgeVlanMessage {
            index: 6,
            deleted: false,
            entries: vec![crate::netlink::msg::VlanEntry {
                first: 30,
                last: 30,
                pvid: false,
                untagged: false,
            }],
        });
        assert_eq!(d.tagged, vec![(2, 40), (42, 4094)]);
    }

    #[test]
    fn a_rule_is_kept_once_whatever_its_source() {
        let scope = Scope {
            polywan_tables: std::iter::once(1000..=1191).collect(),
            ..Default::default()
        };
        let rule = Rule {
            family: Family::V4,
            priority: 1602,
            selector: Default::default(),
            action: Action::Lookup(1000),
            kind: RuleKind::Balance,
        };
        let ours = msg::rule_message(&rule, 249);
        // The kernel's notification carries attributes PolyWAN did not send.
        let mut notified = ours.clone();
        notified.attributes.push(RuleAttribute::SuppressPrefixLen(u32::MAX));
        let mut s = System::default();
        s.apply(&scope, &RouteNetlinkMessage::NewRule(ours.clone()));
        s.apply(&scope, &RouteNetlinkMessage::NewRule(notified.clone()));
        assert_eq!(s.rules.len(), 1);
        s.apply(&scope, &RouteNetlinkMessage::DelRule(notified));
        assert!(s.rules.is_empty(), "a third-party deletion removes it");
    }

    fn scope() -> Scope {
        Scope {
            polywan_tables: std::iter::once(1000..=1191).collect(),
            ..Default::default()
        }
    }

    /// A route message as the kernel notifies it.
    fn route(table: u32, ifindex: u32, gw: &str, metric: u32) -> RouteMessage {
        let mut m = RouteMessage::default();
        m.header.address_family = AddressFamily::Inet6;
        m.header.table = RouteHeader::RT_TABLE_UNSPEC;
        m.header.kind = RouteType::Unicast;
        m.header.protocol = RouteProtocol::Ra;
        m.attributes.push(RouteAttribute::Table(table));
        m.attributes.push(RouteAttribute::Priority(metric));
        m.attributes
            .push(RouteAttribute::Gateway(gw.parse::<IpAddr>().unwrap().into()));
        m.attributes.push(RouteAttribute::Oif(ifindex));
        m
    }

    /// An IPv4 route of `table` to `dst` (`None`: default) through
    /// `ifindex`, with a gateway when given.
    fn route4(table: u32, dst: Option<&str>, ifindex: u32, gw: Option<&str>) -> RouteMessage {
        let mut m = RouteMessage::default();
        m.header.address_family = AddressFamily::Inet;
        m.header.table = RouteHeader::RT_TABLE_UNSPEC;
        m.header.kind = RouteType::Unicast;
        m.header.protocol = RouteProtocol::Static;
        m.attributes.push(RouteAttribute::Table(table));
        if let Some(d) = dst {
            let n: ipnet::IpNet = d.parse().unwrap();
            m.header.destination_prefix_length = n.prefix_len();
            m.attributes.push(RouteAttribute::Destination(n.addr().into()));
        }
        if let Some(g) = gw {
            m.attributes
                .push(RouteAttribute::Gateway(g.parse::<IpAddr>().unwrap().into()));
        }
        m.attributes.push(RouteAttribute::Oif(ifindex));
        m
    }

    #[test]
    fn the_scope_keeps_what_overlays_and_the_vpn_default_read() {
        // Uplink wana is ifindex 5, tun0 is 7.
        let links: BTreeMap<u32, ObservedLink> = [(5, "wana"), (7, "tun0")]
            .into_iter()
            .map(|(i, n)| {
                let l = ObservedLink {
                    index: i,
                    name: n.into(),
                    up: true,
                    lower_up: true,
                    point_to_point: false,
                    kind: None,
                    ppp: false,
                    mtu: None,
                    stack: Default::default(),
                    permanent_address: None,
                };
                (i, l)
            })
            .collect();
        let mut scope = Scope {
            identities: vec![(
                crate::identify::Block::Uplink(crate::model::UplinkId::new(1).unwrap()),
                crate::config::Identity::Interface("wana".into()),
            )],
            ..scope()
        };
        assert!(scope.resolve(&links), "the first resolution changes the indexes");
        assert!(!scope.resolve(&links), "an unchanged one does not");
        let keeps = |scope: &Scope, m: RouteMessage| scope.keeps(&ObservedRoute::parse(&m).unwrap());
        let main = TABLE_MAIN;
        assert!(
            keeps(&scope, route4(main, None, 5, Some("192.0.2.1"))),
            "a default through an uplink"
        );
        assert!(
            keeps(&scope, route4(main, Some("0.0.0.0/1"), 7, Some("10.8.0.1"))),
            "a VPN split"
        );
        assert!(
            keeps(&scope, route4(main, Some("128.0.0.0/1"), 5, Some("192.0.2.1"))),
            "a split through an uplink"
        );
        assert!(
            keeps(&scope, route4(main, Some("192.168.1.0/24"), 5, None)),
            "a connected route"
        );
        assert!(
            !keeps(&scope, route4(main, Some("198.51.100.0/24"), 5, Some("192.0.2.1"))),
            "a gateway route through an uplink: a full table on the lines stays out"
        );
        assert!(
            keeps(&scope, route4(main, Some("198.51.100.7/32"), 5, Some("192.0.2.1"))),
            "a host route through an uplink: a VPN client's route to its server (FR-DISC-3)"
        );
        assert!(
            keeps(&scope, route4(main, Some("198.51.100.0/24"), 7, Some("10.8.0.1"))),
            "a global destination through another interface (FR-KS-1)"
        );
        assert!(
            !keeps(&scope, route4(main, Some("10.20.0.0/16"), 7, Some("10.8.0.1"))),
            "a private destination through another interface"
        );
        // tun0 declared as an overlay: its gateway routes are kept (FR-KS-12).
        let mut declared = Scope {
            overlays: vec!["tun0".into()],
            ..scope.clone()
        };
        assert!(declared.resolve(&links), "the overlay's index is new");
        assert!(
            keeps(&declared, route4(main, Some("10.20.0.0/16"), 7, Some("10.8.0.1"))),
            "a private destination through a declared overlay"
        );
        let mut tos = route4(main, Some("198.51.100.0/24"), 5, Some("192.0.2.1"));
        tos.header.tos = 0x10;
        assert!(keeps(&scope, tos), "a route with a TOS (FR-OFL-7)");
        let mut object = route4(main, Some("198.51.100.0/24"), 5, Some("192.0.2.1"));
        object.attributes.push(RouteAttribute::NhId(4));
        assert!(keeps(&scope, object), "a route through a nexthop object");
        assert!(
            keeps(&scope, route4(51820, Some("10.0.0.0/8"), 9, Some("10.9.0.1"))),
            "another table"
        );
        assert!(
            !keeps(&scope, route4(255, Some("192.168.1.1/32"), 5, None)),
            "the local table"
        );
        let all = Scope {
            all_main: true,
            ..scope.clone()
        };
        assert!(
            keeps(&all, route4(main, Some("198.51.100.0/24"), 5, Some("192.0.2.1"))),
            "check-config's view"
        );
        // The gateways of the routes it does not keep are remembered
        // (FR-OFL-12), until the next full reading.
        let mut view = System::default();
        let private = route4(main, Some("10.20.0.0/16"), 7, Some("192.168.1.2"));
        let gateway = (7, "192.168.1.2".parse().unwrap());
        view.apply(&scope, &RouteNetlinkMessage::NewRoute(private.clone()));
        assert!(view.routes.is_empty() && view.is_gateway(&gateway));
        view.apply(&scope, &RouteNetlinkMessage::DelRoute(private));
        assert!(view.is_gateway(&gateway) && !view.is_gateway(&(8, gateway.1)));
        // The uplink renamed away: its gateway routes are now kept.
        let renamed: BTreeMap<u32, ObservedLink> = links
            .into_iter()
            .map(|(i, mut l)| {
                if i == 5 {
                    l.name = "old".into();
                }
                (i, l)
            })
            .collect();
        assert!(scope.resolve(&renamed));
        assert!(keeps(
            &scope,
            route4(main, Some("198.51.100.0/24"), 5, Some("192.0.2.1"))
        ));
    }

    #[test]
    fn routes_that_differ_in_tos_or_source_prefix_coexist() {
        // A TOS or a source prefix makes another route.
        let scope = scope();
        let plain = route4(51820, Some("10.0.0.0/8"), 9, Some("10.9.0.1"));
        let mut tos = plain.clone();
        tos.header.tos = 8;
        let mut source = plain.clone();
        source.header.address_family = AddressFamily::Inet;
        source.header.source_prefix_length = 24;
        source
            .attributes
            .push(RouteAttribute::Source("192.168.7.0".parse::<IpAddr>().unwrap().into()));
        let mut s = System::default();
        for m in [&plain, &tos, &source] {
            s.apply(&scope, &RouteNetlinkMessage::NewRoute(m.clone()));
        }
        assert_eq!(s.routes_in(Family::V4, 51820).count(), 3);
        let parsed = ObservedRoute::parse(&source).unwrap();
        assert_eq!(parsed.source_prefix, Some(("192.168.7.0".parse().unwrap(), 24)));
        // Replacing the TOS sibling with another next hop drops only an
        // entry of its own shape.
        let mut replaced = tos.clone();
        replaced.attributes.retain(|a| !matches!(a, RouteAttribute::Oif(_)));
        replaced.attributes.push(RouteAttribute::Oif(10));
        let r = ObservedRoute::parse(&replaced).unwrap();
        assert_eq!(s.stale_after(&scope, &r, false, 0x100), Some((Family::V4, 51820)));
        let mut other_tos = replaced.clone();
        other_tos.header.tos = 16;
        let r = ObservedRoute::parse(&other_tos).unwrap();
        assert_eq!(
            s.stale_after(&scope, &r, false, 0x100),
            None,
            "no route of that shape to replace"
        );
        // The TOS index follows the routes (FR-OFL-7's check reads it).
        let tos_keys = |s: &System| s.tos_routes.iter().map(|k| k.5.tos).collect::<Vec<_>>();
        assert_eq!(tos_keys(&s), [8]);
        assert_eq!(s.table_routes(Family::V4, 51820).count(), 3);
        assert_eq!(s.table_routes(Family::V4, 51821).count(), 0);
        s.apply(&scope, &RouteNetlinkMessage::DelRoute(tos.clone()));
        assert_eq!(
            s.routes_in(Family::V4, 51820).count(),
            2,
            "the deletion matches its shape only"
        );
        assert!(s.tos_routes.is_empty());
        // A re-read replaces the table's entries in the index too.
        s.replace_table(&scope, Family::V4, 51820, &[RouteNetlinkMessage::NewRoute(other_tos)]);
        assert_eq!(tos_keys(&s), [16]);
        s.replace_table(&scope, Family::V4, 51820, &[RouteNetlinkMessage::NewRoute(plain)]);
        assert!(s.tos_routes.is_empty());
        assert_eq!(s.routes.len(), 1);
    }

    #[test]
    fn routes_with_the_same_destination_and_metric_coexist_outside_polywan_tables() {
        let scope = scope();
        let mut s = System::default();
        // RA default routes of two uplinks: same destination, metric and
        // link-local gateway (S1, AS-28).
        s.apply(&scope, &RouteNetlinkMessage::NewRoute(route(254, 5, "fe80::1", 1024)));
        s.apply(&scope, &RouteNetlinkMessage::NewRoute(route(254, 6, "fe80::1", 1024)));
        assert_eq!(s.routes_in(Family::V6, 254).count(), 2);
        s.apply(&scope, &RouteNetlinkMessage::DelRoute(route(254, 5, "fe80::1", 1024)));
        let left: Vec<u32> = s.routes_in(Family::V6, 254).map(|r| r.nexthops[0].ifindex).collect();
        assert_eq!(left, [6]);
        // PolyWAN's tables hold one route: a replacement replaces it.
        s.apply(&scope, &RouteNetlinkMessage::NewRoute(route(1001, 5, "fe80::1", 100)));
        s.apply(&scope, &RouteNetlinkMessage::NewRoute(route(1001, 6, "fe80::2", 100)));
        let polywan: Vec<u32> = s.routes_in(Family::V6, 1001).map(|r| r.nexthops[0].ifindex).collect();
        assert_eq!(polywan, [6]);
    }

    #[test]
    fn an_expiry_about_to_pass_survives_a_read_that_shows_none() {
        let scope = scope();
        let m = route(254, 5, "fe80::1", 1024);
        let mut s = System::default();
        s.apply(&scope, &RouteNetlinkMessage::NewRoute(m.clone()));
        let soon = std::time::Instant::now() + std::time::Duration::from_millis(5);
        s.routes.values_mut().for_each(|r| r.expires_at = Some(soon));
        // Read again within a tick of the expiry: rta_expires 0.
        s.replace_table(&scope, Family::V6, 254, &[RouteNetlinkMessage::NewRoute(m.clone())]);
        assert_eq!(s.routes.values().next().unwrap().expires_at, Some(soon));
        // A distant expiry is not kept: the route lost its expiry.
        let later = std::time::Instant::now() + std::time::Duration::from_secs(60);
        s.routes.values_mut().for_each(|r| r.expires_at = Some(later));
        s.apply(&scope, &RouteNetlinkMessage::NewRoute(m));
        assert_eq!(s.routes.values().next().unwrap().expires_at, None);
    }

    #[test]
    fn replacements_appends_and_unmatched_deletions_call_for_a_reread() {
        let scope = scope();
        let mut s = System::default();
        let stale = |s: &System, m: RouteMessage, deleted: bool, flags: u16| {
            s.stale_after(&scope, &ObservedRoute::parse(&m).unwrap(), deleted, flags)
        };
        let a = route(254, 5, "fe80::1", 1024);
        assert_eq!(stale(&s, a.clone(), false, 0x600), None, "a plain addition");
        s.apply(&scope, &RouteNetlinkMessage::NewRoute(a.clone()));
        // The kernel replaced the first route with that metric, whatever
        // its interface, without notifying its removal.
        let replaced = route(254, 6, "fe80::5", 1024);
        assert_eq!(stale(&s, replaced.clone(), false, 0x100), Some((Family::V6, 254)));
        // The only route with that metric is the one replaced.
        assert_eq!(stale(&s, a.clone(), false, 0x100), None, "the same route replaced");
        assert_eq!(
            stale(&s, route(254, 6, "fe80::5", 512), false, 0x100),
            None,
            "another metric"
        );
        assert_eq!(stale(&s, replaced, false, 0x800), Some((Family::V6, 254)));
        assert_eq!(stale(&s, a, true, 0), None, "a known deletion");
        let unknown = route(254, 7, "fe80::1", 1024);
        assert_eq!(stale(&s, unknown, true, 0), Some((Family::V6, 254)));
        // PolyWAN's own tables and tables outside the scope never need it.
        assert_eq!(stale(&s, route(1000, 6, "fe80::5", 100), false, 0x100), None);
        assert_eq!(stale(&s, route(300, 6, "fe80::5", 1024), false, 0x100), None);
    }

    #[test]
    fn a_new_view_keeps_an_expiry_due_within_a_second() {
        let scope = scope();
        let soon = std::time::Instant::now() + std::time::Duration::from_millis(300);
        let later = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut old = System::default();
        let mut new = System::default();
        for (ifindex, expiry) in [(5, soon), (6, later)] {
            let m = route(254, ifindex, "fe80::1", 1024);
            let mut r = ObservedRoute::parse(&m).unwrap();
            new.insert_route(&scope, r.clone());
            r.expires_at = Some(expiry);
            old.insert_route(&scope, r);
        }
        new.keep_expiries(&old);
        let expiries: Vec<_> = new.routes.values().map(|r| r.expires_at).collect();
        // A dump within the last clock tick shows no expiry; one that shows
        // none a minute before the known expiry is a refresh without one.
        assert_eq!(expiries, [Some(soon), None]);
    }

    #[test]
    fn the_first_key_sorts_before_every_route_of_its_destination() {
        let d = Some(("10.0.0.0".parse().unwrap(), 8));
        let first = first_key(Family::V4, 100, d, 5);
        let shapes = [
            Shape::default(),
            Shape {
                source: Some(("0.0.0.0".parse().unwrap(), 0)),
                tos: 0,
            },
            Shape { source: None, tos: 1 },
        ];
        for via in [Via::Table, Via::Object(0), Via::Hop(0, None), Via::Other] {
            for shape in shapes {
                assert!(first <= (Family::V4, 100, d, 5, via, shape), "{via:?} {shape:?}");
            }
        }
        assert!(first_key(Family::V4, 100, None, 0) <= first, "the table's first key");
    }

    #[test]
    fn the_users_of_a_nexthop_object_include_its_groups_routes() {
        let scope = scope();
        let mut s = System::default();
        let mut direct = route(254, 5, "fe80::1", 1024);
        direct.attributes.push(RouteAttribute::NhId(10));
        let mut grouped = route(254, 6, "fe80::2", 1024);
        grouped.attributes.push(RouteAttribute::NhId(20));
        grouped.header.address_family = AddressFamily::Inet;
        grouped.attributes.retain(|a| !matches!(a, RouteAttribute::Gateway(_)));
        s.apply(&scope, &RouteNetlinkMessage::NewRoute(direct));
        s.apply(&scope, &RouteNetlinkMessage::NewRoute(grouped));
        s.nexthops.insert(
            20,
            NexthopMessage {
                id: 20,
                group: vec![10, 11],
                ..NexthopMessage::default()
            },
        );
        assert_eq!(
            s.nexthop_users(10).into_iter().collect::<Vec<_>>(),
            [(Family::V4, 254), (Family::V6, 254)]
        );
        assert_eq!(s.nexthop_users(11).into_iter().collect::<Vec<_>>(), [(Family::V4, 254)]);
        assert!(s.nexthop_users(12).is_empty());
    }
}
