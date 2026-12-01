//! Uplink discovery (SPEC.md §5.1): readiness, local addresses, source and
//! next hop of every configured path, derived from the observed system.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use netlink_packet_route::route::RouteProtocol;

use crate::config::{AutoOr, PathSettings, Resolved, ResolvedUplink};
use crate::health::Reason;
use crate::identify::{Block, Identification};
use crate::model::{Family, PathKey, UplinkId};
use crate::netlink::NexthopMessage;
use crate::netlink::msg::{ObservedAddress, ObservedRoute, TABLE_MAIN, host_len};
use crate::plan::ReadyPath;
use crate::state::{Holder, HoldersRecord, Kind, Prefix, Reachability};
use crate::system::System;

/// The discovered state of one path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Discovered {
    /// The interface index, when the interface exists (FR-DISC-1).
    pub ifindex: Option<u32>,
    /// `Ok` when the path is ready; otherwise the reason it is not.
    pub ready: Result<ReadyPath, Reason>,
    /// Local addresses (FR-DISC-2), each with a source rule and a guard.
    pub local_addresses: BTreeSet<IpAddr>,
    /// `gateway = "auto"` needs a gateway and none is discovered on the
    /// interface, which is up with carrier, whatever the readiness reason
    /// (FR-SYS-3: without Router Advertisements an IPv6 uplink lacks its
    /// address too).
    pub gateway_missing: bool,
    /// No usable gateway, and a default route through a nexthop group uses
    /// the interface: groups are not used, a static gateway is recommended
    /// (FR-DISC-3).
    pub group_only: bool,
    /// The path's next hop is discovered (`gateway = "auto"`, other than an
    /// IPv4 point-to-point interface's): gateway retention applies
    /// (FR-DISC-3).
    pub automatic: bool,
    /// The source address chosen, with its prefix length, whether or not
    /// a gateway is found: gateway retention compares it with the one its
    /// last gateway was learnt with (FR-DISC-3).
    pub source: Option<Prefix>,
    /// The VPN-type interface beside which the gateway is retained
    /// (FR-DISC-3), set by [`retain::Memory::apply`].
    pub retained: Option<String>,
    /// The default route an automatic gateway was found in, as
    /// [`last_gateway`] needs it: whether a Router Advertisement gave it,
    /// and its kernel expiry.
    pub route: Option<ChosenRoute>,
    /// With the carrier lost and nothing else failing (FR-HEALTH-3's
    /// roaming hold): the path's values as discovery finds them when the
    /// flags the carrier loss sets on its routes (`linkdown`, `dead`) are
    /// ignored, or a retained gateway's ([`retain::Memory::apply`]); also
    /// once the carrier is back while the view still holds the flags (a
    /// loss of carrier until its re-read). `None` otherwise: a ready path,
    /// a link set down, another condition failing.
    pub carrier_only: Option<ReadyPath>,
    /// What the gateway of the path's values (ready, or `carrier_only`)
    /// rests on, as discovery found it: FR-HEALTH-3's continuity follows
    /// this route, not only the gateway's address.
    pub support: Option<Support>,
    /// The link is set up and only its carrier is missing (or its return
    /// not re-read yet): the one readiness failure a roaming hold or a
    /// retained gateway's values without the carrier may rest on.
    pub carrier_alone: bool,
}

impl Discovered {
    /// The same values but for the default route's expiry: a Router
    /// Advertisement that refreshes its lifetime, or a re-read that
    /// computes it again from the kernel's remaining ticks, changes nothing
    /// discovery found (FR-DISC-7). The expiry itself is read where it is
    /// used: by [`last_gateway`] at every pass, by the route expiry timer
    /// from the view.
    pub fn same_values(&self, other: &Discovered) -> bool {
        let without_expiry = |d: &Discovered| Discovered {
            route: d.route.map(|r| ChosenRoute { expires_at: None, ..r }),
            ..d.clone()
        };
        without_expiry(self) == without_expiry(other)
    }
}

/// The route a path's gateway rests on (FR-HEALTH-3): the default route it
/// was found in, by table, metric and nexthop object (Codex PK12B-C19:
/// two objects can give the same gateway), or a static gateway's covering
/// connected route; none for an on-link static gateway, a point-to-point
/// line or a retained gateway (whose basis retention checks).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Support {
    Default {
        table: u32,
        metric: u32,
        nexthop: Option<u32>,
    },
    Connected {
        network: IpAddr,
        len: u8,
    },
}

/// What [`last_gateway`] reads of the default route discovery chose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChosenRoute {
    pub advertised: bool,
    pub expires_at: Option<std::time::Instant>,
}

/// The holder of each local address (FR-DISC-2): the uplink whose ready
/// path had it first, kept while that path still has it, whatever its
/// readiness, and dropped when the address leaves it. An address in the
/// local sets of several paths stays with its holder; the other paths are
/// not ready (`address_conflict`). Kept in the runtime directory's holders
/// record for this boot, by uplink name, so that a restart keeps the
/// incumbent; `--reset-state` removes it, `cleanup` keeps it (its names
/// are checked against the configuration).
#[derive(Debug, Default)]
pub struct Holders {
    by_address: BTreeMap<IpAddr, String>,
    /// The record lags the map (a write failed): written again at the
    /// next update.
    unsaved: bool,
    /// The record's path and the boot's identifier, when it is written.
    record: Option<(PathBuf, String)>,
}

/// The holders record's name in the runtime directory.
pub const HOLDERS_RECORD: &str = "holders";

impl Holders {
    /// The holders this boot's earlier runs recorded in `runtime_dir`,
    /// recorded there from now on; a record of another boot, or one that
    /// cannot be read, is ignored (the first declared uplink then wins a
    /// conflict).
    pub fn load(runtime_dir: &Path, boot_id: &str) -> Holders {
        Holders {
            record: Some((runtime_dir.join(HOLDERS_RECORD), boot_id.to_owned())),
            ..Holders::read(runtime_dir, boot_id)
        }
    }

    /// The holders recorded, never written (online `check-config`).
    pub fn read(runtime_dir: &Path, boot_id: &str) -> Holders {
        let path = runtime_dir.join(HOLDERS_RECORD);
        let by_address = match crate::state::file::read_current::<HoldersRecord>(&path, Kind::Holders) {
            Ok(Some(r)) if r.boot_id == boot_id => r.holders.into_iter().map(|h| (h.address, h.uplink)).collect(),
            Ok(_) => BTreeMap::new(),
            Err(e) => {
                tracing::debug!("{e}");
                BTreeMap::new()
            }
        };
        Holders {
            by_address,
            unsaved: false,
            record: None,
        }
    }

    /// The configured uplink holding `address`.
    fn holder(&self, config: &Resolved, address: IpAddr) -> Option<UplinkId> {
        let name = self.by_address.get(&address)?;
        config.uplinks.iter().find(|u| &u.name == name).map(|u| u.id)
    }

    /// Updates the holders from a pass's discovery (FR-DISC-2): a holder
    /// whose path still has its address keeps it; a ready path acquires
    /// its addresses that no one holds.
    pub fn update(&mut self, config: &Resolved, discovered: &BTreeMap<PathKey, Discovered>) {
        let path_has = |id: UplinkId, a: &IpAddr| {
            discovered
                .get(&PathKey {
                    uplink: id,
                    family: Family::of(*a),
                })
                .is_some_and(|d| d.local_addresses.contains(a))
        };
        let mut next: BTreeMap<IpAddr, String> = self
            .by_address
            .iter()
            .filter(|(a, _)| self.holder(config, **a).is_some_and(|id| path_has(id, a)))
            .map(|(a, n)| (*a, n.clone()))
            .collect();
        for u in &config.uplinks {
            for family in u.families() {
                let Some(d) = discovered.get(&PathKey { uplink: u.id, family }) else {
                    continue;
                };
                if d.ready.is_ok() {
                    for a in &d.local_addresses {
                        next.entry(*a).or_insert_with(|| u.name.clone());
                    }
                }
            }
        }
        if next != self.by_address || self.unsaved {
            self.by_address = next;
            self.save();
        }
    }

    fn save(&mut self) {
        let Some((path, boot_id)) = &self.record else {
            return;
        };
        let r = HoldersRecord {
            boot_id: boot_id.clone(),
            holders: self
                .by_address
                .iter()
                .map(|(a, n)| Holder {
                    address: *a,
                    uplink: n.clone(),
                })
                .collect(),
        };
        self.unsaved = crate::state::file::write(path, Kind::Holders, &r)
            .inspect_err(|e| tracing::warn!("{e}; written again at the next discovery"))
            .is_err();
    }
}

/// Discovers every configured path, on the devices `identification`
/// matches (FR-DISC-1), with the addresses' holders (FR-DISC-2).
pub fn discover(
    config: &Resolved,
    identification: &Identification,
    system: &System,
    own_protocol: u8,
    holders: &Holders,
) -> BTreeMap<PathKey, Discovered> {
    let mut out = BTreeMap::new();
    for u in &config.uplinks {
        for family in u.families() {
            let p = u.path(family).expect("families() lists configured paths");
            let d = discover_path(config, identification, system, own_protocol, u, family, p);
            out.insert(PathKey { uplink: u.id, family }, d);
        }
    }
    // FR-DISC-2: an address in the local sets of several paths stays with
    // its holder when it is one of them, otherwise with the uplink declared
    // first; every other path is not ready.
    let mut sharing: BTreeMap<IpAddr, Vec<PathKey>> = BTreeMap::new();
    for (k, d) in &out {
        for a in &d.local_addresses {
            sharing.entry(*a).or_default().push(*k);
        }
    }
    let rank = |id: UplinkId| config.uplinks.iter().position(|u| u.id == id);
    let mut conflicted = BTreeSet::new();
    for (a, keys) in sharing.into_iter().filter(|(_, k)| k.len() > 1) {
        let keeper = holders
            .holder(config, a)
            .filter(|h| keys.iter().any(|k| k.uplink == *h))
            .or_else(|| keys.iter().map(|k| k.uplink).min_by_key(|id| rank(*id)));
        conflicted.extend(keys.into_iter().filter(|k| Some(k.uplink) != keeper));
    }
    for k in conflicted {
        if let Some(d) = out.get_mut(&k) {
            d.ready = Err(Reason::AddressConflict);
        }
    }
    out
}

pub(crate) fn usable(a: &ObservedAddress) -> bool {
    a.global() && !a.tentative() && !a.dad_failed()
}

fn discover_path(
    config: &Resolved,
    identification: &Identification,
    system: &System,
    own_protocol: u8,
    u: &ResolvedUplink,
    family: Family,
    p: &PathSettings,
) -> Discovered {
    let block = Block::Uplink(u.id);
    let device = identification.device(block);
    let Some(link) = device.and_then(|d| system.links.get(&d.index)) else {
        // A static source on another interface is still a local address.
        let local = static_source_elsewhere(system, p, None).into_iter().collect();
        let reason = if identification.in_conflict(block) {
            Reason::IdentityConflict
        } else {
            Reason::InterfaceRemoved
        };
        return Discovered {
            ifindex: None,
            ready: Err(reason),
            local_addresses: local,
            gateway_missing: false,
            group_only: false,
            automatic: false,
            source: None,
            retained: None,
            route: None,
            carrier_only: None,
            support: None,
            carrier_alone: false,
        };
    };
    let ifindex = link.index;
    let on_link: Vec<&ObservedAddress> = system
        .addresses
        .values()
        .filter(|a| a.index == ifindex && a.family == family && usable(a))
        .collect();
    let mut local: BTreeSet<IpAddr> = on_link.iter().map(|a| a.address).collect();
    local.extend(static_source_elsewhere(system, p, Some(ifindex)));
    let automatic = p.gateway == AutoOr::Auto && !(family == Family::V4 && link.point_to_point);
    // A loss of carrier alone (the link still set up).
    let carrier_lost = link.up && !link.lower_up;
    // Evaluated once, so that readiness and the FR-SYS-3 warning agree.
    let chosen = if automatic && link.usable() {
        best_default(config, system, own_protocol, family, ifindex, false)
    } else {
        None
    };
    let found = |(gw, onlink, r): (IpAddr, bool, &ObservedRoute)| {
        let support = Support::Default {
            table: r.table,
            metric: r.metric,
            nexthop: r.nexthop_id,
        };
        (Some(gw), onlink, Some(support))
    };
    let auto_hop = chosen.map(found);
    // The flags a carrier loss sets on the routes through the interface
    // (`linkdown`, `dead`) are the carrier loss itself, not a loss of the
    // gateway (PK12-D17): ignored for the values without the carrier.
    let relaxed_hop = (automatic && link.up && chosen.is_none())
        .then(|| best_default(config, system, own_protocol, family, ifindex, true))
        .flatten()
        .map(found);
    // The carrier back, its routes still flagged: the kernel clears the
    // flags without a notification, and the view holds them until the
    // re-read its link notification asked for. The carrier's return is not
    // in the view yet: still a loss of carrier, never a lost gateway, so
    // that retention neither starts nor ends on it.
    let stale = link.usable() && auto_hop.is_none() && relaxed_hop.is_some();
    let gateway_missing = automatic && link.usable() && auto_hop.is_none() && !stale;
    let group_only = gateway_missing && group_routes(config, system, own_protocol, family, ifindex);
    let discovered = |ready, source| Discovered {
        ifindex: Some(ifindex),
        ready,
        local_addresses: local.clone(),
        gateway_missing,
        group_only,
        automatic,
        source,
        retained: None,
        route: chosen.map(|(_, _, r)| ChosenRoute {
            advertised: advertised(r),
            expires_at: r.expires_at,
        }),
        carrier_only: None,
        support: None,
        carrier_alone: carrier_lost || stale,
    };

    let source = match p.source {
        AutoOr::Static(s) => {
            let present = system
                .addresses
                .values()
                .any(|a| a.address == s && usable(a) && !a.deprecated());
            present.then_some(s)
        }
        AutoOr::Auto => auto_source(&on_link, |a| on_network(system, family, ifindex, a)),
    };
    // The source with its prefix, also while the carrier is lost, so that a
    // restart during a carrier loss restores the last gateway (Fable
    // PK12A-F16).
    let with_prefix = source.and_then(|source| {
        system
            .addresses
            .get(&(ifindex, source))
            .or_else(|| system.addresses.values().find(|a| a.address == source))
            .map(|a| Prefix {
                address: source,
                len: a.prefix_len,
            })
    });
    let Some(source) = source.filter(|_| link.usable() || carrier_lost) else {
        let (reason, prefix) = if link.usable() {
            (Reason::AddressLost, None)
        } else {
            (Reason::CarrierLost, with_prefix)
        };
        return discovered(Err(reason), prefix);
    };
    let hop = |auto: Option<(Option<IpAddr>, bool, Option<Support>)>| {
        match p.gateway {
            AutoOr::Static(gw) if p.gateway_onlink => Some((Some(gw), true, None)),
            AutoOr::Static(gw) => connected_prefix(system, family, ifindex, gw)
                .map(|(network, len)| (Some(gw), false, Some(Support::Connected { network, len }))),
            AutoOr::Auto if family == Family::V4 && link.point_to_point => Some((None, false, None)),
            AutoOr::Auto => auto,
        }
        .map(|(gateway, onlink, support)| {
            let r = ReadyPath {
                ifindex,
                gateway,
                onlink,
                source,
            };
            (r, support)
        })
    };
    let (ready, values) = if carrier_lost || stale {
        (Err(Reason::CarrierLost), hop(relaxed_hop))
    } else {
        let h = hop(auto_hop);
        (h.map(|(r, _)| r).ok_or(Reason::GatewayLost), h)
    };
    Discovered {
        carrier_only: values.filter(|_| ready.is_err()).map(|(r, _)| r),
        support: values.and_then(|(_, s)| s),
        ..discovered(ready, with_prefix)
    }
}

/// A static source assigned to another interface (FR-DISC-6).
fn static_source_elsewhere(system: &System, p: &PathSettings, ifindex: Option<u32>) -> Option<IpAddr> {
    let AutoOr::Static(s) = p.source else { return None };
    system
        .addresses
        .values()
        .find(|a| a.address == s && Some(a.index) != ifindex && usable(a))
        .map(|a| a.address)
}

/// FR-DISC-2: among the source candidates (local addresses of the interface
/// that are neither temporary nor deprecated), prefer the interface's own
/// addresses to injected ones, then permanent addresses, then IPv4 primary
/// addresses, then the numerically lowest.
fn auto_source(on_link: &[&ObservedAddress], on_network: impl Fn(IpAddr) -> bool) -> Option<IpAddr> {
    on_link
        .iter()
        .filter(|a| !a.temporary() && !a.deprecated())
        .min_by_key(|a| (injected(a, &on_network), !a.permanent(), a.secondary(), a.address))
        .map(|a| a.address)
}

/// FR-DISC-2: an address injected on the line, as the virtual address an
/// IKE client installs: permanent, of a host's length, without a peer, and
/// inside no network that a connected route of the interface covers. An
/// address of a network (whether or not its prefix is on-link: DHCPv6's,
/// an RA's without the on-link flag), a point-to-point address with its
/// peer, and a dynamic one are the line's own.
fn injected(a: &ObservedAddress, on_network: impl Fn(IpAddr) -> bool) -> bool {
    a.permanent() && a.prefix_len == host_len(a.address) && a.peer.is_none() && !on_network(a.address)
}

/// A connected route of interface `ifindex` in the main table (no
/// gateway), shorter than a host route, covers `a`. Looked up by prefix,
/// whatever the main table's size.
fn on_network(system: &System, family: Family, ifindex: u32, a: IpAddr) -> bool {
    (0..host_len(a)).any(|len| connected(system, family, ifindex, (network(a, len), len)))
}

/// The longest connected route of the interface in the main table that
/// covers `gw` (no gateway), looked up by prefix whatever the table's size.
fn connected_prefix(system: &System, family: Family, ifindex: u32, gw: IpAddr) -> Option<(IpAddr, u8)> {
    (0..=host_len(gw))
        .rev()
        .map(|len| (network(gw, len), len))
        .find(|&d| connected(system, family, ifindex, d))
}

/// A connected route of interface `ifindex` (no gateway) in the main
/// table has the prefix `prefix`: FR-DISC-2's and FR-DISC-3's test.
fn connected(system: &System, family: Family, ifindex: u32, prefix: (IpAddr, u8)) -> bool {
    system
        .routes_to(family, TABLE_MAIN, prefix)
        .any(|r| r.nexthops.iter().any(|h| h.ifindex == ifindex && h.gateway.is_none()))
}

/// A route a Router Advertisement gave (FR-DISC-3, FR-DISC-5): IPv6, with
/// the `ra` protocol or a kernel expiry.
pub(crate) fn advertised(r: &ObservedRoute) -> bool {
    r.family == Family::V6 && (r.protocol == u8::from(RouteProtocol::Ra) || r.expires_at.is_some())
}

pub(crate) fn contains(net: IpAddr, len: u8, a: IpAddr) -> bool {
    net.is_ipv4() == a.is_ipv4() && network(net, len) == network(a, len)
}

/// `a`'s network of length `len`.
pub(crate) fn network(a: IpAddr, len: u8) -> IpAddr {
    match a {
        IpAddr::V4(a) => {
            let mask = if len == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(len.min(32)))
            };
            std::net::Ipv4Addr::from(u32::from(a) & mask).into()
        }
        IpAddr::V6(a) => {
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(len.min(128)))
            };
            std::net::Ipv6Addr::from(u128::from(a) & mask).into()
        }
    }
}

/// FR-DISC-3: the best default route of the discovery tables that uses the
/// interface, with its gateway and `onlink` flag.
fn best_default<'a>(
    config: &Resolved,
    system: &'a System,
    own_protocol: u8,
    family: Family,
    ifindex: u32,
    carrier_lost: bool,
) -> Option<(IpAddr, bool, &'a ObservedRoute)> {
    let tables = &config.routing.discovery_tables;
    // Ordered by metric, router preference (highest first), table order, gateway.
    type Rank = (u32, i8, usize, IpAddr);
    let mut best: Option<(Rank, (IpAddr, bool, &ObservedRoute))> = None;
    let now = std::time::Instant::now();
    for (order, table) in tables.iter().enumerate() {
        for r in candidates(system, own_protocol, family, *table, now) {
            for (gw, onlink) in route_gateways(r, &system.nexthops, ifindex, carrier_lost) {
                let key = (r.metric, -r.preference, order, gw);
                if best.as_ref().is_none_or(|(k, _)| key < *k) {
                    best = Some((key, (gw, onlink, r)));
                }
            }
        }
    }
    best.map(|(_, hop)| hop)
}

/// The last gateway a discovered path gives (FR-DISC-3): its gateway with
/// the basis on which it is reachable (the link-local scope of an IPv6
/// gateway, else the longest connected route of the interface in the main
/// table that covers it) and, for one learnt from a Router Advertisement,
/// the end of its validity on `CLOCK_BOOTTIME` at `boottime_ms`. A gateway
/// without a basis (an `onlink` one outside every connected route) is
/// never retained.
pub fn last_gateway(system: &System, family: Family, d: &Discovered, boottime_ms: u64) -> Option<retain::Learnt> {
    let ready = d.ready.as_ref().ok()?;
    let source = d.source?;
    let route = d.route.filter(|_| d.automatic)?;
    let (gateway, onlink) = (ready.gateway?, ready.onlink);
    let basis = match gateway {
        IpAddr::V6(a) if a.is_unicast_link_local() => Reachability::LinkLocal,
        _ => {
            let (net, len) = connected_prefix(system, family, ready.ifindex, gateway)?;
            Reachability::Connected {
                prefix: Prefix { address: net, len },
            }
        }
    };
    let advertised = route.advertised;
    // A route without an expiry leaves the validity unknown: the router's
    // advertisements then give it (Fable PK12A-F14).
    let ra_expiry_ms = route.expires_at.filter(|_| advertised).map(|t| {
        let left = t.saturating_duration_since(std::time::Instant::now()).as_millis();
        boottime_ms + u64::try_from(left).unwrap_or(u64::MAX)
    });
    Some(retain::Learnt {
        ifindex: ready.ifindex,
        gateway,
        onlink,
        source,
        basis,
        advertised,
        ra_expiry_ms,
        seen_ms: boottime_ms,
    })
}

/// The default routes of a discovery table that discovery considers.
fn candidates(
    system: &System,
    own_protocol: u8,
    family: Family,
    table: u32,
    now: std::time::Instant,
) -> impl Iterator<Item = &ObservedRoute> {
    // Defaults sort first in a table's routes.
    system
        .routes_in(family, table)
        .take_while(|r| r.is_default())
        .filter(move |r| {
            r.kind == netlink_packet_route::route::RouteType::Unicast && r.protocol != own_protocol && !r.expired(now)
        })
}

/// Whether a default route through a nexthop group uses the interface: by
/// the group's members, which the kernel also reports as resolved next hops
/// unless `nexthop_compat_mode` is 0.
fn group_routes(config: &Resolved, system: &System, own_protocol: u8, family: Family, ifindex: u32) -> bool {
    let now = std::time::Instant::now();
    config.routing.discovery_tables.iter().any(|t| {
        candidates(system, own_protocol, family, *t, now).any(|r| {
            r.nexthop_id.and_then(|id| system.nexthops.get(&id)).is_some_and(|n| {
                !n.group.is_empty()
                    && (r.nexthops.iter().any(|h| h.ifindex == ifindex)
                        || n.group
                            .iter()
                            .any(|m| system.nexthops.get(m).is_some_and(|o| o.ifindex == Some(ifindex))))
            })
        })
    })
}

/// Usable gateways of a default route on the interface. A gateway of the
/// other family (an IPv4 route through an IPv6 nexthop object) cannot be
/// written as PolyWAN's path route, which carries `RTA_GATEWAY`. With the
/// carrier lost, the `linkdown` and `dead` flags it sets are ignored.
fn route_gateways(
    r: &ObservedRoute,
    nexthops: &BTreeMap<u32, NexthopMessage>,
    ifindex: u32,
    carrier_lost: bool,
) -> Vec<(IpAddr, bool)> {
    let mut gateways = all_gateways(r, nexthops, ifindex, carrier_lost);
    gateways.retain(|(g, _)| Family::of(*g) == r.family);
    gateways
}

fn all_gateways(
    r: &ObservedRoute,
    nexthops: &BTreeMap<u32, NexthopMessage>,
    ifindex: u32,
    carrier_lost: bool,
) -> Vec<(IpAddr, bool)> {
    let flagged = |dead: bool, linkdown: bool| !carrier_lost && (dead || linkdown);
    if let Some(id) = r.nexthop_id {
        // Recognised by RTA_NH_ID although the kernel also reports the
        // resolved gateway; only single nexthop objects are used (an
        // object the view lacks is not used either).
        return match nexthops.get(&id) {
            Some(n)
                if n.group.is_empty()
                    && !n.blackhole
                    && !n.fdb
                    && !flagged(n.dead, n.linkdown)
                    && n.ifindex == Some(ifindex) =>
            {
                n.gateway.map(|g| vec![(g, n.onlink)]).unwrap_or_default()
            }
            _ => Vec::new(),
        };
    }
    r.nexthops
        .iter()
        .filter(|h| h.ifindex == ifindex && !flagged(h.dead, h.linkdown))
        .filter_map(|h| h.gateway.map(|g| (g, h.onlink)))
        .collect()
}

pub mod retain;

#[cfg(test)]
mod tests;
