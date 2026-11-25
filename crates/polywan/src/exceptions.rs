//! FR-KS-6 and FR-ROUTE-4: the IPv6 route exceptions the kernel caches
//! (path MTU, redirects) under the main table's default-like routes of
//! interfaces that are neither uplinks nor overlays, and of the uplinks. `fib6_rule_suppress` compares the
//! returned route's own prefix, and an exception is a `/128`, so it passes
//! the unmanaged-family tail's `suppress_prefixlength 7` (and the main
//! bypass) for its destination (measured on 6.1 and 7.1). While the kill
//! switch is on they are deleted when its artifacts are installed and at
//! each full reconciliation, the first whether or not IPv6 is managed, the
//! uplinks' while it is (once its rules are installed); IPv4 needs
//! nothing, its suppression using the matched route's prefix. With the
//! kill switch off nothing is deleted: legitimate path MTUs would be lost
//! with forged ones (owner, 2026-11-25).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};

use ipnet::{IpNet, Ipv6Net};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteFlags, RouteHeader, RouteMessage, RouteProtocol, RouteScope, RouteType,
};

use crate::config::Resolved;
use crate::identify::Identification;
use crate::model::Family;
use crate::netlink::msg::{ObservedRoute, TABLE_MAIN, address_family, route_dump};
use crate::netlink::{Client, ENOENT, ESRCH, Message, Mutation};
use crate::system::System;

/// The interfaces whose exceptions may be deleted, each with a default-like
/// IPv6 route in the main table, while the kill switch is on: those that
/// are neither an uplink, an overlay nor `lo` (downlinks included,
/// FR-KS-6), and with IPv6 managed the uplinks' (FR-ROUTE-4, 19h B M-1: a
/// Packet Too Big any internet host sends caches one, and the main bypass
/// then routes its destination through that uplink; under the kill switch
/// legitimate ones land in the path tables, so nothing of value is lost).
/// Which of their exceptions hang under a specific route instead is read
/// from the kernel at the sweep (the State's view keeps only some of the
/// main table's routes).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    pub interfaces: BTreeSet<u32>,
}

impl Scope {
    /// The scope over the view.
    pub fn of(cfg: &Resolved, identification: &Identification, system: &System) -> Scope {
        let kill_switch = cfg.routing.overlay_kill_switch;
        let managed = cfg.manages(Family::V6);
        let interfaces = system
            .routes_in(Family::V6, TABLE_MAIN)
            .filter(|r| r.short())
            .flat_map(|r| &r.nexthops)
            .map(|h| h.ifindex)
            .filter(|i| {
                system.links.get(i).is_some_and(|l| {
                    if identification.uplink_named(&l.name).is_some() {
                        kill_switch && managed
                    } else {
                        kill_switch && crate::vpn::undeclared(cfg, identification, &l.name)
                    }
                })
            })
            .collect();
        Scope { interfaces }
    }
}

/// The exceptions to delete: through a scoped interface, and not under one
/// of that interface's main-table routes longer than `/7` (`covered`).
fn selects(covered: &BTreeMap<u32, Vec<Ipv6Net>>, e: &Exception) -> bool {
    covered
        .get(&e.oif)
        .is_some_and(|nets| !nets.iter().any(|n| n.contains(&e.destination)))
}

/// A cached exception of the main table, as dumped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exception {
    pub destination: Ipv6Addr,
    /// A source-specific exception's source prefix.
    pub source: Option<(Ipv6Addr, u8)>,
    pub gateway: Option<Ipv6Addr>,
    pub oif: u32,
}

impl Exception {
    fn parse(m: &RouteMessage) -> Option<Exception> {
        if !m.header.flags.contains(RouteFlags::Cloned) {
            return None;
        }
        let r = ObservedRoute::parse(m)?;
        let v6 = |a: IpAddr| match a {
            IpAddr::V6(a) => Some(a),
            IpAddr::V4(_) => None,
        };
        let (IpAddr::V6(destination), 128) = r.destination? else {
            return None;
        };
        let [hop] = r.nexthops.as_slice() else {
            return None;
        };
        (r.table == TABLE_MAIN).then_some(())?;
        Some(Exception {
            destination,
            source: r.source_prefix.and_then(|(a, len)| Some((v6(a)?, len))),
            gateway: hop.gateway.and_then(v6),
            oif: hop.ifindex,
        })
    }

    /// `RTM_DELROUTE` with `RTM_F_CLONED`: the kernel's cached branch of
    /// `ip6_route_del` (measured on 6.1 and 7.1: the parent route stays).
    fn delete(&self) -> RouteNetlinkMessage {
        let mut m = RouteMessage::default();
        m.header.address_family = address_family(Family::V6);
        m.header.destination_prefix_length = 128;
        m.header.table = RouteHeader::RT_TABLE_MAIN;
        m.header.protocol = RouteProtocol::Unspec;
        m.header.scope = RouteScope::Universe;
        m.header.kind = RouteType::Unicast;
        m.header.flags = RouteFlags::Cloned;
        m.attributes
            .push(RouteAttribute::Destination(RouteAddress::Inet6(self.destination)));
        if let Some((s, len)) = self.source {
            m.header.source_prefix_length = len;
            m.attributes.push(RouteAttribute::Source(RouteAddress::Inet6(s)));
        }
        if let Some(g) = self.gateway {
            m.attributes.push(RouteAttribute::Gateway(RouteAddress::Inet6(g)));
        }
        m.attributes.push(RouteAttribute::Oif(self.oif));
        m.attributes.push(RouteAttribute::Table(TABLE_MAIN));
        RouteNetlinkMessage::DelRoute(m)
    }
}

/// How long a sweep may take before the daemon gives up on it.
pub const DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// What a sweep did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Swept {
    pub deleted: Vec<Ipv6Addr>,
    /// The deletions the kernel refused, with its error.
    pub failed: Vec<String>,
    /// Selected exceptions still listed by the verifying dump (re-created
    /// meanwhile, or not deleted).
    pub left: Vec<Ipv6Addr>,
}

/// A strict dump of the main table's IPv6 routes: its exceptions
/// (`RTM_F_CLONED`), or the routes through one interface.
async fn dump(client: &Client, cloned: bool, oif: Option<u32>) -> Result<Vec<RouteMessage>, String> {
    let RouteNetlinkMessage::GetRoute(mut filter) = route_dump(Family::V6, Some(TABLE_MAIN)) else {
        unreachable!("a route dump")
    };
    if cloned {
        filter.header.flags = RouteFlags::Cloned;
    }
    if let Some(i) = oif {
        filter.attributes.push(RouteAttribute::Oif(i));
    }
    let request = Message::Route(RouteNetlinkMessage::GetRoute(filter));
    let read = |request| async {
        client
            .dump(request)
            .await
            .map_err(|e| format!("listing the main table's IPv6 routes: {e}"))
    };
    let mut dump = read(request.clone()).await?;
    // A dump the kernel interrupted (the table changed meanwhile) is read
    // once more.
    if dump.interrupted {
        dump = read(request).await?;
    }
    Ok(dump
        .into_routing()
        .filter_map(|m| match m {
            RouteNetlinkMessage::NewRoute(r) => Some(r),
            _ => None,
        })
        .collect())
}

/// The scoped interfaces' main-table IPv6 routes longer than `/7`, from
/// the kernel.
async fn coverage(client: &Client, scope: &Scope) -> Result<BTreeMap<u32, Vec<Ipv6Net>>, String> {
    let mut covered = BTreeMap::new();
    for &i in &scope.interfaces {
        let nets: Vec<Ipv6Net> = dump(client, false, Some(i))
            .await?
            .iter()
            .filter(|m| !m.header.flags.contains(RouteFlags::Cloned))
            .filter_map(ObservedRoute::parse)
            .filter(|r| !r.short())
            .filter_map(|r| match r.prefix()? {
                IpNet::V6(n) => Some(n),
                IpNet::V4(_) => None,
            })
            .collect();
        covered.insert(i, nets);
    }
    Ok(covered)
}

async fn selected(client: &Client, covered: &BTreeMap<u32, Vec<Ipv6Net>>) -> Result<Vec<Exception>, String> {
    Ok(dump(client, true, None)
        .await?
        .iter()
        .filter_map(Exception::parse)
        .filter(|e| selects(covered, e))
        .collect())
}

/// Deletes the selected exceptions and verifies with a new dump. One the
/// kernel keeps although it acknowledged its deletion hangs under a route
/// that is not the first of its prefix (`ip6_route_del` stops at the first
/// route without one, measured on 6.1 and 7.1): unbound lookups do not use
/// it, only lookups bound to its interface, until it expires.
pub async fn sweep(scope: Scope) -> Result<Swept, String> {
    let mut swept = Swept::default();
    if scope.interfaces.is_empty() {
        return Ok(swept);
    }
    let client = Client::new().map_err(|e| format!("netlink socket: {e}"))?;
    let covered = coverage(&client, &scope).await?;
    let found = selected(&client, &covered).await?;
    if found.is_empty() {
        return Ok(swept);
    }
    for e in found {
        match client.mutate(e.delete(), Mutation::Delete).await {
            Ok(()) => swept.deleted.push(e.destination),
            // Gone meanwhile (expired, or its parent removed).
            Err(k) if k.errno == ESRCH || k.errno == ENOENT => {}
            Err(k) => swept
                .failed
                .push(format!("deleting the cached route to {}: {k}", e.destination)),
        }
    }
    swept.left = selected(&client, &covered)
        .await?
        .into_iter()
        .map(|e| e.destination)
        .collect();
    swept.deleted.retain(|d| !swept.left.contains(d));
    Ok(swept)
}

/// At most ten destinations for a log line, then their count.
pub fn few(v: &[Ipv6Addr]) -> String {
    match v.len() {
        n if n <= 10 => crate::detect::list(v),
        n => format!("{} and {} more", crate::detect::list(&v[..10]), n - 10),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exception(destination: &str, oif: u32) -> Exception {
        Exception {
            destination: destination.parse().unwrap(),
            source: None,
            gateway: Some("fe80::1".parse().unwrap()),
            oif,
        }
    }

    #[test]
    fn fr_ks_6_exceptions_under_a_default_of_an_undeclared_interface_are_selected() {
        let covered: BTreeMap<u32, Vec<Ipv6Net>> = [(5, vec!["2001:db8:10::/48".parse().unwrap()]), (6, vec![])].into();
        assert!(
            selects(&covered, &exception("2001:db8:99::1", 5)),
            "under ppp0's default"
        );
        assert!(
            !selects(&covered, &exception("2001:db8:10::7", 5)),
            "under a site route through ppp0"
        );
        assert!(
            selects(&covered, &exception("2001:db8:10::7", 6)),
            "the site route is another interface's"
        );
        assert!(
            !selects(&covered, &exception("2001:db8:99::1", 2)),
            "an uplink's exception"
        );
    }

    #[test]
    fn fr_route_4_the_uplinks_exceptions_are_swept_under_the_kill_switch_while_ipv6_is_managed() {
        use crate::netlink::msg::{ObservedHop, ObservedLink};
        let cfg = |ipv6: bool, kill_switch: bool| {
            crate::config::resolved(&format!(
                "[routing]\noverlay_kill_switch = {kill_switch}\n[[downlink]]\ninterface = \"lan\"\n\
                 [[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n{}\n\
                 [[overlay]]\ninterface = \"wg0\"\n",
                if ipv6 { "[uplink.ipv6]\nnat = \"none\"" } else { "" }
            ))
        };
        let mut s = System::default();
        let scope = crate::system::Scope::default();
        for (index, name) in [(2, "wana"), (4, "lan"), (8, "ppp0"), (9, "wg0")] {
            s.links.insert(
                index,
                ObservedLink {
                    index,
                    name: name.into(),
                    up: true,
                    lower_up: true,
                    point_to_point: false,
                    kind: None,
                    ppp: false,
                    mtu: Some(1500),
                    stack: Default::default(),
                    permanent_address: None,
                },
            );
        }
        for ifindex in [2, 8, 9] {
            s.insert_route(
                &scope,
                ObservedRoute {
                    family: Family::V6,
                    table: TABLE_MAIN,
                    protocol: 3,
                    metric: 1024,
                    destination: None,
                    kind: netlink_packet_route::route::RouteType::Unicast,
                    source: None,
                    source_prefix: None,
                    tos: 0,
                    nexthops: vec![ObservedHop {
                        ifindex,
                        gateway: Some("fe80::1".parse().unwrap()),
                        weight: 1,
                        onlink: false,
                        dead: false,
                        linkdown: false,
                    }],
                    nexthop_id: None,
                    encap: false,
                    preference: 0,
                    expires_at: None,
                },
            );
        }
        let of = |c: &Resolved| {
            let id = crate::identify::identify(c, &s.links, &BTreeMap::new());
            Scope::of(c, &id, &s).interfaces.into_iter().collect::<Vec<_>>()
        };
        assert_eq!(
            of(&cfg(true, false)),
            Vec::<u32>::new(),
            "nothing with the kill switch off"
        );
        assert_eq!(
            of(&cfg(true, true)),
            vec![2, 8],
            "the uplink's and the undeclared interface's"
        );
        assert_eq!(
            of(&cfg(false, true)),
            vec![8],
            "IPv6 not managed: the uplink's are left"
        );
        assert_eq!(of(&cfg(false, false)), Vec::<u32>::new());
    }

    #[test]
    fn fr_ks_6_the_deletion_names_the_exception_exactly() {
        let e = Exception {
            source: Some(("2001:db8:1::".parse().unwrap(), 64)),
            ..exception("2001:db8:99::1", 5)
        };
        let RouteNetlinkMessage::DelRoute(m) = e.delete() else {
            panic!("a deletion")
        };
        assert!(m.header.flags.contains(RouteFlags::Cloned));
        assert_eq!(
            (m.header.destination_prefix_length, m.header.source_prefix_length),
            (128, 64)
        );
        assert_eq!(Exception::parse(&m), Some(e), "the dump's shape parses back");
    }
}
