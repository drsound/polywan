//! FR-KS-6: the IPv6 route exceptions the kernel caches (path MTU,
//! redirects) under the main table's default-like routes of interfaces
//! that are neither uplinks nor overlays. `fib6_rule_suppress` compares the
//! returned route's own prefix, and an exception is a `/128`, so it passes
//! the unmanaged-family tail's `suppress_prefixlength 7` (and the main
//! bypass) for its destination (measured on 6.1 and 7.1). While the kill
//! switch is on they are deleted when its artifacts are installed and at
//! each full reconciliation, whether or not IPv6 is managed; IPv4 needs
//! nothing, its suppression using the matched route's prefix.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};

use ipnet::{IpNet, Ipv6Net};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteFlags, RouteHeader, RouteMessage, RouteProtocol, RouteScope, RouteType,
};

use crate::config::Resolved;
use crate::identify::Identification;
use crate::model::Family;
use crate::netlink::msg::{TABLE_MAIN, address_family};
use crate::netlink::{Client, Message, Mutation};
use crate::system::System;

/// Which exceptions are deleted: those through `interfaces` (neither an
/// uplink, an overlay nor `lo`; downlinks included) whose destination none
/// of the main table's IPv6 routes longer than `/7` through the same
/// interface covers (their parent is a default-like route).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    pub interfaces: BTreeSet<u32>,
    pub covered: Vec<(Ipv6Net, u32)>,
}

impl Scope {
    /// The scope over the view: empty while the kill switch is off.
    pub fn of(cfg: &Resolved, identification: &Identification, system: &System) -> Scope {
        if !cfg.routing.overlay_kill_switch {
            return Scope::default();
        }
        let interfaces = system
            .links
            .values()
            .filter(|l| {
                l.name != "lo"
                    && identification.uplink_named(&l.name).is_none()
                    && !cfg.overlays.iter().any(|o| o.interface == l.name)
            })
            .map(|l| l.index)
            .collect();
        let covered = system
            .routes_in(Family::V6, TABLE_MAIN)
            .filter(|r| !r.short())
            .filter_map(|r| match r.prefix()? {
                IpNet::V6(n) => Some((n, r.nexthops.clone())),
                IpNet::V4(_) => None,
            })
            .flat_map(|(n, hops)| hops.into_iter().map(move |h| (n, h.ifindex)))
            .collect();
        Scope { interfaces, covered }
    }

    fn selects(&self, e: &Exception) -> bool {
        self.interfaces.contains(&e.oif)
            && !self
                .covered
                .iter()
                .any(|(n, i)| *i == e.oif && n.contains(&e.destination))
    }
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
        if !m.header.flags.contains(RouteFlags::Cloned) || m.header.destination_prefix_length != 128 {
            return None;
        }
        let v6 = |a: &RouteAddress| match a {
            RouteAddress::Inet6(a) => Some(*a),
            _ => None,
        };
        let (mut destination, mut source, mut gateway, mut oif, mut table) =
            (None, None, None, None, u32::from(m.header.table));
        for a in &m.attributes {
            match a {
                RouteAttribute::Destination(d) => destination = v6(d),
                RouteAttribute::Source(s) => source = v6(s).map(|s| (s, m.header.source_prefix_length)),
                RouteAttribute::Gateway(g) => gateway = v6(g),
                RouteAttribute::Oif(i) => oif = Some(*i),
                RouteAttribute::Table(t) => table = *t,
                _ => {}
            }
        }
        (table == TABLE_MAIN).then_some(())?;
        Some(Exception {
            destination: destination?,
            source,
            gateway,
            oif: oif?,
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

/// The dump of the main table's IPv6 exceptions (strict checking:
/// `RTM_F_CLONED` selects the exceptions, the table attribute the table).
fn dump_request() -> Message {
    let mut m = RouteMessage::default();
    m.header.address_family = address_family(Family::V6);
    m.header.flags = RouteFlags::Cloned;
    m.attributes.push(RouteAttribute::Table(TABLE_MAIN));
    Message::Route(RouteNetlinkMessage::GetRoute(m))
}

/// What a sweep did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Swept {
    pub deleted: Vec<Ipv6Addr>,
    /// Selected exceptions still listed by the verifying dump (re-created
    /// meanwhile, or not deleted).
    pub left: Vec<Ipv6Addr>,
}

async fn selected(client: &Client, scope: &Scope) -> Result<Vec<Exception>, String> {
    let dump = client
        .dump(dump_request())
        .await
        .map_err(|e| format!("listing the cached IPv6 routes: {e}"))?;
    Ok(dump
        .into_routing()
        .filter_map(|m| match m {
            RouteNetlinkMessage::NewRoute(r) => Exception::parse(&r),
            _ => None,
        })
        .filter(|e| scope.selects(e))
        .collect())
}

/// Deletes the selected exceptions and verifies with a new dump.
pub async fn sweep(scope: Scope) -> Result<Swept, String> {
    let mut swept = Swept::default();
    if scope.interfaces.is_empty() {
        return Ok(swept);
    }
    let client = Client::new().map_err(|e| format!("netlink socket: {e}"))?;
    for e in selected(&client, &scope).await? {
        match client.mutate(e.delete(), Mutation::Delete).await {
            Ok(()) => swept.deleted.push(e.destination),
            // Gone meanwhile (expired, or its parent removed).
            Err(k) if k.errno == nix::errno::Errno::ESRCH as i32 => {}
            Err(k) => return Err(format!("deleting the cached route to {}: {k}", e.destination)),
        }
    }
    swept.left = selected(&client, &scope)
        .await?
        .into_iter()
        .map(|e| e.destination)
        .collect();
    Ok(swept)
}

/// The destinations of `swept` for the log.
pub fn list(v: &[Ipv6Addr]) -> String {
    v.iter()
        .map(|a| IpAddr::V6(*a).to_string())
        .collect::<Vec<_>>()
        .join(", ")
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
        let scope = Scope {
            interfaces: [5, 6].into(),
            covered: vec![("2001:db8:10::/48".parse().unwrap(), 5)],
        };
        assert!(scope.selects(&exception("2001:db8:99::1", 5)), "under ppp0's default");
        assert!(
            !scope.selects(&exception("2001:db8:10::7", 5)),
            "under a site route through ppp0"
        );
        assert!(
            scope.selects(&exception("2001:db8:10::7", 6)),
            "the site route is another interface's"
        );
        assert!(!scope.selects(&exception("2001:db8:99::1", 2)), "an uplink's exception");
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
