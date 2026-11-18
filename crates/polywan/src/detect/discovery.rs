//! Discovery's detections over the observed system (design note 12 D9,
//! PK12-D14): a downlink's connected prefix missing from the main table
//! (FR-DISC-8), a probe target that became local (FR-PROBE-2), an IPv4
//! default only through translation (FR-DISC-10) and a family an uplink
//! offers without the configuration enabling it (FR-ROUTE-11). Pure: each
//! condition is computed once here, rendered by `checks` for startup and
//! `check-config` and as [`Detection`]s for the status, where every pass
//! (the end of the Observer's coalescing) evaluates them again; none of
//! them changes routing or health.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use netlink_packet_route::route::RouteType;

use super::Detection;
use crate::checks::LocalAddress;
use crate::config::Resolved;
use crate::config::Target;
use crate::discover;
use crate::doc::{Code, Object, ObjectKind};
use crate::identify::{Block, Identification};
use crate::model::{Family, UplinkId};
use crate::netlink::msg::{ObservedAddress, ObservedRoute, TABLE_MAIN};
use crate::system::System;

/// FR-DISC-8: a usable downlink's global addresses whose connected
/// network is not in the main table through the downlink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingPrefixes {
    pub downlink: String,
    /// Each address with its network.
    pub missing: Vec<(IpAddr, IpNet)>,
}

/// The downlinks' missing prefixes; `notes`: the downlinks no device
/// matches (nothing to check).
pub fn missing_prefixes(
    system: &System,
    config: &Resolved,
    identification: &Identification,
    notes: &mut Vec<String>,
) -> Vec<MissingPrefixes> {
    let mut v = Vec::new();
    for (k, downlink) in config.downlinks.iter().enumerate() {
        let device = identification.device(Block::Downlink(k));
        let Some(link) = device.and_then(|d| system.links.get(&d.index)) else {
            notes.push(format!("downlink {}: no device matches it", downlink.identity));
            continue;
        };
        // A link down or without carrier keeps its addresses but loses
        // its connected routes: no traffic reaches it, nothing to warn of.
        // A link coming up is judged once no longer operationally down:
        // the kernel notifies it up, with its carrier and still
        // `LOWERLAYERDOWN`, before it adds the connected routes of its
        // addresses, and operationally up (the link watch, under the same
        // lock) only after (measured on 6.1; the intermittent-failures
        // register, AS-41 G6).
        if !link.usable() || operationally_down(link) {
            continue;
        }
        let missing: Vec<(IpAddr, IpNet)> = addresses_of(system, link.index)
            .filter(|a| a.global())
            .filter(|a| a.prefix_len < crate::netlink::msg::host_len(a.address))
            .filter_map(|a| {
                let net = discover::network(a.address, a.prefix_len);
                let covered = system
                    .routes_to(a.family, TABLE_MAIN, (net, a.prefix_len))
                    .any(|r| r.nexthops.iter().any(|h| h.ifindex == link.index));
                (!covered).then(|| (a.address, IpNet::new(net, a.prefix_len).expect("an address's prefix")))
            })
            .collect();
        if !missing.is_empty() {
            v.push(MissingPrefixes {
                downlink: link.name.clone(),
                missing,
            });
        }
    }
    v
}

/// `IF_OPER_NOTPRESENT`, `IF_OPER_DOWN` or `IF_OPER_LOWERLAYERDOWN`
/// (RFC 2863's values as Linux reports them).
fn operationally_down(link: &crate::netlink::msg::ObservedLink) -> bool {
    matches!(link.stack.operstate, Some(1..=3))
}

impl MissingPrefixes {
    fn networks(&self) -> String {
        let mut nets: Vec<String> = self.missing.iter().map(|(_, n)| n.to_string()).collect();
        nets.dedup();
        nets.join(", ")
    }

    /// Its runtime detection: remedy first, then why.
    pub fn detection(&self) -> Detection {
        let d = &self.downlink;
        let nets = self.networks();
        let addresses = self
            .missing
            .iter()
            .map(|(a, n)| format!("{a}/{}", n.prefix_len()))
            .collect::<Vec<_>>()
            .join(", ");
        Detection {
            code: Code::DownlinkPrefixMissing,
            object: Object::new(ObjectKind::Downlink, d),
            summary: format!("{d}: its network {nets} is missing from the main routing table"),
            detail: format!(
                "Configure {d}'s address {addresses} so that the route to its network is in the main table (without noprefixroute, and not in another table). Why: replies towards {nets} would follow a line's routing table to a provider instead of reaching {d}."
            ),
        }
    }
}

/// Why a probe target is local (FR-PROBE-2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Locality {
    /// An address of the router, on `interface`.
    Router { interface: String },
    /// Inside the connected network of a downlink's address.
    Downlink { downlink: String, network: IpNet },
}

/// FR-PROBE-2: a configured probe target that is local to the router.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalTarget {
    pub uplink: String,
    pub family: Family,
    pub target: Target,
    pub locality: Locality,
}

/// The configured probe targets local to the router, with the addresses
/// `locals` present now.
pub fn local_targets(locals: &[LocalAddress], config: &Resolved, identification: &Identification) -> Vec<LocalTarget> {
    // Built once: this runs at every pass, over every target of every
    // uplink, and a router with many lines has many addresses.
    let mut router: std::collections::HashMap<IpAddr, &LocalAddress> =
        std::collections::HashMap::with_capacity(locals.len());
    for l in locals {
        router.entry(l.address).or_insert(l);
    }
    let downlinks: std::collections::BTreeSet<&str> = identification.downlinks().map(|(_, n)| n).collect();
    let on_downlinks: Vec<&LocalAddress> = locals
        .iter()
        .filter(|l| downlinks.contains(l.interface.as_str()))
        .collect();
    let mut v = Vec::new();
    for u in &config.uplinks {
        for family in u.families() {
            for t in u.health.targets(family) {
                let a = t.addr();
                let locality = if let Some(l) = router.get(&a) {
                    Locality::Router {
                        interface: l.interface.clone(),
                    }
                } else if let Some(l) = on_downlinks
                    .iter()
                    .find(|l| discover::contains(l.address, l.prefix_len, a))
                {
                    Locality::Downlink {
                        downlink: l.interface.clone(),
                        network: IpNet::new(discover::network(l.address, l.prefix_len), l.prefix_len)
                            .expect("an address's prefix"),
                    }
                } else {
                    continue;
                };
                v.push(LocalTarget {
                    uplink: u.name.clone(),
                    family,
                    target: *t,
                    locality,
                });
            }
        }
    }
    v
}

/// The runtime detections of `targets`: one per path, naming every local
/// target of it (a detection's identity is its code and object).
pub fn local_target_detections(targets: &[LocalTarget]) -> Vec<Detection> {
    let mut v: Vec<Detection> = Vec::new();
    for t in targets {
        let (u, fam, key) = (&t.uplink, t.family.title(), t.family.key());
        let why = match &t.locality {
            Locality::Router { interface } => {
                format!(
                    "{} is an address of this router (on {interface}), which answers its probes itself",
                    t.target
                )
            }
            Locality::Downlink { downlink, network } => format!(
                "{} is inside {network}, the network of {downlink}, so its probes test your local network rather than {u}",
                t.target
            ),
        };
        let object = Object::path(u, t.family);
        match v.iter_mut().find(|d| d.object == object) {
            Some(d) => {
                d.summary += &format!(", {}", t.target);
                d.detail += &format!(" Also: {why}.");
            }
            None => v.push(Detection {
                code: Code::ProbeTargetLocal,
                object,
                summary: format!("{u}: {fam} probes no longer test the line: target {}", t.target),
                detail: format!(
                    "Replace it in {u}'s [uplink.health.{key}] targets with an address on the internet: the next start or reload refuses it. Why: {why}."
                ),
            }),
        }
    }
    v
}

/// Whether a main-table route is a unicast default through the interface
/// `index`.
fn default_through(r: &ObservedRoute, index: u32) -> bool {
    r.kind == RouteType::Unicast && r.is_default() && r.nexthops.iter().any(|h| h.ifindex == index)
}

/// The main table's defaults of `family`, which sort first in it.
fn main_defaults(system: &System, family: Family) -> impl Iterator<Item = &ObservedRoute> {
    system.routes_in(family, TABLE_MAIN).take_while(|r| r.is_default())
}

/// The addresses of the device `ifindex`: a range of the view's map.
pub(crate) fn addresses_of(system: &System, ifindex: u32) -> impl Iterator<Item = &ObservedAddress> {
    let first = (ifindex, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let last = (ifindex, IpAddr::V6(Ipv6Addr::from(u128::MAX)));
    system.addresses.range(first..=last).map(|(_, a)| a)
}

/// How the device `ifindex` offers `family` (FR-ROUTE-11, FR-KS-6): with
/// usable addresses of the family other than the CLAT's, and with a
/// unicast default of the family through it in main, not through
/// translation (FR-DISC-10).
pub(crate) fn offers(system: &System, ifindex: u32, family: Family) -> (bool, bool) {
    (
        addresses_of(system, ifindex).any(|a| a.family == family && discover::usable(a) && !clat_address(a)),
        main_defaults(system, family).any(|r| default_through(r, ifindex) && !r.translated()),
    )
}

/// FR-DISC-10: the uplinks that enable IPv4 and whose device has an IPv4
/// default in main only through translation (a gateway of the other
/// family), none native.
pub fn translated_only(config: &Resolved, identification: &Identification, system: &System) -> Vec<UplinkId> {
    config
        .uplinks
        .iter()
        .filter(|u| u.path(Family::V4).is_some())
        .filter(|u| {
            let Some(d) = identification.device(Block::Uplink(u.id)) else {
                return false;
            };
            let defaults: Vec<&ObservedRoute> = main_defaults(system, Family::V4)
                .filter(|r| default_through(r, d.index))
                .collect();
            defaults.iter().any(|r| r.translated()) && !defaults.iter().any(|r| !r.translated())
        })
        .map(|u| u.id)
        .collect()
}

/// FR-DISC-10's findings: `usable(id)` says whether an uplink's IPv4 path
/// is usable (ready and up); the remedy names those of the other uplinks,
/// and the configuration's way out only while the kill switch is off.
pub fn translation_detections(
    config: &Resolved,
    identification: &Identification,
    system: &System,
    usable: impl Fn(UplinkId) -> bool,
) -> Vec<Detection> {
    translated_only(config, identification, system)
        .into_iter()
        .filter_map(|id| {
            let u = config.uplink(id)?;
            let name = &u.name;
            let others: Vec<&str> = config
                .uplinks
                .iter()
                .filter(|o| o.id != id && o.path(Family::V4).is_some() && usable(o.id))
                .map(|o| o.name.as_str())
                .collect();
            let first = if others.is_empty() {
                let mut s = format!("IPv4-only sites are unreachable through {name}.");
                if !config.routing.overlay_kill_switch {
                    s += &format!(
                        " To let the system route IPv4 through {name}'s translation, remove [uplink.ipv4] from every line in the PolyWAN configuration; PolyWAN then no longer checks or fails over IPv4."
                    );
                }
                s
            } else {
                format!(
                    "IPv4 traffic uses {} while {name} offers IPv4 only through translation.",
                    others.join(" and ")
                )
            };
            Some(Detection {
                code: Code::ClatUnsupported,
                object: Object::path(name, Family::V4),
                summary: format!("{name}: IPv4 only through translation (CLAT), not used"),
                detail: format!(
                    "{first} Why: {name}'s network is IPv6-only and NetworkManager translates IPv4 over IPv6 (CLAT), which this version of PolyWAN does not route."
                ),
            })
        })
        .collect()
}

/// RFC 7335's IPv4 service continuity prefix, the CLAT's own addresses
/// (NetworkManager 1.58.1 gives its CLAT 192.0.0.5/32, scope global, with
/// the default `via inet6` the router's link-local address on the same
/// device, measured): never an address a provider offers.
pub(crate) fn clat_address(a: &ObservedAddress) -> bool {
    matches!(a.address, IpAddr::V4(v) if v.octets()[..3] == [192, 0, 0] && v.octets()[3] < 8)
}

/// FR-ROUTE-11: an uplink and a family it does not enable while it holds
/// global addresses of the family or main has a default of the family
/// through it (not through translation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferedFamily {
    pub uplink: String,
    pub family: Family,
}

/// The families offered on uplinks that do not enable them.
pub fn offered_families(config: &Resolved, identification: &Identification, system: &System) -> Vec<OfferedFamily> {
    let mut v = Vec::new();
    for u in &config.uplinks {
        let Some(d) = identification.device(Block::Uplink(u.id)) else {
            continue;
        };
        for family in Family::ALL.into_iter().filter(|f| u.path(*f).is_none()) {
            if offers(system, d.index, family) != (false, false) {
                v.push(OfferedFamily {
                    uplink: u.name.clone(),
                    family,
                });
            }
        }
    }
    v
}

/// FR-ROUTE-11's findings with the kill switch off (with it, FR-KS-6
/// reports the same condition): `family_not_enabled` when no uplink
/// enables the family, `line_family_unused` otherwise.
pub fn family_detections(config: &Resolved, identification: &Identification, system: &System) -> Vec<Detection> {
    if config.routing.overlay_kill_switch {
        return Vec::new();
    }
    offered_families(config, identification, system)
        .into_iter()
        .map(|o| {
            let (u, fam, key) = (&o.uplink, o.family.title(), o.family.key());
            let object = Object {
                family: Some(o.family),
                ..Object::uplink(u)
            };
            let enabled = config.uplinks.iter().any(|x| x.path(o.family).is_some());
            if enabled {
                Detection {
                    code: Code::LineFamilyUnused,
                    object,
                    summary: format!("{u} offers {fam}, not enabled for it"),
                    detail: format!(
                        "{u} offers {fam}, which is not enabled for {u} in the PolyWAN configuration, so {fam} connections use your other lines only. To use it, add an [uplink.{key}] section to {u}."
                    ),
                }
            } else {
                Detection {
                    code: Code::FamilyNotEnabled,
                    object,
                    summary: format!("{u} offers {fam}, but no line has {fam} enabled"),
                    detail: format!(
                        "To use {fam} with PolyWAN, add an [uplink.{key}] section to each line that offers it, such as {u}. To silence this, turn {fam} off on {u}. Why: {u} offers {fam}, but no line has {fam} enabled in the PolyWAN configuration, so {fam} connections follow the system's own routes without PolyWAN's health checks and failover, and programs that prefer {fam} can hang when that line fails."
                    ),
                }
            }
        })
        .collect()
}

/// FR-PROBE-6's `ping_unanswered` for `uplink`'s path of `family`: its ping
/// checks get no replies while TCP connections to its `icmp` targets
/// succeed. The example lists those targets as TCP ones; the login remedy
/// comes first when `login_first` (the kill switch on and
/// `overlay_not_connecting` naming the line).
pub fn ping_unanswered(uplink: &str, family: Family, targets: &[IpAddr], login_first: bool) -> Detection {
    let list: Vec<String> = targets
        .iter()
        .map(|a| {
            format!(
                "\"{}\"",
                Target::Tcp(std::net::SocketAddr::new(*a, crate::probe::BATCH_PORT))
            )
        })
        .collect();
    let tcp = format!(
        "add tcp: targets for {uplink} (for example [uplink.health.{}] targets = [{}])",
        family.key(),
        list.join(", ")
    );
    let login = format!("run polywan portal-login {uplink}");
    let remedy = if login_first {
        format!(
            "If {uplink} needs a login page, {login}. If {uplink} works for you, check it with TCP connections instead: {tcp}."
        )
    } else {
        format!(
            "If {uplink} works for you, check it with TCP connections: {tcp}. If {uplink} needs a login page, {login} instead."
        )
    };
    Detection {
        code: Code::PingUnanswered,
        object: Object::path(uplink, family),
        summary: format!("{uplink} ({family}): no replies to ping checks, TCP connections succeed"),
        detail: format!(
            "{remedy} Why: {uplink}'s ping checks receive no replies, while test TCP connections through {uplink} succeed."
        ),
    }
}

#[cfg(test)]
mod ping_tests {
    use super::*;

    #[test]
    fn ping_unanswered_gives_the_remedy_first_with_the_family_in_the_example() {
        let t: Vec<IpAddr> = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
            .iter()
            .map(|a| a.parse().unwrap())
            .collect();
        let d = ping_unanswered("wifi", Family::V4, &t, false);
        assert_eq!(
            d.detail,
            "If wifi works for you, check it with TCP connections: add tcp: targets for wifi (for example [uplink.health.ipv4] targets = [\"tcp:1.1.1.1:443\", \"tcp:8.8.8.8:443\", \"tcp:9.9.9.9:443\"]). If wifi needs a login page, run polywan portal-login wifi instead. Why: wifi's ping checks receive no replies, while test TCP connections through wifi succeed."
        );
        assert!(d.finding("now").is_some(), "a runtime finding");
        let v6: Vec<IpAddr> = vec!["2606:4700:4700::1111".parse().unwrap()];
        let d = ping_unanswered("wifi", Family::V6, &v6, true);
        assert!(
            d.detail
                .starts_with("If wifi needs a login page, run polywan portal-login wifi. "),
            "{}",
            d.detail
        );
        assert!(
            d.detail
                .contains("[uplink.health.ipv6] targets = [\"tcp:[2606:4700:4700::1111]:443\"]"),
            "{}",
            d.detail
        );
    }
}
