//! Detections that wait for their feature's runtime (design D13): pure
//! functions over the resolved configuration and the observed system,
//! wired into startup, reload validation, the status and `check-config`.
//! FR-POL-6's lists apply to the local policies, those of the kill switch
//! (FR-KS-1, FR-KS-6) while it is on.

use std::collections::BTreeMap;
use std::net::IpAddr;

use ipnet::IpNet;
use netlink_packet_route::route::RouteType;

use crate::checks::Findings;
use crate::config::{Diagnostic, Resolved};
use crate::doc::finding::logged;
use crate::doc::{Code, Finding, Object, ObjectKind};
use crate::identify::Identification;
use crate::model::{Family, UplinkId};
use crate::netlink::msg::{ObservedRoute, TABLE_MAIN};
use crate::system::System;

pub mod discovery;
pub mod routes;

/// A detection over the observed system before it has a time (FR-ROUTE-9,
/// FR-ROUTE-10): the status takes it with its runtime severity,
/// `check-config` with its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detection {
    pub code: Code,
    pub object: Object,
    pub summary: String,
    /// Remedy first, then why; complete without the summary.
    pub detail: String,
}

/// A check's diagnostic as a detection (its two texts kept).
impl From<crate::config::Diagnostic> for Detection {
    fn from(d: crate::config::Diagnostic) -> Detection {
        Detection {
            summary: d.summary().to_owned(),
            detail: d.detail().to_owned(),
            code: d.code,
            object: d.object,
        }
    }
}

impl Detection {
    /// Its substance, as [`Finding::substance`]'s default (FR-EV-1's
    /// material change).
    pub fn substance(&self) -> String {
        format!("{}\n{}", self.summary, self.detail)
    }

    /// Its runtime finding, with the one runtime severity its row gives.
    pub fn finding(&self, since: &str) -> Option<Finding> {
        let severity = *self.code.meta().runtime.first()?;
        logged(Finding::new(
            self.code,
            severity,
            self.object.clone(),
            self.summary.clone(),
            self.detail.clone(),
            since.to_owned(),
        ))
    }

    /// Its finding in `check-config`, with the severity its row gives there.
    pub fn diagnostic(&self) -> Option<Diagnostic> {
        let severity = *self.code.meta().check_config.first()?;
        Some(Diagnostic::new(
            self.code,
            severity,
            self.object.clone(),
            "",
            self.summary.clone(),
            self.detail.clone(),
        ))
    }
}

/// The `check-config` findings of `detections`.
pub fn findings(detections: &[Detection]) -> Findings {
    Findings {
        items: detections.iter().filter_map(Detection::diagnostic).collect(),
        notes: Vec::new(),
    }
}

/// Ranges that hold no global destination.
const NOT_GLOBAL: [&str; 13] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/3",
    "::/127",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
    "::ffff:0:0/96",
];

pub(crate) fn prefix(r: &ObservedRoute) -> IpNet {
    let (a, len) = r.destination.unwrap_or(match r.family {
        Family::V4 => (IpAddr::from([0u8; 4]), 0),
        Family::V6 => (IpAddr::from([0u16; 8]), 0),
    });
    IpNet::new(a, len).map_or_else(|_| IpNet::from(a), |n| n.trunc())
}

/// [`NOT_GLOBAL`], parsed once.
static NOT_GLOBAL_NETS: std::sync::LazyLock<Vec<IpNet>> =
    std::sync::LazyLock::new(|| NOT_GLOBAL.iter().map(|r| r.parse().expect("range")).collect());

/// Whether a prefix holds a global destination.
fn global(n: &IpNet) -> bool {
    !NOT_GLOBAL_NETS.iter().any(|r| r.contains(n))
}

/// Whether a route's destination holds a global destination.
pub(crate) fn global_prefix(r: &ObservedRoute) -> bool {
    global(&prefix(r))
}

/// Whether a main-table route of this length bypasses PolyWAN (INV-1).
pub(crate) fn bypasses(n: &IpNet) -> bool {
    n.prefix_len() > if n.addr().is_ipv4() { 1 } else { 7 }
}

/// The unicast routes of the main table with the interfaces of their
/// nexthops.
fn main_routes(system: &System) -> Vec<(IpNet, Vec<&str>)> {
    Family::ALL
        .into_iter()
        .flat_map(|f| system.routes_in(f, TABLE_MAIN))
        .filter(|r| r.kind == netlink_packet_route::route::RouteType::Unicast)
        .map(|r| {
            let names = r
                .nexthops
                .iter()
                .filter_map(|h| system.links.get(&h.ifindex).map(|l| l.name.as_str()))
                .collect();
            (prefix(r), names)
        })
        .collect()
}

/// Items separated by commas, for messages and logs.
pub(crate) fn list<T: std::fmt::Display>(items: &[T]) -> String {
    items.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

/// FR-KS-1: with the kill switch on, each interface that is neither an
/// uplink, a downlink nor an overlay and through which the main table
/// routes global destinations by routes longer than `/1` or `/7` (the
/// shorter ones are never used under the kill switch: the final guard,
/// FR-KS-6's tail); and FR-KS-6's `kill_switch_unmanaged_default`.
pub fn unmanaged_egress(cfg: &Resolved, identification: &Identification, system: &System) -> Findings {
    let mut f = Findings::default();
    if !cfg.routing.overlay_kill_switch {
        return f;
    }
    let known = |n: &str| n == "lo" || identification.names(n) || cfg.overlays.iter().any(|o| o.interface == n);
    let mut by: BTreeMap<&str, Vec<IpNet>> = BTreeMap::new();
    for (net, names) in main_routes(system) {
        if !global(&net) || !bypasses(&net) {
            continue;
        }
        for n in names.into_iter().filter(|n| !known(n)) {
            let v = by.entry(n).or_default();
            if !v.contains(&net) {
                v.push(net);
            }
        }
    }
    for (i, nets) in by {
        let nets = list(&nets);
        f.warning(
            Code::UnmanagedEgressInterface,
            Object::new(ObjectKind::Interface, i),
            format!("{i} carries internet routes ({nets}) outside the kill switch's protection"),
            format!(
                "If {i} is a VPN, declare it as an [[overlay]]; otherwise check why the main table routes internet destinations through it ({nets}). Why: the kill switch guards the lines and the declared overlays only: traffic that leaves through {i} is outside its protection."
            ),
        );
    }
    for d in unmanaged_defaults(cfg, identification, system, std::time::Instant::now()) {
        f.summarised(
            Code::KillSwitchUnmanagedDefault,
            crate::doc::CheckSeverity::Warning,
            d.object(),
            d.summary(),
            d.detail(),
        );
    }
    f
}

/// What an interface carrying an unmanaged family's default-like route is
/// (FR-KS-6's texts).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultVia {
    /// Link type `ppp`: an internet line or a VPN.
    Ppp,
    /// Another VPN-type interface (`tun`, `ovpn`).
    Vpn,
    /// A downlink, the route learnt from a Router Advertisement through
    /// this gateway.
    Announced(IpAddr),
    /// Anything else (a downlink's static route included).
    Other,
}

/// FR-KS-6: an interface that is neither an uplink nor an overlay through
/// which the main table holds a default-like route of a family the
/// configuration does not manage, while the kill switch is on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnmanagedDefault {
    pub interface: String,
    pub family: Family,
    pub via: DefaultVia,
}

/// FR-KS-6's present routes: unicast, of `/1` or `/7` or shorter, not
/// PolyWAN's, not expired, through a live next hop (any multipath member;
/// routes with a source prefix included), per interface and family.
pub fn unmanaged_defaults(
    cfg: &Resolved,
    identification: &Identification,
    system: &System,
    now: std::time::Instant,
) -> Vec<UnmanagedDefault> {
    let mut out: BTreeMap<(String, Family), DefaultVia> = BTreeMap::new();
    let families: Vec<Family> = Family::ALL.into_iter().filter(|f| cfg.has_tail(*f)).collect();
    if families.is_empty() {
        return Vec::new();
    }
    let downlinks = identification.downlink_names();
    for family in families {
        for r in crate::vpn::main_short(cfg, system, family, now).filter(|r| r.kind == RouteType::Unicast) {
            for h in r.nexthops.iter().filter(|h| !h.dead && !h.linkdown) {
                let Some(l) = system.links.get(&h.ifindex) else {
                    continue;
                };
                let n = l.name.as_str();
                if !crate::vpn::undeclared(cfg, identification, n) {
                    continue;
                }
                let via = if l.ppp {
                    DefaultVia::Ppp
                } else if l.vpn_type() {
                    DefaultVia::Vpn
                } else if let (true, true, Some(g)) = (
                    downlinks.iter().any(|d| d == n),
                    crate::discover::advertised(r),
                    h.gateway,
                ) {
                    DefaultVia::Announced(g)
                } else {
                    DefaultVia::Other
                };
                // One finding per interface and family; an announced route
                // names its gateway.
                out.entry((n.to_owned(), family))
                    .and_modify(|v| {
                        if matches!(via, DefaultVia::Announced(_)) {
                            *v = via;
                        }
                    })
                    .or_insert(via);
            }
        }
    }
    out.into_iter()
        .map(|((interface, family), via)| UnmanagedDefault { interface, family, via })
        .collect()
}

impl UnmanagedDefault {
    pub fn object(&self) -> Object {
        Object {
            family: Some(self.family),
            ..Object::new(ObjectKind::Interface, &self.interface)
        }
    }

    pub fn summary(&self) -> String {
        let fam = self.family.title();
        format!(
            "{}: {fam} blocked by the kill switch ({fam} is not enabled on any line)",
            self.interface
        )
    }

    pub fn detail(&self) -> String {
        let (i, fam, section) = (&self.interface, self.family.title(), self.family.key());
        let overlay = "only WireGuard and Tailscale VPNs declared as an [[overlay]] can carry all your traffic";
        let remedy = match self.via {
            DefaultVia::Ppp => format!(
                "If {i} is an internet line (PPPoE, a modem), declare it as a line with an [uplink.{section}] section. If it is a VPN, its default route stays blocked while the kill switch is on: {overlay}; to use {i} for it, turn the kill switch off. To silence this, turn {fam} off on {i}."
            ),
            DefaultVia::Vpn => format!(
                "If {i} is your VPN, its default route stays blocked while the kill switch is on: {overlay}; to use {i} for it, turn the kill switch off. To silence this, turn {fam} off on {i}."
            ),
            DefaultVia::Announced(g) => format!(
                "Another device on {i} announces itself as the {fam} gateway ({g}). To silence this, turn those announcements off on that device, or turn {fam} off on {i}."
            ),
            DefaultVia::Other => format!(
                "To use {fam} through {i}, declare it as a line with an [uplink.{section}] section. To silence this, remove {i}'s {fam} default route or turn {fam} off on {i}."
            ),
        };
        format!(
            "{remedy} Why: no line has {fam} enabled in the PolyWAN configuration, so the kill switch blocks the {fam} traffic that would leave through {i}'s default route; {i}'s routes to specific networks still work."
        )
    }
}

/// FR-KS-6: an uplink and a family it does not enable, with the
/// conditions that hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnmanagedFamily {
    pub uplink: String,
    pub id: UplinkId,
    pub family: Family,
    /// The uplink holds global addresses of the family.
    pub addresses: bool,
    /// The main table has a default route of the family through it.
    pub default_route: bool,
    /// The stages rejected traffic of the family through it within the
    /// last 10 minutes.
    pub rejected: bool,
}

impl UnmanagedFamily {
    /// The status line (FR-KS-6).
    pub fn summary(&self) -> String {
        let fam = self.family.title();
        format!("{}: {fam} blocked ({fam} not enabled for this line)", self.uplink)
    }

    /// The explanation and both remedies (FR-KS-6).
    pub fn detail(&self) -> String {
        let (u, fam, key) = (&self.uplink, self.family.title(), self.family.key());
        let first = if self.addresses || self.default_route {
            format!("Your provider offers {fam} on {u}, but {fam} is not enabled for {u} in the PolyWAN configuration.")
        } else {
            format!(
                "{fam} traffic is being attempted through {u}, but {fam} is not enabled for {u} in the PolyWAN configuration."
            )
        };
        let own = if self.family == Family::V6 {
            format!(
                " (if {u} has no IPv6 address of its own, see \"Lines without their own IPv6 address\" in the documentation)"
            )
        } else {
            String::new()
        };
        format!(
            "{first} The kill switch lets nothing leave a line unprotected, so new {fam} connections through {u} are blocked, including your devices' (only the kill switch's usual exceptions pass, such as VPN traffic and local-network essentials). To use {fam} on {u}: add an [uplink.{key}] section to {u}{own}. To silence this: turn {fam} off on {u}."
        )
    }

    pub fn object(&self) -> Object {
        Object::path(&self.uplink, self.family)
    }
}

/// FR-KS-6's conditions for every uplink and family it does not enable,
/// with the kill switch on; `rejected`: whether the stages rejected traffic
/// of the family through the uplink within the last 10 minutes.
pub fn unmanaged_families(
    cfg: &Resolved,
    identification: &Identification,
    system: &System,
    rejected: impl Fn(UplinkId, Family) -> bool,
) -> Vec<UnmanagedFamily> {
    let mut v = Vec::new();
    if !cfg.routing.overlay_kill_switch {
        return v;
    }
    for u in &cfg.uplinks {
        let link = identification
            .device(crate::identify::Block::Uplink(u.id))
            .and_then(|d| system.links.get(&d.index));
        for family in Family::ALL.into_iter().filter(|f| u.path(*f).is_none()) {
            let (addresses, default_route) =
                link.map_or((false, false), |l| discovery::offers(system, l.index, family));
            let rejected = rejected(u.id, family);
            if addresses || default_route || rejected {
                v.push(UnmanagedFamily {
                    uplink: u.name.clone(),
                    id: u.id,
                    family,
                    addresses,
                    default_route,
                    rejected,
                });
            }
        }
    }
    v
}

/// FR-KS-6 for `check-config` and startup: an error in `check-config`
/// (`strict`) when the uplink holds global addresses of the family, a
/// warning otherwise (startup continues).
pub fn kill_switch_families(
    cfg: &Resolved,
    identification: &Identification,
    system: &System,
    strict: bool,
) -> Findings {
    family_findings(unmanaged_families(cfg, identification, system, |_, _| false), |u| {
        strict && u.addresses
    })
}

/// FR-KS-6 for a reload: rejected only when the reload introduces the
/// conflict itself, by changing the managed families or by enabling the
/// kill switch, never because a provider added an address. Each
/// configuration's uplinks are identified in the view (FR-DISC-1).
pub fn reload_families(running: &Resolved, proposed: &Resolved, system: &System) -> Findings {
    let of = |c: &Resolved| crate::identify::identify(c, &system.links, &BTreeMap::new());
    let before = unmanaged_families(running, &of(running), system, |_, _| false);
    family_findings(unmanaged_families(proposed, &of(proposed), system, |_, _| false), |u| {
        u.addresses && !before.iter().any(|b| b.uplink == u.uplink && b.family == u.family)
    })
}

/// FR-KS-6's findings: an error for the families `error` selects, a warning
/// for the others.
fn family_findings(families: Vec<UnmanagedFamily>, error: impl Fn(&UnmanagedFamily) -> bool) -> Findings {
    let mut f = Findings::default();
    for u in families {
        if error(&u) {
            f.error(Code::KillSwitchUnmanagedFamily, u.object(), u.summary(), u.detail());
        } else {
            f.warning(Code::KillSwitchUnmanagedFamily, u.object(), u.summary(), u.detail());
        }
    }
    f
}

/// When the kill switch's verdict counters (`ks_STAGE_ID_FAMILY`) last
/// grew, for FR-KS-6's "rejected within the last 10 minutes".
#[derive(Clone, Debug, Default)]
pub struct Rejections {
    last: BTreeMap<String, u64>,
    grew: BTreeMap<(UplinkId, Family), u64>,
}

/// FR-KS-6's period.
pub const REJECTED_WITHIN_MS: u64 = 600_000;

impl Rejections {
    /// A table replacement with the counters `names` resets them: the
    /// next reading counts from zero, also for counters the table adds (the
    /// times already recorded stay).
    pub fn restart(&mut self, names: impl IntoIterator<Item = String>) {
        self.last = names.into_iter().map(|n| (n, 0)).collect();
    }

    /// A reading of PolyWAN's counters at `now` (milliseconds); a value
    /// lower than the previous one is a replaced table's.
    pub fn read(&mut self, now: u64, packets: &BTreeMap<String, u64>) {
        for (name, n) in packets {
            let Some((_, id, f)) = crate::nft::parse_kill_switch_counter(name) else {
                continue;
            };
            let grew = match self.last.insert(name.clone(), *n) {
                Some(before) if *n >= before => *n > before,
                // The first reading is a baseline; after a replacement,
                // anything counted is new.
                Some(_) => *n > 0,
                None => false,
            };
            if grew {
                self.grew.insert((id, f), now);
            }
        }
    }

    pub fn recent(&self, now: u64, id: UplinkId, family: Family) -> bool {
        self.grew
            .get(&(id, family))
            .is_some_and(|t| now.saturating_sub(*t) <= REJECTED_WITHIN_MS)
    }
}

/// Whether two prefixes share an address.
pub(crate) fn overlap(a: &IpNet, b: &IpNet) -> bool {
    a.contains(b) || b.contains(a)
}

/// FR-POL-6, online `check-config`: for each terminal local policy, the
/// main-table destinations it loses, routed through a configured uplink
/// outside its selection's tiers.
pub fn lost_destinations(cfg: &Resolved, identification: &Identification, system: &System) -> Findings {
    let mut f = Findings::default();
    let routes = main_routes(system);
    for (i, p) in cfg.local_policies.iter().enumerate().filter(|(_, p)| p.terminal) {
        let inside = cfg.members(p.selection);
        // An earlier policy that matches all of this policy's traffic to
        // the destination is reached first (first match: it returns, or
        // reports the destination itself).
        let earlier = |net: &IpNet| {
            cfg.local_policies[..i].iter().any(|q| {
                q.family == p.family
                    && q.who == p.who
                    && q.protocol.is_none_or(|x| p.protocol == Some(x))
                    && q.destination_port
                        .is_none_or(|(a, b)| p.destination_port.is_some_and(|(c, d)| a <= c && d <= b))
                    && q.destination.is_none_or(|d| d.contains(net))
            })
        };
        let mut by: BTreeMap<&str, Vec<IpNet>> = BTreeMap::new();
        for (route, names) in &routes {
            if Family::of(route.addr()) != p.family
                || !bypasses(route)
                || p.destination.is_some_and(|d| !overlap(&d, route))
            {
                continue;
            }
            // What the policy loses: the route, or its own destination when
            // the route is wider (PK6-R21).
            let net = match p.destination {
                Some(d) if route.contains(&d) => d,
                _ => *route,
            };
            if earlier(&net) {
                continue;
            }
            for n in names {
                if let Some(u) = cfg
                    .uplinks
                    .iter()
                    .find(|u| identification.uplink(u.id) == Some(&**n) && !inside.contains(&u.id))
                {
                    let v = by.entry(u.name.as_str()).or_default();
                    if !v.contains(&net) {
                        v.push(net);
                    }
                }
            }
        }
        for (uplink, nets) in by {
            let nets = list(&nets);
            f.info(
                Code::TerminalPolicyLostDestinations,
                Object::new(ObjectKind::Policy, &p.name),
                format!("local policy {:?} cannot reach {nets} through {uplink}", p.name),
                format!(
                    "To let local policy {:?} reach {nets} through {uplink}, add an earlier local policy for those destinations. Why: the main table routes them through {uplink}, a line outside the policy's selection, and the policy rejects its new connections through such lines.",
                    p.name
                ),
            );
        }
    }
    f
}

/// FR-POL-6, online `check-config`: local policies whose destination a
/// more specific main-table route covers, which wins under INV-1.
pub fn shadowed(cfg: &Resolved, system: &System) -> Findings {
    let mut f = Findings::default();
    let routes = main_routes(system);
    for p in &cfg.local_policies {
        let Some(d) = p.destination.filter(|d| d.prefix_len() > 0) else {
            continue;
        };
        for (net, names) in &routes {
            if Family::of(net.addr()) != p.family || !bypasses(net) || !overlap(&d, net) {
                continue;
            }
            let through = if names.is_empty() {
                String::new()
            } else {
                format!(" through {}", names.join(", "))
            };
            f.info(
                Code::PolicyDestinationShadowed,
                Object::new(ObjectKind::Policy, &p.name),
                format!(
                    "local policy {:?}: connections to {} follow the main table's route{through}, not the policy",
                    p.name,
                    if net.contains(&d) { d } else { *net }
                ),
                "To send them through the policy's lines, remove that route or leave it out of the policy's destination. Why: destinations covered by a main-table route longer than /1 (IPv4) or /7 (IPv6) are routed by the main table before any policy.".to_owned(),
            );
        }
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;
    use crate::netlink::msg::{ObservedAddress, ObservedHop, ObservedLink};
    use netlink_packet_route::address::AddressFlags;
    use netlink_packet_route::route::RouteType;

    fn link(index: u32, name: &str) -> ObservedLink {
        ObservedLink {
            index,
            name: name.into(),
            up: true,
            lower_up: true,
            point_to_point: false,
            kind: None,
            ppp: false,
            mtu: None,
            stack: Default::default(),
            permanent_address: None,
        }
    }

    fn route(dest: Option<&str>, ifindex: u32, gateway: Option<&str>) -> ObservedRoute {
        let net: Option<IpNet> = dest.map(|d| d.parse().unwrap());
        let family = match (net, gateway) {
            (Some(n), _) => Family::of(n.addr()),
            (None, Some(g)) => Family::of(g.parse().unwrap()),
            (None, None) => Family::V4,
        };
        ObservedRoute {
            family,
            table: TABLE_MAIN,
            protocol: 2,
            metric: 0,
            destination: net.map(|n| (n.addr(), n.prefix_len())),
            kind: RouteType::Unicast,
            source: None,
            source_prefix: None,
            tos: 0,
            nexthops: vec![ObservedHop {
                ifindex,
                gateway: gateway.map(|g| g.parse().unwrap()),
                weight: 1,
                onlink: false,
                dead: false,
                linkdown: false,
            }],
            nexthop_id: None,
            encap: false,
            preference: 0,
            expires_at: None,
        }
    }

    fn system(routes: Vec<ObservedRoute>, addresses: &[(u32, &str)]) -> System {
        let scope = crate::system::Scope {
            polywan_tables: std::iter::once(1000..=1191).collect(),
            ..Default::default()
        };
        let mut s = System::default();
        for (i, n) in [(2, "wana"), (3, "wanb"), (4, "lan"), (5, "tun0"), (6, "wg0")] {
            s.links.insert(i, link(i, n));
        }
        for (index, a) in addresses {
            let n: IpNet = a.parse().unwrap();
            let a = ObservedAddress {
                index: *index,
                family: Family::of(n.addr()),
                address: n.addr(),
                prefix_len: n.prefix_len(),
                peer: None,
                scope: 0,
                flags: AddressFlags::Permanent,
            };
            s.addresses.insert((a.index, a.address), a);
        }
        for r in routes {
            s.insert_route(&scope, r);
        }
        s
    }

    const BASE: &str = "[routing]\noverlay_kill_switch = true\n[[downlink]]\ninterface = \"lan\"\n\
        [[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n\
        [[uplink]]\nname = \"b\"\ninterface = \"wanb\"\npriority = 1\n[uplink.ipv4]\n\
        [[overlay]]\ninterface = \"wg0\"\n";

    /// FR-CFG-13: a terminal forwarded policy without `family` cannot keep
    /// IPv6, forwarded but not managed, off a line holding a global IPv6
    /// address; not reported when IPv6 is not forwarded or the policy fixes
    /// its family.
    #[test]
    fn fr_cfg_13_a_terminal_policy_in_an_unmanaged_family() {
        let text = "[[downlink]]\ninterface = \"lan\"\n\
            [[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n\
            [[policy]]\nname = \"web\"\nprotocol = \"tcp\"\ndestination_port = 443\nuplink = \"a\"\nfallback = \"block\"\n";
        let s = system(Vec::new(), &[(2, "2001:db8:a::2/64")]);
        let check = |text: &str, forwarding: &[Family]| {
            crate::checks::unmanaged_family(&config::parse(text).unwrap(), &s, forwarding)
        };
        let f = check(text, &[Family::V4, Family::V6]);
        crate::doc::testing::expect_code(&f, Code::TerminalPolicyUnmanagedFamily);
        assert_eq!(f.items.len(), 1, "{f:?}");
        assert!(check(text, &[Family::V4]).items.is_empty());
        let fixed = text.replace(
            "uplink = \"a\"\nfallback",
            "family = \"ipv4\"\nuplink = \"a\"\nfallback",
        );
        assert!(check(&fixed, &[Family::V4, Family::V6]).items.is_empty());
    }

    #[test]
    fn fr_ks_1_interfaces_outside_the_kill_switch() {
        let cfg = config::resolved(BASE);
        // tun0's split default is never used under the kill switch (the
        // final guard): only its global route longer than /1 is listed.
        let s = system(
            vec![
                route(Some("0.0.0.0/1"), 5, None),
                route(Some("198.51.100.0/24"), 5, None),
                route(Some("10.8.0.0/24"), 5, None),
                route(None, 6, None),
                route(Some("192.0.2.0/24"), 4, None),
            ],
            &[],
        );
        let f = unmanaged_egress(
            &cfg,
            &crate::identify::identify(&cfg, &s.links, &Default::default()),
            &s,
        );
        crate::doc::testing::expect_code(&f, Code::UnmanagedEgressInterface);
        assert_eq!(f.items.len(), 1, "{f:?}");
        assert_eq!(f.items[0].code, Code::UnmanagedEgressInterface);
        assert!(
            f.items[0].detail().starts_with("If tun0 is a VPN"),
            "{}",
            f.items[0].detail()
        );
        assert!(
            f.items[0].detail().contains("(198.51.100.0/24)"),
            "{}",
            f.items[0].detail()
        );
        let off = config::resolved(&BASE.replace("overlay_kill_switch = true", ""));
        assert!(
            unmanaged_egress(
                &off,
                &crate::identify::identify(&off, &s.links, &Default::default()),
                &s
            )
            .items
            .is_empty()
        );
    }

    /// FR-KS-6's undeclared interfaces: an unmanaged family's default-like
    /// routes through interfaces that are neither uplinks nor overlays,
    /// one finding per interface and family, the text by what it is.
    #[test]
    fn fr_ks_6_unmanaged_defaults_of_undeclared_interfaces() {
        let cfg = config::resolved(BASE);
        let mut announced = route(None, 4, Some("fe80::1"));
        announced.protocol = u8::from(netlink_packet_route::route::RouteProtocol::Ra);
        let mut lan_static = route(Some("::/1"), 4, Some("fe80::2"));
        lan_static.protocol = 4;
        let s = system(
            vec![
                route(None, 5, Some("fe80::9")),
                route(Some("2001:db8:5::/48"), 5, Some("fe80::9")),
                announced,
                lan_static,
                route(None, 2, Some("fe80::3")),
                route(None, 6, Some("fe80::4")),
                route(None, 5, None),
            ],
            &[],
        );
        let id = crate::identify::identify(&cfg, &s.links, &Default::default());
        let v = unmanaged_defaults(&cfg, &id, &s, std::time::Instant::now());
        assert_eq!(
            v,
            [
                UnmanagedDefault {
                    interface: "lan".into(),
                    family: Family::V6,
                    via: DefaultVia::Announced("fe80::1".parse().unwrap()),
                },
                UnmanagedDefault {
                    interface: "tun0".into(),
                    family: Family::V6,
                    via: DefaultVia::Other,
                },
            ]
        );
        assert_eq!(
            v[0].summary(),
            "lan: IPv6 blocked by the kill switch (IPv6 is not enabled on any line)"
        );
        assert!(
            v[0].detail()
                .starts_with("Another device on lan announces itself as the IPv6 gateway (fe80::1)."),
            "{}",
            v[0].detail()
        );
        assert!(
            v[1].detail()
                .starts_with("To use IPv6 through tun0, declare it as a line with an [uplink.ipv6] section."),
            "{}",
            v[1].detail()
        );
        assert!(
            v[1].detail()
                .ends_with("tun0's routes to specific networks still work."),
            "{}",
            v[1].detail()
        );
        let f = unmanaged_egress(&cfg, &id, &s);
        assert_eq!(
            f.items
                .iter()
                .filter(|d| d.code == Code::KillSwitchUnmanagedDefault)
                .count(),
            2,
            "{f:?}"
        );
        // A ppp link: the line-or-VPN text.
        let mut ppp = s.clone();
        ppp.links.get_mut(&5).unwrap().ppp = true;
        let v = unmanaged_defaults(&cfg, &id, &ppp, std::time::Instant::now());
        assert!(
            v[1].detail()
                .starts_with("If tun0 is an internet line (PPPoE, a modem)"),
            "{}",
            v[1].detail()
        );
        // Without the kill switch, or with IPv6 managed: nothing.
        let off = config::resolved(&BASE.replace("overlay_kill_switch = true", ""));
        assert!(unmanaged_defaults(&off, &id, &s, std::time::Instant::now()).is_empty());
        let managed =
            config::resolved(&BASE.replacen("[uplink.ipv4]", "[uplink.ipv4]\n[uplink.ipv6]\nnat = \"masquerade\"", 1));
        let id = crate::identify::identify(&managed, &s.links, &Default::default());
        assert!(unmanaged_defaults(&managed, &id, &s, std::time::Instant::now()).is_empty());
    }

    /// FR-KS-6's conditions, texts, severities and the reload rule.
    #[test]
    fn fr_ks_6_unmanaged_families() {
        let cfg = config::resolved(BASE);
        let s = system(vec![route(None, 3, Some("fe80::1"))], &[(2, "2001:db8::5/64")]);
        let v = unmanaged_families(
            &cfg,
            &crate::identify::identify(&cfg, &s.links, &Default::default()),
            &s,
            |_, _| false,
        );
        assert_eq!(v.len(), 2);
        assert!(v[0].addresses && !v[0].default_route && v[0].uplink == "a");
        assert!(!v[1].addresses && v[1].default_route && v[1].uplink == "b");
        assert_eq!(v[0].summary(), "a: IPv6 blocked (IPv6 not enabled for this line)");
        assert_eq!(
            v[0].detail(),
            "Your provider offers IPv6 on a, but IPv6 is not enabled for a in the PolyWAN configuration. The kill switch lets nothing leave a line unprotected, so new IPv6 connections through a are blocked, including your devices' (only the kill switch's usual exceptions pass, such as VPN traffic and local-network essentials). To use IPv6 on a: add an [uplink.ipv6] section to a (if a has no IPv6 address of its own, see \"Lines without their own IPv6 address\" in the documentation). To silence this: turn IPv6 off on a."
        );
        // Rejected traffic only: the first sentence changes.
        let empty = system(Vec::new(), &[]);
        let i = crate::identify::identify(&cfg, &empty.links, &Default::default());
        let r = unmanaged_families(&cfg, &i, &empty, |id, f| id.get() == 1 && f == Family::V6);
        assert_eq!(r.len(), 1);
        assert!(
            r[0].detail()
                .starts_with("IPv6 traffic is being attempted through a, but")
        );
        // check-config: an error only with global addresses; startup never.
        let c = kill_switch_families(
            &cfg,
            &crate::identify::identify(&cfg, &s.links, &Default::default()),
            &s,
            true,
        );
        crate::doc::testing::expect_code(&c, Code::KillSwitchUnmanagedFamily);
        assert_eq!(c.errors().len(), 1);
        assert_eq!(c.items.len(), 2);
        assert!(
            !kill_switch_families(
                &cfg,
                &crate::identify::identify(&cfg, &s.links, &Default::default()),
                &s,
                false
            )
            .has_errors()
        );
        // A reload that enables the kill switch introduces the conflict; one
        // that keeps it does not.
        let off = config::resolved(&BASE.replace("overlay_kill_switch = true", ""));
        assert!(reload_families(&off, &cfg, &s).has_errors());
        assert!(!reload_families(&cfg, &cfg, &s).has_errors());
        let v6 = config::resolved(&BASE.replace(
            "interface = \"wana\"\npriority = 1\n[uplink.ipv4]\n",
            "interface = \"wana\"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\nnat = \"masquerade\"\n",
        ));
        assert!(
            reload_families(&v6, &cfg, &s).has_errors(),
            "IPv6 no longer enabled on a"
        );
    }

    #[test]
    fn rejections_within_ten_minutes() {
        let mut r = Rejections::default();
        let p = |n| BTreeMap::from([("ks_output_1_ipv6".to_owned(), n), ("fw_seen_0_ipv4".to_owned(), 9)]);
        let names = || ["ks_output_1_ipv6".to_owned(), "ks_post_1_ipv6".to_owned()];
        let a = UplinkId::new(1).unwrap();
        r.read(0, &p(4));
        assert!(!r.recent(0, a, Family::V6), "a baseline");
        r.read(10_000, &p(5));
        assert!(r.recent(10_000, a, Family::V6));
        assert!(r.recent(610_000, a, Family::V6));
        assert!(!r.recent(610_001, a, Family::V6));
        // A replaced table counts from zero again, also a counter it adds.
        r.restart(names());
        r.read(700_000, &p(5));
        assert!(r.recent(700_000, a, Family::V6), "5 new ones after 5 old ones");
        let mut fresh = Rejections::default();
        fresh.restart(names());
        fresh.read(0, &BTreeMap::from([("ks_post_1_ipv6".to_owned(), 2)]));
        assert!(fresh.recent(0, a, Family::V6), "counted before the first reading");
    }

    #[test]
    fn fr_pol_6_lost_and_shadowed_destinations() {
        let text = format!(
            "{}[[policy]]\nname = \"backups\"\nscope = \"local\"\nfamily = \"ipv4\"\nuser = 34\nuplink = \"a\"\nfallback = \"block\"\n\
             [[policy]]\nname = \"nas\"\nscope = \"local\"\nfamily = \"ipv4\"\nuser = 34\ndestination = \"192.168.0.0/16\"\nuplink = \"b\"\n",
            BASE.replace("[routing]\noverlay_kill_switch = true\n", "")
        );
        let cfg = config::resolved(&text);
        let s = system(
            vec![
                route(Some("192.168.100.0/24"), 3, None),
                route(Some("198.51.100.0/24"), 2, None),
                route(None, 3, Some("192.168.100.1")),
            ],
            &[],
        );
        let lost = lost_destinations(
            &cfg,
            &crate::identify::identify(&cfg, &s.links, &Default::default()),
            &s,
        );
        crate::doc::testing::expect_code(&lost, Code::TerminalPolicyLostDestinations);
        assert_eq!(lost.items.len(), 1, "{lost:?}");
        assert!(
            lost.items[0].detail().contains("reach 192.168.100.0/24 through b"),
            "{lost:?}"
        );
        // The remedy: an earlier policy for that destination through b.
        let remedied = config::resolved(
            &text.replace(
                "[[policy]]\nname = \"backups\"",
                "[[policy]]\nname = \"modem\"\nscope = \"local\"\nfamily = \"ipv4\"\nuser = 34\ndestination = \"192.168.100.0/24\"\nuplink = \"b\"\n[[policy]]\nname = \"backups\"",
            ));
        assert!(
            lost_destinations(
                &remedied,
                &crate::identify::identify(&remedied, &s.links, &Default::default()),
                &s
            )
            .items
            .is_empty()
        );
        // A terminal policy for one modem address, an earlier policy for
        // that address: the wider route is not lost either (PK6-R21).
        let narrow = config::resolved(
            &text.replace(
                "[[policy]]\nname = \"backups\"\nscope = \"local\"\nfamily = \"ipv4\"\nuser = 34\n",
                "[[policy]]\nname = \"modem\"\nscope = \"local\"\nfamily = \"ipv4\"\nuser = 34\ndestination = \"192.168.100.1/32\"\nuplink = \"b\"\n[[policy]]\nname = \"backups\"\nscope = \"local\"\nfamily = \"ipv4\"\nuser = 34\ndestination = \"192.168.100.1/32\"\n",
            ));
        assert!(
            lost_destinations(
                &narrow,
                &crate::identify::identify(&narrow, &s.links, &Default::default()),
                &s
            )
            .items
            .is_empty(),
            "{:?}",
            lost_destinations(
                &narrow,
                &crate::identify::identify(&narrow, &s.links, &Default::default()),
                &s
            )
        );
        let sh = shadowed(&cfg, &s);
        crate::doc::testing::expect_code(&sh, Code::PolicyDestinationShadowed);
        assert_eq!(sh.items.len(), 1, "{sh:?}");
        assert_eq!(sh.items[0].object.name.as_str(), "nas");
        assert!(sh.items[0].summary().contains("connections to 192.168.100.0/24 follow"));
    }

    /// Design note 12 D9: discovery's detections over the view (FR-DISC-8,
    /// FR-PROBE-2, FR-DISC-10, FR-ROUTE-11), their objects and remedies.
    #[test]
    fn discovery_detections() {
        use discovery::*;
        let off = |c: &str| config::resolved(&c.replace("overlay_kill_switch = true", ""));
        let identify = |c: &Resolved, s: &System| crate::identify::identify(c, &s.links, &Default::default());
        // FR-DISC-8: the downlink's prefix missing, then present.
        let cfg = off(BASE);
        let s = system(Vec::new(), &[(4, "192.168.1.1/24")]);
        let m = missing_prefixes(&s, &cfg, &identify(&cfg, &s), &mut Vec::new());
        assert_eq!(m.len(), 1);
        let d = m[0].detection();
        assert_eq!(d.code, Code::DownlinkPrefixMissing);
        assert_eq!(
            d.summary,
            "lan: its network 192.168.1.0/24 is missing from the main routing table"
        );
        assert!(
            d.detail.starts_with("Configure lan's address 192.168.1.1/24 so that"),
            "{}",
            d.detail
        );
        // A link coming up, not yet operationally up (its connected route
        // follows): nothing until it is.
        let mut s = system(Vec::new(), &[(4, "192.168.1.1/24")]);
        let lan = s.links.get_mut(&4).unwrap();
        lan.stack.operstate = Some(3);
        assert!(missing_prefixes(&s, &cfg, &identify(&cfg, &s), &mut Vec::new()).is_empty());
        s.links.get_mut(&4).unwrap().stack.operstate = Some(6);
        assert_eq!(
            missing_prefixes(&s, &cfg, &identify(&cfg, &s), &mut Vec::new()).len(),
            1
        );
        let s = system(vec![route(Some("192.168.1.0/24"), 4, None)], &[(4, "192.168.1.1/24")]);
        assert!(missing_prefixes(&s, &cfg, &identify(&cfg, &s), &mut Vec::new()).is_empty());
        // FR-PROBE-2: one detection per path naming both local targets.
        let targets = off(&BASE.replacen(
            "priority = 1\n[uplink.ipv4]\n",
            "priority = 1\n[uplink.ipv4]\n[uplink.health.ipv4]\ntargets = [\"icmp:203.0.113.9\", \"icmp:198.51.100.50\", \"icmp:8.8.8.8\"]\n",
            1,
        ));
        let s = system(Vec::new(), &[(4, "198.51.100.1/24"), (3, "203.0.113.9/32")]);
        let t = local_targets(&crate::checks::local_addresses(&s), &targets, &identify(&targets, &s));
        assert_eq!(t.len(), 2, "{t:?}");
        let d = local_target_detections(&t);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].object, Object::path("a", Family::V4));
        assert_eq!(
            d[0].summary,
            "a: IPv4 probes no longer test the line: target icmp:203.0.113.9, icmp:198.51.100.50"
        );
        assert!(d[0].detail.contains("on wanb"), "{}", d[0].detail);
        assert!(
            d[0].detail.contains("inside 198.51.100.0/24, the network of lan"),
            "{}",
            d[0].detail
        );
        // FR-DISC-10: a's IPv4 default only through translation; the
        // remedy names b while b's IPv4 path is usable.
        let clat = route(None, 2, None);
        let clat = ObservedRoute {
            nexthops: vec![ObservedHop {
                gateway: Some("fe80::1".parse().unwrap()),
                ..clat.nexthops[0]
            }],
            ..clat
        };
        let s = system(vec![clat.clone()], &[(2, "192.0.0.5/32"), (2, "2001:db8::5/64")]);
        let i = identify(&cfg, &s);
        assert_eq!(translated_only(&cfg, &i, &s), vec![UplinkId::new(1).unwrap()]);
        let d = translation_detections(&cfg, &i, &s, |_| true);
        assert_eq!(d[0].object, Object::path("a", Family::V4));
        assert!(
            d[0].detail.starts_with(
                "IPv4 traffic uses b while a offers IPv4 only through translation. Why: a's network is IPv6-only"
            ),
            "{}",
            d[0].detail
        );
        let d = translation_detections(&cfg, &i, &s, |_| false);
        assert!(d[0].detail.starts_with("IPv4-only sites are unreachable through a. To let the system route IPv4 through a's translation, remove [uplink.ipv4]"), "{}", d[0].detail);
        let ks = config::resolved(BASE);
        let d = translation_detections(&ks, &identify(&ks, &s), &s, |_| false);
        assert!(
            d[0].detail
                .starts_with("IPv4-only sites are unreachable through a. Why:"),
            "{}",
            d[0].detail
        );
        // A native default beside it: nothing.
        let s2 = system(vec![clat, route(None, 2, Some("192.0.2.1"))], &[]);
        assert!(translated_only(&cfg, &identify(&cfg, &s2), &s2).is_empty());
        // FR-ROUTE-11: a offers IPv6 (address), no line enables it; the
        // CLAT's address and default are not IPv4 offered.
        let f = family_detections(&cfg, &i, &s);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].code, Code::FamilyNotEnabled);
        assert_eq!(f[0].object.family, Some(Family::V6));
        assert!(f[0].detail.starts_with(
            "To use IPv6 with PolyWAN, add an [uplink.ipv6] section to each line that offers it, such as a."
        ));
        let v6 = off(&BASE.replacen(
            "interface = \"wanb\"\npriority = 1\n[uplink.ipv4]\n",
            "interface = \"wanb\"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\nnat = \"none\"\n",
            1,
        ));
        let f = family_detections(&v6, &identify(&v6, &s), &s);
        assert_eq!(f.len(), 1, "{f:?}");
        crate::doc::testing::expect_code(&f, Code::LineFamilyUnused);
        assert_eq!(f[0].summary, "a offers IPv6, not enabled for it");
        // IPv4 not enabled on a CLAT line: nothing for IPv4.
        let v6only = off(&BASE.replacen(
            "interface = \"wana\"\npriority = 1\n[uplink.ipv4]\n",
            "interface = \"wana\"\npriority = 1\n[uplink.ipv6]\nnat = \"none\"\n",
            1,
        ));
        assert!(offered_families(&v6only, &identify(&v6only, &s), &s).is_empty());
        // With the kill switch, FR-KS-6 reports it instead.
        assert!(family_detections(&ks, &identify(&ks, &s), &s).is_empty());
    }
}
