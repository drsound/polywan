//! Planner (SPEC.md §12.2): a pure function from the configuration and the
//! observed state of the paths, selections, overlays, portal-login window and
//! VPN default to the routing artifacts PolyWAN wants installed: the rules of
//! FR-ROUTE-3 (layout H) and the routes of the table layout of §4.3. It
//! renders decisions made elsewhere (health, the active set and every
//! selection's selected members are the State's, §4.4) and decides none.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use ipnet::IpNet;

use crate::config::Resolved;
use crate::model::{Family, FieldValue, FwMask, Number, PathKey, UplinkId};

/// What a rule does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Action {
    Lookup(u32),
    /// `lookup TABLE suppress_prefixlength N` (the bypasses of INV-1).
    LookupSuppress {
        table: u32,
        prefixlen: u8,
    },
    /// `goto PRIORITY` (to a `nop` landing).
    Goto(u32),
    Nop,
    Unreachable,
}

/// The selectors of a rule, as FR-ROUTE-3 writes them. An empty selector
/// matches every lookup.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Selector {
    /// `not`: the whole match inverted (`FIB_RULE_INVERT`); FR-ROUTE-3 uses
    /// it only with a mark and no other selector (`not fwmark V/M`).
    pub invert: bool,
    /// `from ADDRESS`, a host.
    pub source: Option<IpAddr>,
    /// `to PREFIX`.
    pub destination: Option<IpNet>,
    /// `fwmark MARK/MASK`; a zero mark with a non-zero mask selects zero bits.
    pub fwmark: Option<(u32, u32)>,
    /// `iif lo`: router-originated lookups only.
    pub iif_lo: bool,
    /// `oif NAME`.
    pub oif: Option<String>,
    /// `uidrange FIRST-LAST`.
    pub uid: Option<(u32, u32)>,
    /// `ipproto N`.
    pub ipproto: Option<u8>,
    /// `dport FIRST-LAST`.
    pub dport: Option<(u16, u16)>,
}

impl Selector {
    pub(crate) fn mark(mark: u32, mask: u32) -> Selector {
        Selector {
            fwmark: Some((mark, mask)),
            ..Selector::default()
        }
    }

    pub(crate) fn local() -> Selector {
        Selector {
            iif_lo: true,
            ..Selector::default()
        }
    }
}

/// Role of a rule in layout H (FR-ROUTE-3), by its priority's offset from
/// `rule_priority_base`; it orders installation (FR-REC-1) and removal
/// (FR-REC-4). Indexes: overlays i = 0…15 in declaration order, local
/// policies k = 0…38 in declaration order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RuleKind {
    /// B + id.
    ProbeLookup(UplinkId),
    /// B + 64.
    ProbeGuard,
    /// B + 100.
    MainBypass,
    /// B + 101: transports skip the overlay bypass.
    BypassEscape,
    /// B + 102: router-originated lookups without foreign mark bits.
    BypassLocal,
    /// B + 103: router-originated lookups with foreign mark bits.
    BypassForeign,
    /// B + 104.
    BypassLanding,
    /// B + 105 + i.
    OverlayBypass(u8),
    /// B + 199.
    EscapeLanding,
    /// B + 200 + id: connections pinned to an uplink's or overlay's path.
    PinnedLookup(UplinkId),
    /// B + 264: a pinned transport whose path has no route goes to the
    /// default stage.
    PathEscape,
    /// B + 265.
    PathGuard,
    /// B + 300 + id.
    SourceLookup(UplinkId),
    /// B + 364: a transport whose source address's path has no route goes
    /// to the default stage.
    SourceEscape,
    /// B + 365.
    SourceGuard,
    /// B + 400 + s.
    SelectionLookup(Number),
    /// B + 464.
    TerminalGuard,
    /// B + 465.
    StopRule,
    /// B + 466: lookups constrained to an uplink's interface.
    InterfaceLookup,
    /// B + 467: transports skip the local policies.
    LocalEscape,
    /// B + 468.
    TransitionGuard,
    /// B + 500 + 2k.
    LocalPolicyLookup(u8),
    /// B + 501 + 2k.
    LocalPolicyEnd(u8),
    /// B + 578: landing of the default stage.
    DefaultLanding,
    /// B + 579.
    PortalLookup,
    /// B + 580: transports skip the overlay defaults and the VPN default.
    DefaultEscape,
    /// B + 581.
    DefaultLocal,
    /// B + 582.
    DefaultForeign,
    /// B + 583.
    DefaultLocalLanding,
    /// B + 584 + i.
    OverlayDefault(u8),
    /// B + 600.
    VpnDefault,
    /// B + 601.
    DefaultEscapeLanding,
    /// B + 602.
    Balance,
    /// B + 699.
    FinalGuard,
    /// 32500: the unmanaged-family tail's anchor (FR-ROUTE-3, FR-KS-6).
    TailAnchor,
    /// 32501: a declared transport keeps the main table's choice.
    TailTransport,
    /// 32502: the main table's routes longer than `/1` or `/7`.
    TailBypass,
    /// 32503: the unmanaged-family guard.
    TailGuard,
}

impl RuleKind {
    /// The kind of the rule at `offset` from the priority base, if layout H
    /// has one there.
    pub fn at(offset: u32) -> Option<RuleKind> {
        let small = |base: u32| u8::try_from(offset - base).ok();
        let id = |base| UplinkId::new(small(base)?);
        Some(match offset {
            1..=63 => RuleKind::ProbeLookup(id(0)?),
            64 => RuleKind::ProbeGuard,
            100 => RuleKind::MainBypass,
            101 => RuleKind::BypassEscape,
            102 => RuleKind::BypassLocal,
            103 => RuleKind::BypassForeign,
            104 => RuleKind::BypassLanding,
            105..=120 => RuleKind::OverlayBypass(small(105)?),
            199 => RuleKind::EscapeLanding,
            201..=263 => RuleKind::PinnedLookup(id(200)?),
            264 => RuleKind::PathEscape,
            265 => RuleKind::PathGuard,
            301..=363 => RuleKind::SourceLookup(id(300)?),
            364 => RuleKind::SourceEscape,
            365 => RuleKind::SourceGuard,
            401..=431 => RuleKind::SelectionLookup(Number::new(small(400)?)?),
            464 => RuleKind::TerminalGuard,
            465 => RuleKind::StopRule,
            466 => RuleKind::InterfaceLookup,
            467 => RuleKind::LocalEscape,
            468 => RuleKind::TransitionGuard,
            500..=577 if offset.is_multiple_of(2) => RuleKind::LocalPolicyLookup(small(500)? / 2),
            500..=577 => RuleKind::LocalPolicyEnd(small(501)? / 2),
            578 => RuleKind::DefaultLanding,
            579 => RuleKind::PortalLookup,
            580 => RuleKind::DefaultEscape,
            581 => RuleKind::DefaultLocal,
            582 => RuleKind::DefaultForeign,
            583 => RuleKind::DefaultLocalLanding,
            584..=599 => RuleKind::OverlayDefault(small(584)?),
            600 => RuleKind::VpnDefault,
            601 => RuleKind::DefaultEscapeLanding,
            602 => RuleKind::Balance,
            699 => RuleKind::FinalGuard,
            _ => return None,
        })
    }
}

/// A routing rule. Every PolyWAN rule carries the configured protocol, which is
/// part of its identity (FR-REC-6) and is not repeated here.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Rule {
    pub family: Family,
    pub priority: u32,
    pub selector: Selector,
    pub action: Action,
    pub kind: RuleKind,
}

/// The name iproute2 gives an IP protocol number in `ip rule show`.
fn protocol_name(p: u8) -> String {
    match p {
        1 => "icmp".into(),
        6 => "tcp".into(),
        17 => "udp".into(),
        58 => "ipv6-icmp".into(),
        132 => "sctp".into(),
        n => n.to_string(),
    }
}

/// The table's name in `ip rule show`.
fn table_name(t: u32) -> String {
    match t {
        254 => "main".into(),
        t => t.to_string(),
    }
}

/// `ip rule show` text (iproute2's order of selectors), without the
/// protocol.
impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = &self.selector;
        write!(f, "{}:\t", self.priority)?;
        if s.invert {
            f.write_str("not ")?;
        }
        match s.source {
            Some(a) => write!(f, "from {a}")?,
            None => f.write_str("from all")?,
        }
        if let Some(d) = s.destination {
            write!(f, " to {d}")?;
        }
        match s.fwmark {
            Some((0, k)) => write!(f, " fwmark 0/{k:#x}")?,
            Some((m, k)) => write!(f, " fwmark {m:#x}/{k:#x}")?,
            None => {}
        }
        if s.iif_lo {
            f.write_str(" iif lo")?;
        }
        if let Some(o) = &s.oif {
            write!(f, " oif {o}")?;
        }
        if let Some((a, b)) = s.uid {
            write!(f, " uidrange {a}-{b}")?;
        }
        if let Some(p) = s.ipproto {
            write!(f, " ipproto {}", protocol_name(p))?;
        }
        match s.dport {
            Some((a, b)) if a == b => write!(f, " dport {a}")?,
            Some((a, b)) => write!(f, " dport {a}-{b}")?,
            None => {}
        }
        match self.action {
            Action::Lookup(t) => write!(f, " lookup {}", table_name(t)),
            Action::LookupSuppress { table, prefixlen } => {
                write!(f, " lookup {} suppress_prefixlength {prefixlen}", table_name(table))
            }
            Action::Goto(p) => write!(f, " goto {p}"),
            Action::Nop => f.write_str(" nop"),
            Action::Unreachable => f.write_str(" unreachable"),
        }
    }
}

/// One next hop of a route. `gateway: None` is a device route (IPv4
/// point-to-point interfaces, FR-DISC-3, and VPN default copies without a
/// gateway, FR-ROUTE-9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NextHop {
    pub ifindex: u32,
    pub gateway: Option<IpAddr>,
    pub onlink: bool,
    /// 1–256 (FR-ROUTE-2); 1 for single-path routes.
    pub weight: u16,
}

/// A route of a PolyWAN table, with the fixed metric 100 (§4.3). Every
/// table but the VPN default's holds at most one, a default route.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Route {
    pub family: Family,
    pub table: u32,
    /// `None`: the default route.
    pub destination: Option<IpNet>,
    pub source: Option<IpAddr>,
    /// More than one means a multipath route, its members in increasing
    /// order of uplink id (FR-ROUTE-5): the order is part of the route.
    pub nexthops: Vec<NextHop>,
}

impl Route {
    /// Its key in [`Desired::routes`].
    pub fn key(&self) -> RouteKey {
        (self.family, self.table, self.destination)
    }
}

/// A route's identity: family, table and destination (§4.3's exact key,
/// with the metric and protocol that every PolyWAN route has).
pub type RouteKey = (Family, u32, Option<IpNet>);

pub const ROUTE_METRIC: u32 = 100;

/// Observed state of a ready path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadyPath {
    pub ifindex: u32,
    pub gateway: Option<IpAddr>,
    pub onlink: bool,
    pub source: IpAddr,
}

impl ReadyPath {
    /// Its next hop with `weight`.
    fn hop(self, weight: u16) -> NextHop {
        NextHop {
            ifindex: self.ifindex,
            gateway: self.gateway,
            onlink: self.onlink,
            weight,
        }
    }
}

/// Planner input for one configured path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathInput {
    /// `Some` when the path is ready (SPEC.md §2).
    pub ready: Option<ReadyPath>,
    /// Local addresses of the path (FR-DISC-2), each with a source rule and
    /// a source guard.
    pub local_addresses: BTreeSet<IpAddr>,
    pub healthy: bool,
    pub drained: bool,
}

/// An overlay's derivation (FR-ROUTE-7): its transport selector and the
/// table its tool routes it through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Derivation {
    /// `(V, M)`: the transport's mark and mask, outside the PolyWAN field.
    pub transport: (u32, u32),
    pub table: u32,
}

/// A declared overlay, in declaration order (package 9 derives it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverlayInput {
    pub id: UplinkId,
    /// `None` while its derivation fails or its interface is absent: no
    /// rule is installed for it (FR-ROUTE-7).
    pub derived: Option<Derivation>,
    /// It waits for an endpoint: its overlay default (B + 584 + i) is not
    /// installed, its other rules are (FR-ROUTE-7).
    pub waits: bool,
}

/// Everything the planner needs besides the configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Input {
    pub paths: BTreeMap<PathKey, PathInput>,
    /// The current name of each uplink's interface (FR-CFG-12), for the
    /// rules of interface-bound lookups.
    pub interfaces: BTreeMap<UplinkId, String>,
    /// Active set of each family (§4.4), computed by the State.
    pub active: BTreeMap<Family, BTreeSet<UplinkId>>,
    /// Selected members of each selection a policy names, per family (§4.4),
    /// computed by the State; absent means none.
    pub selected: BTreeMap<(Number, Family), BTreeSet<UplinkId>>,
    pub overlays: Vec<OverlayInput>,
    /// The portal uplink while a portal-login window is open (§9).
    pub portal: Option<UplinkId>,
    /// The copies of the main-table routes that form each family's VPN
    /// default (FR-ROUTE-9), in table T + 97 with metric 100.
    pub vpn_default: BTreeMap<Family, Vec<(Option<IpNet>, NextHop)>>,
}

impl Input {
    /// [`Input::current_interfaces`] without a view: the interfaces
    /// identified by `interface`. Tests (the kernel tests included).
    pub fn configured_interfaces(config: &Resolved) -> BTreeMap<UplinkId, String> {
        Input::current_interfaces(config, &crate::identify::Identification::configured(config))
    }

    /// The current name of each uplink that has one (FR-CFG-12): the
    /// device `identification` matches, or the configured name of an
    /// uplink identified by `interface` whose device is absent; none in an
    /// identity conflict or without a device identified by `permanent_mac`.
    pub fn current_interfaces(
        config: &Resolved,
        identification: &crate::identify::Identification,
    ) -> BTreeMap<UplinkId, String> {
        config
            .uplinks
            .iter()
            .filter_map(|u| Some((u.id, identification.uplink(u.id)?.to_owned())))
            .collect()
    }
}

/// The desired routing artifacts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Desired {
    pub rules: BTreeSet<Rule>,
    /// A route key without an entry must be absent.
    pub routes: BTreeMap<RouteKey, Route>,
}

/// Table and priority arithmetic of §4.3 and FR-ROUTE-3.
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub table_base: u32,
    pub priority_base: u32,
    pub mask: FwMask,
}

impl Layout {
    /// The tables PolyWAN owns after its base (§4.3).
    pub const TABLE_SPAN: u32 = 191;
    /// The rule priorities PolyWAN owns after its base.
    pub const PRIORITY_SPAN: u32 = 699;

    /// Whether the tables from `base` cover the kernel's reserved tables
    /// 253 (default) or 255 (local).
    pub fn tables_cover_reserved(base: u32) -> bool {
        let tables = base..=base.saturating_add(Layout::TABLE_SPAN);
        tables.contains(&253) || tables.contains(&255)
    }

    pub fn of(config: &Resolved) -> Layout {
        Layout::of_routing(&config.routing)
    }

    /// The layout of a configuration's routing settings, which need no
    /// resolution (cleanup).
    pub fn of_routing(routing: &crate::config::Routing) -> Layout {
        Layout {
            table_base: routing.table_base,
            priority_base: routing.rule_priority_base,
            mask: routing.fwmark_mask,
        }
    }

    /// T: balancing.
    pub fn balancing_table(self) -> u32 {
        self.table_base
    }

    /// T + id.
    pub fn path_table(self, id: UplinkId) -> u32 {
        self.table_base + u32::from(id.get())
    }

    /// A path table (T + 1 to T + 63).
    pub fn is_path_table(self, table: u32) -> bool {
        (self.table_base + 1..self.table_base + 64).contains(&table)
    }

    /// T + 64 + s.
    pub fn selection_table(self, s: Number) -> u32 {
        self.table_base + 64 + u32::from(s.get())
    }

    /// A selection table (T + 65 to T + 95).
    pub fn is_selection_table(self, table: u32) -> bool {
        (self.table_base + 65..=self.table_base + 64 + u32::from(Number::MAX)).contains(&table)
    }

    /// The selection whose table `table` is.
    pub fn selection_of(self, table: u32) -> Option<Number> {
        let n = table.checked_sub(self.table_base + 64)?;
        Number::new(u8::try_from(n).ok()?)
    }

    /// T + 96.
    pub fn portal_table(self) -> u32 {
        self.table_base + 96
    }

    /// T + 97.
    pub fn vpn_default_table(self) -> u32 {
        self.table_base + 97
    }

    /// Every table PolyWAN owns.
    pub fn tables(self) -> std::ops::RangeInclusive<u32> {
        self.table_base..=self.table_base + Layout::TABLE_SPAN
    }

    /// The rule priorities of layout H, after the base.
    pub fn priorities(self) -> std::ops::RangeInclusive<u32> {
        self.priority_base..=self.priority_base + Layout::PRIORITY_SPAN
    }

    /// The unmanaged-family tail's fixed priorities (FR-ROUTE-3): anchor,
    /// transports, the main table's specific routes, guard.
    pub const TAIL_ANCHOR: u32 = 32500;
    pub const TAIL_TRANSPORT: u32 = 32501;
    pub const TAIL_BYPASS: u32 = 32502;
    pub const TAIL_GUARD: u32 = 32503;
    pub const TAIL: std::ops::RangeInclusive<u32> = Layout::TAIL_ANCHOR..=Layout::TAIL_GUARD;
    /// The highest `rule_priority_base`: its range ends below the tail
    /// (FR-ROUTE-6).
    pub const MAX_PRIORITY_BASE: u32 = Layout::TAIL_ANCHOR - 1 - Layout::PRIORITY_SPAN;

    /// Whether PolyWAN owns rule priority `p`: layout H's range or the
    /// unmanaged-family tail's (FR-ROUTE-6).
    pub fn owns(self, p: u32) -> bool {
        self.priorities().contains(&p) || Layout::TAIL.contains(&p)
    }

    /// The kind of the rule at `priority`, if layout H or the tail has one
    /// there.
    pub fn kind(self, priority: u32) -> Option<RuleKind> {
        match priority {
            Layout::TAIL_ANCHOR => Some(RuleKind::TailAnchor),
            Layout::TAIL_TRANSPORT => Some(RuleKind::TailTransport),
            Layout::TAIL_BYPASS => Some(RuleKind::TailBypass),
            Layout::TAIL_GUARD => Some(RuleKind::TailGuard),
            _ => RuleKind::at(priority.checked_sub(self.priority_base)?),
        }
    }

    /// `encode(v)/mask`: exactly the value `v` in the field.
    fn value(self, v: FieldValue) -> (u32, u32) {
        (self.mask.encode(v), self.mask.mask())
    }

    /// `encode(v)/encode(bits)`.
    fn partial(self, v: u8, bits: u8) -> (u32, u32) {
        (self.mask.bits(v), self.mask.bits(bits))
    }

    /// C = (~fwmark_mask) & 0xffffffff: every bit outside the field.
    fn outside(self) -> u32 {
        !self.mask.mask()
    }

    fn rule(self, family: Family, offset: u32, selector: Selector, action: Action) -> Rule {
        let priority = self.priority_base + offset;
        Rule {
            family,
            priority,
            selector,
            action,
            kind: self.kind(priority).expect("an offset of layout H"),
        }
    }

    pub(crate) fn goto(self, offset: u32) -> Action {
        Action::Goto(self.priority_base + offset)
    }

    /// The rules every managed family has while PolyWAN is installed
    /// (FR-ROUTE-3): guards, landings, the foreign-mark pairs, the main
    /// bypass, the portal, VPN default and balancing rules.
    pub fn static_rules(self, family: Family) -> Vec<Rule> {
        let r = |offset, selector, action| self.rule(family, offset, selector, action);
        let foreign = (0, self.outside());
        let (m, k) = self.partial(0x40, 0xc0);
        let mut v = vec![
            r(64, Selector::mark(m, k), Action::Unreachable),
            r(
                100,
                Selector::default(),
                Action::LookupSuppress {
                    table: 254,
                    prefixlen: family.short_len(),
                },
            ),
            r(
                102,
                Selector {
                    fwmark: Some(foreign),
                    ..Selector::local()
                },
                self.goto(104),
            ),
            r(103, Selector::local(), self.goto(199)),
            r(104, Selector::default(), Action::Nop),
            r(199, Selector::default(), Action::Nop),
        ];
        // Path guard: any non-zero path-class value, as six rules
        // `fwmark encode(2^k)/encode(0xc0 + 2^k)` (FR-ROUTE-3).
        for (mark, mask) in self.path_classes() {
            v.push(r(265, Selector::mark(mark, mask), Action::Unreachable));
        }
        let (mark, mask) = self.partial(0xc0, 0xc0);
        v.push(r(464, Selector::mark(mark, mask), Action::Unreachable));
        let (mark, mask) = self.partial(0x80, 0xe0);
        v.push(r(465, Selector::mark(mark, mask), self.goto(578)));
        v.extend([
            r(578, Selector::default(), Action::Nop),
            r(579, Selector::default(), Action::Lookup(self.portal_table())),
            r(
                581,
                Selector {
                    fwmark: Some(foreign),
                    ..Selector::local()
                },
                self.goto(583),
            ),
            r(582, Selector::local(), self.goto(601)),
            r(583, Selector::default(), Action::Nop),
            r(600, Selector::default(), Action::Lookup(self.vpn_default_table())),
            r(601, Selector::default(), Action::Nop),
            r(602, Selector::default(), Action::Lookup(self.balancing_table())),
            r(699, Selector::default(), Action::Unreachable),
        ]);
        v
    }

    /// The probe and pinned rules of an uplink's path (FR-ROUTE-3).
    pub fn path_rules(self, family: Family, id: UplinkId) -> [Rule; 2] {
        let n = u32::from(id.get());
        let (m, k) = self.value(FieldValue::probe(id));
        let (pm, pk) = self.value(FieldValue::path(id));
        [
            self.rule(family, n, Selector::mark(m, k), Action::Lookup(self.path_table(id))),
            self.rule(
                family,
                200 + n,
                Selector::mark(pm, pk),
                Action::Lookup(self.path_table(id)),
            ),
        ]
    }

    /// The rule of lookups constrained to an uplink's interface (B + 466):
    /// the main table's answer, or with `path` the uplink's path table,
    /// which IPv6 under the kill switch uses (FR-ROUTE-4): a Packet Too
    /// Big's exception, cached under the route that answers the kernel's
    /// lookup bound to the receiving interface, then lands where no
    /// suppressing lookup reads it (19h B M-1).
    pub fn interface_rule(self, family: Family, interface: &str, path: Option<UplinkId>) -> Rule {
        let selector = Selector {
            oif: Some(interface.to_owned()),
            ..Selector::default()
        };
        let table = path.map_or(254, |id| self.path_table(id));
        self.rule(family, 466, selector, Action::Lookup(table))
    }

    /// The uplink whose path table `table` is.
    pub fn path_of_table(self, table: u32) -> Option<UplinkId> {
        if !self.is_path_table(table) {
            return None;
        }
        UplinkId::new(u8::try_from(table - self.table_base).ok()?)
    }

    /// The rule of a selection (B + 400 + s), both classes.
    pub fn selection_rule(self, family: Family, s: Number) -> Rule {
        let (m, k) = self.partial(0x80 | s.get(), 0xbf);
        self.rule(
            family,
            400 + u32::from(s.get()),
            Selector::mark(m, k),
            Action::Lookup(self.selection_table(s)),
        )
    }

    /// Source rule and source guard of a local address (FR-ROUTE-3).
    pub fn source_rules(self, family: Family, id: UplinkId, address: IpAddr) -> [Rule; 2] {
        let selector = Selector {
            source: Some(address),
            ..Selector::local()
        };
        [
            self.rule(
                family,
                300 + u32::from(id.get()),
                selector,
                Action::Lookup(self.path_table(id)),
            ),
            self.source_guard(family, address),
        ]
    }

    /// The source guard of a local address (B + 365).
    pub fn source_guard(self, family: Family, address: IpAddr) -> Rule {
        let selector = Selector {
            source: Some(address),
            ..Selector::local()
        };
        self.rule(family, 365, selector, Action::Unreachable)
    }

    /// The pair of a local policy (B + 500 + 2k, B + 501 + 2k, FR-POL-4):
    /// router-originated lookups of its who (a uid range, or its group's
    /// value) and what selectors, looked up in its selection's table, then
    /// handed to the default stage (falling through) or rejected
    /// (terminal).
    pub fn local_policy_rules(self, p: &crate::config::ResolvedLocalPolicy) -> [Rule; 2] {
        use crate::config::LocalWho;
        // `to 0/0` is no selector: the kernel neither stores nor dumps it.
        let mut selector = Selector {
            destination: p.destination.filter(|d| d.prefix_len() > 0),
            ipproto: p.protocol.map(crate::config::Protocol::number),
            dport: p.destination_port,
            ..Selector::local()
        };
        match p.who {
            LocalWho::Uid(u) => selector.uid = Some((u, u)),
            LocalWho::Group(g) => selector.fwmark = Some(self.value(FieldValue::group(g))),
        }
        let k = 2 * u32::from(p.index);
        let end = if p.terminal {
            Action::Unreachable
        } else {
            self.goto(578)
        };
        [
            self.rule(
                p.family,
                500 + k,
                selector.clone(),
                Action::Lookup(self.selection_table(p.selection)),
            ),
            self.rule(p.family, 501 + k, selector, end),
        ]
    }

    /// The transition guard (B + 468).
    pub fn transition_guard(self, family: Family) -> Rule {
        self.rule(family, 468, Selector::local(), Action::Unreachable)
    }

    /// The rules of a derived overlay `i` with path `id`: its pinned rule
    /// and its bypass and default lookups (FR-ROUTE-3). The escapes of its
    /// transport are [`Layout::escape_rules`], shared by equal selectors.
    pub fn overlay_rules(self, family: Family, i: u8, id: UplinkId, d: Derivation) -> [Rule; 3] {
        let (pm, pk) = self.value(FieldValue::path(id));
        let [bypass, default] = self.overlay_lookups(family, i, d);
        [
            bypass,
            self.rule(
                family,
                200 + u32::from(id.get()),
                Selector::mark(pm, pk),
                Action::Lookup(d.table),
            ),
            default,
        ]
    }

    /// The bypass and default lookups of a derived overlay `i` (B + 105 + i,
    /// B + 584 + i): every lookup but its transport's.
    pub fn overlay_lookups(self, family: Family, i: u8, d: Derivation) -> [Rule; 2] {
        let not_transport = Selector {
            invert: true,
            ..Selector::mark(d.transport.0, d.transport.1)
        };
        [
            self.rule(
                family,
                105 + u32::from(i),
                not_transport.clone(),
                Action::LookupSuppress {
                    table: d.table,
                    prefixlen: family.short_len(),
                },
            ),
            self.rule(family, 584 + u32::from(i), not_transport, Action::Lookup(d.table)),
        ]
    }

    /// The escapes of a declared transport selector (FR-ROUTE-3): B + 101,
    /// the six at B + 264 (the selector with each non-zero path class, as
    /// the path guard's six rules), B + 364, B + 467, B + 580.
    pub fn escape_rules(self, family: Family, transport: (u32, u32)) -> Vec<Rule> {
        let (v, m) = transport;
        let s = Selector::mark(v, m);
        let local = |fwmark| Selector {
            fwmark: Some(fwmark),
            ..Selector::local()
        };
        let mut rules = vec![self.rule(family, 101, s.clone(), self.goto(199))];
        rules.extend(
            self.path_classes()
                .map(|(pv, pm)| self.rule(family, 264, local((v | pv, m | pm)), self.goto(578))),
        );
        rules.extend([
            self.rule(family, 364, local((v, m)), self.goto(578)),
            self.rule(family, 467, s.clone(), self.goto(578)),
            self.rule(family, 580, s, self.goto(601)),
        ]);
        rules
    }

    /// Every non-zero path class as six partial marks
    /// `encode(2^k)/encode(0xc0 + 2^k)`: the path guard's selectors, which
    /// the path escapes combine with a transport selector (FR-ROUTE-3).
    fn path_classes(self) -> impl Iterator<Item = (u32, u32)> {
        (0..6).map(move |k| self.partial(1 << k, 0xc0 | (1 << k)))
    }

    /// The transport selector an escape's mark selector stands for: B + 264
    /// combines it with a path class, whose bits are inside the PolyWAN
    /// field, which a transport selector never intersects (FR-ROUTE-7).
    pub fn escaped_transport(self, kind: RuleKind, fwmark: (u32, u32)) -> (u32, u32) {
        match kind {
            RuleKind::PathEscape => (fwmark.0 & self.outside(), fwmark.1 & self.outside()),
            _ => fwmark,
        }
    }

    /// The unmanaged-family tail's static rules (FR-ROUTE-3, FR-KS-6): its
    /// anchor, the main table's routes longer than `/1` or `/7`, its guard.
    pub fn tail_rules(family: Family) -> [Rule; 3] {
        let r = |priority, kind, action| Rule {
            family,
            priority,
            selector: Selector::default(),
            action,
            kind,
        };
        [
            r(Layout::TAIL_ANCHOR, RuleKind::TailAnchor, Action::Nop),
            r(
                Layout::TAIL_BYPASS,
                RuleKind::TailBypass,
                Action::LookupSuppress {
                    table: 254,
                    prefixlen: family.short_len(),
                },
            ),
            r(Layout::TAIL_GUARD, RuleKind::TailGuard, Action::Unreachable),
        ]
    }

    /// The tail's rule of a declared transport selector (32501): the main
    /// table's own choice.
    pub fn tail_transport(family: Family, transport: (u32, u32)) -> Rule {
        Rule {
            family,
            priority: Layout::TAIL_TRANSPORT,
            selector: Selector::mark(transport.0, transport.1),
            action: Action::Lookup(254),
            kind: RuleKind::TailTransport,
        }
    }

    /// The lowest priority at which a configuration with these path ids
    /// requires a rule in a family: its lowest probe rule (FR-ROUTE-6).
    pub fn lowest_required(self, ids: impl IntoIterator<Item = UplinkId>) -> Option<u32> {
        ids.into_iter().map(|id| self.priority_base + u32::from(id.get())).min()
    }
}

/// `input` with `paths` out of the active sets and the selections: paths
/// whose mark assignments are not installed yet (FR-REC-3).
pub fn without(input: &Input, paths: &BTreeSet<PathKey>) -> Input {
    let mut i = input.clone();
    let out = |u: &UplinkId, family: Family| !paths.contains(&PathKey { uplink: *u, family });
    for (family, set) in i.active.iter_mut() {
        set.retain(|u| out(u, *family));
    }
    for ((_, family), set) in i.selected.iter_mut() {
        set.retain(|u| out(u, *family));
    }
    i
}

/// The multipath route over `members` that are ready, in increasing order
/// of uplink id with their weights (FR-ROUTE-2, FR-ROUTE-5); `None` when
/// none is ready.
fn multipath(
    config: &Resolved,
    input: &Input,
    family: Family,
    table: u32,
    members: Option<&BTreeSet<UplinkId>>,
) -> Option<Route> {
    let mut nexthops: Vec<NextHop> = members?
        .iter()
        .filter_map(|id| {
            let r = input.paths.get(&PathKey { uplink: *id, family })?.ready?;
            Some(r.hop(config.uplink(*id)?.weight))
        })
        .collect();
    match nexthops.as_mut_slice() {
        [] => return None,
        [only] => only.weight = 1,
        _ => {}
    }
    Some(Route {
        family,
        table,
        destination: None,
        source: None,
        nexthops,
    })
}

/// A ready path's default route in `table`: its path table, or the
/// portal's.
pub fn path_route(family: Family, table: u32, r: ReadyPath) -> Route {
    Route {
        family,
        table,
        destination: None,
        source: Some(r.source),
        nexthops: vec![r.hop(1)],
    }
}

/// Computes the desired artifacts.
pub fn plan(config: &Resolved, input: &Input) -> Desired {
    let layout = Layout::of(config);
    let mut desired = Desired::default();
    let mut route = |r: Route| {
        desired.routes.insert(r.key(), r);
    };
    let mut rules = BTreeSet::new();
    for family in Family::ALL {
        if !config.manages(family) {
            continue;
        }
        rules.extend(layout.static_rules(family));
        for u in &config.uplinks {
            if let Some(name) = input.interfaces.get(&u.id) {
                // IPv6 under the kill switch: the path table (FR-ROUTE-4);
                // otherwise the main table, which network managers' VPNs
                // depend on (§4.1.1).
                let path = (family == Family::V6 && config.routing.overlay_kill_switch).then_some(u.id);
                rules.insert(layout.interface_rule(family, name, path));
            }
            if u.path(family).is_none() {
                continue;
            }
            rules.extend(layout.path_rules(family, u.id));
            let key = PathKey { uplink: u.id, family };
            let Some(p) = input.paths.get(&key) else { continue };
            for a in &p.local_addresses {
                rules.extend(layout.source_rules(family, u.id, *a));
            }
            if let Some(r) = p.ready {
                let path = |table| path_route(family, table, r);
                route(path(layout.path_table(u.id)));
                if input.portal == Some(u.id) {
                    route(path(layout.portal_table()));
                }
            }
        }
        for p in config.local_policies.iter().filter(|p| p.family == family && p.managed) {
            rules.extend(layout.local_policy_rules(p));
        }
        for s in &config.selections {
            rules.insert(layout.selection_rule(family, s.number));
            let table = layout.selection_table(s.number);
            if let Some(r) = multipath(config, input, family, table, input.selected.get(&(s.number, family))) {
                route(r);
            }
        }
        if let Some(r) = multipath(
            config,
            input,
            family,
            layout.balancing_table(),
            input.active.get(&family),
        ) {
            route(r);
        }
        let mut transports = BTreeSet::new();
        for (i, o) in input.overlays.iter().enumerate() {
            let (Some(d), Ok(i)) = (o.derived, u8::try_from(i)) else {
                continue;
            };
            let [bypass, pinned, default] = layout.overlay_rules(family, i, o.id, d);
            rules.extend([bypass, pinned]);
            if !o.waits {
                rules.extend([default]);
            }
            transports.insert(d.transport);
        }
        for t in transports {
            rules.extend(layout.escape_rules(family, t));
        }
        for (destination, hop) in input.vpn_default.get(&family).into_iter().flatten() {
            route(Route {
                family,
                table: layout.vpn_default_table(),
                destination: *destination,
                source: None,
                nexthops: vec![*hop],
            });
        }
    }
    // FR-KS-6: with the kill switch on, every family the configuration
    // does not manage gets the tail, with the declared transports.
    let transports: BTreeSet<(u32, u32)> = input
        .overlays
        .iter()
        .filter_map(|o| Some(o.derived?.transport))
        .collect();
    for family in Family::ALL.into_iter().filter(|f| config.has_tail(*f)) {
        rules.extend(Layout::tail_rules(family));
        rules.extend(transports.iter().map(|t| Layout::tail_transport(family, *t)));
    }
    desired.rules = rules;
    desired
}

#[cfg(test)]
mod tests;
