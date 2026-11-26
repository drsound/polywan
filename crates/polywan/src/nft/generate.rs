//! The chains of §4.7 from the configuration and the snapshot: the mark
//! lifecycle, the label rules (FR-UDP-2, FR-KS-4), the terminal local
//! policies' filter (FR-POL-6), the kill switch's stages (FR-KS-2,
//! FR-KS-3), FR-FW-7's counters and the NAT chain (§6).

use std::collections::BTreeSet;

use super::repr::{
    AddrType, Base, Chain, ChainType, Counter, CtState, Direction, Element, Field, Flowtable, Hook, Ifaces, L4, Label,
    Line, MarkOp, MarkTest, Match, Ports, Reject, Rule, Set, SetKind, Side, Statement, Table, Verdict,
};
use super::{End, FILTER_PRIORITY, MARK_PRIORITY, OFFLOAD_PRIORITY, OffloadPlan, Snapshot, WindowKind};
use crate::config::{
    AutoOr, LocalWho, Nat, Protocol, Resolved, ResolvedLocalPolicy, ResolvedOverlay, ResolvedPolicy, ResolvedUplink,
};
use crate::model::{Family, FieldValue, FwMask, Number, UplinkId};

/// Tailscale's transport mask (FR-ROUTE-7).
const TAILSCALE_MASK: u32 = 0x00ff_0000;

/// DNS ports: the bootstrap window's (FR-KS-10) and those the local-network
/// exception never lets out (FR-KS-12).
const DNS_PORTS: [u16; 2] = [53, 853];

/// The transport selectors' masks, fixed per overlay type (FR-ROUTE-7):
/// WireGuard's, every bit outside the PolyWAN field, and Tailscale's when
/// it is disjoint from the field (otherwise no Tailscale overlay can be
/// derived, FR-CFG-16).
pub fn transport_masks(mask: FwMask) -> Vec<u32> {
    let mut v = vec![!mask.mask()];
    if TAILSCALE_MASK & mask.mask() == 0 && TAILSCALE_MASK != !mask.mask() {
        v.push(TAILSCALE_MASK);
    }
    v
}

fn transport_set(m: u32) -> String {
    format!("transport_{m:08x}")
}

/// The set gating uplink `id`'s portal-login window (FR-KS-10).
pub fn portal_set(id: UplinkId) -> String {
    format!("portal_{id}")
}

/// FR-FW-7's counter of downlink `k` in family `f`.
fn forwarded_counter(which: &str, k: usize, f: Family) -> String {
    format!("fw_{which}_{k}_{f}")
}

/// FR-KS-6's verdict counter of `stage` for uplink `id` in family `f`.
/// The kill switch's final stage, whose presence in the applied table
/// tells that its stages are installed (FR-KS-2).
pub const KS_POST: &str = "ks_post";
/// The kill switch's stages and the base chains, with their hooks, that
/// jump to them (FR-KS-2): whenever the kill switch is on, each base chain
/// is hooked, its jump exists and its stage holds rules.
pub const KS_DISPATCH: [(&str, &str, &str); 3] = [
    ("forward", "forward_filter", "ks_forward"),
    ("output", "output_filter", "ks_output"),
    ("postrouting", "ks_final", KS_POST),
];

pub fn kill_switch_counter(stage: Stage, id: UplinkId, f: Family) -> String {
    format!("ks_{}_{id}_{f}", stage.word())
}

/// The set of the devices in an identity conflict with a declared uplink,
/// which the kill switch guards (FR-KS-1).
pub const CONFLICTED: &str = "conflicted";

/// The chain of `stage` for the devices of [`CONFLICTED`].
fn conflict_chain(stage: Stage) -> String {
    format!("ks_conflict_{}", stage.word())
}

/// The verdict counter of `stage` for the devices of [`CONFLICTED`] in
/// family `f`.
pub fn conflict_counter(stage: Stage, f: Family) -> String {
    format!("ks_{}_conflict_{f}", stage.word())
}

/// The stage and family of a [`conflict_counter`]'s name.
pub fn parse_conflict_counter(name: &str) -> Option<(Stage, Family)> {
    [Stage::Forward, Stage::Output, Stage::Post]
        .into_iter()
        .flat_map(|s| Family::ALL.into_iter().map(move |f| (s, f)))
        .find(|(s, f)| conflict_counter(*s, *f) == name)
}

/// The stage, uplink and family of a [`kill_switch_counter`]'s name.
pub fn parse_kill_switch_counter(name: &str) -> Option<(Stage, UplinkId, Family)> {
    let mut parts = name.split('_');
    let (Some("ks"), Some(stage), Some(id), Some(f), None) =
        (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let stage = [Stage::Forward, Stage::Output, Stage::Post]
        .into_iter()
        .find(|s| s.word() == stage)?;
    Some((
        stage,
        id.parse().ok().and_then(UplinkId::new)?,
        Family::ALL.into_iter().find(|x| x.key() == f)?,
    ))
}

/// FR-KS-12's counter of the local-network exception of uplink `id` in
/// `family` (`polywan_kill_switch_local_network_total`, FR-MET-2).
pub fn local_counter(id: UplinkId, family: Family) -> String {
    format!("ks_local_{id}_{}", family.key())
}

/// The uplink and family of a [`local_counter`]'s name.
pub fn parse_local_counter(name: &str) -> Option<(UplinkId, Family)> {
    let (id, f) = name.strip_prefix("ks_local_")?.split_once('_')?;
    Some((
        id.parse().ok().and_then(UplinkId::new)?,
        Family::ALL.into_iter().find(|x| x.key() == f)?,
    ))
}

/// IPv4's multicast and limited broadcast destinations.
fn v4_non_unicast() -> Vec<ipnet::IpNet> {
    vec![
        "224.0.0.0/4".parse().expect("prefix"),
        "255.255.255.255/32".parse().expect("prefix"),
    ]
}

/// IPv6's multicast destinations.
fn v6_multicast() -> Vec<ipnet::IpNet> {
    vec!["ff00::/8".parse().expect("prefix")]
}

/// The field values a `user` local policy sees (FR-POL-6), one named set
/// that every such policy's filter rules test.
pub(super) const USER_FIELDS: &str = "user_fields";

fn local_set(id: UplinkId, f: Family) -> String {
    format!("local_{id}_{}", if f == Family::V4 { "v4" } else { "v6" })
}

/// FR-KS-9's record set of a rejecting stage and family, with the
/// destination port (TCP and UDP) or without it (other protocols).
pub fn record_set(stage: Stage, f: Family, port: bool) -> String {
    let f = if f == Family::V4 { "v4" } else { "v6" };
    if port {
        format!("rejected_{}_{f}", stage.word())
    } else {
        format!("rejected_{}_{f}_proto", stage.word())
    }
}

/// The stage, family and port kind of a [`record_set`]'s name.
pub fn parse_record_set(name: &str) -> Option<(Stage, Family, bool)> {
    REJECTING
        .into_iter()
        .flat_map(|s| Family::ALL.into_iter().flat_map(move |f| [(s, f, true), (s, f, false)]))
        .find(|(s, f, p)| record_set(*s, *f, *p) == name)
}

/// The stages that reject, and so record what they reject (FR-KS-9).
pub const REJECTING: [Stage; 2] = [Stage::Forward, Stage::Output];

/// A kill switch stage (FR-KS-2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    Forward,
    Output,
    Post,
}

impl Stage {
    /// The stage's word in PolyWAN's set and counter names.
    pub fn word(self) -> &'static str {
        match self {
            Stage::Forward => "forward",
            Stage::Output => "output",
            Stage::Post => "post",
        }
    }

    /// The stage's name in texts and the status (§4.7, FR-KS-2).
    pub fn title(self) -> &'static str {
        match self {
            Stage::Forward => "forward",
            Stage::Output => "output",
            Stage::Post => "final",
        }
    }
}

struct Gen<'a> {
    cfg: &'a Resolved,
    snap: &'a Snapshot,
    mask: FwMask,
    managed: Vec<Family>,
    kill_switch: bool,
    labels: bool,
    recovery: bool,
    local_network: bool,
    bootstrap: bool,
    transports: Vec<u32>,
    /// Configured uplinks whose interface exists, with its current name.
    uplinks: Vec<(&'a ResolvedUplink, &'a str)>,
    downlinks: Vec<(usize, &'a str)>,
    overlays: Vec<(&'a ResolvedOverlay, &'a str)>,
}

impl<'a> Gen<'a> {
    fn new(cfg: &'a Resolved, snap: &'a Snapshot) -> Gen<'a> {
        let r = &cfg.routing;
        let recovery = !cfg.downlinks.is_empty() && r.udp_recovery;
        let kill_switch = r.overlay_kill_switch;
        Gen {
            cfg,
            snap,
            mask: r.fwmark_mask,
            managed: Family::ALL.into_iter().filter(|f| cfg.manages(*f)).collect(),
            kill_switch,
            labels: recovery || kill_switch,
            recovery,
            local_network: kill_switch && r.overlay_kill_switch_allow_local_network,
            bootstrap: kill_switch && cfg.overlays.iter().any(|o| o.bootstrap_dns),
            transports: if cfg.overlays.is_empty() {
                Vec::new()
            } else {
                transport_masks(r.fwmark_mask)
            },
            uplinks: cfg
                .uplinks
                .iter()
                .filter_map(|u| Some((u, snap.uplinks.get(&u.id)?.as_str())))
                .collect(),
            downlinks: snap.downlinks.iter().map(|(k, n)| (*k, n.as_str())).collect(),
            overlays: cfg
                .overlays
                .iter()
                .filter_map(|o| Some((o, snap.overlays.get(&o.id)?.as_str())))
                .collect(),
        }
    }

    fn field(&self) -> u32 {
        self.mask.mask()
    }

    fn enc(&self, v: FieldValue) -> u32 {
        self.mask.encode(v)
    }

    fn ct_is(&self, v: FieldValue) -> Match {
        Match::CtMark(MarkTest {
            mask: self.field(),
            op: MarkOp::Eq(self.enc(v)),
        })
    }

    fn ct_unassigned(&self) -> Match {
        self.ct_is(FieldValue::NONE)
    }

    fn assign(&self, rule: Rule, v: FieldValue) -> Rule {
        rule.set(Statement::SetField {
            what: Field::Conntrack,
            value: v,
        })
        .set(Statement::SetField {
            what: Field::Packet,
            value: v,
        })
        .returns()
    }

    /// With a single managed family, the other is left alone (§4.3).
    fn family_skip(&self) -> Option<Line> {
        match self.managed.as_slice() {
            [only] => Some(Line::Rule(Rule::new(vec![Match::NotNfProto(*only)]).returns())),
            _ => None,
        }
    }

    fn probe_skip(&self) -> Line {
        Line::Rule(
            Rule::new(vec![Match::Mark(MarkTest {
                mask: self.mask.bits(0xc0),
                op: MarkOp::Eq(self.enc(FieldValue::PROBE_CLASS)),
            })])
            .returns(),
        )
    }

    fn untracked_skip() -> Line {
        Line::Rule(Rule::new(vec![Match::CtState(CtState::Untracked)]).returns())
    }

    /// Every path value is restored, configured or not (FR-MARK-3).
    fn restorations(&self, lines: &mut Vec<Line>) {
        lines.push(Line::Note(
            "Restore the path value of the connection, for every path id (FR-MARK-3).",
        ));
        for id in UplinkId::all() {
            let v = FieldValue::path(id);
            lines.push(Line::Rule(
                Rule::new(vec![self.ct_is(v)])
                    .set(Statement::SetField {
                        what: Field::Packet,
                        value: v,
                    })
                    .returns(),
            ));
        }
    }

    fn transport_skips(&self, lines: &mut Vec<Line>) {
        for m in &self.transports {
            lines.push(Line::Rule(
                Rule::new(vec![Match::Mark(MarkTest {
                    mask: *m,
                    op: MarkOp::InSet(transport_set(*m)),
                })])
                .returns(),
            ));
        }
    }

    fn selection_key(&self, selection: Number) -> String {
        self.cfg
            .selection(selection)
            .map_or(String::new(), |s| s.key.to_string())
    }

    fn labelled(rule: Rule, labels: &BTreeSet<Label>) -> Rule {
        labels.iter().fold(rule, |r, l| r.set(Statement::SetLabel(*l)))
    }

    fn l4(family: Family, p: Protocol) -> L4 {
        match p {
            Protocol::Tcp => L4::Tcp,
            Protocol::Udp => L4::Udp,
            Protocol::Sctp => L4::Sctp,
            Protocol::Icmp | Protocol::Icmpv6 => match family {
                Family::V4 => L4::Icmp,
                Family::V6 => L4::Icmpv6,
            },
        }
    }

    /// FR-FW-7's counters of downlink `k` in family `f`: first packets of
    /// new forwarded unicast connections, the same match in the forward
    /// hook, in postrouting and in the kill switch's forward stage
    /// (multicast is left out: Linux's IPv6 multicast forwarding gives the
    /// forward hook the egress device as the input device).
    fn forwarded_count(&self, k: usize, name: &str, f: Family, which: &str) -> Line {
        let multicast = match f {
            Family::V4 => v4_non_unicast(),
            Family::V6 => v6_multicast(),
        };
        Line::Rule(
            Rule::new(vec![
                Match::Iif(Ifaces::One(name.into())),
                Match::CtState(CtState::New),
                Match::NfProto(f),
                Match::NotDaddr(multicast),
            ])
            .set(Statement::Count(forwarded_counter(which, k, f))),
        )
    }

    fn forwarded_counts(&self, lines: &mut Vec<Line>, which: &str) {
        for (k, name) in &self.downlinks {
            for f in &self.managed {
                lines.push(self.forwarded_count(*k, name, *f, which));
            }
        }
    }

    fn prerouting(&self) -> Chain {
        let mut l = Vec::new();
        l.extend(self.family_skip());
        l.push(Line::Note("Only tracked unicast traffic is marked (§4.8)."));
        l.push(Self::untracked_skip());
        l.push(Line::Rule(Rule::new(vec![Match::NotPktTypeHost]).returns()));
        self.restorations(&mut l);
        l.push(Line::Note(
            "Multicast and broadcast that the packet type misses (tunnels deliver",
        ));
        l.push(Line::Note("them as host packets) are not assigned either (S2)."));
        l.push(Line::Rule(Rule::new(vec![Match::Daddr(v4_non_unicast())]).returns()));
        l.push(Line::Rule(Rule::new(vec![Match::Daddr(v6_multicast())]).returns()));
        l.push(Line::Rule(
            Rule::new(vec![
                Match::NfProto(Family::V4),
                Match::FibDaddr(vec![AddrType::Broadcast]),
            ])
            .returns(),
        ));
        l.push(Line::Note(
            "New inbound connection on an uplink or through an overlay: assign its path (INV-5).",
        ));
        for (u, name) in &self.uplinks {
            for f in u.families() {
                let r = Rule::new(vec![
                    Match::NfProto(f),
                    Match::Iif(Ifaces::One((*name).into())),
                    Match::Direction(Direction::Original),
                ])
                .comment(format!("uplink {} (id {}), {f}: inbound", u.name, u.id));
                l.push(Line::Rule(self.assign(r, FieldValue::path(u.id))));
            }
        }
        for (o, name) in &self.overlays {
            let r = Rule::new(vec![
                Match::Iif(Ifaces::One((*name).into())),
                Match::Direction(Direction::Original),
            ])
            .comment(format!("overlay {} (id {}): inbound", o.interface, o.id));
            l.push(Line::Rule(self.assign(r, FieldValue::path(o.id))));
        }
        if !self.cfg.policies.is_empty() {
            l.push(Line::Note(
                "Policies, first match wins: new forwarded connections from downlinks get",
            ));
            l.push(Line::Note(
                "the policy value in the packet mark only, and their labels (§4.7 step 1.3).",
            ));
        }
        for p in &self.cfg.policies {
            l.extend(self.policy(p).into_iter().map(Line::Rule));
        }
        if !self.cfg.downlinks.is_empty() {
            if self.kill_switch {
                l.push(Line::Note(
                    "Unclaimed connections during a portal-login window (FR-KS-4).",
                ));
                for (u, _) in &self.uplinks {
                    l.push(Line::Rule(
                        Rule::new(vec![
                            Match::Iif(Ifaces::In("downlinks")),
                            Match::Direction(Direction::Original),
                            Match::NfProtoIn(portal_set(u.id)),
                        ])
                        .set(Statement::SetLabel(Label::W))
                        .comment(format!("uplink {} (id {}): portal-login window", u.name, u.id)),
                    ));
                }
            }
            if self.labels {
                l.push(Line::Note("Unclaimed UDP: classified by the default stage (FR-UDP-2)."));
                let mut labels = BTreeSet::from([Label::F]);
                if self.recovery {
                    labels.insert(Label::R);
                }
                let r = Rule::new(vec![
                    Match::Iif(Ifaces::In("downlinks")),
                    Match::Direction(Direction::Original),
                    Match::L4(vec![L4::Udp]),
                ]);
                l.push(Line::Rule(Self::labelled(r, &labels).returns()));
            }
        }
        Chain {
            name: "prerouting".into(),
            purpose:
                "§4.7 step 1: restore the path of known connections, assign new inbound ones, classify forwarded ones"
                    .into(),
            base: Some(Base {
                kind: ChainType::Filter,
                hook: Hook::Prerouting,
                priority: MARK_PRIORITY,
            }),
            lines: l,
        }
    }

    /// A forwarded policy's rules (§4.7 step 1.3): the selection value in
    /// the packet field and, with label rules, M for every protocol, F for
    /// UDP when it falls through and R for UDP with recovery (FR-UDP-2).
    /// One rule writes the value and the labels, so that both classify the
    /// same connections (FR-MARK-5).
    fn policy(&self, p: &ResolvedPolicy) -> Vec<Rule> {
        // A policy naming a downlink without a device matches nothing
        // until the device appears (FR-FW-5, AS-82): it has no rule.
        let iif = match p.input_interface {
            Some(k) => match self.downlinks.iter().find(|(i, _)| *i == k) {
                Some((_, n)) => Ifaces::One((*n).to_owned()),
                None => return Vec::new(),
            },
            None => Ifaces::In("downlinks"),
        };
        let base = |l4: Option<L4>| {
            let mut m = vec![
                Match::NfProto(p.family),
                Match::Iif(iif.clone()),
                Match::Direction(Direction::Original),
            ];
            m.extend(p.source.map(Match::Saddr));
            m.extend(p.destination.map(|d| Match::Daddr(vec![d])));
            m.extend(l4.map(|l| Match::L4(vec![l])));
            m.extend(p.destination_port.map(|(a, b)| Match::Dport(Ports::Range(a, b))));
            let class = if p.terminal { "terminal" } else { "falling through" };
            Rule::new(m)
                .set(Statement::SetField {
                    what: Field::Packet,
                    value: FieldValue::selection(p.selection, p.terminal),
                })
                .comment(format!(
                    "policy {}: selection {} ({}), {}, {class}",
                    p.name,
                    self.selection_key(p.selection),
                    p.selection,
                    p.family
                ))
        };
        let l4 = p.protocol.map(|x| Self::l4(p.family, x));
        if !self.labels {
            return vec![base(l4).returns()];
        }
        let m: BTreeSet<Label> = self.cfg.members(p.selection).into_iter().map(Label::member).collect();
        let mut udp = m.clone();
        if !p.terminal {
            udp.insert(Label::F);
        }
        if self.recovery {
            udp.insert(Label::R);
        }
        match l4 {
            Some(L4::Udp) => vec![Self::labelled(base(l4), &udp).returns()],
            None if udp != m => vec![
                Self::labelled(base(Some(L4::Udp)), &udp).returns(),
                Self::labelled(base(None), &m).returns(),
            ],
            _ => vec![Self::labelled(base(l4), &m).returns()],
        }
    }

    fn output(&self) -> Chain {
        let mut l = Vec::new();
        l.extend(self.family_skip());
        l.push(Line::Note("Probe traffic keeps its probe value (INV-6)."));
        l.push(self.probe_skip());
        l.push(Self::untracked_skip());
        self.restorations(&mut l);
        Chain {
            name: "output".into(),
            purpose: "§4.7 step 2: route chain, so that a restored mark triggers a new routing decision".into(),
            base: Some(Base {
                kind: ChainType::Route,
                hook: Hook::Output,
                priority: MARK_PRIORITY,
            }),
            lines: l,
        }
    }

    fn has_terminal_local(&self) -> bool {
        self.cfg.local_policies.iter().any(|p| p.terminal)
    }

    fn filter_base(hook: Hook) -> Option<Base> {
        Some(Base {
            kind: ChainType::Filter,
            hook,
            priority: FILTER_PRIORITY,
        })
    }

    /// §4.7 step 3, present with a terminal local policy or the kill switch.
    fn output_filter(&self) -> Option<Chain> {
        if !self.has_terminal_local() && !self.kill_switch {
            return None;
        }
        let mut l = vec![Line::Rule(
            Rule::new(Vec::new()).then(Verdict::Jump("local_policies".into())),
        )];
        if self.kill_switch {
            let overlays: Vec<(u32, u32)> = self
                .cfg
                .overlays
                .iter()
                .map(|o| {
                    let v = self.enc(FieldValue::path(o.id));
                    (v, v)
                })
                .collect();
            l.push(Line::Note(
                "Connections pinned to an overlay: the route chain moves them into it,",
            ));
            l.push(Line::Note("the final stage checks their device (FR-KS-2)."));
            l.push(Line::Rule(
                Rule::new(vec![Match::CtMark(MarkTest {
                    mask: self.field(),
                    op: MarkOp::In(overlays),
                })])
                .returns(),
            ));
            l.push(Line::Rule(
                Rule::new(Vec::new()).then(Verdict::Jump("ks_output".into())),
            ));
        }
        Some(Chain {
            name: "output_filter".into(),
            purpose: "§4.7 step 3: the local policies' filter (FR-POL-6) and the kill switch's output stage".into(),
            base: Self::filter_base(Hook::Output),
            lines: l,
        })
    }

    /// The returns for traffic the router needs, before the local policies
    /// (FR-POL-6) and among the kill switch's exceptions (FR-KS-3), in the
    /// output hook (`Stage::Output`, also the local policies' chain). Its
    /// neighbour discovery and DHCP are the router's own only (19h B L-1):
    /// the output hook sees nothing else; in postrouting, DHCP sent by a
    /// socket has no input interface, while the kernel's own neighbour
    /// discovery and listener reports carry their output device as input
    /// interface, so these are told by the hop limit RFC 4861 and MLD
    /// require (255, 1), which forwarding has decremented (measured on 6.1
    /// and 7.1); the forward stage has none of them.
    fn plumbing(&self, l: &mut Vec<Line>, non_unicast: bool, stage: Stage) {
        if non_unicast {
            l.push(Line::Rule(
                Rule::new(vec![Match::FibDaddr(vec![AddrType::Broadcast, AddrType::Multicast])]).returns(),
            ));
            l.push(Line::Rule(Rule::new(vec![Match::Daddr(v6_multicast())]).returns()));
        }
        match stage {
            Stage::Output => l.push(Line::Rule(Rule::new(vec![Match::RouterIcmpv6]).returns())),
            Stage::Post => {
                l.push(Line::Rule(
                    Rule::new(vec![Match::HopLimit(255), Match::Icmpv6Discovery]).returns(),
                ));
                l.push(Line::Rule(
                    Rule::new(vec![Match::HopLimit(1), Match::Icmpv6Reports]).returns(),
                ));
            }
            Stage::Forward => {}
        }
        if stage != Stage::Forward {
            for (s, d) in [(68, 67), (546, 547)] {
                let mut m = Vec::new();
                if stage == Stage::Post {
                    m.push(Match::IifZero);
                }
                m.extend([Match::UdpSport(s), Match::UdpDport(d)]);
                l.push(Line::Rule(Rule::new(m).returns()));
            }
        }
        l.push(Line::Rule(
            Rule::new(vec![
                Match::CtState(CtState::Related),
                Match::L4(vec![L4::Icmp, L4::Icmpv6]),
            ])
            .returns(),
        ));
    }

    /// FR-POL-6's chain (design D8).
    fn local_policies(&self) -> Option<Chain> {
        if !self.has_terminal_local() && !self.kill_switch {
            return None;
        }
        let mut l = Vec::new();
        if !self.transports.is_empty() {
            l.push(Line::Note(
                "A transport is never classified, labelled or rejected by a local policy.",
            ));
            self.transport_skips(&mut l);
        }
        l.push(Line::Note(
            "Traffic the router needs, whatever its policies (FR-POL-6).",
        ));
        self.plumbing(&mut l, true, Stage::Output);
        if !self.cfg.local_policies.is_empty() {
            l.push(Line::Note(
                "Local policies in declaration order: the first match ends their evaluation.",
            ));
        }
        for p in &self.cfg.local_policies {
            l.extend(self.local_policy(p).into_iter().map(Line::Rule));
        }
        if self.kill_switch && !self.managed.is_empty() {
            l.push(Line::Note(
                "Unclaimed connections during a portal-login window (FR-KS-4).",
            ));
            for (u, _) in &self.uplinks {
                let mut m = Vec::new();
                if let [only] = self.managed.as_slice() {
                    m.push(Match::NfProto(*only));
                }
                m.extend([
                    Match::Direction(Direction::Original),
                    self.ct_unassigned(),
                    Match::NfProtoIn(portal_set(u.id)),
                ]);
                l.push(Line::Rule(
                    Rule::new(m)
                        .set(Statement::SetLabel(Label::W))
                        .comment(format!("uplink {} (id {}): portal-login window", u.name, u.id)),
                ));
            }
        }
        Some(Chain {
            name: "local_policies".into(),
            purpose: "FR-POL-6: local policies in declaration order, the terminal ones' verdicts, their labels".into(),
            base: None,
            lines: l,
        })
    }

    /// The elements of [`USER_FIELDS`]: the zero field and the group
    /// values (0xa0–0xbf).
    fn user_fields(&self) -> Vec<Element> {
        vec![
            Element::MarkRange(0, 0),
            Element::MarkRange(self.enc(FieldValue::raw(0xa0)), self.enc(FieldValue::raw(0xbf))),
        ]
    }

    /// Whether the local policies' chain tests [`USER_FIELDS`].
    fn has_user_policy(&self) -> bool {
        (self.has_terminal_local() || self.kill_switch)
            && self
                .cfg
                .local_policies
                .iter()
                .any(|p| matches!(p.who, LocalWho::Uid(_)))
    }

    /// The who and what of a local policy, as its routing rules select them
    /// (FR-POL-4): a `user` policy sees the zero field and the group values
    /// ([`USER_FIELDS`]), a group policy its group's value.
    pub(super) fn local_selectors(&self, p: &ResolvedLocalPolicy) -> Vec<Match> {
        let mut m = vec![Match::NfProto(p.family)];
        match p.who {
            LocalWho::Uid(u) => m.extend([
                Match::Skuid(u),
                Match::Mark(MarkTest {
                    mask: self.field(),
                    op: MarkOp::InSet(USER_FIELDS.into()),
                }),
            ]),
            LocalWho::Group(g) => m.push(Match::Mark(MarkTest {
                mask: self.field(),
                op: MarkOp::Eq(self.enc(FieldValue::group(g))),
            })),
        }
        m.extend(
            p.destination
                .filter(|d| d.prefix_len() > 0)
                .map(|d| Match::Daddr(vec![d])),
        );
        m.extend(p.protocol.map(|x| Match::L4(vec![Self::l4(p.family, x)])));
        m.extend(p.destination_port.map(|(a, b)| Match::Dport(Ports::Range(a, b))));
        m
    }

    fn local_policy(&self, p: &ResolvedLocalPolicy) -> Vec<Rule> {
        let who = self.local_selectors(p);
        let class = if p.terminal { "terminal" } else { "falling through" };
        let note = if p.managed { "" } else { " (not managed)" };
        let text = format!(
            "local policy {}: selection {} ({}), {}{note}, {class}",
            p.name,
            self.selection_key(p.selection),
            p.selection,
            p.family
        );
        let rule = |extra: Vec<Match>| {
            let mut m = who.clone();
            m.extend(extra);
            Rule::new(m).comment(text.clone())
        };
        let members = self.cfg.members(p.selection);
        let mut v = Vec::new();
        // The authorisation does not depend on the first egress (FR-KS-4).
        if self.kill_switch && p.managed && !members.is_empty() {
            let labels = members.iter().copied().map(Label::member).collect();
            v.push(Self::labelled(
                rule(vec![Match::Direction(Direction::Original), self.ct_unassigned()]),
                &labels,
            ));
        }
        if !p.terminal {
            v.push(rule(Vec::new()).returns());
            return v;
        }
        let names = |inside: bool| -> Vec<String> {
            self.uplinks
                .iter()
                .filter(|(u, _)| members.contains(&u.id) == inside)
                .map(|(_, n)| (*n).to_owned())
                .collect()
        };
        let (tiers, rejecting) = (names(true), names(false));
        if !tiers.is_empty() {
            v.push(rule(vec![Match::Oif(Ifaces::Any(tiers))]).returns());
        }
        if !rejecting.is_empty() {
            let first = vec![
                Match::CtState(CtState::New),
                Match::Direction(Direction::Original),
                self.ct_unassigned(),
                Match::Oif(Ifaces::Any(rejecting)),
            ];
            // The policy's own protocol selector, when it has one, already
            // decides which verdict applies.
            match p.protocol {
                None => {
                    let mut m = first.clone();
                    m.push(Match::L4(vec![L4::Tcp]));
                    v.push(rule(m).then(Verdict::Reject(Reject::TcpReset)));
                }
                Some(Protocol::Tcp) => v.push(rule(first.clone()).then(Verdict::Reject(Reject::TcpReset))),
                Some(_) => {}
            }
            if p.protocol != Some(Protocol::Tcp) {
                v.push(rule(first).then(Verdict::Reject(Reject::AdminProhibited)));
            }
        }
        v.push(rule(Vec::new()).returns());
        v
    }

    fn postrouting(&self) -> Chain {
        let mut l = Vec::new();
        l.extend(self.family_skip());
        l.push(self.probe_skip());
        l.push(Self::untracked_skip());
        if !self.cfg.downlinks.is_empty() {
            l.push(Line::Note(
                "New forwarded connections that reached postrouting (FR-FW-7).",
            ));
            self.forwarded_counts(&mut l, "left");
        }
        l.push(Line::Note("Only unicast traffic is marked (§4.8)."));
        l.push(Line::Rule(Rule::new(vec![Match::Daddr(v4_non_unicast())]).returns()));
        l.push(Line::Rule(Rule::new(vec![Match::Daddr(v6_multicast())]).returns()));
        l.push(Line::Note("Subnet-directed broadcasts of the egress interface (S2)."));
        l.push(Line::Rule(
            Rule::new(vec![Match::NfProto(Family::V4), Match::FibDaddrOifBroadcast]).returns(),
        ));
        l.push(Line::Note("Connections that already have a path keep it (INV-2)."));
        l.push(Line::Rule(
            Rule::new(vec![Match::CtMark(MarkTest {
                mask: self.field(),
                op: MarkOp::Ne(0),
            })])
            .returns(),
        ));
        l.push(Line::Rule(
            Rule::new(vec![Match::NotDirection(Direction::Original)]).returns(),
        ));
        for (u, name) in &self.uplinks {
            for f in u.families() {
                let r = Rule::new(vec![Match::NfProto(f), Match::Oif(Ifaces::One((*name).into()))])
                    .comment(format!("uplink {} (id {}), {f}: outgoing", u.name, u.id));
                l.push(Line::Rule(self.assign(r, FieldValue::path(u.id))));
            }
        }
        if !self.cfg.overlays.is_empty() {
            l.push(Line::Note(
                "A transport, and router traffic with foreign mark bits, never get an",
            ));
            l.push(Line::Note("overlay's path (FR-ROUTE-8)."));
            self.transport_skips(&mut l);
            l.push(Line::Rule(
                Rule::new(vec![
                    Match::IifZero,
                    Match::Mark(MarkTest {
                        mask: !self.field(),
                        op: MarkOp::Ne(0),
                    }),
                ])
                .returns(),
            ));
            for (o, name) in &self.overlays {
                let r = Rule::new(vec![Match::Oif(Ifaces::One((*name).into()))])
                    .comment(format!("overlay {} (id {}): outgoing", o.interface, o.id));
                l.push(Line::Rule(self.assign(r, FieldValue::path(o.id))));
            }
        }
        Chain {
            name: "postrouting".into(),
            purpose: "§4.7 step 6: outgoing connections get the path they actually left through".into(),
            base: Some(Base {
                kind: ChainType::Filter,
                hook: Hook::Postrouting,
                priority: MARK_PRIORITY,
            }),
            lines: l,
        }
    }

    /// A kill switch stage (FR-KS-2, FR-KS-3; design D7).
    fn stage(&self, stage: Stage) -> Chain {
        let mut l = vec![
            Line::Rule(
                Rule::new(vec![Match::Oif(Ifaces::In(CONFLICTED))])
                    .then(Verdict::Jump(conflict_chain(stage)))
                    .comment("devices in an identity conflict with a declared uplink (FR-KS-1)"),
            ),
            Line::Rule(Rule::new(vec![Match::OifNotIn("uplinks")]).returns()),
        ];
        for (u, name) in &self.uplinks {
            l.push(Line::Rule(
                Rule::new(vec![
                    Match::Direction(Direction::Reply),
                    Match::Oif(Ifaces::One((*name).into())),
                    self.ct_is(FieldValue::path(u.id)),
                ])
                .returns()
                .comment(format!(
                    "uplink {} (id {}): replies of its connections (INV-5)",
                    u.name, u.id
                )),
            ));
        }
        for (u, name) in &self.uplinks {
            l.push(Line::Rule(
                Rule::new(vec![
                    Match::Oif(Ifaces::One((*name).into())),
                    Match::Mark(MarkTest {
                        mask: self.field(),
                        op: MarkOp::Eq(self.enc(FieldValue::probe(u.id))),
                    }),
                ])
                .returns()
                .comment(format!("uplink {} (id {}): its probes (INV-6)", u.name, u.id)),
            ));
        }
        self.transport_skips(&mut l);
        for (u, name) in &self.uplinks {
            l.push(Line::Rule(
                Rule::new(vec![
                    Match::Oif(Ifaces::One((*name).into())),
                    Match::CtLabel(Label::member(u.id)),
                ])
                .returns()
                .comment(format!(
                    "uplink {} (id {}): connections authorised for it (FR-KS-4)",
                    u.name, u.id
                )),
            ));
        }
        for (u, name) in &self.uplinks {
            // The gate's kernel timeout ends the window's authorisations at
            // its deadline, the daemon stuck or not (FR-KS-4).
            l.push(Line::Rule(
                Rule::new(vec![
                    Match::Oif(Ifaces::One((*name).into())),
                    Match::CtLabel(Label::W),
                    Match::NfProtoIn(portal_set(u.id)),
                ])
                .returns()
                .comment(format!(
                    "uplink {} (id {}): connections of its portal-login window, while it lasts (FR-KS-4)",
                    u.name, u.id
                )),
            ));
        }
        self.plumbing(&mut l, false, stage);
        if self.bootstrap && stage != Stage::Forward {
            l.push(Line::Note(
                "The router's DNS while a bootstrap window is open (FR-KS-10).",
            ));
            let mut m = vec![Match::NfProtoIn("bootstrap".into())];
            if stage == Stage::Post {
                m.push(Match::IifZero);
            }
            m.extend([
                Match::L4(vec![L4::Tcp, L4::Udp]),
                Match::Dport(Ports::In(DNS_PORTS.to_vec())),
            ]);
            l.push(Line::Rule(Rule::new(m).returns()));
        }
        if self.local_network {
            l.push(Line::Note("The local network, never DNS (FR-KS-12)."));
            for (u, name) in &self.uplinks {
                for f in Family::ALL {
                    let base = vec![
                        Match::Oif(Ifaces::One((*name).into())),
                        Match::DaddrIn(f, local_set(u.id, f)),
                    ];
                    let text = format!("uplink {} (id {}), {f}: local network", u.name, u.id);
                    for extra in [
                        vec![
                            Match::L4(vec![L4::Tcp, L4::Udp]),
                            Match::Dport(Ports::NotIn(DNS_PORTS.to_vec())),
                        ],
                        vec![Match::NotL4(vec![L4::Tcp, L4::Udp])],
                    ] {
                        let mut m = base.clone();
                        m.extend(extra);
                        let mut r = Rule::new(m);
                        if stage == Stage::Post {
                            r = r.set(Statement::Count(local_counter(u.id, f)));
                        }
                        l.push(Line::Rule(r.returns().comment(text.clone())));
                    }
                }
            }
        }
        if stage == Stage::Forward && !self.cfg.downlinks.is_empty() {
            l.push(Line::Note(
                "New forwarded connections rejected here never reach postrouting (FR-FW-7).",
            ));
            self.forwarded_counts(&mut l, "ks");
        }
        if stage != Stage::Post && !self.uplinks.is_empty() {
            // A reset never opens a connection: the kernel sends one without
            // the socket's mark for a closed socket's connection, a declared
            // transport's included (measured), and rejecting a reset answers
            // nothing. Not recorded nor counted (FR-KS-9).
            l.push(Line::Rule(
                Rule::new(vec![Match::TcpRst])
                    .then(Verdict::Reject(Reject::TcpReset))
                    .comment("TCP resets: blocked, never recorded nor counted (FR-KS-9)"),
            ));
            l.push(Line::Note(
                "FR-KS-9: the rejected packets' destinations, each update in a rule of its own before the rejects.",
            ));
            for f in Family::ALL {
                for (port, l4) in [
                    (true, Match::L4(vec![L4::Tcp, L4::Udp])),
                    (false, Match::NotL4(vec![L4::Tcp, L4::Udp])),
                ] {
                    l.push(Line::Rule(Rule::new(vec![l4]).set(Statement::Update {
                        set: record_set(stage, f, port),
                        family: f,
                        port,
                    })));
                }
            }
        }
        for (u, name) in &self.uplinks {
            for f in Family::ALL {
                let counter = Statement::Count(kill_switch_counter(stage, u.id, f));
                let text = format!("uplink {} (id {}), {f}: blocked by the kill switch", u.name, u.id);
                let base = vec![Match::Oif(Ifaces::One((*name).into())), Match::NfProto(f)];
                if stage == Stage::Post {
                    l.push(Line::Rule(
                        Rule::new(base).set(counter).then(Verdict::Drop).comment(text),
                    ));
                    continue;
                }
                let mut tcp = base.clone();
                tcp.push(Match::L4(vec![L4::Tcp]));
                l.push(Line::Rule(
                    Rule::new(tcp)
                        .set(counter.clone())
                        .then(Verdict::Reject(Reject::TcpReset))
                        .comment(text.clone()),
                ));
                l.push(Line::Rule(
                    Rule::new(base)
                        .set(counter)
                        .then(Verdict::Reject(Reject::AdminProhibited))
                        .comment(text),
                ));
            }
        }
        let (name, purpose) = match stage {
            Stage::Forward => (
                "ks_forward",
                "FR-KS-2: forwarded packets leaving an uplink, exceptions return, the rest is rejected",
            ),
            Stage::Output => (
                "ks_output",
                "FR-KS-2: router packets leaving an uplink, exceptions return, the rest is rejected",
            ),
            Stage::Post => (
                KS_POST,
                "FR-KS-2: the final check of the actual device, exceptions return, the rest is dropped",
            ),
        };
        Chain {
            name: name.into(),
            purpose: purpose.into(),
            base: None,
            lines: l,
        }
    }

    /// A stage's chain for the devices in an identity conflict with a
    /// declared uplink (FR-KS-1): only the router's own neighbour discovery
    /// and DHCP pass (none in the forward stage: no transport, bootstrap
    /// DNS or related ICMP), the rest is recorded (FR-KS-9), counted and
    /// rejected, or dropped by the final stage.
    fn conflict_stage(&self, stage: Stage) -> Chain {
        let mut l = Vec::new();
        match stage {
            Stage::Output => l.push(Line::Rule(Rule::new(vec![Match::RouterIcmpv6]).returns())),
            Stage::Post => {
                l.push(Line::Rule(
                    Rule::new(vec![Match::HopLimit(255), Match::Icmpv6Discovery]).returns(),
                ));
                l.push(Line::Rule(
                    Rule::new(vec![Match::HopLimit(1), Match::Icmpv6Reports]).returns(),
                ));
            }
            Stage::Forward => {}
        }
        if stage != Stage::Forward {
            for (s, d) in [(68, 67), (546, 547)] {
                let mut m = Vec::new();
                if stage == Stage::Post {
                    m.push(Match::IifZero);
                }
                m.extend([Match::UdpSport(s), Match::UdpDport(d)]);
                l.push(Line::Rule(Rule::new(m).returns()));
            }
        }
        if stage == Stage::Forward && !self.cfg.downlinks.is_empty() {
            // FR-FW-7: the kill switch's rejections, not another firewall's.
            self.forwarded_counts(&mut l, "ks");
        }
        if stage != Stage::Post {
            l.push(Line::Rule(
                Rule::new(vec![Match::TcpRst])
                    .then(Verdict::Reject(Reject::TcpReset))
                    .comment("TCP resets: blocked, never recorded nor counted (FR-KS-9)"),
            ));
            for f in Family::ALL {
                for (port, l4) in [
                    (true, Match::L4(vec![L4::Tcp, L4::Udp])),
                    (false, Match::NotL4(vec![L4::Tcp, L4::Udp])),
                ] {
                    l.push(Line::Rule(Rule::new(vec![l4]).set(Statement::Update {
                        set: record_set(stage, f, port),
                        family: f,
                        port,
                    })));
                }
            }
        }
        for f in Family::ALL {
            let counter = Statement::Count(conflict_counter(stage, f));
            let text = format!("{f}: a device in an identity conflict, blocked by the kill switch");
            let base = vec![Match::NfProto(f)];
            if stage == Stage::Post {
                l.push(Line::Rule(
                    Rule::new(base).set(counter).then(Verdict::Drop).comment(text),
                ));
                continue;
            }
            let mut tcp = base.clone();
            tcp.push(Match::L4(vec![L4::Tcp]));
            l.push(Line::Rule(
                Rule::new(tcp)
                    .set(counter.clone())
                    .then(Verdict::Reject(Reject::TcpReset))
                    .comment(text.clone()),
            ));
            l.push(Line::Rule(
                Rule::new(base)
                    .set(counter)
                    .then(Verdict::Reject(Reject::AdminProhibited))
                    .comment(text),
            ));
        }
        Chain {
            name: conflict_chain(stage),
            purpose: format!(
                "FR-KS-1: the {} stage for devices in an identity conflict with a declared uplink",
                stage.title()
            ),
            base: None,
            lines: l,
        }
    }

    /// §4.7 step 4.1: FR-FW-7's count of new forwarded connections, before
    /// the filter chains of other software; connections the router
    /// redirects to itself or its routing rejects never reach it.
    fn forward_count(&self) -> Option<Chain> {
        if self.cfg.downlinks.is_empty() {
            return None;
        }
        let mut l = Vec::new();
        self.forwarded_counts(&mut l, "seen");
        Some(Chain {
            name: "forward_count".into(),
            purpose: "FR-FW-7: new forwarded connections from each downlink, before other firewalls".into(),
            base: Some(Base {
                kind: ChainType::Filter,
                hook: Hook::Forward,
                priority: MARK_PRIORITY,
            }),
            lines: l,
        })
    }

    fn jump_chain(name: &str, purpose: &str, hook: Hook, target: &str) -> Chain {
        Chain {
            name: name.into(),
            purpose: purpose.into(),
            base: Self::filter_base(hook),
            lines: vec![Line::Rule(Rule::new(Vec::new()).then(Verdict::Jump(target.into())))],
        }
    }

    fn nat(&self) -> Chain {
        let mut l = Vec::new();
        if !self.cfg.downlinks.is_empty() {
            for (u, name) in &self.uplinks {
                for f in u.families() {
                    let p = u.path(f).expect("families lists enabled families");
                    // Host mode sets no `nat` (FR-CFG-11): nothing is translated.
                    let action = match (p.nat.unwrap_or(Nat::None), p.source) {
                        (Nat::None, _) => continue,
                        (Nat::Masquerade, _) => Statement::Masquerade,
                        (Nat::Snat, AutoOr::Static(a)) => Statement::Snat(a),
                        // Rejected by validation (snat needs a static source).
                        (Nat::Snat, AutoOr::Auto) => continue,
                    };
                    // FR-NAT-2: not what the kernel routes into IPsec
                    // before the translation, which would then leave
                    // unprotected.
                    l.push(Line::Rule(
                        Rule::new(vec![
                            Match::NfProto(f),
                            Match::Iif(Ifaces::In("downlinks")),
                            Match::Oif(Ifaces::One((*name).into())),
                            Match::NoIpsecRoute,
                        ])
                        .set(action)
                        .comment(format!("uplink {} (id {}), {f}", u.name, u.id)),
                    ));
                }
            }
        }
        Chain {
            name: "nat".into(),
            purpose: "§6: source NAT of traffic from the downlinks".into(),
            base: Some(Base {
                kind: ChainType::Nat,
                hook: Hook::Postrouting,
                priority: self.cfg.firewall.nat_priority,
            }),
            lines: l,
        }
    }

    fn counters(&self) -> Vec<Counter> {
        let mut v = Vec::new();
        let kinds: &[(&str, &str)] = if self.kill_switch {
            &[
                ("seen", "seen"),
                ("left", "that reached postrouting"),
                ("ks", "rejected by the kill switch"),
            ]
        } else {
            &[("seen", "seen"), ("left", "that reached postrouting")]
        };
        for (which, what) in kinds {
            // Every configured downlink's, present or not: its identity
            // names it, so that a rename changes no counter (FR-FW-7).
            for (k, d) in self.cfg.downlinks.iter().enumerate() {
                let name = &d.identity;
                for f in &self.managed {
                    v.push(Counter {
                        name: forwarded_counter(which, k, *f),
                        comment: format!("downlink {name}, {f}: new forwarded connections {what} (FR-FW-7)"),
                    });
                }
            }
        }
        if self.kill_switch {
            for stage in [Stage::Forward, Stage::Output, Stage::Post] {
                for f in Family::ALL {
                    v.push(Counter {
                        name: conflict_counter(stage, f),
                        comment: format!(
                            "{f}: devices in an identity conflict, blocked by the kill switch's {} stage",
                            stage.title()
                        ),
                    });
                }
                for (u, _) in &self.uplinks {
                    for f in Family::ALL {
                        v.push(Counter {
                            name: kill_switch_counter(stage, u.id, f),
                            comment: format!(
                                "uplink {} (id {}), {f}: blocked by the kill switch's {} stage",
                                u.name,
                                u.id,
                                stage.title()
                            ),
                        });
                    }
                }
            }
        }
        if self.local_network {
            for (u, _) in &self.uplinks {
                for f in Family::ALL {
                    v.push(Counter {
                        name: local_counter(u.id, f),
                        comment: format!(
                            "uplink {} (id {}), {f}: packets the local-network exception permitted",
                            u.name, u.id
                        ),
                    });
                }
            }
        }
        v
    }

    /// The latest window of a kind, as the elements of both families.
    fn window_elements(&self, kind: impl Fn(WindowKind) -> bool) -> Vec<Element> {
        let Some(w) = self
            .snap
            .windows
            .iter()
            .filter(|w| kind(w.kind))
            .max_by_key(|w| w.deadline_ms)
        else {
            return Vec::new();
        };
        Family::ALL
            .into_iter()
            .map(|family| Element::Window {
                family,
                timeout_ms: w.timeout_ms,
                deadline_ms: w.deadline_ms,
            })
            .collect()
    }

    fn sets(&self) -> Vec<Set> {
        let mut v = Vec::new();
        let names = |names: Vec<&str>| names.into_iter().map(|n| Element::Name(n.into())).collect();
        // With every downlink configured, also while none is present (a
        // device identified by `permanent_mac` not plugged in): the rules
        // that name the set exist in router mode (FR-FW-5).
        if !self.cfg.downlinks.is_empty() {
            v.push(Set {
                name: "downlinks".into(),
                kind: SetKind::Ifname,
                comment: "the downlinks' current interface names (FR-FW-5)".into(),
                elements: names(self.downlinks.iter().map(|(_, n)| *n).collect()),
            });
        }
        if self.kill_switch {
            v.push(Set {
                name: "uplinks".into(),
                kind: SetKind::Ifname,
                comment: "the uplinks' current interface names (FR-FW-5)".into(),
                elements: names(self.uplinks.iter().map(|(_, n)| *n).collect()),
            });
            v.push(Set {
                name: CONFLICTED.into(),
                kind: SetKind::Ifname,
                comment: "the devices in an identity conflict with a declared uplink (FR-KS-1)".into(),
                elements: names(self.snap.conflicted.iter().map(String::as_str).collect()),
            });
        }
        if self.has_user_policy() {
            v.push(Set {
                name: USER_FIELDS.into(),
                kind: SetKind::MarkIntervals,
                comment: "the field values a user policy sees: none or a group's (FR-POL-6)".into(),
                elements: self.user_fields(),
            });
        }
        for m in &self.transports {
            v.push(Set {
                name: transport_set(*m),
                kind: SetKind::Mark,
                comment: format!("the overlays' transport selectors under mask {m:#010x} (FR-KS-5)"),
                elements: self
                    .snap
                    .transports
                    .get(m)
                    .into_iter()
                    .flatten()
                    .map(|v| Element::Mark(*v))
                    .collect(),
            });
        }
        if self.local_network {
            for (u, _) in &self.uplinks {
                for f in Family::ALL {
                    v.push(Set {
                        name: local_set(u.id, f),
                        kind: SetKind::Addresses(f),
                        comment: format!("uplink {} (id {}), {f}: local networks (FR-KS-12)", u.name, u.id),
                        elements: self
                            .snap
                            .local_networks
                            .get(&(u.id, f))
                            .into_iter()
                            .flatten()
                            .map(|n| Element::Net(*n))
                            .collect(),
                    });
                }
            }
        }
        if self.bootstrap {
            v.push(Set {
                name: "bootstrap".into(),
                kind: SetKind::Window,
                comment: "open while an overlay's DNS bootstrap window lasts (FR-KS-10)".into(),
                elements: self.window_elements(|k| matches!(k, WindowKind::Bootstrap(_))),
            });
        }
        if self.kill_switch {
            for stage in REJECTING {
                for f in Family::ALL {
                    for port in [true, false] {
                        v.push(Set {
                            name: record_set(stage, f, port),
                            kind: SetKind::Record { family: f, port },
                            comment: format!(
                                "{f} destinations the {} stage rejected{} (FR-KS-9)",
                                stage.title(),
                                if port { ", TCP and UDP" } else { ", other protocols" }
                            ),
                            elements: Vec::new(),
                        });
                    }
                }
            }
            for (u, _) in &self.uplinks {
                v.push(Set {
                    name: portal_set(u.id),
                    kind: SetKind::Window,
                    comment: format!(
                        "uplink {} (id {}): open while its portal-login window lasts (FR-KS-4)",
                        u.name, u.id
                    ),
                    elements: self.window_elements(|k| k == WindowKind::Portal(u.id)),
                });
            }
        }
        v
    }
}

/// The ruleset of the configuration on the observed system (FR-FW-3,
/// FR-FW-5): the only generator, used by the managed mode and by
/// `export-nft`.
pub fn generate(config: &Resolved, snapshot: &Snapshot) -> Table {
    let g = Gen::new(config, snapshot);
    let mut chains = vec![g.prerouting(), g.output()];
    chains.extend(g.output_filter());
    chains.extend(g.forward_count());
    if g.kill_switch {
        chains.push(Gen::jump_chain(
            "forward_filter",
            "§4.7 step 4: the kill switch's forward stage (FR-KS-2)",
            Hook::Forward,
            "ks_forward",
        ));
    }
    chains.push(g.postrouting());
    if g.kill_switch {
        chains.push(Gen::jump_chain(
            "ks_final",
            "§4.7 step 7: the kill switch's final stage, authoritative (FR-KS-2)",
            Hook::Postrouting,
            KS_POST,
        ));
    }
    chains.push(g.nat());
    chains.extend(g.local_policies());
    if g.kill_switch {
        chains.extend([g.stage(Stage::Forward), g.stage(Stage::Output), g.stage(Stage::Post)]);
        chains.extend([Stage::Forward, Stage::Output, Stage::Post].map(|s| g.conflict_stage(s)));
    }
    let mut counters = g.counters();
    let mut sets = g.sets();
    let mut flowtable = None;
    match &snapshot.offload {
        // The plan builder keeps every plan installable; a producer that
        // did not would lose every offload object silently (Fable
        // PK11A-F19).
        Some(plan) if !plan.installable() => tracing::warn!(
            devices = plan.devices.len(),
            "offload plan not installable (too many devices or an unlistable name): no offload object installed"
        ),
        Some(plan) => {
            let o = Offload {
                plan,
                mask: g.mask,
                families: &g.managed,
                window: g.kill_switch,
            };
            let (c, s) = o.evidence();
            counters.extend(c);
            sets.extend(s);
            flowtable = Some(Flowtable {
                devices: plan.devices.iter().cloned().collect(),
                inputs: plan.ends.keys().cloned().collect(),
                families: g.managed.clone(),
                incarnations: plan.incarnations.clone(),
            });
            chains.extend(o.chains());
        }
        None => {}
    }
    Table {
        mask: g.mask,
        counters,
        sets,
        flowtable,
        chains,
    }
}

/// The two protocols offload accelerates (FR-OFL-4).
const OFFLOAD_L4: [L4; 2] = [L4::Tcp, L4::Udp];

/// Every evidence set's family (of the managed `families`), protocol and
/// direction (FR-OFL-4), in the order of the sets, counters and leaf
/// chains of a slot.
fn evidence_kinds(families: &[Family]) -> impl Iterator<Item = (Family, L4, Direction)> + '_ {
    families.iter().copied().flat_map(|f| {
        OFFLOAD_L4
            .into_iter()
            .flat_map(move |p| [Direction::Original, Direction::Reply].map(|d| (f, p, d)))
    })
}

fn family_digit(f: Family) -> &'static str {
    match f {
        Family::V4 => "4",
        Family::V6 => "6",
    }
}

fn direction_letter(d: Direction) -> &'static str {
    match d {
        Direction::Original => "o",
        Direction::Reply => "r",
    }
}

/// The evidence set of the packets that arrive on slot `n`, of family `f`,
/// protocol `p` and direction `d` (FR-OFL-4): `ofl_o_0_4tcp`.
pub fn evidence_set_name(n: usize, f: Family, p: L4, d: Direction) -> String {
    format!("ofl_{}_{n}_{}{}", direction_letter(d), family_digit(f), p.word())
}

/// One evidence set (FR-OFL-4): its name, its failure counter, the
/// interface whose packets it records, and their family, protocol and
/// direction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceSet {
    pub name: String,
    pub counter: String,
    pub input: String,
    pub family: Family,
    pub protocol: L4,
    pub direction: Direction,
}

/// The evidence sets of the eligible interfaces `inputs`, in slot order,
/// for the managed `families` (a flowtable's [`Flowtable::inputs`] and
/// [`Flowtable::families`]).
pub fn evidence_sets<'a>(inputs: impl IntoIterator<Item = &'a String>, families: &[Family]) -> Vec<EvidenceSet> {
    let mut out = Vec::new();
    for (n, input) in inputs.into_iter().enumerate() {
        for (f, p, d) in evidence_kinds(families) {
            out.push(EvidenceSet {
                name: evidence_set_name(n, f, p, d),
                counter: evidence_counter(n, f, p, d),
                input: input.clone(),
                family: f,
                protocol: p,
                direction: d,
            });
        }
    }
    out
}

/// The failure counter of an evidence set's updates (S8b Q6): `ofl_f_o_0_4tcp`.
pub fn evidence_counter(n: usize, f: Family, p: L4, d: Direction) -> String {
    format!("ofl_f_{}_{n}_{}{}", direction_letter(d), family_digit(f), p.word())
}

/// The offload objects of a plan (FR-OFL-2, FR-OFL-4, design note 11 D2;
/// the shape S8 and S11a validated): the flowtable, the admission chains
/// in the forward hook and the evidence chains in postrouting, both last,
/// the evidence sets per input slot, family, protocol and direction, and
/// their failure counters.
struct Offload<'a> {
    plan: &'a OffloadPlan,
    mask: FwMask,
    /// The managed families: only theirs are admitted (AS-45).
    families: &'a [Family],
    /// The kill switch is on: a portal-login window's connections (W) are
    /// never admitted, since accelerated packets bypass its stages
    /// (FR-KS-4).
    window: bool,
}

impl Offload<'_> {
    fn names(&self) -> Vec<&str> {
        self.plan.ends.keys().map(String::as_str).collect()
    }

    /// The failure counters and the evidence sets of every slot.
    fn evidence(&self) -> (Vec<Counter>, Vec<Set>) {
        let mut counters = Vec::new();
        let mut sets = Vec::new();
        for e in evidence_sets(self.plan.ends.keys(), self.families) {
            let (f, p_, d_, input) = (e.family, e.protocol.word(), e.direction.word(), &e.input);
            counters.push(Counter {
                name: e.counter,
                comment: format!(
                    "{f} {p_} {d_} packets that arrived on {input}: evidence updates a full set refused (FR-OFL-4)"
                ),
            });
            sets.push(Set {
                name: e.name,
                kind: SetKind::Evidence(f),
                comment: format!("{f} {p_} connections whose {d_} packets arrived on {input} and left (FR-OFL-4)"),
                elements: Vec::new(),
            });
        }
        (counters, sets)
    }

    /// A test that the connection's field holds one of `values` (FR-OFL-4).
    fn field(&self, values: &BTreeSet<u32>) -> Match {
        Match::CtMark(MarkTest {
            mask: self.mask.mask(),
            op: match values.iter().collect::<Vec<_>>()[..] {
                [one] => MarkOp::Eq(*one),
                _ => MarkOp::In(values.iter().map(|v| (*v, *v)).collect()),
            },
        })
    }

    /// The path values of an end: its uplinks', none for a downlink.
    fn values(&self, end: &End) -> BTreeSet<u32> {
        match end {
            End::Uplink(ids) => ids.iter().map(|id| self.mask.encode(FieldValue::path(*id))).collect(),
            End::Downlink => BTreeSet::new(),
        }
    }

    fn chains(&self) -> Vec<Chain> {
        let names = self.names();
        let ends: Vec<&End> = self.plan.ends.values().collect();
        let pairs = self.plan.pairs();
        let mut v = Vec::new();
        v.push(Chain {
            name: "ofl_admit".into(),
            purpose:
                "§4.7 step 5, FR-OFL-4: established connections both evidences show, after every other forward chain"
                    .into(),
            base: Some(Base {
                kind: ChainType::Filter,
                hook: Hook::Forward,
                priority: OFFLOAD_PRIORITY,
            }),
            lines: self
                .window
                .then(|| {
                    Line::Rule(
                        Rule::new(vec![Match::CtLabel(Label::W)])
                            .returns()
                            .comment("FR-KS-4: a portal-login window's connections are never accelerated"),
                    )
                })
                .into_iter()
                .chain([Line::Rule(
                    Rule::new(vec![
                        Match::CtState(CtState::Established),
                        Match::Direction(Direction::Original),
                        Match::L4(OFFLOAD_L4.to_vec()),
                        Match::CtZone(0),
                        // A tunnel that came up since the evidence was recorded,
                        // with a policy that matches before NAT, stops the
                        // admission at once (Fable PK11C-F-IPSEC-1); one that
                        // matches after NAT the retirement of FR-OFL-5 stops.
                        Match::NoIpsecRoute,
                    ])
                    .then(Verdict::Vmap {
                        on: Side::Input,
                        to: names
                            .iter()
                            .enumerate()
                            .map(|(n, name)| ((*name).to_owned(), format!("ofl_a_{n}")))
                            .collect(),
                    }),
                )])
                .collect(),
        });
        for (i, input) in names.iter().enumerate() {
            let outputs: Vec<usize> = pairs.iter().filter(|(a, _)| *a == i).map(|(_, o)| *o).collect();
            v.push(Chain {
                name: format!("ofl_a_{i}"),
                purpose: format!("FR-OFL-4: connections that arrived on {input}, by their output interface"),
                base: None,
                lines: if outputs.is_empty() {
                    Vec::new()
                } else {
                    let to = outputs
                        .iter()
                        .map(|o| (names[*o].to_owned(), format!("ofl_a_{i}_{o}")))
                        .collect();
                    vec![Line::Rule(
                        Rule::new(Vec::new()).then(Verdict::Vmap { on: Side::Output, to }),
                    )]
                },
            });
            for o in outputs {
                // The uplink end's path values, or zero between two
                // downlinks (FR-OFL-4).
                let mut values = self.values(ends[i]);
                values.extend(self.values(ends[o]));
                if values.is_empty() {
                    values.insert(0);
                }
                let field = self.field(&values);
                let mut lines = Vec::new();
                for &f in self.families {
                    for p in OFFLOAD_L4 {
                        lines.push(Line::Rule(
                            Rule::new(vec![
                                Match::L4(vec![p]),
                                field.clone(),
                                Match::Evidence {
                                    set: evidence_set_name(i, f, p, Direction::Original),
                                    family: f,
                                    on: Side::Output,
                                },
                                Match::Evidence {
                                    set: evidence_set_name(o, f, p, Direction::Reply),
                                    family: f,
                                    on: Side::Input,
                                },
                            ])
                            .then(Verdict::Jump("ofl_add".into())),
                        ));
                    }
                }
                v.push(Chain {
                    name: format!("ofl_a_{i}_{o}"),
                    purpose: format!(
                        "FR-OFL-4: from {input} to {}, with the evidence of both directions",
                        names[o]
                    ),
                    base: None,
                    lines,
                });
            }
        }
        v.push(Chain {
            name: "ofl_add".into(),
            purpose: "FR-OFL-4: the only flow add".into(),
            base: None,
            lines: vec![Line::Rule(Rule::new(Vec::new()).set(Statement::FlowAdd))],
        });
        let mut values = BTreeSet::from([0]);
        for end in &ends {
            values.extend(self.values(end));
        }
        v.push(Chain {
            name: "ofl_evidence".into(),
            purpose:
                "§4.7 step 9, FR-OFL-4: established packets that reached the end of postrouting, after every NAT chain"
                    .into(),
            base: Some(Base {
                kind: ChainType::Filter,
                hook: Hook::Postrouting,
                priority: OFFLOAD_PRIORITY,
            }),
            lines: self
                .window
                .then(|| {
                    Line::Rule(
                        Rule::new(vec![Match::CtLabel(Label::W)])
                            .returns()
                            .comment("FR-KS-4: a portal-login window's connections leave no evidence"),
                    )
                })
                .into_iter()
                .chain([Line::Rule(
                    // Only the default zone's connections are admitted, so only
                    // theirs leave evidence (security review I3).
                    Rule::new(vec![
                        Match::CtState(CtState::Established),
                        Match::L4(OFFLOAD_L4.to_vec()),
                        Match::CtZone(0),
                        Match::Oif(Ifaces::Any(names.iter().map(|n| (*n).to_owned()).collect())),
                        self.field(&values),
                        // A packet routed into an IPsec policy, before or after
                        // NAT, leaves no evidence, so that connections IPsec
                        // protects are never admitted (FR-OFL-4): the flowtable
                        // would skip the inbound policy's check, and keep the
                        // forward hook's route, which NAT-before-IPsec replaces
                        // only here. Decrypted packets the kernel never admits.
                        Match::NoIpsecRoute,
                    ])
                    .then(Verdict::Vmap {
                        on: Side::Input,
                        to: names
                            .iter()
                            .enumerate()
                            .map(|(n, name)| ((*name).to_owned(), format!("ofl_e_{n}")))
                            .collect(),
                    }),
                )])
                .collect(),
        });
        for (n, input) in names.iter().enumerate() {
            let leaf = |f: Family, p: L4, d: Direction| {
                format!("ofl_e_{n}_{}{}{}", family_digit(f), p.word(), direction_letter(d))
            };
            let mut dispatch = Vec::new();
            let mut leaves = Vec::new();
            for (f, p, d) in evidence_kinds(self.families) {
                dispatch.push(Line::Rule(
                    Rule::new(vec![Match::NfProto(f), Match::L4(vec![p]), Match::Direction(d)])
                        .then(Verdict::Jump(leaf(f, p, d))),
                ));
                // The protocol in the update's own rule: nftables 1.0.6
                // types `ct original proto-src` only with it (S11a).
                leaves.push(Chain {
                    name: leaf(f, p, d),
                    purpose: format!(
                        "FR-OFL-4: record the {} evidence, count what a full set refuses",
                        d.word()
                    ),
                    base: None,
                    lines: vec![
                        Line::Rule(
                            Rule::new(vec![Match::L4(vec![p])])
                                .set(Statement::Evidence {
                                    set: evidence_set_name(n, f, p, d),
                                    family: f,
                                })
                                .returns(),
                        ),
                        Line::Rule(Rule::new(Vec::new()).set(Statement::Count(evidence_counter(n, f, p, d)))),
                    ],
                });
            }
            v.push(Chain {
                name: format!("ofl_e_{n}"),
                purpose: format!("FR-OFL-4: the evidence of packets that arrived on {input}"),
                base: None,
                lines: dispatch,
            });
            v.extend(leaves);
        }
        v
    }
}

/// The local policies' who and what, as the filter matches them, with
/// [`USER_FIELDS`] replaced by its elements (FR-MARK-5's test compares them
/// with the routing rules' selectors).
#[cfg(test)]
pub(super) fn local_selectors(config: &Resolved, p: &ResolvedLocalPolicy) -> Vec<Match> {
    let snap = Snapshot::of(config, &crate::identify::Identification::configured(config));
    let g = Gen::new(config, &snap);
    let user: Vec<(u32, u32)> = g
        .user_fields()
        .into_iter()
        .map(|e| match e {
            Element::MarkRange(a, b) => (a, b),
            other => panic!("{other:?}"),
        })
        .collect();
    g.local_selectors(p)
        .into_iter()
        .map(|m| match m {
            Match::Mark(MarkTest {
                mask,
                op: MarkOp::InSet(s),
            }) if s == USER_FIELDS => Match::Mark(MarkTest {
                mask,
                op: MarkOp::In(user.clone()),
            }),
            m => m,
        })
        .collect()
}
