//! Prerequisite checks of startup and `check-config` (SPEC.md PLAT-1,
//! PLAT-2, FR-CFG-5, FR-ROUTE-6, FR-COEX-1, FR-CT-1, FR-CT-2, FR-NAT-4,
//! FR-DISC-8, FR-PROBE-2). Errors refuse startup; warnings are logged.

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::config::{AutoOr, Config, Diagnostic, FirewallMode, FlowOffload, Resolved};
use crate::discover;
use crate::doc::{CheckSeverity, Code, Object, ObjectKind};
use crate::identify::Identification;
use crate::model::Family;
use crate::netlink::msg::{TABLE_LOCAL, TABLE_MAIN};
use crate::nft;
use crate::nftctl;
use crate::nftscan;
use crate::offload::eligible::Below;
use crate::plan::Layout;
use crate::system::System;

/// What the checks found, each with its code of FR-API-8 (FR-CFG-8):
/// errors refuse startup, `reload` and `check-config`; the others are
/// warnings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Findings {
    pub items: Vec<Diagnostic>,
    /// Lines for the log only: conditions without a code of their own.
    pub notes: Vec<String>,
}

impl Findings {
    pub fn extend(&mut self, other: Findings) {
        self.items.extend(other.items);
        self.notes.extend(other.notes);
    }

    pub fn error(&mut self, code: Code, object: Object, summary: String, detail: String) {
        self.summarised(code, CheckSeverity::Error, object, summary, detail);
    }

    pub fn warning(&mut self, code: Code, object: Object, summary: String, detail: String) {
        self.summarised(code, CheckSeverity::Warning, object, summary, detail);
    }

    pub fn info(&mut self, code: Code, object: Object, summary: String, detail: String) {
        self.summarised(code, CheckSeverity::Info, object, summary, detail);
    }

    pub fn has_errors(&self) -> bool {
        self.items.iter().any(Diagnostic::is_error)
    }

    /// The status's runtime findings of the items (FR-API-7), since
    /// `since`: [`Diagnostic::status_finding`] of each.
    pub fn status_findings(&self, since: &str) -> Vec<crate::doc::Finding> {
        self.items.iter().filter_map(|d| d.status_finding(since)).collect()
    }

    /// A finding with its two-level text (FR-API-7): its summary, and the
    /// detail with the remedy first.
    pub fn summarised(&mut self, code: Code, severity: CheckSeverity, object: Object, summary: String, detail: String) {
        self.items
            .push(Diagnostic::new(code, severity, object, "", summary, detail));
    }

    /// The messages of the errors.
    pub fn errors(&self) -> Vec<String> {
        self.items
            .iter()
            .filter(|d| d.is_error())
            .map(ToString::to_string)
            .collect()
    }

    /// The messages of the warnings and of the notes.
    pub fn warnings(&self) -> Vec<String> {
        self.items
            .iter()
            .filter(|d| !d.is_error())
            .map(ToString::to_string)
            .chain(self.notes.iter().cloned())
            .collect()
    }
}

/// Parses the leading `major.minor[.patch]` of a version string (after
/// spaces and a `v`); the patch is 0 when absent, and never taken from a
/// suffix (`6.1-custom56` is 6.1.0).
pub fn version(text: &str) -> Option<(u32, u32, u32)> {
    let text = text.trim_start();
    let text = text.strip_prefix('v').unwrap_or(text);
    let end = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let mut parts = text[..end].split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    Some((major, minor, patch))
}

/// PLAT-1: Linux 6.1 or later.
pub fn kernel(osrelease: &str) -> Findings {
    let mut f = Findings::default();
    match version(osrelease) {
        Some((ma, mi, _)) if (ma, mi) >= (6, 1) => {}
        _ => f.error(
            Code::PlatformUnsupported,
            Object::daemon(),
            format!("Linux {osrelease} is not supported: PolyWAN needs Linux 6.1 or later"),
            "Run PolyWAN on Linux 6.1 or later (Debian 12, Ubuntu 24.04 and later releases have it). Why: PolyWAN relies on routing, nftables and conntrack features that earlier kernels lack, so it refuses to start rather than route connections wrongly.".to_owned(),
        ),
    }
    f
}

/// PLAT-6 (night decision 20): `flow_offload = "on"` on a kernel below
/// offload's floor, where offload stays inactive in every mode; `forwards`:
/// managed firewall mode with downlinks (otherwise FR-CFG-11 and FR-FW-2
/// say why "on" does nothing). `release`: the running kernel's.
pub fn offload_kernel(
    flow_offload: crate::config::FlowOffload,
    forwards: bool,
    release: Option<&crate::offload::kernel::Release>,
) -> Findings {
    let mut f = Findings::default();
    if flow_offload != crate::config::FlowOffload::On || !forwards || release.is_some_and(|r| r.offload_supported()) {
        return f;
    }
    let target = match release.and_then(|r| r.floor()) {
        Some((a, b, c)) => format!("{a}.{b}.{c} or later, or to any release from 6.6"),
        None => "6.6 or later".to_owned(),
    };
    let running = release.map_or_else(
        || "a kernel whose release PolyWAN cannot read".to_owned(),
        |r| format!("Linux {r}"),
    );
    f.warning(
        Code::FlowOffloadIgnored,
        Object::setting("routing.flow_offload"),
        format!("flow_offload = \"on\" has no effect on {running}: offload needs a newer kernel"),
        format!(
            "Update the kernel to {target} to use flow offload, or set flow_offload = \"auto\" to drop this warning. Why: {running} lacks nf_tables fixes that offload relies on, so offload stays inactive whatever the setting; everything else works as it is."
        ),
    );
    f
}

/// `offload_inactive` for online `check-config` (FR-OFL-1, FR-CFG-11,
/// PLAT-6): the first reason that holds, with its remedy.
pub fn offload_inactive(cfg: &Resolved, release: Option<&crate::offload::kernel::Release>) -> Findings {
    let mut f = Findings::default();
    if let Some(i) = crate::offload::inactive(cfg, release) {
        let (summary, detail) = crate::offload::status::inactive_texts(&i);
        f.summarised(
            Code::OffloadInactive,
            CheckSeverity::Info,
            Object::new(ObjectKind::Offload, i.code()),
            summary,
            detail,
        );
    }
    f
}

/// The offload causes' texts as online `check-config` shows them, for a
/// candidate that may not run yet (owner, 2026-11-02): "would be
/// suspended" and "would stay active" instead of the status's present.
pub fn hypothetical(mut f: Findings) -> Findings {
    for d in &mut f.items {
        let summary = match d.summary().strip_prefix("flow offload is suspended") {
            Some(rest) => format!("flow offload would be suspended{rest}"),
            None => d.summary().to_owned(),
        };
        let detail = d.detail().replace("offload stays active", "offload would stay active");
        d.set_texts(summary, detail);
    }
    f
}

/// `offload_udp_timeout` for online `check-config` (night decision 22),
/// while offload could be active.
pub fn offload_udp_timeout(cfg: &Resolved, release: Option<&crate::offload::kernel::Release>) -> Findings {
    let mut f = Findings::default();
    if crate::offload::inactive(cfg, release).is_some() {
        return f;
    }
    if let Some(values) = crate::offload::udp_timeouts(release, crate::offload::netfilter_sysctl)
        .filter(|v| crate::offload::udp_timeouts_short(*v))
    {
        let reconcile = crate::duration::format(cfg.routing.reconcile_interval);
        let (summary, detail) = crate::offload::status::udp_timeout_texts(cfg.routing.flow_offload, values, &reconcile);
        f.summarised(
            Code::OffloadUdpTimeout,
            CheckSeverity::Warning,
            Object::new(ObjectKind::Offload, "offload"),
            summary,
            detail,
        );
    }
    f
}

/// `offload_ipsec_unfollowed` for online `check-config` (night decision
/// 28), while offload could be active: `available` tells whether the
/// kernel has the IPsec netlink interface, `pfkey` whether PF_KEY is
/// present (asked only without the first).
pub fn offload_ipsec_unfollowed(
    cfg: &Resolved,
    release: Option<&crate::offload::kernel::Release>,
    available: impl FnOnce() -> bool,
    pfkey: impl FnOnce() -> bool,
) -> Findings {
    let mut f = Findings::default();
    if crate::offload::inactive(cfg, release).is_some() || available() || !pfkey() {
        return f;
    }
    let reconcile = crate::duration::format(cfg.routing.reconcile_interval);
    let (summary, detail) = crate::offload::status::ipsec_unfollowed_texts(&reconcile);
    f.summarised(
        Code::OffloadIpsecUnfollowed,
        CheckSeverity::Warning,
        Object::new(ObjectKind::Offload, "offload"),
        summary,
        detail,
    );
    f
}

/// The offload scanner's findings (FR-OFL-7, FR-OFL-8, FR-CT-4; texts
/// drafted in session 11b-7, awaiting the owner's approval):
/// `conntrack_zone_unsupported` always, the offload codes only while
/// offload could be active (`offload`).
pub fn offload_scan(found: &[crate::offload::scan::Found], mode: FlowOffload, offload: bool) -> Findings {
    use crate::offload::scan::Found;
    let mut f = Findings::default();
    let auto = mode == FlowOffload::Auto;
    let suspended = |confirmed: bool| auto || (confirmed && mode == FlowOffload::On);
    let rule_object = |x: &Found| {
        let r = if x.rule.is_empty() {
            x.place.clone()
        } else {
            format!("{}: {}", x.place, x.rule)
        };
        Object::new(ObjectKind::Rule, &r)
    };
    let rule_text = |x: &Found| {
        if x.rule.is_empty() {
            x.place.clone()
        } else {
            format!("rule \"{}\" of {}", x.rule, x.place)
        }
    };
    let on_note =
        " Set flow_offload = \"on\" to keep offload active anyway: accelerated connections then skip the rule.";
    for x in found {
        let r = rule_text(x);
        let what = &x.what;
        match x.code {
            Code::ConntrackZoneUnsupported => {
                let i = x.interface.as_deref().unwrap_or("?");
                f.summarised(
                    x.code,
                    CheckSeverity::Warning,
                    Object::new(ObjectKind::Interface, i),
                    format!("{i}'s traffic gets {what} ({r})"),
                    format!("Remove the rule that gives {i}'s traffic {what} (on Proxmox, the firewall setting that adds it), or run PolyWAN in a routed virtual machine. Why: PolyWAN keeps connections on their line only in the default conntrack zone."),
                );
            }
            _ if !offload => {}
            Code::OffloadConntrackZone => {
                let i = x.interface.as_deref().unwrap_or("?");
                f.summarised(
                    x.code,
                    CheckSeverity::Warning,
                    Object::new(ObjectKind::Interface, i),
                    format!("flow offload is suspended: {i}'s traffic gets {what} ({r})"),
                    format!("See conntrack_zone_unsupported for {i}. Why: the flowtable finds connections only in the default conntrack zone."),
                );
            }
            Code::OffloadBridgeFilter => {
                let b = x.interface.as_deref().unwrap_or("?");
                f.summarised(
                    x.code,
                    CheckSeverity::Warning,
                    Object::new(ObjectKind::Interface, b),
                    format!("flow offload is suspended for {b}: {r} {what} on the bridge"),
                    format!("Remove the bridge filtering for traffic that PolyWAN routes through {b}, or set offload = false on its downlink to make the choice explicit. Why: accelerated packets enter the flowtable at the bridge's ports and skip the bridge's own filtering."),
                );
            }
            Code::OffloadNfqueue => f.summarised(
                x.code,
                CheckSeverity::Warning,
                rule_object(x),
                format!("flow offload is suspended: {r} {what}"),
                "Limit the rule to new connections (ct state new) if the program needs only their first packets, or keep offload suspended. Why: accelerated packets never reach the queue, so the program would stop seeing the connections' traffic; this holds also with flow_offload = \"on\".".to_owned(),
            ),
            Code::OffloadEstablishedRule | Code::OffloadIptablesLegacy | Code::OffloadChainPriority => {
                let summary = if suspended(false) {
                    format!("flow offload is suspended: {r} {what}")
                } else {
                    format!("{r} {what}, which accelerated connections skip")
                };
                let remedy = if x.code == Code::OffloadChainPriority {
                    "Give the chain a priority below 2147483647. Why: chains of equal priority run in an order that depends on when they were registered, so PolyWAN cannot tell whether connections are accelerated before or after them.".to_owned()
                } else {
                    format!("Change the rule so that it acts on whole connections (for example only on new ones) or remove it. Why: after a connection's first packets, accelerated packets skip the firewall's rules, so a rule that acts on some packets of an established connection would stop applying to them.{}", if auto { on_note } else { "" })
                };
                f.summarised(x.code, CheckSeverity::Warning, rule_object(x), summary, remedy);
            }
            Code::OffloadMarkWrite => f.summarised(
                x.code,
                CheckSeverity::Warning,
                rule_object(x),
                format!("{r} {what} of established traffic, which accelerated connections skip"),
                "If the mark needs setting once per connection, limit the rule to new connections and restore it with meta mark set ct mark; otherwise set flow_offload = \"off\". Why: accelerated packets skip the rule, so what reads the mark later (routing, shaping, other rules) sees the connection's first value.".to_owned(),
            ),
            Code::OffloadInspectionIncomplete => f.summarised(
                x.code,
                CheckSeverity::Warning,
                rule_object(x),
                format!("PolyWAN cannot tell whether {r} suits flow offload: {what}"),
                "Check that the rule does not need to see every packet of established connections; if it does, set flow_offload = \"off\". Why: offload stays active, and accelerated packets skip the rule after a connection's first packets.".to_owned(),
            ),
            _ => {}
        }
    }
    f
}

/// The traffic-control reading's findings (FR-OFL-7, owner O7), one per
/// code and interface: its first classifier and how many others. `rule`
/// is the qdisc or filter (empty for a device that could not be read),
/// `what` what it does, or why the device could not be read.
pub fn offload_tc(found: &[crate::offload::scan::Found], mode: FlowOffload) -> Findings {
    let mut f = Findings::default();
    let auto = mode == FlowOffload::Auto;
    let mut groups: BTreeMap<(Code, &str), Vec<&crate::offload::scan::Found>> = BTreeMap::new();
    for x in found {
        groups
            .entry((x.code, x.interface.as_deref().unwrap_or("?")))
            .or_default()
            .push(x);
    }
    for ((code, i), xs) in groups {
        let x = xs[0];
        let more = match xs.len() - 1 {
            0 => String::new(),
            1 => " (and 1 more)".to_owned(),
            n => format!(" (and {n} more)"),
        };
        let object = Object::new(ObjectKind::Interface, i);
        let cake = x.rule.starts_with("qdisc cake");
        // Flower's conntrack keys (owner 2026-11-02).
        let ct = x.what.ends_with("conntrack fields");
        match code {
            Code::OffloadTcMarkFilter => {
                // CAKE's nat with a per-host isolation (owner 2026-11-02).
                let nat = cake && x.what == "nat";
                let core = if nat {
                    format!("traffic control on {i} isolates hosts through conntrack ({}, nat){more}", x.rule)
                } else if cake {
                    format!("traffic control on {i} classifies by the packet mark ({}, {}){more}", x.rule, x.what)
                } else {
                    format!("traffic control on {i} {} ({}){more}", x.what, x.rule)
                };
                let summary = match (auto, ct || nat) {
                    (true, _) => format!("flow offload is suspended: {core}"),
                    (false, false) => format!("{core}, which accelerated packets do not carry"),
                    (false, true) => format!("{core}, which accelerated packets leave without"),
                };
                let mut remedy = if nat {
                    format!("If per-host fairness is not needed, remove nat from {i}'s CAKE qdisc (tc qdisc change with nonat). Why: accelerated packets leave without their conntrack entry, so CAKE would see every host behind the NAT as one.")
                } else if cake {
                    format!("Delete {i}'s CAKE qdisc and add it again without fwmark (tc qdisc change keeps the option), or classify by DSCP (diffserv). Why: accelerated packets skip the firewall rules that set the mark, so CAKE would put them in the tin of unmarked packets.")
                } else if ct {
                    "Classify by DSCP or by addresses instead of conntrack fields, or remove the filter. Why: accelerated packets leave without their conntrack entry, so the filter would put them in another class.".to_owned()
                } else {
                    "Classify by DSCP or by addresses instead of the packet mark, or remove the filter. Why: accelerated packets skip the firewall rules that set the mark, so the filter would put them in the class of unmarked packets.".to_owned()
                };
                if auto {
                    remedy.push_str(if nat {
                        " Set flow_offload = \"on\" to keep offload active anyway: accelerated connections then lose per-host fairness."
                    } else if ct {
                        " Set flow_offload = \"on\" to keep offload active anyway: accelerated packets then go to another class."
                    } else {
                        " Set flow_offload = \"on\" to keep offload active anyway: accelerated packets then go to the class of unmarked packets."
                    });
                }
                f.summarised(code, CheckSeverity::Warning, object, summary, remedy);
            }
            Code::OffloadInspectionIncomplete if x.rule.is_empty() => f.summarised(
                code,
                CheckSeverity::Warning,
                object,
                format!("PolyWAN cannot read the traffic control of {i}: {}", x.what),
                format!("Check the system log for the cause; PolyWAN reads it again at the next change. Why: offload stays active without knowing whether traffic control on {i} classifies by the packet mark, which accelerated packets do not carry."),
            ),
            Code::OffloadInspectionIncomplete => f.summarised(
                code,
                CheckSeverity::Warning,
                object,
                format!("PolyWAN cannot tell whether traffic control on {i} classifies by the packet mark: {} {}{more}", x.rule, x.what),
                "Check that the filter does not classify by the packet mark; if it does, set flow_offload = \"off\". Why: offload stays active, and accelerated packets leave without the mark that firewall rules set.".to_owned(),
            ),
            _ => {}
        }
    }
    f
}

/// FR-OFL-7's routing causes, over the view: rules of other software
/// (another protocol than `protocol`, the kernel's VRF rules aside) that
/// route by protocol, ports, input or output interface (`lo` included) or
/// TOS, and routes with a TOS, which the flowtable's reverse lookup does
/// not reproduce (`offload_foreign_routing`); such rules that route by
/// `fwmark` without selecting a declared overlay's mark (`marks`: value and
/// mask) give `offload_fwmark_rule`, which never suspends. With `offload`
/// false, nothing.
pub fn offload_routing(
    system: &System,
    protocol: u8,
    marks: &[(u32, u32)],
    mode: FlowOffload,
    offload: bool,
) -> Findings {
    use netlink_packet_route::rule::RuleAttribute;
    let mut f = Findings::default();
    if !offload {
        return f;
    }
    let auto = mode == FlowOffload::Auto;
    let why = "Why: the flowtable chooses an accelerated connection's return route once, with a lookup that does not reproduce this selector, so its packets can take another route than the rule gives them.";
    let on_note = " Set flow_offload = \"on\" to keep offload active anyway: accelerated connections then may not follow the rule.";
    for r in system.rules.iter().filter(|r| r.protocol != protocol && !r.l3mdev) {
        let m = &r.message;
        let mut by = Vec::new();
        let (mut mark, mut mask) = (None, None);
        for a in &m.attributes {
            match a {
                RuleAttribute::IpProtocol(p) => by.push(format!("protocol {}", u8::from(*p))),
                RuleAttribute::SourcePortRange(_) | RuleAttribute::DestinationPortRange(_) => {
                    by.push("ports".to_owned())
                }
                RuleAttribute::Iifname(n) => by.push(format!("input interface {n}")),
                RuleAttribute::Oifname(n) => by.push(format!("output interface {n}")),
                RuleAttribute::FwMark(v) => mark = Some(*v),
                RuleAttribute::FwMask(v) => mask = Some(*v),
                // FRA_DSCP and FRA_DSCP_MASK, which the crate keeps raw:
                // the kernel dumps a DSCP rule with a TOS of 0 (Codex
                // PK11B-T65).
                RuleAttribute::Other(nla)
                    if matches!(netlink_packet_core::Nla::kind(nla), 25 | 30) && !by.iter().any(|b| b == "DSCP") =>
                {
                    by.push("DSCP".to_owned());
                }
                _ => {}
            }
        }
        if m.header.tos != 0 {
            by.push(format!("TOS {:#04x}", m.header.tos));
        }
        by.dedup();
        let object = Object::rule(r.family, r.priority);
        if !by.is_empty() {
            let core = format!(
                "the {} rule at priority {} routes by {}",
                r.family.title(),
                r.priority,
                by.join(", ")
            );
            let summary = if auto {
                format!("flow offload is suspended: {core}")
            } else {
                format!("{core}, which accelerated connections may not follow")
            };
            f.summarised(
                Code::OffloadForeignRouting,
                CheckSeverity::Warning,
                object.clone(),
                summary,
                format!(
                    "Route by source or destination address instead, or remove the rule. {why}{}",
                    if auto { on_note } else { "" }
                ),
            );
        }
        // The kernel's defaults: a mark without a mask matches it whole, a
        // mask without a mark (`fwmark 0/MASK`) selects a zero value (Codex
        // PK11B-T64); a mask of 0 selects nothing.
        let k = mask.unwrap_or(if mark.unwrap_or(0) != 0 { u32::MAX } else { 0 });
        if let Some(v) = (k != 0).then(|| mark.unwrap_or(0)) {
            let overlay = marks.iter().any(|&(value, m)| k & m == m && v & m == value);
            if !overlay {
                f.summarised(
                    Code::OffloadFwmarkRule,
                    CheckSeverity::Warning,
                    object,
                    format!("the {} rule at priority {} routes by fwmark {v:#x}/{k:#x}, which accelerated packets may not carry", r.family.title(), r.priority),
                    "If the mark is set once per connection and restored from the connection mark, nothing needs changing; otherwise route by address, or set flow_offload = \"off\". Why: accelerated packets skip the firewall rules that set the mark, and the flowtable keeps the routes it chose when it admitted the connection.".to_owned(),
                );
            }
        }
    }
    for route in system
        .tos_routes
        .iter()
        .filter_map(|k| system.routes.get(k))
        .filter(|r| r.tos != 0 && r.protocol != protocol)
    {
        let to = route
            .destination
            .map_or_else(|| "default".to_owned(), |(a, l)| format!("{a}/{l}"));
        let core = format!(
            "the {} route to {to} in table {} has TOS {:#04x}",
            route.family.title(),
            route.table,
            route.tos
        );
        let summary = if auto {
            format!("flow offload is suspended: {core}")
        } else {
            format!("{core}, which accelerated connections may not follow")
        };
        f.summarised(
            Code::OffloadForeignRouting,
            CheckSeverity::Warning,
            Object::new(ObjectKind::Route, &format!("{} table {} {to} tos {:#04x}", route.family, route.table, route.tos)),
            summary,
            format!(
                "Remove the TOS from the route, or the route. Why: the flowtable chooses an accelerated connection's routes once, with a lookup that does not reproduce the TOS, so its packets can take another route.{}",
                if auto { on_note } else { "" }
            ),
        );
    }
    f
}

/// PLAT-2: nftables 1.0.6 or later (`nft --version` output).
pub fn nftables(version_output: &str) -> Findings {
    let mut f = Findings::default();
    let v = version_output
        .split_whitespace()
        .find(|w| w.starts_with('v'))
        .and_then(|w| version(&w[1..]));
    match v {
        Some(v) if v >= (1, 0, 6) => {}
        _ => f.error(
            Code::PlatformUnsupported,
            Object::daemon(),
            format!(
                "nftables {:?} is not supported: PolyWAN needs nftables 1.0.6 or later",
                version_output.trim()
            ),
            "Install nftables 1.0.6 or later (Debian 12 and Ubuntu 24.04 have it), or point firewall.nft_path at such a build. Why: in the managed firewall mode PolyWAN loads its table through nft, and earlier releases refuse what that table uses.".to_owned(),
        ),
    }
    f
}

/// What must hold before PolyWAN runs configured programs, each stage only
/// once the previous one passed: the trust of the configuration and of its
/// executables (FR-CFG-5), the accounts, and no descriptor that hooks and
/// sendmail would inherit (FR-HOOK-3; `inherited` comes from
/// [`crate::subprocess::inherited_descriptors`]).
pub fn runnable(config_path: &Path, config: &Config, inherited: &[i32]) -> Runnable {
    let mut r = Runnable {
        refused: trusted(config_path, config),
        failed: Vec::new(),
    };
    if !r.refused.has_errors() {
        (r.refused, r.failed) = accounts(config);
    }
    if !r.refused.has_errors() && r.failed.is_empty() {
        r.failed = crate::subprocess::descriptor_errors(config, inherited);
    }
    r
}

/// The errors of [`runnable`] by what resolves them (§9): `refused` only a
/// change of the configuration or of what it names (FR-CFG-5, an absent or
/// prohibited account), `failed` anything else (a failed account lookup,
/// inherited descriptors).
#[derive(Debug, Default)]
pub struct Runnable {
    pub refused: Findings,
    pub failed: Vec<String>,
}

impl Runnable {
    pub fn errors(self) -> Vec<String> {
        let mut v = self.refused.errors();
        v.extend(self.failed);
        v
    }
}

/// FR-CFG-5 for the configuration file, the state directory and the
/// binaries PolyWAN runs as root, `firewall.nft_path` and, with email,
/// `notify.email.sendmail`: checked before anything configured runs.
pub fn trusted(config_path: &Path, config: &Config) -> Findings {
    let mut f = ownership(config_path, "configuration");
    f.extend(state_directory(&config.state_dir));
    f.extend(executable(&config.firewall.nft_path, "firewall.nft_path"));
    if let Some(e) = &config.notify.email {
        f.extend(executable(&e.sendmail, "notify.email.sendmail"));
    }
    f
}

/// FR-CFG-5 for `state_dir`: its manifest drives what cleanup removes and
/// restores as root, so it is trusted like the configuration. A directory
/// not created yet is checked through the existing directory that will
/// hold it.
fn state_directory(path: &Path) -> Findings {
    let mut existing = path;
    while fs::symlink_metadata(existing).is_err()
        && let Some(parent) = existing.parent()
    {
        existing = parent;
    }
    let mut f = ownership(existing, "state_dir");
    if !f.has_errors() && existing == path && !fs::metadata(path).is_ok_and(|m| m.is_dir()) {
        f.error(
            Code::UntrustedPath,
            Object::setting("state_dir"),
            format!("state_dir: {} is not a directory", path.display()),
            format!(
                "Point state_dir at a directory owned by root (by default /var/lib/polywan), or remove what is at {} so that PolyWAN creates the directory. Why: PolyWAN keeps its manifest there, which tells cleanup what to remove and restore as root.",
                path.display()
            ),
        );
    }
    f
}

/// FR-CFG-5 for a binary PolyWAN runs: trusted like the configuration, and
/// resolving to an executable regular file. Checked again right before
/// every execution.
pub fn executable(path: &Path, what: &str) -> Findings {
    let mut f = ownership(path, what);
    if !f.has_errors() {
        let p = path.display();
        let problem = match fs::metadata(path) {
            Ok(m) if !m.is_file() => Some((
                format!("{what}: {p} is not a regular file"),
                format!(
                    "Point {what} at the program's executable file itself. Why: PolyWAN runs it as root, and runs only a regular executable file whose owner and permissions it has checked."
                ),
            )),
            Ok(m) if m.mode() & 0o111 == 0 => Some((
                format!("{what}: {p} is not executable"),
                format!(
                    "Make it executable (chmod 755 {p}), or point {what} at the right program. Why: PolyWAN runs it as root, and a file without execute permission cannot run."
                ),
            )),
            Ok(_) => None,
            Err(e) => Some(unchecked(what, &p.to_string(), &e)),
        };
        if let Some((summary, detail)) = problem {
            f.error(Code::UntrustedPath, Object::setting(what), summary, detail);
        }
    }
    f
}

/// §11.2: the groups of the API sockets and, with hooks, the hook user
/// exist in the account databases; the users that local policies name by
/// name exist (FR-CFG-15).
pub fn identities(config: &Config) -> Findings {
    let (mut f, failed) = accounts(config);
    for message in failed {
        let detail = format!(
            "Check the system's account databases (/etc/passwd and /etc/group, or the directory service they use), then try again. Why: {message}; PolyWAN refuses a configuration whose accounts it cannot check."
        );
        f.error(Code::AccountInvalid, Object::daemon(), message, detail);
    }
    f
}

/// `untrusted_path`'s texts for a path that could not be checked.
fn unchecked(what: &str, path: &str, e: &std::io::Error) -> (String, String) {
    let other = if what == "configuration" {
        "or give another file with --config".to_owned()
    } else {
        format!("or correct {what}")
    };
    (
        format!("{what}: {path} cannot be checked: {e}"),
        format!(
            "Check that {path} exists and that root can read every directory on its way, {other}. Why: PolyWAN trusts it only after checking who owns and who can write it and every directory and link on its path, and the check failed: {e}."
        ),
    )
}

/// [`identities`], absent or prohibited accounts apart from failed lookups.
fn accounts(config: &Config) -> (Findings, Vec<String>) {
    let (mut refused, mut failed) = (Findings::default(), Vec::new());
    // The account if it exists; a refusal if it does not, a failure if the
    // lookup failed.
    // `missing`: what does not exist and what to do (summary and detail).
    fn found<T>(
        r: std::io::Result<Option<T>>,
        key: &str,
        missing: (String, String),
        refused: &mut Findings,
        failed: &mut Vec<String>,
    ) -> Option<T> {
        match r {
            Ok(Some(a)) => Some(a),
            Ok(None) => {
                refused.error(
                    Code::AccountInvalid,
                    Object::setting(key),
                    format!("{key}: {}", missing.0),
                    missing.1,
                );
                None
            }
            Err(e) => {
                failed.push(format!("{key}: cannot look up the account: {e}"));
                None
            }
        }
    }
    let mut groups = vec![("api.group", &config.api.group)];
    if config.api.status_socket.is_some()
        && let Some(g) = &config.api.status_group
    {
        groups.push(("api.status_group", g));
    }
    for (key, name) in groups {
        let r = crate::identity::group(name);
        let missing = (
            format!("group {name:?} does not exist"),
            format!(
                "Create the group (groupadd --system {name}; PolyWAN's packages create the group polywan) or name an existing group in {key}. Why: PolyWAN gives this group access to its API socket, so the group must exist."
            ),
        );
        found(r, key, missing, &mut refused, &mut failed);
    }
    if !config.notify.hooks.is_empty() {
        let (key, user) = ("notify.hook_user", &config.notify.hook_user);
        let missing = (
            format!("user {user:?} does not exist"),
            format!(
                "Create the user (useradd --system --no-create-home {user}) or name an existing unprivileged user in {key}. Why: PolyWAN runs the hooks as this user, so the user must exist."
            ),
        );
        if let Some(u) = found(crate::identity::user(user), key, missing, &mut refused, &mut failed) {
            let prohibited = if u.uid == 0 {
                Some(crate::hooks::uid_zero(user))
            } else if u.gid == 0 {
                Some(crate::hooks::gid_zero(user))
            } else {
                None
            };
            if let Some(why) = prohibited {
                refused.error(
                    Code::AccountInvalid,
                    Object::setting(key),
                    format!("{key}: {why}"),
                    format!(
                        "Name an unprivileged user in {key}, one whose UID and primary group are not 0 (for example a system user created with useradd --system). Why: hooks run without root's capabilities and group, which a user of UID 0 or primary group 0 would give back."
                    ),
                );
            }
        }
    }
    // FR-CFG-15: a user name is resolved at startup, each reload and online
    // `check-config`; a numeric uid is accepted as it is.
    for (i, p) in config.policies.iter().enumerate() {
        if let Some(crate::config::Who::User(crate::config::User::Name(name))) = &p.who {
            let key = format!("policy[{i}].user");
            let missing = (
                format!("user {name:?} does not exist"),
                format!(
                    "Write an existing user's name in {key}, or its numeric uid as an integer. Why: PolyWAN resolves user names when it starts, reloads and checks the configuration, and this one does not exist, so the policy could select nobody."
                ),
            );
            found(crate::identity::user(name), &key, missing, &mut refused, &mut failed);
        }
    }
    (refused, failed)
}

/// FR-CFG-5 and `firewall.nft_path`: owned by root, not writable by group or
/// others, for the file and every directory its resolution traverses,
/// through symbolic links too.
pub fn ownership(path: &Path, what: &str) -> Findings {
    let mut f = Findings::default();
    // A relative path is the working directory's, as the configuration
    // loader reads it.
    let traversed = match traversed_directories(path) {
        Ok(t) => t,
        Err(e) => {
            let (summary, detail) = unchecked(what, &path.display().to_string(), &e);
            f.error(Code::UntrustedPath, Object::setting(what), summary, detail);
            return f;
        }
    };
    const WHY: &str = "Why: PolyWAN acts as root on what this path holds, so whoever can change it, or a directory or link on its way, could make PolyWAN run or remove what they want.";
    for cur in traversed {
        match fs::metadata(&cur) {
            Ok(m) if m.uid() != 0 => f.error(
                Code::UntrustedPath,
                Object::setting(what),
                format!("{what}: {} is not owned by root", cur.display()),
                format!("Give it to root (chown root {}). {WHY}", cur.display()),
            ),
            Ok(m) if m.mode() & 0o022 != 0 => f.error(
                Code::UntrustedPath,
                Object::setting(what),
                format!(
                    "{what}: {} is writable by group or others (mode {:o})",
                    cur.display(),
                    m.mode() & 0o7777
                ),
                format!(
                    "Remove the write permission of group and others (chmod go-w {}). {WHY}",
                    cur.display()
                ),
            ),
            Ok(_) => {}
            Err(e) => {
                let (summary, detail) = unchecked(what, &cur.display().to_string(), &e);
                f.error(Code::UntrustedPath, Object::setting(what), summary, detail);
            }
        }
    }
    f
}

/// The directories and the file that resolving `path` goes through, root
/// first, `path`'s own last (FR-API-1's traversal by the clients,
/// [`ownership`]); a relative `path` is the working directory's.
pub fn traversed_directories(path: &Path) -> std::io::Result<Vec<PathBuf>> {
    traversed(&std::path::absolute(path)?, |p| {
        fs::symlink_metadata(p)?
            .file_type()
            .is_symlink()
            .then(|| fs::read_link(p))
            .transpose()
    })
}

/// The directories and the file that resolving the absolute `path` goes
/// through, root first: each one's owner can replace what follows. `link` returns the
/// target of a symbolic link, `None` for anything else. Symbolic links
/// themselves are left out: their directory decides who can replace them.
fn traversed(path: &Path, link: impl Fn(&Path) -> std::io::Result<Option<PathBuf>>) -> std::io::Result<Vec<PathBuf>> {
    use std::path::Component;

    // The components still to resolve, next last; `/` restarts from the
    // root.
    fn push(rest: &mut Vec<PathBuf>, p: &Path) {
        rest.extend(p.components().rev().filter_map(|c| match c {
            Component::RootDir => Some(PathBuf::from("/")),
            Component::ParentDir => Some(PathBuf::from("..")),
            Component::Normal(n) => Some(PathBuf::from(n)),
            Component::CurDir | Component::Prefix(_) => None,
        }));
    }
    let root = PathBuf::from("/");
    let mut out = vec![root.clone()];
    let mut cur = root.clone();
    let mut rest = Vec::new();
    push(&mut rest, path);
    let mut links = 0;
    while let Some(c) = rest.pop() {
        if c == root {
            cur = root.clone();
        } else if c.as_os_str() == ".." {
            cur.pop();
        } else {
            let next = cur.join(&c);
            if let Some(target) = link(&next)? {
                links += 1;
                if links > 40 {
                    return Err(std::io::Error::other("too many levels of symbolic links"));
                }
                // A relative target resolves from the link's directory.
                push(&mut rest, &target);
                continue;
            }
            cur = next;
            if !out.contains(&cur) {
                out.push(cur.clone());
            }
        }
    }
    Ok(out)
}

/// IMPL-6 without a manifest: rules and routes tagged with the route
/// protocol in the configured ranges, of either family whatever the
/// configuration manages, are never adopted (the numbers they encode
/// cannot be bound to keys without the manifest); what exists, if any.
pub fn orphans(system: &System, layout: Layout, protocol: u8) -> Option<String> {
    let rules = crate::reconcile::observed_rules(system, layout, protocol).len();
    let routes = system
        .routes
        .values()
        .filter(|r| crate::reconcile::is_own_route(r, layout, protocol))
        .count();
    (rules + routes > 0).then(|| {
        format!("{rules} rules and {routes} routes tagged with route_protocol {protocol} exist in PolyWAN's ranges")
    })
}

/// [`routing`] for a configuration: each managed family with the lowest
/// priority at which it requires a rule.
pub fn routing_of(system: &System, cfg: &Resolved, runtime: bool) -> Findings {
    let layout = Layout::of(cfg);
    let families: Vec<(crate::model::Family, u32)> = crate::model::Family::ALL
        .into_iter()
        .filter_map(|f| {
            let ids = cfg.uplinks.iter().filter(|u| u.path(f).is_some()).map(|u| u.id);
            Some((f, layout.lowest_required(ids)?))
        })
        .collect();
    routing(system, layout, cfg.routing.route_protocol, &families, runtime)
}

/// FR-ROUTE-6: collisions in PolyWAN's ranges (the unmanaged-family tail's
/// priorities in both families, whether managed or not), the local rule, and foreign rules
/// that precede PolyWAN. `families` gives, for each managed family, the
/// lowest priority at which the configuration requires a rule there
/// ([`Layout::lowest_required`]): a foreign rule below it, inside the range,
/// is one that precedes PolyWAN (a rule given no priority takes the one
/// below PolyWAN's first rule), not a collision. `runtime`: the texts of
/// the status, where PolyWAN leaves a collision in place, rather than of
/// startup and `check-config`, where it refuses to start.
pub fn routing(
    system: &System,
    layout: Layout,
    protocol: u8,
    families: &[(crate::model::Family, u32)],
    runtime: bool,
) -> Findings {
    let mut f = Findings::default();
    let outcome = if runtime {
        "PolyWAN leaves it in place"
    } else {
        "PolyWAN refuses to start while it is there"
    };
    let (priorities, tables) = (layout.priorities(), layout.tables());
    for &(family, lowest) in families {
        let fam = family.title();
        let ip = if family == Family::V6 { "ip -6" } else { "ip" };
        let rules: Vec<_> = system.rules.iter().filter(|r| r.family == family).collect();
        if !rules.iter().any(|r| r.priority == 0 && r.looks_up(TABLE_LOCAL)) {
            f.error(
                Code::LocalRuleMissing,
                Object::rule(family, 0),
                format!("{fam}: the local-table rule at priority 0 is missing"),
                format!(
                    "Restore it ({ip} rule add priority 0 lookup local), then start PolyWAN again. Why: PolyWAN's rules follow it, and without it traffic to the router's own addresses would be looked up in PolyWAN's tables and could be sent out through a line."
                ),
            );
        }
        for r in &rules {
            let before = r.priority > 0 && r.priority < lowest.max(layout.priority_base);
            // Built only for a finding: this runs at every pass, over every rule.
            let object = || Object::rule(family, r.priority);
            if priorities.contains(&r.priority) && !before && r.protocol != protocol && !r.l3mdev {
                f.error(
                    Code::ForeignRuleInRange,
                    object(),
                    format!(
                        "{fam}: another program's rule at priority {} (protocol {}) is inside PolyWAN's range {}–{}",
                        r.priority,
                        r.protocol,
                        priorities.start(),
                        priorities.end()
                    ),
                    format!(
                        "Remove the rule, or have the program that installs it use a priority outside {}–{}; {outcome}. Why: PolyWAN's own rules in that range decide which line each connection takes, and another rule among them changes where connections go.",
                        priorities.start(),
                        priorities.end()
                    ),
                );
            } else if r.l3mdev || (before && r.protocol != protocol) {
                let what = if r.l3mdev {
                    " (a VRF l3mdev rule, which matches only traffic of VRF devices)"
                } else {
                    ""
                };
                f.warning(
                    Code::ForeignRuleBeforeRange,
                    object(),
                    format!("{fam}: the rule at priority {} precedes PolyWAN's rules{what}", r.priority),
                    "Nothing to do if the traffic it matches may bypass PolyWAN (a VPN's or a VRF's own rule); otherwise remove the rule, or have the program that installs it use a priority after PolyWAN's rules; PolyWAN leaves it in place. Why: the traffic it matches is routed before PolyWAN's rules see it, so PolyWAN's line choice and failover do not cover it.".to_owned(),
                );
            }
        }
        // One finding per table: its object is the table, and a table can
        // hold very many routes of another program.
        let mut reported = std::collections::BTreeSet::new();
        for r in system.routes_in_tables(family, tables.clone()) {
            if r.protocol != protocol && reported.insert(r.table) {
                f.error(
                    Code::ForeignRouteInRange,
                    Object::new(ObjectKind::Route, &format!("{family} table {}", r.table)),
                    format!(
                        "{fam}: PolyWAN's table {} holds another program's route (protocol {})",
                        r.table, r.protocol
                    ),
                    format!(
                        "Remove the route, or have the program that installs it use a table outside PolyWAN's range {}–{}; {outcome}. Why: PolyWAN routes connections through its own tables in that range, and another route in one of them changes where they go.",
                        tables.start(),
                        tables.end()
                    ),
                );
            }
        }
    }
    // The unmanaged-family tail's priorities, in both families: a rule
    // there would sit inside the tail (FR-ROUTE-3).
    for r in system
        .rules
        .iter()
        .filter(|r| Layout::TAIL.contains(&r.priority) && r.protocol != protocol && !r.l3mdev)
    {
        f.error(
            Code::ForeignRuleInRange,
            Object::rule(r.family, r.priority),
            format!(
                "{}: another program's rule at priority {} (protocol {}) is inside the priorities {}–{} PolyWAN keeps for the kill switch",
                r.family.title(),
                r.priority,
                r.protocol,
                Layout::TAIL.start(),
                Layout::TAIL.end(),
            ),
            format!(
                "Give the rule a priority below {}, or remove it; {outcome}. Why: PolyWAN's kill-switch rules use those priorities, and another rule among them can let traffic get around them.",
                Layout::TAIL.start()
            ),
        );
    }
    f
}

/// FR-SYS-3: the diagnosis of `accept_ra = 1` on an interface, shared by
/// the startup check and the warning about a missing gateway.
fn accept_ra_one(interface: &str, polywan_enables_forwarding: bool) -> String {
    format!(
        "{interface} has accept_ra = 1, and the kernel ignores Router Advertisements there while IPv6 forwarding is enabled{}; set accept_ra = 2, or let a user-space client (systemd-networkd, NetworkManager) handle Router Advertisements with accept_ra = 0",
        if polywan_enables_forwarding {
            ", which PolyWAN enables"
        } else {
            ""
        }
    )
}

/// FR-SYS-3: with IPv6 forwarding, the kernel ignores Router Advertisements
/// on interfaces with `accept_ra = 1`, so an IPv6 path with `gateway =
/// "auto"` there would never get its default route. `read` reads a key
/// below `/proc/sys`; absent interfaces are skipped.
pub fn accept_ra(
    config: &Resolved,
    identification: &Identification,
    read: impl Fn(&str) -> std::io::Result<String>,
) -> Findings {
    let mut f = Findings::default();
    for u in &config.uplinks {
        if !u.path(Family::V6).is_some_and(|p| p.gateway == AutoOr::Auto) {
            continue;
        }
        let Some(interface) = identification.uplink(u.id) else {
            continue;
        };
        if read(&format!("net/ipv6/conf/{interface}/accept_ra")).ok().as_deref() != Some("1") {
            continue;
        }
        let enabled = read(&format!("net/ipv6/conf/{interface}/forwarding")).is_ok_and(|v| v == "1");
        // PolyWAN enables forwarding only with downlinks (FR-SYS-1).
        let polywan_enables = config.routing.manage_sysctls && !config.downlinks.is_empty();
        if polywan_enables || enabled {
            f.warning(
                Code::AcceptRaDisabled,
                Object::path(&u.name, Family::V6),
                format!(
                    "{}: the IPv6 path with gateway = \"auto\" would get no default route: {interface} has accept_ra = 1",
                    u.name
                ),
                format!(
                    "Set accept_ra = 2 on {interface} (net.ipv6.conf.{interface}.accept_ra = 2, for example in a file of /etc/sysctl.d), or let a user-space client (systemd-networkd, NetworkManager) handle Router Advertisements with accept_ra = 0. Why: the kernel ignores Router Advertisements where accept_ra is 1 while IPv6 forwarding is enabled{}, so the IPv6 gateway would never be learnt.",
                    if enabled { "" } else { ", which PolyWAN enables" }
                ),
            );
        }
    }
    f
}

/// FR-SYS-3: the likely causes of a missing IPv6 gateway on an interface,
/// from its Router Advertisement settings. `read` reads a key below
/// `/proc/sys`.
pub fn gateway_causes(interface: &str, read: impl Fn(&str) -> std::io::Result<String>) -> String {
    let setting = |name: &str| read(&format!("net/ipv6/conf/{interface}/{name}")).unwrap_or_default();
    match (setting("accept_ra").as_str(), setting("forwarding").as_str()) {
        ("1", "1") => accept_ra_one(interface, false),
        ("0", _) => "accept_ra = 0: the kernel does not process Router Advertisements, so a user-space client (systemd-networkd, NetworkManager) must install the default route; check that it runs and accepts them".into(),
        _ => "no Router Advertisement with a non-zero router lifetime arrived: the provider may send none, or they are filtered on the link".into(),
    }
}

/// An address of the router, with its prefix length and interface: what
/// the probe-target check (FR-PROBE-2) compares against, also for a reload
/// validated away from the observed system.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalAddress {
    pub address: IpAddr,
    pub prefix_len: u8,
    pub interface: String,
}

/// Every address of the router in `system`.
pub fn local_addresses(system: &System) -> Vec<LocalAddress> {
    system
        .addresses
        .values()
        .filter_map(|a| {
            Some(LocalAddress {
                address: a.address,
                prefix_len: a.prefix_len,
                interface: system.links.get(&a.index)?.name.clone(),
            })
        })
        .collect()
}

/// FR-PROBE-2: a probe target that is an address of the router would be
/// answered by the router itself, and one inside a downlink's network
/// would test the LAN rather than the internet. Checked against the
/// addresses present when the configuration is validated.
pub fn targets(locals: &[LocalAddress], config: &Resolved, identification: &Identification) -> Findings {
    use crate::detect::discovery::Locality;
    let mut errors = Findings::default();
    for t in crate::detect::discovery::local_targets(locals, config, identification) {
        let (u, family, target) = (&t.uplink, t.family, t.target);
        let why = match &t.locality {
            Locality::Router { interface } => {
                format!("{target} is an address of this router (on {interface}), which would answer its probes itself")
            }
            Locality::Downlink { downlink, network } => format!(
                "{target} is inside {network}, the network of {downlink}, so its probes would test your local network rather than {u}"
            ),
        };
        errors.error(
            Code::ProbeTargetLocal,
            Object::path(u, family),
            format!(
                "{u}: the {} probe target {target} is local, so its probes would not test the line",
                family.title()
            ),
            format!(
                "Replace it in {u}'s [uplink.health.{}] targets with an address on the internet. Why: {why}.",
                family.key()
            ),
        );
    }
    errors
}

/// A device as a finding's object: its name and permanent address (§10).
fn device_object(d: &crate::identify::Device) -> Object {
    match d.permanent_text() {
        Some(p) => Object::new(ObjectKind::Device, &format!("{} {p}", d.name)),
        None => Object::new(ObjectKind::Device, &d.name),
    }
}

/// FR-DISC-3's cold-start diagnostic (`gateway_hidden_by_vpn`): a path with
/// `gateway = "auto"` has no gateway because no default route through its
/// interface exists while the main table holds a VPN-default candidate of
/// its family, and none is retained (the VPN started before PolyWAN first
/// saw the line, or before the line's current incarnation). The remedy is
/// a static `gateway`; the single distinct gateway of the main table's host
/// routes through the interface, typically the VPN client's route to its
/// server, is offered as a value to check, never used.
pub fn gateway_hidden(
    config: &Resolved,
    identification: &Identification,
    system: &System,
    discovered: &BTreeMap<crate::model::PathKey, discover::Discovered>,
) -> Findings {
    let mut f = Findings::default();
    let now = std::time::Instant::now();
    for (key, d) in discovered {
        let (Some(u), Some(ifindex)) = (config.uplink(key.uplink), d.ifindex) else {
            continue;
        };
        if !d.automatic || d.ready != Err(crate::health::Reason::GatewayLost) || d.retained.is_some() || d.group_only {
            continue;
        }
        let Some(vpn) = crate::vpn::candidate(config, identification, system, key.family, now) else {
            continue;
        };
        let interface = crate::vpn::link_name(system, ifindex);
        let mut gateways: Vec<IpAddr> = system
            .routes_in(key.family, TABLE_MAIN)
            .filter(|r| {
                r.destination
                    .is_some_and(|(a, len)| len == crate::netlink::msg::host_len(a))
            })
            .flat_map(|r| r.nexthops.iter())
            .filter(|h| h.ifindex == ifindex)
            .filter_map(|h| h.gateway)
            .filter(|g| Family::of(*g) == key.family)
            .collect();
        gateways.sort();
        gateways.dedup();
        let (name, family) = (&u.name, key.family);
        let section = format!("[uplink.{}]", family.key());
        let why = format!(
            "Why: there is no default route through {interface} while the VPN {vpn} provides one, so PolyWAN cannot learn the line's gateway"
        );
        let detail = match gateways.as_slice() {
            [g] => format!(
                "Add gateway = \"{g}\" under {section} of {name} in the PolyWAN configuration, after checking that {g} is this line's gateway. {why}; a route through {interface} uses {g}."
            ),
            _ => format!(
                "Add gateway = \"ADDRESS\" under {section} of {name} in the PolyWAN configuration, with this line's gateway. {why}."
            ),
        };
        f.summarised(
            Code::GatewayHiddenByVpn,
            CheckSeverity::Warning,
            Object::path(name, family),
            format!("{name} has no {} gateway", family.title()),
            detail,
        );
    }
    f
}

/// FR-POL-4: a `user` policy for uid 0 also classifies the kernel's own
/// sockets (`uid0_policy`, in `check-config`).
pub fn uid0_policies(config: &Resolved) -> Findings {
    let mut f = Findings::default();
    let mut seen = std::collections::BTreeSet::new();
    for p in config
        .local_policies
        .iter()
        .filter(|p| p.who == crate::config::LocalWho::Uid(0))
    {
        if !seen.insert(p.name.as_str()) {
            continue;
        }
        f.summarised(
            Code::Uid0Policy,
            CheckSeverity::Warning,
            Object::new(ObjectKind::Policy, &p.name),
            format!("local policy {:?} for uid 0 also classifies traffic the kernel originates", p.name),
            format!(
                "Keep the policy only if the kernel's own traffic may follow it too, or select root's programs by group instead (a unit, slice or application). Why: the kernel's own sockets also carry uid 0, so the lookups of kernel-originated traffic (ICMP errors, TCP resets, tunnels the kernel creates) follow local policy {:?}; declared overlays' transports skip it.",
                p.name
            ),
        );
    }
    f
}

/// The gateways' findings of the discovered paths: hidden by a VPN
/// ([`gateway_hidden`]) and nexthop groups only ([`gateway_nexthop_groups`]).
pub fn gateway_findings(
    config: &Resolved,
    identification: &Identification,
    system: &System,
    discovered: &BTreeMap<crate::model::PathKey, discover::Discovered>,
) -> Findings {
    let mut f = gateway_hidden(config, identification, system, discovered);
    f.extend(gateway_nexthop_groups(config, discovered));
    f
}

/// FR-DISC-3: paths whose only default routes use a nexthop group, which
/// PolyWAN does not use (`gateway_nexthop_group`).
pub fn gateway_nexthop_groups(
    config: &Resolved,
    discovered: &BTreeMap<crate::model::PathKey, discover::Discovered>,
) -> Findings {
    let mut f = Findings::default();
    for key in discovered.iter().filter(|(_, d)| d.group_only).map(|(k, _)| k) {
        let Some(u) = config.uplink(key.uplink) else {
            continue;
        };
        let (name, family) = (&u.name, key.family);
        f.summarised(
            Code::GatewayNexthopGroup,
            CheckSeverity::Warning,
            Object::path(name, family),
            format!("{name}'s only {} default routes use a nexthop group: the path is not ready", family.title()),
            format!(
                "Add gateway = \"ADDRESS\" under [uplink.{}] of {name} in the PolyWAN configuration, with this line's gateway. Why: the default routes through the line's interface use a nexthop group (ip nexthop), which PolyWAN does not use; it resolves only single nexthop objects.",
                family.key()
            ),
        );
    }
    f
}

/// The identification's conflicts and hints (FR-DISC-1), for the status,
/// its `detection_changed` events and online `check-config`, which
/// reports them without refusing the configuration.
pub fn identification(config: &Resolved, identification: &Identification) -> Findings {
    use crate::identify::{Block, Conflict, Hint};
    let block = |b: &Block| -> (Object, String) {
        match b {
            Block::Uplink(id) => {
                let name = config.uplink(*id).map_or_else(|| id.to_string(), |u| u.name.clone());
                (Object::new(ObjectKind::Uplink, &name), format!("uplink {name}"))
            }
            Block::Downlink(k) => {
                let identity = config
                    .downlinks
                    .get(*k)
                    .map_or_else(String::new, |d| d.identity.to_string());
                (
                    Object::new(ObjectKind::Downlink, &identity),
                    format!("downlink {identity}"),
                )
            }
        }
    };
    let devices = |ds: &[crate::identify::Device]| -> String {
        ds.iter().map(|d| d.name.as_str()).collect::<Vec<_>>().join(" and ")
    };
    // FR-KS-1: what the kill switch does with each device in a conflict,
    // as the ruleset does it; a device left unguarded makes the finding
    // degraded (the owner's choice of 2026-11-26).
    let (guarded, unguarded) = identification.conflicted(config);
    let ks = config.routing.overlay_kill_switch;
    let guard = |names: &mut dyn Iterator<Item = &str>| -> (String, bool) {
        if !ks {
            return (String::new(), false);
        }
        let names: Vec<&str> = names.collect();
        let mut out = String::new();
        let blocked: Vec<&str> = names.iter().copied().filter(|n| guarded.contains_key(*n)).collect();
        if !blocked.is_empty() {
            out.push_str(&format!(
                " The kill switch blocks all traffic through {} until the conflict ends.",
                blocked.join(" and ")
            ));
        }
        let left = |why: crate::identify::Unguarded| -> Vec<&str> {
            names
                .iter()
                .copied()
                .filter(|n| unguarded.get(*n) == Some(&why))
                .collect()
        };
        let (downlink, refused) = (
            left(crate::identify::Unguarded::Downlink),
            left(crate::identify::Unguarded::Name),
        );
        if !downlink.is_empty() {
            out.push_str(&format!(
                " The kill switch does not guard {}, which a downlink also names: traffic that a route sends through it leaves outside the VPN.",
                downlink.join(" and ")
            ));
        }
        if !refused.is_empty() {
            out.push_str(&format!(
                " The kill switch does not guard {}: PolyWAN does not accept that name, so it never writes it into the firewall; rename the device.",
                refused.join(" and ")
            ));
        }
        (out, !downlink.is_empty() || !refused.is_empty())
    };
    let mut f = Findings::default();
    for c in &identification.conflicts {
        match c {
            Conflict::SharedAddress {
                block: b,
                address,
                devices: ds,
            } => {
                let (object, what) = block(b);
                let (said, degraded) = guard(&mut ds.iter().map(|d| d.name.as_str()));
                f.summarised(
                    Code::IdentityConflict,
                    CheckSeverity::Warning,
                    object,
                    format!("{what} is not used: the devices {} both have its permanent address {address}", devices(ds)),
                    format!(
                        "Remove one of the devices or give it another address, or identify the right device with interface = \"NAME\". Why: two devices with one permanent address cannot be told apart, so PolyWAN uses neither (FR-DISC-1).{said}"
                    ),
                );
                if let Some(d) = f.items.last_mut() {
                    d.degraded = degraded;
                }
            }
            Conflict::SharedDevice { device, blocks } => {
                let names: Vec<String> = blocks.iter().map(|b| block(b).1).collect();
                for b in blocks {
                    let (object, what) = block(b);
                    let (said, degraded) = guard(&mut std::iter::once(device.name.as_str()));
                    f.summarised(
                        Code::IdentityConflict,
                        CheckSeverity::Warning,
                        object,
                        format!("{what} is not used: the device {} is named by {}", device.name, names.join(" and ")),
                        format!(
                            "Name the device in one block only. Why: one block names it by interface, another by its permanent address, and PolyWAN uses it for neither (FR-DISC-1).{said}"
                        ),
                    );
                    if let Some(d) = f.items.last_mut() {
                        d.degraded = degraded;
                    }
                }
            }
        }
    }
    for h in &identification.hints {
        match h {
            Hint::InheritedAddress { block: b, device } => {
                let (_, what) = block(b);
                let address = match identification.entries.get(b).map(|e| &e.identity) {
                    Some(crate::config::Identity::PermanentMac(m)) => m.to_string(),
                    _ => String::new(),
                };
                f.summarised(
                    Code::IdentityHintInheritedAddress,
                    CheckSeverity::Info,
                    device_object(device),
                    format!("the device {} has the address {address} that {what} identifies, as its current address only", device.name),
                    format!("To use {} for {what}, write interface = \"{}\" instead of permanent_mac. Why: a bond, bridge or VLAN inherits an adapter's address, which is not its own permanent address; PolyWAN matches permanent addresses only (FR-DISC-1)", device.name, device.name),
                );
            }
            Hint::Replaced { block: b, device } => {
                let (object, what) = block(b);
                let address = device.permanent_text().unwrap_or_default();
                f.summarised(
                    Code::IdentityHintReplacedDevice,
                    CheckSeverity::Info,
                    object,
                    format!("{what} has no device; {} has its last name, with the permanent address {address}", device.name),
                    format!("If {} replaced the old adapter, write permanent_mac = \"{address}\" for {what}. Why: PolyWAN identifies the device by its permanent address, never by its name (FR-DISC-1)", device.name),
                );
            }
        }
    }
    for (b, port) in &identification.ports {
        let (object, what) = block(b);
        let Some(device) = identification.device(*b) else {
            continue;
        };
        let advice = crate::groups::report::capitalised(&port.advice(&device.name));
        let line = match port.target().filter(|t| crate::config::check_interface_name(t).is_ok()) {
            Some(t) => format!("interface = \"{t}\""),
            None => "the line polywan interfaces gives for that device".to_owned(),
        };
        f.warning(
            Code::InterfaceIsPort,
            object,
            format!("{what} names {}, which is a port of {}", device.name, port.master),
            format!(
                "{advice}: write {line} for {what} in the PolyWAN configuration, replacing its interface or permanent_mac line. Why: a port's traffic goes through the device it belongs to, which carries the line's addresses and routes, so PolyWAN's routes and rules on {} would not be the line's (FR-CFG-12)",
                device.name
            ),
        );
    }
    f
}

/// FR-DISC-8: connected prefixes of the downlinks must be in main.
pub fn downlinks(system: &System, config: &Resolved, identification: &Identification) -> Findings {
    let mut f = Findings::default();
    for m in crate::detect::discovery::missing_prefixes(system, config, identification, &mut f.notes) {
        // The status's texts (one finding per downlink).
        let d = m.detection();
        f.warning(d.code, d.object, d.summary, d.detail);
    }
    f
}

/// The devices below `config`'s uplinks and downlinks, by their current
/// names, on the system `inputs` describe, for [`flowtables`].
pub fn below_configured(
    config: &Resolved,
    identification: &Identification,
    inputs: &crate::offload::eligible::Inputs,
) -> BTreeMap<String, Vec<Below>> {
    inputs.below_each(configured_names(config, identification).into_iter().map(|(n, _)| n))
}

/// The current names of the uplinks and downlinks (FR-CFG-12), each with
/// its role.
fn configured_names<'a>(config: &Resolved, identification: &'a Identification) -> Vec<(&'a str, &'static str)> {
    let uplinks = config
        .uplinks
        .iter()
        .filter_map(|u| Some((identification.uplink(u.id)?, "uplink")));
    uplinks
        .chain(identification.downlinks().map(|(_, n)| (n, "downlink")))
        .collect()
}

/// Flowtables whose device selectors match a configured uplink or downlink
/// (FR-CT-2): by current name, also for interfaces identified by
/// `interface` that do not exist, a trailing `*`
/// treated as a possible prefix selector. Software and hardware offload
/// alike. PolyWAN's own flowtable is not one of them in managed mode, where
/// only PolyWAN writes its table (another program's flowtable there is
/// tampering the table's comparison repairs); in external mode PolyWAN
/// installs none, so any flowtable counts (design note 11 F2). Also the
/// devices `below` each configured interface (by name, [`Below`]): a
/// flowtable that lists a bridge's port, a VLAN's lower device or a PPPoE
/// line's device accelerates the interface's connections just the same
/// (night decision 26); `below` holds what the system shows when the check
/// runs, empty where no system is read.
pub fn flowtables(
    ruleset: &Value,
    config: &Resolved,
    identification: &Identification,
    below: &BTreeMap<String, Vec<Below>>,
) -> Findings {
    let own = format!("inet {} {}", nft::TABLE, nft::FLOWTABLE);
    let managed = config.firewall.mode == FirewallMode::Managed;
    let interfaces = configured_names(config, identification);
    let mut v = Findings::default();
    for (ft, selector) in nftctl::flowtable_devices(ruleset) {
        if ft == own {
            // Night decision 24: left by a run in managed mode whose
            // removal did not complete; once, whatever it lists.
            if !managed
                && !v
                    .items
                    .iter()
                    .any(|d| d.object == Object::new(ObjectKind::Flowtable, &ft))
            {
                v.summarised(
                    Code::ForeignFlowtable,
                    CheckSeverity::Error,
                    Object::new(ObjectKind::Flowtable, &ft),
                    format!("PolyWAN's flowtable {ft} is left over from an earlier run in managed firewall mode"),
                    "Stop PolyWAN, run `polywan remove-offload` (or `polywan cleanup`) to remove it, then start PolyWAN again; while PolyWAN runs, `remove-offload` does nothing. Why: in external firewall mode PolyWAN installs no flowtable, and this one, left by a run in managed mode whose removal did not complete, still accelerates connections past PolyWAN's line choice and kill switch (FR-CT-2)".to_owned(),
                );
            }
            continue;
        }
        for (name, role) in &interfaces {
            if crate::nftscan::matches_name(&selector, name) {
                v.error(
                    Code::ForeignFlowtable,
                    Object::new(ObjectKind::Flowtable, &ft),
                    format!("flowtable {ft} of another program accelerates the {role} {name}"),
                    format!(
                        "Turn off that program's flow offload (on OpenWrt: Network → Firewall → Software flow offloading), or remove {name} from flowtable {ft}, whose device selector {selector:?} matches it. Why: connections that flowtable accelerates skip PolyWAN's line choice and kill switch."
                    ),
                );
                continue;
            }
            // The first device below that the selector matches.
            let Some(b) = below
                .get(*name)
                .and_then(|b| b.iter().find(|b| crate::nftscan::matches_name(&selector, &b.device)))
            else {
                continue;
            };
            let device = &b.device;
            let remove = if selector == *device {
                format!("remove {device} from flowtable {ft}")
            } else {
                format!("change the selector {selector:?} of flowtable {ft}, which covers {device}")
            };
            v.summarised(
                Code::ForeignFlowtable,
                CheckSeverity::Error,
                Object::new(ObjectKind::Flowtable, &ft),
                format!("flowtable {ft} of another program accelerates {device}, {} {role} {name}", b.relation_text()),
                format!(
                    "Turn off that program's flow offload (on OpenWrt: Network → Firewall → Software flow offloading), or {remove}. Why: connections that flowtable accelerates skip PolyWAN's line choice and kill switch, whichever device of {name}'s stack it lists."
                ),
            );
        }
    }
    v
}

/// FR-CT-1, FR-CT-2, FR-NAT-4 and the writers of [`writers`] from the
/// JSON ruleset (startup and `check-config`); `downlinks`, the networks
/// of the downlinks' addresses (FR-NAT-4's sources); `below`, the devices
/// below the configured interfaces ([`flowtables`]).
pub fn ruleset(
    ruleset: &Value,
    config: &Resolved,
    identification: &Identification,
    downlinks: &[ipnet::IpNet],
    below: &BTreeMap<String, Vec<Below>>,
) -> Findings {
    let mut f = Findings::default();
    f.extend(flowtables(ruleset, config, identification, below));
    for c in nftscan::notrack_chains(ruleset) {
        f.warning(
            Code::NotrackRules,
            Object::new(ObjectKind::Rule, &c),
            format!("chain {c} contains notrack statements: untracked traffic is not kept on its line"),
            format!(
                "Remove the notrack statements from chain {c}, or limit them to traffic that crosses none of PolyWAN's lines. Why: PolyWAN keeps each connection on its line through connection tracking; the packets of untracked traffic are routed one by one and can take different lines, which breaks connections behind address translation."
            ),
        );
    }
    f.extend(foreign_nat(ruleset, config, identification, downlinks));
    f.extend(writers(ruleset, config));
    f
}

/// FR-NAT-4: another table's source NAT that can give connections PolyWAN
/// translates or routes another outcome than PolyWAN's own setting (the
/// owner's decision after the home-lab inventory): a foreign `masquerade`
/// where PolyWAN masquerades gives the same address and is not reported,
/// nor a foreign `snat` to the address PolyWAN's `snat` gives. One finding
/// per chain and PolyWAN setting, naming the lines, the families when not
/// both, and the source networks of its rules. Host mode translates
/// nothing and routes nothing (FR-CFG-11).
fn foreign_nat(
    ruleset: &Value,
    config: &Resolved,
    identification: &Identification,
    downlinks: &[ipnet::IpNet],
) -> Findings {
    use crate::config::Nat;
    use nftscan::NatKind;
    let mut f = Findings::default();
    if config.downlinks.is_empty() {
        return f;
    }
    let interfaces: Vec<&str> = config
        .uplinks
        .iter()
        .filter_map(|u| identification.uplink(u.id))
        .collect();
    /// One chain under one PolyWAN setting.
    struct Group {
        chain: String,
        own: Nat,
        /// Whether its translations masquerade, each kind once.
        kinds: Vec<bool>,
        /// The lines with the families concerned.
        lines: Vec<(String, Vec<Family>)>,
        /// The rules' source networks; `None` for every source.
        nets: Option<Vec<String>>,
    }
    let mut groups: Vec<Group> = Vec::new();
    for r in nftscan::source_nat(ruleset, &interfaces, downlinks) {
        for u in &config.uplinks {
            let on = match &r.on {
                nftscan::NatOn::Every => true,
                nftscan::NatOn::Uplinks(i) => identification.uplink(u.id).is_some_and(|n| i.iter().any(|x| x == n)),
            };
            if !on {
                continue;
            }
            for &family in &r.families {
                let Some(path) = u.path(family) else { continue };
                let Some(own) = path.nat else { continue };
                let same = match (&r.kind, own) {
                    (NatKind::Masquerade, Nat::Masquerade) => true,
                    (NatKind::Snat(Some(a)), Nat::Snat) => path.source == crate::config::AutoOr::Static(*a),
                    _ => false,
                };
                if same {
                    continue;
                }
                let i = match groups.iter().position(|g| g.chain == r.place && g.own == own) {
                    Some(i) => i,
                    None => {
                        groups.push(Group {
                            chain: r.place.clone(),
                            own,
                            kinds: Vec::new(),
                            lines: Vec::new(),
                            nets: Some(Vec::new()),
                        });
                        groups.len() - 1
                    }
                };
                let g = &mut groups[i];
                let masq = r.kind == NatKind::Masquerade;
                if !g.kinds.contains(&masq) {
                    g.kinds.push(masq);
                }
                match g.lines.iter_mut().find(|(n, _)| *n == u.name) {
                    Some((_, fs)) if !fs.contains(&family) => fs.push(family),
                    Some(_) => {}
                    None => g.lines.push((u.name.clone(), vec![family])),
                }
                match (&mut g.nets, &r.sources) {
                    (Some(all), Some(s)) => {
                        for n in s {
                            if !all.contains(n) {
                                all.push(n.clone());
                            }
                        }
                    }
                    (all, None) => *all = None,
                    (None, Some(_)) => {}
                }
            }
        }
    }
    for Group {
        chain,
        own,
        kinds,
        lines,
        nets,
    } in groups
    {
        let lines = lines_text(&lines);
        let nets = match nets {
            Some(n) if !n.is_empty() => n.join(", "),
            _ => "every source".to_owned(),
        };
        let theirs = match kinds.as_slice() {
            [true] => "to the line's address (masquerade)",
            [false] => "to a fixed address (snat)",
            _ => "to the line's address or to a fixed address",
        };
        let (remedy, ours) = match own {
            Nat::Masquerade => (
                format!(
                    "Change the source NAT of chain {chain} to masquerade, or remove it for connections leaving through {lines}"
                ),
                "while PolyWAN gives them the line's address (nat = \"masquerade\"); the first NAT chain that matches a connection decides, so they can leave with either address",
            ),
            Nat::Snat => (
                format!("Remove the source NAT of chain {chain} for connections leaving through {lines}"),
                "while PolyWAN translates them to its configured address (nat = \"snat\"); the first NAT chain that matches a connection decides, so they can leave with either address",
            ),
            Nat::None => (
                format!(
                    "Remove the source NAT of chain {chain} for connections leaving through {lines}, unless {nets} must be translated there"
                ),
                "while PolyWAN routes them untranslated (nat = \"none\")",
            ),
        };
        f.warning(
            Code::ForeignNat,
            Object::new(ObjectKind::Rule, &chain),
            format!("chain {chain} translates connections leaving through {lines} differently from PolyWAN"),
            format!(
                "{remedy}. Why: chain {chain} translates connections from {nets} leaving through {lines} {theirs}, {ours}."
            ),
        );
    }
    f
}

/// Lines as a sentence names them: `a and b`, `a, b and c`, each family
/// named when not both (`a (IPv6)`), or once for all when they share one.
fn lines_text(lines: &[(String, Vec<Family>)]) -> String {
    let one = |fs: &[Family]| -> Option<&'static str> {
        match fs {
            [Family::V4] => Some("IPv4"),
            [Family::V6] => Some("IPv6"),
            _ => None,
        }
    };
    let shared = lines
        .first()
        .and_then(|(_, fs)| one(fs))
        .filter(|f| lines.iter().all(|(_, g)| one(g) == Some(*f)));
    let names: Vec<String> = lines
        .iter()
        .map(|(n, fs)| match (shared, one(fs)) {
            (None, Some(f)) => format!("{n} ({f})"),
            _ => n.clone(),
        })
        .collect();
    let list = match names.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    };
    match shared {
        Some(f) => format!("{list} ({f})"),
        None => list,
    }
}

/// Rules of other software that write PolyWAN's conntrack label bits
/// (FR-CT-6) or its mark field (FR-ROUTE-10): startup, `check-config` and
/// the status.
pub fn writers(ruleset: &Value, config: &Resolved) -> Findings {
    let mut f = Findings::default();
    for (c, bits) in nftscan::label_writers(ruleset) {
        let bits = bits.iter().map(u8::to_string).collect::<Vec<_>>().join(", ");
        f.warning(
            Code::ForeignLabelWriter,
            Object::new(ObjectKind::Rule, &c),
            format!("chain {c} sets conntrack label bit {bits}, in the range PolyWAN uses"),
            format!(
                "Change chain {c} to use conntrack label bits below 63. Why: PolyWAN uses bits 63 to 127 to record which lines a connection may use for UDP recovery and the kill switch; another writer can move a connection to the wrong line or let it through the kill switch."
            ),
        );
    }
    let field = config.routing.fwmark_mask.mask();
    // An example writer of one byte outside the field.
    let own: u32 = [0x0000_ff00, 0x0000_00ff, 0x00ff_0000, 0xff00_0000]
        .into_iter()
        .find(|b| b & field == 0)
        .expect("an 8-bit field leaves a byte free");
    let value = 0x1212_1212 & own;
    for (c, what) in nftscan::mark_writers(ruleset, field) {
        let key = if what == "packet" { "meta mark" } else { "ct mark" };
        f.warning(
            Code::ForeignMarkWriter,
            Object::new(ObjectKind::Rule, &c),
            format!("chain {c} writes PolyWAN's bits {field:#010x} of the {what} mark"),
            format!(
                "Make chain {c} keep the bits {field:#010x} when it writes the {what} mark, changing only its own (for example \"{key} set {key} & {:#010x} | {value:#010x}\", which changes only the bits {own:#010x}), or move PolyWAN's bits with fwmark_mask. Why: PolyWAN records each connection's line in those bits, and a rule that overwrites them can send connections through the wrong line.",
                !own
            ),
        );
    }
    f
}

/// FR-UDP-5's `sip_helper` (text: to the owner, T1): the nftables rules
/// (`FAMILY TABLE CHAIN handle N`) and iptables-nft's (lines of
/// `iptables-nft-save -t raw`) that may assign the kernel's SIP helper to
/// forwarded traffic.
pub fn sip_helper(nft: &[String], iptables: &[(Family, String)]) -> Findings {
    const WHY: &str = "Why: the helper may apply to traffic from the downlinks, and UDP recovery cannot move a flow that a conntrack helper tracks, nor the connections it expects: such calls stay on a failed line until they end.";
    let mut f = Findings::default();
    for r in nft {
        f.warning(
            Code::SipHelper,
            Object::new(ObjectKind::Rule, r),
            format!("rule {r} may give forwarded calls the kernel's SIP helper, which UDP recovery cannot move"),
            format!(
                "Remove the kernel's SIP helper from rule {r} (its \"ct helper set\" of a helper of type \"sip\"), or limit the rule to interfaces that are not downlinks, unless a phone or a provider needs the helper. {WHY}"
            ),
        );
    }
    for (family, line) in iptables {
        let tool = match family {
            Family::V4 => "iptables",
            Family::V6 => "ip6tables",
        };
        f.warning(
            Code::SipHelper,
            Object::new(ObjectKind::Rule, &format!("{tool} raw: {line}")),
            format!("the {tool} rule \"{line}\" may give forwarded calls the kernel's SIP helper, which UDP recovery cannot move"),
            format!(
                "Remove the {tool} rule \"{line}\" of table raw, or limit it with -i to interfaces that are not downlinks, unless a phone or a provider needs the SIP helper. {WHY}"
            ),
        );
    }
    f
}

const CONF_DIRS: [&str; 4] = ["etc", "run", "usr/local/lib", "usr/lib"];

/// The effective `[Network]` settings of systemd-networkd: the first main
/// file found in /etc, /run, /usr/local/lib, /usr/lib, then the drop-ins of
/// `networkd.conf.d` in those directories, sorted by file name, a name in an
/// earlier directory hiding the same name in later ones.
pub fn networkd_settings(root: &Path) -> BTreeMap<String, String> {
    let mut files: Vec<PathBuf> = Vec::new();
    if let Some(main) = CONF_DIRS
        .iter()
        .map(|d| root.join(d).join("systemd/networkd.conf"))
        .find(|p| p.is_file())
    {
        files.push(main);
    }
    let mut dropins: BTreeMap<String, PathBuf> = BTreeMap::new();
    for d in CONF_DIRS {
        let Ok(entries) = fs::read_dir(root.join(d).join("systemd/networkd.conf.d")) else {
            continue;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.ends_with(".conf") {
                dropins.entry(name).or_insert_with(|| e.path());
            }
        }
    }
    files.extend(dropins.into_values());
    let mut settings = BTreeMap::new();
    for file in files {
        let Ok(text) = fs::read_to_string(&file) else { continue };
        let mut section = String::new();
        for line in text.lines().map(str::trim) {
            if line.starts_with('#') || line.starts_with(';') || line.is_empty() {
                continue;
            }
            if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = s.to_owned();
            } else if let Some((k, v)) = line.split_once('=')
                && section == "Network"
            {
                settings.insert(k.trim().to_owned(), v.trim().to_owned());
            }
        }
    }
    settings
}

fn parse_bool(v: &str) -> Option<bool> {
    match v.to_ascii_lowercase().as_str() {
        "1" | "yes" | "y" | "true" | "t" | "on" => Some(true),
        "0" | "no" | "n" | "false" | "f" | "off" => Some(false),
        _ => None,
    }
}

/// FR-COEX-1 for a running systemd-networkd.
pub fn networkd(root: &Path) -> Findings {
    let mut f = Findings::default();
    let s = networkd_settings(root);
    for key in ["ManageForeignRoutingPolicyRules", "ManageForeignRoutes"] {
        // Both default to yes.
        if s.get(key).and_then(|v| parse_bool(v)).unwrap_or(true) {
            f.error(
                Code::NetworkdManagesForeign,
                Object::setting(key),
                format!("systemd-networkd is active with {key} enabled, which deletes PolyWAN's rules and routes"),
                format!(
                    "Set {key}=no in [Network] of a drop-in such as /etc/systemd/networkd.conf.d/polywan.conf, then restart systemd-networkd and start PolyWAN. Why: with {key} enabled, systemd-networkd deletes the rules and routes it did not create, PolyWAN's included, whenever it reconfigures a link or restarts."
                ),
            );
        }
    }
    f
}

/// Whether systemd-networkd runs in this network namespace: a process with
/// its name and running as its account, `systemd-network`. Any user can
/// name a process so; only the account's processes are networkd's. An
/// instance in another namespace manages other interfaces.
pub fn networkd_running() -> bool {
    let Ok(Some(account)) = crate::identity::user("systemd-network") else {
        return false;
    };
    let Some(own) = netns_identity(Path::new("/proc/self")) else {
        return false;
    };
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    entries.flatten().any(|e| {
        e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit())
            && fs::read_to_string(e.path().join("comm")).is_ok_and(|c| c.trim() == "systemd-network")
            && fs::read_to_string(e.path().join("status")).is_ok_and(|s| real_uid(&s) == Some(account.uid))
            && netns_identity(&e.path()) == Some(own)
    })
}

/// The real UID in the text of `/proc/PID/status` (`Uid:` real, effective,
/// saved, file system). Unlike the owner of `/proc/PID`, it does not turn
/// into root for a process that is not dumpable.
pub(crate) fn real_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// The network namespace of a `/proc/PID` directory, as the inode of its
/// `net/dev`: an entry every namespace registers anew. `ns/net` would name
/// the namespace itself, but reading it needs ptrace access, which the
/// packaged unit's capabilities deny for networkd (another user, other
/// capabilities, no `CAP_SYS_PTRACE`).
pub(crate) fn netns_identity(proc: &Path) -> Option<u64> {
    fs::metadata(proc.join("net/dev")).ok().map(|m| m.ino())
}

/// FR-CFG-13: a terminal forwarded policy without `family`, whose
/// selectors do not fix a family, cannot keep the connections of a family
/// PolyWAN does not manage off the lines; reported while the kill switch is
/// off, the kernel forwards that family (`forwarding`) and a declared
/// uplink holds global addresses or a default route of it.
pub fn unmanaged_family(cfg: &Config, system: &System, forwarding: &[Family]) -> Findings {
    let mut f = Findings::default();
    if cfg.routing.overlay_kill_switch {
        return f;
    }
    for &family in forwarding.iter().filter(|fam| !cfg.manages(**fam)) {
        let holder = cfg.uplinks.iter().find(|u| {
            let Some(link) = u.identity.interface().and_then(|n| system.link_by_name(n)) else {
                return false;
            };
            crate::detect::discovery::addresses_of(system, link.index)
                .any(|a| a.family == family && discover::usable(a))
                || system
                    .routes_in(family, TABLE_MAIN)
                    .any(|r| r.destination.is_none() && r.nexthops.iter().any(|h| h.ifindex == link.index))
        });
        let Some(u) = holder else { continue };
        for p in cfg
            .policies
            .iter()
            .filter(|p| p.scope == crate::config::Scope::Forwarded && p.family.is_none() && cfg.terminal(p))
        {
            let (fam, key) = (family.title(), family.key());
            f.warning(
                Code::TerminalPolicyUnmanagedFamily,
                Object::new(ObjectKind::Policy, &p.name),
                format!(
                    "policy {:?} cannot keep the devices' {fam} connections off line {}: PolyWAN does not route {fam}",
                    p.name, u.name
                ),
                format!(
                    "Enable {fam} on the policy's lines (an [uplink.{key}] section), or turn off {fam} forwarding. Why: the router forwards {fam}, which {} carries, but PolyWAN does not route {fam}, so the policy's terminal rule does not apply to those connections.",
                    u.name
                ),
            );
        }
    }
    f
}

/// The families whose forwarding the kernel has on (FR-CFG-13). `read`
/// reads a key below `/proc/sys`.
pub fn forwarding(read: impl Fn(&str) -> std::io::Result<String>) -> Vec<Family> {
    [
        (Family::V4, "net/ipv4/ip_forward"),
        (Family::V6, "net/ipv6/conf/all/forwarding"),
    ]
    .into_iter()
    .filter(|(_, key)| read(key).is_ok_and(|v| v.trim() == "1"))
    .map(|(f, _)| f)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FR-API-7's two levels in what the users read: a summary of one line
    /// that does not end a sentence, a detail that adds to it and starts
    /// with its remedy (or "Nothing to do"), no requirement numbers.
    #[track_caller]
    fn assert_two_level(f: &Findings) {
        for d in &f.items {
            crate::doc::finding::two_level(d.summary(), d.detail()).unwrap_or_else(|e| panic!("{e}: {d:?}"));
            assert!(!d.summary().ends_with('.'), "{d:?}");
            assert!(d.detail().starts_with(|c: char| c.is_uppercase()), "{d:?}");
            assert!(!d.summary().contains("(FR-") && !d.detail().contains("(FR-"), "{d:?}");
        }
    }

    /// Package 17e: every producer of startup and `check-config` that gave
    /// one text, with the inputs that make it report; the others are
    /// driven by their own tests, which the constructors' check covers.
    #[test]
    fn startup_and_check_config_texts_have_two_levels() {
        let codes = |f: &Findings| f.items.iter().map(|d| d.code).collect::<Vec<_>>();
        let mut all = Findings::default();
        let mut add = |f: Findings, expected: &[Code]| {
            assert_eq!(codes(&f), expected, "{f:?}");
            assert_two_level(&f);
            all.extend(f);
        };
        add(kernel("5.15.0-100-generic"), &[Code::PlatformUnsupported]);
        add(
            nftables("nftables v1.0.5 (Lester Gooch #4)"),
            &[Code::PlatformUnsupported],
        );
        add(offload_kernel(FlowOffload::On, true, None), &[Code::FlowOffloadIgnored]);
        // /etc and /etc/passwd belong to root and are not group-writable.
        let untrusted = state_directory(Path::new("/etc/passwd"));
        crate::doc::testing::expect_code(&untrusted, Code::UntrustedPath);
        add(untrusted, &[Code::UntrustedPath]);
        add(
            executable(Path::new("/etc/passwd"), "firewall.nft_path"),
            &[Code::UntrustedPath],
        );
        add(
            executable(Path::new("/etc"), "firewall.nft_path"),
            &[Code::UntrustedPath],
        );
        add(
            executable(Path::new("/nonexistent-polywan/nft"), "firewall.nft_path"),
            &[Code::UntrustedPath],
        );
        add(
            ownership(Path::new("/nonexistent-polywan.toml"), "configuration"),
            &[Code::UntrustedPath],
        );
        let mut cfg = crate::config::parse(
            "[api]\ngroup = \"polywan-test-no-such-group\"\n[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n[[notify.hook]]\ncommand = [\"/bin/true\"]\n[[policy]]\nname = \"p\"\nscope = \"local\"\nuser = \"polywan-test-no-such-user\"\nuplink = \"a\"\n",
        )
        .unwrap();
        cfg.notify.hook_user = "polywan-test-no-such-user".into();
        let invalid = identities(&cfg);
        crate::doc::testing::expect_code(&invalid, Code::AccountInvalid);
        add(invalid, &[Code::AccountInvalid; 3]);
        cfg.notify.hook_user = "root".into();
        cfg.api.group = "root".into();
        add(identities(&cfg), &[Code::AccountInvalid; 2]);
        add(
            sip_helper(
                &["inet t c handle 3".to_owned()],
                &[(
                    Family::V4,
                    "-A PREROUTING -p udp --dport 5060 -j CT --helper sip".to_owned(),
                )],
            ),
            &[Code::SipHelper; 2],
        );
        let rule = |table: &str, expr: &str| {
            let (family, table) = table.split_once(' ').unwrap();
            format!(r#"{{"rule":{{"family":"{family}","table":"{table}","chain":"c","expr":{expr}}}}}"#)
        };
        let json: Value = serde_json::from_str(&format!(
            r#"{{"nftables":[{},{}]}}"#,
            rule("inet raw", r#"[{"notrack":null}]"#),
            rule("inet fw", r#"[{"mangle":{"key":{"ct":{"key":"label"}},"value":70}}]"#),
        ))
        .unwrap();
        let resolved = crate::config::resolved(
            "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n",
        );
        let identification = crate::identify::Identification::configured(&resolved);
        add(
            ruleset(&json, &resolved, &identification, &[], &BTreeMap::new()),
            &[Code::NotrackRules, Code::ForeignLabelWriter],
        );
        // A refusal of the file: its one line names the key, its detail
        // starts with correcting it.
        let refusal = Diagnostic::invalid(Some(3), "uplink[0].mtu", "5000 is out of range 1–4094");
        assert_eq!(
            refusal.to_string(),
            "line 3: uplink[0].mtu: 5000 is out of range 1–4094"
        );
        assert!(
            refusal
                .detail()
                .starts_with("Correct uplink[0].mtu at line 3 of the configuration file, then")
        );
        crate::doc::finding::two_level(refusal.summary(), refusal.detail()).unwrap();
        // Everything above as the log line and check-config give it.
        for d in &all.items {
            assert!(
                d.to_string().contains(d.summary()) && d.to_string().contains(d.detail()),
                "{d}"
            );
            let c = d
                .finding(crate::doc::Channel::CheckConfig, Path::new("/etc/polywan/config.toml"))
                .unwrap();
            assert_eq!(serde_json::to_value(&c).unwrap()["detail"], d.detail());
        }
    }

    /// FR-OFL-7's routing causes: other software's rules by protocol, ports,
    /// interfaces or TOS suspend with "auto"; a fwmark rule warns unless it
    /// selects a declared overlay's mark; PolyWAN's rules and VRF rules are
    /// never causes; nothing without offload.
    #[test]
    fn check_config_says_what_would_happen() {
        let mut f = Findings::default();
        f.summarised(
            Code::OffloadTcMarkFilter,
            CheckSeverity::Warning,
            Object::new(ObjectKind::Interface, "eth0"),
            "flow offload is suspended for lan: x".to_owned(),
            "Why: offload stays active.".to_owned(),
        );
        let f = hypothetical(f);
        assert_eq!(f.items[0].summary(), "flow offload would be suspended for lan: x");
        assert_eq!(f.items[0].detail(), "Why: offload would stay active.");
    }

    /// Night decision 28: the warning only while offload could be active,
    /// the kernel has no IPsec netlink interface and PF_KEY is present;
    /// PF_KEY is not asked when the interface exists.
    #[test]
    fn ipsec_unfollowed_needs_pfkey_without_xfrm_user() {
        let release = crate::offload::kernel::Release {
            version: (6, 12, 0),
            name: "6.12.0".into(),
        };
        let toml = |mode: &str| {
            crate::config::resolved(&format!(
                "[routing]\nflow_offload = \"{mode}\"\n[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n"
            ))
        };
        let codes = |f: Findings| f.items.iter().map(|d| d.code).collect::<Vec<_>>();
        let cfg = toml("auto");
        let f = offload_ipsec_unfollowed(&cfg, Some(&release), || false, || true);
        crate::doc::testing::expect_code(&f, Code::OffloadIpsecUnfollowed);
        assert_eq!(codes(f.clone()), [Code::OffloadIpsecUnfollowed]);
        assert!(
            f.items[0]
                .detail()
                .starts_with("If IPsec on this machine is set up through PF_KEY")
        );
        assert!(f.items[0].detail().contains("within 60s."), "{}", f.items[0].detail());
        assert!(codes(offload_ipsec_unfollowed(&cfg, Some(&release), || false, || false)).is_empty());
        let asked = std::cell::Cell::new(false);
        assert!(
            codes(offload_ipsec_unfollowed(
                &cfg,
                Some(&release),
                || true,
                || asked.replace(true)
            ))
            .is_empty()
        );
        assert!(!asked.get());
        assert!(
            codes(offload_ipsec_unfollowed(
                &toml("off"),
                Some(&release),
                || false,
                || true
            ))
            .is_empty()
        );
        assert!(codes(offload_ipsec_unfollowed(&cfg, None, || false, || true)).is_empty());
    }

    #[test]
    fn offload_routing_causes() {
        use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
        let rule = |priority: u32, protocol: u8, tos: u8, attributes: Vec<RuleAttribute>| {
            let mut m = RuleMessage::default();
            m.header.family = netlink_packet_route::AddressFamily::Inet;
            m.header.action = RuleAction::ToTable;
            m.header.tos = tos;
            m.attributes = attributes;
            m.attributes.push(RuleAttribute::Priority(priority));
            m.attributes.push(RuleAttribute::Protocol(protocol.into()));
            m.attributes.push(RuleAttribute::Table(100));
            crate::netlink::msg::ObservedRule::parse(&m).unwrap()
        };
        let s = System {
            rules: vec![
                rule(100, 4, 0, vec![RuleAttribute::Iifname("eth1".into())]),
                rule(101, 4, 0x10, vec![]),
                rule(102, 249, 0, vec![RuleAttribute::Oifname("eth2".into())]),
                rule(
                    103,
                    4,
                    0,
                    vec![RuleAttribute::FwMark(0x10), RuleAttribute::FwMask(0xff)],
                ),
                rule(
                    104,
                    4,
                    0,
                    vec![RuleAttribute::FwMark(0x80000), RuleAttribute::FwMask(0xff0000)],
                ),
                rule(
                    105,
                    4,
                    0,
                    vec![RuleAttribute::IpProtocol(netlink_packet_route::IpProtocol::Tcp)],
                ),
                rule(106, 4, 0, vec![RuleAttribute::FwMask(0xff)]),
                rule(
                    107,
                    4,
                    0,
                    vec![RuleAttribute::Other(netlink_packet_core::DefaultNla::new(25, vec![10]))],
                ),
                rule(108, 4, 0, vec![RuleAttribute::FwMark(0)]),
            ],
            ..System::default()
        };
        let tailscale = [(0x80000, 0xff0000)];
        let f = offload_routing(&s, 249, &tailscale, FlowOffload::Auto, true);
        let got: Vec<(Code, String)> = f
            .items
            .iter()
            .map(|d| (d.code, d.object.name.as_str().to_owned()))
            .collect();
        crate::doc::testing::expect_code(&f, Code::OffloadForeignRouting);
        crate::doc::testing::expect_code(&f, Code::OffloadFwmarkRule);
        assert_eq!(
            got,
            [
                (Code::OffloadForeignRouting, "ipv4 priority 100".to_owned()),
                (Code::OffloadForeignRouting, "ipv4 priority 101".to_owned()),
                (Code::OffloadFwmarkRule, "ipv4 priority 103".to_owned()),
                (Code::OffloadForeignRouting, "ipv4 priority 105".to_owned()),
                (Code::OffloadFwmarkRule, "ipv4 priority 106".to_owned()),
                (Code::OffloadForeignRouting, "ipv4 priority 107".to_owned()),
            ],
            "{f:?}"
        );
        assert!(
            f.items[0]
                .summary()
                .starts_with("flow offload is suspended: the IPv4 rule at priority 100 routes by input interface eth1")
        );
        assert!(f.items[1].summary().contains("routes by TOS 0x10"));
        assert!(f.items[2].summary().contains("fwmark 0x10/0xff"));
        let on = offload_routing(&s, 249, &tailscale, FlowOffload::On, true);
        assert!(
            on.items[0]
                .summary()
                .ends_with("which accelerated connections may not follow")
        );
        assert!(
            offload_routing(&s, 249, &tailscale, FlowOffload::Auto, false)
                .items
                .is_empty()
        );
    }

    /// Night decision 20: "on" below offload's kernel floor warns; "auto",
    /// a supported kernel, or no forwarding does not.
    #[test]
    fn on_below_the_offload_floor_warns() {
        use crate::config::FlowOffload;
        use crate::offload::kernel::Release;
        let old = Release::from_sources(None, "#1 SMP Debian 6.1.27-1", "6.1.0-9-amd64");
        let new = Release::from_sources(None, "#1 SMP Debian 6.1.190-1", "6.1.0-54-amd64");
        let codes = |f: Findings| f.items.iter().map(|d| d.code).collect::<Vec<_>>();
        let w = offload_kernel(FlowOffload::On, true, old.as_ref());
        assert_eq!(codes(w.clone()), [Code::FlowOffloadIgnored]);
        assert!(w.warnings()[0].contains("6.1.56 or later") && w.warnings()[0].contains("6.1.27 (6.1.0-9-amd64)"));
        assert!(offload_kernel(FlowOffload::On, true, None).warnings()[0].contains("cannot read"));
        assert!(offload_kernel(FlowOffload::On, true, new.as_ref()).items.is_empty());
        assert!(offload_kernel(FlowOffload::Auto, true, old.as_ref()).items.is_empty());
        assert!(offload_kernel(FlowOffload::On, false, old.as_ref()).items.is_empty());
    }

    /// The remedy's example never touches PolyWAN's bits, also with a field
    /// across two bytes (PK6-R17).
    #[test]
    fn mark_writer_remedy_keeps_the_field() {
        for (mask, example) in [
            ("0xff000000", "& 0xffff00ff | 0x00001200"),
            ("0x000001fe", "& 0xff00ffff | 0x00120000"),
        ] {
            let cfg = crate::config::resolved(&format!(
                "[routing]\nfwmark_mask = {mask}\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n"
            ));
            let r: Value = serde_json::from_str(
                r#"{"nftables":[{"rule":{"family":"inet","table":"t","chain":"c","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":1}}]}}]}"#,
            )
            .unwrap();
            let f = writers(&r, &cfg);
            assert_eq!(f.items.len(), 1);
            assert!(f.items[0].detail().contains(example), "{}", f.items[0].detail());
        }
    }

    #[test]
    fn real_uid_is_the_first_field_of_uid() {
        assert_eq!(
            real_uid("Name:\tx\nUmask:\t0022\nUid:\t998\t998\t998\t998\nGid:\t0\t0\t0\t0\n"),
            Some(998)
        );
        assert_eq!(real_uid("Uid:\t1000\t0\t0\t0\n"), Some(1000));
        assert_eq!(real_uid("Name:\tx\n"), None);
    }
    use crate::model::UplinkId;

    #[test]
    fn a_process_shares_its_own_network_namespace() {
        let own = netns_identity(Path::new("/proc/self"));
        assert!(own.is_some());
        assert_eq!(
            netns_identity(&Path::new("/proc").join(std::process::id().to_string())),
            own
        );
    }

    #[test]
    fn ownership_follows_symbolic_links_and_their_directories() {
        // /usr/sbin/nft -> ../lib/nft/bin -> /opt/nft/nft; /opt/nft -> v1.
        let links: BTreeMap<&str, &str> = [
            ("/usr/sbin/nft", "../lib/nft/bin"),
            ("/usr/lib/nft/bin", "/opt/nft/nft"),
            ("/opt/nft", "v1"),
        ]
        .into_iter()
        .collect();
        let link = |p: &Path| Ok(links.get(p.to_str().unwrap()).map(PathBuf::from));
        let t = traversed(Path::new("/usr/sbin/nft"), link).unwrap();
        let t: Vec<&str> = t.iter().map(|p| p.to_str().unwrap()).collect();
        assert_eq!(
            t,
            [
                "/",
                "/usr",
                "/usr/sbin",
                "/usr/lib",
                "/usr/lib/nft",
                "/opt",
                "/opt/v1",
                "/opt/v1/nft"
            ]
        );
        let lp = |_: &Path| Ok(Some(PathBuf::from("/loop")));
        assert!(traversed(Path::new("/loop"), lp).is_err(), "a link loop ends");
    }

    #[test]
    fn hooks_never_run_with_uid_0() {
        let mut cfg = crate::config::parse(
            "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n[[notify.hook]]\ncommand = [\"/bin/true\"]\n",
        )
        .unwrap();
        cfg.notify.hook_user = "root".into();
        let errors = identities(&cfg).errors();
        assert!(errors.iter().any(|e| e.contains("UID 0")), "{errors:?}");
    }

    #[test]
    fn a_relative_path_is_checked_where_it_is_read() {
        // `etc/passwd` from the crate directory, not the trusted /etc/passwd.
        assert!(!Path::new("etc/passwd").exists());
        assert!(!ownership(Path::new("etc/passwd"), "configuration").errors().is_empty());
    }

    /// FR-ROUTE-6: a rule without a priority, added by a VPN tool after
    /// PolyWAN, lands one below PolyWAN's first rule, inside the range when
    /// uplink id 1 was forgotten; below the lowest rule the configuration
    /// requires it precedes PolyWAN (a warning), above it it collides.
    #[test]
    fn a_foreign_rule_below_the_first_required_rule_precedes_polywan() {
        use netlink_packet_route::RouteNetlinkMessage;

        use crate::plan::{Action, Rule, RuleKind};
        let layout = Layout {
            table_base: 1000,
            priority_base: 1000,
            mask: crate::model::FwMask::DEFAULT,
        };
        let scope = crate::system::Scope {
            polywan_tables: vec![layout.tables()],
            ..Default::default()
        };
        let rule = |priority, protocol| {
            let r = Rule {
                family: Family::V4,
                priority,
                selector: Default::default(),
                action: Action::Lookup(if priority == 0 { 255 } else { 51820 }),
                kind: RuleKind::Balance,
            };
            RouteNetlinkMessage::NewRule(crate::netlink::msg::rule_message(&r, protocol))
        };
        let mut s = System::default();
        // Without the local table's rule at priority 0 PolyWAN does not start.
        let f = routing(&s, layout, 249, &[(Family::V4, 1001)], false);
        crate::doc::testing::expect_code(&f, Code::LocalRuleMissing);
        s.apply(&scope, &rule(0, 2));
        s.apply(&scope, &rule(1001, 4));
        // Uplink ids 2 and 3 only: the lowest required rule is B + 2.
        let ids = [UplinkId::new(2).unwrap(), UplinkId::new(3).unwrap()];
        let lowest = layout.lowest_required(ids).unwrap();
        assert_eq!(lowest, 1002);
        let f = routing(&s, layout, 249, &[(Family::V4, lowest)], false);
        assert!(f.errors().is_empty(), "{f:?}");
        assert!(
            f.warnings().iter().any(|w| w.contains("priority 1001 precedes")),
            "{f:?}"
        );
        // With uplink id 1 configured it is a collision.
        let f = routing(&s, layout, 249, &[(Family::V4, 1001)], false);
        assert!(f.errors().iter().any(|e| e.contains("priority 1001")), "{f:?}");
    }

    /// FR-ROUTE-6: another program's routes in PolyWAN's tables give one
    /// finding per table, however many of them a table holds.
    #[test]
    fn foreign_routes_give_one_finding_per_table() {
        use netlink_packet_route::RouteNetlinkMessage;

        let layout = Layout {
            table_base: 1000,
            priority_base: 1000,
            mask: crate::model::FwMask::DEFAULT,
        };
        let scope = crate::system::Scope {
            polywan_tables: vec![layout.tables()],
            ..Default::default()
        };
        let route = |table, n: u8| crate::plan::Route {
            family: Family::V4,
            table,
            destination: Some(format!("10.9.{n}.0/24").parse().unwrap()),
            source: None,
            nexthops: vec![crate::plan::NextHop {
                ifindex: 9,
                gateway: None,
                onlink: false,
                weight: 1,
            }],
        };
        let mut s = System::default();
        for (table, n) in [(1005, 1), (1005, 2), (1006, 3)] {
            s.apply(
                &scope,
                &RouteNetlinkMessage::NewRoute(crate::netlink::msg::route_message(&route(table, n), 4)),
            );
        }
        let f = routing(&s, layout, 249, &[(Family::V4, 1001)], false);
        let found: Vec<String> = f
            .errors()
            .iter()
            .filter(|e| e.contains("holds another program's route"))
            .map(ToString::to_string)
            .collect();
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.iter().any(|e| e.contains("table 1005")) && found.iter().any(|e| e.contains("table 1006")));
    }

    /// FR-ROUTE-6: an untagged rule at the unmanaged-family tail's
    /// priorities collides in either family, managed or not; PolyWAN's own
    /// tail does not; IMPL-6: a tagged tail without a manifest is an orphan.
    #[test]
    fn fr_route_6_the_tails_priorities_are_owned() {
        use netlink_packet_route::RouteNetlinkMessage;

        use crate::plan::{Action, Rule, RuleKind};

        let layout = Layout {
            table_base: 1000,
            priority_base: 1000,
            mask: crate::model::FwMask::DEFAULT,
        };
        let scope = crate::system::Scope::default();
        let mut s = System::default();
        for r in Layout::tail_rules(Family::V6) {
            s.apply(
                &scope,
                &RouteNetlinkMessage::NewRule(crate::netlink::msg::rule_message(&r, 249)),
            );
        }
        assert!(routing(&s, layout, 249, &[], false).errors().is_empty());
        assert!(orphans(&s, layout, 249).is_some(), "the tail is PolyWAN's");
        let foreign = Rule {
            family: Family::V6,
            priority: 32501,
            selector: Default::default(),
            action: Action::Lookup(51820),
            kind: RuleKind::TailTransport,
        };
        s.apply(
            &scope,
            &RouteNetlinkMessage::NewRule(crate::netlink::msg::rule_message(&foreign, 4)),
        );
        let f = routing(&s, layout, 249, &[], false);
        assert!(
            f.errors()
                .iter()
                .any(|e| e.contains("priority 32501") && e.contains("below 32500")),
            "{f:?}"
        );
    }

    #[test]
    fn as47_tagged_objects_without_a_manifest_are_never_adopted() {
        use netlink_packet_route::RouteNetlinkMessage;

        let layout = Layout {
            table_base: 1000,
            priority_base: 1000,
            mask: crate::model::FwMask::DEFAULT,
        };
        let id = UplinkId::new(2).unwrap();
        let scope = crate::system::Scope {
            polywan_tables: vec![layout.tables()],
            ..Default::default()
        };
        let mut s = System::default();
        assert!(orphans(&s, layout, 249).is_none(), "nothing: a cold start");
        for r in layout
            .static_rules(Family::V6)
            .into_iter()
            .chain(layout.path_rules(Family::V6, id))
        {
            s.apply(
                &scope,
                &RouteNetlinkMessage::NewRule(crate::netlink::msg::rule_message(&r, 250)),
            );
        }
        assert!(orphans(&s, layout, 249).is_none(), "another protocol is not PolyWAN's");
        assert!(
            orphans(&s, layout, 250).is_some(),
            "the same layout, IPv6 only: refused all the same"
        );
    }

    #[test]
    fn probe_targets_are_neither_local_nor_in_a_downlink_network() {
        let cfg = crate::config::resolved(
            "[[downlink]]\ninterface = \"lan\"\n\
             [[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n\
             [uplink.ipv4]\n[uplink.ipv6]\nnat = \"masquerade\"\n\
             [uplink.health.ipv4]\ntargets = [\"icmp:198.51.100.7\", \"tcp:192.0.2.9:443\", \"icmp:1.1.1.1\"]\n\
             [[uplink]]\nname = \"b\"\ninterface = \"wanb\"\npriority = 1\n\
             [uplink.ipv4]\n",
        );
        let local = |a: &str, len, i: &str| LocalAddress {
            address: a.parse().unwrap(),
            prefix_len: len,
            interface: i.into(),
        };
        let mut locals = vec![
            local("192.0.2.9", 24, "wana"),
            local("198.51.100.1", 24, "lan"),
            local("2001:db8:1::1", 64, "lan"),
        ];
        let errors = targets(&locals, &cfg, &crate::identify::Identification::configured(&cfg)).errors();
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors[0].contains("icmp:198.51.100.7") && errors[0].contains("198.51.100.0/24, the network of lan"));
        assert!(errors[1].contains("tcp:192.0.2.9:443") && errors[1].contains("an address of this router (on wana)"));
        // Uplink b's default targets, and a's IPv6 ones, are neither.
        locals.push(local("1.1.1.0", 24, "dmz"));
        assert_eq!(
            targets(&locals, &cfg, &crate::identify::Identification::configured(&cfg))
                .errors()
                .len(),
            2,
            "a network of an interface that is no downlink"
        );
        locals.push(local("2606:4700:4700::1111", 128, "lo"));
        let errors = targets(&locals, &cfg, &crate::identify::Identification::configured(&cfg)).errors();
        assert_eq!(errors.len(), 3, "{errors:?}");
        assert!(errors[2].contains("IPv6 probe target icmp:2606:4700:4700::1111"));
        assert!(!targets(&[], &cfg, &crate::identify::Identification::configured(&cfg)).has_errors());
    }

    #[test]
    fn versions() {
        assert!(kernel("6.1.0-53-amd64").errors().is_empty());
        assert!(kernel("7.1.13+deb13-amd64").errors().is_empty());
        assert!(!kernel("5.15.0-100-generic").errors().is_empty());
        assert!(nftables("nftables v1.0.6 (Lester Gooch #5)\n").errors().is_empty());
        assert!(!nftables("nftables v1.0.5 (Lester Gooch #4)").errors().is_empty());
        assert!(nftables("nftables v1.1.7 (Commodore Bullmoose #8)").errors().is_empty());
    }

    #[test]
    fn networkd_precedence_and_defaults() {
        let root = std::env::temp_dir().join(format!("polywan-networkd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let w = |p: &str, t: &str| {
            let p = root.join(p);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, t).unwrap();
        };
        // Defaults: both enabled.
        assert_eq!(networkd(&root).errors().len(), 2);
        w("usr/lib/systemd/networkd.conf", "[Network]\n#ManageForeignRoutes=yes\n");
        w(
            "etc/systemd/networkd.conf.d/50-polywan.conf",
            "[Network]\nManageForeignRoutingPolicyRules=no\nManageForeignRoutes=no\n",
        );
        assert!(networkd(&root).errors().is_empty());
        // A later drop-in re-enables one; a same-named file in /usr/lib is hidden.
        w(
            "usr/lib/systemd/networkd.conf.d/50-polywan.conf",
            "[Network]\nManageForeignRoutes=yes\n",
        );
        assert!(networkd(&root).errors().is_empty());
        w(
            "run/systemd/networkd.conf.d/90-other.conf",
            "[Network]\nManageForeignRoutes=yes\n",
        );
        let e = networkd(&root).errors();
        assert_eq!(e.len(), 1);
        assert!(e[0].contains("ManageForeignRoutes enabled"));
        fs::remove_dir_all(&root).unwrap();
    }

    /// FR-NAT-4 after the home-lab inventory (owner's decision): Docker's,
    /// libvirt's and Incus's masquerades over PolyWAN's masquerade are
    /// silent; a fixed-address SNAT, and PolyWAN's `snat` or `none`, warn,
    /// naming the chain's networks, the lines and the family.
    #[test]
    fn foreign_nat_reports_only_differing_outcomes() {
        let cfg = |v6: &str, extra: &str| {
            crate::config::resolved(&format!(
                "[[downlink]]\ninterface = \"docker0\"\n[[downlink]]\ninterface = \"incusbr0\"\n[[downlink]]\ninterface = \"virbr0\"\n\
                 [[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n{extra}[uplink.ipv6]\nnat = \"{v6}\"\n\
                 [[uplink]]\nname = \"b\"\ninterface = \"wanb\"\n[uplink.ipv4]\n[uplink.ipv6]\nnat = \"{v6}\"\n"
            ))
        };
        let saddr = |p: &str, net: &str, len: u8| {
            format!(
                r#"{{"match":{{"op":"==","left":{{"payload":{{"protocol":"{p}","field":"saddr"}}}},"right":{{"prefix":{{"addr":"{net}","len":{len}}}}}}}}}"#
            )
        };
        let oif_not =
            |n: &str| format!(r#"{{"match":{{"op":"!=","left":{{"meta":{{"key":"oifname"}}}},"right":"{n}"}}}}"#);
        let xt = r#"{"xt":{"type":"target","name":"MASQUERADE"}}"#;
        let rule = |fam: &str, table: &str, chain: &str, expr: String| {
            format!(r#"{{"rule":{{"family":"{fam}","table":"{table}","chain":"{chain}","expr":[{expr}]}}}}"#)
        };
        let rules = [
            rule(
                "ip",
                "nat",
                "POSTROUTING",
                format!("{},{},{xt}", saddr("ip", "172.17.0.0", 16), oif_not("docker0")),
            ),
            rule(
                "ip",
                "nat",
                "LIBVIRT_PRT",
                format!("{},{xt}", saddr("ip", "192.168.122.0", 24)),
            ),
            rule(
                "inet",
                "incus",
                "pstrt.incusbr0",
                format!(r#"{},{{"masquerade":null}}"#, saddr("ip", "10.30.106.0", 24)),
            ),
            rule(
                "inet",
                "incus",
                "pstrt.incusbr0",
                format!(r#"{},{{"masquerade":null}}"#, saddr("ip6", "fd42:544f:9b38:2120::", 64)),
            ),
        ];
        let listing = |extra: &[String]| -> Value {
            let all: Vec<String> = rules.iter().chain(extra).cloned().collect();
            serde_json::from_str(&format!(r#"{{"nftables":[{}]}}"#, all.join(","))).unwrap()
        };
        let nets: Vec<ipnet::IpNet> = [
            "172.17.0.0/16",
            "192.168.122.0/24",
            "10.30.106.0/24",
            "fd42:544f:9b38:2120::/64",
        ]
        .iter()
        .map(|n| n.parse().unwrap())
        .collect();
        let warnings = |r: &Value, c: &Resolved| -> Vec<String> {
            ruleset(
                r,
                c,
                &crate::identify::Identification::configured(c),
                &nets,
                &BTreeMap::new(),
            )
            .items
            .iter()
            .filter(|d| d.code == Code::ForeignNat)
            .map(ToString::to_string)
            .collect()
        };
        // Masquerade over masquerade, both families: silent.
        assert_eq!(warnings(&listing(&[]), &cfg("masquerade", "")), Vec::<String>::new());
        // IPv6 routed: only Incus's IPv6 rule, on both lines.
        let w = warnings(&listing(&[]), &cfg("none", ""));
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("chain inet incus pstrt.incusbr0 translates connections from fd42:544f:9b38:2120::/64 leaving through a and b (IPv6) to the line's address (masquerade), while PolyWAN routes them untranslated"),
            "{w:?}"
        );
        assert!(
            w[0].contains("unless fd42:544f:9b38:2120::/64 must be translated there"),
            "{w:?}"
        );
        // A fixed-address SNAT over PolyWAN's masquerade.
        let snat = rule(
            "ip",
            "nat",
            "SNATTED",
            format!(r#"{},{{"snat":{{"addr":"192.0.2.9"}}}}"#, saddr("ip", "172.17.0.0", 16)),
        );
        let w = warnings(&listing(std::slice::from_ref(&snat)), &cfg("masquerade", ""));
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains(". Change the source NAT of chain ip nat SNATTED to masquerade"),
            "{w:?}"
        );
        assert!(
            w[0].contains("172.17.0.0/16 leaving through a and b (IPv4) to a fixed address (snat)"),
            "{w:?}"
        );
        // PolyWAN's snat on a: every foreign rule on a's IPv4 path, unless
        // it names the same address.
        let w = warnings(
            &listing(&[]),
            &cfg("masquerade", "nat = \"snat\"\nsource = \"192.0.2.9\"\n"),
        );
        assert_eq!(w.len(), 3, "{w:?}");
        assert!(w.iter().all(|w| w.contains("leaving through a (IPv4)")), "{w:?}");
        let w = warnings(
            &listing(&[snat]),
            &cfg("masquerade", "nat = \"snat\"\nsource = \"192.0.2.9\"\n"),
        );
        assert!(
            w.iter().any(|w| w.contains("SNATTED") && w.contains("through b ")),
            "{w:?}"
        );
        assert!(
            !w.iter().any(|w| w.contains("SNATTED") && w.contains("through a")),
            "{w:?}"
        );
    }

    #[test]
    fn flowtables_on_uplinks_are_refused() {
        let cfg = crate::config::resolved(
            "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n",
        );
        let r: Value = serde_json::from_str(
            r#"{"nftables":[{"flowtable":{"family":"inet","table":"f","name":"ft","dev":["lan","wana"]}}]}"#,
        )
        .unwrap();
        assert_eq!(
            ruleset(
                &r,
                &cfg,
                &crate::identify::Identification::configured(&cfg),
                &[],
                &BTreeMap::new()
            )
            .errors()
            .len(),
            2,
            "uplink and downlink"
        );
        let r: Value = serde_json::from_str(
            r#"{"nftables":[{"flowtable":{"family":"inet","table":"f","name":"ft","dev":"wan*"}},{"flowtable":{"family":"ip","table":"g","name":"other","dev":"eth9"}}]}"#,
        )
        .unwrap();
        let e = flowtables(
            &r,
            &cfg,
            &crate::identify::Identification::configured(&cfg),
            &BTreeMap::new(),
        )
        .errors();
        assert_eq!(
            e.len(),
            1,
            "a trailing * is a possible prefix; unrelated devices are fine: {e:?}"
        );
        assert!(e[0].contains("inet f ft") && e[0].contains("\"wan*\"") && e[0].contains("uplink wana"));
        // PolyWAN's own flowtable, only in managed mode (design note 11 F2);
        // another flowtable in PolyWAN's table is not its own.
        let r: Value = serde_json::from_str(
            r#"{"nftables":[{"flowtable":{"family":"inet","table":"polywan","name":"ofl_ft","dev":["lan","wana"]}},{"flowtable":{"family":"inet","table":"polywan","name":"other","dev":"lan"}}]}"#,
        )
        .unwrap();
        let e = flowtables(
            &r,
            &cfg,
            &crate::identify::Identification::configured(&cfg),
            &BTreeMap::new(),
        )
        .errors();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("inet polywan other"), "{e:?}");
        let external = crate::config::resolved(
            "[firewall]\nmode = \"external\"\n[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n",
        );
        // External mode installs none: PolyWAN's own is a leftover, once,
        // with its remedy (night decision 24).
        let f = flowtables(
            &r,
            &external,
            &crate::identify::Identification::configured(&external),
            &BTreeMap::new(),
        );
        assert_eq!(f.errors().len(), 2, "{f:?}");
        let own = &f.items[0];
        assert_eq!(
            own.summary(),
            "PolyWAN's flowtable inet polywan ofl_ft is left over from an earlier run in managed firewall mode"
        );
        assert!(
            own.detail()
                .starts_with("Stop PolyWAN, run `polywan remove-offload` (or `polywan cleanup`) to remove it")
        );
        let finding = own
            .finding(crate::doc::Channel::CheckConfig, Path::new("/etc/polywan/config.toml"))
            .unwrap();
        let finding = serde_json::to_value(&finding).unwrap();
        assert_eq!(finding["summary"], own.summary());
        assert_eq!(finding["detail"], own.detail());
    }

    /// Night decision 26: another program's flowtable that lists a device
    /// below a configured interface (OpenWrt's fw4 lists the bridge's
    /// ports) is refused like a direct match, with its own texts; a direct
    /// match keeps its own, and nothing below is known without a system.
    #[test]
    fn flowtables_below_configured_interfaces_are_refused() {
        use crate::offload::eligible::Relation;
        let cfg = crate::config::resolved(
            "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n",
        );
        let at = |device: &str, relation, direct| Below {
            device: device.into(),
            relation,
            direct,
        };
        let below = BTreeMap::from([
            (
                "lan".to_owned(),
                vec![at("eth5", Relation::Port, true), at("eth6", Relation::Port, true)],
            ),
            (
                "wana".to_owned(),
                vec![at("eth9.7", Relation::Pppoe, true), at("eth9", Relation::Pppoe, false)],
            ),
            ("other".to_owned(), vec![at("eth7", Relation::Port, true)]),
        ]);
        let r: Value = serde_json::from_str(
            r#"{"nftables":[{"flowtable":{"family":"inet","table":"fw4","name":"ft","dev":["eth5","eth9","eth7","lan"]}},{"flowtable":{"family":"ip","table":"g","name":"other","dev":"eth*"}}]}"#,
        )
        .unwrap();
        assert!(
            flowtables(
                &r,
                &cfg,
                &crate::identify::Identification::configured(&cfg),
                &BTreeMap::new()
            )
            .errors()
            .len()
                == 1,
            "the name alone"
        );
        let f = flowtables(&r, &cfg, &crate::identify::Identification::configured(&cfg), &below);
        assert_eq!(f.errors().len(), 5, "{f:?}");
        assert!(f.items.iter().all(|d| d.code == Code::ForeignFlowtable && d.is_error()));
        // The devices below a configured interface (the direct match apart).
        let summaries: Vec<&str> = f
            .items
            .iter()
            .filter(|d| !d.detail().contains("whose device selector"))
            .map(|d| d.summary())
            .collect();
        assert_eq!(
            summaries,
            [
                "flowtable inet fw4 ft of another program accelerates eth5, a port of the bridge downlink lan",
                "flowtable inet fw4 ft of another program accelerates eth9, a device of the PPPoE line uplink wana",
                "flowtable ip g other of another program accelerates eth9.7, a device of the PPPoE line uplink wana",
                "flowtable ip g other of another program accelerates eth5, a port of the bridge downlink lan",
            ]
        );
        let detail = |device: &str| {
            f.items
                .iter()
                .find(|d| d.summary().contains(&format!("accelerates {device},")))
                .map(|d| d.detail().to_owned())
                .unwrap()
        };
        assert_eq!(
            detail("eth5"),
            "Turn off that program's flow offload (on OpenWrt: Network → Firewall → Software flow offloading), or remove eth5 from flowtable inet fw4 ft. Why: connections that flowtable accelerates skip PolyWAN's line choice and kill switch, whichever device of lan's stack it lists."
        );
        assert!(
            detail("eth9.7")
                .contains("or change the selector \"eth*\" of flowtable ip g other, which covers eth9.7. Why:"),
            "{}",
            detail("eth9.7")
        );
        // The direct match, once.
        assert_eq!(
            f.items
                .iter()
                .filter(|d| d.summary().ends_with("accelerates the downlink lan")
                    && d.detail().contains("remove lan from flowtable"))
                .count(),
            1
        );
    }

    #[test]
    fn accept_ra_one_with_forwarding_is_reported() {
        let text = "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv6]\nnat = \"masquerade\"\n[[uplink]]\nname = \"b\"\ninterface = \"wanb\"\n[uplink.ipv6]\nnat = \"masquerade\"\ngateway = \"fe80::1\"\n";
        let cfg = crate::config::resolved(text);
        let values = |accept_ra: &'static str, forwarding: &'static str| {
            move |k: &str| -> std::io::Result<String> {
                match k {
                    k if k.ends_with("/accept_ra") => Ok(accept_ra.to_owned()),
                    k if k.ends_with("/forwarding") => Ok(forwarding.to_owned()),
                    _ => Err(std::io::ErrorKind::NotFound.into()),
                }
            }
        };
        // Only the automatic gateway is concerned; PolyWAN enables forwarding.
        let f = accept_ra(
            &cfg,
            &crate::identify::Identification::configured(&cfg),
            values("1", "0"),
        );
        crate::doc::testing::expect_code(&f, Code::AcceptRaDisabled);
        assert_eq!(f.warnings().len(), 1, "{f:?}");
        assert!(
            f.warnings()[0].contains("wana has accept_ra = 1") && f.warnings()[0].contains("which PolyWAN enables")
        );
        assert!(
            accept_ra(
                &cfg,
                &crate::identify::Identification::configured(&cfg),
                values("2", "1")
            )
            .warnings()
            .is_empty()
        );
        assert!(
            accept_ra(
                &cfg,
                &crate::identify::Identification::configured(&cfg),
                values("0", "1")
            )
            .warnings()
            .is_empty()
        );
        let mut unmanaged = cfg.clone();
        unmanaged.routing.manage_sysctls = false;
        assert!(
            accept_ra(
                &unmanaged,
                &crate::identify::Identification::configured(&unmanaged),
                values("1", "0")
            )
            .warnings()
            .is_empty()
        );
        assert_eq!(
            accept_ra(
                &unmanaged,
                &crate::identify::Identification::configured(&unmanaged),
                values("1", "1")
            )
            .warnings()
            .len(),
            1
        );
        // Host mode: PolyWAN leaves forwarding alone (FR-SYS-1).
        let mut host = cfg.clone();
        host.downlinks.clear();
        assert!(
            accept_ra(
                &host,
                &crate::identify::Identification::configured(&host),
                values("1", "0")
            )
            .warnings()
            .is_empty()
        );
        assert_eq!(
            accept_ra(
                &host,
                &crate::identify::Identification::configured(&host),
                values("1", "1")
            )
            .warnings()
            .len(),
            1
        );
    }

    #[test]
    fn gateway_causes_follow_the_router_advertisement_settings() {
        let values = |accept_ra: &'static str, forwarding: &'static str| {
            move |k: &str| -> std::io::Result<String> {
                match k {
                    "net/ipv6/conf/wana/accept_ra" => Ok(accept_ra.to_owned()),
                    "net/ipv6/conf/wana/forwarding" => Ok(forwarding.to_owned()),
                    _ => Err(std::io::ErrorKind::NotFound.into()),
                }
            }
        };
        let one = gateway_causes("wana", values("1", "1"));
        assert!(
            one.starts_with("wana has accept_ra = 1") && !one.contains("which PolyWAN enables"),
            "{one}"
        );
        assert!(gateway_causes("wana", values("0", "1")).starts_with("accept_ra = 0: the kernel does not process"));
        let none = "no Router Advertisement with a non-zero router lifetime arrived";
        assert!(gateway_causes("wana", values("2", "1")).starts_with(none));
        assert!(gateway_causes("wana", values("1", "0")).starts_with(none));
        assert!(
            gateway_causes("wanb", values("1", "1")).starts_with(none),
            "unreadable settings"
        );
    }
}
