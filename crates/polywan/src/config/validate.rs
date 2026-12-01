//! Validation of the raw configuration (SPEC.md §11.2, and the rules of
//! §11.3 that need no system information). Every problem is collected,
//! with the line of the innermost table that holds the key; a refusal is
//! `config_invalid` or `config_capacity`, the warnings and information that
//! accept the configuration carry their own codes (FR-CFG-8).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::ops::{Range, RangeInclusive};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ipnet::IpNet;
use toml::Spanned;

use super::raw;
use super::*;
use crate::doc::{EventType, ObjectKind};
use crate::duration;
use crate::model::NumberKind;
use crate::plan::Layout;

/// Event types that produce email when `notify.email.events` is absent
/// (FR-MAIL-2).
pub const DEFAULT_EMAIL_EVENTS: &[&str] = &[
    "daemon_started",
    "daemon_stopping",
    "config_reloaded",
    "reload_failed",
    "path_state_changed",
    "active_set_changed",
    "uplink_drained",
    "uplink_undrained",
    "status_degraded",
    "status_recovered",
    "outage_started",
    "outage_ended",
];

pub const DEFAULT_SENDMAIL: &str = "/usr/sbin/sendmail";
/// The default of `firewall.nft_path`.
pub const DEFAULT_NFT: &str = "/usr/sbin/nft";
pub const DEFAULT_API_SOCKET: &str = "/run/polywan/api.sock";
pub const DEFAULT_STATUS_SOCKET: &str = "/run/polywan/status.sock";

/// Built-in probe targets: anycast resolvers of different operators
/// (FR-PROBE-6).
pub const DEFAULT_TARGETS_V4: &[&str] = &["icmp:1.1.1.1", "icmp:8.8.8.8", "icmp:9.9.9.9", "icmp:208.67.222.222"];
pub const DEFAULT_TARGETS_V6: &[&str] = &[
    "icmp:2606:4700:4700::1111",
    "icmp:2001:4860:4860::8888",
    "icmp:2620:fe::fe",
];

/// At most 16 overlays (FR-CFG-17, FR-ROUTE-3).
pub const MAX_OVERLAYS: usize = 16;
/// At most 39 local policies (FR-CFG-17, §4.3).
pub const MAX_LOCAL_POLICIES: usize = 39;
/// PolyWAN's own unit, which no policy may select (FR-CFG-15).
pub const OWN_UNIT: &str = "polywan.service";

struct Ctx<'a> {
    text: &'a str,
    diags: Vec<Diagnostic>,
}

impl Ctx<'_> {
    fn line(&self, span: Option<&Range<usize>>) -> Option<usize> {
        span.map(|s| line_of(self.text, s.start))
    }

    fn err(&mut self, span: Option<&Range<usize>>, key: impl Into<String>, message: impl Into<String>) {
        let line = self.line(span);
        self.diags.push(Diagnostic::invalid(line, key, message));
    }

    /// A diagnostic with its own code, severity, object and two-level
    /// text.
    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        span: Option<&Range<usize>>,
        key: impl Into<String>,
        summary: impl Into<String>,
        detail: impl Into<String>,
        code: Code,
        severity: CheckSeverity,
        object: Object,
    ) {
        let line = self.line(span);
        self.diags
            .push(Diagnostic::new(code, severity, object, key, summary, detail).at(line));
    }

    fn errors(&self) -> usize {
        self.diags.iter().filter(|d| d.is_error()).count()
    }

    /// An integer in `range`, `default` when absent.
    fn int<T: TryFrom<i64> + Copy>(
        &mut self,
        value: Option<i64>,
        default: T,
        range: RangeInclusive<i64>,
        span: Option<&Range<usize>>,
        key: &str,
    ) -> T {
        let Some(v) = value else { return default };
        if !range.contains(&v) {
            self.err(
                span,
                key,
                format!("{v} is out of range {}–{}", range.start(), range.end()),
            );
            return default;
        }
        T::try_from(v).unwrap_or(default)
    }

    fn duration(&mut self, value: Option<&str>, default: Duration, span: Option<&Range<usize>>, key: &str) -> Duration {
        let Some(text) = value else { return default };
        match duration::parse(text) {
            Ok(d) => d,
            Err(e) => {
                self.err(span, key, e);
                default
            }
        }
    }

    fn duration_in(
        &mut self,
        value: Option<&str>,
        default: Duration,
        range: RangeInclusive<Duration>,
        span: Option<&Range<usize>>,
        key: &str,
    ) -> Duration {
        let d = self.duration(value, default, span, key);
        if !range.contains(&d) {
            self.err(
                span,
                key,
                format!(
                    "{} is out of range {}–{}",
                    duration::format(d),
                    duration::format(*range.start()),
                    duration::format(*range.end())
                ),
            );
            return default;
        }
        d
    }
}

fn span_of<T>(s: &Option<Spanned<T>>) -> Option<Range<usize>> {
    s.as_ref().map(Spanned::span)
}

/// The identities of the blocks seen so far, with the block that names
/// each (FR-CFG-12: unique across uplinks, downlinks and overlays together).
#[derive(Default)]
struct Identities(Vec<(Identity, String)>);

impl Identities {
    /// Records `identity` for `owner` (`uplink[0]`), or says which block
    /// already uses it.
    fn claim(&mut self, identity: &Identity, owner: &str) -> Result<(), String> {
        if let Some((_, other)) = self.0.iter().find(|(i, _)| i == identity) {
            let what = match identity {
                Identity::Interface(_) => "interface",
                Identity::PermanentMac(_) => "permanent address",
            };
            return Err(format!("{what} {identity} is already named by {other}"));
        }
        self.0.push((identity.clone(), owner.to_owned()));
        Ok(())
    }
}

pub fn validate(text: &str, raw: raw::Config) -> Result<Checked, Vec<Diagnostic>> {
    let mut cx = Ctx {
        text,
        diags: Vec::new(),
    };
    let routing_span = span_of(&raw.routing);
    let routing = routing(&mut cx, raw.routing);
    let firewall_span = span_of(&raw.firewall);
    let firewall = firewall(&mut cx, raw.firewall);
    let host_mode = raw.downlink.is_empty();

    let mut seen = Identities::default();
    let mut downlinks = Vec::new();
    for (i, d) in raw.downlink.into_iter().enumerate() {
        let span = d.span();
        let d = d.into_inner();
        let key = format!("downlink[{i}]");
        if let Some(identity) = identity(&mut cx, &span, &key, d.interface, d.permanent_mac, &mut seen) {
            downlinks.push(Downlink {
                identity,
                offload: d.offload.unwrap_or(true),
            });
        }
    }

    let global_health = raw.health.as_ref().map(|h| (h.get_ref().clone(), h.span()));
    let mut uplinks: Vec<Uplink> = Vec::new();
    if raw.uplink.is_empty() {
        cx.err(None, "uplink", "at least one [[uplink]] is required");
    }
    let mut static_sources: Vec<(IpAddr, String)> = Vec::new();
    for (i, u) in raw.uplink.into_iter().enumerate() {
        let span = u.span();
        let u = u.into_inner();
        let key = format!("uplink[{i}]");
        if !valid_uplink_name(&u.name) {
            cx.err(
                Some(&span),
                format!("{key}.name"),
                format!("{:?} must match [a-z0-9_-]{{1,32}}", u.name),
            );
        } else if uplinks.iter().any(|o| o.name == u.name) {
            cx.err(
                Some(&span),
                format!("{key}.name"),
                format!("name {:?} is used by another uplink", u.name),
            );
        }
        let identity = identity(&mut cx, &span, &key, u.interface, u.permanent_mac, &mut seen);
        let priority = u
            .priority
            .map(|p| cx.int::<u16>(Some(p), 1, 1..=1000, Some(&span), &format!("{key}.priority")));
        let weight = cx.int::<u16>(u.weight, 1, 1..=256, Some(&span), &format!("{key}.weight"));
        if u.ipv4.is_none() && u.ipv6.is_none() {
            cx.err(
                Some(&span),
                &key,
                "add [uplink.ipv4] or [uplink.ipv6] (an empty table enables the family with automatic settings): an uplink needs at least one",
            );
        }
        let ipv4 = u
            .ipv4
            .map(|p| path(&mut cx, p, Family::V4, &format!("{key}.ipv4"), host_mode));
        let ipv6 = u
            .ipv6
            .map(|p| path(&mut cx, p, Family::V6, &format!("{key}.ipv6"), host_mode));
        for p in [&ipv4, &ipv6].into_iter().flatten() {
            if let AutoOr::Static(a) = p.source {
                if let Some((_, other)) = static_sources.iter().find(|(s, _)| *s == a) {
                    cx.err(
                        Some(&span),
                        format!("{key}.source"),
                        format!("static source {a} is also used by uplink {other:?}"),
                    );
                }
                static_sources.push((a, u.name.clone()));
            }
        }
        let (health_key, health_span, merged) = match &u.health {
            Some(h) => (
                format!("{key}.health"),
                Some(h.span()),
                merge_health(global_health.as_ref().map(|g| &g.0), Some(h.get_ref())),
            ),
            None => (
                "health".to_owned(),
                global_health.as_ref().map(|g| g.1.clone()),
                merge_health(global_health.as_ref().map(|g| &g.0), None),
            ),
        };
        let families: Vec<Family> = [(Family::V4, ipv4.is_some()), (Family::V6, ipv6.is_some())]
            .into_iter()
            .filter(|f| f.1)
            .map(|f| f.0)
            .collect();
        let health = health(&mut cx, &merged, &families, health_span.as_ref(), &health_key);
        if let Some(identity) = identity {
            uplinks.push(Uplink {
                description: u.description.unwrap_or_else(|| u.name.clone()),
                name: u.name,
                identity,
                priority,
                weight,
                ipv4,
                ipv6,
                offload: u.offload.unwrap_or(true),
                health,
            });
        }
    }
    // Problems found while merging the global health settings repeat for
    // every uplink without an override.
    cx.diags.sort();
    cx.diags.dedup();

    let overlays = overlays(&mut cx, raw.overlay, &mut seen);
    let strategies = strategies(&mut cx, raw.strategy, &uplinks, &overlays);
    let env = PolicyEnv {
        host_mode,
        downlinks: &downlinks,
        uplinks: &uplinks,
        overlays: &overlays,
        strategies: &strategies,
    };
    let mut policies: Vec<Policy> = Vec::new();
    for (i, p) in raw.policy.into_iter().enumerate() {
        let span = p.span();
        if let Some(p) = policy(&mut cx, p, i, &env) {
            if policies.iter().any(|o| o.name == p.name) {
                cx.err(
                    Some(&span),
                    format!("policy[{i}].name"),
                    format!("policy name {:?} is used more than once", p.name),
                );
            }
            policies.push(p);
        }
    }

    let notify = notify(&mut cx, raw.notify);
    let api = api(&mut cx, raw.api);
    let metrics_listen = raw.metrics.and_then(|m| {
        let span = m.span();
        m.into_inner().listen.and_then(|l| match l.parse::<SocketAddr>() {
            Ok(a) => Some(a),
            Err(_) => {
                cx.err(
                    Some(&span),
                    "metrics.listen",
                    format!("{l:?} is not a socket address such as 127.0.0.1:9750"),
                );
                None
            }
        })
    });
    let state_dir = match raw.state_dir {
        Some(s) => {
            let span = s.span();
            let p = s.into_inner();
            if !p.is_absolute() {
                cx.err(Some(&span), "state_dir", "must be an absolute path");
            } else if p.components().any(|c| c == std::path::Component::ParentDir) {
                // FR-CFG-5 checks a directory not created yet through the
                // existing one that will hold it, which `..` would escape.
                cx.err(Some(&span), "state_dir", "must not contain `..`");
            }
            p
        }
        None => PathBuf::from("/var/lib/polywan"),
    };

    let config = Config {
        routing,
        firewall,
        downlinks,
        uplinks,
        overlays,
        strategies,
        policies,
        notify,
        api,
        metrics_listen,
        state_dir,
        digest: String::new(),
    };
    across(&mut cx, &config, routing_span.as_ref(), firewall_span.as_ref());

    cx.diags.sort_by(|a, b| (a.line, &a.key).cmp(&(b.line, &b.key)));
    cx.diags.dedup();
    if cx.errors() == 0 {
        Ok(Checked {
            config,
            warnings: cx.diags,
        })
    } else {
        Err(cx.diags)
    }
}

/// The rules across keys that the per-table checks cannot see (§11.3).
fn across(cx: &mut Ctx, c: &Config, routing: Option<&Range<usize>>, firewall: Option<&Range<usize>>) {
    let r = &c.routing;
    let managed = c.firewall.mode == FirewallMode::Managed;
    // FR-CFG-11, FR-OFL-1: flow offload.
    if r.flow_offload == FlowOffload::On && !managed {
        cx.err(
            routing.or(firewall),
            "routing.flow_offload",
            "set flow_offload = \"auto\" or \"off\", or firewall.mode = \"managed\": \"on\" needs the managed firewall mode, since PolyWAN installs the offload in its own nftables table",
        );
    } else if r.flow_offload == FlowOffload::On && c.host_mode() {
        cx.push(
            routing,
            "routing.flow_offload",
            "flow_offload = \"on\" has no effect without [[downlink]]",
            "Remove flow_offload = \"on\", or add the [[downlink]] whose traffic PolyWAN should forward. Why: without downlinks PolyWAN runs in host mode, where no traffic is forwarded, so there is nothing to accelerate.",
            Code::FlowOffloadIgnored,
            CheckSeverity::Warning,
            Object::setting("routing.flow_offload"),
        );
    }
    // FR-CFG-16: the kill switch and its settings.
    if r.overlay_kill_switch && c.overlays.is_empty() {
        cx.err(
            routing,
            "routing.overlay_kill_switch",
            "declare the VPN interface with an [[overlay]] block, or remove overlay_kill_switch: the kill switch keeps traffic inside a declared overlay and needs at least one",
        );
    }
    let inactive = |cx: &mut Ctx, span: Option<&Range<usize>>, key: &str| {
        cx.push(
            span,
            key,
            format!("{key} has no effect while overlay_kill_switch is off"),
            format!(
                "Nothing to do if you plan to turn the kill switch on: {key} applies from then. Otherwise remove it. Why: it adjusts what the kill switch lets through, and the kill switch is off."
            ),
            Code::KillSwitchSettingInactive,
            CheckSeverity::Info,
            Object::setting(key),
        );
    };
    let local = "routing.overlay_kill_switch_allow_local_network";
    if r.overlay_kill_switch_allow_local_network {
        if !managed {
            cx.err(
                routing.or(firewall),
                local,
                "set firewall.mode = \"managed\", or remove overlay_kill_switch_allow_local_network: PolyWAN keeps the local networks in its own nftables table, which the external mode does not have",
            );
        } else if !r.overlay_kill_switch {
            inactive(cx, routing, local);
        }
    }
    for (i, o) in c.overlays.iter().enumerate() {
        if !o.bootstrap_dns {
            continue;
        }
        let key = format!("overlay[{i}].bootstrap_dns");
        if !managed {
            cx.err(
                firewall.or(routing),
                &key,
                "set firewall.mode = \"managed\", or remove bootstrap_dns: the bootstrap window is opened in PolyWAN's own nftables table, which the external mode does not have",
            );
        } else if !r.overlay_kill_switch {
            inactive(cx, None, &key);
        }
    }
    // FR-CFG-14: no line takes part in the default strategy.
    if !c.uplinks.is_empty() && c.uplinks.iter().all(|u| u.priority.is_none()) {
        cx.push(
            None,
            "uplink",
            "no line has a priority, so traffic that no policy or VPN route handles is refused",
            "Give priority = 1 to the lines that should carry the traffic that no policy or VPN route handles, the VPN's own connection included. Why: no line has a priority, so no line takes part in that fallback and such connections are refused.",
            Code::NoDefaultLines,
            CheckSeverity::Warning,
            Object::daemon(),
        );
    }
    // FR-CFG-14: strategies no policy names.
    for s in &c.strategies {
        let named = c
            .policies
            .iter()
            .any(|p| matches!(&p.selection, SelectionRef::Strategy(n) if *n == s.name));
        if !named {
            cx.push(
                None,
                format!("strategy {:?}", s.name),
                format!("strategy {:?} is not used by any policy", s.name),
                format!(
                    "Name it in a policy (strategy = {:?}) or remove it. Why: until a policy names it, it installs nothing.",
                    s.name
                ),
                Code::StrategyUnused,
                CheckSeverity::Warning,
                Object::new(ObjectKind::Strategy, &s.name),
            );
        }
    }
    // FR-CFG-12: an uplink named by the name systemd gives a USB device
    // after its address, an address the device chose itself (a phone's
    // tethering): the name changes when the address does.
    for u in &c.uplinks {
        if let Identity::Interface(name) = &u.identity
            && follows_chosen_address(name)
        {
            cx.push(
                None,
                format!("uplink {:?}", u.name),
                format!(
                    "uplink {} is identified by the name {name}, which follows the device's address",
                    u.name
                ),
                "Give the device a fixed name and write that name: \"polywan interfaces\" shows how while the device is plugged in. Why: the name contains an address the device chose itself, as a phone's USB tethering does; such a device may change its address when it restarts, and its name with it.",
                Code::InterfaceNameFollowsAddress,
                CheckSeverity::Info,
                Object::new(ObjectKind::Uplink, &u.name),
            );
        }
    }
    // FR-CFG-15: groups nested by their slices' names.
    let groups = c.groups();
    let slice_names: Vec<&str> = groups
        .iter()
        .filter_map(|g| match g {
            GroupKey::Unit(n) => n.strip_suffix(".slice"),
            _ => None,
        })
        .collect();
    for a in &slice_names {
        for b in &slice_names {
            if b.len() > a.len() && b.starts_with(a) && b.as_bytes()[a.len()] == b'-' {
                cx.err(
                    None,
                    "policy",
                    format!(
                        "unit {b}.slice is inside {a}.slice: two groups whose control groups are nested cannot both be selected; keep the policy for one of them"
                    ),
                );
            }
        }
    }
    // FR-GRP-1, FR-CFG-15: `user.slice` holds every user's session, and a
    // `unit` group takes precedence over `application` and launcher
    // groups inside its control group: beside it those policies can never
    // apply to a user's programs. The names establish it, offline too.
    let policy_of = |g: &GroupKey| c.policies.iter().find(|p| p.group().as_ref() == Some(g));
    if let Some(slice) = policy_of(&GroupKey::Unit("user.slice".into())) {
        for g in groups.iter().filter(|g| g.dynamic()) {
            let Some(p) = policy_of(g) else {
                continue;
            };
            let (reach, programs, effect) = match g {
                GroupKey::Application(id) => (
                    "can never apply",
                    id.clone(),
                    "the application is never attached to its group",
                ),
                _ => (
                    "can never apply in a user's session",
                    "the programs launched in the group".to_owned(),
                    "polywan launch refuses to start a program there (root's own launches, which run outside user.slice, still follow their policy)",
                ),
            };
            cx.push(
                None,
                "policy",
                format!(
                    "{} {reach}: user.slice, selected by {}, contains every user's applications and launches",
                    p.name, slice.name
                ),
                format!(
                    "Narrow or remove {:?}: to send the users' other traffic the same way, replace it with `user` policies placed after {:?}, which leave {programs} to this policy. Why: a policy on a slice applies to everything that runs inside it and takes precedence over application and launcher policies there, and user.slice holds every user's session, so {effect}.",
                    slice.name, p.name
                ),
                Code::GroupCoveredByUnit,
                CheckSeverity::Warning,
                Object::group(&g.to_string()),
            );
        }
    }
    // FR-CFG-17: capacity, without the reservations (offline).
    let paths = c.uplinks.len() + c.overlays.len();
    let local = c.policies.iter().filter(|p| p.scope == Scope::Local).count();
    for (n, max, key, kind, what) in [
        (
            paths,
            usize::from(NumberKind::Path.max()),
            "uplink",
            ObjectKind::Uplink,
            "uplinks and overlays, which share the path ids",
        ),
        (
            c.selections().len(),
            usize::from(NumberKind::Selection.max()),
            "policy",
            ObjectKind::Selection,
            "selections that policies name (strategies, and uplinks named by `uplink`)",
        ),
        (
            groups.len(),
            usize::from(NumberKind::Group.max()),
            "policy",
            ObjectKind::Group,
            "groups that policies form (units, applications and launchers)",
        ),
        (
            local,
            MAX_LOCAL_POLICIES,
            "policy",
            ObjectKind::Policy,
            "policies with scope = \"local\"",
        ),
    ] {
        capacity(cx, None, key, kind, n, max, what);
    }
}

/// `config_capacity` when `n` exceeds `max` (FR-CFG-17).
fn capacity(cx: &mut Ctx, span: Option<&Range<usize>>, key: &str, kind: ObjectKind, n: usize, max: usize, what: &str) {
    if n > max {
        cx.push(
            span,
            key,
            format!("{n} {what}: at most {max} are possible"),
            format!(
                "Remove {} of them from the configuration. Why: PolyWAN's marks and tables have room for {max} {what} at most.",
                n - max
            ),
            Code::ConfigCapacity,
            CheckSeverity::Error,
            Object::new(kind, kind.as_str()),
        );
    }
}

fn routing(cx: &mut Ctx, raw: Option<Spanned<raw::Routing>>) -> Routing {
    let span = span_of(&raw);
    let span = span.as_ref();
    let r = raw.map(Spanned::into_inner).unwrap_or_default();
    let table_base = cx.int::<u32>(
        r.table_base,
        1000,
        1..=4_294_967_294 - i64::from(Layout::TABLE_SPAN),
        span,
        "routing.table_base",
    );
    if Layout::tables_cover_reserved(table_base) {
        cx.err(
            span,
            "routing.table_base",
            format!(
                "tables {table_base}–{} include the reserved tables 253–255",
                table_base + Layout::TABLE_SPAN
            ),
        );
    }
    let rule_priority_base = cx.int::<u32>(
        r.rule_priority_base,
        1000,
        1..=i64::from(Layout::MAX_PRIORITY_BASE),
        span,
        "routing.rule_priority_base",
    );
    let route_protocol = cx.int::<u8>(r.route_protocol, 249, 5..=255, span, "routing.route_protocol");
    let fwmark_mask = match r.fwmark_mask {
        None => FwMask::DEFAULT,
        Some(v) => match u32::try_from(v).ok().and_then(FwMask::new) {
            Some(m) => m,
            None => {
                cx.err(
                    span,
                    "routing.fwmark_mask",
                    format!("{v:#x} is not exactly 8 contiguous bits"),
                );
                FwMask::DEFAULT
            }
        },
    };
    let mut discovery_tables = Vec::new();
    for t in r
        .discovery_tables
        .unwrap_or_else(|| vec![raw::TableRef::Name("main".into())])
    {
        let id = match t {
            raw::TableRef::Name(n) => match n.as_str() {
                "main" => Some(254),
                "default" => Some(253),
                _ => {
                    cx.err(
                        span,
                        "routing.discovery_tables",
                        format!("unknown table name {n:?} (use \"main\", \"default\" or a number)"),
                    );
                    None
                }
            },
            raw::TableRef::Id(n) => match u32::try_from(n) {
                Ok(n) if n >= 1 && n != 255 => Some(n),
                _ => {
                    cx.err(
                        span,
                        "routing.discovery_tables",
                        format!("{n} is not a usable table id"),
                    );
                    None
                }
            },
        };
        if let Some(id) = id {
            if (table_base..=table_base + 191).contains(&id) {
                cx.err(
                    span,
                    "routing.discovery_tables",
                    format!("table {id} is in PolyWAN's own range"),
                );
            } else if !discovery_tables.contains(&id) {
                discovery_tables.push(id);
            }
        }
    }
    let reconcile_interval = cx.duration_in(
        r.reconcile_interval.as_deref(),
        Duration::from_secs(60),
        Duration::from_secs(10)..=Duration::from_secs(3600),
        span,
        "routing.reconcile_interval",
    );
    Routing {
        table_base,
        rule_priority_base,
        route_protocol,
        fwmark_mask,
        all_down_policy: r.all_down_policy.unwrap_or(AllDownPolicy::Ready),
        discovery_tables,
        manage_sysctls: r.manage_sysctls.unwrap_or(true),
        arp_interfaces: r.arp_interfaces.unwrap_or(ArpInterfaces::Uplinks),
        multipath_hash: r.multipath_hash.unwrap_or(MultipathHash::Addresses),
        flow_offload: r.flow_offload.unwrap_or(FlowOffload::Auto),
        udp_recovery: r.udp_recovery.unwrap_or(true),
        overlay_kill_switch: r.overlay_kill_switch.unwrap_or(false),
        overlay_kill_switch_allow_local_network: r.overlay_kill_switch_allow_local_network.unwrap_or(false),
        reconcile_interval,
        on_shutdown: r.on_shutdown.unwrap_or(OnShutdown::Keep),
    }
}

fn firewall(cx: &mut Ctx, raw: Option<Spanned<raw::Firewall>>) -> Firewall {
    let span = span_of(&raw);
    let span = span.as_ref();
    let f = raw.map(Spanned::into_inner).unwrap_or_default();
    let nat_priority = cx.int::<i32>(f.nat_priority, 100, -149..=400, span, "firewall.nat_priority");
    let nft_path = f.nft_path.unwrap_or_else(|| PathBuf::from(DEFAULT_NFT));
    if !nft_path.is_absolute() {
        cx.err(span, "firewall.nft_path", "must be an absolute path");
    }
    Firewall {
        mode: f.mode.unwrap_or(FirewallMode::Managed),
        nat_priority,
        nft_path,
    }
}

/// `permanent_mac`: six colon-separated pairs of hexadecimal digits,
/// case-insensitive, not all zero (FR-CFG-12).
pub fn parse_mac(text: &str) -> Result<MacAddr, String> {
    let bad = || format!("{text:?} is not a hardware address such as 3c:ec:ef:10:20:30");
    let mut out = [0u8; 6];
    let mut parts = text.split(':');
    for b in &mut out {
        let p = parts.next().ok_or_else(bad)?;
        if p.len() != 2 || !p.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(bad());
        }
        *b = u8::from_str_radix(p, 16).map_err(|_| bad())?;
    }
    if parts.next().is_some() {
        return Err(bad());
    }
    if out == [0; 6] {
        return Err(format!(
            "{text:?} is all zero, which no device has as its permanent address: identify the device with interface"
        ));
    }
    Ok(MacAddr(out))
}

/// An uplink's or a downlink's identity: exactly one of `interface` and
/// `permanent_mac`, unique across the blocks (FR-CFG-12).
fn identity(
    cx: &mut Ctx,
    span: &Range<usize>,
    key: &str,
    interface: Option<String>,
    permanent_mac: Option<String>,
    seen: &mut Identities,
) -> Option<Identity> {
    let identity = match (interface, permanent_mac) {
        (Some(_), Some(_)) => {
            cx.err(Some(span), key, "write either interface or permanent_mac, not both");
            return None;
        }
        (None, None) => {
            cx.err(
                Some(span),
                key,
                "add interface = \"NAME\", or permanent_mac = \"ADDRESS\" for a device with a permanent hardware address",
            );
            return None;
        }
        (Some(name), None) => match check_interface_name(&name) {
            Ok(()) => Identity::Interface(name),
            Err(e) => {
                cx.err(Some(span), format!("{key}.interface"), e);
                return None;
            }
        },
        (None, Some(text)) => match parse_mac(&text) {
            Ok(m) => Identity::PermanentMac(m),
            Err(e) => {
                cx.err(Some(span), format!("{key}.permanent_mac"), e);
                return None;
            }
        },
    };
    if let Err(e) = seen.claim(&identity, key) {
        cx.err(Some(span), format!("{key}.{}", identity.key()), e);
        return None;
    }
    Some(identity)
}

fn path(cx: &mut Ctx, raw: Spanned<raw::Path>, family: Family, key: &str, host_mode: bool) -> PathSettings {
    let span = raw.span();
    let p = raw.into_inner();
    let addr = |cx: &mut Ctx, value: Option<String>, what: &str| -> AutoOr<IpAddr> {
        match value.as_deref() {
            None | Some("auto") => AutoOr::Auto,
            Some(text) => match text.parse::<IpAddr>() {
                Ok(a) if Family::of(a) == family => AutoOr::Static(a),
                Ok(_) => {
                    cx.err(
                        Some(&span),
                        format!("{key}.{what}"),
                        format!("{text} is not an {family} address"),
                    );
                    AutoOr::Auto
                }
                Err(_) => {
                    cx.err(
                        Some(&span),
                        format!("{key}.{what}"),
                        format!("{text:?} is neither \"auto\" nor an address"),
                    );
                    AutoOr::Auto
                }
            },
        }
    };
    let source = addr(cx, p.source, "source");
    let gateway = addr(cx, p.gateway, "gateway");
    if let AutoOr::Static(a) = source
        && !is_usable_source(a)
    {
        cx.err(
            Some(&span),
            format!("{key}.source"),
            format!("{a} cannot be a source address"),
        );
    }
    let gateway_onlink = p.gateway_onlink.unwrap_or(false);
    if gateway_onlink && gateway == AutoOr::Auto {
        cx.err(
            Some(&span),
            format!("{key}.gateway_onlink"),
            "requires a static gateway",
        );
    }
    let nat = match (p.nat, family) {
        (Some(_), _) if host_mode => {
            cx.err(
                Some(&span),
                format!("{key}.nat"),
                "remove nat: without [[downlink]] (host mode) PolyWAN routes only this machine's own connections and translates nothing; declare a [[downlink]] to forward and translate a network's traffic",
            );
            None
        }
        (None, _) if host_mode => None,
        (Some(n), _) => Some(n),
        (None, Family::V4) => Some(Nat::Masquerade),
        (None, Family::V6) => {
            cx.err(
                Some(&span),
                format!("{key}.nat"),
                "must be set explicitly for IPv6 (\"masquerade\", \"snat\" or \"none\")",
            );
            None
        }
    };
    if nat == Some(Nat::Snat) && source == AutoOr::Auto {
        cx.err(
            Some(&span),
            format!("{key}.source"),
            "nat = \"snat\" requires a static source address",
        );
    }
    PathSettings {
        source,
        gateway,
        gateway_onlink,
        nat,
    }
}

fn merge_health(global: Option<&raw::Health>, local: Option<&raw::Health>) -> raw::Health {
    let g = global.cloned().unwrap_or_default();
    let Some(l) = local else { return g };
    let l = l.clone();
    let gq = g.quality.unwrap_or_default();
    let quality = l.quality.map(|lq| raw::Quality {
        max_rtt: lq.max_rtt.or(gq.max_rtt.clone()),
        max_jitter: lq.max_jitter.or(gq.max_jitter.clone()),
        max_loss: lq.max_loss.or(gq.max_loss),
    });
    raw::Health {
        interval: l.interval.or(g.interval),
        standby_interval: l.standby_interval.or(g.standby_interval),
        timeout: l.timeout.or(g.timeout),
        attempts: l.attempts.or(g.attempts),
        required_reachable: l.required_reachable.or(g.required_reachable),
        fall: l.fall.or(g.fall),
        rise: l.rise.or(g.rise),
        ipv4: l.ipv4.or(g.ipv4),
        ipv6: l.ipv6.or(g.ipv6),
        quality: quality.or(Some(gq)),
        quality_window: l.quality_window.or(g.quality_window),
        quality_min_samples: l.quality_min_samples.or(g.quality_min_samples),
    }
}

fn health(cx: &mut Ctx, h: &raw::Health, families: &[Family], span: Option<&Range<usize>>, key: &str) -> Health {
    let k = |s: &str| format!("{key}.{s}");
    let interval = cx.duration_in(
        h.interval.as_deref(),
        Duration::from_secs(5),
        Duration::from_secs(1)..=Duration::from_secs(300),
        span,
        &k("interval"),
    );
    // §11.2: from `interval` to 1 h, on the uplink's effective values.
    let standby_interval = cx.duration(
        h.standby_interval.as_deref(),
        Duration::from_secs(60),
        span,
        &k("standby_interval"),
    );
    if standby_interval > Duration::from_secs(3600) {
        cx.err(
            span,
            k("standby_interval"),
            format!(
                "{} is longer than 1h, the longest standby interval",
                duration::format(standby_interval)
            ),
        );
    } else if standby_interval < interval {
        cx.err(
            span,
            k("standby_interval"),
            format!(
                "standby_interval ({}) is shorter than interval ({}): standby paths cannot be probed more often than the paths in use; raise standby_interval or lower interval (§5.2)",
                duration::format(standby_interval),
                duration::format(interval)
            ),
        );
    }
    let timeout = cx.duration(h.timeout.as_deref(), Duration::from_secs(1), span, &k("timeout"));
    if timeout.is_zero() {
        cx.err(span, k("timeout"), "must be greater than zero");
    }
    let attempts = cx.int::<u8>(h.attempts, 2, 1..=5, span, &k("attempts"));
    if timeout.checked_mul(u32::from(attempts)).is_none_or(|t| t >= interval) {
        cx.err(
            span,
            k("timeout"),
            format!(
                "timeout × attempts ({} × {attempts}) must be shorter than interval ({})",
                duration::format(timeout),
                duration::format(interval)
            ),
        );
    }
    let fall = cx.int::<u8>(h.fall, 2, 1..=20, span, &k("fall"));
    let rise = cx.int::<u8>(h.rise, 3, 1..=20, span, &k("rise"));
    let mut spelled = BTreeMap::new();
    let mut targets = |cx: &mut Ctx, family: Family| -> Vec<Target> {
        let list: Vec<String> = match family {
            Family::V4 => h.ipv4.as_ref().map(|t| t.targets.clone()),
            Family::V6 => h.ipv6.as_ref().map(|t| t.targets.clone()),
        }
        .unwrap_or_else(|| {
            let d = if family == Family::V4 {
                DEFAULT_TARGETS_V4
            } else {
                DEFAULT_TARGETS_V6
            };
            d.iter().map(|s| (*s).to_owned()).collect()
        });
        let key = format!("{key}.{family}.targets");
        let mut out: Vec<Target> = Vec::new();
        for text in &list {
            match parse_target(text) {
                Ok(t) if Family::of(t.addr()) != family => {
                    cx.err(span, &key, format!("{text:?} is not an {family} target"))
                }
                Ok(t) if !is_global_unicast(t.addr()) => {
                    cx.err(span, &key, format!("{text:?}: the address is not global unicast"))
                }
                Ok(t) if out.contains(&t) => cx.err(span, &key, format!("{text:?} is listed more than once")),
                Ok(t) => {
                    out.push(t);
                    spelled.insert(t, text.clone());
                }
                Err(e) => cx.err(span, &key, e),
            }
        }
        if out.is_empty() && families.contains(&family) {
            cx.err(span, &key, "at least one target is required");
        }
        out
    };
    let targets_v4 = targets(cx, Family::V4);
    let targets_v6 = targets(cx, Family::V6);
    // The family with the fewest targets bounds the samples a window holds.
    let max_targets = families
        .iter()
        .map(|f| {
            (
                distinct_addresses(if *f == Family::V4 { &targets_v4 } else { &targets_v6 }),
                *f,
            )
        })
        .min();
    let required_reachable = cx.int::<u8>(h.required_reachable, 2, 1..=255, span, &k("required_reachable"));
    for f in families {
        let n = distinct_addresses(if *f == Family::V4 { &targets_v4 } else { &targets_v6 });
        if n > 0 && usize::from(required_reachable) > n {
            cx.err(
                span,
                k("required_reachable"),
                format!("{required_reachable} exceeds the {n} distinct {f} targets"),
            );
        }
    }
    let q = h.quality.clone().unwrap_or_default();
    let quality = Quality {
        max_rtt: q
            .max_rtt
            .as_deref()
            .map(|t| cx.duration(Some(t), Duration::ZERO, span, &k("quality.max_rtt"))),
        max_jitter: q
            .max_jitter
            .as_deref()
            .map(|t| cx.duration(Some(t), Duration::ZERO, span, &k("quality.max_jitter"))),
        max_loss: q.max_loss,
    };
    if let Some(l) = quality.max_loss
        && !(0.0..=1.0).contains(&l)
    {
        cx.err(span, k("quality.max_loss"), format!("{l} is out of range 0–1"));
    }
    let quality_window = cx.int::<u8>(h.quality_window, 6, 2..=100, span, &k("quality_window"));
    let quality_min_samples = cx.int::<u16>(h.quality_min_samples, 10, 1..=10_000, span, &k("quality_min_samples"));
    // FR-PROBE-5: with a loss gate the window must be able to hold the
    // samples; its capacity uses the smallest target list.
    if let Some((n, family)) = max_targets
        && quality.max_loss.is_some()
    {
        let capacity = n * usize::from(quality_window);
        if usize::from(quality_min_samples) > capacity {
            cx.err(
                span,
                k("quality_min_samples"),
                format!(
                    "{quality_min_samples} exceeds the {n} distinct {family} targets × quality_window ({capacity}), which a loss gate needs"
                ),
            );
        }
    }
    Health {
        interval,
        standby_interval,
        timeout,
        attempts,
        required_reachable,
        fall,
        rise,
        targets_v4,
        targets_v6,
        spelled,
        quality,
        quality_window,
        quality_min_samples,
    }
}

fn distinct_addresses(targets: &[Target]) -> usize {
    targets.iter().map(Target::addr).collect::<BTreeSet<_>>().len()
}

/// `icmp:ADDRESS`, `tcp:IPV4:PORT` or `tcp:[IPV6]:PORT` (FR-PROBE-2).
pub fn parse_target(text: &str) -> Result<Target, String> {
    let bad = || format!("{text:?} is not a target (icmp:ADDRESS, tcp:IPV4:PORT or tcp:[IPV6]:PORT)");
    if let Some(a) = text.strip_prefix("icmp:") {
        return a.parse::<IpAddr>().map(Target::Icmp).map_err(|_| bad());
    }
    if let Some(s) = text.strip_prefix("tcp:") {
        let sa = s.parse::<SocketAddr>().map_err(|_| bad())?;
        if sa.port() == 0 {
            return Err(format!("{text:?}: port 0 is not valid"));
        }
        return Ok(Target::Tcp(sa));
    }
    Err(bad())
}

/// `[[overlay]]` blocks (FR-CFG-16, FR-CFG-17).
fn overlays(cx: &mut Ctx, raw: Vec<Spanned<raw::Overlay>>, seen: &mut Identities) -> Vec<Overlay> {
    capacity(
        cx,
        raw.get(MAX_OVERLAYS).map(Spanned::span).as_ref(),
        "overlay",
        ObjectKind::Overlay,
        raw.len(),
        MAX_OVERLAYS,
        "overlays",
    );
    let mut out = Vec::new();
    for (i, o) in raw.into_iter().enumerate() {
        let span = o.span();
        let o = o.into_inner();
        let key = format!("overlay[{i}].interface");
        if let Err(e) = check_interface_name(&o.interface) {
            cx.err(Some(&span), &key, e);
            continue;
        }
        let identity = Identity::Interface(o.interface.clone());
        if let Err(e) = seen.claim(&identity, &format!("overlay[{i}]")) {
            cx.err(
                Some(&span),
                &key,
                format!("{e}: an overlay is a VPN interface of its own, never an uplink's or a downlink's"),
            );
            continue;
        }
        out.push(Overlay {
            interface: o.interface,
            bootstrap_dns: o.bootstrap_dns.unwrap_or(false),
        });
    }
    out
}

/// `[[strategy]]` blocks (FR-CFG-14).
fn strategies(
    cx: &mut Ctx,
    raw: Vec<Spanned<raw::Strategy>>,
    uplinks: &[Uplink],
    overlays: &[Overlay],
) -> Vec<Strategy> {
    let mut out: Vec<Strategy> = Vec::new();
    for (i, s) in raw.into_iter().enumerate() {
        let span = s.span();
        let s = s.into_inner();
        let key = format!("strategy[{i}]");
        let before = cx.errors();
        if !valid_uplink_name(&s.name) {
            cx.err(
                Some(&span),
                format!("{key}.name"),
                format!("{:?} must match [a-z0-9_-]{{1,32}}", s.name),
            );
        } else if out.iter().any(|o| o.name == s.name) {
            cx.err(
                Some(&span),
                format!("{key}.name"),
                format!("name {:?} is used by another strategy", s.name),
            );
        }
        let tiers_key = format!("{key}.tiers");
        if s.tiers.is_empty() {
            cx.err(
                Some(&span),
                &tiers_key,
                "at least one tier is required, such as tiers = [[\"fiber\"]]",
            );
        }
        let mut named: Vec<&str> = Vec::new();
        for (t, tier) in s.tiers.iter().enumerate() {
            if tier.is_empty() {
                cx.err(
                    Some(&span),
                    &tiers_key,
                    format!("tier {} is empty: every tier names at least one uplink", t + 1),
                );
            }
            for name in tier {
                if uplinks.iter().any(|u| u.name == *name) {
                    if named.contains(&name.as_str()) {
                        cx.err(
                            Some(&span),
                            &tiers_key,
                            format!(
                                "uplink {name:?} appears more than once: each uplink can be in one tier of a strategy"
                            ),
                        );
                    }
                    named.push(name);
                } else if overlays.iter().any(|o| o.interface == *name) {
                    cx.err(
                        Some(&span),
                        &tiers_key,
                        format!(
                            "{name:?} is an overlay's interface: a VPN cannot be a tier of a strategy, whose tiers are uplinks; the default stage uses the overlays"
                        ),
                    );
                } else {
                    cx.err(Some(&span), &tiers_key, format!("no uplink is named {name:?}"));
                }
            }
        }
        if cx.errors() == before {
            out.push(Strategy {
                name: s.name,
                tiers: s.tiers,
                last_resort: s.last_resort.unwrap_or(LastResort::Default),
            });
        }
    }
    out
}

/// What a policy may refer to.
struct PolicyEnv<'a> {
    host_mode: bool,
    downlinks: &'a [Downlink],
    uplinks: &'a [Uplink],
    overlays: &'a [Overlay],
    strategies: &'a [Strategy],
}

fn policy(cx: &mut Ctx, raw: Spanned<raw::Policy>, i: usize, env: &PolicyEnv) -> Option<Policy> {
    let span = raw.span();
    let s = Some(&span);
    let p = raw.into_inner();
    let key = format!("policy[{i}]");
    let k = |what: &str| format!("{key}.{what}");
    let before = cx.errors();
    let scope = p.scope.unwrap_or(Scope::Forwarded);

    // Who selectors (FR-CFG-15).
    let mut whos: Vec<(&str, Who)> = Vec::new();
    if let Some(u) = p.user {
        match u {
            raw::UserRef::Uid(n) => match u32::try_from(n) {
                Ok(uid) if uid <= 4_294_967_294 => whos.push(("user", Who::User(User::Uid(uid)))),
                _ => cx.err(s, k("user"), format!("{n} is out of range 0–4294967294")),
            },
            raw::UserRef::Name(n) => match check_account_name(&n) {
                Ok(()) => whos.push(("user", Who::User(User::Name(n)))),
                Err(e) => cx.err(s, k("user"), e),
            },
        }
    }
    if let Some(u) = p.unit {
        match check_unit(&u) {
            Ok(()) => whos.push(("unit", Who::Unit(u))),
            Err(e) => cx.err(s, k("unit"), e),
        }
    }
    if let Some(a) = p.application {
        if !crate::groups::apps::selectable(&a) {
            cx.err(
                s,
                k("application"),
                format!(
                    "{a:?} is not an application id such as \"org.chromium.Chromium\" (polywan applications lists them)"
                ),
            );
        } else {
            whos.push(("application", Who::Application(a)));
        }
    }
    if let Some(l) = p.launcher {
        if valid_uplink_name(&l) {
            whos.push(("launcher", Who::Launcher(l)));
        } else {
            cx.err(s, k("launcher"), format!("{l:?} must match [a-z0-9_-]{{1,32}}"));
        }
    }
    let who = match scope {
        Scope::Forwarded => {
            if env.host_mode {
                cx.err(
                    s,
                    k("scope"),
                    "write scope = \"local\": without [[downlink]] (host mode) no traffic is forwarded, so a forwarded policy could match nothing; a local policy selects this machine's own connections",
                );
            }
            if let Some((name, _)) = whos.first() {
                cx.err(
                    s,
                    k(name),
                    format!(
                        "add scope = \"local\": {name} selects this machine's own connections, and a policy without scope is a forwarded one"
                    ),
                );
            }
            None
        }
        Scope::Local => {
            for (what, value) in [
                ("source", p.source.is_some()),
                ("input_interface", p.input_interface.is_some()),
            ] {
                if value {
                    cx.err(
                        s,
                        k(what),
                        format!(
                            "remove {what}: it selects forwarded connections, and a local policy selects by user, unit, application or launcher"
                        ),
                    );
                }
            }
            match whos.len() {
                0 => {
                    cx.err(
                        s,
                        &key,
                        "add one of user, unit, application or launcher: a local policy selects whose connections it routes",
                    );
                    None
                }
                1 => whos.pop().map(|(_, w)| w),
                _ => {
                    let names: Vec<&str> = whos.iter().map(|(n, _)| *n).collect();
                    cx.err(
                        s,
                        &key,
                        format!(
                            "keep one of {}: a local policy has exactly one of user, unit, application and launcher; write one policy per selector",
                            names.join(", ")
                        ),
                    );
                    None
                }
            }
        }
    };

    // The downlink a forwarded policy names (FR-CFG-12).
    let input_interface = match (&p.input_interface, scope) {
        (Some(text), Scope::Forwarded) => {
            let wanted = parse_mac(text).ok();
            let found = env.downlinks.iter().find(|d| match &d.identity {
                Identity::Interface(n) => n == text,
                Identity::PermanentMac(m) => Some(*m) == wanted,
            });
            match found {
                Some(d) => Some(d.identity.clone()),
                None => {
                    cx.err(
                        s,
                        k("input_interface"),
                        format!("{text:?} is not a downlink: write a [[downlink]]'s interface or permanent_mac value"),
                    );
                    None
                }
            }
        }
        _ => None,
    };

    // Prefixes, protocol and the family they imply (FR-CFG-13).
    let prefix = |cx: &mut Ctx, v: &Option<String>, what: &str| -> Option<IpNet> {
        let text = v.as_deref()?;
        let net = text
            .parse::<IpNet>()
            .or_else(|_| text.parse::<IpAddr>().map(IpNet::from));
        match net {
            Ok(n) => Some(n.trunc()),
            Err(_) => {
                cx.err(s, k(what), format!("{text:?} is not a prefix"));
                None
            }
        }
    };
    let source = if scope == Scope::Forwarded {
        prefix(cx, &p.source, "source")
    } else {
        None
    };
    let destination = prefix(cx, &p.destination, "destination");
    let mut implied: Vec<(Family, String)> = Vec::new();
    if let Some(n) = source {
        implied.push((Family::of(n.addr()), format!("source {n}")));
    }
    if let Some(n) = destination {
        implied.push((Family::of(n.addr()), format!("destination {n}")));
    }
    match p.protocol {
        Some(Protocol::Icmp) => implied.push((Family::V4, "protocol \"icmp\"".into())),
        Some(Protocol::Icmpv6) => implied.push((Family::V6, "protocol \"icmpv6\"".into())),
        _ => {}
    }
    let explicit = p.family.map(|f| match f {
        raw::PolicyFamily::Ipv4 => Family::V4,
        raw::PolicyFamily::Ipv6 => Family::V6,
    });
    let mut family = explicit;
    for (f, why) in &implied {
        match family {
            Some(g) if g != *f => {
                let first = implied.iter().find(|(x, _)| *x == g).map(|(_, w)| w.clone());
                let theirs = match (explicit, first) {
                    (Some(_), _) => format!("family = \"{g}\""),
                    (None, Some(w)) => w,
                    (None, None) => g.to_string(),
                };
                cx.err(
                    s,
                    &key,
                    format!(
                        "{why} is {f} but {theirs} is {g}: a policy's selectors must agree on one family; write two policies, one per family"
                    ),
                );
                break;
            }
            Some(_) => {}
            None => family = Some(*f),
        }
    }

    let destination_port = p.destination_port.as_ref().and_then(|spec| {
        if !matches!(p.protocol, Some(Protocol::Tcp | Protocol::Udp | Protocol::Sctp)) {
            cx.err(
                s,
                k("destination_port"),
                "add protocol = \"tcp\", \"udp\" or \"sctp\": ports exist only for these protocols",
            );
            return None;
        }
        let range = match spec {
            raw::PortSpec::Port(n) => Some((*n, *n)),
            raw::PortSpec::Range(r) => r
                .split_once('-')
                .and_then(|(a, b)| Some((a.trim().parse::<i64>().ok()?, b.trim().parse::<i64>().ok()?))),
        };
        match range {
            Some((a, b)) if (1..=65535).contains(&a) && (1..=65535).contains(&b) && a <= b => {
                Some((a as u16, b as u16))
            }
            _ => {
                cx.err(
                    s,
                    k("destination_port"),
                    "must be a port 1–65535 or a range \"A-B\" with A ≤ B",
                );
                None
            }
        }
    });

    // The selection (FR-CFG-14).
    let selection = match (p.uplink, p.strategy) {
        (Some(_), Some(_)) => {
            cx.err(
                s,
                &key,
                "keep one of uplink and strategy: a policy sends its connections to one selection",
            );
            None
        }
        (None, None) => {
            cx.err(
                s,
                &key,
                "add uplink = \"NAME\" or strategy = \"NAME\": a policy says where its connections go",
            );
            None
        }
        (Some(name), None) => {
            if env.uplinks.iter().any(|u| u.name == name) {
                Some(SelectionRef::Uplink {
                    name,
                    fallback: p.fallback.unwrap_or(Fallback::Balance),
                })
            } else {
                let hint = if env.overlays.iter().any(|o| o.interface == name) {
                    ": it is an overlay's interface, and a policy sends connections to uplinks; the default stage uses the overlays"
                } else {
                    ""
                };
                cx.err(s, k("uplink"), format!("no uplink is named {name:?}{hint}"));
                None
            }
        }
        (None, Some(name)) => {
            if p.fallback.is_some() {
                cx.err(
                    s,
                    k("fallback"),
                    "remove fallback, which applies only with uplink: a strategy's last_resort says what its connections get when no tier is healthy",
                );
            }
            if env.strategies.iter().any(|x| x.name == name) {
                Some(SelectionRef::Strategy(name))
            } else {
                cx.err(s, k("strategy"), format!("no strategy is named {name:?}"));
                None
            }
        }
    };

    // FR-CFG-13: an explicit family needs a member that enables it.
    if let (Some(f), Some(sel)) = (explicit, &selection) {
        let names = sel.names(env.strategies);
        let enabled = env
            .uplinks
            .iter()
            .any(|u| names.contains(&u.name.as_str()) && u.path(f).is_some());
        if !enabled {
            cx.err(
                s,
                k("family"),
                format!(
                    "no uplink of the policy's selection enables {f}: add [uplink.{f}] to one of them, or change family"
                ),
            );
        }
    }

    if cx.errors() != before {
        return None;
    }
    Some(Policy {
        name: p.name,
        scope,
        family,
        input_interface,
        source,
        destination,
        protocol: p.protocol,
        destination_port,
        who,
        selection: selection?,
    })
}

/// A unit a local policy may select (FR-CFG-15): a system service
/// (`NAME.service`, `NAME@INSTANCE.service`) or a slice (`NAME.slice`);
/// never a template, a glob, another unit type, PolyWAN's own unit or the
/// root slice. Aliases, user units and the slices that contain PolyWAN's
/// unit need the system manager, online.
pub fn check_unit(name: &str) -> Result<(), String> {
    if name.contains(['*', '?', '[', ']']) {
        return Err(format!(
            "{name:?} is a pattern: name one unit, and write one policy per unit"
        ));
    }
    let ok_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '.' | '-' | '@' | '\\');
    if name.is_empty() || name.len() > 255 || !name.chars().all(ok_char) {
        return Err(format!("{name:?} is not a systemd unit name"));
    }
    if name == OWN_UNIT {
        return Err(
            "PolyWAN's own unit cannot be selected: its connections are PolyWAN's probes and need no policy".into(),
        );
    }
    if name == "-.slice" {
        return Err("-.slice is the root slice, which holds every unit: select a service or a narrower slice".into());
    }
    if let Some(base) = name.strip_suffix(".service") {
        if base.is_empty() || base.starts_with('@') {
            return Err(format!("{name:?} is not a systemd unit name"));
        }
        if base.ends_with('@') {
            return Err(format!(
                "{name:?} is a template: name an instance, such as {}INSTANCE.service",
                base
            ));
        }
        return Ok(());
    }
    if let Some(base) = name.strip_suffix(".slice") {
        if base.is_empty() || base.contains('@') {
            return Err(format!("{name:?} is not a slice name"));
        }
        return Ok(());
    }
    Err(format!(
        "{name:?} is neither a service nor a slice: unit selects a system service (NAME.service) or a slice (NAME.slice); user units are selected with application or launcher"
    ))
}

fn notify(cx: &mut Ctx, raw: Option<Spanned<raw::Notify>>) -> Notify {
    let Some(raw) = raw else {
        return Notify {
            coalesce: Duration::from_secs(30),
            email: None,
            hooks: Vec::new(),
            hook_user: "nobody".into(),
        };
    };
    let span = raw.span();
    let n = raw.into_inner();
    let coalesce = cx.duration(
        n.coalesce.as_deref(),
        Duration::from_secs(30),
        Some(&span),
        "notify.coalesce",
    );
    let email = n.email.map(|e| {
        let span = e.span();
        let e = e.into_inner();
        let max_per_hour = cx.int::<u32>(e.max_per_hour, 20, 1..=10_000, Some(&span), "notify.email.max_per_hour");
        if let Err(m) = check_mailbox(&e.from) {
            cx.err(Some(&span), "notify.email.from", m);
        }
        if e.to.is_empty() {
            cx.err(Some(&span), "notify.email.to", "at least one recipient is required");
        }
        for (i, to) in e.to.iter().enumerate() {
            if let Err(m) = check_mailbox(to) {
                cx.err(Some(&span), format!("notify.email.to[{i}]"), m);
            }
        }
        let sendmail = e.sendmail.unwrap_or_else(|| PathBuf::from(DEFAULT_SENDMAIL));
        if !sendmail.is_absolute() {
            cx.err(
                Some(&span),
                "notify.email.sendmail",
                "must be an absolute path, without arguments",
            );
        }
        let events = match e.events {
            Some(list) => {
                check_events(cx, &list, Some(&span), "notify.email.events");
                let mut unique: Vec<String> = Vec::new();
                for ev in list {
                    if !unique.contains(&ev) {
                        unique.push(ev);
                    }
                }
                unique
            }
            None => DEFAULT_EMAIL_EVENTS.iter().map(|e| (*e).to_owned()).collect(),
        };
        Email {
            from: e.from,
            to: e.to,
            sendmail,
            max_per_hour,
            events,
        }
    });
    let hooks = n
        .hook
        .into_iter()
        .enumerate()
        .map(|(i, h)| {
            let span = h.span();
            let h = h.into_inner();
            let key = format!("notify.hook[{i}]");
            match h.command.first() {
                Some(exe) if Path::new(exe).is_absolute() => {}
                _ => cx.err(
                    Some(&span),
                    format!("{key}.command"),
                    "the first element must be an absolute executable path",
                ),
            }
            if let Some(list) = &h.events {
                check_events(cx, list, Some(&span), &format!("{key}.events"));
            }
            let timeout = cx.duration(
                h.timeout.as_deref(),
                Duration::from_secs(10),
                Some(&span),
                &format!("{key}.timeout"),
            );
            if timeout.is_zero() {
                cx.err(Some(&span), format!("{key}.timeout"), "must be greater than zero");
            }
            Hook {
                command: h.command,
                events: h.events,
                timeout,
            }
        })
        .collect();
    let hook_user = n.hook_user.unwrap_or_else(|| "nobody".into());
    if let Err(m) = check_account_name(&hook_user) {
        cx.err(Some(&span), "notify.hook_user", m);
    }
    Notify {
        coalesce,
        email,
        hooks,
        hook_user,
    }
}

/// An explicit event filter: non-empty, FR-EV-1 types only.
fn check_events(cx: &mut Ctx, list: &[String], span: Option<&Range<usize>>, key: &str) {
    if list.is_empty() {
        cx.err(span, key, "must not be empty (omit it for the default selection)");
    }
    for ev in list {
        if !EventType::ALL.iter().any(|t| t.as_str() == ev) {
            cx.err(span, key, format!("unknown event type {ev:?}"));
        }
    }
}

fn api(cx: &mut Ctx, raw: Option<Spanned<raw::Api>>) -> Api {
    let span = span_of(&raw);
    let span = span.as_ref();
    let a = raw.map(Spanned::into_inner).unwrap_or_default();
    let socket = a.socket.unwrap_or_else(|| PathBuf::from(DEFAULT_API_SOCKET));
    if let Err(m) = check_socket_path(&socket) {
        cx.err(span, "api.socket", m);
    }
    let status_socket = match a.status_socket {
        None => Some(PathBuf::from(DEFAULT_STATUS_SOCKET)),
        Some(p) if p.as_os_str().is_empty() => None,
        Some(p) => Some(p),
    };
    if let Some(p) = &status_socket {
        if let Err(m) = check_socket_path(p) {
            cx.err(span, "api.status_socket", m);
        } else if *p == socket {
            cx.err(span, "api.status_socket", "must be distinct from api.socket");
        }
    }
    let group = a.group.unwrap_or_else(|| "polywan".into());
    if let Err(m) = check_account_name(&group) {
        cx.err(span, "api.group", m);
    }
    if let Some(g) = &a.status_group
        && let Err(m) = check_account_name(g)
    {
        cx.err(span, "api.status_group", m);
    }
    Api {
        socket,
        group,
        status_socket,
        status_group: a.status_group,
    }
}

/// Longest Unix socket path: `sun_path` holds 108 bytes with the
/// terminating NUL.
const SUN_PATH_MAX: usize = 107;

/// FR-API-1: an absolute socket path within the `sun_path` limit, also
/// while it is being set up (no transiently permissive socket), without `.` or `..` components, so that two
/// paths are distinct exactly when their components differ.
pub fn check_socket_path(path: &Path) -> Result<(), String> {
    use std::path::Component;
    if !path.is_absolute() {
        return Err("must be an absolute path".into());
    }
    if path
        .components()
        .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
        || path.as_os_str().as_encoded_bytes().ends_with(b"/")
    {
        return Err("must name a file, without \".\" or \"..\" components".into());
    }
    // The path reaches the handshake drop-ins' command lines (19h A3).
    if path.as_os_str().as_encoded_bytes().iter().any(u8::is_ascii_control) {
        return Err("must not contain control characters".into());
    }
    let len = path.as_os_str().len();
    let parent = path.parent().map_or(0, |p| p.as_os_str().len());
    let staging = crate::api::socket::STAGING_SUFFIX_MAX;
    if len > SUN_PATH_MAX || parent + staging > SUN_PATH_MAX {
        return Err(format!(
            "is too long for a Unix socket (at most {SUN_PATH_MAX} bytes, and its directory at most {} bytes)",
            SUN_PATH_MAX - staging
        ));
    }
    Ok(())
}

/// A user or group name as the account databases write it.
fn check_account_name(name: &str) -> Result<(), String> {
    let body = name.strip_suffix('$').unwrap_or(name);
    let ok = (1..=32).contains(&name.len())
        && !body.is_empty()
        && !body.starts_with('-')
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if ok {
        Ok(())
    } else {
        Err(format!("{name:?} is not a valid user or group name"))
    }
}

/// FR-MAIL-1: one ASCII mailbox `local-part@domain`, with an unquoted
/// dot-atom local part and a DNS domain. Everything a mail system could
/// read as several addresses, a display name, an option, a file or a
/// program is refused.
pub fn check_mailbox(text: &str) -> Result<(), String> {
    let fail = |why: &str| Err(format!("{text:?} is not a single address local-part@domain: {why}"));
    if !text.is_ascii() || text.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return fail("only printable ASCII without spaces is allowed");
    }
    if text.len() > 254 {
        return fail("longer than 254 characters");
    }
    let Some((local, domain)) = text.rsplit_once('@') else {
        return fail("no @");
    };
    let atext = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b);
    if local.is_empty() || local.len() > 64 || !local.split('.').all(|a| !a.is_empty() && a.bytes().all(atext)) {
        return fail("the local part must be a dot-atom (no quotes, comments or display names)");
    }
    if let Some(c) = local.chars().next().filter(|c| matches!(c, '-' | '/' | '|')) {
        return fail(&format!("the local part must not start with {c:?}"));
    }
    if domain.len() > 253 || !domain.split('.').all(crate::mail::dns_label) {
        return fail("the domain must be a DNS name");
    }
    Ok(())
}

pub fn valid_uplink_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Interface names end up quoted in the nftables ruleset (IMPL-3); only the
/// characters that Linux interface names use in practice are accepted.
pub fn check_interface_name(name: &str) -> Result<(), String> {
    let ok_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'+');
    if name.is_empty() || name.len() > 15 || name == "." || name == ".." || !name.bytes().all(ok_char) {
        return Err(format!(
            "{name:?} is not a valid interface name (1–15 characters among A–Z a–z 0–9 _ - . : +)"
        ));
    }
    Ok(())
}

/// Whether `name` is `enx` and twelve hexadecimal digits whose address is
/// locally administered: the name systemd gives a USB device after an
/// address the device chose itself (`73-usb-net-by-mac.link`).
fn follows_chosen_address(name: &str) -> bool {
    name.strip_prefix("enx").is_some_and(|hex| {
        hex.len() == 12
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && u8::from_str_radix(&hex[..2], 16).is_ok_and(|first| first & 0x02 != 0)
    })
}

/// Global unicast in the sense of FR-PROBE-2: excludes unspecified,
/// loopback, multicast, broadcast, link-local, private and unique-local
/// addresses. Documentation and benchmarking prefixes are accepted, since
/// test topologies use them (§14.2).
pub fn is_global_unicast(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_link_local()
                || a.is_private()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            !(a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xfe00) == 0xfc00
                || a.to_ipv4_mapped().is_some())
        }
    }
}

/// A source address has global scope in the kernel's sense: private and
/// shared (CGNAT) IPv4 addresses are common on uplinks and are accepted.
pub fn is_usable_source(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => {
            !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast() || a.is_link_local())
        }
        IpAddr::V6(a) => {
            !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || (a.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}
