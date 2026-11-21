//! What online validation learns of the `unit` groups from the system
//! manager (FR-CFG-15, FR-GRP-2; startup, `reload` and online
//! `check-config`): a name that is an alias (`unit_alias`, with the unit's
//! own name) or that the manager does not know (`unknown_service`); two
//! configured names designating one service (`group_conflict`, refused);
//! a slice containing PolyWAN's own unit (refused); and, as
//! `service_ordering_cycle` (refused), a registered service that
//! `polywan.service` is ordered after, directly or through other units, or
//! that is, under any of its names, the message bus's own service or a
//! service of the generator's known conflicts: their handshake would wait
//! for PolyWAN's own start.
//!
//! The manager is asked through the system bus, each call bounded; when it
//! cannot be asked, nothing is refused here (the runtime still reports
//! what it finds), and online `check-config` says that its check is
//! incomplete.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::checks::Findings;
use crate::doc::{Code, Object};
use crate::model::GroupKey;

/// PolyWAN's own unit.
pub const OWN_UNIT: &str = "polywan.service";

/// At most this many units are visited in `polywan.service`'s `After=`
/// closure (an implementation bound: a real closure holds dozens).
const CLOSURE_BOUND: usize = 2048;

/// The whole check's bound in online `check-config` …
pub const CHECK_CONFIG_BOUND: Duration = Duration::from_secs(10);

/// … and at startup and reload, which it must not hold up when the
/// manager has not joined the bus yet (a cold boot): what the manager
/// "already shows" (FR-CFG-15), else nothing.
pub const START_BOUND: Duration = Duration::from_secs(3);

/// A unit as the manager reports it, for these checks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    pub id: String,
    pub names: Vec<String>,
    pub load_state: String,
    pub control_group: Option<String>,
}

/// What the manager says of the configured names and of PolyWAN's own
/// unit; `None` for a name it could not be asked about.
#[derive(Clone, Debug, Default)]
pub struct View {
    pub units: BTreeMap<String, Seen>,
    /// The units `polywan.service` is ordered after, transitively.
    pub after: BTreeSet<String>,
    /// PolyWAN's unit's control group.
    pub own_cgroup: Option<String>,
    /// The loaded services' `ExecStartPreEx` and `DropInPaths`, by name.
    pub handshakes: BTreeMap<String, super::manager::Handshake>,
    /// Whether the manager answered (its Peer.Ping), whatever the reads of
    /// units found.
    pub replied: bool,
}

/// Online `check-config`'s report of handshakes that do not match the
/// candidate (FR-CFG-7: a mismatch a manager reload PolyWAN did not
/// trigger left), warnings.
pub fn mismatches(expected: &BTreeMap<String, super::effective::Expected>, view: &View, binary: &str) -> Findings {
    let mut f = Findings::default();
    for (name, (entries, drop_ins)) in &view.handshakes {
        let Some(e) = expected.get(name) else { continue };
        let state = super::effective::classify(entries, drop_ins, binary, e);
        if state != super::effective::State::Effective {
            f.warning(
                Code::HandshakeMismatch,
                Object::service(name),
                format!("{name}'s start-up handshake {} for this configuration", state.phrase()),
                state.explanation(name),
            );
        }
    }
    f
}

/// The findings for the configuration's `unit` groups, from `view`.
pub fn judge(keys: &[GroupKey], view: &View) -> Findings {
    let mut f = Findings::default();
    let mut by_id: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for key in keys {
        let GroupKey::Unit(name) = key else { continue };
        if super::generator::known_conflict(name) {
            let (summary, detail) = cycle_texts(name, "polywan.service starts after it");
            f.error(Code::ServiceOrderingCycle, Object::service(name), summary, detail);
            continue;
        }
        let Some(seen) = view.units.get(name) else { continue };
        if seen.load_state == "not-found" {
            f.warning(
                Code::UnknownService,
                Object::service(name),
                format!("the system manager does not know {name}: its policies apply once it is installed"),
                format!(
                    "Nothing to do if {name} is installed later. If {name} is an alias declared with Alias=, write the unit's own name instead, since systemctl disable removes such an alias. Why: PolyWAN attaches the group to the service the system manager reports, which knows none by this name now."
                ),
            );
            continue;
        }
        if seen.id != *name {
            f.info(
                Code::UnitAlias,
                Object::service(name),
                format!("{name} is an alias of {}", seen.id),
                format!(
                    "Write unit = \"{}\" instead. Why: the group follows the unit the alias designates, but an alias declared with Alias= is created by systemctl enable and removed by systemctl disable.",
                    seen.id
                ),
            );
        }
        by_id.entry(seen.id.as_str()).or_default().push(name);
        if name.ends_with(".service") {
            let bus_or_known = std::iter::once(&seen.id)
                .chain(&seen.names)
                .find(|n| super::generator::known_conflict(n));
            if let Some(n) = bus_or_known {
                let (summary, detail) = cycle_texts(
                    name,
                    &format!("{n} is one of the services polywan.service starts after"),
                );
                f.error(Code::ServiceOrderingCycle, Object::service(name), summary, detail);
            } else if let Some(n) = std::iter::once(&seen.id)
                .chain(&seen.names)
                .find(|n| view.after.contains(*n))
            {
                let (summary, detail) = cycle_texts(
                    name,
                    &format!("polywan.service is ordered after {n}, directly or through other units"),
                );
                f.error(Code::ServiceOrderingCycle, Object::service(name), summary, detail);
            }
        }
        if name.ends_with(".slice")
            && let (Some(slice), Some(own)) = (&seen.control_group, &view.own_cgroup)
            && super::cgroup::at_or_below(own, slice)
        {
            f.error(
                Code::ConfigInvalid,
                Object::group(&key.to_string()),
                format!("unit = \"{name}\": the slice holds PolyWAN itself, so its group cannot be attached"),
                format!(
                    "Name a slice that does not hold polywan.service, or the services themselves, in unit = \"{name}\". Why: the slice contains PolyWAN's own control group ({own}); attaching it would send PolyWAN's own connections (line checks, DNS, email) through this group's policies."
                ),
            );
        }
    }
    for (id, names) in by_id {
        if names.len() > 1 {
            f.error(
                Code::GroupConflict,
                Object::service(id),
                format!("{} name the same service: use one name", names.join(" and ")),
                format!(
                    "Keep one of them in the configuration; the unit's own name, {id}, is the safer one. Why: they designate the same service {id}, and one service can be in one group only."
                ),
            );
        }
    }
    f
}

/// `service_ordering_cycle`'s summary and detail.
fn cycle_texts(name: &str, why: &str) -> (String, String) {
    let remedy = if name == "systemd-resolved.service" {
        "Select its queries with `user = \"systemd-resolve\"` instead of `unit`."
    } else {
        "Select it another way (by `user`), or remove the ordering."
    };
    (
        format!("unit = \"{name}\" cannot have PolyWAN's start-up handshake: {why}"),
        format!("{remedy} Why: {why}, so {name}'s handshake would wait for PolyWAN's own start."),
    )
}

/// Asks the manager for what [`judge`] needs, within `bound`: the view,
/// complete or with what was learnt before an error or the bound (then
/// with why).
pub async fn view(keys: &[GroupKey], bound: Duration) -> (View, Option<String>) {
    let names: Vec<String> = keys
        .iter()
        .filter_map(|k| match k {
            GroupKey::Unit(n) => Some(n.clone()),
            _ => None,
        })
        .collect();
    if names.is_empty() {
        return (View::default(), None);
    }
    if !super::manager::bus_present() {
        return (
            View::default(),
            Some(format!(
                "the system bus's socket {} does not exist",
                super::manager::BUS_SOCKET
            )),
        );
    }
    let view = std::sync::Mutex::new(View::default());
    let why = match tokio::time::timeout(bound, super::manager::online_view(names, CLOSURE_BOUND, &view)).await {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(e),
        Err(_) => Some(format!(
            "the system manager did not answer within {} s",
            bound.as_secs()
        )),
    };
    (view.into_inner().unwrap_or_else(|e| e.into_inner()), why)
}

/// [`view`] then [`judge`]: the startup's and the reload's online checks of
/// the `unit` groups, on what the manager already shows (FR-CFG-15): a
/// partial view still refuses what it shows, the generator's known
/// conflicts are refused by name whatever the manager says; the reason
/// the view is incomplete, if any, for the log and check-config; whether
/// the manager answered nothing at all (a reload's transient failure,
/// FR-GRP-1).
pub async fn check(keys: &[GroupKey], bound: Duration) -> (Findings, Option<String>, bool) {
    let (v, why) = view(keys, bound).await;
    let unanswered = unanswered(why.as_deref(), &v);
    (judge(keys, &v), why, unanswered)
}

/// Whether the manager answered nothing: the view incomplete (`why`) and
/// no answer to its ping, as opposed to an answer followed by a failed
/// read of a unit.
fn unanswered(why: Option<&str>, v: &View) -> bool {
    why.is_some() && !v.replied
}

/// The running daemon's availability result (FR-GRP-1): `Some((state,
/// reason))` from its status when a daemon answers on `socket`.
async fn daemon_availability(socket: &std::path::Path) -> Option<(String, Option<String>)> {
    let v = crate::cli::get(socket, "/v1/status", Duration::from_secs(3))
        .await
        .ok()?;
    let a = &v["groups"]["availability"];
    Some((a["state"].as_str()?.to_owned(), a["reason"].as_str().map(str::to_owned)))
}

/// Online `check-config`'s `groups_unavailable` for `what` (all groups,
/// or those selected by unit when the system bus is missing): `why` the
/// cause with its remedy; an error when terminal policies on `terminals`
/// need them (PolyWAN would refuse the configuration), a warning otherwise.
fn unavailable(f: &mut Findings, what: &str, why: &str, terminals: &[String]) {
    let why = super::report::capitalised(why);
    if terminals.is_empty() {
        f.warning(
            Code::GroupsUnavailable,
            Object::daemon(),
            format!("{what} would be unavailable, so their policies would not apply"),
            format!("{why}. Why: until {what} are available, their policies do not apply; everything else works."),
        );
    } else {
        let slices = terminals.join(", ");
        f.error(
            Code::GroupsUnavailable,
            Object::daemon(),
            format!("{what} would be unavailable, and terminal policies on {slices} need them"),
            format!(
                "{why}. Why: terminal policies on {slices} keep their programs off other lines only through groups, so PolyWAN would refuse this configuration rather than leave them unenforced."
            ),
        );
    }
}

/// Online `check-config`'s groups checks (FR-GRP-1, FR-CFG-8): the
/// running daemon's `available` or `unavailable` result, otherwise the
/// test run here with the unit's `CapabilityBoundingSet=` and
/// `SystemCallFilter=` read from the manager (`groups_check_incomplete`:
/// the unit's sandbox was not exercised); for `unit` groups the system
/// bus, also when the daemon's result is `available`; and what the
/// manager shows of the `unit` groups ([`check`]).
pub async fn check_config(cfg: &crate::config::Resolved) -> Findings {
    let mut f = Findings::default();
    let specs = super::check::specs(cfg);
    let Some(first) = specs.first() else {
        return f;
    };
    let terminal_slices = super::check::terminal_slices(&specs);
    let unguarded = super::check::unguarded_terminals(&specs);
    let unavailable = |f: &mut Findings, why: String| unavailable(f, "groups", &why, &unguarded);
    let socket = cfg.api.status_socket.clone().unwrap_or_else(|| cfg.api.socket.clone());
    match daemon_availability(&socket).await {
        Some((state, _)) if state == "available" => {}
        Some((state, reason)) if state == "unavailable" => {
            unavailable(
                &mut f,
                reason.unwrap_or_else(|| "the running daemon found them unavailable".into()),
            );
        }
        _ => {
            let outcome = super::avail::run(Some((
                cfg.routing.fwmark_mask,
                crate::model::FieldValue::group(first.number),
            )))
            .await;
            if let Some(text) = super::runtime::Availability::of(&outcome).text() {
                unavailable(&mut f, text);
            }
            let sandbox = match super::manager::unit_sandbox().await {
                Ok((true, true)) => {
                    "Nothing to do: polywan.service keeps CAP_BPF and allows the bpf system call".to_owned()
                }
                Ok((cap, call)) => format!(
                    "Restore the packaged CapabilityBoundingSet= and SystemCallFilter= of polywan.service, which {}",
                    match (cap, call) {
                        (false, false) => "drops CAP_BPF and filters the bpf system call",
                        (false, _) => "drops CAP_BPF",
                        _ => "filters the bpf system call",
                    }
                ),
                Err(e) => format!(
                    "Check polywan.service's sandbox (systemctl cat polywan.service): it could not be read ({e})"
                ),
            };
            f.warning(
                Code::GroupsCheckIncomplete,
                Object::daemon(),
                "the groups' test ran here, outside polywan.service's sandbox".to_owned(),
                format!(
                    "{sandbox}. Why: no running PolyWAN has tested groups yet, so this test ran with check-config's privileges rather than the service's, and the running service could still find groups unavailable."
                ),
            );
        }
    }
    if specs.iter().any(|g| g.unit().is_some()) {
        let keys: Vec<GroupKey> = specs.iter().map(|g| g.key.clone()).collect();
        if super::manager::bus_present() {
            let (v, why) = view(&keys, CHECK_CONFIG_BOUND).await;
            let mut found = judge(&keys, &v);
            let (expected, _) = super::effective::expected(&cfg.config);
            found.extend(mismatches(
                &expected,
                &v,
                &super::effective::own_binary().unwrap_or_default(),
            ));
            f.extend(found);
            if let Some(why) = why {
                f.warning(
                    Code::GroupsCheckIncomplete,
                    Object::daemon(),
                    "the unit groups were not checked against the system manager".to_owned(),
                    format!(
                        "Run check-config again; if it fails again, check that systemd answers (systemctl status). Why: {why}, so the services and slices that groups name could not be judged."
                    ),
                );
            }
        } else {
            // A missing bus leaves the `unit` groups alone unenforced.
            self::unavailable(
                &mut f,
                "groups selected by unit",
                &format!(
                    "the system message bus's socket {} does not exist (install and enable D-Bus, then restart PolyWAN), and groups selected by unit need it",
                    super::manager::BUS_SOCKET
                ),
                &terminal_slices,
            );
            f.warning(
                Code::GroupsCheckIncomplete,
                Object::daemon(),
                "the unit groups were not checked against the system manager: the system bus is missing".into(),
                "Install and enable D-Bus (on Debian: apt install dbus), then run check-config again. Why: PolyWAN asks systemd about the services and slices that groups name through the system bus, whose socket does not exist.".into(),
            );
        }
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(id: &str, names: &[&str], cg: Option<&str>) -> Seen {
        Seen {
            id: id.into(),
            names: names.iter().map(|s| (*s).to_owned()).collect(),
            load_state: "loaded".into(),
            control_group: cg.map(str::to_owned),
        }
    }

    fn codes(f: &Findings) -> Vec<Code> {
        f.items.iter().map(|d| d.code).collect()
    }

    #[test]
    fn fr_cfg_15_aliases_unknown_services_and_two_names() {
        let keys = vec![
            GroupKey::Unit("web.service".into()),
            GroupKey::Unit("www.service".into()),
            GroupKey::Unit("gone.service".into()),
        ];
        let mut v = View::default();
        v.units.insert(
            "web.service".into(),
            seen("web.service", &["web.service", "www.service"], None),
        );
        v.units.insert(
            "www.service".into(),
            seen("web.service", &["web.service", "www.service"], None),
        );
        v.units.insert(
            "gone.service".into(),
            Seen {
                load_state: "not-found".into(),
                ..seen("gone.service", &[], None)
            },
        );
        let f = judge(&keys, &v);
        assert_eq!(
            codes(&f),
            vec![Code::UnitAlias, Code::UnknownService, Code::GroupConflict]
        );
        assert!(f.has_errors());
    }

    #[test]
    fn fr_grp_2_ordering_cycles_and_the_bus_under_any_name() {
        let keys = vec![
            GroupKey::Unit("messagebus.service".into()),
            GroupKey::Unit("resolved.service".into()),
            GroupKey::Unit("app.service".into()),
        ];
        let mut v = View::default();
        // dbus.service's alias.
        v.units.insert(
            "messagebus.service".into(),
            seen("dbus.service", &["dbus.service", "messagebus.service"], None),
        );
        v.units.insert(
            "resolved.service".into(),
            seen("resolved.service", &["resolved.service"], None),
        );
        v.units
            .insert("app.service".into(), seen("app.service", &["app.service"], None));
        v.after.insert("resolved.service".into());
        let f = judge(&keys, &v);
        assert_eq!(
            codes(&f),
            vec![Code::UnitAlias, Code::ServiceOrderingCycle, Code::ServiceOrderingCycle]
        );
        assert!(
            cycle_texts("systemd-resolved.service", "x")
                .1
                .contains("user = \"systemd-resolve\"")
        );
    }

    #[test]
    fn fr_cfg_15_a_slice_holding_polywans_unit_is_refused() {
        let keys = vec![
            GroupKey::Unit("system.slice".into()),
            GroupKey::Unit("app.slice".into()),
        ];
        let mut v = View {
            own_cgroup: Some("/system.slice/polywan.service".into()),
            ..View::default()
        };
        v.units
            .insert("system.slice".into(), seen("system.slice", &[], Some("/system.slice")));
        v.units
            .insert("app.slice".into(), seen("app.slice", &[], Some("/app.slice")));
        let f = judge(&keys, &v);
        assert_eq!(codes(&f), vec![Code::ConfigInvalid]);
    }

    /// FR-GRP-1: a manager that answered its ping and then failed a read
    /// of a unit is no unanswering manager; one that did not answer is.
    #[test]
    fn fr_grp_1_a_reply_followed_by_a_failed_read_is_an_answer() {
        let mut v = View::default();
        assert!(unanswered(Some("the system manager: no answer within 5 s"), &v));
        v.replied = true;
        assert!(!unanswered(
            Some("x.service: Id: org.freedesktop.DBus.Error.Failed"),
            &v
        ));
        assert!(!unanswered(None, &View::default()));
    }
}
