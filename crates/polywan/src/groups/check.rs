//! The availability decisions of startup and reload (FR-GRP-1,
//! Availability; design note 14 D6, F1): the child's test when the
//! configuration has groups (or only `bpf` when offload alone needs it,
//! for the TCX query), the system bus's socket for `unit` groups, and what
//! they make of startup and of a reload.

use super::avail;
use super::manager;
use super::runtime::{Availability, GroupSpec, Invocation, Setup, Tested};
use super::tcx::Gate;
use crate::config::{BindingKind, FirewallMode, FlowOffload, LocalWho, Resolved};
use crate::model::{FieldValue, GroupKey, Number};

/// The groups of a resolved configuration, with their terminality.
pub fn specs(cfg: &Resolved) -> Vec<GroupSpec> {
    cfg.config
        .groups()
        .into_iter()
        .filter_map(|key| {
            let number = Number::new(cfg.number(BindingKind::Group, &key.to_string())?)?;
            let terminal = cfg
                .local_policies
                .iter()
                .any(|p| p.who == LocalWho::Group(number) && p.terminal);
            Some(GroupSpec { key, number, terminal })
        })
        .collect()
}

/// Whether offload may run its traffic-control reading, which queries TCX
/// programs (FW11): then the child checks that `bpf` is allowed.
fn offload_configured(cfg: &Resolved) -> bool {
    cfg.routing.flow_offload != FlowOffload::Off
        && cfg.firewall.mode == FirewallMode::Managed
        && !cfg.config.host_mode()
}

/// Why startup or a reload refuses the configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A missing feature with terminal policies on a slice or an
    /// `application` (a missing system bus: on a slice), which have no
    /// handshake: startup exits with status 78, the reload fails.
    Missing(String),
    /// A transient failure: startup exits with status 1 when such terminal
    /// policies need groups; a reload is rejected whatever its policies.
    Transient(String),
}

/// The decisions for one configuration.
#[derive(Clone, Debug)]
pub struct Checked {
    pub setup: Setup,
    pub gate: Gate,
    /// Terminal policies on slices (FR-CFG-15), named for the messages:
    /// the `unit` groups a missing system bus leaves unenforced.
    pub terminal_slices: Vec<String>,
    /// Terminal policies without a handshake, on slices and `application`
    /// groups ([`unguarded_terminals`]): what groups unavailable leave
    /// unenforced.
    pub unguarded_terminals: Vec<String>,
    /// Why the system manager answered nothing, with `unit` groups
    /// configured: a transient failure of those groups (FR-GRP-1), which
    /// rejects a reload.
    pub manager_unanswered: Option<String>,
    /// What the system manager shows of the `unit` groups (FR-CFG-15,
    /// FR-GRP-2): its errors refuse the configuration, the rest is logged.
    pub online: Vec<crate::config::Diagnostic>,
}

impl Checked {
    /// Startup's verdict (FR-GRP-1): `None` to continue.
    pub fn startup_refusal(&self) -> Option<Refusal> {
        self.refusal(false)
    }

    /// A reload's verdict: a transient result always rejects it.
    pub fn reload_refusal(&self) -> Option<Refusal> {
        self.refusal(true)
    }

    fn refusal(&self, reload: bool) -> Option<Refusal> {
        let who = |names: &[String]| format!("terminal policies on {} need groups (FR-CFG-15)", names.join(", "));
        if self.setup.bus_missing && !self.terminal_slices.is_empty() {
            return Some(Refusal::Missing(format!(
                "groups selected by unit need the system message bus, whose socket {} does not exist; {}: install and enable D-Bus, then restart PolyWAN",
                manager::BUS_SOCKET,
                who(&self.terminal_slices)
            )));
        }
        if reload && let Some(why) = &self.manager_unanswered {
            return Some(Refusal::Transient(format!(
                "the system manager did not answer ({why}), and the groups selected by unit need it; the running configuration is kept, try the reload again"
            )));
        }
        let terminal = !self.unguarded_terminals.is_empty();
        let who = || who(&self.unguarded_terminals);
        match &self.setup.tested.as_ref()?.availability {
            Availability::Available => None,
            Availability::Unavailable { missing, reason } if terminal => {
                Some(Refusal::Missing(format!("{}; {reason}; {}", missing.remedy(), who())))
            }
            Availability::Unavailable { .. } => None,
            Availability::Transient { reason } if terminal || reload => Some(Refusal::Transient(format!(
                "the groups' availability test failed transiently ({reason}){}",
                if terminal {
                    format!("; {}; try again", who())
                } else {
                    "; the running configuration is kept, try the reload again".to_owned()
                }
            ))),
            Availability::Transient { .. } => None,
        }
    }
}

/// The terminal slices among `groups` (FR-CFG-15: what makes a missing
/// system bus refuse startup and reload).
pub fn terminal_slices(groups: &[GroupSpec]) -> Vec<String> {
    groups
        .iter()
        .filter(|g| g.is_slice() && g.terminal)
        .filter_map(|g| g.unit().map(str::to_owned))
        .collect()
}

/// The terminal groups without a handshake among `groups`, slices and
/// `application` groups, named for the messages (FR-CFG-15: groups
/// unavailable make them refuse startup and reload; a registered service's
/// handshake and `polywan launch` enforce the others).
pub fn unguarded_terminals(groups: &[GroupSpec]) -> Vec<String> {
    groups
        .iter()
        .filter(|g| g.terminal)
        .filter_map(|g| match &g.key {
            GroupKey::Application(id) => Some(format!("the application {id}")),
            _ if g.is_slice() => g.unit().map(str::to_owned),
            _ => None,
        })
        .collect()
}

/// Runs the decisions for `cfg`: the child's test under this process's
/// sandbox (the daemon makes no `bpf()` call before one survived, F1).
pub async fn check(cfg: &Resolved, invocation: Invocation) -> Checked {
    let groups = specs(cfg);
    let terminal_slices = terminal_slices(&groups);
    let unguarded_terminals = unguarded_terminals(&groups);
    let mask = cfg.routing.fwmark_mask;
    let bus_missing = groups.iter().any(|g| g.unit().is_some()) && !manager::bus_present();
    let keys: Vec<crate::model::GroupKey> = groups.iter().map(|g| g.key.clone()).collect();
    // The child's test and the online checks are independent: run together.
    let test = async {
        if let Some(first) = groups.first() {
            Some(avail::run(Some((mask, FieldValue::group(first.number)))).await)
        } else if offload_configured(cfg) {
            Some(avail::run(None).await)
        } else {
            None
        }
    };
    let has_units = groups.iter().any(|g| g.unit().is_some());
    let online = async {
        if bus_missing {
            (super::online::judge(&keys, &super::online::View::default()).items, None)
        } else {
            let (f, why, unanswered) =
                super::online::check(&keys, crate::test_hooks::groups_check(super::online::START_BOUND)).await;
            if let Some(why) = &why {
                tracing::warn!("the unit groups were checked against the system manager only in part: {why}");
            }
            (f.items, why.filter(|_| unanswered && has_units))
        }
    };
    let (outcome, (online, manager_unanswered)) = tokio::join!(test, online);
    let gate = outcome.as_ref().map_or(Gate::Untested, |o| Gate::of(o.bpf_allowed));
    let tested = groups.first().and(outcome.as_ref()).map(|o| Tested {
        availability: Availability::of(o),
        invocation,
        at: crate::events::rfc3339(std::time::SystemTime::now()),
    });
    Checked {
        setup: Setup {
            mask,
            groups,
            tested,
            bus_missing,
            expected: super::effective::expected(&cfg.config).0,
        },
        gate,
        terminal_slices,
        unguarded_terminals,
        manager_unanswered,
        online,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FwMask, GroupKey};

    fn checked(availability: Option<Availability>, bus_missing: bool, terminal_slice: bool) -> Checked {
        Checked {
            setup: Setup {
                mask: FwMask::DEFAULT,
                groups: vec![GroupSpec {
                    key: GroupKey::Unit("s.slice".into()),
                    number: Number::new(1).unwrap(),
                    terminal: terminal_slice,
                }],
                tested: availability.map(|availability| Tested {
                    availability,
                    invocation: Invocation::Startup,
                    at: String::new(),
                }),
                bus_missing,
                expected: Default::default(),
            },
            gate: Gate::Query,
            terminal_slices: if terminal_slice {
                vec!["s.slice".into()]
            } else {
                Vec::new()
            },
            unguarded_terminals: if terminal_slice {
                vec!["s.slice".into()]
            } else {
                Vec::new()
            },
            manager_unanswered: None,
            online: Vec::new(),
        }
    }

    #[test]
    fn fr_grp_1_startup_and_reload_verdicts() {
        let missing = || {
            Some(Availability::Unavailable {
                missing: avail::Missing::CapBpf,
                reason: "x".into(),
            })
        };
        let transient = || {
            Some(Availability::Transient {
                reason: "ENOMEM".into(),
            })
        };
        // A missing feature: 78 only with a terminal slice.
        assert!(matches!(
            checked(missing(), false, true).startup_refusal(),
            Some(Refusal::Missing(_))
        ));
        assert_eq!(checked(missing(), false, false).startup_refusal(), None);
        assert_eq!(checked(missing(), false, false).reload_refusal(), None);
        // A transient failure: exit 1 with a terminal slice, a reload
        // rejected whatever its policies.
        assert!(matches!(
            checked(transient(), false, true).startup_refusal(),
            Some(Refusal::Transient(_))
        ));
        assert_eq!(checked(transient(), false, false).startup_refusal(), None);
        assert!(matches!(
            checked(transient(), false, false).reload_refusal(),
            Some(Refusal::Transient(_))
        ));
        // No bus: a missing prerequisite for a terminal slice.
        let no_bus = checked(Some(Availability::Available), true, true);
        assert!(
            matches!(&no_bus.startup_refusal(), Some(Refusal::Missing(m)) if m.contains("install and enable D-Bus"))
        );
        assert_eq!(
            checked(Some(Availability::Available), true, false).startup_refusal(),
            None
        );
        assert_eq!(
            checked(Some(Availability::Available), false, true).startup_refusal(),
            None
        );
    }

    /// AS-56: a terminal `application` policy, which has no handshake,
    /// refuses startup and reload when groups are unavailable, not when the
    /// system bus is missing (it does not use the system manager); a
    /// terminal service or launcher group does not refuse either.
    #[test]
    fn as56_terminal_applications_need_groups() {
        let spec = |key: GroupKey, terminal: bool| GroupSpec {
            key,
            number: Number::new(1).unwrap(),
            terminal,
        };
        let groups = vec![
            spec(GroupKey::Application("org.example.App".into()), true),
            spec(GroupKey::Unit("a.service".into()), true),
            spec(GroupKey::Launcher("web".into()), true),
            spec(GroupKey::Unit("b.slice".into()), false),
        ];
        assert_eq!(unguarded_terminals(&groups), ["the application org.example.App"]);
        assert!(terminal_slices(&groups).is_empty());
        let mut c = checked(
            Some(Availability::Unavailable {
                missing: avail::Missing::CapBpf,
                reason: "x".into(),
            }),
            false,
            false,
        );
        c.unguarded_terminals = unguarded_terminals(&groups);
        assert!(
            matches!(&c.startup_refusal(), Some(Refusal::Missing(m)) if m.contains("the application org.example.App"))
        );
        assert!(matches!(c.reload_refusal(), Some(Refusal::Missing(_))));
        let mut no_bus = checked(Some(Availability::Available), true, false);
        no_bus.unguarded_terminals = unguarded_terminals(&groups);
        assert_eq!(no_bus.startup_refusal(), None);
    }

    /// FR-GRP-1: a system manager that answered nothing is a transient
    /// failure of the `unit` groups: a reload is rejected, startup goes on
    /// (it connects in the background).
    #[test]
    fn fr_grp_1_an_unanswering_manager_rejects_a_reload() {
        let mut c = checked(Some(Availability::Available), false, true);
        c.manager_unanswered = Some("timed out".into());
        assert!(matches!(&c.reload_refusal(), Some(Refusal::Transient(m)) if m.contains("did not answer (timed out)")));
        assert_eq!(c.startup_refusal(), None);
    }
}
