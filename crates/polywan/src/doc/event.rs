//! The contents of each event type (SPEC.md FR-EV-1): one variant per type,
//! serialised with its `type`, whose reasons and enumerated values are the
//! registry's types, so that a producer cannot publish a reason or a value
//! that FR-EV-1 does not list. Contents that no package produces yet are
//! optional and absent; the package that implements the event fills them
//! (package 17 completes the coverage).

use serde::Serialize;
use serde_json::Value;

use super::answer::MESSAGE_BYTES;
use super::{
    AttachmentFailure, BootstrapWindowReason, Bounded, Code, EventType, GatewayReason, HealthState, Object, OnShutdown,
    PortalEndReason, PortalStartReason, PreviousRun, ReadinessReason, ReloadOutcome, RepairedKind, SelectionReason,
    Severity, StartKind, StepKind, TransitionReason, VpnDefaultState, WindowState,
};

/// A finding that changed, in a state event about several (FR-EV-2):
/// its previous and current severity, `None` while it is not active.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FindingChange {
    pub code: Code,
    pub object: Object,
    pub old: Option<Severity>,
    pub new: Option<Severity>,
}

/// The type word of the notification test's synthetic event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NotifyTestType {
    NotifyTest,
}

/// The synthetic event every hook receives from a notification test
/// (FR-MAIL-4): the envelope of FR-EV-2 with `type` `notify_test` and
/// `test: true`; not a type of FR-EV-1, never logged, emailed as an event
/// or kept in the ring, hence a document of its own.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NotifyTestEvent {
    pub seq: u64,
    pub instance: String,
    pub time: String,
    #[serde(rename = "type")]
    pub kind: NotifyTestType,
    pub object: Object,
    pub message: Bounded<MESSAGE_BYTES>,
    pub test: bool,
}

impl NotifyTestEvent {
    pub fn new(instance: &str, time: String) -> NotifyTestEvent {
        NotifyTestEvent {
            seq: 0,
            instance: instance.to_owned(),
            time,
            kind: NotifyTestType::NotifyTest,
            object: Object::daemon(),
            message: Bounded::new("notification test"),
            test: true,
        }
    }
}

/// A path's link state (`path_link_changed`, and `path_state_changed`'s
/// `link`): whether it is ready, with the reason when it is not
/// (FR-HEALTH-4); its device's carrier and ifindex, `null` without a
/// device (FR-DISC-5).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LinkState {
    pub ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<ReadinessReason>,
    pub carrier: Option<bool>,
    pub ifindex: Option<u32>,
}

/// A path's link state before and after a health transition.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LinkChange {
    pub old: LinkState,
    pub new: LinkState,
}

/// The failed route installation that makes a path not ready
/// (`route_install_failed`, FR-DISC-7): the operation, the errno and the
/// extended acknowledgement, `null` when the kernel gave none (PLAT-1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RouteFailure {
    pub operation: String,
    pub errno: Option<i32>,
    pub extack: Option<String>,
}

/// A path's local addresses before and after (`path_address_changed`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AddressesChange {
    pub old: Vec<String>,
    pub new: Vec<String>,
}

/// `detection_changed`'s `old` and `new` (FR-EV-1), as
/// [`crate::incident`] builds them: whether the finding (or its incident)
/// is active, and its severity, which an ended one keeps.
#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[allow(dead_code)]
pub struct DetectionState {
    state: DetectionWord,
    severity: Severity,
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)]
enum DetectionWord {
    Active,
    Ended,
}

/// `offload_changed`'s `old` and `new` (FR-EV-1), as
/// [`crate::offload::state`] builds them: the state, with the reason of
/// `inactive` or the codes of its reasons and the interfaces they concern.
#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[allow(dead_code)]
pub struct OffloadState {
    #[schemars(extend("enum" = ["active", "suspended", "inactive", "removal_failed"]))]
    state: String,
    /// With `inactive` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(extend("enum" = ["off", "external_mode", "host_mode", "kernel"]))]
    reason: Option<String>,
    /// With the other states.
    #[serde(skip_serializing_if = "Option::is_none")]
    reasons: Option<Vec<OffloadReason>>,
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[allow(dead_code)]
struct OffloadReason {
    code: Code,
    /// Absent for offload as a whole.
    #[serde(skip_serializing_if = "Option::is_none")]
    interface: Option<String>,
}

/// The counts of an evaluation of UDP recovery (FR-UDP-4).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RecoveryCounts {
    pub examined: u64,
    pub deleted: u64,
    pub ended: u64,
    pub refused: u64,
    pub failed: u64,
}

impl RecoveryCounts {
    /// Adds another evaluation's counts.
    pub fn add(&mut self, c: &RecoveryCounts) {
        self.examined += c.examined;
        self.deleted += c.deleted;
        self.ended += c.ended;
        self.refused += c.refused;
        self.failed += c.failed;
    }
}

impl std::fmt::Display for RecoveryCounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} examined, {} deleted, {} ended meanwhile, {} refused, {} failed",
            self.examined, self.deleted, self.ended, self.refused, self.failed
        )
    }
}

/// The counts of a reset (FR-UDP-6).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ResetCounts {
    pub selected: u64,
    pub deleted: u64,
    pub ended: u64,
    pub refused: u64,
    pub excluded: u64,
    pub failed: u64,
}

impl ResetCounts {
    /// Adds another uplink's counts.
    pub fn add(&mut self, c: &ResetCounts) {
        self.selected += c.selected;
        self.deleted += c.deleted;
        self.ended += c.ended;
        self.refused += c.refused;
        self.excluded += c.excluded;
        self.failed += c.failed;
    }
}

impl std::fmt::Display for ResetCounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} selected, {} deleted, {} ended meanwhile, {} refused, {} excluded, {} failed",
            self.selected, self.deleted, self.ended, self.refused, self.excluded, self.failed
        )
    }
}

/// A failed step of a reload's application (`config_reloaded` with
/// `partial`): the code of its finding in the reload's answer
/// (`apply_failed`, `handshake_mismatch`), the object, the operation and
/// the errno when the kernel gave one (FR-API-3, FR-CFG-7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReloadStep {
    pub code: Code,
    pub object: Object,
    pub operation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errno: Option<i32>,
}

/// The configured objects a reload added or removed (`config_reloaded`),
/// by their configured names, each list in the configuration's order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReloadChanges {
    pub uplinks: Vec<String>,
    pub overlays: Vec<String>,
    pub selections: Vec<String>,
    pub groups: Vec<String>,
}

impl ReloadChanges {
    /// What `new` adds to `old` (swap them for what it removes).
    pub fn between(old: &crate::config::Config, new: &crate::config::Config) -> ReloadChanges {
        fn added(old: Vec<String>, new: Vec<String>) -> Vec<String> {
            new.into_iter().filter(|n| !old.contains(n)).collect()
        }
        let uplinks = |c: &crate::config::Config| c.uplinks.iter().map(|u| u.name.clone()).collect();
        let overlays = |c: &crate::config::Config| c.overlays.iter().map(|o| o.interface.clone()).collect();
        let selections = |c: &crate::config::Config| c.selections().iter().map(ToString::to_string).collect();
        let groups = |c: &crate::config::Config| c.groups().iter().map(ToString::to_string).collect();
        ReloadChanges {
            uplinks: added(uplinks(old), uplinks(new)),
            overlays: added(overlays(old), overlays(new)),
            selections: added(selections(old), selections(new)),
            groups: added(groups(old), groups(new)),
        }
    }
}

/// A family's VPN default sections before and after (`vpn_default_changed`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct VpnDefaultChange {
    pub old: Option<crate::vpn::Published>,
    pub new: Option<crate::vpn::Published>,
}

/// A path that ended an outage (`outage_ended`, FR-MAIL-5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OutagePath {
    pub uplink: String,
    pub family: crate::model::Family,
}

/// An event's type and its own contents (FR-EV-1).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventBody {
    DaemonStarted {
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<PreviousRun>,
        /// The signal's name or the exit status, with `signal` or `exit`.
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        start: Option<StartKind>,
        #[serde(skip_serializing_if = "Option::is_none")]
        digest: Option<String>,
    },
    /// `signal`: the name of the signal that stopped the daemon (`TERM`,
    /// `INT`).
    DaemonStopping {
        signal: String,
        on_shutdown: OnShutdown,
    },
    /// Emitted once the reload's application completes, as its answer
    /// (FR-API-3): `old` and `new` the digests; `failed_steps` with
    /// `partial`.
    ConfigReloaded {
        old: String,
        new: String,
        reason: ReloadOutcome,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        failed_steps: Vec<ReloadStep>,
        added: ReloadChanges,
        removed: ReloadChanges,
        /// The families handed back to the operating system (FR-REC-9).
        handed_back: Vec<crate::model::Family>,
    },
    /// `digest`: the candidate's, when one was captured; `codes`: those
    /// of the findings that rejected it (FR-API-8).
    ReloadFailed {
        #[serde(skip_serializing_if = "Option::is_none")]
        digest: Option<String>,
        codes: Vec<super::Code>,
    },
    /// `link`: the path's link state before and after; `failure` with a
    /// `route_install_failed` readiness reason.
    PathStateChanged {
        old: HealthState,
        new: HealthState,
        reason: TransitionReason,
        link: LinkChange,
        #[serde(skip_serializing_if = "Option::is_none")]
        failure: Option<RouteFailure>,
    },
    /// `failure` with a `route_install_failed` readiness reason.
    PathLinkChanged {
        old: LinkState,
        new: LinkState,
        #[serde(skip_serializing_if = "Option::is_none")]
        failure: Option<RouteFailure>,
    },
    /// Old and new sources (`null` for none), and the local addresses.
    PathAddressChanged {
        old: Option<String>,
        new: Option<String>,
        local_addresses: AddressesChange,
    },
    /// Old and new gateways (`null` for device-only).
    PathGatewayChanged {
        old: Option<String>,
        new: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<GatewayReason>,
    },
    ActiveSetChanged {
        old: Vec<String>,
        new: Vec<String>,
    },
    UplinkDrained {
        #[serde(skip_serializing_if = "Option::is_none")]
        force: Option<bool>,
    },
    UplinkUndrained {},
    /// `artifact`: the artifact repaired (a rule by family and priority,
    /// a table's routes, the nftables table, a sysctl by its key).
    ArtifactRepaired {
        kind: RepairedKind,
        artifact: String,
    },
    /// `extack`: `null` when the kernel gave none (PLAT-1); always `null`
    /// for `systemd`.
    ApplyFailed {
        kind: StepKind,
        operation: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        errno: Option<i32>,
        extack: Option<String>,
    },
    /// `new`: the degradation reasons at the transition.
    StatusDegraded {
        new: Vec<String>,
    },
    StatusRecovered {
        new: Vec<String>,
    },
    SelectionChanged {
        #[serde(skip_serializing_if = "Option::is_none")]
        old: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        new: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<SelectionReason>,
    },
    OverlayChanged {
        #[serde(skip_serializing_if = "Option::is_none")]
        old: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        new: Option<Value>,
    },
    /// `old`, `new`: the state words; `vpn_default`: the family's
    /// `vpn_default` sections of FR-API-6 before and after (the interface
    /// and the prefixes copied while `in_use`, the findings' codes while
    /// `not_used`), `null` while the family is not managed.
    VpnDefaultChanged {
        #[serde(skip_serializing_if = "Option::is_none")]
        old: Option<VpnDefaultState>,
        #[serde(skip_serializing_if = "Option::is_none")]
        new: Option<VpnDefaultState>,
        vpn_default: VpnDefaultChange,
    },
    /// `old` absent before the finding's first appearance.
    DetectionChanged {
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<DetectionState>"))]
        old: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<DetectionState>"))]
        new: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        changes: Option<u32>,
    },
    OffloadChanged {
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<OffloadState>"))]
        old: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<OffloadState>"))]
        new: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        changes: Option<u32>,
    },
    UdpFlowsRecovered {
        #[serde(skip_serializing_if = "Option::is_none")]
        counts: Option<RecoveryCounts>,
    },
    UdpFlowsReset {
        #[serde(skip_serializing_if = "Option::is_none")]
        counts: Option<ResetCounts>,
    },
    KillSwitchBlocked {
        #[serde(skip_serializing_if = "Option::is_none")]
        address: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        protocol: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        uplink: Option<String>,
        /// The program or the VPN, only with evidence.
        #[serde(skip_serializing_if = "Option::is_none")]
        program: Option<String>,
    },
    BootstrapWindowChanged {
        #[serde(skip_serializing_if = "Option::is_none")]
        new: Option<WindowState>,
        #[serde(skip_serializing_if = "Option::is_none")]
        end: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<BootstrapWindowReason>,
    },
    PortalLoginStarted {
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<PortalStartReason>,
        #[serde(skip_serializing_if = "Option::is_none")]
        previous_end: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        end: Option<String>,
    },
    PortalLoginEnded {
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<PortalEndReason>,
    },
    OutageStarted {
        #[serde(skip_serializing_if = "Option::is_none")]
        start: Option<String>,
    },
    OutageEnded {
        #[serde(skip_serializing_if = "Option::is_none")]
        start: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        end: Option<String>,
        /// From the start to the end: on `CLOCK_BOOTTIME` within one boot,
        /// by the system clock across a reboot (FR-MAIL-5).
        #[serde(skip_serializing_if = "Option::is_none")]
        duration_seconds: Option<f64>,
        /// The paths whose passed rounds ended it.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        paths: Vec<OutagePath>,
    },
    GroupAttachmentFailed {
        #[serde(skip_serializing_if = "Option::is_none")]
        cgroup: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        unit: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<AttachmentFailure>,
        #[serde(skip_serializing_if = "Option::is_none")]
        errno: Option<i32>,
    },
    LaunchNotFollowed {
        #[serde(skip_serializing_if = "Option::is_none")]
        launcher: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        uid: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        scope: Option<String>,
    },
}

impl EventBody {
    /// `daemon_started`, with the contents its producers fill.
    pub fn daemon_started() -> EventBody {
        EventBody::DaemonStarted {
            reason: None,
            detail: None,
            start: None,
            digest: None,
        }
    }

    /// The event's type.
    pub fn event_type(&self) -> EventType {
        use EventBody as B;
        match self {
            B::DaemonStarted { .. } => EventType::DaemonStarted,
            B::DaemonStopping { .. } => EventType::DaemonStopping,
            B::ConfigReloaded { .. } => EventType::ConfigReloaded,
            B::ReloadFailed { .. } => EventType::ReloadFailed,
            B::PathStateChanged { .. } => EventType::PathStateChanged,
            B::PathLinkChanged { .. } => EventType::PathLinkChanged,
            B::PathAddressChanged { .. } => EventType::PathAddressChanged,
            B::PathGatewayChanged { .. } => EventType::PathGatewayChanged,
            B::ActiveSetChanged { .. } => EventType::ActiveSetChanged,
            B::UplinkDrained { .. } => EventType::UplinkDrained,
            B::UplinkUndrained {} => EventType::UplinkUndrained,
            B::ArtifactRepaired { .. } => EventType::ArtifactRepaired,
            B::ApplyFailed { .. } => EventType::ApplyFailed,
            B::StatusDegraded { .. } => EventType::StatusDegraded,
            B::StatusRecovered { .. } => EventType::StatusRecovered,
            B::SelectionChanged { .. } => EventType::SelectionChanged,
            B::OverlayChanged { .. } => EventType::OverlayChanged,
            B::VpnDefaultChanged { .. } => EventType::VpnDefaultChanged,
            B::DetectionChanged { .. } => EventType::DetectionChanged,
            B::OffloadChanged { .. } => EventType::OffloadChanged,
            B::UdpFlowsRecovered { .. } => EventType::UdpFlowsRecovered,
            B::UdpFlowsReset { .. } => EventType::UdpFlowsReset,
            B::KillSwitchBlocked { .. } => EventType::KillSwitchBlocked,
            B::BootstrapWindowChanged { .. } => EventType::BootstrapWindowChanged,
            B::PortalLoginStarted { .. } => EventType::PortalLoginStarted,
            B::PortalLoginEnded { .. } => EventType::PortalLoginEnded,
            B::OutageStarted { .. } => EventType::OutageStarted,
            B::OutageEnded { .. } => EventType::OutageEnded,
            B::GroupAttachmentFailed { .. } => EventType::GroupAttachmentFailed,
            B::LaunchNotFollowed { .. } => EventType::LaunchNotFollowed,
        }
    }

    /// The `type` word.
    pub fn type_str(&self) -> &'static str {
        self.event_type().as_str()
    }

    /// The contents as JSON fields (`type`, `old`, `new`, `reason`, ...),
    /// for the hooks' environment.
    pub fn fields(&self) -> serde_json::Map<String, Value> {
        match serde_json::to_value(self) {
            Ok(Value::Object(m)) => m,
            _ => serde_json::Map::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every variant serialises with the `type` of its [`EventType`].
    #[test]
    fn variants_carry_their_type() {
        let bodies = [
            EventBody::UplinkUndrained {},
            EventBody::ActiveSetChanged {
                old: vec!["a".into()],
                new: vec![],
            },
            EventBody::PathStateChanged {
                old: HealthState::Up,
                new: HealthState::Down,
                reason: TransitionReason::QualityDegraded,
                link: LinkChange::default(),
                failure: None,
            },
        ];
        for b in bodies {
            let v = serde_json::to_value(&b).unwrap();
            assert_eq!(v["type"], b.type_str());
        }
        let b = EventBody::PathStateChanged {
            old: HealthState::Up,
            new: HealthState::Down,
            reason: TransitionReason::ProbeFailed,
            link: LinkChange::default(),
            failure: None,
        };
        let f = b.fields();
        assert_eq!(f.get("reason"), Some(&Value::from("probe_failed")));
        assert_eq!(f.get("missing"), None);
    }

    /// A reload's added and removed objects, by their configured names.
    #[test]
    fn reload_changes_by_name() {
        let base = "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n";
        let old = crate::config::parse(&format!(
            "{base}[[uplink]]\nname = \"b\"\ninterface = \"wanb\"\npriority = 2\n[uplink.ipv4]\n\
             [[strategy]]\nname = \"s\"\ntiers = [[\"a\"], [\"b\"]]\n\
             [[policy]]\nname = \"p\"\nsource = \"192.168.1.0/24\"\nstrategy = \"s\"\n"
        ))
        .unwrap();
        let new = crate::config::parse(&format!(
            "{base}[[overlay]]\ninterface = \"wg0\"\n\
             [[policy]]\nname = \"r\"\nscope = \"local\"\nunit = \"unbound.service\"\nuplink = \"a\"\n"
        ))
        .unwrap();
        let added = ReloadChanges::between(&old, &new);
        assert_eq!(
            added,
            ReloadChanges {
                uplinks: vec![],
                overlays: vec!["wg0".into()],
                selections: vec!["uplink:a".into()],
                groups: vec!["unit:unbound.service".into()],
            }
        );
        let removed = ReloadChanges::between(&new, &old);
        assert_eq!(
            removed,
            ReloadChanges {
                uplinks: vec!["b".into()],
                overlays: vec![],
                selections: vec!["s".into()],
                groups: vec![],
            }
        );
    }
}
