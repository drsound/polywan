//! The contents of each event type (SPEC.md FR-EV-1): one variant per type,
//! serialised with its `type`, whose reasons and enumerated values are the
//! registry's types, so that a producer cannot publish a reason or a value
//! that FR-EV-1 does not list. Contents that no package produces yet are
//! optional and absent; the package that implements the event fills them
//! (package 17 completes the coverage).

use serde::Serialize;
use serde_json::Value;

use super::{
    AttachmentFailure, BootstrapWindowReason, EventType, GatewayReason, HealthState, OnShutdown, PortalEndReason,
    PortalStartReason, PreviousRun, ReadinessReason, ReloadOutcome, RepairedKind, SelectionReason, StartKind, StepKind,
    TransitionReason, VpnDefaultState, WindowState,
};

/// A path's readiness, with the reason when it is not ready (FR-HEALTH-4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Readiness {
    pub ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<ReadinessReason>,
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
    DaemonStopping {
        #[serde(skip_serializing_if = "Option::is_none")]
        signal: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        on_shutdown: Option<OnShutdown>,
    },
    ConfigReloaded {
        #[serde(skip_serializing_if = "Option::is_none")]
        old: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        new: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<ReloadOutcome>,
    },
    ReloadFailed {
        #[serde(skip_serializing_if = "Option::is_none")]
        digest: Option<String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        codes: Vec<super::Code>,
    },
    PathStateChanged {
        old: HealthState,
        new: HealthState,
        reason: TransitionReason,
    },
    PathLinkChanged {
        #[serde(skip_serializing_if = "Option::is_none")]
        old: Option<Readiness>,
        #[serde(skip_serializing_if = "Option::is_none")]
        new: Option<Readiness>,
    },
    /// Old and new sources (`null` for none).
    PathAddressChanged {
        old: Option<String>,
        new: Option<String>,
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
    ArtifactRepaired {
        kind: RepairedKind,
        #[serde(skip_serializing_if = "Option::is_none")]
        artifact: Option<String>,
    },
    ApplyFailed {
        kind: StepKind,
        #[serde(skip_serializing_if = "Option::is_none")]
        operation: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        errno: Option<i32>,
        #[serde(skip_serializing_if = "Option::is_none")]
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
    VpnDefaultChanged {
        #[serde(skip_serializing_if = "Option::is_none")]
        old: Option<VpnDefaultState>,
        #[serde(skip_serializing_if = "Option::is_none")]
        new: Option<VpnDefaultState>,
    },
    DetectionChanged {
        #[serde(skip_serializing_if = "Option::is_none")]
        old: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        new: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        changes: Option<u32>,
    },
    OffloadChanged {
        #[serde(skip_serializing_if = "Option::is_none")]
        old: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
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
    /// The synthetic event of a notification test (FR-MAIL-4): not a type
    /// of FR-EV-1, never in the API's documents, the log or the ring.
    #[cfg_attr(feature = "schema", schemars(skip))]
    NotifyTest {},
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

    pub fn daemon_stopping() -> EventBody {
        EventBody::DaemonStopping {
            signal: None,
            on_shutdown: None,
        }
    }

    pub fn config_reloaded() -> EventBody {
        EventBody::ConfigReloaded {
            old: None,
            new: None,
            reason: None,
        }
    }

    pub fn reload_failed() -> EventBody {
        EventBody::ReloadFailed {
            digest: None,
            codes: Vec::new(),
        }
    }

    /// The event's type; `None` for the notification test's synthetic
    /// event.
    pub fn event_type(&self) -> Option<EventType> {
        use EventBody as B;
        Some(match self {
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
            B::NotifyTest {} => return None,
        })
    }

    /// The `type` word.
    pub fn type_str(&self) -> &'static str {
        self.event_type().map_or("notify_test", EventType::as_str)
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
            },
            EventBody::NotifyTest {},
        ];
        for b in bodies {
            let v = serde_json::to_value(&b).unwrap();
            assert_eq!(v["type"], b.type_str());
        }
        let b = EventBody::PathStateChanged {
            old: HealthState::Up,
            new: HealthState::Down,
            reason: TransitionReason::ProbeFailed,
        };
        let f = b.fields();
        assert_eq!(f.get("reason"), Some(&Value::from("probe_failed")));
        assert_eq!(f.get("missing"), None);
    }
}
