//! The answers of the write endpoints (SPEC.md FR-API-3), the JSON output
//! of `check-config` and `reload` (FR-CFG-8) and the error body of every
//! refusal or failure. Their words are the registry's types.

use serde::Serialize;

use super::text::Bounded;
use super::{
    CheckFinding, CheckResult, ErrorCode, ForgetResult, LaunchResult, ReloadResult, StepKind, UnattachedReason,
    WriteResult,
};

/// The bound of an error's message, in bytes.
pub const MESSAGE_BYTES: usize = 1024;

/// `{"error": {"code": CODE, "message": TEXT}}` (FR-API-3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ErrorBody {
    pub error: ErrorDetail,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ErrorDetail {
    pub code: ErrorCode,
    pub message: Bounded<MESSAGE_BYTES>,
}

impl ErrorBody {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> ErrorBody {
        ErrorBody {
            error: ErrorDetail {
                code,
                message: Bounded::new(message),
            },
        }
    }
}

/// A step that failed while a command was being applied (FR-REC-5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FailedStep {
    pub kind: StepKind,
    pub operation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errno: Option<i32>,
}

/// The answer of a drain or an undrain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DrainAnswer {
    pub result: WriteResult,
    pub uplink: String,
    pub drained: bool,
    /// The generation that includes it, once applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failed_steps: Vec<FailedStep>,
    /// The strategies the drain leaves without candidates, per family, with
    /// what their policies then do (FR-SEL-4).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub strategies_without_candidates: Vec<StrategyWithoutCandidates>,
}

/// The answer of `portal-login` (FR-PORTAL-1, FR-API-3), once the window
/// is applied: its end, the families it routes, those suspended with the
/// reason their path is not ready, and, with the kill switch on, whether
/// the line's direct traffic is authorised for the window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PortalLoginAnswer {
    pub result: WriteResult,
    pub uplink: String,
    /// The window's end (RFC 3339, UTC).
    pub end: String,
    pub routed: Vec<crate::model::Family>,
    pub suspended: Vec<PortalSuspended>,
    /// With the kill switch on: whether the table authorising the line's
    /// direct traffic for the window is installed (FR-KS-4); absent with
    /// the kill switch off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_traffic_allowed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failed_steps: Vec<FailedStep>,
}

/// A family the window does not route while its path is not ready
/// (FR-PORTAL-1), with the path's readiness reason (FR-HEALTH-4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PortalSuspended {
    pub family: crate::model::Family,
    pub reason: String,
}

/// The answer of `portal-login --end` (FR-PORTAL-2, FR-API-3): whether a
/// window was ended; without one on that uplink, `ended` is false.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PortalLoginEndAnswer {
    pub result: WriteResult,
    pub uplink: String,
    pub ended: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failed_steps: Vec<FailedStep>,
}

/// A strategy left without candidates in a family (FR-SEL-4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct StrategyWithoutCandidates {
    pub family: crate::model::Family,
    pub strategy: String,
    pub last_resort: crate::config::LastResort,
}

/// The answer of `forget`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ForgetAnswer {
    pub result: ForgetResult,
    pub kind: crate::config::BindingKind,
    pub name: String,
    /// The number released, or kept reserved while incomplete.
    pub number: u32,
    /// Why the forget is `incomplete` (FR-MARK-4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// For an uplink, the conntrack entries whose label bit this clear
    /// cleared (FR-API-3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleared: Option<u64>,
    /// For a released group, whether the kernel's socket tables still show
    /// sockets carrying its value (FR-API-3, FR-MARK-4); absent for the
    /// other kinds, and when the tables could not be read, or found none
    /// while a protocol's table could not be listed (unknown).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sockets_left: Option<bool>,
}

impl ForgetAnswer {
    /// The group's number this forget released, whose sockets FR-MARK-4
    /// looks for; `None` for any other kind or result.
    pub fn released_group(&self) -> Option<crate::model::Number> {
        (self.kind == crate::config::BindingKind::Group && self.result == ForgetResult::Released)
            .then(|| u8::try_from(self.number).ok().and_then(crate::model::Number::new))
            .flatten()
    }
}

/// The answer of `reset-udp-flows` (FR-UDP-6, FR-API-3): the counts over
/// every uplink, and each uplink's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ResetAnswer {
    pub dry_run: bool,
    pub counts: super::event::ResetCounts,
    pub uplinks: Vec<UplinkResetAnswer>,
    /// Why the reset stopped before it examined every uplink, its counts
    /// being those so far; absent when it completed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
}

/// One uplink's part of a reset: a configured uplink, or a reserved id by
/// its key. A dry run lists its candidates, at most 10 000, and the number
/// not listed; `counts.selected` is their total.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UplinkResetAnswer {
    pub uplink: String,
    pub counts: super::event::ResetCounts,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidates: Option<Vec<UdpFlow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_listed: Option<u64>,
}

/// A UDP entry's original direction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UdpFlow {
    pub source: std::net::IpAddr,
    pub source_port: u16,
    pub destination: std::net::IpAddr,
    pub destination_port: u16,
}

/// The answer of `launch` and `attach` (FR-API-3); a refusal is an
/// [`ErrorBody`] whose code is the reason.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LaunchAnswer {
    pub result: LaunchResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<UnattachedReason>,
    /// `false` when the launch's record could not be written: its
    /// following does not survive a restart of the daemon (FR-API-3,
    /// FR-GRP-5); absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_written: Option<bool>,
}

/// `check-config --json` (FR-CFG-8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CheckAnswer {
    pub result: CheckResult,
    /// The SHA-256 of the bytes captured; absent without a capture.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    pub findings: Vec<CheckFinding>,
}

/// `reload`'s answer and `reload --json` (FR-CFG-8, FR-API-3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReloadAnswer {
    pub result: ReloadResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    pub findings: Vec<CheckFinding>,
    /// The generation that includes it, once applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
}

/// What `polywan events --follow --json` prints between events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NoticeKind {
    /// The daemon restarted: events from the start of its history.
    Reset,
    /// Events were evicted before they could be read.
    Truncated,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FollowNotice {
    pub notice: NoticeKind,
    pub instance: String,
}
