//! The status snapshot of `GET /v1/status` (SPEC.md FR-API-2): published by
//! the State task after its changes, read by the API without touching the
//! routing state (FR-API-4, IMPL-4). It holds operational fields only, never
//! configuration contents or diagnostics.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::Serialize;

use crate::config::BindingKind;
use crate::doc::{Bounded, BoundedList, Finding};

/// The bounds of the status's lists whose length depends on the running
/// system rather than on the configuration (FR-API-6), and of its free
/// texts.
pub mod bound {
    /// Active findings.
    pub const FINDINGS: usize = 256;
    /// Groups of ended degraded findings.
    pub const INCIDENTS: usize = 32;
    /// Control groups attached to one group.
    pub const ATTACHED: usize = 256;
    /// Pending, and failed, attachments of one group.
    pub const PENDING: usize = 64;
    /// Registered services.
    pub const SERVICES: usize = 256;
    /// Each list of the launches and scopes followed (FR-GRP-5).
    pub const FOLLOWING: usize = 64;
    /// Offload's reasons.
    pub const OFFLOAD_REASONS: usize = 64;
    /// A path's local addresses.
    pub const ADDRESSES: usize = 32;
    /// Prefixes: an overlay's rejecting routes, the VPN default's copies,
    /// an uplink's local networks.
    pub const PREFIXES: usize = 64;
    /// Destinations the kill switch blocked (the most recent kept).
    pub const BLOCKED: usize = 64;
    /// On-link prefixes the local-network exception left out.
    pub const EXCLUDED: usize = 64;
    /// tailscaled's health messages.
    pub const HEALTH: usize = 8;
    /// A free text: a control group's path, a unit's name.
    pub const TEXT: usize = 1024;
}

/// A free text of the status (a control group, a scope): printable, and
/// cut with an indication beyond `N` bytes ([`bound::TEXT`] for most).
pub fn text<const N: usize>(s: &str) -> Bounded<N> {
    Bounded::new(crate::doc::printable(s, usize::MAX))
}

/// The status document's sections, in FR-API-6's order.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Status {
    pub daemon: DaemonSection,
    pub status: OverallStatus,
    pub features: Features,
    pub findings: FindingsSection,
    pub paths: Vec<PathStatus>,
    pub uplinks: Vec<UplinkStatus>,
    pub downlinks: Vec<DownlinkStatus>,
    /// The members of each managed family's active set, by uplink name.
    pub active_sets: BTreeMap<&'static str, Vec<String>>,
    /// FR-API-6's `selections` (FR-SEL-5): every selection with a number.
    pub selections: Vec<SelectionStatus>,
    /// FR-API-6's `overlays` (FR-ROUTE-7, FR-KS-5).
    pub overlays: Vec<OverlayStatus>,
    /// FR-API-6's `vpn_default` per managed family (FR-ROUTE-9, FR-KS-9):
    /// `in_use` with the interface and the prefixes copied, `none`, or
    /// `not_used` with the codes of the findings that say why.
    pub vpn_default: BTreeMap<&'static str, crate::vpn::Published>,
    /// FR-API-6's `kill_switch` (FR-KS-2, FR-KS-9, FR-KS-12).
    pub kill_switch: KillSwitchStatus,
    /// FR-API-6's `offload` (FR-OFL-1, FR-OFL-7, FR-OFL-9, PLAT-6).
    pub offload: OffloadStatus,
    /// FR-API-6's `udp_recovery` (FR-UDP-2, PLAT-6).
    pub udp_recovery: UdpRecoveryStatus,
    /// FR-API-6's `portal_login`: the open window (FR-PORTAL-3), or none.
    pub portal_login: Option<PortalStatus>,
    /// FR-API-6's `groups` (FR-GRP-1, FR-GRP-2, FR-GRP-5).
    pub groups: GroupsStatus,
    /// FR-API-6's `bindings` (FR-MARK-4).
    pub bindings: Bindings,
    /// FR-API-6's `notifications` (FR-MAIL-3, FR-MAIL-5, FR-EV-3).
    pub notifications: NotificationsStatus,
}

/// FR-API-6's `daemon`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DaemonSection {
    pub version: &'static str,
    pub instance: String,
    /// When the daemon started (RFC 3339, UTC).
    pub started: String,
    /// Seconds since the daemon started, when the document is read.
    #[cfg_attr(feature = "schema", schemars(with = "u64"))]
    pub uptime_seconds: Uptime,
    /// How the previous run ended, as `daemon_started` reports it.
    pub previous_run: PreviousRunStatus,
    pub config_digest: String,
    pub generation: Generations,
    /// The last reload since the daemon started, `null` before one.
    pub last_reload: Option<LastReload>,
    /// `router` (downlinks configured) or `host` (FR-CFG-11).
    pub mode: Mode,
    /// `managed` or `external` (FR-FW-1, FR-FW-2).
    pub firewall: crate::config::FirewallMode,
}

/// The time since a start, serialised as whole seconds when the document
/// is serialised.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Uptime(pub Option<std::time::Instant>);

impl Serialize for Uptime {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0.map_or(0, |t| t.elapsed().as_secs()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PreviousRunStatus {
    pub reason: crate::doc::PreviousRun,
    /// The signal's name or the exit status, with `signal` or `exit`.
    pub detail: Option<String>,
}

impl Default for PreviousRunStatus {
    fn default() -> PreviousRunStatus {
        PreviousRunStatus {
            reason: crate::doc::PreviousRun::Unknown,
            detail: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LastReload {
    /// When it was requested (RFC 3339, UTC).
    pub at: String,
    pub result: crate::doc::ReloadResult,
    /// The digest of the configuration it read, when it was read.
    pub digest: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Router,
    Host,
}

/// FR-API-6's `status` (FR-API-7).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OverallStatus {
    pub state: StatusState,
    /// The codes of the active degraded findings, each once.
    pub reasons: Vec<crate::doc::Code>,
    /// Since when the overall status is in its state (RFC 3339, UTC).
    pub since: String,
    /// The summary line, also systemd's `STATUS=` (IMPL-10).
    pub summary: Bounded<SUMMARY_LINE_BYTES>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum StatusState {
    #[default]
    Ok,
    Degraded,
}

impl StatusState {
    pub fn as_str(self) -> &'static str {
        match self {
            StatusState::Ok => "ok",
            StatusState::Degraded => "degraded",
        }
    }
}

/// The bound of the summary line, in bytes.
pub const SUMMARY_LINE_BYTES: usize = 1024;

/// How many degraded findings' summaries the summary line names.
const SUMMARY_FINDINGS: usize = 3;

/// FR-API-6's `features`: each feature's state, the reduced features, and
/// per code the number of active findings (as `polywan_findings` counts
/// them), all computed from every active finding before any truncation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Features {
    pub offload: FeatureStatus,
    pub udp_recovery: FeatureStatus,
    pub kill_switch: FeatureStatus,
    pub overlays: FeatureStatus,
    pub groups: FeatureStatus,
    pub notifications: FeatureStatus,
    /// The features whose state is `reduced` (FR-API-7).
    pub reduced: Vec<crate::doc::Feature>,
    /// Per code, the number of active findings.
    pub counts: BTreeMap<crate::doc::Code, u64>,
    /// Per code and severity, as `polywan_findings` reports them.
    #[serde(skip)]
    pub by_severity: BTreeMap<(crate::doc::Code, crate::doc::Severity), u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FeatureStatus {
    pub state: FeatureState,
    /// With `reduced`: the codes of the findings that reduce it.
    pub codes: Vec<crate::doc::Code>,
    /// With `reduced`: since when (the earliest of those findings).
    pub since: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FeatureState {
    #[default]
    Full,
    Reduced,
    /// Not in effect: turned off, not configured, or without effect in
    /// this mode.
    Off,
}

/// The features' states from every active finding: `off` where `off`
/// says so, `reduced` while a degraded or warning finding naming the
/// feature is active, `full` otherwise.
pub fn features(findings: &[Finding], off: impl Fn(crate::doc::Feature) -> bool) -> Features {
    use crate::doc::Feature as F;
    let state = |feature: F| -> FeatureStatus {
        if off(feature) {
            return FeatureStatus {
                state: FeatureState::Off,
                ..FeatureStatus::default()
            };
        }
        let reducing: Vec<&Finding> = findings.iter().filter(|f| f.feature() == Some(feature)).collect();
        if reducing.is_empty() {
            return FeatureStatus::default();
        }
        let codes: std::collections::BTreeSet<crate::doc::Code> = reducing.iter().map(|f| f.code()).collect();
        FeatureStatus {
            state: FeatureState::Reduced,
            codes: codes.into_iter().collect(),
            since: reducing.iter().map(|f| f.since()).min().map(str::to_owned),
        }
    };
    let states = F::ALL.map(state);
    let reduced = F::ALL
        .into_iter()
        .zip(&states)
        .filter_map(|(f, s)| (s.state == FeatureState::Reduced).then_some(f))
        .collect();
    let [offload, udp_recovery, kill_switch, overlays, groups, notifications] = states;
    let mut out = Features {
        offload,
        udp_recovery,
        kill_switch,
        overlays,
        groups,
        notifications,
        reduced,
        counts: BTreeMap::new(),
        by_severity: BTreeMap::new(),
    };
    for f in findings {
        *out.counts.entry(f.code()).or_default() += 1;
        *out.by_severity.entry((f.code(), f.severity())).or_default() += 1;
    }
    out
}

/// FR-API-6's `findings`: the active findings, degraded ones first
/// (FR-API-6's order), and the incidents.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FindingsSection {
    #[serde(flatten)]
    pub active: BoundedList<Finding, { bound::FINDINGS }>,
    pub incidents: Incidents,
}

/// FR-API-7's incidents: the ended degraded findings grouped by code and
/// object, the most recently ended first (`omitted`: the groups evicted
/// beyond the bound), and per code the appearances of degraded
/// findings since the daemon started, which no eviction lowers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Incidents {
    #[serde(flatten)]
    pub ended: BoundedList<Incident, { bound::INCIDENTS }>,
    pub appearances: BTreeMap<crate::doc::Code, u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Incident {
    pub code: crate::doc::Code,
    pub object: crate::doc::Object,
    /// The summary of its last appearance.
    pub summary: Bounded<{ crate::doc::finding::SUMMARY_BYTES }>,
    /// When it first appeared, and when it last ended (RFC 3339, UTC).
    pub first: String,
    pub last: String,
    /// Its ended appearances.
    pub count: u64,
}

/// The degraded findings' history (FR-API-7): kept by the State task,
/// observed at each publication.
#[derive(Clone, Debug, Default)]
pub struct IncidentLog {
    /// The active degraded findings: since and summary.
    active: BTreeMap<(crate::doc::Code, crate::doc::Object), (String, String)>,
    /// Most recently ended first.
    ended: std::collections::VecDeque<Incident>,
    evicted: usize,
    appearances: BTreeMap<crate::doc::Code, u64>,
}

impl IncidentLog {
    /// Observes the active findings at `now` (RFC 3339, UTC): appearances
    /// counted, ended degraded findings grouped. Returns the overall
    /// status's transition: `Some(true)` when the first degraded finding
    /// appeared, `Some(false)` when the last ended.
    pub fn observe(&mut self, findings: &[Finding], now: &str) -> Option<bool> {
        let was = !self.active.is_empty();
        let current: BTreeMap<_, _> = findings
            .iter()
            .filter(|f| f.severity() == crate::doc::Severity::Degraded)
            .map(|f| {
                (
                    (f.code(), f.object().clone()),
                    (f.since().to_owned(), f.summary().to_owned()),
                )
            })
            .collect();
        for (code, _) in current.keys().filter(|k| !self.active.contains_key(*k)) {
            *self.appearances.entry(*code).or_default() += 1;
        }
        let ended: Vec<_> = self
            .active
            .iter()
            .filter(|(k, _)| !current.contains_key(*k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for ((code, object), (since, summary)) in ended {
            let mut group = match self.ended.iter().position(|i| i.code == code && i.object == object) {
                Some(at) => self.ended.remove(at).expect("position is within the list"),
                None => Incident {
                    code,
                    object,
                    summary: Bounded::new(""),
                    first: since,
                    last: String::new(),
                    count: 0,
                },
            };
            group.summary = Bounded::new(summary);
            group.last = now.to_owned();
            group.count += 1;
            self.ended.push_front(group);
            if self.ended.len() > bound::INCIDENTS {
                self.ended.pop_back();
                self.evicted += 1;
            }
        }
        self.active = current;
        let is = !self.active.is_empty();
        (was != is).then_some(is)
    }

    pub fn published(&self) -> Incidents {
        Incidents {
            ended: BoundedList::with_omitted(self.ended.iter().cloned().collect(), self.evicted),
            appearances: self.appearances.clone(),
        }
    }
}

/// FR-API-6's order of the findings, which truncation keeps: degraded,
/// warning, info; within each, the oldest first, then by code and
/// object, so that the entries shown stay stable as conditions arrive.
pub fn order(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        (a.severity(), a.since(), a.code(), a.object()).cmp(&(b.severity(), b.since(), b.code(), b.object()))
    });
}

/// The summary line (FR-API-6, IMPL-10): the overall status, the
/// summaries of the first degraded findings of `ordered` and how many more,
/// then each managed family's active set.
pub fn summary_line(
    state: StatusState,
    ordered: &[Finding],
    active_sets: &BTreeMap<&'static str, Vec<String>>,
) -> Bounded<SUMMARY_LINE_BYTES> {
    let mut s = format!("status {}", state.as_str());
    let degraded: Vec<&str> = ordered
        .iter()
        .filter(|f| f.severity() == crate::doc::Severity::Degraded)
        .map(Finding::summary)
        .collect();
    if !degraded.is_empty() {
        s += ": ";
        s += &degraded[..degraded.len().min(SUMMARY_FINDINGS)].join("; ");
        if degraded.len() > SUMMARY_FINDINGS {
            s += &format!("; and {} more", degraded.len() - SUMMARY_FINDINGS);
        }
    }
    for (family, set) in active_sets {
        let names = if set.is_empty() { "none".into() } else { set.join(", ") };
        s += &format!("; active {family}: {names}");
    }
    Bounded::new(s)
}

/// FR-API-6's `groups`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GroupsStatus {
    pub availability: GroupsAvailability,
    pub groups: Vec<GroupStatus>,
    /// The registered services (FR-GRP-2).
    pub services: BoundedList<ServiceStatus, { bound::SERVICES }>,
    /// The launches not followed and not followable, and the unmatched
    /// scopes (FR-GRP-5).
    pub launches_not_followed: BoundedList<LaunchNotFollowed, { bound::FOLLOWING }>,
    pub launches_not_followable: BoundedList<LaunchNotFollowable, { bound::FOLLOWING }>,
    pub unmatched_scopes: BoundedList<UnmatchedScope, { bound::FOLLOWING }>,
}

/// A scope proven a launch's that PolyWAN could not attach to the
/// launch's group (FR-GRP-5); tried again while it lives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LaunchNotFollowed {
    /// The launcher group's key.
    pub group: String,
    pub uid: u32,
    /// The launch scope's control group.
    pub launch: Bounded<{ bound::TEXT }>,
    /// The scope the launched program moved to.
    pub scope: Bounded<{ bound::TEXT }>,
    /// The process to attach by hand (`polywan attach NAME --pid PID`).
    pub pid: u32,
    /// The reason; the kernel's error is in the finding's detail and the
    /// log (FR-API-2).
    pub reason: crate::doc::AttachmentFailure,
}

/// A launch whose moved programs are not followed now
/// (`record_missing`, `bound`) or would not be after a restart of the
/// daemon (`unrecorded`) (FR-GRP-5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LaunchNotFollowable {
    /// The launcher group's key.
    pub group: String,
    /// The launch scope's control group.
    pub launch: Bounded<{ bound::TEXT }>,
    /// `unrecorded`, `record_missing` or `bound`.
    pub reason: &'static str,
}

/// A scope that appeared within a minute of a launch of its user and that
/// no launch explains (FR-GRP-5), shown for 10 min.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UnmatchedScope {
    pub uid: u32,
    /// Its control group.
    pub scope: Bounded<{ bound::TEXT }>,
    /// The PID its name gives (absent for a Snap scope).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

/// The availability test's result, with the invocation that produced it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GroupsAvailability {
    /// `available`, `unavailable` or `not_tested`.
    #[cfg_attr(feature = "schema", schemars(extend("enum" = ["available", "unavailable", "not_tested"])))]
    pub state: &'static str,
    /// Why unavailable, with the remedy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Whether the unavailability is transient (retried).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transient: Option<bool>,
    /// `startup`, `reload` or `retry`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invocation: Option<&'static str>,
    /// When the test ran (RFC 3339, UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
}

/// A group (FR-API-6): its key, number, attached control groups with
/// their units, pending and failed attachments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GroupStatus {
    pub key: String,
    pub number: u8,
    /// For a `unit` group, the unit its name designates now (the unit an
    /// alias resolves to), `null` while unresolved; absent for the other
    /// kinds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<Option<String>>,
    pub attached: BoundedList<AttachedCgroup, { bound::ATTACHED }>,
    pub pending: BoundedList<Bounded<{ bound::TEXT }>, { bound::PENDING }>,
    pub failed: BoundedList<Bounded<{ bound::TEXT }>, { bound::PENDING }>,
    /// For an `application` or launcher group, the control groups that a
    /// `unit` group covers (FR-GRP-1): not attached, the unit's policy
    /// applying there.
    pub covered: BoundedList<CoveredCgroup, { bound::PENDING }>,
}

/// A control group of an `application` or launcher group that a `unit`
/// group covers (FR-GRP-1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CoveredCgroup {
    pub cgroup: Bounded<{ bound::TEXT }>,
    /// The key of the `unit` group that covers it.
    pub by: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AttachedCgroup {
    pub cgroup: Bounded<{ bound::TEXT }>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Attached while it ran: its older sockets are not marked.
    pub in_place: bool,
    /// Adopted after a crash without its record (FR-GRP-1).
    pub coverage_unknown: bool,
    pub since: String,
}

/// A registered service (FR-GRP-2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ServiceStatus {
    pub unit: String,
    pub group: String,
    /// `attached`, `attached_in_place`, `coverage_unknown`, `unattached`,
    /// `kept_from_starting` or `stopped`.
    #[cfg_attr(feature = "schema", schemars(extend("enum" = ["attached", "attached_in_place", "coverage_unknown", "unattached", "kept_from_starting", "stopped"])))]
    pub attachment: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<crate::doc::UnattachedReason>,
    /// Its effective handshake: `effective`, `missing`, `shadowed`,
    /// `ignored` or `wrong_arguments`; absent until read, and for a service
    /// the system manager does not know.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("enum" = ["effective", "missing", "shadowed", "ignored", "wrong_arguments"])))]
    pub handshake: Option<&'static str>,
}

/// FR-API-6's `notifications`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NotificationsStatus {
    /// Email; `null` without `[notify.email]`.
    pub email: Option<EmailStatus>,
    /// The outage in progress (FR-MAIL-5), or none.
    pub outage: Option<OutageStatus>,
    /// Per notifier (`email`, `hooks`), the events dropped because its
    /// queue was full (FR-EV-3).
    pub dropped: BTreeMap<&'static str, u64>,
}

/// Email's state (FR-MAIL-3, FR-MAIL-5).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EmailStatus {
    /// Delayed messages: those a failed submission left waiting, combined
    /// into one backlog.
    pub delayed: u64,
    /// Since when submissions fail (RFC 3339, UTC), while they do.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failing_since: Option<String>,
    pub last_attempt_failed: bool,
    /// Whether the last write of the email state succeeded.
    pub state_persisted: bool,
}

/// The outage in progress (FR-MAIL-5).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OutageStatus {
    /// When it started (RFC 3339, UTC).
    pub start: String,
    /// The paths still `down` (`UPLINK FAMILY`).
    pub down: Vec<String>,
}

/// The open portal-login window (FR-PORTAL-3).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PortalStatus {
    pub uplink: String,
    /// Its end (RFC 3339, UTC).
    pub end: String,
    pub routed: Vec<crate::model::Family>,
    pub suspended: Vec<crate::doc::answer::PortalSuspended>,
    /// With the kill switch on: "direct traffic through this line allowed
    /// for the portal-login window", once the table that authorises it is
    /// installed (FR-KS-4); absent with the kill switch off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_traffic: Option<String>,
}

/// Flow offload's state, its reasons and its retirements.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OffloadStatus {
    /// `active`, `suspended`, `inactive` or `removal_failed`.
    #[cfg_attr(feature = "schema", schemars(extend("enum" = ["active", "suspended", "inactive", "removal_failed"])))]
    pub state: &'static str,
    /// Why inactive: the first that holds of `off`, `external_mode`,
    /// `host_mode` and `kernel`; `null` otherwise.
    #[cfg_attr(feature = "schema", schemars(extend("enum" = ["off", "external_mode", "host_mode", "kernel", null])))]
    pub reason: Option<&'static str>,
    /// Every reason it is suspended or warned about, with since when; those
    /// of one interface are also in its row of `uplinks` or `downlinks`.
    pub reasons: BoundedList<OffloadReason, { bound::OFFLOAD_REASONS }>,
    pub retirements: OffloadRetirements,
    /// The evidence sets of the flowtable installed (FR-OFL-4).
    pub evidence: OffloadEvidence,
    /// The connections the flowtable holds, from the last sample; `null`
    /// before one, and without a flowtable.
    pub flowtable: Option<FlowtableCounters>,
}

/// The evidence sets (FR-OFL-4): their failed updates, read every 10 s,
/// and their occupancy, sampled every 30 s while the flowtable is
/// installed, and within 5 s after a change of the sets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OffloadEvidence {
    /// The updates a full set refused since the start, of every set: those
    /// connections stayed on the slow path.
    pub failed_updates: u64,
    /// When the occupancy was sampled (RFC 3339, UTC); absent before the
    /// first sample and right after a change of the sets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sampled: Option<String>,
    pub sets: Vec<EvidenceSetStatus>,
}

/// One evidence set: the packets of one family, protocol and direction
/// that arrived on one interface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EvidenceSetStatus {
    pub interface: String,
    /// `ipv4` or `ipv6`.
    pub family: &'static str,
    /// `tcp` or `udp`.
    pub protocol: &'static str,
    /// `original` or `reply`.
    pub direction: &'static str,
    /// The elements at the last sample; absent when not sampled or not
    /// readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elements: Option<u64>,
    pub capacity: u32,
    /// Since the start.
    pub failed_updates: u64,
}

/// The connections the flowtable held at the last sample (FR-OFL-11),
/// from conntrack: approximate, since connections enter and leave it all
/// the time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FlowtableCounters {
    /// RFC 3339, UTC.
    pub sampled: String,
    /// Whether conntrack accounting is on (`net.netfilter.nf_conntrack_acct`):
    /// without it no packets and bytes are counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accounting: Option<bool>,
    /// Absent when conntrack could not be read in time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connections: Option<u64>,
    /// With accounting: conntrack's totals of these connections, both
    /// directions since each began, the slow path's packets included; they
    /// can decrease as connections end.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packets: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OffloadReason {
    pub code: crate::doc::Code,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// RFC 3339, UTC.
    pub since: String,
}

/// The retirements (FR-OFL-5, FR-OFL-10, FR-MET-2's causes).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OffloadRetirements {
    /// The successful ones, per cause.
    pub by_cause: BTreeMap<&'static str, u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last: Option<LastRetirement>,
    /// RFC 3339, UTC.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_success: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LastRetirement {
    pub cause: &'static str,
    /// RFC 3339, UTC.
    pub at: String,
    pub succeeded: bool,
}

/// Whether offload may use a configured interface and, if not, why
/// (FR-OFL-3); when it may, the reasons it is suspended for that
/// interface alone (FR-OFL-7's bridge filter).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct InterfaceOffload {
    pub eligible: bool,
    /// `opt_out`, `absent`, `unsupported_device`, `ppp_unidentified`,
    /// `ppp_not_pppoe`, `kernel_pppoe` or `kernel_tagged_vlan`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("enum" = ["opt_out", "absent", "unsupported_device", "ppp_unidentified", "ppp_not_pppoe", "kernel_pppoe", "kernel_tagged_vlan"])))]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub suspended: Vec<OffloadReason>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DownlinkStatus {
    /// As an uplink's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(flatten)]
    pub identity: IdentityStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offload: Option<InterfaceOffload>,
}

/// What recovery's best effort is (FR-UDP-2), in the status.
pub const RECOVERY_NOTE: &str = "UDP recovery is a best-effort reselection based on each flow's original classification: flows are judged by the policy and lines they were classified with, not by the current configuration.";

/// UDP recovery: in effect or not, and the entries awaiting a retry.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UdpRecoveryStatus {
    /// `active` or `inactive`.
    #[cfg_attr(feature = "schema", schemars(extend("enum" = ["active", "inactive"])))]
    pub state: &'static str,
    /// Why inactive: `off` or `host_mode`; `null` while active.
    #[cfg_attr(feature = "schema", schemars(extend("enum" = ["off", "host_mode", null])))]
    pub reason: Option<&'static str>,
    pub note: &'static str,
    /// Per failed path, the entries refused as accelerated and retried at
    /// its next evaluation (PLAT-6).
    pub refused: Vec<RefusedStatus>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RefusedStatus {
    pub uplink: String,
    pub family: &'static str,
    pub entries: u64,
}

/// The kill switch: its stages' counts, what it blocked, the local
/// networks it lets through.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct KillSwitchStatus {
    /// `on` or `off`.
    #[cfg_attr(feature = "schema", schemars(extend("enum" = ["on", "off"])))]
    pub state: &'static str,
    /// Per stage (`forward`, `output`, `final`), the packets it rejected or
    /// dropped since the table was last replaced (FR-KS-2).
    pub stages: BTreeMap<&'static str, u64>,
    /// The destinations it blocked, most recent first (FR-KS-9).
    pub blocked: BoundedList<BlockedStatus, { bound::BLOCKED }>,
    /// Per rejecting stage (`forward`, `output`), the rejected packets not
    /// represented in the current record: the stage's counters less the
    /// record's elements' counters, of the same table, approximate (a full
    /// record keeps its destinations; elements expire 10 minutes after
    /// their last packet).
    pub not_recorded: BTreeMap<&'static str, u64>,
    /// Per uplink, its local networks (FR-KS-12), while the kill switch is
    /// on.
    pub local_networks: Vec<LocalNetworkStatus>,
    /// Per opted-in overlay, its DNS bootstrap window: open with its end, or
    /// closed with when the next may open (FR-KS-10).
    pub bootstrap: Vec<crate::bootstrap::WindowStatus>,
    /// The portal-login window's authorisation while it lasts (FR-KS-4):
    /// its uplink and end, once the table holding it is installed; `null`
    /// otherwise.
    pub portal_login: Option<KillSwitchPortal>,
    /// A Tailscale overlay's tailscaled while it has not connected for more
    /// than a minute (FR-KS-9); `null` otherwise.
    pub tailscale: Option<TailscaleStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct KillSwitchPortal {
    pub uplink: String,
    /// The authorisation's end (RFC 3339, UTC).
    pub until: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TailscaleStatus {
    pub overlay: String,
    /// tailscaled's `BackendState`.
    pub state: Bounded<64>,
    /// Its own health messages.
    pub health: BoundedList<Bounded<256>, { bound::HEALTH }>,
    /// The packets of its connections the kill switch rejected.
    pub rejected: u64,
}

/// A destination the kill switch blocked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BlockedStatus {
    pub address: IpAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// As nftables names it (`tcp`, `udp`, `icmp`, `ipv6-icmp`), or its
    /// number.
    pub protocol: String,
    /// The uplink it was to leave through, by name (its interface when no
    /// configured uplink has it).
    pub uplink: String,
    pub family: &'static str,
    /// `forward` or `output`.
    pub stage: &'static str,
    /// Rejected packets: a program's retries count each time.
    pub packets: u64,
    /// When a reading first showed it, and when its last packet was
    /// rejected (to the second).
    pub first: String,
    pub last: String,
    /// What reports it: `undeclared_vpn` (FR-KS-9's text), one of
    /// FR-KS-12's codes or `local_network` (the link's own traffic),
    /// `kill_switch_unmanaged_family`, `foreign_mark_socket` or
    /// `overlay_transport` (a declared overlay's transport before its
    /// derivation).
    pub report: &'static str,
    /// The program, from the kernel's socket tables, or the overlay.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

/// An uplink's local networks (FR-KS-12).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LocalNetworkStatus {
    pub uplink: String,
    /// Per family, whether managed or not.
    pub families: BTreeMap<&'static str, LocalFamilyStatus>,
    /// The packets the exception permitted, counted in the final stage
    /// (permission, not proof of delivery); with the key on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permitted: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LocalFamilyStatus {
    /// The local networks: allowed with the key on.
    pub allowed: BoundedList<String, { bound::PREFIXES }>,
    /// The on-link prefixes left out (a hostile network can announce
    /// many).
    pub excluded: BoundedList<ExcludedPrefix, { bound::EXCLUDED }>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExcludedPrefix {
    pub prefix: String,
    /// `public`, `overlay_routes` or `default_like`.
    pub reason: &'static str,
    /// The overlay whose routes hold it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay: Option<String>,
}

/// A declared overlay: its derivation and what its table offers, routing
/// coverage, never a statement of connectivity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OverlayStatus {
    pub interface: String,
    /// `wireguard` or `tailscale`, once the system shows which.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<&'static str>,
    pub id: u8,
    /// `derived`, `interface_absent` or `not_derived`.
    #[cfg_attr(feature = "schema", schemars(extend("enum" = ["derived", "interface_absent", "not_derived"])))]
    pub derivation: &'static str,
    /// With `not_derived`: the finding that explains why, once reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding: Option<crate::doc::Code>,
    /// The sub-reason of a refusal (FR-API-8).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// The transport selector, `MARK/MASK`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<u32>,
    /// Per managed family.
    pub families: BTreeMap<&'static str, OverlayFamily>,
    /// The first waiting state that applies (FR-API-6):
    /// `waiting_for_derivation` (kill switch on), `waiting_for_endpoint`
    /// (either mode), `waiting_for_tunnel` (kill switch on).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("enum" = ["waiting_for_derivation", "waiting_for_endpoint", "waiting_for_tunnel"])))]
    pub waiting: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OverlayFamily {
    /// `whole_family`, `partial` or `none`.
    pub coverage: &'static str,
    /// `present`, `never_present` (since the daemon started) or `withdrawn`.
    pub default_route: &'static str,
    /// The prefixes of the table's reject routes, rejected at the overlay
    /// bypass when a lookup selects them.
    pub rejecting: BoundedList<String, { bound::PREFIXES }>,
    /// Usable for some destination of the family, which an overlay that
    /// waits for an endpoint never is (FR-ROUTE-7,
    /// `polywan_overlay_usable`).
    #[serde(skip)]
    pub usable: bool,
}

/// A selection with a number and its outcome per managed family.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SelectionStatus {
    /// As FR-MARK-4 writes it: the strategy's name, or `uplink:NAME`.
    pub key: String,
    pub number: u8,
    /// The uplinks of its tiers (`polywan_selection_member`).
    #[serde(skip)]
    pub uplinks: Vec<String>,
    pub families: BTreeMap<&'static str, SelectedStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SelectedStatus {
    /// The selected tier, counted from 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<u32>,
    pub members: Vec<String>,
    pub reason: crate::doc::SelectionReason,
    /// With `empty`: what the selection's policies then do, `default`
    /// (the default stage) or `block`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub when_empty: Vec<&'static str>,
    pub message: String,
}

/// What a selection's policies in a family do while it is empty (§4.5):
/// those falling through take the default stage, terminal ones block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WhenEmpty {
    pub default: bool,
    pub block: bool,
}

impl WhenEmpty {
    /// `when_empty`'s words.
    pub fn words(self) -> Vec<&'static str> {
        [(self.block, "block"), (self.default, "default")]
            .into_iter()
            .filter_map(|(on, w)| on.then_some(w))
            .collect()
    }
}

/// The words of FR-SEL-5's reason: the tiers before the selected one, or
/// the last resort.
pub fn selection_message(s: &crate::select::Selected, when_empty: WhenEmpty) -> String {
    use crate::doc::SelectionReason as R;
    let list = |n: usize| -> String {
        let t: Vec<String> = (1..=n).map(|i| i.to_string()).collect();
        match t.as_slice() {
            [one] => format!("tier {one} has"),
            [rest @ .., last] => format!("tiers {} and {last} have", rest.join(", ")),
            [] => String::new(),
        }
    };
    match (s.reason, s.tier) {
        (R::Healthy, Some(0)) => "tier 1 has a healthy candidate".into(),
        (R::Healthy, Some(i)) => format!("tier {}: {} no healthy candidate", i + 1, list(i)),
        (R::LastResortReady, Some(i)) => format!(
            "no tier has a healthy candidate; last resort: ready, the candidates of tier {} regardless of health",
            i + 1
        ),
        _ => {
            let then = match (when_empty.default, when_empty.block) {
                (false, true) => "its connections are rejected",
                (true, false) => "its connections take the default stage",
                (false, false) => "no policy of this family uses it",
                (true, true) => {
                    "connections of its falling-through policies take the default stage, those of its terminal policies are rejected"
                }
            };
            format!("no tier has a healthy candidate: {then}")
        }
    }
}

/// Every binding of the manifest with whether the running configuration
/// uses it, the counts per kind, and the pending label clears (FR-MARK-4).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Bindings {
    pub kinds: Vec<KindBindings>,
    pub pending_clears: Vec<PendingClear>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct KindBindings {
    pub kind: BindingKind,
    pub keys: Vec<KeyBinding>,
    pub used: u32,
    pub reserved: u32,
    /// Free numbers of the kind's numbering: uplinks and overlays share
    /// the path ids.
    pub free: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct KeyBinding {
    pub key: String,
    pub number: u8,
    /// Used by the running configuration; otherwise reserved until
    /// `polywan forget`.
    pub in_use: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PendingClear {
    pub uplink: String,
    pub number: u8,
    /// When `forget uplink` first asked for it (RFC 3339, UTC).
    pub since: String,
}

impl Bindings {
    /// The bindings of `manifest`, in use when the resolution `config`
    /// uses their key.
    pub fn of(manifest: &crate::state::Manifest, config: &crate::config::Resolved) -> Bindings {
        let kinds = BindingKind::ALL
            .into_iter()
            .map(|kind| {
                let keys: Vec<KeyBinding> = manifest
                    .bindings
                    .iter()
                    .filter(|b| b.kind == kind)
                    .map(|b| KeyBinding {
                        key: b.key.clone(),
                        number: b.number,
                        in_use: config.bindings.iter().any(|u| u.kind == kind && u.key == b.key),
                    })
                    .collect();
                let in_use = keys.iter().filter(|k| k.in_use).count() as u32;
                let numbers = kind.numbers();
                let taken = manifest.bindings.iter().filter(|b| b.kind.numbers() == numbers).count() as u32;
                KindBindings {
                    kind,
                    used: in_use,
                    reserved: keys.len() as u32 - in_use,
                    free: u32::from(numbers.max()).saturating_sub(taken),
                    keys,
                }
            })
            .collect();
        Bindings {
            kinds,
            pending_clears: manifest
                .pending_clears
                .iter()
                .map(|p| PendingClear {
                    uplink: p.key.clone(),
                    number: p.number,
                    since: p.since.clone(),
                })
                .collect(),
        }
    }
    /// `forget_incomplete` for every pending label clear (FR-MARK-4).
    pub fn findings(manifest: &crate::state::Manifest) -> Vec<crate::doc::Finding> {
        use crate::doc::{Code, Finding, Object, Severity, finding::logged};
        manifest
            .pending_clears
            .iter()
            .filter_map(|p| {
                logged(Finding::new(
                    Code::ForgetIncomplete,
                    Severity::Warning,
                    Object::uplink(&p.key),
                    format!("forget uplink {} is incomplete", p.key),
                    format!(
                        "Run polywan forget uplink {} again later. Why: its id {} is released only once its conntrack label bit is cleared on every connection, which has not completed; the id stays reserved meanwhile.",
                        p.key, p.number
                    ),
                    p.since.clone(),
                ))
            })
            .collect()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Generations {
    pub desired: u64,
    pub applied: u64,
}

/// A configured interface's identity and the device it matches (FR-API-6,
/// FR-DISC-1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IdentityStatus {
    /// `interface` or `permanent_mac`: the key the configuration names it
    /// with.
    pub identity: &'static str,
    /// The configured value: the interface name or the permanent address.
    pub configured: String,
    /// The matched device; absent while none is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceStatus>,
    /// Why no device is matched: `no_device` or `identity_conflict`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unmatched: Option<&'static str>,
    /// With `no_device`: whether a matching device has been seen since the
    /// daemon started.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seen: Option<bool>,
    /// With `identity_conflict`: the devices concerned, by name.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conflicting: Vec<String>,
}

impl IdentityStatus {
    /// A block's identity in `identification`; `seen`, whether a device
    /// matched it since the daemon started.
    pub fn of(
        identification: &crate::identify::Identification,
        block: crate::identify::Block,
        seen: bool,
    ) -> (Option<String>, IdentityStatus) {
        use crate::identify::{Conflict, Match};
        let entry = identification.entries.get(&block);
        let (key, configured) = entry.map_or(("interface", String::new()), |e| {
            (e.identity.key(), e.identity.to_string())
        });
        let matched = entry.map(|e| &e.matched);
        let conflicting = identification
            .conflicts
            .iter()
            .filter_map(|c| match c {
                Conflict::SharedAddress { block: b, devices, .. } if *b == block => {
                    Some(devices.iter().map(|d| d.name.clone()).collect::<Vec<_>>())
                }
                Conflict::SharedDevice { device, blocks } if blocks.contains(&block) => Some(vec![device.name.clone()]),
                _ => None,
            })
            .flatten()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let status = IdentityStatus {
            identity: key,
            configured,
            device: match matched {
                Some(Match::Device(d)) => Some(DeviceStatus {
                    name: d.name.clone(),
                    permanent_address: d.permanent_text(),
                }),
                _ => None,
            },
            unmatched: match matched {
                Some(Match::Absent) | None => Some("no_device"),
                Some(Match::Conflict) => Some("identity_conflict"),
                Some(Match::Device(_)) => None,
            },
            seen: matches!(matched, Some(Match::Absent) | None).then_some(seen),
            conflicting,
        };
        (identification.name(block).map(str::to_owned), status)
    }
}

/// A matched device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DeviceStatus {
    pub name: String,
    /// Its permanent hardware address (`IFLA_PERM_ADDRESS`), absent when the
    /// kernel reports none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permanent_address: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UplinkStatus {
    pub name: String,
    pub id: u8,
    /// The name PolyWAN uses for its device (FR-CFG-12); absent while a
    /// device identified by `permanent_mac` is not matched, and in an
    /// identity conflict.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(flatten)]
    pub identity: IdentityStatus,
    pub drained: bool,
    /// Offload's use of it (FR-OFL-3), while the offload engine runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offload: Option<InterfaceOffload>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PathStatus {
    pub uplink: String,
    pub family: &'static str,
    pub state: crate::doc::HealthState,
    /// The reason of its last transition; while the path stays not ready,
    /// the current cause (FR-HEALTH-4).
    pub reason: crate::doc::TransitionReason,
    /// Since when the path is in its state (RFC 3339, UTC).
    pub since: String,
    pub ready: bool,
    /// Why it is not ready, following the current cause; `null` while
    /// ready.
    pub readiness_reason: Option<crate::doc::ReadinessReason>,
    /// Whether it is in its family's active set.
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway: Option<IpAddr>,
    /// How the gateway was obtained (FR-API-6, FR-DISC-3): `discovered`,
    /// `configured` or `retained`; absent without a gateway (none, or a
    /// device-only next hop).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_origin: Option<&'static str>,
    /// While the gateway is retained: the VPN-type interface whose default
    /// route replaced the line's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retained_beside: Option<String>,
    pub addresses: BoundedList<IpAddr, { bound::ADDRESSES }>,
    /// Of the samples of the quality window (FR-PROBE-5); `None` without
    /// the inputs a statistic needs.
    pub statistics: Statistics,
    /// Probe scheduling (FR-PROBE-4).
    pub probing: Probing,
    /// The quality gates the last round violated when it passed
    /// reachability (FR-PROBE-5); empty otherwise.
    pub violated: Vec<QualityGate>,
    /// With UDP recovery in effect: its last evaluation on this path
    /// (FR-UDP-4, FR-UDP-5); `null` before one, and otherwise.
    pub udp_recovery: Option<PathRecovery>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum QualityGate {
    Loss,
    Rtt,
    Jitter,
}

impl From<&crate::quality::Violation> for QualityGate {
    fn from(v: &crate::quality::Violation) -> QualityGate {
        match v {
            crate::quality::Violation::Loss { .. } => QualityGate::Loss,
            crate::quality::Violation::Rtt { .. } => QualityGate::Rtt,
            crate::quality::Violation::Jitter { .. } => QualityGate::Jitter,
        }
    }
}

/// A path's last UDP recovery evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PathRecovery {
    /// When it ended (RFC 3339, UTC).
    pub at: String,
    pub counts: crate::doc::event::RecoveryCounts,
    /// The candidates without provenance it counted (entries created
    /// before PolyWAN's label rules, never recovered until reset), as of
    /// the last complete evaluation.
    pub without_provenance: u64,
}

/// A path's probe scheduling (FR-PROBE-4, FR-API-6).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Probing {
    /// `in_use` or `standby`; absent while the path is not ready.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<&'static str>,
    /// `normal`, `fast` or `standby`; absent while the path is not probed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cadence: Option<&'static str>,
    /// The end of the last completed round (RFC 3339, UTC), and whether it
    /// passed; absent before the first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_round: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_round_passed: Option<bool>,
    /// `last_round` for the metrics.
    #[serde(skip)]
    pub last_round_at: Option<std::time::SystemTime>,
    /// Rounds started since the daemon started, per cadence; `immediate`
    /// counts those FR-PROBE-4's triggers started.
    pub rounds: Rounds,
    pub standby_interval_seconds: f64,
    /// Consecutive failed and passed rounds towards `fall` and `rise`.
    pub failed_rounds: u8,
    pub passed_rounds: u8,
    /// In use, `up`, with failed rounds towards `fall`.
    pub suspected: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Rounds {
    pub normal: u64,
    pub standby: u64,
    pub fast: u64,
    pub immediate: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Statistics {
    pub samples: usize,
    pub loss: Option<f64>,
    pub rtt_seconds: Option<f64>,
    pub jitter_seconds: Option<f64>,
}

impl From<&crate::quality::Stats> for Statistics {
    fn from(s: &crate::quality::Stats) -> Statistics {
        Statistics {
            samples: s.samples,
            loss: s.loss,
            rtt_seconds: s.rtt.map(|d| d.as_secs_f64()),
            jitter_seconds: s.jitter.map(|d| d.as_secs_f64()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as19_bindings_show_every_key_with_counts() {
        let two = "[[downlink]]\ninterface = \"lan\"\n\
            [[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n\
            [[uplink]]\nname = \"b\"\ninterface = \"wanb\"\n[uplink.ipv4]\n";
        let mut m = crate::state::Manifest::new(&crate::config::resolved(two));
        let only_b = two.replace("name = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n[[uplink]]\n", "");
        let only_b =
            crate::config::resolve(std::sync::Arc::new(crate::config::parse(&only_b).unwrap()), &m.bindings).unwrap();
        m.bind(&only_b).unwrap();
        m.forget(BindingKind::Uplink, "a", &only_b.config, "t").unwrap();
        let b = Bindings::of(&m, &only_b);
        let uplinks = &b.kinds[0];
        assert_eq!(uplinks.kind, BindingKind::Uplink);
        assert_eq!(
            (uplinks.used, uplinks.reserved, uplinks.free),
            (1, 1, 60),
            "{uplinks:?}"
        );
        assert_eq!(
            uplinks.keys,
            [
                KeyBinding {
                    key: "a".into(),
                    number: 1,
                    in_use: false
                },
                KeyBinding {
                    key: "b".into(),
                    number: 2,
                    in_use: true
                }
            ]
        );
        assert_eq!(b.kinds[1].free, 60, "overlays share the path ids");
        assert_eq!(b.kinds[2].free, 31);
        assert_eq!(b.pending_clears[0].uplink, "a");
        crate::doc::testing::expect_code(&Bindings::findings(&m), Code::ForgetIncomplete);
    }

    use crate::doc::{Code, Feature, Object, ObjectKind, Severity};

    fn finding(code: Code, severity: Severity, object: Object, summary: &str, since: &str) -> Finding {
        Finding::new(code, severity, object, summary, "detail", since.into()).unwrap()
    }

    fn rule(priority: u32) -> Object {
        Object::new(ObjectKind::Rule, &format!("ipv4 {priority}"))
    }

    #[test]
    fn the_summary_line_names_three_degraded_findings_then_the_active_sets() {
        let mut sets = BTreeMap::new();
        sets.insert("ipv4", vec!["a".to_owned(), "b".to_owned()]);
        sets.insert("ipv6", Vec::new());
        assert_eq!(
            summary_line(StatusState::Ok, &[], &sets).as_str(),
            "status ok; active ipv4: a, b; active ipv6: none"
        );
        let mut found: Vec<Finding> = (1..=5)
            .map(|i| {
                finding(
                    Code::ForeignRuleAfterGuard,
                    Severity::Degraded,
                    rule(i),
                    &format!("rule {i}"),
                    &format!("2026-11-14T10:00:0{i}.000Z"),
                )
            })
            .collect();
        found.push(finding(
            Code::ConfigNotReloaded,
            Severity::Info,
            Object::daemon(),
            "not reloaded",
            "2026-11-14T09:00:00.000Z",
        ));
        found.reverse();
        order(&mut found);
        assert_eq!(found[0].summary(), "rule 1", "degraded first, oldest first");
        assert_eq!(found[5].code(), Code::ConfigNotReloaded);
        assert_eq!(
            summary_line(StatusState::Degraded, &found, &sets).as_str(),
            "status degraded: rule 1; rule 2; rule 3; and 2 more; active ipv4: a, b; active ipv6: none"
        );
        let long = vec![finding(
            Code::PolicyTransition,
            Severity::Degraded,
            Object::daemon(),
            &"x".repeat(300),
            "2026-11-14T10:00:00.000Z",
        )];
        let many: BTreeMap<&'static str, Vec<String>> =
            [("ipv4", (0..200).map(|i| format!("uplink{i}")).collect())].into();
        assert!(summary_line(StatusState::Degraded, &long, &many).as_str().len() <= SUMMARY_LINE_BYTES);
    }

    #[test]
    fn features_are_reduced_by_their_findings_and_off_when_not_in_effect() {
        let found = vec![
            finding(
                Code::OffloadResync,
                Severity::Warning,
                Object::new(ObjectKind::Offload, "offload"),
                "resync",
                "2026-11-14T10:00:02.000Z",
            ),
            finding(
                Code::OffloadRemovalFailed,
                Severity::Degraded,
                Object::new(ObjectKind::Offload, "offload"),
                "removal",
                "2026-11-14T10:00:01.000Z",
            ),
            finding(
                Code::LocalNetworkBlocked,
                Severity::Info,
                Object::uplink("a"),
                "info never reduces",
                "2026-11-14T10:00:00.000Z",
            ),
        ];
        let f = features(&found, |feature| feature == Feature::Groups);
        assert_eq!(f.offload.state, FeatureState::Reduced);
        assert_eq!(f.offload.codes, [Code::OffloadRemovalFailed, Code::OffloadResync]);
        assert_eq!(f.offload.since.as_deref(), Some("2026-11-14T10:00:01.000Z"));
        assert_eq!(f.kill_switch.state, FeatureState::Full);
        assert_eq!(f.groups.state, FeatureState::Off);
        assert_eq!(f.reduced, [Feature::Offload]);
        assert_eq!(f.counts.len(), 3);
        assert_eq!(f.counts[&Code::LocalNetworkBlocked], 1);
    }

    #[test]
    fn incidents_group_ended_degraded_findings_and_keep_the_appearance_counts() {
        let mut log = IncidentLog::default();
        let a = |since: &str| finding(Code::PolicyTransition, Severity::Degraded, Object::daemon(), "a", since);
        let b = finding(
            Code::ApplyFailed,
            Severity::Degraded,
            Object::daemon(),
            "b",
            "2026-11-14T10:00:00.000Z",
        );
        assert_eq!(log.observe(&[a("t1")], "t1"), Some(true));
        // Overlapping: one's end leaves the other degraded.
        assert_eq!(log.observe(&[a("t1"), b.clone()], "t2"), None);
        assert_eq!(log.observe(std::slice::from_ref(&b), "t3"), None);
        assert_eq!(log.observe(&[], "t4"), Some(false));
        // Appearing again: the group stays and counts its ended appearances.
        log.observe(&[a("t5")], "t5");
        log.observe(&[], "t6");
        let p = log.published();
        assert_eq!(p.ended.entries().len(), 2);
        let first = &p.ended.entries()[0];
        assert_eq!(
            (first.code, first.first.as_str(), first.last.as_str(), first.count),
            (Code::PolicyTransition, "t1", "t6", 2)
        );
        assert_eq!(p.appearances[&Code::PolicyTransition], 2);
        // Beyond the bound the oldest groups go, the counts keep growing.
        for i in 0..40 {
            let f = finding(
                Code::ForeignRuleAfterGuard,
                Severity::Degraded,
                rule(1000 + i),
                "r",
                "t7",
            );
            log.observe(&[f], "t7");
            log.observe(&[], "t8");
        }
        let p = log.published();
        assert_eq!(p.ended.entries().len(), bound::INCIDENTS);
        assert_eq!(p.ended.omitted(), 42 - bound::INCIDENTS);
        assert_eq!(p.appearances[&Code::ForeignRuleAfterGuard], 40);
        assert_eq!(p.appearances[&Code::PolicyTransition], 2);
        // Warnings are no incidents.
        let w = finding(
            Code::OffloadResync,
            Severity::Warning,
            Object::new(ObjectKind::Offload, "offload"),
            "w",
            "t9",
        );
        assert_eq!(log.observe(&[w], "t9"), None);
        assert_eq!(log.observe(&[], "t10"), None);
        assert!(!log.published().appearances.contains_key(&Code::OffloadResync));
    }
}
