//! FR-OFL-1, FR-OFL-7 and FR-OFL-9's offload state (design note 11 D7):
//! the reasons offload is suspended or warned about, which of them suspend
//! in each mode, their scope (one bridge for `offload_bridge_filter`,
//! offload as a whole otherwise), and the state the status shows and
//! `offload_changed` reports: `active`, `suspended`, `inactive` with its
//! reason, or `removal_failed`.
//!
//! Suspending and resuming go through the desired table: a suspended
//! bridge's stack leaves the plan, a global suspension makes the plan's
//! objects `None`, and the replacement that follows removes or re-creates
//! them (the kill switch's stages stay in the same atomic transaction).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::config::FlowOffload;
use crate::doc::Code;

use super::Inactive;

/// A reason: its code and, for a reason that concerns one interface, its
/// name (the bridge of `offload_bridge_filter`, the interface of a
/// scanner's finding).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reason {
    pub code: Code,
    pub interface: Option<String>,
}

impl Reason {
    /// A reason that concerns offload as a whole.
    pub fn global(code: Code) -> Reason {
        Reason { code, interface: None }
    }
}

/// The incompatibilities PolyWAN can confirm (FR-OFL-1), which suspend in
/// every mode, its own failures (FR-OFL-9), and the hold of its table's
/// repairs during an ownership conflict (FR-COEX-4): PolyWAN cannot vouch
/// for a table it does not repair (security review 11a 3b1, M2).
const CONFIRMED: [Code; 8] = [
    Code::OffloadNfqueue,
    Code::OffloadBridgeFilter,
    Code::OffloadConntrackZone,
    Code::ForeignFlowtable,
    Code::OffloadRetirementFailed,
    Code::OffloadInstallFailed,
    Code::OffloadResync,
    Code::OwnershipConflict,
];

/// The reasons that only warn, in every mode (FR-OFL-7).
const WARNING_ONLY: [Code; 6] = [
    Code::OffloadFwmarkRule,
    Code::OffloadMarkWrite,
    Code::OffloadInspectionIncomplete,
    Code::OffloadEvidencePressure,
    Code::OffloadNeighbourOverflow,
    Code::OffloadIpsecUnfollowed,
];

/// Whether `code` suspends offload in `mode` (FR-OFL-1, FR-OFL-7): with
/// `"auto"` every reason but the warnings, with `"on"` only the confirmed
/// ones and PolyWAN's own failures.
pub fn suspends(mode: FlowOffload, code: Code) -> bool {
    match mode {
        FlowOffload::Off => false,
        FlowOffload::Auto => !WARNING_ONLY.contains(&code),
        FlowOffload::On => CONFIRMED.contains(&code),
    }
}

/// The state shown (FR-API-6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shown {
    Active,
    Suspended,
    /// `off`, `external_mode`, `host_mode` or `kernel`.
    Inactive(&'static str),
    /// A suspension that failed or could not be verified (FR-OFL-9).
    RemovalFailed,
}

impl Shown {
    pub fn as_str(&self) -> &'static str {
        match self {
            Shown::Active => "active",
            Shown::Suspended => "suspended",
            Shown::Inactive(_) => "inactive",
            Shown::RemovalFailed => "removal_failed",
        }
    }
}

/// A transition of the state or of its reasons: `offload_changed`'s `old`
/// and `new` (the state and the codes of its reasons with the interfaces
/// they concern).
#[derive(Clone, Debug, PartialEq)]
pub struct Transition {
    pub old: Option<Value>,
    pub new: Value,
    /// The summary line of the event and the log.
    pub summary: String,
}

/// The offload state of the running configuration.
#[derive(Clone, Debug, Default)]
pub struct Offload {
    /// Every current reason with since when (RFC 3339), suspending or not.
    reasons: BTreeMap<Reason, String>,
    /// What was last reported; `None` before the first report.
    reported: Option<Value>,
}

impl Offload {
    /// Sets or clears `reason` (`since` is kept while it lasts). Returns
    /// whether the reasons changed.
    pub fn set(&mut self, reason: Reason, present: bool, since: &str) -> bool {
        if present {
            if self.reasons.contains_key(&reason) {
                return false;
            }
            self.reasons.insert(reason, since.to_owned());
            true
        } else {
            self.reasons.remove(&reason).is_some()
        }
    }

    /// The current reasons with since when.
    pub fn reasons(&self) -> &BTreeMap<Reason, String> {
        &self.reasons
    }

    /// The interfaces whose stacks leave the plan: the bridges of
    /// `offload_bridge_filter` (FR-OFL-7: for that bridge only). Other
    /// per-interface reasons suspend offload as a whole.
    pub fn suspended_interfaces(&self, mode: FlowOffload) -> BTreeSet<String> {
        self.reasons
            .keys()
            .filter(|r| r.code == Code::OffloadBridgeFilter && suspends(mode, r.code))
            .filter_map(|r| r.interface.clone())
            .collect()
    }

    /// Whether offload's objects are wanted: no inactive reason, no global
    /// suspension; per-interface reasons other than the bridge filter's
    /// suspend as a whole.
    pub fn wants_objects(&self, mode: FlowOffload, inactive: Option<&Inactive>) -> bool {
        inactive.is_none()
            && !self
                .reasons
                .keys()
                .any(|r| suspends(mode, r.code) && (r.interface.is_none() || r.code != Code::OffloadBridgeFilter))
    }

    /// The state shown.
    pub fn shown(&self, mode: FlowOffload, inactive: Option<&Inactive>, removal_failed: bool) -> Shown {
        if removal_failed {
            Shown::RemovalFailed
        } else if let Some(i) = inactive {
            Shown::Inactive(i.code())
        } else if self.wants_objects(mode, inactive) {
            Shown::Active
        } else {
            Shown::Suspended
        }
    }

    fn value(&self, shown: &Shown) -> Value {
        let reasons: Vec<Value> = self
            .reasons
            .keys()
            .map(|r| match &r.interface {
                Some(i) => json!({ "code": r.code.as_str(), "interface": i }),
                None => json!({ "code": r.code.as_str() }),
            })
            .collect();
        match shown {
            Shown::Inactive(why) => json!({ "state": "inactive", "reason": why }),
            s => json!({ "state": s.as_str(), "reasons": reasons }),
        }
    }

    /// Whether [`Offload::refresh`] would report a transition: the state
    /// was never reported, or it or its reasons changed since.
    pub fn unreported(&self, mode: FlowOffload, inactive: Option<&Inactive>, removal_failed: bool) -> bool {
        self.reported.as_ref() != Some(&self.value(&self.shown(mode, inactive, removal_failed)))
    }

    /// What was last reported: `offload_changed`'s current state.
    pub fn reported(&self) -> Option<&Value> {
        self.reported.as_ref()
    }

    /// The transition since the last report, once: `None` when the state
    /// and its reasons are as reported. The first call reports the initial
    /// state without an `old`.
    pub fn refresh(
        &mut self,
        mode: FlowOffload,
        inactive: Option<&Inactive>,
        removal_failed: bool,
    ) -> Option<Transition> {
        let shown = self.shown(mode, inactive, removal_failed);
        let new = self.value(&shown);
        if self.reported.as_ref() == Some(&new) {
            return None;
        }
        let codes: Vec<String> = self
            .reasons
            .keys()
            .map(|r| match &r.interface {
                Some(i) => format!("{} ({i})", r.code.as_str()),
                None => r.code.as_str().to_owned(),
            })
            .collect();
        let summary = match &shown {
            Shown::Inactive(why) => format!("offload inactive ({why})"),
            s if codes.is_empty() => format!("offload {}", s.as_str()),
            s => format!("offload {}: {}", s.as_str(), codes.join(", ")),
        };
        let old = self.reported.replace(new.clone());
        Some(Transition { old, new, summary })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bridge(code: Code, name: &str) -> Reason {
        Reason {
            code,
            interface: Some(name.to_owned()),
        }
    }

    /// FR-OFL-1, FR-OFL-7: `"auto"` suspends on every reason but the
    /// warnings, `"on"` only on the confirmed ones and own failures.
    #[test]
    fn modes_choose_the_suspending_reasons() {
        for code in [
            Code::OffloadEstablishedRule,
            Code::OffloadRetirementStorm,
            Code::OffloadForeignRouting,
        ] {
            assert!(suspends(FlowOffload::Auto, code));
            assert!(!suspends(FlowOffload::On, code), "{code:?}");
        }
        for code in CONFIRMED {
            assert!(suspends(FlowOffload::Auto, code) && suspends(FlowOffload::On, code));
        }
        for code in WARNING_ONLY {
            assert!(!suspends(FlowOffload::Auto, code) && !suspends(FlowOffload::On, code));
        }
    }

    /// The bridge filter suspends its bridge only; other reasons offload as
    /// a whole; warnings nothing.
    #[test]
    fn scope_is_the_bridge_or_the_whole() {
        let mut o = Offload::default();
        assert!(o.set(bridge(Code::OffloadBridgeFilter, "br-lan"), true, "t0"));
        assert!(!o.set(bridge(Code::OffloadBridgeFilter, "br-lan"), true, "t1"), "kept");
        assert_eq!(o.reasons().values().next().map(String::as_str), Some("t0"));
        assert!(o.wants_objects(FlowOffload::Auto, None));
        assert_eq!(o.suspended_interfaces(FlowOffload::On), ["br-lan".to_owned()].into());
        o.set(Reason::global(Code::OffloadEvidencePressure), true, "t");
        assert_eq!(o.shown(FlowOffload::Auto, None, false), Shown::Active);
        o.set(bridge(Code::OffloadTcMarkFilter, "eth0"), true, "t");
        assert!(!o.wants_objects(FlowOffload::Auto, None));
        assert!(o.wants_objects(FlowOffload::On, None), "heuristic: not with \"on\"");
        o.set(Reason::global(Code::ForeignFlowtable), true, "t");
        assert_eq!(o.shown(FlowOffload::On, None, false), Shown::Suspended);
        assert!(o.set(Reason::global(Code::ForeignFlowtable), false, ""));
        assert_eq!(o.shown(FlowOffload::On, None, false), Shown::Active);
        assert_eq!(
            o.shown(FlowOffload::On, Some(&Inactive::HostMode), false),
            Shown::Inactive("host_mode")
        );
        assert_eq!(o.shown(FlowOffload::On, None, true), Shown::RemovalFailed);
    }

    /// `offload_changed` once per change of the state or its reasons, with
    /// the previous report as `old`.
    #[test]
    fn transitions_are_reported_once() {
        let mut o = Offload::default();
        assert!(o.unreported(FlowOffload::Auto, None, false), "never reported");
        let first = o.refresh(FlowOffload::Auto, None, false).unwrap();
        assert!(!o.unreported(FlowOffload::Auto, None, false));
        assert_eq!(first.old, None);
        assert_eq!(first.new, json!({"state": "active", "reasons": []}));
        assert_eq!(o.refresh(FlowOffload::Auto, None, false), None);
        o.set(Reason::global(Code::OffloadResync), true, "t");
        assert!(o.unreported(FlowOffload::Auto, None, false), "a reason added");
        let t = o.refresh(FlowOffload::Auto, None, false).unwrap();
        assert_eq!(t.old, Some(first.new));
        crate::doc::testing::expect_code(&t.new, Code::OffloadResync);
        assert_eq!(
            t.new,
            json!({"state": "suspended", "reasons": [{"code": Code::OffloadResync.as_str()}]})
        );
        assert_eq!(t.summary, "offload suspended: offload_resync");
        assert_eq!(o.refresh(FlowOffload::Auto, None, false), None);
        let i = o.refresh(FlowOffload::Auto, Some(&Inactive::Off), false).unwrap();
        assert_eq!(i.new, json!({"state": "inactive", "reason": "off"}));
    }
}
