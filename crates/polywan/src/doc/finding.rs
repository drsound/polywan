//! Findings (SPEC.md FR-API-7): the runtime finding of the status and the
//! events, and the finding of `check-config` and `reload`'s answer
//! (FR-CFG-8). Both are built only through constructors that check the
//! code's row of FR-API-8 and refuse a severity, a channel or an object
//! kind the row does not give the code; the feature comes from the row.
//! A refusal is a defect of the producer: its tests go through these
//! constructors, and at run time the producer logs it and publishes
//! nothing rather than a finding the registry does not allow.

use std::fmt;

use serde::Serialize;
use tracing::error;

use super::text::{Bounded, ObjectName};
use super::{CheckSeverity, Code, Feature, ObjectKind, Severity};
use crate::model::Family;

/// Bounds of a finding's texts, in bytes.
pub const SUMMARY_BYTES: usize = 256;
pub const DETAIL_BYTES: usize = 4096;

/// What a finding or an event concerns (FR-API-7, FR-EV-2).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Object {
    pub kind: ObjectKind,
    pub name: ObjectName,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uplink: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<Family>,
}

impl Object {
    pub fn new(kind: ObjectKind, name: &str) -> Object {
        Object {
            kind,
            name: ObjectName::new(name),
            uplink: None,
            family: None,
        }
    }

    pub fn daemon() -> Object {
        Object::new(ObjectKind::Daemon, "polywan")
    }

    /// A group, by its key as written (`unit:NAME`, …).
    pub fn group(key: &str) -> Object {
        Object::new(ObjectKind::Group, key)
    }

    /// A service of the system manager, `system/NAME` (FR-API-7: a
    /// service's name carries its manager).
    pub fn service(unit: &str) -> Object {
        Object::new(ObjectKind::Service, &format!("system/{unit}"))
    }

    /// A scope of user `uid`'s manager, `UID/NAME`.
    pub fn scope(uid: u32, unit: &str) -> Object {
        Object::new(ObjectKind::Scope, &format!("{uid}/{unit}"))
    }

    /// A path, `UPLINK/FAMILY`, with its uplink and family.
    pub fn path(uplink: &str, family: Family) -> Object {
        Object {
            uplink: Some(uplink.to_owned()),
            family: Some(family),
            ..Object::new(ObjectKind::Path, &format!("{uplink}/{}", family.key()))
        }
    }

    /// An uplink, with its name as the uplink.
    pub fn uplink(name: &str) -> Object {
        Object {
            uplink: Some(name.to_owned()),
            ..Object::new(ObjectKind::Uplink, name)
        }
    }

    /// A family, `ipv4` or `ipv6`.
    pub fn family(family: Family) -> Object {
        Object {
            family: Some(family),
            ..Object::new(ObjectKind::Family, family.key())
        }
    }

    /// A routing rule, `FAMILY priority N`.
    pub fn rule(family: Family, priority: u32) -> Object {
        Object::new(ObjectKind::Rule, &format!("{family} priority {priority}"))
    }

    /// A configuration key or a sysctl's path.
    pub fn setting(key: &str) -> Object {
        Object::new(ObjectKind::Setting, key)
    }

    /// `KIND:NAME`, as hooks' `POLYWAN_OBJECT` and the damped events' log
    /// lines give it (FR-HOOK-2).
    pub fn label(&self) -> String {
        format!("{}:{}", self.kind.as_str(), self.name.published())
    }
}

/// A finding that its code's row of FR-API-8 does not allow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidFinding {
    pub code: Code,
    pub reason: String,
}

impl fmt::Display for InvalidFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "internal: finding {} refused: {}", self.code.as_str(), self.reason)
    }
}

impl std::error::Error for InvalidFinding {}

/// A finding to publish: one its row refuses is logged and left out.
pub fn logged<T>(finding: Result<T, InvalidFinding>) -> Option<T> {
    finding.map_err(|e| error!("{e}")).ok()
}

/// FR-API-7's two levels: a summary of one line, and a detail that says
/// more than the summary (the remedy, then why). `Err` says what is wrong.
pub fn two_level(summary: &str, detail: &str) -> Result<(), &'static str> {
    if summary.trim().is_empty() {
        return Err("the summary is empty");
    }
    if summary.contains('\n') {
        return Err("the summary is more than one line");
    }
    if detail.trim().is_empty() {
        return Err("the detail is empty");
    }
    if summary.contains(detail.trim()) {
        return Err("the detail says nothing the summary does not");
    }
    Ok(())
}

/// A summary on one line: the control characters an external value
/// brings into it (a path, a key or a parser's message quoting the file)
/// written out as escapes (`\u{a}`), never a second line (FR-API-7). The
/// escape ends with `}`, not a word character, so that the bug report's
/// address and name rules still see what follows it.
pub fn one_line(summary: String) -> String {
    if !summary.chars().any(char::is_control) {
        return summary;
    }
    let mut out = String::with_capacity(summary.len() + 8);
    for c in summary.chars() {
        if c.is_control() {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// The summary on one line ([`one_line`]), and [`two_level`] at every
/// constructor of a finding or a diagnostic: a defect of the producer, so
/// debug builds (the unit tests and the namespace suite) stop on it; a
/// release build keeps the finding, since a text defect must never hide
/// what the finding reports.
pub fn checked(code: Code, summary: String, detail: &str) -> String {
    let summary = one_line(summary);
    debug_check(code, &summary, detail);
    summary
}

fn debug_check(code: Code, summary: &str, detail: &str) {
    if let Err(e) = two_level(summary, detail) {
        debug_assert!(
            false,
            "finding {}: {e}: summary {summary:?}, detail {detail:?}",
            code.as_str()
        );
        error!("internal: finding {}: {e}", code.as_str());
    }
}

/// Whether the code's row allows the severity (`allowed`) and the object.
fn check(code: Code, severity_allowed: bool, what: impl fmt::Debug, object: &Object) -> Result<(), InvalidFinding> {
    let refuse = |reason: String| Err(InvalidFinding { code, reason });
    if !severity_allowed {
        return refuse(format!("severity or channel {what:?} not in the row"));
    }
    let kinds = code.meta().objects;
    if !kinds.is_empty() && !kinds.contains(&object.kind) {
        return refuse(format!("object kind {:?} not in the row", object.kind));
    }
    Ok(())
}

/// The other codes of an incident, without the finding's own.
fn related(code: Code, codes: impl IntoIterator<Item = Code>) -> Vec<Code> {
    codes.into_iter().filter(|&c| c != code).collect()
}

/// A finding at runtime, as the status and the events publish it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Finding {
    code: Code,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    related: Vec<Code>,
    severity: Severity,
    object: Object,
    #[serde(skip_serializing_if = "Option::is_none")]
    feature: Option<Feature>,
    summary: Bounded<SUMMARY_BYTES>,
    detail: Bounded<DETAIL_BYTES>,
    /// RFC 3339, UTC.
    since: String,
    /// What a material change compares (FR-EV-1), when the texts embed
    /// counts, ages or times; `None`: the summary and the detail.
    #[serde(skip)]
    substance: Option<String>,
}

impl Finding {
    /// A finding of `code`, if its row gives the code this runtime
    /// severity and this kind of object.
    pub fn new(
        code: Code,
        severity: Severity,
        object: Object,
        summary: impl Into<String>,
        detail: impl Into<String>,
        since: String,
    ) -> Result<Finding, InvalidFinding> {
        check(code, code.meta().runtime.contains(&severity), severity, &object)?;
        let detail = detail.into();
        let summary = checked(code, summary.into(), &detail);
        Ok(Finding {
            code,
            related: Vec::new(),
            severity,
            feature: code.feature(severity),
            object,
            summary: Bounded::new(summary),
            detail: Bounded::new(detail),
            since,
            substance: None,
        })
    }

    /// The other codes of the same incident (FR-ROUTE-10).
    pub fn related(mut self, codes: impl IntoIterator<Item = Code>) -> Finding {
        self.related = related(self.code, codes);
        self
    }

    pub fn code(&self) -> Code {
        self.code
    }

    pub fn severity(&self) -> Severity {
        self.severity
    }

    pub fn object(&self) -> &Object {
        &self.object
    }

    /// The feature it names (degraded and warning findings only).
    pub fn feature(&self) -> Option<Feature> {
        self.feature
    }

    pub fn summary(&self) -> &str {
        self.summary.as_str()
    }

    pub fn detail(&self) -> &str {
        self.detail.as_str()
    }

    /// The other codes of its incident.
    pub fn related_codes(&self) -> &[Code] {
        &self.related
    }

    /// The same finding, whose texts embed counts, ages or times that are
    /// not material (FR-EV-1): `key` is the diagnosis and remedy without
    /// them.
    pub fn with_substance(mut self, key: impl Into<String>) -> Finding {
        self.substance = Some(key.into());
        self
    }

    /// What a material change compares: the substance key, or the summary
    /// and the detail.
    pub fn substance(&self) -> std::borrow::Cow<'_, str> {
        match &self.substance {
            Some(k) => k.as_str().into(),
            None => format!("{}\n{}", self.summary.as_str(), self.detail.as_str()).into(),
        }
    }

    /// Since when the condition holds (RFC 3339, UTC).
    pub fn since(&self) -> &str {
        &self.since
    }

    /// The same finding, holding since `since`: a condition that lasts keeps
    /// its first time while its texts follow what is observed now.
    pub fn with_since(mut self, since: String) -> Finding {
        self.since = since;
        self
    }
}

/// Where a check finding is reported (FR-API-7, FR-CFG-8): a code can
/// have one severity in `check-config` and another in `reload`'s answer
/// (`handshake_mismatch`), and a failed step of a partial reload is always
/// an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    CheckConfig,
    Reload,
    /// A failed step of a partial application, in `reload`'s answer.
    FailedStep,
}

/// A finding of `check-config` or `reload`'s answer (FR-CFG-8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CheckFinding {
    code: Code,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    related: Vec<Code>,
    severity: CheckSeverity,
    object: Object,
    summary: Bounded<SUMMARY_BYTES>,
    detail: Bounded<DETAIL_BYTES>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
}

impl CheckFinding {
    /// A finding of `code` for `channel`, if its row gives the code this
    /// severity there and this kind of object; a failed step is always an
    /// error.
    pub fn new(
        channel: Channel,
        code: Code,
        severity: CheckSeverity,
        object: Object,
        summary: impl Into<String>,
        detail: impl Into<String>,
    ) -> Result<CheckFinding, InvalidFinding> {
        let meta = code.meta();
        let allowed = match channel {
            Channel::CheckConfig => meta.check_config.contains(&severity),
            Channel::Reload => meta.reload.contains(&severity),
            Channel::FailedStep => severity == CheckSeverity::Error,
        };
        check(code, allowed, (channel, severity), &object)?;
        let detail = detail.into();
        let summary = checked(code, summary.into(), &detail);
        Ok(CheckFinding {
            code,
            related: Vec::new(),
            severity,
            object,
            summary: Bounded::new(summary),
            detail: Bounded::new(detail),
            file: None,
            line: None,
            key: None,
        })
    }

    /// Where in the configuration file the finding applies.
    pub fn at(mut self, file: Option<String>, line: Option<u32>, key: Option<String>) -> CheckFinding {
        self.file = file;
        self.line = line;
        self.key = key;
        self
    }

    pub fn related(mut self, codes: impl IntoIterator<Item = Code>) -> CheckFinding {
        self.related = related(self.code, codes);
        self
    }

    pub fn code(&self) -> Code {
        self.code
    }

    pub fn severity(&self) -> CheckSeverity {
        self.severity
    }

    pub fn object(&self) -> &Object {
        &self.object
    }

    pub fn summary(&self) -> &str {
        self.summary.as_str()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_finding(
        channel: Channel,
        code: Code,
        severity: CheckSeverity,
        kind: ObjectKind,
    ) -> Result<CheckFinding, InvalidFinding> {
        CheckFinding::new(channel, code, severity, Object::new(kind, "x"), "s", "d")
    }

    #[test]
    fn severities_follow_the_registry() {
        // handshake_mismatch: a warning in check-config, an error in reload.
        let (c, h, s) = (Channel::CheckConfig, Code::HandshakeMismatch, ObjectKind::Service);
        assert!(check_finding(c, h, CheckSeverity::Error, s).is_err());
        assert!(check_finding(c, h, CheckSeverity::Warning, s).is_ok());
        assert!(check_finding(Channel::Reload, h, CheckSeverity::Error, s).is_ok());
        // A check-only code has no runtime severity; a runtime-only code
        // no check-config channel.
        let f = Finding::new(
            Code::ConfigInvalid,
            Severity::Warning,
            Object::daemon(),
            "s",
            "d",
            String::new(),
        );
        assert!(f.is_err());
        let groups = Finding::new(
            Code::GroupsCheckIncomplete,
            Severity::Warning,
            Object::daemon(),
            "",
            "",
            String::new(),
        );
        assert!(groups.is_err(), "C only: no runtime finding");
        assert!(check_finding(c, Code::ApplyFailed, CheckSeverity::Error, ObjectKind::Artifact).is_err());
        assert!(
            check_finding(
                Channel::FailedStep,
                Code::ApplyFailed,
                CheckSeverity::Error,
                ObjectKind::Artifact
            )
            .is_ok()
        );
        // An object kind outside the row.
        assert!(
            check_finding(
                Channel::Reload,
                Code::ConfigInvalid,
                CheckSeverity::Error,
                ObjectKind::Route
            )
            .is_err()
        );
    }

    #[test]
    fn features_only_for_degraded_and_warning() {
        let o = Object::new(ObjectKind::Offload, "offload");
        let w = Finding::new(
            Code::OffloadResync,
            Severity::Warning,
            o.clone(),
            "s",
            "d",
            String::new(),
        )
        .unwrap();
        assert_eq!(w.feature, Some(Feature::Offload));
        let i = Finding::new(Code::OffloadInactive, Severity::Info, o, "s", "d", String::new()).unwrap();
        assert_eq!(i.feature, None);
    }

    #[test]
    fn every_code_has_a_coherent_row() {
        for code in Code::ALL {
            let m = code.meta();
            assert!(
                !m.runtime.is_empty() || !m.check_config.is_empty() || !m.reload.is_empty(),
                "{code:?} appears nowhere"
            );
            assert_eq!(
                m.lifecycle.is_some(),
                m.appears.status,
                "{code:?}: lifecycle event without status"
            );
            assert_eq!(m.appears.check_config, !m.check_config.is_empty(), "{code:?}");
            if !m.runtime.is_empty() {
                assert!(
                    m.appears.status || m.appears.startup_log,
                    "{code:?}: runtime severity, no runtime channel"
                );
            }
            if m.appears.status {
                assert!(
                    !m.runtime.is_empty(),
                    "{code:?}: in the status without a runtime severity"
                );
            }
        }
    }

    #[test]
    fn related_codes_exclude_the_code() {
        let o = Object::new(ObjectKind::Overlay, "wg0");
        let f = Finding::new(Code::OverlayNotDerived, Severity::Degraded, o, "s", "d", String::new())
            .unwrap()
            .related([Code::OverlayNotDerived, Code::ForeignRuleAfterGuard]);
        assert_eq!(f.related, [Code::ForeignRuleAfterGuard]);
    }

    /// FR-API-7's two levels: one line, and a detail that adds to it.
    #[test]
    fn two_level_texts_are_checked() {
        assert!(two_level("wan: no gateway", "Set gateway = \"192.0.2.1\". Why: none was found.").is_ok());
        assert!(two_level("", "Do this.").is_err());
        assert!(two_level("two\nlines", "Do this.").is_err());
        assert!(two_level("wan: no gateway", " ").is_err());
        assert!(two_level("wan: no gateway", "wan: no gateway").is_err());
        // A detail that the summary already says: `KEY: MESSAGE` over `MESSAGE`.
        assert!(two_level("uplink[0].mtu: 5000 is out of range", "5000 is out of range").is_err());
    }

    /// Every constructor refuses a single text in a debug build: a
    /// producer cannot build one without its tests (and the namespace
    /// suite's debug daemon) stopping on it.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "the detail says nothing the summary does not")]
    fn a_finding_with_one_text_stops_a_debug_build() {
        let _ = Finding::new(
            Code::SipHelper,
            Severity::Warning,
            Object::new(ObjectKind::Rule, "inet t c handle 1"),
            "same",
            "same",
            "t".into(),
        );
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "the detail is empty")]
    fn a_check_finding_without_detail_stops_a_debug_build() {
        let _ = CheckFinding::new(
            Channel::CheckConfig,
            Code::SipHelper,
            CheckSeverity::Warning,
            Object::new(ObjectKind::Rule, "inet t c handle 1"),
            "rule inet t c handle 1 may give calls the SIP helper",
            "",
        );
    }

    /// An external value that brings a line break into a summary (a path,
    /// a key the parser quotes) is written out, never a second line, and
    /// stops no debug build (PK17-3).
    #[test]
    fn control_characters_of_external_values_are_written_out() {
        let d = crate::config::Diagnostic::new(
            Code::UntrustedPath,
            CheckSeverity::Error,
            Object::daemon(),
            "firewall.nft_path",
            "firewall.nft_path: /usr/sbin/nft\nx\u{1b}[2J cannot be checked",
            "Check that the path exists. Why: it could not be checked.",
        );
        assert_eq!(
            d.summary(),
            "firewall.nft_path: /usr/sbin/nft\\u{a}x\\u{1b}[2J cannot be checked"
        );
        let refused = crate::config::parse("\"a\\nb\" = 1\n").unwrap_err();
        assert!(
            refused.iter().all(|d| two_level(d.summary(), d.detail()).is_ok()),
            "{refused:?}"
        );
        assert!(refused[0].summary().contains("a\\u{a}b"), "{refused:?}");
    }
}
