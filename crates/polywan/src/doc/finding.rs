//! Findings (SPEC.md FR-API-7): the runtime finding of the status and the
//! events, and the finding of `check-config` and `reload`'s answer
//! (FR-CFG-8). Both are built only through constructors that check the
//! code's row of FR-API-8, so that a producer cannot publish a severity,
//! an object kind or a feature the registry does not give the code.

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

    /// A path, `UPLINK/FAMILY`, with its uplink and family.
    pub fn path(uplink: &str, family: Family) -> Object {
        Object {
            uplink: Some(uplink.to_owned()),
            family: Some(family),
            ..Object::new(ObjectKind::Path, &format!("{uplink}/{}", family.key()))
        }
    }

    /// A configuration key or a sysctl's path.
    pub fn setting(key: &str) -> Object {
        Object::new(ObjectKind::Setting, key)
    }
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
}

impl Finding {
    /// A finding of `code`. A severity or an object kind that the code's
    /// row does not allow is a defect of the producer: it is logged, and
    /// the row's first runtime severity is published instead, never a
    /// panic in the daemon (each producer's tests go through here).
    pub fn new(
        code: Code,
        severity: Severity,
        object: Object,
        summary: impl Into<String>,
        detail: impl Into<String>,
        since: String,
    ) -> Finding {
        let meta = code.meta();
        let severity = if meta.runtime.contains(&severity) {
            severity
        } else {
            error!(
                code = code.as_str(),
                ?severity,
                "internal: severity not in the code's row"
            );
            meta.runtime.first().copied().unwrap_or(Severity::Warning)
        };
        check_object(code, &object);
        Finding {
            code,
            related: Vec::new(),
            severity,
            feature: code.feature(severity),
            object,
            summary: Bounded::new(summary),
            detail: Bounded::new(detail),
            since,
        }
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

    pub fn summary(&self) -> &str {
        self.summary.as_str()
    }
}

/// An object kind that the code's row does not give is a defect of the
/// producer: logged, never a panic in the daemon.
fn check_object(code: Code, object: &Object) {
    let kinds = code.meta().objects;
    if !kinds.is_empty() && !kinds.contains(&object.kind) {
        error!(code = code.as_str(), kind = ?object.kind, "internal: object kind not in the code's row");
    }
}

/// The other codes of an incident, without the finding's own.
fn related(code: Code, codes: impl IntoIterator<Item = Code>) -> Vec<Code> {
    codes.into_iter().filter(|&c| c != code).collect()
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
    /// A finding of `code` for `channel`, checked against the code's row
    /// like [`Finding::new`].
    pub fn new(
        channel: Channel,
        code: Code,
        severity: CheckSeverity,
        object: Object,
        summary: impl Into<String>,
        detail: impl Into<String>,
    ) -> CheckFinding {
        let meta = code.meta();
        let allowed = match channel {
            Channel::CheckConfig => meta.check_config,
            Channel::Reload => meta.reload,
            Channel::FailedStep => &[CheckSeverity::Error],
        };
        let severity = if allowed.contains(&severity) {
            severity
        } else {
            error!(
                code = code.as_str(),
                ?channel,
                ?severity,
                "internal: severity not in the code's row"
            );
            allowed.first().copied().unwrap_or(CheckSeverity::Error)
        };
        check_object(code, &object);
        CheckFinding {
            code,
            related: Vec::new(),
            severity,
            object,
            summary: Bounded::new(summary),
            detail: Bounded::new(detail),
            file: None,
            line: None,
            key: None,
        }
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severities_follow_the_registry() {
        // handshake_mismatch: a warning in check-config, an error in reload.
        let o = Object::new(ObjectKind::Service, "app.service");
        let c = CheckFinding::new(
            Channel::CheckConfig,
            Code::HandshakeMismatch,
            CheckSeverity::Error,
            o.clone(),
            "s",
            "d",
        );
        assert_eq!(c.severity(), CheckSeverity::Warning);
        let r = CheckFinding::new(
            Channel::Reload,
            Code::HandshakeMismatch,
            CheckSeverity::Error,
            o,
            "s",
            "d",
        );
        assert_eq!(r.severity(), CheckSeverity::Error);
        // A check-only code has no runtime severity: clamped, still published.
        let f = Finding::new(
            Code::ConfigInvalid,
            Severity::Info,
            Object::daemon(),
            "s",
            "d",
            String::new(),
        );
        assert_eq!(f.severity(), Severity::Warning);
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
        );
        assert_eq!(w.feature, Some(Feature::Offload));
        let i = Finding::new(Code::OffloadInactive, Severity::Info, o, "s", "d", String::new());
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
            assert!(m.appears.check_config == !m.check_config.is_empty(), "{code:?}");
        }
    }

    #[test]
    fn related_codes_exclude_the_code() {
        let f = Finding::new(
            Code::OverlayNotDerived,
            Severity::Degraded,
            Object::new(ObjectKind::Overlay, "wg0"),
            "s",
            "d",
            String::new(),
        )
        .related([Code::OverlayNotDerived, Code::ForeignRuleAfterGuard]);
        assert_eq!(f.related, [Code::ForeignRuleAfterGuard]);
    }
}
