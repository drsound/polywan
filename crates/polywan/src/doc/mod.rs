//! The documents of the API and of the command line's JSON output (SPEC.md
//! FR-API-5) and their vocabulary: finding codes (FR-API-7, FR-API-8),
//! event types and reasons (FR-EV-1), the answer words of the write
//! endpoints and of `check-config` (FR-API-3, FR-CFG-8).
//!
//! The registries in [`registry`] are generated from SPEC.md's tables by
//! `cargo spec registries` and checked against them by the gates; the JSON
//! Schema of FR-API-5 is generated from these types by `cargo xtask schema`
//! (feature `schema`, never in release builds).

pub mod answer;
pub mod document;
pub mod event;
pub mod finding;
// Generated: formatted by its generator, not by rustfmt.
#[rustfmt::skip]
pub mod registry;
pub mod testing;
pub mod text;

pub use document::Document;
pub use finding::{Channel, CheckFinding, Finding, Object};
pub use registry::*;
pub use text::{Bounded, BoundedList, ObjectName};

/// Where a code appears (FR-API-8's "Where" column).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Where {
    /// S: the status, from startup on, and the log at its transitions.
    pub status: bool,
    /// C: online `check-config`.
    pub check_config: bool,
    /// L: the startup log.
    pub startup_log: bool,
    /// In `reload`'s answer.
    pub reload: bool,
}

/// A code's row of FR-API-8.
#[derive(Debug, PartialEq, Eq)]
pub struct CodeMeta {
    /// The severities at runtime; empty for a code that only refuses a
    /// configuration.
    pub runtime: &'static [Severity],
    /// The severities in `check-config`; empty when it never reports the code.
    pub check_config: &'static [CheckSeverity],
    /// The severities in `reload`'s answer; empty when it never reports it.
    pub reload: &'static [CheckSeverity],
    /// The kinds of its object; empty when any object can be (a failed
    /// step's).
    pub objects: &'static [ObjectKind],
    pub appears: Where,
    /// The lifecycle event of a runtime finding (FR-EV-1); `None` for a
    /// code that has no runtime state.
    pub lifecycle: Option<EventType>,
    /// The feature of its heading, for a degraded or warning finding.
    pub feature: Option<Feature>,
    /// The requirements that define it.
    pub defined_by: &'static [&'static str],
    /// Listed under "Configuration and startup": a diagnostic of the
    /// configuration, whose texts may echo rejected input (FR-API-9).
    pub configuration: bool,
}

impl Code {
    /// The feature a finding of this code at this severity names
    /// (FR-API-7: only degraded and warning findings name one).
    pub fn feature(self, severity: Severity) -> Option<Feature> {
        match severity {
            Severity::Degraded | Severity::Warning => self.meta().feature,
            Severity::Info => None,
        }
    }
}

/// Whether a metric is a gauge or a counter (SPEC.md §10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricKind {
    Gauge,
    Counter,
}

/// A metric of FR-MET-2: its labels, and for an enumerated label the values
/// it takes. A label without values takes configured names, probe targets
/// or registry values (`code`, `severity`).
#[derive(Debug, PartialEq, Eq)]
pub struct MetricMeta {
    pub name: &'static str,
    pub kind: MetricKind,
    pub labels: &'static [&'static str],
    pub values: &'static [(&'static str, &'static [&'static str])],
}

/// The invisible characters that reorder or hide text: bidirectional
/// controls, zero-width characters, soft hyphens, annotations.
pub fn invisible(c: char) -> bool {
    matches!(c, '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}')
}

/// Printable text of at most `max` bytes: control characters and the
/// invisible ones that reorder or hide text (bidirectional controls,
/// zero-width characters) become spaces.
pub fn printable(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let c = if c.is_control() || invisible(c) { ' ' } else { c };
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}
