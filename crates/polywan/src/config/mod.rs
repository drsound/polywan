//! Configuration file (SPEC.md §11): one capture of the file (FR-CFG-7),
//! TOML parsing, validation with precise messages (file, line, key) and
//! codes (FR-CFG-8), and the two forms the rest of PolyWAN uses: the
//! validated configuration [`Config`], which names things only, and the
//! [`Resolved`] configuration, which carries the numbers allocated to
//! those names (FR-MARK-4).

mod raw;
mod resolve;
mod validate;

/// The schema of the keys the parser accepts (`cargo xtask schema`
/// compares them with SPEC.md §11.2).
#[cfg(feature = "schema")]
pub fn raw_schema() -> serde_json::Value {
    schemars::generate::SchemaSettings::draft2020_12()
        .for_deserialize()
        .into_generator()
        .into_root_schema_for::<raw::Config>()
        .to_value()
}

use std::fmt;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ipnet::IpNet;

use crate::doc::{Channel, CheckFinding, CheckSeverity, Code, Object, finding::logged};
use crate::model::{Family, FwMask, GroupKey, SelectionKey};

pub use raw::{
    AllDownPolicy, ArpInterfaces, Fallback, FirewallMode, FlowOffload, LastResort, MultipathHash, Nat, OnShutdown,
    Protocol, Scope,
};
pub use resolve::{
    Binding, BindingKind, Bindings, LocalWho, Resolved, ResolvedLocalPolicy, ResolvedOverlay, ResolvedPolicy,
    ResolvedSelection, ResolvedUplink, resolve,
};
pub use validate::{
    DEFAULT_API_SOCKET, DEFAULT_NFT, DEFAULT_STATUS_SOCKET, check_interface_name, check_socket_path, check_unit,
    is_global_unicast, parse_target, valid_uplink_name,
};

/// Default location of the configuration file (FR-CFG-1).
pub const DEFAULT_PATH: &str = "/etc/polywan/config.toml";

/// The validated configuration: every key of §11.2, names only.
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub routing: Routing,
    pub firewall: Firewall,
    /// None: host mode (FR-CFG-11).
    pub downlinks: Vec<Downlink>,
    pub uplinks: Vec<Uplink>,
    /// In declaration order: their precedence (§4.3).
    pub overlays: Vec<Overlay>,
    pub strategies: Vec<Strategy>,
    /// In declaration order: their evaluation order (FR-CFG-10).
    pub policies: Vec<Policy>,
    pub notify: Notify,
    pub api: Api,
    pub metrics_listen: Option<SocketAddr>,
    pub state_dir: PathBuf,
    /// SHA-256 of the bytes captured, in hexadecimal (FR-CFG-7).
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Routing {
    pub table_base: u32,
    pub rule_priority_base: u32,
    pub route_protocol: u8,
    pub fwmark_mask: FwMask,
    pub all_down_policy: AllDownPolicy,
    pub discovery_tables: Vec<u32>,
    pub manage_sysctls: bool,
    pub arp_interfaces: ArpInterfaces,
    pub multipath_hash: MultipathHash,
    pub flow_offload: FlowOffload,
    pub udp_recovery: bool,
    pub overlay_kill_switch: bool,
    pub overlay_kill_switch_allow_local_network: bool,
    pub reconcile_interval: Duration,
    pub on_shutdown: OnShutdown,
}

/// Structural settings, which cannot change on reload (FR-CFG-4) and are
/// recorded in the manifest (IMPL-5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Structural {
    pub fwmark_mask: FwMask,
    pub table_base: u32,
    pub rule_priority_base: u32,
    pub route_protocol: u8,
    pub firewall_mode: FirewallMode,
}

impl Structural {
    /// The keys of the structural settings that differ (FR-CFG-4).
    pub fn changes(&self, other: &Structural) -> Vec<&'static str> {
        [
            ("routing.fwmark_mask", self.fwmark_mask != other.fwmark_mask),
            ("routing.table_base", self.table_base != other.table_base),
            (
                "routing.rule_priority_base",
                self.rule_priority_base != other.rule_priority_base,
            ),
            ("routing.route_protocol", self.route_protocol != other.route_protocol),
            ("firewall.mode", self.firewall_mode != other.firewall_mode),
        ]
        .into_iter()
        .filter_map(|(k, differs)| differs.then_some(k))
        .collect()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Firewall {
    pub mode: FirewallMode,
    pub nat_priority: i32,
    pub nft_path: PathBuf,
}

/// A permanent hardware address (FR-CFG-12).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddr(pub [u8; 6]);

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// How the configuration names an uplink's or a downlink's device
/// (FR-CFG-12).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Identity {
    Interface(String),
    PermanentMac(MacAddr),
}

impl Identity {
    /// The interface name, for a device identified by name.
    pub fn interface(&self) -> Option<&str> {
        match self {
            Identity::Interface(n) => Some(n),
            Identity::PermanentMac(_) => None,
        }
    }

    /// The key that names it (`interface` or `permanent_mac`).
    pub fn key(&self) -> &'static str {
        match self {
            Identity::Interface(_) => "interface",
            Identity::PermanentMac(_) => "permanent_mac",
        }
    }
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Identity::Interface(n) => f.write_str(n),
            Identity::PermanentMac(m) => m.fmt(f),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Downlink {
    pub identity: Identity,
    /// `false`: the interface's traffic is never accelerated (§4.8).
    pub offload: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Uplink {
    pub name: String,
    pub description: String,
    pub identity: Identity,
    /// `None`: not a member of the default strategy (§4.4).
    pub priority: Option<u16>,
    pub weight: u16,
    pub ipv4: Option<PathSettings>,
    pub ipv6: Option<PathSettings>,
    pub offload: bool,
    pub health: Health,
}

impl Uplink {
    pub fn path(&self, family: Family) -> Option<&PathSettings> {
        match family {
            Family::V4 => self.ipv4.as_ref(),
            Family::V6 => self.ipv6.as_ref(),
        }
    }

    pub fn families(&self) -> impl Iterator<Item = Family> + '_ {
        Family::ALL.into_iter().filter(|f| self.path(*f).is_some())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoOr<T> {
    Auto,
    Static(T),
}

#[derive(Clone, Debug, PartialEq)]
pub struct PathSettings {
    pub source: AutoOr<IpAddr>,
    pub gateway: AutoOr<IpAddr>,
    pub gateway_onlink: bool,
    /// `None` in host mode, where PolyWAN translates nothing (FR-CFG-11).
    pub nat: Option<Nat>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Health {
    pub interval: Duration,
    /// The probing interval of standby paths (§5.2).
    pub standby_interval: Duration,
    pub timeout: Duration,
    pub attempts: u8,
    pub required_reachable: u8,
    pub fall: u8,
    pub rise: u8,
    pub targets_v4: Vec<Target>,
    pub targets_v6: Vec<Target>,
    /// Each target as written in the configuration (FR-MET-2's `target`).
    pub spelled: std::collections::BTreeMap<Target, String>,
    pub quality: Quality,
    pub quality_window: u8,
    pub quality_min_samples: u16,
}

impl Health {
    pub fn targets(&self, family: Family) -> &[Target] {
        match family {
            Family::V4 => &self.targets_v4,
            Family::V6 => &self.targets_v6,
        }
    }

    /// `target` as written in the configuration.
    pub fn spelling(&self, target: &Target) -> String {
        self.spelled.get(target).cloned().unwrap_or_else(|| target.to_string())
    }

    /// The family's targets as written in the configuration.
    pub fn target_text(&self, family: Family) -> impl Iterator<Item = String> + '_ {
        self.targets(family).iter().map(|t| self.spelling(t))
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Quality {
    pub max_rtt: Option<Duration>,
    pub max_jitter: Option<Duration>,
    pub max_loss: Option<f64>,
}

impl Quality {
    pub fn enabled(&self) -> bool {
        self.max_rtt.is_some() || self.max_jitter.is_some() || self.max_loss.is_some()
    }
}

/// A probe target (FR-PROBE-2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Target {
    Icmp(IpAddr),
    Tcp(SocketAddr),
}

impl Target {
    pub fn addr(&self) -> IpAddr {
        match self {
            Target::Icmp(a) => *a,
            Target::Tcp(s) => s.ip(),
        }
    }

    /// An `icmp` target's address (the diagnostic batch's, FR-PROBE-6).
    pub fn icmp(&self) -> Option<IpAddr> {
        match self {
            Target::Icmp(a) => Some(*a),
            Target::Tcp(_) => None,
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Icmp(a) => write!(f, "icmp:{a}"),
            Target::Tcp(s) => write!(f, "tcp:{s}"),
        }
    }
}

/// An overlay (FR-CFG-16).
#[derive(Clone, Debug, PartialEq)]
pub struct Overlay {
    pub interface: String,
    pub bootstrap_dns: bool,
}

/// A named selection (§4.4).
#[derive(Clone, Debug, PartialEq)]
pub struct Strategy {
    pub name: String,
    /// Uplink names; each non-empty, each uplink at most once.
    pub tiers: Vec<Vec<String>>,
    pub last_resort: LastResort,
}

/// The selection a policy names (FR-CFG-14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectionRef {
    /// `uplink = "x"`, with its `fallback`.
    Uplink {
        name: String,
        fallback: Fallback,
    },
    Strategy(String),
}

impl SelectionRef {
    /// The uplink names of the selection, every tier.
    pub fn names<'a>(&'a self, strategies: &'a [Strategy]) -> Vec<&'a str> {
        match self {
            SelectionRef::Uplink { name, .. } => vec![name],
            SelectionRef::Strategy(s) => strategies
                .iter()
                .find(|x| x.name == *s)
                .map(|x| x.tiers.iter().flatten().map(String::as_str).collect())
                .unwrap_or_default(),
        }
    }
}

/// A user named by a local policy (FR-CFG-15).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum User {
    /// Resolved to its uid at startup, each reload and online `check-config`.
    Name(String),
    Uid(u32),
}

impl fmt::Display for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            User::Name(n) => f.write_str(n),
            User::Uid(u) => write!(f, "{u}"),
        }
    }
}

/// The who selector of a local policy (FR-CFG-15).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Who {
    User(User),
    /// A system service or slice, as written.
    Unit(String),
    Application(String),
    Launcher(String),
}

impl Who {
    /// The group the selector forms; `user` needs none.
    pub fn group(&self) -> Option<GroupKey> {
        match self {
            Who::User(_) => None,
            Who::Unit(n) => Some(GroupKey::Unit(n.clone())),
            Who::Application(n) => Some(GroupKey::Application(n.clone())),
            Who::Launcher(n) => Some(GroupKey::Launcher(n.clone())),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Policy {
    pub name: String,
    pub scope: Scope,
    /// The family the policy is restricted to: written as `family`, or
    /// implied by a prefix or by `protocol` (FR-CFG-13); `None`: both
    /// managed families.
    pub family: Option<Family>,
    /// A downlink, as the configuration identifies it (forwarded only).
    pub input_interface: Option<Identity>,
    pub source: Option<IpNet>,
    pub destination: Option<IpNet>,
    pub protocol: Option<Protocol>,
    pub destination_port: Option<(u16, u16)>,
    /// Local policies only.
    pub who: Option<Who>,
    pub selection: SelectionRef,
}

impl Policy {
    pub fn selection_key(&self) -> SelectionKey {
        match &self.selection {
            SelectionRef::Uplink { name, .. } => SelectionKey::Uplink(name.clone()),
            SelectionRef::Strategy(name) => SelectionKey::Strategy(name.clone()),
        }
    }

    pub fn group(&self) -> Option<GroupKey> {
        self.who.as_ref().and_then(Who::group)
    }

    /// Whether the policy applies to `family`, given what the configuration
    /// manages (FR-CFG-13).
    pub fn applies_to(&self, family: Family) -> bool {
        self.family.is_none_or(|f| f == family)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Notify {
    pub coalesce: Duration,
    pub email: Option<Email>,
    pub hooks: Vec<Hook>,
    pub hook_user: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Email {
    /// Validated ASCII mailboxes (FR-MAIL-1).
    pub from: String,
    pub to: Vec<String>,
    /// Absolute path of the sendmail interface, trusted (FR-CFG-5).
    pub sendmail: PathBuf,
    pub max_per_hour: u32,
    /// Event types that produce email (FR-MAIL-2).
    pub events: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Hook {
    pub command: Vec<String>,
    /// `None`: every event type.
    pub events: Option<Vec<String>>,
    pub timeout: Duration,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Api {
    /// Control socket (FR-API-1).
    pub socket: PathBuf,
    pub group: String,
    /// Status socket; `None` when disabled (`""`).
    pub status_socket: Option<PathBuf>,
    /// `None`: the status socket is open to every local user (mode 0666).
    pub status_group: Option<String>,
}

impl Config {
    pub fn structural(&self) -> Structural {
        Structural {
            fwmark_mask: self.routing.fwmark_mask,
            table_base: self.routing.table_base,
            rule_priority_base: self.routing.rule_priority_base,
            route_protocol: self.routing.route_protocol,
            firewall_mode: self.firewall.mode,
        }
    }

    /// A configuration without downlinks (FR-CFG-11).
    pub fn host_mode(&self) -> bool {
        self.downlinks.is_empty()
    }

    /// Whether at least one uplink enables the family (§4.3).
    pub fn manages(&self, family: Family) -> bool {
        self.uplinks.iter().any(|u| u.path(family).is_some())
    }

    pub fn uplink_named(&self, name: &str) -> Option<&Uplink> {
        self.uplinks.iter().find(|u| u.name == name)
    }

    pub fn strategy_named(&self, name: &str) -> Option<&Strategy> {
        self.strategies.iter().find(|s| s.name == name)
    }

    /// The uplinks of a policy's selection, every tier.
    pub fn members(&self, policy: &Policy) -> Vec<&Uplink> {
        policy
            .selection
            .names(&self.strategies)
            .into_iter()
            .filter_map(|n| self.uplink_named(n))
            .collect()
    }

    /// Whether a policy is terminal: its connections are rejected while its
    /// selection is empty (§2, FR-CFG-14).
    pub fn terminal(&self, policy: &Policy) -> bool {
        match &policy.selection {
            SelectionRef::Uplink { fallback, .. } => *fallback == Fallback::Block,
            SelectionRef::Strategy(s) => self
                .strategy_named(s)
                .is_some_and(|s| s.last_resort != LastResort::Default),
        }
    }

    /// The selections policies name, in the order they first name them
    /// (FR-CFG-17): each strategy a policy names, each uplink named by a
    /// policy's `uplink` once.
    pub fn selections(&self) -> Vec<SelectionKey> {
        first_seen(self.policies.iter().map(Policy::selection_key))
    }

    /// The groups policies form, in the order they first name them
    /// (FR-CFG-15, FR-CFG-17).
    pub fn groups(&self) -> Vec<GroupKey> {
        first_seen(self.policies.iter().filter_map(Policy::group))
    }
}

/// The distinct items, in the order they first appear.
fn first_seen<T: PartialEq>(items: impl Iterator<Item = T>) -> Vec<T> {
    let mut v = Vec::new();
    for i in items {
        if !v.contains(&i) {
            v.push(i);
        }
    }
    v
}

/// The text of refusals of a file, one per line (`run`, offline commands).
pub fn refusal_text(file: &Path, diagnostics: &[Diagnostic]) -> String {
    diagnostics
        .iter()
        .map(|d| format!("{}: {d}", file.display()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// One validation result: a refusal (`error`) or a warning or information
/// that accepts the configuration (FR-CFG-8), with FR-API-7's two levels:
/// every constructor takes a summary and a detail, and checks them
/// ([`crate::doc::finding::two_level`]).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Diagnostic {
    pub line: Option<usize>,
    pub key: String,
    /// One line that names the object (FR-API-7's summary). The texts are
    /// private, so that every one passes the constructors' check (built
    /// with [`Diagnostic::new`], changed with [`Diagnostic::set_texts`]).
    summary: String,
    /// The explanation with the remedy, the remedy first.
    detail: String,
    pub code: Code,
    pub severity: CheckSeverity,
    pub object: Object,
    /// A refusal of the file whose remedy is only to correct the key it
    /// names ([`Diagnostic::invalid`]): its summary is its whole message.
    located: bool,
    /// The status's finding is `degraded` (a protection the configuration
    /// asks for does not hold), whatever the check's severity.
    pub degraded: bool,
}

impl Diagnostic {
    /// A diagnostic of `code`, without a line.
    pub fn new(
        code: Code,
        severity: CheckSeverity,
        object: Object,
        key: impl Into<String>,
        summary: impl Into<String>,
        detail: impl Into<String>,
    ) -> Diagnostic {
        let detail = detail.into();
        let summary = crate::doc::finding::checked(code, summary.into(), &detail);
        Diagnostic {
            line: None,
            key: key.into(),
            summary,
            detail,
            code,
            severity,
            object,
            located: false,
            degraded: false,
        }
    }

    /// A refusal of `code`, without a line.
    pub fn error(
        code: Code,
        object: Object,
        key: impl Into<String>,
        summary: impl Into<String>,
        detail: impl Into<String>,
    ) -> Diagnostic {
        Diagnostic::new(code, CheckSeverity::Error, object, key, summary, detail)
    }

    /// A listener of the API or the metrics that a reload cannot prepare,
    /// named by its setting (FR-API-1, FR-MET-1): `failure` is the error,
    /// which for an occupied path or a directory clients cannot search
    /// already says what to do.
    pub fn listener_failed(setting: &str, failure: impl fmt::Display) -> Diagnostic {
        Diagnostic::error(
            Code::ListenerFailed,
            Object::setting(setting),
            setting,
            format!("{setting}: PolyWAN cannot prepare this listener"),
            format!(
                "Correct {setting}, or the path or address it names, then reload again; until then PolyWAN keeps serving its earlier listeners. The failure: {failure}"
            ),
        )
    }

    /// A refusal of the file: `config_invalid` at the line and key, the
    /// message saying what is wrong with the value. The remedy is to
    /// correct it there, which the detail says first.
    pub fn invalid(line: Option<usize>, key: impl Into<String>, message: impl Into<String>) -> Diagnostic {
        let (key, message) = (key.into(), message.into());
        let place = match (key.is_empty(), line) {
            (false, Some(l)) => format!("{key} at line {l} of the configuration file"),
            (false, None) => format!("{key} in the configuration file"),
            (true, Some(l)) => format!("line {l} of the configuration file"),
            (true, None) => "the configuration file".to_owned(),
        };
        let summary = if key.is_empty() {
            message.clone()
        } else {
            format!("{key}: {message}")
        };
        let detail = format!(
            "Correct {place}, then check the file again with polywan check-config before starting or reloading PolyWAN. Why: {message}."
        );
        Diagnostic {
            located: true,
            ..Diagnostic::error(Code::ConfigInvalid, Object::daemon(), key, summary, detail).at(line)
        }
    }

    /// The configuration file that could not be read (`config_invalid`).
    pub fn unreadable(error: impl fmt::Display) -> Diagnostic {
        Diagnostic::error(
            Code::ConfigInvalid,
            Object::daemon(),
            "",
            format!("cannot read the configuration file: {error}"),
            format!(
                "Check the configuration file's path (--config) and that it is a file root can read, then run polywan check-config again. Why: reading it failed with: {error}."
            ),
        )
    }

    /// A check that could not run, through a failure of PolyWAN or of the
    /// system rather than of the configuration (`config_invalid`, so that
    /// the candidate is refused, never accepted unchecked).
    pub fn not_checked(what: impl fmt::Display) -> Diagnostic {
        Diagnostic::error(
            Code::ConfigInvalid,
            Object::daemon(),
            "",
            format!("the configuration could not be checked: {what}"),
            format!(
                "Try again; if it fails again, look at PolyWAN's log (journalctl -u polywan.service) and report it with the file polywan bug-report writes. Why: {what}; nothing was found wrong with the configuration itself, but PolyWAN refuses a configuration it could not check completely."
            ),
        )
    }

    /// A reload that could not be completed, through a failure of PolyWAN
    /// or of the system (`config_invalid`, as the reload's refusal): the
    /// running configuration stays.
    pub fn not_applied(what: impl fmt::Display) -> Diagnostic {
        Diagnostic::error(
            Code::ConfigInvalid,
            Object::daemon(),
            "",
            format!("the reload could not be completed: {what}"),
            format!(
                "Try the reload again; if it fails again, look at PolyWAN's log (journalctl -u polywan.service) and report it with the file polywan bug-report writes. Why: {what}; PolyWAN keeps running with its current configuration."
            ),
        )
    }

    pub fn summary(&self) -> &str {
        &self.summary
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// New texts, checked as the constructors check them.
    pub fn set_texts(&mut self, summary: impl Into<String>, detail: impl Into<String>) {
        let detail = detail.into();
        let summary = crate::doc::finding::checked(self.code, summary.into(), &detail);
        self.summary = summary;
        self.detail = detail;
    }

    /// The line it applies to.
    pub fn at(mut self, line: Option<usize>) -> Diagnostic {
        self.line = line;
        self
    }

    pub fn is_error(&self) -> bool {
        self.severity == CheckSeverity::Error
    }

    /// The runtime finding of a warning or an information that the status
    /// shows (FR-API-7, FR-API-8's S), since `since`.
    pub fn status_finding(&self, since: &str) -> Option<crate::doc::Finding> {
        let severity = match self.severity {
            _ if self.degraded => crate::doc::Severity::Degraded,
            CheckSeverity::Info => crate::doc::Severity::Info,
            _ => crate::doc::Severity::Warning,
        };
        logged(crate::doc::Finding::new(
            self.code,
            severity,
            self.object.clone(),
            self.summary.clone(),
            self.detail.clone(),
            since.to_owned(),
        ))
    }

    /// The finding of `check-config` or of `reload`'s answer (FR-CFG-8).
    pub fn finding(&self, channel: Channel, file: &Path) -> Option<CheckFinding> {
        let f = logged(CheckFinding::new(
            channel,
            self.code,
            self.severity,
            self.object.clone(),
            self.summary.clone(),
            self.detail.clone(),
        ))?;
        Some(f.at(
            Some(file.display().to_string()),
            self.line.and_then(|l| u32::try_from(l).ok()),
            (!self.key.is_empty()).then(|| self.key.clone()),
        ))
    }

    /// Its one-line form for the log and the refusals of `run` and the
    /// offline commands: a refusal of the file whose remedy is to correct
    /// the key by its summary, which names the key and what is wrong (the
    /// file and the line are given beside it); any other diagnostic by its
    /// summary and its detail, since the log is the only place of a check
    /// that runs only at startup (FR-API-8's L).
    pub fn text(&self) -> String {
        if self.located {
            self.summary.clone()
        } else {
            format!("{}. {}", self.summary, self.detail)
        }
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
        }
        write!(f, "{}", self.text())
    }
}

/// The bytes of the configuration as one read captured them (FR-CFG-7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capture {
    pub bytes: Vec<u8>,
    /// SHA-256 of the bytes, in hexadecimal.
    pub digest: String,
}

/// Opens the pathname afresh and reads its bytes once (FR-CFG-7).
pub fn capture(path: &Path) -> std::io::Result<Capture> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?.read_to_end(&mut bytes)?;
    let digest = digest(&bytes);
    Ok(Capture { bytes, digest })
}

/// A valid configuration with the warnings and information its validation
/// reported (FR-CFG-8).
#[derive(Clone, Debug, PartialEq)]
pub struct Checked {
    pub config: Config,
    pub warnings: Vec<Diagnostic>,
}

/// A configuration file that could not be read or is invalid.
#[derive(Debug)]
pub struct ConfigError {
    pub file: PathBuf,
    /// The digest of the bytes captured; `None` when the file could not be
    /// read.
    pub digest: Option<String>,
    pub diagnostics: Vec<Diagnostic>,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, d) in self.diagnostics.iter().filter(|d| d.is_error()).enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            write!(f, "{}", self.file.display())?;
            if let Some(line) = d.line {
                write!(f, ":{line}")?;
            }
            write!(f, ": {}", d.text())?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigError {}

/// Captures and validates a configuration file, offline: syntax, values and
/// the rules of §11.3 that need no system information, without ownership
/// checks, netlink, state directory or IPC. `check-config --offline`,
/// `export-nft` and the systemd generator (FR-GRP-2) call it; startup,
/// `reload` and online `check-config` add the system checks.
pub fn load(path: &Path) -> Result<Checked, ConfigError> {
    let c = capture(path).map_err(|e| ConfigError {
        file: path.to_owned(),
        digest: None,
        diagnostics: vec![Diagnostic::unreadable(&e)],
    })?;
    check(&c).map_err(|diagnostics| ConfigError {
        file: path.to_owned(),
        digest: Some(c.digest.clone()),
        diagnostics,
    })
}

/// Validates captured bytes.
pub fn check(capture: &Capture) -> Result<Checked, Vec<Diagnostic>> {
    let text = std::str::from_utf8(&capture.bytes).map_err(|e| {
        let line = line_of(
            std::str::from_utf8(&capture.bytes[..e.valid_up_to()]).unwrap_or_default(),
            e.valid_up_to(),
        );
        vec![Diagnostic::invalid(Some(line), "", "the file is not UTF-8 text")]
    })?;
    let raw: raw::Config = toml::from_str(text).map_err(|e| {
        let message = e.message().trim_end();
        let line = e.span().map(|s| line_of(text, s.start));
        // The key whose value the parser refused: the line's `key =`.
        let key = unknown_key(message).or_else(|| {
            let l = text.lines().nth(line? - 1)?;
            let (k, _) = l.split_once('=')?;
            let k = k.trim();
            (!k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')).then(|| k.to_owned())
        });
        // FR-CFG-1: an unknown key is named as such.
        let message = message.replacen("unknown field", "unknown key", 1);
        vec![Diagnostic::invalid(line, key.unwrap_or_default(), message)]
    })?;
    let mut checked = validate::validate(text, raw)?;
    checked.config.digest = capture.digest.clone();
    Ok(checked)
}

/// The key a parser message names as unknown (FR-CFG-1: file, line, key).
fn unknown_key(message: &str) -> Option<String> {
    let rest = message.strip_prefix("unknown field `")?;
    Some(rest[..rest.find('`')?].to_owned())
}

/// Validates configuration text, without its warnings (tests).
pub fn parse(text: &str) -> Result<Config, Vec<Diagnostic>> {
    check(&Capture {
        bytes: text.as_bytes().to_vec(),
        digest: digest(text.as_bytes()),
    })
    .map(|c| c.config)
}

/// SHA-256 of bytes, in hexadecimal.
pub fn digest(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn line_of(text: &str, offset: usize) -> usize {
    text[..offset.min(text.len())].bytes().filter(|b| *b == b'\n').count() + 1
}

/// Tests: configuration text validated and resolved without recorded
/// bindings (numbers in configuration order).
#[cfg(test)]
pub(crate) fn resolved(text: &str) -> Resolved {
    resolve(std::sync::Arc::new(parse(text).expect("valid configuration")), &[]).expect("resolvable configuration")
}

/// Tests: [`resolved`] of text that may be refused.
#[cfg(test)]
pub(crate) fn try_resolved(text: &str) -> Option<Resolved> {
    resolve(std::sync::Arc::new(parse(text).ok()?), &[]).ok()
}

/// Tests: [`resolved`] against the bindings of an earlier configuration, as
/// the daemon resolves a reload (removed keys keep their numbers).
#[cfg(test)]
pub(crate) fn resolved_after(text: &str, before: &Resolved) -> Resolved {
    resolve(
        std::sync::Arc::new(parse(text).expect("valid configuration")),
        &before.bindings,
    )
    .expect("resolvable configuration")
}

/// A commented example configuration (`generate-config`).
pub const EXAMPLE: &str = include_str!("example.toml");

#[cfg(test)]
mod tests;
