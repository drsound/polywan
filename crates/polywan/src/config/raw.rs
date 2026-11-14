//! Serde image of the configuration file (SPEC.md §11.2). Every table rejects
//! unknown keys (FR-CFG-1); values are checked in [`super::validate`].

use std::path::PathBuf;

use serde::Deserialize;
use toml::Spanned;

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[cfg_attr(feature = "schema", schemars(with = "Option<Routing>"))]
    pub routing: Option<Spanned<Routing>>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<Firewall>"))]
    pub firewall: Option<Spanned<Firewall>>,
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(with = "Vec<Downlink>"))]
    pub downlink: Vec<Spanned<Downlink>>,
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(with = "Vec<Uplink>"))]
    pub uplink: Vec<Spanned<Uplink>>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<Health>"))]
    pub health: Option<Spanned<Health>>,
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(with = "Vec<Strategy>"))]
    pub strategy: Vec<Spanned<Strategy>>,
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(with = "Vec<Policy>"))]
    pub policy: Vec<Spanned<Policy>>,
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(with = "Vec<Overlay>"))]
    pub overlay: Vec<Spanned<Overlay>>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<Notify>"))]
    pub notify: Option<Spanned<Notify>>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<Api>"))]
    pub api: Option<Spanned<Api>>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<Metrics>"))]
    pub metrics: Option<Spanned<Metrics>>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<PathBuf>"))]
    pub state_dir: Option<Spanned<PathBuf>>,
}

#[derive(Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Routing {
    pub table_base: Option<i64>,
    pub rule_priority_base: Option<i64>,
    pub route_protocol: Option<i64>,
    pub fwmark_mask: Option<i64>,
    pub all_down_policy: Option<AllDownPolicy>,
    pub discovery_tables: Option<Vec<TableRef>>,
    pub manage_sysctls: Option<bool>,
    pub arp_interfaces: Option<ArpInterfaces>,
    pub multipath_hash: Option<MultipathHash>,
    pub flow_offload: Option<FlowOffload>,
    pub udp_recovery: Option<bool>,
    pub overlay_kill_switch: Option<bool>,
    pub overlay_kill_switch_allow_local_network: Option<bool>,
    pub reconcile_interval: Option<String>,
    pub on_shutdown: Option<OnShutdown>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum AllDownPolicy {
    Ready,
    Keep,
}

/// Where the ARP settings of §4.6 are written.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ArpInterfaces {
    Uplinks,
    All,
}

/// What spreads new connections over a multipath route's members (§4.6).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum MultipathHash {
    Addresses,
    Layer4,
}

/// `routing.flow_offload` (§4.8).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum FlowOffload {
    Auto,
    On,
    Off,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum OnShutdown {
    Keep,
    Cleanup,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum TableRef {
    Id(i64),
    Name(String),
}

#[derive(Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Firewall {
    pub mode: Option<FirewallMode>,
    pub nat_priority: Option<i64>,
    pub nft_path: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, serde::Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum FirewallMode {
    #[default]
    Managed,
    External,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Downlink {
    pub interface: Option<String>,
    pub permanent_mac: Option<String>,
    pub offload: Option<bool>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Uplink {
    pub name: String,
    pub description: Option<String>,
    pub interface: Option<String>,
    pub permanent_mac: Option<String>,
    pub priority: Option<i64>,
    pub weight: Option<i64>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<Path>"))]
    pub ipv4: Option<Spanned<Path>>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<Path>"))]
    pub ipv6: Option<Spanned<Path>>,
    pub offload: Option<bool>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<Health>"))]
    pub health: Option<Spanned<Health>>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Path {
    pub source: Option<String>,
    pub gateway: Option<String>,
    pub gateway_onlink: Option<bool>,
    pub nat: Option<Nat>,
}

#[derive(Clone, Copy, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Nat {
    Masquerade,
    Snat,
    None,
}

#[derive(Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub interval: Option<String>,
    pub standby_interval: Option<String>,
    pub timeout: Option<String>,
    pub attempts: Option<i64>,
    pub required_reachable: Option<i64>,
    pub fall: Option<i64>,
    pub rise: Option<i64>,
    pub ipv4: Option<Targets>,
    pub ipv6: Option<Targets>,
    pub quality: Option<Quality>,
    pub quality_window: Option<i64>,
    pub quality_min_samples: Option<i64>,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Targets {
    pub targets: Vec<String>,
}

#[derive(Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Quality {
    pub max_rtt: Option<String>,
    pub max_jitter: Option<String>,
    pub max_loss: Option<f64>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Strategy {
    pub name: String,
    pub tiers: Vec<Vec<String>>,
    pub last_resort: Option<LastResort>,
}

/// What a strategy's new connections get while no tier has a healthy
/// candidate (§4.4).
#[derive(Clone, Copy, Debug, Deserialize, serde::Serialize, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum LastResort {
    Default,
    Block,
    Ready,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub name: String,
    pub scope: Option<Scope>,
    pub family: Option<PolicyFamily>,
    pub input_interface: Option<String>,
    pub source: Option<String>,
    pub destination: Option<String>,
    pub protocol: Option<Protocol>,
    pub destination_port: Option<PortSpec>,
    pub user: Option<UserRef>,
    pub unit: Option<String>,
    pub application: Option<String>,
    pub launcher: Option<String>,
    pub uplink: Option<String>,
    pub strategy: Option<String>,
    pub fallback: Option<Fallback>,
}

/// `policy[].scope` (§4.5).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Forwarded,
    Local,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum PolicyFamily {
    Ipv4,
    Ipv6,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Sctp,
    Icmp,
    Icmpv6,
}

impl Protocol {
    /// The IP protocol number (`ipproto` of a routing rule).
    pub fn number(self) -> u8 {
        match self {
            Protocol::Tcp => 6,
            Protocol::Udp => 17,
            Protocol::Sctp => 132,
            Protocol::Icmp => 1,
            Protocol::Icmpv6 => 58,
        }
    }
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum PortSpec {
    Port(i64),
    Range(String),
}

/// `policy[].user`: a user name (a string) or a numeric uid (an integer).
#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum UserRef {
    Uid(i64),
    Name(String),
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Fallback {
    Balance,
    Block,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Overlay {
    pub interface: String,
    pub bootstrap_dns: Option<bool>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Notify {
    pub coalesce: Option<String>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<Email>"))]
    pub email: Option<Spanned<Email>>,
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(with = "Vec<Hook>"))]
    pub hook: Vec<Spanned<Hook>>,
    pub hook_user: Option<String>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Email {
    pub from: String,
    pub to: Vec<String>,
    pub sendmail: Option<PathBuf>,
    pub max_per_hour: Option<i64>,
    pub events: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Hook {
    pub command: Vec<String>,
    pub events: Option<Vec<String>>,
    pub timeout: Option<String>,
}

#[derive(Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Api {
    pub socket: Option<PathBuf>,
    pub group: Option<String>,
    pub status_socket: Option<PathBuf>,
    pub status_group: Option<String>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Metrics {
    pub listen: Option<String>,
}
