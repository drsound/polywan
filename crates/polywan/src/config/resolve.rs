//! The configuration resolved against bindings (FR-MARK-4, FR-CFG-17): the
//! numbers allocated to the names of the validated [`Config`].
//!
//! The resolution is pure: the bindings come from the manifest, which
//! records the new ones before any artifact uses them (write-ahead,
//! `state::Manifest::bind`). The resolved form carries the numbers the
//! planner, the generator and the state code read, and refuses what they
//! cannot do yet rather than ignoring it; later packages lift those
//! refusals.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use ipnet::IpNet;

use super::{
    Api, Config, Diagnostic, Downlink, Firewall, Health, Identity, LastResort, Notify, PathSettings, Protocol, Routing,
    Scope, Structural, User, Who,
};
use crate::doc::{Code, Object, ObjectKind};
use crate::model::{Family, GroupKey, Number, NumberKind, SelectionKey, UplinkId};

/// The kinds of keys a number is bound to (FR-MARK-4), with the words of
/// `polywan forget KIND NAME` and the manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum BindingKind {
    Uplink,
    Overlay,
    Selection,
    Group,
}

impl BindingKind {
    /// The kind of number it holds: uplinks and overlays share path ids.
    pub fn numbers(self) -> NumberKind {
        match self {
            BindingKind::Uplink | BindingKind::Overlay => NumberKind::Path,
            BindingKind::Selection => NumberKind::Selection,
            BindingKind::Group => NumberKind::Group,
        }
    }

    /// The word of `polywan forget KIND NAME`.
    pub fn word(self) -> &'static str {
        match self {
            BindingKind::Uplink => "uplink",
            BindingKind::Overlay => "overlay",
            BindingKind::Selection => "selection",
            BindingKind::Group => "group",
        }
    }

    pub const ALL: [BindingKind; 4] = [
        BindingKind::Uplink,
        BindingKind::Overlay,
        BindingKind::Selection,
        BindingKind::Group,
    ];

    /// The kind `polywan forget` names by its word.
    pub fn from_word(word: &str) -> Option<BindingKind> {
        BindingKind::ALL.into_iter().find(|k| k.word() == word)
    }

    fn object(self) -> ObjectKind {
        match self {
            BindingKind::Uplink => ObjectKind::Uplink,
            BindingKind::Overlay => ObjectKind::Overlay,
            BindingKind::Selection => ObjectKind::Selection,
            BindingKind::Group => ObjectKind::Group,
        }
    }
}

/// A number bound to a key: an uplink's name, an overlay's interface, a
/// selection's or a group's key as FR-MARK-4 writes it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub kind: BindingKind,
    pub key: String,
    pub number: u8,
}

/// The bindings recorded before this resolution, in use or reserved.
pub type Bindings = [Binding];

/// An uplink with its path id, in the 2.0 shape.
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedUplink {
    pub id: UplinkId,
    pub name: String,
    pub description: String,
    /// The configured identity (FR-CFG-12); the device it matches and its
    /// current name are the identification's (`identify`), never stored
    /// here.
    pub identity: Identity,
    pub priority: Option<u16>,
    pub weight: u16,
    pub ipv4: Option<PathSettings>,
    pub ipv6: Option<PathSettings>,
    pub offload: bool,
    pub health: Health,
}

impl ResolvedUplink {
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

/// A selection a policy names, with its number (§4.4, FR-CFG-14).
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedSelection {
    pub number: Number,
    pub key: SelectionKey,
    /// Uplink ids by tier; a policy's `uplink = "x"` is the single tier
    /// `[x]`.
    pub tiers: Vec<Vec<UplinkId>>,
    /// A strategy's `last_resort` (FR-SEL-1); `None` for an uplink.
    pub last_resort: Option<LastResort>,
}

/// A forwarded policy in one managed family it applies to (FR-CFG-13),
/// also one that no member of its selection enables.
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedPolicy {
    pub name: String,
    pub family: Family,
    /// The downlink, by its index in the configuration; `None`: any
    /// downlink.
    pub input_interface: Option<usize>,
    pub source: Option<IpNet>,
    pub destination: Option<IpNet>,
    pub protocol: Option<Protocol>,
    pub destination_port: Option<(u16, u16)>,
    pub selection: Number,
    /// Its connections are rejected while its selection is empty (§2).
    pub terminal: bool,
}

/// Who a local policy selects (FR-CFG-15, FR-POL-4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalWho {
    Uid(u32),
    Group(Number),
}

/// A local policy in one family it applies to, with its index `k` among
/// the local policies (FR-ROUTE-3, B + 500 + 2k). It exists in every family
/// its `family` key allows: in a family PolyWAN does not manage it has no
/// routing rules, and the terminal policies' filter still applies there
/// (FR-POL-6, §4.7).
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedLocalPolicy {
    pub name: String,
    pub index: u8,
    pub family: Family,
    /// Whether an uplink enables `family` (§4.3): routing rules and labels
    /// exist only then.
    pub managed: bool,
    pub who: LocalWho,
    pub destination: Option<IpNet>,
    pub protocol: Option<Protocol>,
    pub destination_port: Option<(u16, u16)>,
    pub selection: Number,
    pub terminal: bool,
}

/// An overlay with its path id (FR-CFG-16, FR-MARK-4), in declaration
/// order.
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedOverlay {
    pub id: UplinkId,
    pub interface: String,
    pub bootstrap_dns: bool,
}

/// The configuration resolved against bindings.
#[derive(Clone, Debug, PartialEq)]
pub struct Resolved {
    pub routing: Routing,
    pub firewall: Firewall,
    /// The downlinks, in declaration order: their index is their
    /// identification block's (`identify::Block::Downlink`).
    pub downlinks: Vec<Downlink>,
    pub uplinks: Vec<ResolvedUplink>,
    pub overlays: Vec<ResolvedOverlay>,
    /// The selections policies name, in the order they first name them.
    pub selections: Vec<ResolvedSelection>,
    pub policies: Vec<ResolvedPolicy>,
    pub local_policies: Vec<ResolvedLocalPolicy>,
    pub notify: Notify,
    pub api: Api,
    pub metrics_listen: Option<SocketAddr>,
    pub state_dir: PathBuf,
    /// SHA-256 of the bytes captured (FR-CFG-7).
    pub digest: String,
    /// Every number this configuration uses, by key.
    pub bindings: Vec<Binding>,
    /// The validated configuration it was resolved from.
    pub config: Arc<Config>,
}

impl Resolved {
    /// Whether UDP recovery is in effect (FR-UDP-1): on, with downlinks.
    pub fn udp_recovery_on(&self) -> bool {
        !self.downlinks.is_empty() && self.routing.udp_recovery
    }

    pub fn structural(&self) -> Structural {
        self.config.structural()
    }

    /// Whether at least one uplink enables the family (§4.3).
    /// Whether the family has the unmanaged-family tail: the kill switch on
    /// and no uplink enabling it (FR-ROUTE-3, FR-KS-6).
    pub fn has_tail(&self, family: Family) -> bool {
        self.routing.overlay_kill_switch && !self.manages(family)
    }

    pub fn manages(&self, family: Family) -> bool {
        self.config.manages(family)
    }

    pub fn uplink(&self, id: UplinkId) -> Option<&ResolvedUplink> {
        self.uplinks.iter().find(|u| u.id == id)
    }

    /// The names of the uplinks `ids` that the configuration has.
    pub fn uplink_names<'a>(&self, ids: impl IntoIterator<Item = &'a UplinkId>) -> Vec<String> {
        ids.into_iter()
            .filter_map(|id| self.uplink(*id).map(|u| u.name.clone()))
            .collect()
    }

    pub fn selection(&self, number: Number) -> Option<&ResolvedSelection> {
        self.selections.iter().find(|s| s.number == number)
    }

    /// The uplinks of selection `number`, every tier.
    pub fn members(&self, number: Number) -> Vec<UplinkId> {
        self.selection(number)
            .map(|s| s.tiers.iter().flatten().copied().collect())
            .unwrap_or_default()
    }

    /// The number bound to a key of this configuration.
    pub fn number(&self, kind: BindingKind, key: &str) -> Option<u8> {
        self.bindings
            .iter()
            .find(|b| b.kind == kind && b.key == key)
            .map(|b| b.number)
    }
}

/// Allocates numbers for the configuration's keys (FR-MARK-4, FR-CFG-17):
/// a recorded key gets its number back; a new key the lowest number of its
/// kind that is neither recorded nor allocated, uplinks first, then
/// overlays, in the order of their blocks, and selections and groups in
/// the order in which policies first name them.
fn allocate(config: &Config, recorded: &Bindings) -> Result<Vec<Binding>, Vec<Diagnostic>> {
    let keys = config.binding_keys();
    let mut out: Vec<Binding> = Vec::new();
    let mut errors = Vec::new();
    let mut full: Vec<NumberKind> = Vec::new();
    for (kind, key) in &keys {
        if let Some(b) = recorded.iter().find(|b| b.kind == *kind && b.key == *key) {
            out.push(b.clone());
            continue;
        }
        let numbers = kind.numbers();
        let taken = |n: u8| {
            recorded
                .iter()
                .chain(out.iter())
                .any(|b| b.kind.numbers() == numbers && b.number == n)
        };
        match (1..=numbers.max()).find(|n| !taken(*n)) {
            Some(number) => out.push(Binding {
                kind: *kind,
                key: key.clone(),
                number,
            }),
            None if !full.contains(&numbers) => {
                full.push(numbers);
                errors.push(capacity(*kind, numbers, recorded, &keys));
            }
            None => {}
        }
    }
    if errors.is_empty() { Ok(out) } else { Err(errors) }
}

/// `config_capacity` for a limit reached through reserved numbers: the
/// message names the reserved keys and the command that releases each.
fn capacity(kind: BindingKind, numbers: NumberKind, recorded: &Bindings, keys: &[(BindingKind, String)]) -> Diagnostic {
    let reserved: Vec<String> = recorded
        .iter()
        .filter(|b| b.kind.numbers() == numbers && !keys.iter().any(|(k, n)| *k == b.kind && *n == b.key))
        .map(|b| format!("{} (polywan forget {} {})", b.key, b.kind.word(), b.key))
        .collect();
    let what = match numbers {
        NumberKind::Path => "path ids (uplinks and overlays)",
        NumberKind::Selection => "selection numbers",
        NumberKind::Group => "group numbers",
    };
    Diagnostic::error(
        Code::ConfigCapacity,
        Object::new(kind.object(), kind.word()),
        kind.word(),
        format!(
            "every one of the {} {what} is taken, {} of them reserved by keys no longer in the configuration: release those you no longer need with: {} (FR-CFG-17)",
            numbers.max(),
            reserved.len(),
            reserved.join(", ")
        ),
    )
}

impl Config {
    /// The keys this configuration uses, in allocation order (FR-CFG-10,
    /// FR-CFG-17): uplinks, overlays, then the selections and the groups
    /// that policies name. A recorded key outside them is reserved.
    pub fn binding_keys(&self) -> Vec<(BindingKind, String)> {
        self.uplinks
            .iter()
            .map(|u| (BindingKind::Uplink, u.name.clone()))
            .chain(
                self.overlays
                    .iter()
                    .map(|o| (BindingKind::Overlay, o.interface.clone())),
            )
            .chain(
                self.selections()
                    .iter()
                    .map(|s| (BindingKind::Selection, SelectionKey::to_string(s))),
            )
            .chain(
                self.groups()
                    .iter()
                    .map(|g| (BindingKind::Group, GroupKey::to_string(g))),
            )
            .collect()
    }

    /// Whether this configuration uses the key (FR-MARK-4): an uplink or
    /// overlay configured, a selection or group a policy names.
    pub fn uses(&self, kind: BindingKind, key: &str) -> bool {
        self.binding_keys().iter().any(|(k, n)| *k == kind && n == key)
    }
}

/// A feature the 2.0 runtime cannot apply yet (design note D3).
fn pending(key: &str, what: &str, package: u8) -> Diagnostic {
    Diagnostic::invalid(
        None,
        key,
        format!("{what} is not implemented yet in this development build (implementation package {package})"),
    )
}

/// Resolves a validated configuration against the recorded bindings.
pub fn resolve(config: Arc<Config>, recorded: &Bindings) -> Result<Resolved, Vec<Diagnostic>> {
    // Lifted only by a scenario's test hook (design note 7 D16).
    resolve_lifting(config, recorded, crate::test_hooks::lift())
}

/// The refusals a test-only resolution lifts, so that the planner and the
/// generator can be tested on features whose runtime later packages
/// deliver: group policies (package 14).
#[derive(Clone, Copy, Debug, Default)]
pub struct Lift {
    pub groups: bool,
}

/// [`resolve`], with the refusals of `lift` lifted: for tests only, the
/// kernel tests included, never for the daemon or the CLI.
#[doc(hidden)]
pub fn resolve_lifting(config: Arc<Config>, recorded: &Bindings, lift: Lift) -> Result<Resolved, Vec<Diagnostic>> {
    let c = &*config;
    let groups = lift.groups;
    let mut errors = Vec::new();
    let bindings = match allocate(c, recorded) {
        Ok(b) => b,
        Err(e) => {
            errors.extend(e);
            Vec::new()
        }
    };
    let bound = |kind: BindingKind, key: &str| {
        bindings
            .iter()
            .find(|b| b.kind == kind && b.key == key)
            .map(|b| b.number)
    };
    let id_of = |name: &str| bound(BindingKind::Uplink, name).and_then(UplinkId::new);
    let uplinks: Vec<ResolvedUplink> = c
        .uplinks
        .iter()
        .filter_map(|u| {
            Some(ResolvedUplink {
                id: id_of(&u.name)?,
                name: u.name.clone(),
                description: u.description.clone(),
                identity: u.identity.clone(),
                priority: u.priority,
                weight: u.weight,
                ipv4: u.ipv4.clone(),
                ipv6: u.ipv6.clone(),
                offload: u.offload,
                health: u.health.clone(),
            })
        })
        .collect();
    let overlays = c
        .overlays
        .iter()
        .filter_map(|o| {
            Some(ResolvedOverlay {
                id: bound(BindingKind::Overlay, &o.interface).and_then(UplinkId::new)?,
                interface: o.interface.clone(),
                bootstrap_dns: o.bootstrap_dns,
            })
        })
        .collect();
    let number_of = |key: &SelectionKey| bound(BindingKind::Selection, &key.to_string()).and_then(Number::new);
    let tier = |names: &[String]| names.iter().filter_map(|n| id_of(n)).collect::<Vec<_>>();
    let mut selections = Vec::new();
    for key in c.selections() {
        let Some(number) = number_of(&key) else { continue };
        let (tiers, last_resort) = match &key {
            SelectionKey::Uplink(name) => (vec![tier(std::slice::from_ref(name))], None),
            SelectionKey::Strategy(name) => match c.strategy_named(name) {
                Some(s) => (s.tiers.iter().map(|t| tier(t)).collect(), Some(s.last_resort)),
                None => continue,
            },
        };
        selections.push(ResolvedSelection {
            number,
            key,
            tiers,
            last_resort,
        });
    }
    let group_of = |g: GroupKey| bound(BindingKind::Group, &g.to_string()).and_then(Number::new);
    let mut policies = Vec::new();
    let mut local_policies = Vec::new();
    let mut index = 0u8;
    for (i, p) in c.policies.iter().enumerate() {
        let key = format!("policy[{i}]");
        let Some(selection) = number_of(&p.selection_key()) else {
            continue;
        };
        if p.scope == Scope::Local {
            let k = index;
            index += 1;
            let who = match &p.who {
                Some(Who::User(User::Uid(u))) => LocalWho::Uid(*u),
                // FR-CFG-15: resolved at startup, each reload and online
                // `check-config`, where the account checks already refused
                // an unknown name.
                Some(Who::User(User::Name(name))) => match crate::identity::user(name) {
                    Ok(Some(u)) => LocalWho::Uid(u.uid),
                    Ok(None) => {
                        errors.push(Diagnostic::invalid(
                            None,
                            format!("{key}.user"),
                            format!(
                                "user {name:?} does not exist: write an existing user's name, or its numeric uid as an integer (FR-CFG-15)"
                            ),
                        ));
                        continue;
                    }
                    Err(e) => {
                        errors.push(Diagnostic::invalid(
                            None,
                            format!("{key}.user"),
                            format!("user {name:?} cannot be looked up: {e}"),
                        ));
                        continue;
                    }
                },
                // `unit` groups are package 14's (design note 14 D14); the
                // launcher's are package 15's, applications package 16's.
                Some(Who::Launcher(_)) if !groups => {
                    errors.push(pending(&key, "a launcher group in a local policy", 15));
                    continue;
                }
                Some(Who::Application(_)) if !groups => {
                    errors.push(pending(&key, "an application group in a local policy", 16));
                    continue;
                }
                Some(_) => match p.group().and_then(group_of) {
                    Some(g) => LocalWho::Group(g),
                    None => continue,
                },
                None => continue,
            };
            for family in Family::ALL.into_iter().filter(|f| p.applies_to(*f)) {
                local_policies.push(ResolvedLocalPolicy {
                    name: p.name.clone(),
                    index: k,
                    family,
                    managed: c.manages(family),
                    who,
                    destination: p.destination,
                    protocol: p.protocol,
                    destination_port: p.destination_port,
                    selection,
                    terminal: c.terminal(p),
                });
            }
            continue;
        }
        for family in Family::ALL.into_iter().filter(|f| c.manages(*f) && p.applies_to(*f)) {
            policies.push(ResolvedPolicy {
                name: p.name.clone(),
                family,
                input_interface: p
                    .input_interface
                    .as_ref()
                    .and_then(|i| c.downlinks.iter().position(|d| &d.identity == i)),
                source: p.source,
                destination: p.destination,
                protocol: p.protocol,
                destination_port: p.destination_port,
                selection,
                terminal: c.terminal(p),
            });
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(Resolved {
        routing: c.routing.clone(),
        firewall: c.firewall.clone(),
        downlinks: c.downlinks.clone(),
        uplinks,
        overlays,
        selections,
        policies,
        local_policies,
        notify: c.notify.clone(),
        api: c.api.clone(),
        metrics_listen: c.metrics_listen,
        state_dir: c.state_dir.clone(),
        digest: c.digest.clone(),
        bindings,
        config,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse;

    const TWO: &str = "[[downlink]]\ninterface = \"lan\"\n\
        [[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n\
        [[uplink]]\nname = \"b\"\ninterface = \"wanb\"\npriority = 1\n[uplink.ipv4]\n";

    fn ids(r: &Resolved) -> Vec<(String, u8)> {
        r.uplinks.iter().map(|u| (u.name.clone(), u.id.get())).collect()
    }

    fn bound(kind: BindingKind, key: &str, number: u8) -> Binding {
        Binding {
            kind,
            key: key.into(),
            number,
        }
    }

    #[test]
    fn as19_ids_follow_bindings_not_order() {
        let c = Arc::new(parse(TWO).unwrap());
        let fresh = resolve(Arc::clone(&c), &[]).unwrap();
        assert_eq!(ids(&fresh), [("a".into(), 1), ("b".into(), 2)]);
        // The same file gives the same ids on a fresh state directory.
        assert_eq!(ids(&resolve(c, &[]).unwrap()), ids(&fresh));
        // Reordered, with a removed uplink still reserved: no id moves, a
        // new name gets the lowest free one.
        let text = TWO.replace("name = \"a\"", "name = \"c\"").replace("wana", "ppp0");
        let c = Arc::new(parse(&text).unwrap());
        let recorded = [bound(BindingKind::Uplink, "a", 1), bound(BindingKind::Uplink, "b", 2)];
        assert_eq!(ids(&resolve(c, &recorded).unwrap()), [("c".into(), 3), ("b".into(), 2)]);
    }

    #[test]
    fn as55_reserved_numbers_name_their_forget_commands() {
        let c = Arc::new(parse(TWO).unwrap());
        let recorded: Vec<Binding> = (1..=62)
            .map(|n| bound(BindingKind::Uplink, &format!("old{n}"), n))
            .chain([bound(BindingKind::Uplink, "a", 63)])
            .collect();
        let e = resolve(c, &recorded).unwrap_err();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].code, Code::ConfigCapacity);
        assert!(e[0].message.contains("polywan forget uplink old1"), "{}", e[0].message);
        assert!(!e[0].message.contains("forget uplink a "), "{}", e[0].message);
    }

    #[test]
    fn selections_share_a_number_per_uplink() {
        let text = format!(
            "{TWO}[[policy]]\nname = \"p\"\nsource = \"10.0.0.0/8\"\nuplink = \"a\"\n\
             [[policy]]\nname = \"q\"\ndestination = \"10.0.0.0/8\"\nuplink = \"a\"\nfallback = \"block\"\n"
        );
        let r = resolve(Arc::new(parse(&text).unwrap()), &[]).unwrap();
        assert_eq!(r.number(BindingKind::Selection, "uplink:a"), Some(1));
        assert_eq!(
            r.bindings.iter().filter(|b| b.kind == BindingKind::Selection).count(),
            1
        );
        assert_eq!(r.policies.len(), 2);
    }

    #[test]
    fn policies_without_family_expand_over_the_uplinks_families() {
        let text = TWO.replace(
            "name = \"b\"\ninterface = \"wanb\"\npriority = 1\n[uplink.ipv4]\n",
            "name = \"b\"\ninterface = \"wanb\"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\nnat = \"masquerade\"\n",
        ) + "[[policy]]\nname = \"all\"\nprotocol = \"tcp\"\nuplink = \"b\"\n\
             [[policy]]\nname = \"fall\"\nprotocol = \"tcp\"\nuplink = \"a\"\n";
        // `fall` covers IPv6 too, which a does not enable: its selection is
        // empty there, and its IPv6 connections take the default stage
        // without the later policies (FR-CFG-13, FR-POL-1).
        let r = resolve(Arc::new(parse(&text).unwrap()), &[]).unwrap();
        let got: Vec<(&str, Family, u8)> = r
            .policies
            .iter()
            .map(|p| (p.name.as_str(), p.family, p.selection.get()))
            .collect();
        assert_eq!(
            got,
            [
                ("all", Family::V4, 1),
                ("all", Family::V6, 1),
                ("fall", Family::V4, 2),
                ("fall", Family::V6, 2)
            ]
        );
        assert!(r.policies.iter().all(|p| !p.terminal));
        let terminal = text.replace("uplink = \"a\"\n", "uplink = \"a\"\nfallback = \"block\"\n");
        let r = resolve(Arc::new(parse(&terminal).unwrap()), &[]).unwrap();
        assert!(r.policies.iter().filter(|p| p.name == "fall").all(|p| p.terminal));
        let tiers: Vec<_> = r
            .selections
            .iter()
            .map(|s| (s.key.to_string(), s.tiers.clone()))
            .collect();
        assert_eq!(
            tiers,
            [
                ("uplink:b".into(), vec![vec![UplinkId::new(2).unwrap()]]),
                ("uplink:a".into(), vec![vec![UplinkId::new(1).unwrap()]])
            ]
        );
    }

    #[test]
    fn features_of_later_packages_are_refused_for_now() {
        let host = "[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n";
        assert!(
            resolve(Arc::new(parse(host).unwrap()), &[]).is_ok(),
            "host mode (FR-CFG-11)"
        );
        let local = format!("{host}[[policy]]\nname = \"backup\"\nscope = \"local\"\nuser = 34\nuplink = \"a\"\n");
        assert!(resolve(Arc::new(parse(&local).unwrap()), &[]).is_ok(), "user policies");
        let root = local.replace("user = 34", "user = \"root\"");
        let r = resolve(Arc::new(parse(&root).unwrap()), &[]).unwrap();
        assert_eq!(
            r.local_policies[0].who,
            LocalWho::Uid(0),
            "a user name resolved to its uid"
        );
        let unit = local.replace("user = 34", "unit = \"backup.service\"");
        let r = resolve(Arc::new(parse(&unit).unwrap()), &[]).unwrap();
        assert!(
            matches!(r.local_policies[0].who, LocalWho::Group(_)),
            "unit groups (package 14)"
        );
        let launcher = local.replace("user = 34", "launcher = \"work\"");
        let e = resolve(Arc::new(parse(&launcher).unwrap()), &[]).unwrap_err();
        assert!(e[0].message.contains("package 15"), "{}", e[0].message);
        let mac = TWO.replace("interface = \"wana\"", "permanent_mac = \"02:00:00:00:00:01\"");
        let r = resolve(Arc::new(parse(&mac).unwrap()), &[]).unwrap();
        assert_eq!(
            r.uplinks[0].identity,
            Identity::PermanentMac(crate::config::MacAddr([2, 0, 0, 0, 0, 1])),
            "an identity by permanent address kept, never refused"
        );
    }
}
