//! The manifest (SPEC.md IMPL-5): the structural settings and owned
//! ranges, every identity binding of FR-MARK-4 with what it carries, the
//! pending label clears of `forget uplink`, and the sysctl baselines. It
//! is written before the kernel objects it describes (write-ahead), keeps
//! one format within the major version, extended only by additions
//! (IMPL-5), and is never interpreted when this release does not
//! recognise it (IMPL-6).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::file::{Framed, Kind, Problem, StateError};
use crate::config::{Binding, BindingKind, Config, FirewallMode, Nat, Resolved, Structural};
use crate::doc::ErrorCode;
use crate::model::{Family, FwMask};
use crate::plan::Layout;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Managed,
    External,
}

/// Structural settings as recorded in the manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedStructure {
    pub fwmark_mask: u32,
    pub table_base: u32,
    pub rule_priority_base: u32,
    pub route_protocol: u8,
    pub firewall_mode: Mode,
}

impl From<Structural> for RecordedStructure {
    fn from(s: Structural) -> Self {
        RecordedStructure {
            fwmark_mask: s.fwmark_mask.mask(),
            table_base: s.table_base,
            rule_priority_base: s.rule_priority_base,
            route_protocol: s.route_protocol,
            firewall_mode: match s.firewall_mode {
                FirewallMode::Managed => Mode::Managed,
                FirewallMode::External => Mode::External,
            },
        }
    }
}

impl RecordedStructure {
    pub fn mask(&self) -> Option<FwMask> {
        FwMask::new(self.fwmark_mask)
    }

    /// The layout of the recorded settings; `None` for a mask that is not
    /// 8 contiguous bits, which validation refuses.
    pub fn layout(&self) -> Option<Layout> {
        Some(Layout {
            table_base: self.table_base,
            priority_base: self.rule_priority_base,
            mask: self.mask()?,
        })
    }

    fn tables(&self) -> Option<(u32, u32)> {
        Some((self.table_base, self.table_base.checked_add(Layout::TABLE_SPAN)?))
    }

    fn priorities(&self) -> Option<(u32, u32)> {
        Some((
            self.rule_priority_base,
            self.rule_priority_base.checked_add(Layout::PRIORITY_SPAN)?,
        ))
    }
}

/// An uplink's last per-family `nat` setting (FR-UDP-6), kept for a
/// family the uplink no longer enables until its binding is forgotten.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NatHistory {
    pub ipv4: Option<Nat>,
    pub ipv6: Option<Nat>,
}

/// A label clear that `forget uplink` recorded and that has not completed
/// (FR-MARK-4): the uplink's binding, and its id, stay until it does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingClear {
    pub key: String,
    pub number: u8,
    /// When it was first requested (RFC 3339, UTC).
    pub since: String,
}

/// The manifest, major version 2, format 1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub structure: RecordedStructure,
    pub tables: (u32, u32),
    pub priorities: (u32, u32),
    pub nft_table: String,
    /// Every binding, in use or reserved (FR-MARK-4). Whether a key is in
    /// use is the configuration's to say, never recorded.
    pub bindings: Vec<Binding>,
    /// By uplink key.
    pub nat: BTreeMap<String, NatHistory>,
    /// The last device name matched for each configured permanent address,
    /// uplinks and downlinks (FR-DISC-1), by the address as configured.
    pub last_names: BTreeMap<String, String>,
    pub pending_clears: Vec<PendingClear>,
    /// Value of each sysctl before PolyWAN first changed it (FR-SYS-1,
    /// FR-REC-4).
    pub sysctl_baseline: BTreeMap<String, String>,
    /// The value PolyWAN set, so that cleanup restores only untouched values.
    pub sysctl_set: BTreeMap<String, String>,
}

/// A field added to the manifest after format 1: the format that added
/// it and what its absence from an earlier manifest means (IMPL-5).
pub struct Addition {
    pub format: u32,
    pub field: &'static str,
    pub absence: &'static str,
}

/// The additions of this major version, none yet. Each is an optional or
/// defaulted field of [`Manifest`]; an earlier manifest lacks it and is
/// read with its stated absence meaning, never with a value taken from the
/// configuration.
pub const ADDITIONS: &[Addition] = &[];

/// A configuration that conflicts with the manifest: its structural
/// settings differ (FR-CFG-4). Identities cannot conflict: the resolver
/// gives every recorded key its number back (FR-MARK-4).
#[derive(Debug, PartialEq, Eq)]
pub struct ManifestConflict {
    pub recorded: RecordedStructure,
    pub configured: RecordedStructure,
}

impl std::fmt::Display for ManifestConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ManifestConflict { recorded, configured } = self;
        write!(
            f,
            "structural settings differ from the installed ones ({recorded:?} installed, {configured:?} configured): run `polywan cleanup`, which removes the installed artifacts as well, then start with the new settings (FR-CFG-4, IMPL-7)"
        )
    }
}

impl ManifestConflict {
    /// `manifest_conflict`'s summary and detail (FR-API-7).
    pub fn texts(&self) -> (String, String) {
        let ManifestConflict { recorded, configured } = self;
        (
            "the structural settings differ from those PolyWAN's installed artifacts use".to_owned(),
            format!(
                "Run polywan cleanup, which removes the installed artifacts as well, then start PolyWAN with the new settings; or put back the installed values. Why: the state directory records artifacts laid out by {recorded:?}, the configuration asks for {configured:?}, and PolyWAN cannot move installed rules, tables and marks in place."
            ),
        )
    }
}

/// What `forget` did (FR-MARK-4, FR-API-3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Forgotten {
    /// The binding is gone and its number free.
    Released { number: u8 },
    /// The uplink's label clear is recorded and pending: its id stays
    /// reserved.
    Pending { number: u8 },
}

impl Manifest {
    /// The manifest of a first start, with the configuration's bindings.
    pub fn new(config: &Resolved) -> Manifest {
        let s = config.structural();
        let structure: RecordedStructure = s.into();
        let mut m = Manifest {
            tables: structure.tables().unwrap_or_default(),
            priorities: structure.priorities().unwrap_or_default(),
            structure,
            nft_table: format!("inet {}", crate::nft::TABLE),
            bindings: Vec::new(),
            nat: BTreeMap::new(),
            last_names: BTreeMap::new(),
            pending_clears: Vec::new(),
            sysctl_baseline: BTreeMap::new(),
            sysctl_set: BTreeMap::new(),
        };
        m.bind(config).expect("a resolution against no bindings is consistent");
        m
    }

    /// Decodes a manifest of `framed.format`: this release's, or an earlier
    /// one of the major version read with the absence meanings of the
    /// later additions; a later format is a downgrade (IMPL-6). Then
    /// validated: one that fails is corrupt.
    pub fn decode(path: &Path, framed: &Framed) -> Result<Manifest, StateError> {
        // Formats start at 1; a later one is a downgrade.
        if !(1..=Kind::Manifest.format()).contains(&framed.format) {
            return Err(StateError::new(path, Problem::Format(framed.format)));
        }
        let value: serde_json::Value = framed.decode(path)?;
        additions_present(&value, framed.format, ADDITIONS).map_err(|e| StateError::corrupt(path, e))?;
        let m: Manifest = serde_json::from_value(value).map_err(|e| StateError::corrupt(path, e.to_string()))?;
        m.validate().map_err(|e| StateError::corrupt(path, e))?;
        Ok(m)
    }

    /// The invariants the daemon keeps; a manifest that breaks one is
    /// corrupt (IMPL-6): it is never interpreted.
    pub fn validate(&self) -> Result<(), String> {
        let s = &self.structure;
        if s.mask().is_none() {
            return Err(format!("fwmark_mask {:#x} is not 8 contiguous bits", s.fwmark_mask));
        }
        let tables = s
            .tables()
            .filter(|(lo, _)| *lo >= 1 && !Layout::tables_cover_reserved(*lo));
        if tables != Some(self.tables) {
            return Err(format!(
                "tables {:?} do not follow table_base {}",
                self.tables, s.table_base
            ));
        }
        let priorities = s
            .priorities()
            .filter(|(lo, _)| (1..=Layout::MAX_PRIORITY_BASE).contains(lo));
        if priorities != Some(self.priorities) {
            return Err(format!(
                "priorities {:?} do not follow rule_priority_base {}",
                self.priorities, s.rule_priority_base
            ));
        }
        if let Some(key) = self
            .sysctl_baseline
            .keys()
            .chain(self.sysctl_set.keys())
            .find(|k| !crate::sysctl::valid_key(k))
        {
            return Err(format!("{key:?} is not a network setting"));
        }
        let mut keys = BTreeSet::new();
        let mut numbers = BTreeSet::new();
        for b in &self.bindings {
            let kind = b.kind.numbers();
            if !(1..=kind.max()).contains(&b.number) {
                return Err(format!(
                    "{} {:?} has number {}, out of range",
                    b.kind.word(),
                    b.key,
                    b.number
                ));
            }
            if b.key.is_empty() || !keys.insert((b.kind, b.key.as_str())) {
                return Err(format!("{} {:?} is bound twice", b.kind.word(), b.key));
            }
            if !numbers.insert((kind, b.number)) {
                return Err(format!(
                    "number {} of {} {:?} is bound twice",
                    b.number,
                    b.kind.word(),
                    b.key
                ));
            }
        }
        let uplink = |key: &str| self.number(BindingKind::Uplink, key);
        if let Some(k) = self.nat.keys().find(|k| uplink(k).is_none()) {
            return Err(format!("nat history of {k:?}, which has no uplink binding"));
        }
        let mut pending = BTreeSet::new();
        for p in &self.pending_clears {
            if uplink(&p.key) != Some(p.number) || !pending.insert(p.key.as_str()) {
                return Err(format!(
                    "pending label clear of uplink {:?} does not match its binding",
                    p.key
                ));
            }
        }
        Ok(())
    }

    /// Checks the configuration against the recorded structure.
    pub fn check(&self, config: &Resolved) -> Option<ManifestConflict> {
        let configured: RecordedStructure = config.structural().into();
        (configured != self.structure).then_some(ManifestConflict {
            recorded: self.structure,
            configured,
        })
    }

    /// The number bound to a key.
    pub fn number(&self, kind: BindingKind, key: &str) -> Option<u8> {
        self.bindings
            .iter()
            .find(|b| b.kind == kind && b.key == key)
            .map(|b| b.number)
    }

    /// Records the bindings of a resolution (write-ahead: before any
    /// artifact uses them), the uplinks' `nat` settings, and drops the
    /// pending clear of an uplink that is configured again, whose id comes
    /// back to it. Nothing recorded is removed. A resolution computed
    /// against other bindings is refused: a recorded key keeps its number,
    /// and a new key may only take a number no recorded key holds.
    pub fn bind(&mut self, config: &Resolved) -> Result<(), String> {
        let mut bound = self.bindings.clone();
        for b in &config.bindings {
            match bound.iter().find(|r| r.kind == b.kind && r.key == b.key) {
                Some(r) if r.number == b.number => {}
                Some(r) => {
                    return Err(format!(
                        "{} {:?} is bound to {}, not {}: the configuration was resolved against other bindings",
                        b.kind.word(),
                        b.key,
                        r.number,
                        b.number
                    ));
                }
                None => {
                    if let Some(r) = bound
                        .iter()
                        .find(|r| r.kind.numbers() == b.kind.numbers() && r.number == b.number)
                    {
                        return Err(format!(
                            "number {} is bound to {} {:?}: the configuration was resolved against other bindings",
                            b.number,
                            r.kind.word(),
                            r.key
                        ));
                    }
                    bound.push(b.clone());
                }
            }
        }
        bound.sort_by_key(|b| (b.kind, b.number));
        self.bindings = bound;
        for u in &config.uplinks {
            let h = self.nat.entry(u.name.clone()).or_default();
            for family in u.families() {
                let nat = u.path(family).and_then(|p| p.nat).unwrap_or(Nat::None);
                match family {
                    Family::V4 => h.ipv4 = Some(nat),
                    Family::V6 => h.ipv6 = Some(nat),
                }
            }
        }
        self.pending_clears
            .retain(|p| !config.uplinks.iter().any(|u| u.name == p.key));
        Ok(())
    }

    /// `forget KIND NAME` (FR-MARK-4): refused while the configuration uses
    /// the key (`in_use`), unknown keys are `not_found`. An overlay, a
    /// selection or a group is released at once (a group's caller first
    /// makes sure no pinned link of it remains); an uplink's label clear is
    /// recorded, its id staying reserved until the clear completes.
    pub fn forget(
        &mut self,
        kind: BindingKind,
        name: &str,
        config: &Config,
        now: &str,
    ) -> Result<Forgotten, (ErrorCode, String)> {
        let what = kind.word();
        let Some(number) = self.number(kind, name) else {
            return Err((ErrorCode::NotFound, format!("no {what} {name:?} is recorded")));
        };
        if config.uses(kind, name) {
            let why = match kind {
                BindingKind::Uplink | BindingKind::Overlay => {
                    "it is still in the configuration; remove it and reload first"
                }
                BindingKind::Selection | BindingKind::Group => {
                    "a policy still names it; remove or change those policies and reload first"
                }
            };
            return Err((ErrorCode::InUse, format!("{what} {name:?} is in use: {why}")));
        }
        if kind == BindingKind::Uplink {
            if !self.pending_clears.iter().any(|p| p.key == name) {
                self.pending_clears.push(PendingClear {
                    key: name.to_owned(),
                    number,
                    since: now.to_owned(),
                });
            }
            return Ok(Forgotten::Pending { number });
        }
        self.bindings.retain(|b| !(b.kind == kind && b.key == name));
        Ok(Forgotten::Released { number })
    }

    /// Releases an uplink's id once its label clear has completed
    /// (FR-MARK-4): the binding, its `nat` history and its
    /// pending clear go in the same change, which [`Manifest::validate`]
    /// requires (one without the others is corrupt).
    pub fn release_uplink(&mut self, key: &str) -> Option<u8> {
        let number = self.number(BindingKind::Uplink, key)?;
        self.bindings
            .retain(|b| !(b.kind == BindingKind::Uplink && b.key == key));
        self.nat.remove(key);
        self.pending_clears.retain(|p| p.key != key);
        Some(number)
    }

    /// Releases an uplink's id after its label clear completed: only the
    /// clear recorded with `number` and `since` (design note 10 D6), so
    /// that a clear that ran before the uplink came back and was forgotten
    /// again never releases the later one.
    pub fn release_cleared(&mut self, key: &str, number: u8, since: &str) -> Result<(), String> {
        if !self
            .pending_clears
            .iter()
            .any(|p| p.key == key && p.number == number && p.since == since)
        {
            return Err(format!(
                "uplink {key:?} has no pending clear of number {number} recorded at {since}"
            ));
        }
        self.release_uplink(key);
        Ok(())
    }

    /// Records the baseline of a sysctl the first time PolyWAN changes it.
    pub fn record_sysctl(&mut self, key: &str, previous: &str, set: &str) {
        self.sysctl_baseline
            .entry(key.to_owned())
            .or_insert_with(|| previous.to_owned());
        self.sysctl_set.insert(key.to_owned(), set.to_owned());
    }
}

/// IMPL-5's additions rule on a decoded manifest of `format`: every field
/// added at or before that format is present (fields already present stay
/// required), and none added later is (a field cannot predate its
/// format).
fn additions_present(value: &serde_json::Value, format: u32, additions: &[Addition]) -> Result<(), String> {
    let Some(object) = value.as_object() else {
        return Err("not a JSON object".into());
    };
    for a in additions {
        match (a.format <= format, object.contains_key(a.field)) {
            (true, false) => return Err(format!("{} is missing (added in format {})", a.field, a.format)),
            (false, true) => {
                return Err(format!(
                    "{} is present in format {format}, before format {} added it",
                    a.field, a.format
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;
    use std::sync::Arc;

    const CONFIG: &str = r#"[[downlink]]
interface = "lan"
[[uplink]]
name = "a"
interface = "wana"
[uplink.ipv4]
[[uplink]]
name = "b"
interface = "wanb"
[uplink.ipv4]
"#;

    fn resolve_with(text: &str, m: &Manifest) -> Resolved {
        config::resolve(Arc::new(config::parse(text).unwrap()), &m.bindings).unwrap()
    }

    fn id_of(cfg: &Resolved, name: &str) -> u8 {
        cfg.uplinks.iter().find(|u| u.name == name).unwrap().id.get()
    }

    #[test]
    fn as19_bindings_follow_fr_mark_4() {
        let cfg = config::resolved(CONFIG);
        let mut m = Manifest::new(&cfg);
        assert!(m.check(&cfg).is_none());
        // A renamed uplink is a new key: recorded names keep their ids, the
        // new name gets an id that is not recorded.
        let renamed_text = CONFIG.replace("name = \"b\"", "name = \"c\"");
        let renamed = resolve_with(&renamed_text, &m);
        assert_eq!((id_of(&renamed, "a"), id_of(&renamed, "c")), (1, 3));
        // Swapped blocks keep their recorded ids.
        let swapped = resolve_with(
            &format!(
                "[[downlink]]\ninterface = \"lan\"\n{}{}",
                "[[uplink]]\nname = \"b\"\ninterface = \"wanb\"\n[uplink.ipv4]\n",
                "[[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n"
            ),
            &m,
        );
        assert_eq!((id_of(&swapped, "a"), id_of(&swapped, "b")), (1, 2));
        // b removed: its id stays reserved; a's binding is in use.
        let only_a_text = &CONFIG[..CONFIG.find("[[uplink]]\nname = \"b\"").unwrap()];
        let only_a = resolve_with(only_a_text, &m);
        m.bind(&only_a).unwrap();
        assert_eq!(m.number(BindingKind::Uplink, "b"), Some(2));
        assert_eq!(id_of(&resolve_with(&renamed_text, &m), "c"), 3, "b's id is reserved");
        // forget: in use, unknown, then recorded and pending.
        let now = "2026-10-23T00:00:00Z";
        assert_eq!(
            m.forget(BindingKind::Uplink, "a", &only_a.config, now).unwrap_err().0,
            ErrorCode::InUse
        );
        assert_eq!(
            m.forget(BindingKind::Uplink, "zz", &only_a.config, now).unwrap_err().0,
            ErrorCode::NotFound
        );
        assert_eq!(
            m.forget(BindingKind::Uplink, "b", &only_a.config, now),
            Ok(Forgotten::Pending { number: 2 })
        );
        assert_eq!(
            m.forget(BindingKind::Uplink, "b", &only_a.config, "later"),
            Ok(Forgotten::Pending { number: 2 }),
            "repeated: still pending, first request kept"
        );
        assert_eq!(m.pending_clears.len(), 1);
        assert_eq!(m.pending_clears[0].since, now);
        assert_eq!(
            id_of(&resolve_with(&renamed_text, &m), "c"),
            3,
            "still reserved while pending"
        );
        m.validate().unwrap();
        // b configured again: its id comes back and the clear is dropped.
        let again = resolve_with(CONFIG, &m);
        assert_eq!(id_of(&again, "b"), 2);
        m.bind(&again).unwrap();
        assert!(m.pending_clears.is_empty());
        // Structural changes are refused.
        let moved = config::resolved(&format!("[routing]\ntable_base = 2000\n{CONFIG}"));
        assert!(m.check(&moved).is_some());
    }

    #[test]
    fn bind_refuses_a_resolution_against_other_bindings() {
        let cfg = config::resolved(CONFIG);
        let mut m = Manifest::new(&cfg);
        let mut other = cfg.clone();
        other.bindings[0].number = 9;
        assert!(m.bind(&other).unwrap_err().contains("bound to 1, not 9"));
        let mut stolen = cfg.clone();
        stolen.bindings.push(Binding {
            kind: BindingKind::Overlay,
            key: "wg0".into(),
            number: 2,
        });
        assert!(
            m.bind(&stolen)
                .unwrap_err()
                .contains("number 2 is bound to uplink \"b\"")
        );
        assert_eq!(m, Manifest::new(&cfg), "nothing is recorded by a refused bind");
    }

    #[test]
    fn selections_are_released_when_no_policy_names_them() {
        let with_policy = format!("{CONFIG}[[policy]]\nname = \"p\"\nsource = \"10.0.0.0/8\"\nuplink = \"a\"\n");
        let cfg = config::resolved(&with_policy);
        let mut m = Manifest::new(&cfg);
        assert_eq!(m.number(BindingKind::Selection, "uplink:a"), Some(1));
        let now = "t";
        assert_eq!(
            m.forget(BindingKind::Selection, "uplink:a", &cfg.config, now)
                .unwrap_err()
                .0,
            ErrorCode::InUse
        );
        let without = config::resolved(CONFIG);
        assert_eq!(
            m.forget(BindingKind::Selection, "uplink:a", &without.config, now),
            Ok(Forgotten::Released { number: 1 })
        );
        assert_eq!(m.number(BindingKind::Selection, "uplink:a"), None);
    }

    /// Fable PK3-F3: the release package 10 makes after the label clear
    /// leaves a manifest that validates and decodes.
    #[test]
    fn a_released_uplink_leaves_a_valid_manifest() {
        let mut m = Manifest::new(&config::resolved(CONFIG));
        let only_b = CONFIG.replacen("[[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n", "", 1);
        let only_b = resolve_with(&only_b, &m);
        m.bind(&only_b).unwrap();
        assert_eq!(
            m.forget(BindingKind::Uplink, "a", &only_b.config, "t"),
            Ok(Forgotten::Pending { number: 1 })
        );
        // Only the clear recorded with that number and time releases it.
        assert!(m.release_cleared("a", 1, "earlier").is_err());
        assert!(m.release_cleared("a", 2, "t").is_err());
        assert_eq!(m.number(BindingKind::Uplink, "a"), Some(1));
        m.release_cleared("a", 1, "t").unwrap();
        m.validate().unwrap();
        let framed = Framed {
            format: Kind::Manifest.format(),
            body: serde_json::to_vec(&m).unwrap(),
        };
        assert_eq!(Manifest::decode(Path::new("/x/manifest.json"), &framed).unwrap(), m);
        assert_eq!(m.release_uplink("a"), None);
    }

    #[test]
    fn nat_history_keeps_a_family_no_longer_enabled() {
        let dual = CONFIG.replacen(
            "[uplink.ipv4]\n",
            "[uplink.ipv4]\nnat = \"none\"\n[uplink.ipv6]\nnat = \"none\"\n",
            1,
        );
        let mut m = Manifest::new(&config::resolved(&dual));
        assert_eq!(
            m.nat["a"],
            NatHistory {
                ipv4: Some(Nat::None),
                ipv6: Some(Nat::None)
            }
        );
        // IPv4's default with downlinks is masquerade.
        m.bind(&resolve_with(CONFIG, &m)).unwrap();
        assert_eq!(
            m.nat["a"],
            NatHistory {
                ipv4: Some(Nat::Masquerade),
                ipv6: Some(Nat::None)
            },
            "ipv6 kept, ipv4 updated"
        );
    }

    #[test]
    fn validation_refuses_what_the_daemon_never_writes() {
        let good = Manifest::new(&config::resolved(CONFIG));
        good.validate().unwrap();
        type Break = Box<dyn Fn(&mut Manifest)>;
        let broken: Vec<(&str, Break)> = vec![
            (
                "network setting",
                Box::new(|m| m.record_sysctl("/etc/passwd", "x", "y")),
            ),
            ("8 contiguous", Box::new(|m| m.structure.fwmark_mask = 0x0f0f)),
            ("tables", Box::new(|m| m.tables.1 += 1)),
            ("priorities", Box::new(|m| m.priorities = (0, 699))),
            ("bound twice", Box::new(|m| m.bindings[1].key = "a".into())),
            ("bound twice", Box::new(|m| m.bindings[1].number = 1)),
            ("out of range", Box::new(|m| m.bindings[1].number = 64)),
            (
                "no uplink binding",
                Box::new(|m| {
                    m.nat.insert("zz".into(), NatHistory::default());
                }),
            ),
            (
                "does not match",
                Box::new(|m| {
                    m.pending_clears.push(PendingClear {
                        key: "a".into(),
                        number: 5,
                        since: String::new(),
                    })
                }),
            ),
        ];
        for (why, f) in broken {
            let mut m = good.clone();
            f(&mut m);
            let e = m.validate().unwrap_err();
            assert!(e.contains(why), "{why}: {e}");
        }
        // Another number kind may reuse a number.
        let mut m = good.clone();
        m.bindings.push(Binding {
            kind: BindingKind::Selection,
            key: "uplink:a".into(),
            number: 1,
        });
        m.validate().unwrap();
    }

    #[test]
    fn earlier_formats_lack_only_later_additions() {
        let additions = [Addition {
            format: 2,
            field: "added",
            absence: "unknown",
        }];
        let with = serde_json::json!({"x": 1, "added": 2});
        let without = serde_json::json!({"x": 1});
        assert!(additions_present(&without, 1, &additions).is_ok());
        assert!(additions_present(&with, 2, &additions).is_ok());
        assert!(
            additions_present(&without, 2, &additions)
                .unwrap_err()
                .contains("missing")
        );
        assert!(
            additions_present(&with, 1, &additions)
                .unwrap_err()
                .contains("before format 2")
        );
        assert!(additions_present(&serde_json::json!([]), 1, &additions).is_err());
    }

    #[test]
    fn later_formats_are_downgrades() {
        let p = Path::new("/x/manifest.json");
        let m = Manifest::new(&config::resolved(CONFIG));
        // A later format is a downgrade; formats start at 1 (Codex PK3-R4).
        for format in [Kind::Manifest.format() + 1, 0] {
            let framed = Framed {
                format,
                body: serde_json::to_vec(&m).unwrap(),
            };
            assert!(
                matches!(
                    Manifest::decode(p, &framed),
                    Err(StateError {
                        problem: Problem::Format(_),
                        ..
                    })
                ),
                "format {format}"
            );
        }
        let current = Framed {
            format: Kind::Manifest.format(),
            body: serde_json::to_vec(&m).unwrap(),
        };
        assert_eq!(Manifest::decode(p, &current).unwrap(), m);
        let mut unknown = serde_json::to_value(&m).unwrap();
        unknown["surprise"] = 1.into();
        let unknown = Framed {
            format: Kind::Manifest.format(),
            body: serde_json::to_vec(&unknown).unwrap(),
        };
        assert!(Manifest::decode(p, &unknown).is_err(), "unknown fields are corrupt");
    }
}
