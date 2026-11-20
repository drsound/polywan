//! System settings (SPEC.md §4.6). Keys are paths below `/proc/sys`
//! (`net/ipv4/conf/wan0.100/rp_filter`), never dotted names, because
//! interface names can contain dots.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;

use crate::config::{ArpInterfaces, MultipathHash, Resolved};
use crate::model::Family;
use crate::state::Manifest;

/// One setting PolyWAN wants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setting {
    pub key: String,
    pub value: &'static str,
    /// The interface the key belongs to, if any (absent interfaces are
    /// skipped and the setting applied when the interface appears).
    pub interface: Option<String>,
    pub family: Option<Family>,
}

impl Setting {
    pub fn path(&self) -> PathBuf {
        PathBuf::from("/proc/sys").join(&self.key)
    }

    /// The conventional dotted name, for messages.
    pub fn display(&self) -> String {
        dotted(&self.key)
    }
}

/// A `/proc/sys` key (`net/ipv4/ip_forward`) in the dotted form of
/// `sysctl(8)`.
pub fn dotted(key: impl AsRef<str>) -> String {
    key.as_ref().replace('/', ".")
}

fn global(key: &str, value: &'static str, family: Family) -> Setting {
    Setting {
        key: key.to_owned(),
        value,
        interface: None,
        family: Some(family),
    }
}

fn per_interface(family: Family, interface: &str, name: &str, value: &'static str) -> Setting {
    let dir = if family == Family::V4 { "ipv4" } else { "ipv6" };
    Setting {
        key: format!("net/{dir}/conf/{interface}/{name}"),
        value,
        interface: Some(interface.to_owned()),
        family: Some(family),
    }
}

/// FR-SYS-1, FR-SYS-2, FR-SYS-4 (FR-ROUTE-5), FR-SYS-5, for the managed
/// families. Values are written as the kernel reads them back. The
/// per-interface settings use the current names `identification` gives
/// (FR-CFG-12): an uplink without one has none.
pub fn desired(config: &Resolved, identification: &crate::identify::Identification) -> Vec<Setting> {
    desired_named(config, |id| identification.uplink(id).map(str::to_owned))
}

/// The settings of [`desired`] on `interface` alone, without building the
/// others' (a router with many lines asks for one interface at a time).
pub fn desired_on(
    config: &Resolved,
    identification: &crate::identify::Identification,
    interface: &str,
) -> Vec<Setting> {
    desired_named(config, |id| {
        identification.uplink(id).filter(|n| *n == interface).map(str::to_owned)
    })
    .into_iter()
    .filter(|s| s.interface.as_deref() == Some(interface))
    .collect()
}

/// [`desired`] with each uplink's interface named by `name_of`.
fn desired_named(config: &Resolved, name_of: impl Fn(crate::model::UplinkId) -> Option<String>) -> Vec<Setting> {
    let mut v = Vec::new();
    let v4 = config.manages(Family::V4);
    let v6 = config.manages(Family::V6);
    // Forwarding only with downlinks, never in host mode (FR-SYS-1).
    let router = !config.downlinks.is_empty();
    // Address pairs only (policy 3, fields 0x0003), or addresses, protocol
    // and ports (policy 1, which ignores the fields).
    let hash: &[(&str, &'static str)] = match config.routing.multipath_hash {
        MultipathHash::Addresses => &[("fib_multipath_hash_policy", "3"), ("fib_multipath_hash_fields", "3")],
        MultipathHash::Layer4 => &[("fib_multipath_hash_policy", "1")],
    };
    for (family, managed, forwarding) in [
        (Family::V4, v4, "net/ipv4/ip_forward"),
        (Family::V6, v6, "net/ipv6/conf/all/forwarding"),
    ] {
        if !managed {
            continue;
        }
        if router {
            v.push(global(forwarding, "1", family));
        }
        for (name, value) in hash {
            v.push(global(&format!("net/{}/{name}", family.key()), value, family));
        }
    }
    let arp = [("arp_ignore", "1"), ("arp_announce", "2")];
    if v4 && config.routing.arp_interfaces == ArpInterfaces::All {
        for (name, value) in arp {
            v.push(global(&format!("net/ipv4/conf/all/{name}"), value, Family::V4));
        }
    }
    for u in &config.uplinks {
        let Some(interface) = name_of(u.id) else {
            continue;
        };
        let interface = interface.as_str();
        if v4 {
            // rp_filter and src_valid_mark exist only for IPv4.
            v.push(per_interface(Family::V4, interface, "rp_filter", "2"));
            v.push(per_interface(Family::V4, interface, "src_valid_mark", "1"));
            v.push(per_interface(Family::V4, interface, "ignore_routes_with_linkdown", "1"));
            if config.routing.arp_interfaces == ArpInterfaces::Uplinks {
                for (name, value) in arp {
                    v.push(per_interface(Family::V4, interface, name, value));
                }
            }
        }
        if v6 {
            v.push(per_interface(Family::V6, interface, "ignore_routes_with_linkdown", "1"));
        }
    }
    v
}

/// Whether `key` can name a setting PolyWAN manages: a path below
/// `/proc/sys/net` of plain components. Keys also come from the manifest,
/// and a key must never name a file elsewhere.
pub fn valid_key(key: &str) -> bool {
    key.strip_prefix("net/")
        .is_some_and(|rest| rest.split('/').all(|c| !c.is_empty() && c != "." && c != ".."))
}

fn path(key: &str) -> io::Result<PathBuf> {
    if valid_key(key) {
        Ok(PathBuf::from("/proc/sys").join(key))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{key:?} is not a network setting"),
        ))
    }
}

pub fn read(key: &str) -> io::Result<String> {
    Ok(fs::read_to_string(path(key)?)?.trim().to_owned())
}

pub fn write(key: &str, value: &str) -> io::Result<()> {
    fs::write(path(key)?, value)
}

/// [`read`] for the device `ifindex` that has interface name `name` now,
/// as [`write_device`] writes: opened, the device checked, then read
/// through the open file, so that a value read for a baseline is never
/// another device's (Codex PK12A-C12).
pub fn read_device(key: &str, name: &str, ifindex: u32) -> io::Result<String> {
    use std::io::Read;
    let mut f = fs::File::open(path(key)?)?;
    if !is_device(name, ifindex) {
        return Err(io::Error::other(format!(
            "{name} is no longer the device the settings are for"
        )));
    }
    let mut text = String::new();
    f.read_to_string(&mut text)?;
    Ok(text.trim().to_owned())
}

/// [`write`] for the device `ifindex` that has interface name `name` now:
/// the file is opened first and the device checked after, so that the
/// write goes to the device checked: a rename re-registers the
/// interface's settings (`NETDEV_CHANGENAME` in devinet and addrconf), so
/// the open file no longer reaches another device that took the name
/// (Codex PK12A-C9). Measured on Linux 7.1 and 6.1 for every per-device
/// key PolyWAN sets: after a rename, a file opened before it fails reads
/// and writes with `ENOENT` and changes neither the renamed device nor a
/// new device with the old name.
pub fn write_device(key: &str, value: &str, name: &str, ifindex: u32) -> io::Result<()> {
    use std::io::Write;
    let mut f = fs::OpenOptions::new().write(true).open(path(key)?)?;
    if !is_device(name, ifindex) {
        return Err(io::Error::other(format!(
            "{name} is no longer the device the settings are for"
        )));
    }
    f.write_all(value.as_bytes())
}

/// A setting that differs from what PolyWAN wants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Difference {
    pub setting: Setting,
    pub current: String,
}

/// Settings whose current value differs; settings of absent interfaces are
/// skipped.
pub fn differences(settings: &[Setting], read: impl Fn(&str) -> io::Result<String>) -> io::Result<Vec<Difference>> {
    let mut v = Vec::new();
    for s in settings {
        match read(&s.key) {
            Ok(current) if current == s.value => {}
            Ok(current) => v.push(Difference {
                setting: s.clone(),
                current,
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound && s.interface.is_some() => {}
            Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", s.display()))),
        }
    }
    Ok(v)
}

/// `sysctl_changes_planned`'s summary and detail (§4.6): the settings
/// PolyWAN will change, none without a difference. A per-interface setting
/// is grouped across the interfaces whose current value is the same, and
/// the settings of one set of interfaces follow that set, named once (a
/// router with many lines changes the same few settings on each). The
/// detail stays within a finding's bound (4096 bytes, FR-API-7): a host
/// whose lines' settings differ in many unrelated ways can exceed it, and
/// the settings left out are then counted ("and N more settings").
pub fn planned_texts(differences: &[Difference]) -> Option<(String, String)> {
    if differences.is_empty() {
        return None;
    }
    // (the setting with INTERFACE, current, new) → (interface, own name).
    type Members<'a> = Vec<(&'a str, String)>;
    let mut by_setting: BTreeMap<(String, &str, &str), Members<'_>> = BTreeMap::new();
    // Each entry of the detail with the number of settings it covers.
    let mut entries: Vec<(String, usize)> = Vec::new();
    for d in differences {
        let s = &d.setting;
        match (&s.interface, s.family, s.key.rsplit('/').next()) {
            (Some(i), Some(family), Some(leaf)) => by_setting
                .entry((
                    dotted(per_interface(family, "INTERFACE", leaf, s.value).key),
                    d.current.as_str(),
                    s.value,
                ))
                .or_default()
                .push((i.as_str(), s.display())),
            _ => entries.push((format!("{} from {} to {}", s.display(), d.current, s.value), 1)),
        }
    }
    // The interface sets → their settings; should the sets not fit (each
    // line missing a different setting), the interfaces named once and
    // each setting on all of them, or all but the few it leaves out.
    let mut by_set: BTreeMap<Vec<&str>, Vec<String>> = BTreeMap::new();
    for ((key, current, value), mut members) in by_setting {
        members.sort_unstable();
        if let [(_, own)] = members.as_slice() {
            entries.push((format!("{own} from {current} to {value}"), 1));
        } else {
            by_set
                .entry(members.iter().map(|(i, _)| *i).collect())
                .or_default()
                .push(format!("{key} from {current} to {value}"));
        }
    }
    let named: Vec<(String, usize)> = by_set
        .iter()
        .map(|(set, settings)| {
            let n = set.len() * settings.len();
            (format!("for {}: {}", set.join(", "), settings.join(", ")), n)
        })
        .collect();
    let length = |v: &[(String, usize)]| v.iter().map(|(e, _)| e.len() + 2).sum::<usize>();
    if 256 + length(&entries) + length(&named) <= crate::doc::finding::DETAIL_BYTES - 64 {
        entries.extend(named);
    } else {
        let all: std::collections::BTreeSet<&str> = by_set.keys().flatten().copied().collect();
        entries.push((
            format!("interfaces {}", all.iter().copied().collect::<Vec<_>>().join(", ")),
            0,
        ));
        for (set, settings) in &by_set {
            let left: Vec<&str> = all.iter().copied().filter(|i| !set.contains(i)).collect();
            let place = match left.len() {
                0 => "on all of them".to_owned(),
                l if l < set.len() => format!("on all of them but {}", left.join(", ")),
                _ => format!("on {}", set.join(", ")),
            };
            for s in settings {
                entries.push((format!("{s} {place}"), set.len()));
            }
        }
    }
    let n = differences.len();
    let summary = format!(
        "PolyWAN will change {} to the values its routing needs as it starts",
        crate::mail::body::plural(n as u64, "sysctl", "sysctls")
    );
    let mut detail = "Nothing to do: PolyWAN sets them as it starts, and cleanup restores the earlier values it recorded (forwarding stays on). The settings:".to_owned();
    let bound = crate::doc::finding::DETAIL_BYTES - 64;
    let mut shown = 0;
    for (k, (entry, covers)) in entries.iter().enumerate() {
        if detail.len() + entry.len() + 2 > bound {
            let left = n - shown;
            detail += &format!(" and {left} more setting{}", if left == 1 { "" } else { "s" });
            break;
        }
        detail += if k == 0 { " " } else { "; " };
        detail += entry;
        shown += covers;
    }
    detail.push('.');
    Some((summary, detail))
}

/// The forwarding switches, which PolyWAN turns on but never records nor
/// restores (FR-SYS-1).
pub const FORWARDING: [&str; 2] = ["net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"];

/// Records the baselines in the manifest (to be written before applying,
/// write-ahead), forwarding excepted (FR-SYS-1).
pub fn record(manifest: &mut Manifest, diffs: &[Difference]) {
    for d in diffs.iter().filter(|d| !FORWARDING.contains(&d.setting.key.as_str())) {
        manifest.record_sysctl(&d.setting.key, &d.current, d.setting.value);
    }
}

/// Restores the baselines of the given keys whose current value is still
/// the one PolyWAN set (§4.6, FR-REC-4). Returns the keys restored or that
/// could not be read or written; a key of an interface that is gone has
/// nothing left to restore.
pub fn restore(
    manifest: &Manifest,
    keys: impl Fn(&str) -> bool,
    read: impl Fn(&str) -> io::Result<String>,
    write: impl Fn(&str, &str) -> io::Result<()>,
) -> Vec<(String, io::Result<()>)> {
    let mut v = Vec::new();
    for (key, set) in &manifest.sysctl_set {
        if !keys(key) {
            continue;
        }
        let Some(baseline) = manifest.sysctl_baseline.get(key) else {
            continue;
        };
        match read(key) {
            Ok(current) if current == *set && baseline != set => v.push((key.clone(), write(key, baseline))),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => v.push((key.clone(), Err(e))),
        }
    }
    v
}

/// Outcome of relinquishing settings (§4.6, FR-REC-3, FR-REC-9 step 5).
#[derive(Debug, Default)]
pub struct Handoff {
    /// Restored to the baseline.
    pub restored: Vec<String>,
    /// Changed by someone else since PolyWAN set them: left as they are.
    pub released: Vec<String>,
    /// Not restored; kept in the manifest and retried (FR-REC-5).
    pub failed: Vec<(String, io::Error)>,
}

/// Restores the recorded settings `keys` that PolyWAN no longer manages,
/// only where the current value is still the one PolyWAN set, and forgets
/// their baselines in the manifest; failures stay recorded for a retry
/// (§4.6).
pub fn relinquish(
    manifest: &mut Manifest,
    keys: &[String],
    read: impl Fn(&str) -> io::Result<String>,
    write: impl Fn(&str, &str) -> io::Result<()>,
) -> Handoff {
    let mut h = Handoff::default();
    for key in keys {
        let Some(set) = manifest.sysctl_set.get(key).cloned() else {
            continue;
        };
        let baseline = manifest.sysctl_baseline.get(key).cloned();
        let outcome = match read(key) {
            // The interface is gone: nothing left to restore.
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
            Ok(current) if current != set => Ok(false),
            Ok(_) => match baseline {
                Some(b) if b != set => write(key, &b).map(|()| true),
                _ => Ok(true),
            },
        };
        match outcome {
            Ok(restored) => {
                manifest.sysctl_set.remove(key);
                manifest.sysctl_baseline.remove(key);
                if restored {
                    h.restored.push(key.clone())
                } else {
                    h.released.push(key.clone())
                }
            }
            Err(e) => h.failed.push((key.clone(), e)),
        }
    }
    h
}

/// The recorded settings that the configuration no longer manages (§4.6):
/// all of them with `manage_sysctls = false`; otherwise those it no longer
/// wants: an uplink's interface removed, the scope `arp_interfaces` left,
/// a family no longer managed (FR-REC-9). An uplink without a current name
/// (its device absent, or in an identity conflict) keeps the settings
/// recorded under the name it last had: its configured interface name, or
/// for a device identified by `permanent_mac` the last matched name that
/// `last_name` gives by permanent address, also one not yet in the
/// manifest (FR-DISC-1, Codex PK12A-C23); they go back only when the
/// uplink leaves the configuration.
pub fn relinquished(
    manifest: &Manifest,
    config: &Resolved,
    identification: &crate::identify::Identification,
    last_name: impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    // Only what the configuration still wants of such an uplink stays
    // (Codex PK12A-C7): its family and ARP settings follow a reload.
    let wanted: Vec<String> = if config.routing.manage_sysctls {
        desired_named(config, |id| {
            let u = config.uplink(id)?;
            identification
                .uplink(id)
                .map(str::to_owned)
                .or_else(|| match &u.identity {
                    crate::config::Identity::Interface(n) => Some(n.clone()),
                    crate::config::Identity::PermanentMac(m) => last_name(&m.to_string()),
                })
        })
        .into_iter()
        .map(|s| s.key)
        .collect()
    } else {
        Vec::new()
    };
    manifest
        .sysctl_set
        .keys()
        .filter(|k| !wanted.contains(k))
        .cloned()
        .collect()
}

/// A per-interface setting of interface `old` written for `new`.
pub fn renamed(s: &Setting, old: &str, new: &str) -> Setting {
    match (s.interface.as_deref(), renamed_key(&s.key, old, new)) {
        (Some(i), Some(key)) if i == old => Setting {
            key,
            interface: Some(new.to_owned()),
            ..s.clone()
        },
        _ => s.clone(),
    }
}

/// `key` of interface `old` (`net/ipv4/conf/OLD/…`), for interface `new`.
fn renamed_key(key: &str, old: &str, new: &str) -> Option<String> {
    let (prefix, rest) = ["net/ipv4/conf/", "net/ipv6/conf/"]
        .into_iter()
        .find_map(|p| Some((p, key.strip_prefix(p)?)))?;
    let (name, setting) = rest.rsplit_once('/')?;
    (name == old).then(|| format!("{prefix}{new}/{setting}"))
}

/// Moves the settings recorded under each renamed interface to its new
/// name, for devices renamed under the same incarnation (FR-DISC-1,
/// PK12-D20): their baselines are their own, so cleanup restores them
/// under the names the devices have. One identification change's renames
/// move together (a swap keeps both), and a moved record replaces one
/// already under the new name: that name's earlier owner no longer has it
/// (Codex PK12A-C4).
pub fn rename(manifest: &mut Manifest, renames: &[(String, String)]) {
    for map in [&mut manifest.sysctl_set, &mut manifest.sysctl_baseline] {
        let moved: Vec<(String, String, String)> = map
            .iter()
            .filter_map(|(k, v)| {
                let to = renames.iter().find_map(|(old, new)| renamed_key(k, old, new))?;
                Some((k.clone(), to, v.clone()))
            })
            .collect();
        // Every record of a source or destination name goes: the
        // destination's earlier owner no longer has the name, also for keys
        // the renamed device has none of (Codex PK12A-C11).
        let names: Vec<&str> = renames.iter().flat_map(|(o, n)| [o.as_str(), n.as_str()]).collect();
        map.retain(|k, _| !names.iter().any(|n| renamed_key(k, n, n).is_some()));
        for (_, to, v) in moved {
            map.insert(to, v);
        }
    }
}

/// Whether interface `name` is device `ifindex` now
/// (`/sys/class/net/NAME/ifindex`).
pub fn is_device(name: &str, ifindex: u32) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
        .is_ok_and(|t| t.trim().parse::<u32>() == Ok(ifindex))
}

/// The family a recorded key belongs to.
pub fn family_of(key: &str) -> Option<Family> {
    if key.starts_with("net/ipv4/") {
        Some(Family::V4)
    } else if key.starts_with("net/ipv6/") {
        Some(Family::V6)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::identify::Identification;

    /// §4.6, AS-92: the settings PolyWAN will change as one information,
    /// a per-interface setting grouped across interfaces with the same
    /// current value, its number in the summary; none without a
    /// difference; the detail within a finding's bound.
    #[test]
    fn planned_changes_are_one_summary_grouped_by_setting() {
        assert_eq!(planned_texts(&[]), None);
        let d = |s: Setting, current: &str| Difference {
            setting: s,
            current: current.to_owned(),
        };
        let diffs = [
            d(global("net/ipv4/ip_forward", "1", Family::V4), "0"),
            d(per_interface(Family::V4, "wana", "rp_filter", "2"), "1"),
            d(per_interface(Family::V4, "wan0.100", "rp_filter", "2"), "1"),
            d(per_interface(Family::V6, "wana", "accept_ra", "2"), "1"),
            d(per_interface(Family::V6, "wan0.100", "accept_ra", "2"), "1"),
            d(per_interface(Family::V4, "wanc", "rp_filter", "2"), "0"),
            // An interface named like a directory of the key.
            d(per_interface(Family::V4, "conf", "arp_ignore", "1"), "0"),
        ];
        let (summary, detail) = planned_texts(&diffs).unwrap();
        assert_eq!(
            summary,
            "PolyWAN will change 7 sysctls to the values its routing needs as it starts"
        );
        assert!(
            detail.starts_with("Nothing to do: PolyWAN sets them as it starts"),
            "{detail}"
        );
        assert!(detail.contains("net.ipv4.ip_forward from 0 to 1"), "{detail}");
        assert!(
            detail.contains("for wan0.100, wana: net.ipv4.conf.INTERFACE.rp_filter from 1 to 2, net.ipv6.conf.INTERFACE.accept_ra from 1 to 2"),
            "one set of interfaces named once: {detail}"
        );
        assert!(detail.contains("net.ipv4.conf.wanc.rp_filter from 0 to 2"), "{detail}");
        assert!(detail.contains("net.ipv4.conf.conf.arp_ignore from 0 to 1"), "{detail}");
        let (one, _) = planned_texts(&diffs[..1]).unwrap();
        assert!(one.contains("change 1 sysctl to"), "{one}");
        // The largest configuration: 63 lines with 15-character names and
        // the per-interface settings of both families, every name and
        // setting within the bound.
        let names: Vec<String> = (0..63).map(|k| format!("wan-provider{k:03}")).collect();
        let largest: Vec<Difference> = names
            .iter()
            .flat_map(|n| {
                [
                    d(per_interface(Family::V4, n, "rp_filter", "2"), "1"),
                    d(per_interface(Family::V4, n, "arp_ignore", "1"), "0"),
                    d(per_interface(Family::V4, n, "arp_announce", "2"), "0"),
                    d(per_interface(Family::V6, n, "accept_ra", "2"), "1"),
                ]
            })
            .collect();
        let (_, detail) = planned_texts(&largest).unwrap();
        assert!(detail.len() <= crate::doc::finding::DETAIL_BYTES, "{}", detail.len());
        assert!(
            names.iter().all(|n| detail.contains(n.as_str())) && !detail.contains(" more"),
            "{detail}"
        );
        // Each of five settings already right on a different line: five
        // sets of 62 names do not fit; the names once, each setting on all
        // of them but the one it leaves out.
        let leaves: [(Family, &str, &'static str); 5] = [
            (Family::V4, "rp_filter", "2"),
            (Family::V4, "arp_ignore", "1"),
            (Family::V4, "arp_announce", "2"),
            (Family::V6, "accept_ra", "2"),
            (Family::V6, "forwarding", "1"),
        ];
        let skewed: Vec<Difference> = leaves
            .iter()
            .enumerate()
            .flat_map(|(j, (family, leaf, value))| {
                names
                    .iter()
                    .enumerate()
                    .filter(move |(k, _)| *k != j)
                    .map(move |(_, n)| d(per_interface(*family, n, leaf, value), "0"))
            })
            .collect();
        let (summary, detail) = planned_texts(&skewed).unwrap();
        assert!(summary.contains("310 sysctls"), "{summary}");
        assert!(detail.len() <= crate::doc::finding::DETAIL_BYTES, "{}", detail.len());
        assert!(!detail.contains(" more"), "{detail}");
        assert!(
            detail.contains("; net.ipv4.conf.INTERFACE.rp_filter from 0 to 2 on all of them but wan-provider000"),
            "which interfaces, still: {detail}"
        );
        assert!(names.iter().all(|n| detail.contains(n.as_str())), "{detail}");
        // Hundreds of distinct values: the rest counted in settings.
        let many: Vec<Difference> = (0..400)
            .map(|k| {
                d(
                    per_interface(Family::V6, &format!("wan{k}"), "accept_ra", "2"),
                    &k.to_string(),
                )
            })
            .collect();
        let (summary, detail) = planned_texts(&many).unwrap();
        assert!(summary.contains("400 sysctls"), "{summary}");
        assert!(detail.len() <= crate::doc::finding::DETAIL_BYTES, "{}", detail.len());
        let left: usize = detail
            .rsplit(" and ")
            .next()
            .and_then(|t| t.split(' ').next())
            .and_then(|t| t.parse().ok())
            .unwrap_or(0);
        let listed = detail.matches(".accept_ra from ").count();
        assert_eq!(listed + left, 400, "{detail}");
        assert!(detail.ends_with(" more settings."), "{detail}");
    }

    #[test]
    fn keys_stay_below_proc_sys_net() {
        for key in [
            "net/ipv4/ip_forward",
            "net/ipv4/conf/wan0.100/rp_filter",
            "net/ipv6/conf/all/forwarding",
        ] {
            assert!(valid_key(key), "{key}");
        }
        for key in [
            "/etc/passwd",
            "kernel/core_pattern",
            "net/../kernel/core_pattern",
            "net/ipv4/conf/./rp_filter",
            "net//ipv4",
            "net/",
            "net",
        ] {
            assert!(!valid_key(key), "{key}");
            assert_eq!(read(key).unwrap_err().kind(), io::ErrorKind::InvalidInput, "{key}");
            assert_eq!(
                write(key, "1").unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{key}"
            );
        }
    }
    use crate::config;

    const CONFIG: &str = r#"[[downlink]]
interface = "lan"
[[uplink]]
name = "a"
interface = "wan0.100"
[uplink.ipv4]
"#;

    /// `desired_on` gives exactly `desired`'s settings of one interface.
    #[test]
    fn the_settings_of_one_interface_are_desired_s_own() {
        let two = CONFIG.replace(
            "[uplink.ipv4]\n",
            "[uplink.ipv4]\n[uplink.ipv6]\nnat = \"masquerade\"\n",
        ) + "[[uplink]]\nname = \"b\"\ninterface = \"wan1\"\n[uplink.ipv4]\n";
        let cfg = config::resolved(&two);
        let id = Identification::configured(&cfg);
        for interface in ["wan0.100", "wan1", "lan", "absent"] {
            let all: Vec<Setting> = desired(&cfg, &id)
                .into_iter()
                .filter(|s| s.interface.as_deref() == Some(interface))
                .collect();
            assert_eq!(desired_on(&cfg, &id, interface), all, "{interface}");
        }
        assert!(!desired_on(&cfg, &id, "wan1").is_empty());
    }

    #[test]
    fn ipv4_only_configurations_change_no_ipv6_setting() {
        let cfg = config::resolved(CONFIG);
        let d = desired(&cfg, &Identification::configured(&cfg));
        assert!(d.iter().all(|s| s.family == Some(Family::V4)));
        let keys: Vec<&str> = d.iter().map(|s| s.key.as_str()).collect();
        assert!(keys.contains(&"net/ipv4/conf/wan0.100/rp_filter"));
        assert!(keys.contains(&"net/ipv4/conf/wan0.100/src_valid_mark"));
        assert!(keys.contains(&"net/ipv4/fib_multipath_hash_policy"));
        assert!(!keys.iter().any(|k| k.contains("conf/all/rp_filter")), "FR-SYS-2");
    }

    /// FR-SYS-1, FR-SYS-4, FR-SYS-5: the address hash by default, the
    /// layer-4 hash on request; the ARP pair on the uplinks or on `all`
    /// (never `default`), IPv4 only; forwarding only with downlinks.
    #[test]
    fn hash_arp_and_forwarding_follow_the_configuration() {
        let dual = CONFIG.replace(
            "[uplink.ipv4]\n",
            "[uplink.ipv4]\n[uplink.ipv6]\nnat = \"masquerade\"\n",
        );
        let pairs = |text: &str| -> Vec<(String, &'static str)> {
            {
                let c = config::resolved(text);
                desired(&c, &Identification::configured(&c))
            }
            .into_iter()
            .map(|s| (s.key, s.value))
            .collect()
        };
        let d = pairs(&dual);
        for (k, v) in [
            ("net/ipv4/ip_forward", "1"),
            ("net/ipv6/conf/all/forwarding", "1"),
            ("net/ipv4/fib_multipath_hash_policy", "3"),
            ("net/ipv4/fib_multipath_hash_fields", "3"),
            ("net/ipv6/fib_multipath_hash_policy", "3"),
            ("net/ipv6/fib_multipath_hash_fields", "3"),
            ("net/ipv4/conf/wan0.100/arp_ignore", "1"),
            ("net/ipv4/conf/wan0.100/arp_announce", "2"),
        ] {
            assert!(d.contains(&(k.to_owned(), v)), "{k} = {v} in {d:?}");
        }
        assert!(!d.iter().any(|(k, _)| k.contains("ipv6") && k.contains("arp_")));
        assert!(!d.iter().any(|(k, _)| k.contains("conf/default/")));
        let layer4 = pairs(&format!(
            "[routing]\nmultipath_hash = \"layer4\"\narp_interfaces = \"all\"\n{CONFIG}"
        ));
        assert!(layer4.contains(&("net/ipv4/fib_multipath_hash_policy".into(), "1")));
        assert!(!layer4.iter().any(|(k, _)| k.ends_with("hash_fields")));
        assert!(layer4.contains(&("net/ipv4/conf/all/arp_ignore".into(), "1")));
        assert!(layer4.contains(&("net/ipv4/conf/all/arp_announce".into(), "2")));
        assert!(!layer4.iter().any(|(k, _)| k.contains("wan0.100/arp_")));
        let host = pairs(&CONFIG.replace("[[downlink]]\ninterface = \"lan\"\n", ""));
        assert!(!host.iter().any(|(k, _)| k.contains("forward")), "{host:?}");
    }

    #[test]
    fn differences_skip_absent_interfaces_and_baselines_are_kept() {
        let cfg = config::resolved(CONFIG);
        let values: HashMap<&str, &str> = [
            ("net/ipv4/ip_forward", "0"),
            ("net/ipv4/fib_multipath_hash_policy", "3"),
            ("net/ipv4/fib_multipath_hash_fields", "3"),
        ]
        .into();
        let read = |k: &str| {
            values
                .get(k)
                .map(|v| (*v).to_owned())
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        };
        let d = differences(&desired(&cfg, &Identification::configured(&cfg)), read).unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(
            (d[0].setting.key.as_str(), d[0].current.as_str()),
            ("net/ipv4/ip_forward", "0")
        );
        let mut m = Manifest::new(&cfg);
        record(&mut m, &d);
        // FR-SYS-1: forwarding is set but never recorded, so never restored.
        assert!(m.sysctl_baseline.is_empty() && m.sysctl_set.is_empty());
        let rp = Difference {
            setting: desired(&cfg, &Identification::configured(&cfg))
                .into_iter()
                .find(|s| s.key.ends_with("rp_filter"))
                .unwrap(),
            current: "1".into(),
        };
        record(&mut m, &[rp]);
        assert_eq!(m.sysctl_baseline.values().collect::<Vec<_>>(), ["1"]);
        assert_eq!(family_of("net/ipv6/conf/all/forwarding"), Some(Family::V6));
    }

    #[test]
    fn restore_reports_read_and_write_failures_but_not_vanished_interfaces() {
        let cfg = config::resolved(CONFIG);
        let mut m = Manifest::new(&cfg);
        m.record_sysctl("net/ipv4/ip_forward", "0", "1");
        m.record_sysctl("net/ipv4/conf/gone/rp_filter", "2", "0");
        m.record_sysctl("net/ipv4/conf/wana/src_valid_mark", "0", "1");
        m.record_sysctl("net/ipv4/fib_multipath_hash_policy", "0", "1");
        m.record_sysctl("net/ipv4/conf/wanb/rp_filter", "2", "0");
        let read = |k: &str| match k {
            "net/ipv4/conf/gone/rp_filter" => Err(io::Error::from(io::ErrorKind::NotFound)),
            "net/ipv4/fib_multipath_hash_policy" => Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            // Changed by the administrator since PolyWAN set it.
            "net/ipv4/conf/wanb/rp_filter" => Ok("1".to_owned()),
            _ => Ok("1".to_owned()),
        };
        let write = |k: &str, _: &str| {
            if k.contains("src_valid_mark") {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            Ok(())
        };
        let r = restore(&m, |_| true, read, write);
        let ok: Vec<&str> = r.iter().filter(|(_, e)| e.is_ok()).map(|(k, _)| k.as_str()).collect();
        let mut failed: Vec<&str> = r.iter().filter(|(_, e)| e.is_err()).map(|(k, _)| k.as_str()).collect();
        failed.sort_unstable();
        assert_eq!(ok, ["net/ipv4/ip_forward"]);
        assert_eq!(
            failed,
            [
                "net/ipv4/conf/wana/src_valid_mark",
                "net/ipv4/fib_multipath_hash_policy"
            ]
        );
    }

    /// [`super::relinquished`] with the manifest's last names only.
    fn relinquished(m: &Manifest, cfg: &Resolved, identification: &Identification) -> Vec<String> {
        super::relinquished(m, cfg, identification, |k| m.last_names.get(k).cloned())
    }

    #[test]
    fn relinquished_settings_are_restored_only_where_still_polywans() {
        use std::cell::RefCell;
        let cfg = config::resolved(CONFIG);
        let mut m = Manifest::new(&cfg);
        // Wanted: kept. Not wanted (another family, a removed interface,
        // the other ARP scope): relinquished.
        m.record_sysctl("net/ipv4/conf/wan0.100/rp_filter", "1", "2");
        m.record_sysctl("net/ipv6/conf/wan0.100/ignore_routes_with_linkdown", "0", "1");
        m.record_sysctl("net/ipv6/fib_multipath_hash_policy", "0", "1");
        m.record_sysctl("net/ipv6/conf/gone/ignore_routes_with_linkdown", "0", "1");
        m.record_sysctl("net/ipv4/conf/all/arp_ignore", "2", "1");
        let mut gone = relinquished(&m, &cfg, &Identification::configured(&cfg));
        gone.sort();
        assert_eq!(
            gone,
            [
                "net/ipv4/conf/all/arp_ignore",
                "net/ipv6/conf/gone/ignore_routes_with_linkdown",
                "net/ipv6/conf/wan0.100/ignore_routes_with_linkdown",
                "net/ipv6/fib_multipath_hash_policy"
            ]
        );
        let current: RefCell<HashMap<String, String>> = RefCell::new(
            [
                ("net/ipv4/conf/all/arp_ignore", "1"),
                // Changed by the administrator since PolyWAN set it.
                ("net/ipv6/conf/wan0.100/ignore_routes_with_linkdown", "2"),
                ("net/ipv6/fib_multipath_hash_policy", "1"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        );
        let read = |k: &str| {
            current
                .borrow()
                .get(k)
                .cloned()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        };
        let fail_hash = |k: &str, v: &str| {
            if k.contains("hash") {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            current.borrow_mut().insert(k.to_owned(), v.to_owned());
            Ok(())
        };
        let h = relinquish(&mut m, &gone, read, fail_hash);
        assert_eq!(
            h.restored,
            ["net/ipv4/conf/all/arp_ignore"],
            "the stricter value comes back"
        );
        assert_eq!(h.released.len(), 2, "administrator change and vanished interface");
        assert_eq!(h.failed.len(), 1);
        assert_eq!(current.borrow()["net/ipv4/conf/all/arp_ignore"], "2");
        assert_eq!(
            current.borrow()["net/ipv6/conf/wan0.100/ignore_routes_with_linkdown"],
            "2"
        );
        // The failure stays recorded for a retry; the wanted key stays.
        assert_eq!(
            relinquished(&m, &cfg, &Identification::configured(&cfg)),
            ["net/ipv6/fib_multipath_hash_policy"]
        );
        assert!(m.sysctl_set.contains_key("net/ipv4/conf/wan0.100/rp_filter"));
        let again = relinquished(&m, &cfg, &Identification::configured(&cfg));
        let h = relinquish(&mut m, &again, read, |k: &str, v: &str| {
            current.borrow_mut().insert(k.to_owned(), v.to_owned());
            Ok(())
        });
        assert_eq!(h.restored, ["net/ipv6/fib_multipath_hash_policy"]);
        assert!(relinquished(&m, &cfg, &Identification::configured(&cfg)).is_empty());
        // Management turned off: every recorded setting is relinquished.
        let off = config::resolved(&format!("[routing]\nmanage_sysctls = false\n{CONFIG}"));
        assert_eq!(
            relinquished(&m, &off, &Identification::configured(&off)),
            ["net/ipv4/conf/wan0.100/rp_filter"]
        );
    }

    /// FR-DISC-1: a device identified by permanent address keeps its
    /// recorded settings while absent, under the name it last had, and a
    /// rename under the same incarnation moves them (PK12-D20).
    #[test]
    fn identified_devices_keep_and_move_their_settings() {
        let text = CONFIG.replace("interface = \"wan0.100\"", "permanent_mac = \"02:00:00:00:00:0a\"");
        let cfg = config::resolved(&text);
        let mut m = Manifest::new(&cfg);
        m.record_sysctl("net/ipv4/conf/enp1s0/rp_filter", "1", "2");
        m.record_sysctl("net/ipv4/conf/other/rp_filter", "1", "2");
        // IPv6 is not enabled for it: that key goes back, absent or not.
        m.record_sysctl("net/ipv6/conf/enp1s0/ignore_routes_with_linkdown", "0", "1");
        m.last_names.insert("02:00:00:00:00:0a".into(), "enp1s0".into());
        let absent = Identification::configured(&cfg);
        assert!(
            desired(&cfg, &absent).iter().all(|s| s.interface.is_none()),
            "no device, no per-interface setting"
        );
        assert_eq!(
            relinquished(&m, &cfg, &absent),
            [
                "net/ipv4/conf/other/rp_filter",
                "net/ipv6/conf/enp1s0/ignore_routes_with_linkdown"
            ],
            "the absent device's wanted settings stay recorded under its last name"
        );
        // A last name owed to the manifest, not written yet, keeps them as
        // well (Codex PK12A-C23).
        let mut pending = m.clone();
        pending.last_names.clear();
        assert_eq!(
            super::relinquished(&pending, &cfg, &absent, |k| (k == "02:00:00:00:00:0a")
                .then(|| "enp1s0".to_owned())),
            [
                "net/ipv4/conf/other/rp_filter",
                "net/ipv6/conf/enp1s0/ignore_routes_with_linkdown"
            ],
        );
        assert_eq!(
            super::relinquished(&pending, &cfg, &absent, |_| None).len(),
            3,
            "without its last name, its settings would go back"
        );
        rename(&mut m, &[("enp1s0".into(), "wan0".into())]);
        assert_eq!(
            m.sysctl_set.get("net/ipv4/conf/wan0/rp_filter").map(String::as_str),
            Some("2")
        );
        assert_eq!(
            m.sysctl_baseline
                .get("net/ipv4/conf/wan0/rp_filter")
                .map(String::as_str),
            Some("1")
        );
        assert!(!m.sysctl_set.contains_key("net/ipv4/conf/enp1s0/rp_filter"));
        // The moved record replaces one under the new name, whose earlier
        // owner no longer has it; a swap keeps both.
        m.record_sysctl("net/ipv4/conf/wan1/rp_filter", "0", "2");
        rename(&mut m, &[("wan0".into(), "wan1".into())]);
        assert_eq!(
            m.sysctl_baseline
                .get("net/ipv4/conf/wan1/rp_filter")
                .map(String::as_str),
            Some("1")
        );
        assert!(!m.sysctl_baseline.contains_key("net/ipv4/conf/wan0/rp_filter"));
        m.record_sysctl("net/ipv4/conf/wan2/rp_filter", "0", "2");
        rename(
            &mut m,
            &[("wan1".into(), "wan2".into()), ("wan2".into(), "wan1".into())],
        );
        assert_eq!(
            m.sysctl_baseline
                .get("net/ipv4/conf/wan2/rp_filter")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            m.sysctl_baseline
                .get("net/ipv4/conf/wan1/rp_filter")
                .map(String::as_str),
            Some("0")
        );
        // A key only the destination name has goes too.
        m.record_sysctl("net/ipv4/conf/wan3/src_valid_mark", "0", "1");
        rename(&mut m, &[("wan2".into(), "wan3".into())]);
        assert!(!m.sysctl_baseline.contains_key("net/ipv4/conf/wan3/src_valid_mark"));
        assert_eq!(
            m.sysctl_baseline
                .get("net/ipv4/conf/wan3/rp_filter")
                .map(String::as_str),
            Some("1")
        );
        let s = Setting {
            key: "net/ipv4/conf/wan1/src_valid_mark".into(),
            value: "1",
            interface: Some("wan1".into()),
            family: Some(Family::V4),
        };
        let r = renamed(&s, "wan1", "wan2");
        assert_eq!(
            (r.key.as_str(), r.interface.as_deref()),
            ("net/ipv4/conf/wan2/src_valid_mark", Some("wan2"))
        );
        assert_eq!(renamed(&s, "other", "x"), s);
    }
}
