//! `polywan applications [--json]` (§9, FR-GRP-4, FR-CFG-15, design note
//! 16 D9, C10): the applications running in the users' sessions, read
//! from the control group hierarchy without the daemon, by any user.
//!
//! The walk visits what the daemon's tree watches ([`Place`]): each user
//! manager's `app.slice`, `app-graphical.slice` and the slices below them,
//! and parses each scope and service found there with the daemon's parser
//! ([`apps::parse`]), so that an id listed here is one an `application`
//! selector matches. It is bounded per user as the daemon's walk is, and
//! says which users' lists it cut. A unit that starts like an application
//! but does not follow systemd's scheme is listed as "not an application
//! id" and gives no selector. When the status socket answers, each unit
//! shows the group that has attached its control group (matched by path).
//! Names come from directories any user can create, so every name is
//! shown printable (C3); a name that is not UTF-8 is not an application
//! and is left out.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use serde::Serialize;

use super::apps::{self, Parsed};
use super::cgroup::shown;
use super::runtime::{Child, Place, WALK_PER_UID, join};

/// Directories the walk visits in all.
const WALK: usize = 65_536;

/// A unit of a user manager below its application slices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Unit {
    pub uid: u32,
    /// The user's name, absent when the system has none for the uid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The id to write as `application` (absent for a unit that is not an
    /// application id).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// `systemd`, `flatpak` or `snap` (absent with `id`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<&'static str>,
    /// The unit's name.
    pub unit: String,
    /// Its control group.
    pub cgroup: String,
    /// The group that has attached it, when the status says so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

/// What the walk found.
#[derive(Debug, Default, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Listing {
    pub applications: Vec<Unit>,
    /// Units that start like an application (`app-`, `dbus-`, `snap.`) and
    /// do not follow the scheme: no selector names them.
    pub unparsed: Vec<Unit>,
    /// Users whose walk stopped at the bound: their lists may miss units.
    pub truncated: Vec<u32>,
    /// Directories that could not be read, with the error.
    pub unreadable: Vec<String>,
    /// Whether the daemon's status answered (the groups shown).
    pub groups_known: bool,
}

/// Walks the hierarchy mounted at `root`.
pub fn walk(root: &Path) -> Listing {
    let mut l = Listing::default();
    let mut names: BTreeMap<u32, Option<String>> = BTreeMap::new();
    let mut visited: BTreeMap<u32, usize> = BTreeMap::new();
    let mut cut: BTreeSet<u32> = BTreeSet::new();
    let mut total = 0usize;
    let mut queue = VecDeque::from([("/".to_owned(), Place::Root)]);
    while let Some((path, place)) = queue.pop_front() {
        let dir = root.join(path.trim_start_matches('/'));
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            // Removed while walking.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                l.unreadable.push(format!("{}: {e}", shown(&path)));
                continue;
            }
        };
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let child = join(&path, &name);
            match place.child(&name) {
                Child::Node(p) => {
                    if let Some(u) = p.uid() {
                        let n = visited.entry(u).or_default();
                        if *n >= WALK_PER_UID || total >= WALK {
                            cut.insert(u);
                            continue;
                        }
                        *n += 1;
                    }
                    total += 1;
                    queue.push_back((child, p));
                }
                Child::Unit(uid) => {
                    let parsed = apps::parse(&name);
                    if parsed == Parsed::Other {
                        continue;
                    }
                    let user = names.entry(uid).or_insert_with(|| user_name(uid)).clone();
                    let mut unit = Unit {
                        uid,
                        user,
                        id: None,
                        kind: None,
                        unit: shown(&name),
                        cgroup: shown(&child),
                        group: None,
                    };
                    match parsed {
                        Parsed::App(a) => {
                            unit.id = Some(shown(&a.id));
                            unit.kind = Some(a.kind.word());
                            l.applications.push(unit);
                        }
                        _ => l.unparsed.push(unit),
                    }
                }
                Child::Deep(_) | Child::Not => {}
            }
        }
    }
    let order = |a: &Unit, b: &Unit| (a.uid, &a.id, &a.unit).cmp(&(b.uid, &b.id, &b.unit));
    l.applications.sort_by(order);
    l.unparsed.sort_by(order);
    l.truncated = cut.into_iter().collect();
    l
}

fn user_name(uid: u32) -> Option<String> {
    nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
        .ok()
        .flatten()
        .map(|u| shown(&u.name))
}

/// Fills each unit's group from a status document (FR-API-6's `groups`),
/// by exact path: the tree's names are unit names (no character the status
/// would alter), so equal paths are the same control group, unless it was
/// made again since the status was published (C10).
pub fn correlate(l: &mut Listing, status: &serde_json::Value) {
    let mut by_cgroup: BTreeMap<String, String> = BTreeMap::new();
    for g in status["groups"]["groups"].as_array().into_iter().flatten() {
        let Some(key) = g["key"].as_str() else { continue };
        for a in g["attached"]["entries"].as_array().into_iter().flatten() {
            if let Some(c) = a["cgroup"].as_str() {
                by_cgroup.insert(c.to_owned(), shown(key));
            }
        }
    }
    for u in l.applications.iter_mut().chain(l.unparsed.iter_mut()) {
        u.group = by_cgroup.get(&u.cgroup).cloned();
    }
    l.groups_known = true;
}

/// The command: the walk, the groups from the status socket when it
/// answers, then the listing.
pub async fn run(socket: &Path, json: bool) -> Result<()> {
    let mut l = walk(Path::new(super::cgroup::ROOT));
    if let Ok(s) = crate::cli::get(socket, "/v1/status", Duration::from_secs(3)).await {
        correlate(&mut l, &s);
    }
    if json {
        crate::say!("{}", String::from_utf8_lossy(&crate::doc::Document::to_json(&l)));
    } else {
        crate::say!("{}", text(&l));
    }
    Ok(())
}

/// The human listing: per user, one line per id with its kind, how many
/// instances run and the groups attached.
pub fn text(l: &Listing) -> String {
    let mut out = String::new();
    if l.applications.is_empty() && l.unparsed.is_empty() {
        out += "No application is running in a user session.\n";
    } else {
        out += "Applications running in the users' sessions; write an id as application = \"ID\" in a local policy.\n";
    }
    let users: BTreeSet<u32> = l.applications.iter().chain(&l.unparsed).map(|u| u.uid).collect();
    for uid in users {
        let of_user = |v: &[Unit]| v.iter().filter(|u| u.uid == uid).cloned().collect::<Vec<_>>();
        let (found, odd) = (of_user(&l.applications), of_user(&l.unparsed));
        let name = found.iter().chain(&odd).find_map(|u| u.user.clone());
        out += &match name {
            Some(n) => format!("\n{n} (uid {uid})\n"),
            None => format!("\nuid {uid}\n"),
        };
        // One row per (kind, id).
        let mut rows: BTreeMap<(&str, &str), Vec<&Unit>> = BTreeMap::new();
        for u in &found {
            rows.entry((u.id.as_deref().unwrap_or(""), u.kind.unwrap_or("")))
                .or_default()
                .push(u);
        }
        let mut table = vec![[
            "ID".to_owned(),
            "KIND".to_owned(),
            "RUNNING".to_owned(),
            "GROUP".to_owned(),
        ]];
        for ((id, kind), units) in &rows {
            let groups: BTreeSet<&str> = units.iter().filter_map(|u| u.group.as_deref()).collect();
            let attached = units.iter().filter(|u| u.group.is_some()).count();
            let group = if !l.groups_known {
                "?".to_owned()
            } else if groups.is_empty() {
                "-".to_owned()
            } else {
                let names = groups.into_iter().collect::<Vec<_>>().join(", ");
                if attached < units.len() {
                    format!("{names} ({attached} of {})", units.len())
                } else {
                    names
                }
            };
            table.push([(*id).to_owned(), (*kind).to_owned(), units.len().to_string(), group]);
        }
        if rows.is_empty() {
            table.clear();
        }
        let widths: Vec<usize> = (0..4)
            .map(|i| table.iter().map(|r| r[i].chars().count()).max().unwrap_or(0))
            .collect();
        for r in &table {
            let line: Vec<String> = r.iter().zip(&widths).map(|(c, w)| format!("{c:<w$}")).collect();
            out += &format!("  {}\n", line.join("  ").trim_end());
        }
        if !odd.is_empty() {
            let units: Vec<&str> = odd.iter().map(|u| u.unit.as_str()).collect();
            out += &format!(
                "  Not an application id (its name does not follow systemd's scheme, so no selector names it): {}\n",
                units.join(", ")
            );
        }
    }
    for uid in &l.truncated {
        out += &format!(
            "\nThe list of uid {uid} may be incomplete: its manager has more than {WALK_PER_UID} control groups below its application slices.\n"
        );
    }
    for e in &l.unreadable {
        out += &format!("\nNot read: {e}\n");
    }
    if !l.groups_known {
        out += "\nGroups are not shown (?): PolyWAN's status socket did not answer.\n";
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(root: &Path, dirs: &[&str]) {
        for d in dirs {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
    }

    /// D9: what the daemon's tree watches, parsed with its parser; units
    /// elsewhere and other users' misplaced managers left out; unparsed
    /// names listed apart; groups from the status by control group.
    #[test]
    fn fr_grp_4_applications_are_listed_as_the_daemon_sees_them() {
        let root = std::env::temp_dir().join(format!("polywan-applications-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let m = "user.slice/user-4000001.slice/user@4000001.service";
        tree(
            &root,
            &[
                &format!("{m}/app.slice/app-org.gnome.Nautilus-4242.scope"),
                &format!("{m}/app.slice/app-org.gnome.Nautilus-4343.scope"),
                &format!("{m}/app-graphical.slice/app-Hyprland-foo\\x2dbar-abc.scope"),
                &format!("{m}/app.slice/app-dbus\\x2d:1.9\\x2dorg.test.App.slice/dbus-:1.9-org.test.App@0.service"),
                &format!("{m}/app.slice/app-flatpak-org.test.Flat-77.scope"),
                &format!("{m}/app.slice/snap.firefox.firefox-0f0e0d0c-0b0a-0908-0706-050403020100.scope"),
                &format!("{m}/app.slice/app-a-b-c-d-e.scope"),
                &format!("{m}/app.slice/x\u{1b}.slice/app-esc-1.scope"),
                &format!("{m}/app.slice/polywan-web-1.scope"),
                &format!("{m}/session.slice/app-not-here-1.scope"),
                "user.slice/user-4000001.slice/user@4000002.service/app.slice/app-misplaced-1.scope",
                "system.slice/app-system-1.scope",
            ],
        );
        let mut l = walk(&root);
        let ids: Vec<(&str, &str)> = l
            .applications
            .iter()
            .map(|u| (u.id.as_deref().unwrap(), u.kind.unwrap()))
            .collect();
        assert_eq!(
            ids,
            vec![
                ("foo-bar", "systemd"),
                ("org.gnome.Nautilus", "systemd"),
                ("org.gnome.Nautilus", "systemd"),
                ("org.test.App", "systemd"),
                ("org.test.Flat", "flatpak"),
                ("snap.firefox.firefox", "snap"),
            ],
            "{l:?}"
        );
        assert_eq!(l.unparsed.len(), 1, "{:?}", l.unparsed);
        assert_eq!(l.unparsed[0].unit, "app-a-b-c-d-e.scope");
        assert!(
            l.applications.iter().all(|u| !u.cgroup.contains("x\u{1b}")),
            "a slice no unit name could be is not looked into (security H1)"
        );
        assert!(l.truncated.is_empty() && l.unreadable.is_empty());
        let nautilus = format!("/{m}/app.slice/app-org.gnome.Nautilus-4242.scope");
        correlate(
            &mut l,
            &serde_json::json!({"groups": {"groups": [
                {"key": "application:org.gnome.Nautilus", "attached": {"entries": [{"cgroup": nautilus}], "omitted": 0}}
            ]}}),
        );
        let t = text(&l);
        assert!(t.contains("uid 4000001"), "{t}");
        assert!(
            t.lines()
                .any(|r| r.contains("org.gnome.Nautilus") && r.contains("application:org.gnome.Nautilus (1 of 2)")),
            "{t}"
        );
        assert!(t.contains("Not an application id"), "{t}");
        let v = serde_json::to_value(&l).unwrap();
        assert_eq!(v["groups_known"], true);
        assert_eq!(v["applications"][1]["group"], "application:org.gnome.Nautilus");
        assert!(v["unparsed"][0].get("id").is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// C10: a user's list beyond the walk's bound is said to be cut.
    #[test]
    fn fr_grp_4_a_cut_list_says_so() {
        let root = std::env::temp_dir().join(format!("polywan-applications-cut-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let m = "user.slice/user-4000003.slice/user@4000003.service/app.slice";
        for i in 0..WALK_PER_UID {
            std::fs::create_dir_all(root.join(format!("{m}/s{i}.slice"))).unwrap();
        }
        let l = walk(&root);
        assert_eq!(l.truncated, vec![4000003]);
        assert!(text(&l).contains("may be incomplete"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
