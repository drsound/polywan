//! The pins of the group links (FR-GRP-1, design note 14 D3, D4): the
//! directory `/sys/fs/bpf/polywan/`, the names, the inventory, the
//! inspection of a pinned link through the kernel's `fdinfo` of its
//! descriptor, the verdict (adopt, remove, or unknown) and the removal.
//!
//! The loader exposes only a link's ID, program ID and type; the control
//! group (`cgroup_id`), the attach type and the program's tag, which
//! adoption needs, are in the descriptor's `/proc/self/fdinfo`, readable
//! without `CAP_SYS_ADMIN` (M1). The descriptor is found among the
//! process's own by the `link_id` line (F6), while the pinned link is held
//! open (C4); no link descriptor is kept after an inspection.
//!
//! A removal is an unlink: the link detaches when its last reference goes,
//! with no `bpf()` call (F1: also when the system-call filter refuses
//! `bpf`).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use aya::programs::links::{FdLink, PinnedLink};
use nix::sys::statfs::{BPF_FS_MAGIC, statfs};

use super::cgroup::{Process, designates};
use crate::model::Number;

/// The BPF file system's mount point.
pub const BPFFS: &str = "/sys/fs/bpf";
/// PolyWAN's pins (root, 0700).
pub const DIR: &str = "/sys/fs/bpf/polywan";

/// The pin directory: [`DIR`], or with the test hooks the one
/// `POLYWAN_TEST_PIN_DIR` names, so that scenarios running side by side
/// keep their pins apart.
pub fn dir() -> &'static Path {
    crate::test_hooks::pin_dir(DIR)
}

/// `BPF_CGROUP_INET_SOCK_CREATE` (uapi `enum bpf_attach_type`).
pub const ATTACH_SOCK_CREATE: u32 = 2;

/// What a file name in [`DIR`] says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Name {
    /// `gNN-CGID`: group NN's link to the control group with the kernel's
    /// 64-bit ID CGID (hexadecimal, from the link at pin time).
    Group { group: Number, cgroup_id: u64 },
    /// `test-PID-START`: the availability test of that process (D6).
    Test(Process),
}

impl Name {
    pub fn parse(name: &str) -> Option<Name> {
        if let Some(rest) = name.strip_prefix("test-") {
            let (pid, start) = rest.split_once('-')?;
            return Some(Name::Test(Process {
                pid: canonical(pid, 10)?.try_into().ok()?,
                start: canonical(start, 10)?,
            }));
        }
        let (g, id) = name.strip_prefix('g')?.split_once('-')?;
        if g.len() != 2 {
            return None;
        }
        Some(Name::Group {
            group: Number::new(canonical(g.trim_start_matches('0'), 10)?.try_into().ok()?)?,
            cgroup_id: canonical(id, 16)?,
        })
    }
}

/// A number written as [`Name`]'s `Display` writes it: digits only, no
/// leading zero, so that one pin has one name.
fn canonical(s: &str, radix: u32) -> Option<u64> {
    let ok = !s.is_empty()
        && !(s.len() > 1 && s.starts_with('0'))
        && s.chars().all(|c| c.is_digit(radix) && !c.is_ascii_uppercase());
    ok.then(|| u64::from_str_radix(s, radix).ok()).flatten()
}

impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Name::Group { group, cgroup_id } => write!(f, "g{:02}-{cgroup_id:x}", group.get()),
            Name::Test(p) => write!(f, "test-{}-{}", p.pid, p.start),
        }
    }
}

/// The directory's contents: PolyWAN's pins by name, and the other files,
/// which PolyWAN leaves alone and reports (INV-7, `foreign_bpf_pin`).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Inventory {
    pub pins: BTreeMap<Name, PathBuf>,
    pub foreign: Vec<String>,
}

/// Why the pins directory is not usable.
#[derive(Debug)]
pub enum DirError {
    /// No BPF file system at [`BPFFS`]: groups are unavailable.
    NoBpffs,
    /// [`DIR`] exists but is not a directory owned by root.
    NotOurs(String),
    Io(io::Error),
}

impl std::fmt::Display for DirError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DirError::NoBpffs => write!(f, "no BPF file system is mounted at {BPFFS}"),
            DirError::NotOurs(why) => write!(f, "{} {why}", dir().display()),
            DirError::Io(e) => write!(f, "{}: {e}", dir().display()),
        }
    }
}

impl std::error::Error for DirError {}

/// Whether a BPF file system is mounted at [`BPFFS`].
pub fn bpffs() -> Result<(), DirError> {
    match statfs(BPFFS) {
        Ok(s) if s.filesystem_type() == BPF_FS_MAGIC => Ok(()),
        Ok(_) | Err(nix::errno::Errno::ENOENT) => Err(DirError::NoBpffs),
        Err(e) => Err(DirError::Io(e.into())),
    }
}

/// Creates [`DIR`] (root, 0700) or checks the existing one, setting its
/// mode back to 0700.
pub fn ensure_dir() -> Result<(), DirError> {
    ensure_dir_at(dir())
}

fn ensure_dir_at(dir: &Path) -> Result<(), DirError> {
    bpffs()?;
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(DirError::Io(e)),
    }
    let meta = fs::symlink_metadata(dir).map_err(DirError::Io)?;
    if !meta.is_dir() {
        return Err(DirError::NotOurs("is not a directory".into()));
    }
    if meta.uid() != 0 {
        return Err(DirError::NotOurs(format!("is owned by uid {}, not root", meta.uid())));
    }
    if meta.mode() & 0o7777 != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(DirError::Io)?;
    }
    Ok(())
}

/// The contents of [`DIR`]; empty when it does not exist.
pub fn inventory() -> io::Result<Inventory> {
    inventory_at(dir())
}

pub fn inventory_at(dir: &Path) -> io::Result<Inventory> {
    let mut inv = Inventory::default();
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(inv),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        match name.to_str().and_then(Name::parse) {
            Some(n) => {
                inv.pins.insert(n, entry.path());
            }
            None => inv.foreign.push(name.to_string_lossy().into_owned()),
        }
    }
    inv.foreign.sort();
    Ok(inv)
}

/// What the kernel says about a link, from its descriptor's `fdinfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub link_type: String,
    pub link_id: u32,
    pub prog_id: u32,
    pub prog_tag: u64,
    /// For cgroup links: the control group's 64-bit ID, 0 once it is gone.
    pub cgroup_id: Option<u64>,
    pub attach_type: Option<u32>,
}

/// The facts in an `fdinfo` text, when it is a link's and complete: `None`
/// when a line a cgroup link must have is missing or unreadable.
pub fn parse_fdinfo(text: &str) -> Option<Facts> {
    let mut lines = BTreeMap::new();
    for l in text.lines() {
        if let Some((k, v)) = l.split_once(':') {
            lines.insert(k.trim(), v.trim());
        }
    }
    let num = |k: &str| lines.get(k)?.parse::<u64>().ok();
    let facts = Facts {
        link_type: (*lines.get("link_type")?).to_owned(),
        link_id: num("link_id")?.try_into().ok()?,
        prog_id: num("prog_id")?.try_into().ok()?,
        prog_tag: u64::from_str_radix(lines.get("prog_tag")?, 16).ok()?,
        cgroup_id: num("cgroup_id"),
        attach_type: num("attach_type").and_then(|a| a.try_into().ok()),
    };
    if facts.link_type == "cgroup" && (facts.cgroup_id.is_none() || facts.attach_type.is_none()) {
        return None;
    }
    Some(facts)
}

/// The facts of the link with ID `link_id` among this process's
/// descriptors: `None` when no descriptor's `fdinfo` names it, or its
/// text is incomplete.
fn facts_of(link_id: u32) -> Option<Facts> {
    let want = link_id.to_string();
    for entry in fs::read_dir("/proc/self/fdinfo").ok()?.flatten() {
        let Ok(text) = fs::read_to_string(entry.path()) else {
            continue;
        };
        let names_it = text.lines().any(|l| {
            l.split_once(':')
                .is_some_and(|(k, v)| k.trim() == "link_id" && v.trim() == want)
        });
        if names_it {
            return parse_fdinfo(&text);
        }
    }
    None
}

/// The facts of a link this process holds (a link it just created, before
/// pinning: its control group's full ID names the pin).
pub fn link_facts(link: &FdLink) -> Result<Facts, String> {
    let id = link
        .info()
        .map_err(|e| format!("the link's information cannot be read: {e}"))?
        .id();
    facts_of(id).ok_or_else(|| format!("the kernel's fdinfo of link {id} is missing or incomplete"))
}

/// The result of an inspection (C4).
#[derive(Debug, PartialEq, Eq)]
pub enum Inspection {
    /// The pin is gone (removed meanwhile).
    Gone,
    /// The kernel's information about the link, complete.
    Facts(Facts),
    /// The information cannot be read completely: the pin is kept and
    /// inspected again, its control group shown as "coverage unknown".
    Unknown(String),
}

/// Opens the pin at `path` and reads its link's facts while holding it.
pub fn inspect(path: &Path) -> Inspection {
    let link = match PinnedLink::from_pin(path) {
        Ok(l) => l,
        Err(aya::programs::links::LinkError::SyscallError(e)) if e.io_error.raw_os_error() == Some(libc_enoent()) => {
            return Inspection::Gone;
        }
        Err(e) => return Inspection::Unknown(format!("the pin cannot be opened: {e}")),
    };
    let link = FdLink::from(link);
    let result = match link_facts(&link) {
        Ok(f) => Inspection::Facts(f),
        Err(e) => Inspection::Unknown(e),
    };
    drop(link);
    result
}

fn libc_enoent() -> i32 {
    nix::errno::Errno::ENOENT as i32
}

/// What to do with a group pin, from its link's facts and what its group
/// needs now (D4).
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The link is attached to the control group resolved and opened for
    /// the pin's group, running PolyWAN's program for its value now.
    Adopt,
    /// Proven not to be what the group needs now: unlink it.
    Remove(&'static str),
}

/// The expectation a group pin is judged against: the inode of the
/// control group currently resolved and opened (held open during the
/// inspection) for the group's selector, and the tag of PolyWAN's program
/// for the group's value now, loaded on the running kernel.
#[derive(Clone, Copy, Debug)]
pub struct Expected {
    pub inode: u64,
    pub tag: u64,
}

/// The verdict for the pin named `name` whose link has `facts`; the
/// absence of conflicts is the caller's to check.
pub fn judge(name: &Name, facts: &Facts, expected: &Expected) -> Verdict {
    let Name::Group { cgroup_id: named, .. } = name else {
        return Verdict::Remove("not a group pin");
    };
    if facts.link_type != "cgroup" {
        return Verdict::Remove("not a control group link");
    }
    if facts.attach_type != Some(ATTACH_SOCK_CREATE) {
        return Verdict::Remove("not a socket-creation attachment");
    }
    let id = facts.cgroup_id.unwrap_or(0);
    if id == 0 {
        return Verdict::Remove("its control group is gone");
    }
    if id != *named {
        return Verdict::Remove("its name and its link disagree");
    }
    if !designates(expected.inode, id) {
        return Verdict::Remove("attached to another control group");
    }
    if facts.prog_tag != expected.tag {
        return Verdict::Remove("another program or value");
    }
    Verdict::Adopt
}

/// Pins `link` as group `group`'s link to the control group whose opened
/// directory has inode `inode`, after checking from the link itself that
/// it designates that directory. Returns the pin's path.
pub fn pin_group(link: FdLink, group: Number, inode: u64) -> Result<PathBuf, String> {
    pin_group_in(dir(), link, group, inode)
}

pub fn pin_group_in(dir: &Path, link: FdLink, group: Number, inode: u64) -> Result<PathBuf, String> {
    let id = link_designates(&link, inode)?;
    pin_named_in(dir, link, group, id)
}

/// The control group's full ID as a new link reports it, checked to
/// designate the opened directory whose inode is `inode`.
pub fn link_designates(link: &FdLink, inode: u64) -> Result<u64, String> {
    let facts = link_facts(link)?;
    let id = facts.cgroup_id.unwrap_or(0);
    if !designates(inode, id) {
        return Err(format!(
            "the new link reports control group {id:x}, not the opened directory (inode {inode:x})"
        ));
    }
    Ok(id)
}

/// Pins `link`, already checked by [`link_designates`], as group `group`'s
/// link to the control group whose full ID is `cgroup_id`.
pub fn pin_named_in(dir: &Path, link: FdLink, group: Number, cgroup_id: u64) -> Result<PathBuf, String> {
    let path = group_pin_in(dir, group, cgroup_id);
    link.pin(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

/// The path of group `group`'s pin for the control group `cgroup_id`.
pub fn group_pin_in(dir: &Path, group: Number, cgroup_id: u64) -> PathBuf {
    dir.join(Name::Group { group, cgroup_id }.to_string())
}

/// [`group_pin_in`] in PolyWAN's pins directory.
pub fn group_pin(group: Number, cgroup_id: u64) -> PathBuf {
    group_pin_in(dir(), group, cgroup_id)
}

/// Removes a pin by unlinking it (a missing one is already removed).
pub fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// Removes the pins in `dir` whose name `which` selects (by unlink, as
/// [`remove`]): how many it selected, and a `path: error` text for each it
/// could not remove.
pub fn remove_where(dir: &Path, which: impl Fn(&Name) -> bool) -> io::Result<(usize, Vec<String>)> {
    let inv = inventory_at(dir)?;
    let mut selected = 0;
    let mut failed = Vec::new();
    for (_, path) in inv.pins.iter().filter(|(n, _)| which(n)) {
        selected += 1;
        if let Err(e) = remove(path) {
            failed.push(format!("{}: {e}", path.display()));
        }
    }
    Ok((selected, failed))
}

/// Removes the test pins whose process no longer exists (never another
/// live test's), returning their names.
pub fn remove_abandoned_tests(inv: &Inventory) -> Vec<String> {
    let mut removed = Vec::new();
    for (name, path) in &inv.pins {
        if let Name::Test(p) = name
            && !p.alive()
            && remove(path).is_ok()
        {
            removed.push(name.to_string());
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(n: u8) -> Number {
        Number::new(n).unwrap()
    }

    #[test]
    fn fr_grp_1_pin_names() {
        let n = Name::Group {
            group: g(3),
            cgroup_id: 0x1_0000_2a2a,
        };
        assert_eq!(n.to_string(), "g03-100002a2a");
        assert_eq!(Name::parse("g03-100002a2a"), Some(n));
        let t = Name::Test(Process {
            pid: 812,
            start: 123456,
        });
        assert_eq!(t.to_string(), "test-812-123456");
        assert_eq!(Name::parse("test-812-123456"), Some(t));
        // One pin, one name: any other spelling is not PolyWAN's.
        for foreign in [
            "g3-2a",
            "g00-2a",
            "g32-2a",
            "g03-02a",
            "g03-2A",
            "g03-",
            "g03-2a-x",
            "test-812",
            "test-0812-1",
            "x",
            "g031-2a",
        ] {
            assert_eq!(Name::parse(foreign), None, "{foreign}");
        }
        assert_eq!(Name::parse("g31-0").map(|n| n.to_string()).as_deref(), Some("g31-0"));
    }

    const FDINFO: &str = "pos:\t0\nflags:\t02000000\nmnt_id:\t15\nino:\t1057\nlink_type:\tcgroup\nlink_id:\t12\nprog_tag:\t9131969801d5085d\nprog_id:\t34\ncgroup_id:\t4242\nattach_type:\t2\n";

    #[test]
    fn fr_grp_1_fdinfo_facts() {
        let f = parse_fdinfo(FDINFO).unwrap();
        assert_eq!(
            f,
            Facts {
                link_type: "cgroup".into(),
                link_id: 12,
                prog_id: 34,
                prog_tag: 0x9131_9698_01d5_085d,
                cgroup_id: Some(4242),
                attach_type: Some(2),
            }
        );
        // A cgroup link without its control group lines is incomplete
        // (unknown, kept), never judged.
        assert_eq!(parse_fdinfo(&FDINFO.replace("cgroup_id:\t4242\n", "")), None);
        assert_eq!(parse_fdinfo(&FDINFO.replace("prog_tag:\t9131969801d5085d\n", "")), None);
        // Another kind of link is complete without them.
        let tcx = "link_type:\ttcx\nlink_id:\t3\nprog_tag:\t00\nprog_id:\t9\nifindex:\t2\n";
        assert_eq!(parse_fdinfo(tcx).unwrap().link_type, "tcx");
        assert_eq!(parse_fdinfo("pos:\t0\nflags:\t02\n"), None);
    }

    #[test]
    fn fr_grp_1_adoption_verdicts() {
        let facts = parse_fdinfo(FDINFO).unwrap();
        let name = Name::Group {
            group: g(1),
            cgroup_id: 4242,
        };
        let ok = Expected {
            inode: 4242,
            tag: 0x9131_9698_01d5_085d,
        };
        assert_eq!(judge(&name, &facts, &ok), Verdict::Adopt);
        // A control group recreated at the same path is another one.
        assert_eq!(
            judge(&name, &facts, &Expected { inode: 4243, ..ok }),
            Verdict::Remove("attached to another control group")
        );
        // The group's value or the mask changed: another program.
        assert_eq!(
            judge(&name, &facts, &Expected { tag: 1, ..ok }),
            Verdict::Remove("another program or value")
        );
        let gone = Facts {
            cgroup_id: Some(0),
            ..facts.clone()
        };
        assert_eq!(judge(&name, &gone, &ok), Verdict::Remove("its control group is gone"));
        let renamed = Name::Group {
            group: g(1),
            cgroup_id: 4243,
        };
        assert_eq!(
            judge(&renamed, &facts, &ok),
            Verdict::Remove("its name and its link disagree")
        );
        let other_hook = Facts {
            attach_type: Some(8),
            ..facts.clone()
        };
        assert_eq!(
            judge(&name, &other_hook, &ok),
            Verdict::Remove("not a socket-creation attachment")
        );
        // A 32-bit kernel: the inode holds the low half of the 64-bit ID.
        let wide = Facts {
            cgroup_id: Some(0x2_0000_1092),
            ..facts.clone()
        };
        let wide_name = Name::Group {
            group: g(1),
            cgroup_id: 0x2_0000_1092,
        };
        assert_eq!(
            judge(&wide_name, &wide, &Expected { inode: 0x1092, ..ok }),
            Verdict::Adopt
        );
    }

    #[test]
    fn fr_grp_1_inventory_separates_foreign_files() {
        let dir = std::env::temp_dir().join(format!("polywan-pins-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        for f in ["g01-2a", "test-1-2", "admin-pin", "g01-02a"] {
            fs::write(dir.join(f), b"").unwrap();
        }
        let inv = inventory_at(&dir).unwrap();
        assert_eq!(inv.pins.len(), 2);
        assert_eq!(inv.foreign, vec!["admin-pin".to_owned(), "g01-02a".to_owned()]);
        assert_eq!(inventory_at(&dir.join("absent")).unwrap(), Inventory::default());
        fs::remove_dir_all(&dir).unwrap();
    }
}
