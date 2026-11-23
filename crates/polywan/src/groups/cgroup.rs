//! Control groups (FR-GRP-1, design note 14 D5): opening a control group's
//! directory component by component, its identity (the directory's inode
//! number, compared with a link's `cgroup_id`), the control group of a
//! process and the process's own identity (PID and exact start time).
//!
//! Paths are the hierarchy-relative ones that `/proc/PID/cgroup` and the
//! system manager's `ControlGroup` give (`/system.slice/x.service`); they
//! are compared by components, never as strings (F3).

use std::fs::File;
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use nix::fcntl::{OFlag, openat};
use nix::sys::stat::Mode;
use nix::sys::statfs::{CGROUP2_SUPER_MAGIC, fstatfs};

/// The unified hierarchy's mount point (cgroup v2, FR-GRP-1).
pub const ROOT: &str = "/sys/fs/cgroup";

/// The components of a hierarchy-relative path: `None` unless it is
/// absolute and every component is a plain name (no empty, `.` or `..`
/// component). The root is the empty list.
pub fn components(path: &str) -> Option<Vec<&str>> {
    let rest = path.strip_prefix('/')?;
    if rest.is_empty() {
        return Some(Vec::new());
    }
    let parts: Vec<&str> = rest.split('/').collect();
    parts
        .iter()
        .all(|c| !c.is_empty() && *c != "." && *c != "..")
        .then_some(parts)
}

/// Whether `path` is `ancestor` or below it, by components.
pub fn at_or_below(path: &str, ancestor: &str) -> bool {
    match (components(path), components(ancestor)) {
        (Some(p), Some(a)) => p.len() >= a.len() && p[..a.len()] == a[..],
        _ => false,
    }
}

/// Whether `a` and `b` are the same control group or one is below the
/// other (nested groups conflict, FR-CFG-15).
pub fn nested(a: &str, b: &str) -> bool {
    at_or_below(a, b) || at_or_below(b, a)
}

/// Whether a link's `cgroup_id` designates the control group whose
/// directory has inode number `inode` (FR-GRP-1, D5): non-zero (the
/// kernel reports 0 once the control group is gone) and equal to it, or,
/// on a 32-bit kernel where the inode holds only the low 32 bits of the
/// kernel's 64-bit ID, with its low half equal to it. Valid only within one
/// inspection, while the directory is held open and the link reports a
/// non-zero `cgroup_id`: both control groups are then alive, and the
/// kernel never gives the low half of a live control group's ID to
/// another. A stored ID is never compared alone.
pub fn designates(inode: u64, cgroup_id: u64) -> bool {
    cgroup_id != 0 && (inode == cgroup_id || (inode <= u64::from(u32::MAX) && inode == cgroup_id & 0xffff_ffff))
}

/// A control group's directory, held open: the attachment goes through
/// this descriptor, and its inode number is the control group's identity
/// for as long as it is open.
#[derive(Debug)]
pub struct Opened {
    pub path: String,
    pub dir: File,
    pub inode: u64,
}

/// Why a control group cannot be opened.
#[derive(Debug)]
pub enum OpenError {
    /// The unified hierarchy is not mounted at [`ROOT`] (cgroup v1 or
    /// hybrid systems): groups are unavailable.
    NotUnified,
    /// The path is not a plain hierarchy-relative path, or is the root,
    /// which is never attached ("not attachable now").
    BadPath,
    /// The directory does not exist (any more).
    Gone,
    Io(io::Error),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::NotUnified => write!(
                f,
                "the unified control group hierarchy (cgroup v2) is not mounted at {ROOT}"
            ),
            OpenError::BadPath => f.write_str("not a control group below the hierarchy's root"),
            OpenError::Gone => f.write_str("the control group does not exist"),
            OpenError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for OpenError {}

fn open_root() -> Result<File, OpenError> {
    let root = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_DIRECTORY.bits())
        .open(ROOT)
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => OpenError::NotUnified,
            _ => OpenError::Io(e),
        })?;
    match fstatfs(&root) {
        Ok(s) if s.filesystem_type() == CGROUP2_SUPER_MAGIC => Ok(root),
        Ok(_) => Err(OpenError::NotUnified),
        Err(e) => Err(OpenError::Io(e.into())),
    }
}

/// The hierarchy's root, opened: the parent of `/user.slice`, watched so
/// that a `/user.slice` created later is found (design note 16 R2-5).
pub fn open_hierarchy_root() -> Result<Opened, OpenError> {
    let dir = open_root()?;
    let inode = dir.metadata().map_err(OpenError::Io)?.ino();
    Ok(Opened {
        path: "/".to_owned(),
        dir,
        inode,
    })
}

/// The names of the sub-directories of the opened control group, sorted;
/// a name that is not UTF-8 is left out (never a tree node or an
/// application, design note 16 C3), one removed while reading too.
pub fn children(dir: &Opened) -> io::Result<Vec<String>> {
    use std::os::fd::AsRawFd;
    let mut names = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", dir.dir.as_raw_fd()))? {
        let entry = entry?;
        match entry.file_type() {
            Ok(t) if t.is_dir() => {}
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
        if let Ok(name) = entry.file_name().into_string() {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// The processes of the opened control group (its `cgroup.procs`), at
/// most `max` of them, read no further (design note 16 D5, C7).
pub fn procs(dir: &Opened, max: usize) -> io::Result<Vec<u32>> {
    use std::io::BufRead;
    use std::os::fd::AsRawFd;
    let file = std::fs::File::open(format!("/proc/self/fd/{}/cgroup.procs", dir.dir.as_raw_fd()))?;
    let mut out = Vec::new();
    for line in io::BufReader::new(file).lines() {
        if out.len() >= max {
            break;
        }
        if let Ok(pid) = line?.trim().parse() {
            out.push(pid);
        }
    }
    Ok(out)
}

/// A process as following reads it (design note 16 D5, C6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcInfo {
    pub start: u64,
    pub ppid: u32,
    /// Its real uid.
    pub uid: u32,
    /// Its unified control group (`None` when it cannot be read as one).
    pub cgroup: Option<String>,
}

/// The process `pid` now: `Ok(None)` when it does not exist. Its `stat` is
/// read again after the other files, so that every field is that
/// process's (another process with the same PID has another start time);
/// its parent is the one the second read gives.
pub fn proc_info(pid: u32) -> io::Result<Option<ProcInfo>> {
    fn read(path: String) -> io::Result<Option<Vec<u8>>> {
        match std::fs::read(path) {
            Ok(b) => Ok(Some(b)),
            // ESRCH: the process ended while it was read.
            Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(nix::libc::ESRCH) => Ok(None),
            Err(e) => Err(e),
        }
    }
    let bad = || io::Error::other(format!("/proc/{pid} cannot be parsed"));
    let Some(stat) = read(format!("/proc/{pid}/stat"))? else {
        return Ok(None);
    };
    let (_, start) = stat_ppid_start(&stat).ok_or_else(bad)?;
    let Some(status) = read(format!("/proc/{pid}/status"))? else {
        return Ok(None);
    };
    let uid = parse_status_uid(&String::from_utf8_lossy(&status)).ok_or_else(bad)?;
    let Some(cg) = read(format!("/proc/{pid}/cgroup"))? else {
        return Ok(None);
    };
    let cgroup = parse_proc_cgroup(&String::from_utf8_lossy(&cg)).map(str::to_owned);
    let Some(again) = read(format!("/proc/{pid}/stat"))? else {
        return Ok(None);
    };
    match stat_ppid_start(&again) {
        Some((ppid, s)) if s == start => Ok(Some(ProcInfo {
            start,
            ppid,
            uid,
            cgroup,
        })),
        Some(_) => Ok(None),
        None => Err(bad()),
    }
}

/// The parent and the start time of the process `pid` now, from its
/// `stat` alone (a child read again in following's chain, item 17).
pub fn proc_stat(pid: u32) -> io::Result<Option<(u32, u64)>> {
    match std::fs::read(format!("/proc/{pid}/stat")) {
        Ok(b) => stat_ppid_start(&b)
            .map(Some)
            .ok_or_else(|| io::Error::other(format!("/proc/{pid} cannot be parsed"))),
        Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(nix::libc::ESRCH) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The parent PID and the start time in a `/proc/PID/stat` text (fields 4
/// and 22; the name in parentheses may hold any byte).
pub fn stat_ppid_start(stat: &[u8]) -> Option<(u32, u64)> {
    let mut fields = crate::sockets::stat_fields(stat)?;
    let ppid = fields.nth(1)?.parse().ok()?;
    // Field 22: the 20th after the name, the 18th after the PPID.
    Some((ppid, fields.nth(17)?.parse().ok()?))
}

/// A uid as systemd writes it in a unit name between `prefix` and `suffix`
/// (`user@`, `.service`): decimal, no sign or leading zero.
pub fn uid_in(name: &str, prefix: &str, suffix: &str) -> Option<u32> {
    let n = name.strip_prefix(prefix)?.strip_suffix(suffix)?;
    // The parse takes a `+` and leading zeros, which systemd never writes.
    let canonical = !n.starts_with('+') && (n == "0" || !n.starts_with('0'));
    n.parse::<u32>().ok().filter(|_| canonical)
}

/// A control group path or a text built from one, as the status, the
/// findings, the events and `polywan applications` publish it: a user can
/// name a slice of their manager anything (`mkdir`), so control and
/// invisible characters become spaces (design note 16, C3).
pub fn shown(s: &str) -> String {
    crate::doc::printable(s, 4096)
}

/// Whether the unified hierarchy is mounted at [`ROOT`].
pub fn unified() -> Result<(), OpenError> {
    open_root().map(drop)
}

/// Opens the control group at `path` (hierarchy-relative), one component
/// at a time without following symbolic links, and reads its identity.
pub fn open(path: &str) -> Result<Opened, OpenError> {
    let parts = components(path).ok_or(OpenError::BadPath)?;
    if parts.is_empty() {
        return Err(OpenError::BadPath);
    }
    let mut dir: std::os::fd::OwnedFd = open_root()?.into();
    for part in &parts {
        dir = openat(
            &dir,
            *part,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| match e {
            nix::errno::Errno::ENOENT | nix::errno::Errno::ENOTDIR | nix::errno::Errno::ELOOP => OpenError::Gone,
            e => OpenError::Io(e.into()),
        })?;
    }
    let dir = File::from(dir);
    let inode = dir.metadata().map_err(OpenError::Io)?.ino();
    Ok(Opened {
        path: path.to_owned(),
        dir,
        inode,
    })
}

/// The hierarchy-relative paths of the control groups whose IDs are in
/// `ids`, found by walking the hierarchy (design note 15 D5: a launch pin
/// whose record entry is missing). Each path is a candidate only: the
/// caller opens it and compares the identity within one inspection.
/// `Err` when the walk visits more than `limit` directories before it
/// finds them all, or cannot read one: nothing is concluded then.
pub fn find(
    ids: &std::collections::BTreeSet<u64>,
    limit: usize,
) -> Result<std::collections::BTreeMap<u64, String>, String> {
    find_in(std::path::Path::new(ROOT), ids, limit)
}

fn find_in(
    root: &std::path::Path,
    ids: &std::collections::BTreeSet<u64>,
    limit: usize,
) -> Result<std::collections::BTreeMap<u64, String>, String> {
    let mut found = std::collections::BTreeMap::new();
    let mut queue = std::collections::VecDeque::from([String::new()]);
    let mut visited = 0usize;
    while let Some(rel) = queue.pop_front() {
        if found.len() == ids.len() {
            break;
        }
        let dir = root.join(rel.trim_start_matches('/'));
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            // Removed while walking: nothing below it to find.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        };
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            let kind = match entry.file_type() {
                Ok(k) => k,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                // A subtree left out could hide the control group sought.
                Err(e) => return Err(format!("{}: {e}", entry.path().display())),
            };
            if !kind.is_dir() {
                continue;
            }
            visited += 1;
            if visited > limit {
                return Err(format!("the control group hierarchy has more than {limit} directories"));
            }
            // A name that is not UTF-8 cannot be followed: nothing is
            // concluded rather than a subtree left out.
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                return Err(format!("{}: a name that is not UTF-8", entry.path().display()));
            };
            let path = format!("{rel}/{name}");
            match entry.metadata() {
                Ok(m) => {
                    for id in ids.iter().filter(|id| designates(m.ino(), **id)) {
                        found.entry(*id).or_insert_with(|| path.clone());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("{}: {e}", entry.path().display())),
            }
            queue.push_back(path);
        }
    }
    Ok(found)
}

/// The unified control group in a `/proc/PID/cgroup` text: `None` without
/// a `0::` line, or for a control group already removed.
pub fn parse_proc_cgroup(text: &str) -> Option<&str> {
    let path = text.lines().find_map(|l| l.strip_prefix("0::"))?;
    (!path.ends_with(" (deleted)") && components(path).is_some()).then_some(path)
}

/// The real uid in a `/proc/PID/status` text.
pub fn parse_status_uid(text: &str) -> Option<u32> {
    text.lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// A control socket's peer (`SO_PEERCRED`, taken when it connected): its
/// process and its uid (FR-GRP-3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub process: Process,
    pub uid: u32,
}

/// PolyWAN's own control group, read once, when first readable (FR-GRP-1:
/// a later move is not followed); `None` while it cannot be read.
pub fn own() -> Option<String> {
    static OWN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(o) = OWN.get() {
        return Some(o.clone());
    }
    let o = Process::current()
        .and_then(|p| p.cgroup())
        .filter(|o| components(o).is_some())?;
    Some(OWN.get_or_init(|| o).clone())
}

/// A process, identified by its PID and exact start time, so that a later
/// process with the same PID is another one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Process {
    pub pid: u32,
    pub start: u64,
}

impl Process {
    /// The process `pid` now, if it exists.
    pub fn read(pid: u32) -> Option<Process> {
        let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
        Some(Process {
            pid,
            start: crate::sockets::stat_start_time(&stat)?,
        })
    }

    /// This process.
    pub fn current() -> Option<Process> {
        Process::read(std::process::id())
    }

    /// Whether the same process still exists.
    pub fn alive(&self) -> bool {
        Process::read(self.pid) == Some(*self)
    }

    /// Its real uid, read while the same process still exists.
    pub fn uid(&self) -> Option<u32> {
        let text = std::fs::read_to_string(format!("/proc/{}/status", self.pid)).ok()?;
        let uid = parse_status_uid(&text)?;
        self.alive().then_some(uid)
    }

    /// Its unified control group, read while the same process still exists
    /// (checked after the read, so that the answer is the process's).
    pub fn cgroup(&self) -> Option<String> {
        let text = std::fs::read_to_string(format!("/proc/{}/cgroup", self.pid)).ok()?;
        let path = parse_proc_cgroup(&text)?.to_owned();
        self.alive().then_some(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr_grp_1_paths_by_components() {
        assert_eq!(components("/"), Some(vec![]));
        assert_eq!(components("/a.slice/b.service"), Some(vec!["a.slice", "b.service"]));
        for bad in ["", "a.slice", "/a//b", "/a/", "/a/../b", "/./a"] {
            assert_eq!(components(bad), None, "{bad}");
        }
        assert!(at_or_below("/system.slice/x.service", "/system.slice"));
        assert!(at_or_below("/system.slice", "/system.slice"));
        // A string prefix is not a component prefix (F3).
        assert!(!at_or_below("/system.slice2/x.service", "/system.slice"));
        assert!(!at_or_below("/system.slice", "/system.slice/x.service"));
        assert!(nested("/system.slice", "/system.slice/x.service"));
        assert!(!nested("/a.slice", "/b.slice"));
    }

    /// D5 and its amendment: the full 64-bit ID, or its low half on a
    /// 32-bit kernel; never a gone link (0).
    #[test]
    fn fr_grp_1_identity_rule() {
        let id = 0x0000_0001_0000_2a2a;
        assert!(designates(id, id));
        assert!(designates(0x2a2a, id), "32-bit kernel: low half");
        assert!(!designates(0x2a2b, id));
        assert!(!designates(0, 0), "a gone control group designates nothing");
        assert!(
            !designates(0x1_0000_2a2a, 0x2_0000_2a2a),
            "64-bit inode compares in full"
        );
        assert!(designates(4242, 4242));
    }

    #[test]
    fn d5_stat_ppid_and_start() {
        let stat = b"4242 (a) b) S 77 4242 4242 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 123456 1 2 3";
        assert_eq!(stat_ppid_start(stat), Some((77, 123_456)));
        assert_eq!(stat_ppid_start(b"1 (x) S"), None);
    }

    #[test]
    fn fr_grp_3_status_uid() {
        let text = "Name:\tx\nUmask:\t0022\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(
            parse_status_uid(text),
            Some(1000),
            "the real uid, not the effective one"
        );
        assert_eq!(parse_status_uid("Name:\tx\n"), None);
        let me = Process::current().unwrap();
        assert_eq!(me.uid(), Some(nix::unistd::getuid().as_raw()));
    }

    #[test]
    fn fr_grp_1_proc_cgroup() {
        assert_eq!(
            parse_proc_cgroup("0::/system.slice/m14.service\n"),
            Some("/system.slice/m14.service")
        );
        let hybrid =
            "12:pids:/system.slice/x.service\n1:name=systemd:/system.slice/x.service\n0::/system.slice/x.service\n";
        assert_eq!(parse_proc_cgroup(hybrid), Some("/system.slice/x.service"));
        assert_eq!(parse_proc_cgroup("0::/\n"), Some("/"));
        assert_eq!(parse_proc_cgroup("0::/user.slice/gone.scope (deleted)\n"), None);
        assert_eq!(parse_proc_cgroup("1:name=systemd:/x\n"), None);
    }

    #[test]
    fn fr_grp_3_find_walks_by_identity_within_its_bound() {
        let root = std::env::temp_dir().join(format!("polywan-find-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("a.slice/b.scope")).unwrap();
        std::fs::create_dir_all(root.join("c.slice")).unwrap();
        std::fs::write(root.join("a.slice/file"), "").unwrap();
        let ino = |p: &str| std::fs::metadata(root.join(p)).unwrap().ino();
        let ids = std::collections::BTreeSet::from([ino("a.slice/b.scope"), 1]);
        let found = find_in(&root, &ids, 100).unwrap();
        assert_eq!(
            found.get(&ino("a.slice/b.scope")).map(String::as_str),
            Some("/a.slice/b.scope")
        );
        assert_eq!(found.get(&1), None, "an ID not in the hierarchy is not found");
        assert!(find_in(&root, &ids, 2).is_err(), "over the bound nothing is concluded");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fr_grp_1_own_process_identity() {
        let me = Process::current().unwrap();
        assert!(me.alive());
        let other = Process {
            start: me.start + 1,
            ..me
        };
        assert!(!other.alive(), "another start time is another process");
    }
}
