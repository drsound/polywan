//! Unix sockets of the API (SPEC.md FR-API-1): set up without a transiently
//! permissive socket, published by rename, never over a foreign object.
//!
//! A socket is bound in a private staging directory next to its path, given
//! its final owner, group and mode there, then renamed into place. An
//! existing object at the path is replaced only if it is a socket that this
//! instance published or that the protected record of published sockets
//! (in the runtime directory, root-only) identifies by device and inode;
//! anything else, including a symbolic link, is refused and left alone.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::checks;

/// A socket that PolyWAN published.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Published {
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
}

/// The record of published sockets, in the runtime directory.
#[derive(Clone, Debug)]
pub struct Record {
    file: PathBuf,
}

const RECORD: &str = "sockets.json";

impl Record {
    pub fn new(runtime_dir: &Path) -> Record {
        Record {
            file: runtime_dir.join(RECORD),
        }
    }

    /// The published sockets; a record that is not a root-owned regular
    /// file without group or other permissions is no evidence.
    pub fn read(&self) -> Vec<Published> {
        let Ok(m) = fs::symlink_metadata(&self.file) else {
            return Vec::new();
        };
        if !m.is_file() || m.uid() != 0 || m.mode() & 0o077 != 0 {
            return Vec::new();
        }
        fs::read(&self.file)
            .ok()
            .and_then(|t| serde_json::from_slice(&t).ok())
            .unwrap_or_default()
    }

    pub fn write(&self, sockets: &[Published]) -> io::Result<()> {
        let text = serde_json::to_vec(sockets).map_err(io::Error::other)?;
        // Mode 0600, as every file written atomically.
        crate::state::write_atomic(&self.file, &text).map_err(io::Error::other)
    }
}

/// Who may connect: mode 0660 with a group, or 0666 for everyone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub gid: Option<u32>,
}

impl Access {
    pub fn mode(self) -> u32 {
        if self.gid.is_some() { 0o660 } else { 0o666 }
    }
}

/// The private directory sockets are staged in, next to their path, named
/// after the process.
const STAGING: &str = ".polywan-staging-";
/// The longest name of a staged socket in the staging directory: one
/// character per role ([`stage`]'s `slot`).
const STAGED_MAX: usize = 1;

/// The most that staging adds to the path of a socket's directory: the
/// staging directory of the largest process id and the staged socket
/// (FR-API-1: the staged path must fit `sun_path` too).
pub const STAGING_SUFFIX_MAX: usize = 1 + STAGING.len() + (u32::MAX.ilog10() + 1) as usize + 1 + STAGED_MAX;

fn staging(parent: &Path) -> PathBuf {
    parent.join(format!("{STAGING}{}", std::process::id()))
}

/// The private directory replaced sockets are kept in, next to their path.
const ASIDE: &str = ".polywan-previous-";

fn aside_dir(parent: &Path) -> PathBuf {
    parent.join(format!("{ASIDE}{}", std::process::id()))
}

/// Removes the staging and aside directories that processes no longer
/// running left in `parent` (a crash): root's, private, never served.
fn sweep(parent: &Path) {
    let Ok(dir) = fs::read_dir(parent) else { return };
    for e in dir.flatten() {
        let name = e.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|n| n.strip_prefix(STAGING).or_else(|| n.strip_prefix(ASIDE)))
            .and_then(|p| p.parse::<u32>().ok())
        else {
            continue;
        };
        if pid != std::process::id() && !Path::new(&format!("/proc/{pid}")).exists() {
            let _ = fs::remove_dir_all(e.path());
        }
    }
}

/// Gives a socket its owner, group and mode (FR-API-1).
pub fn apply_access(path: &Path, access: Access) -> io::Result<()> {
    std::os::unix::fs::chown(path, Some(0), Some(access.gid.unwrap_or(0)))?;
    fs::set_permissions(path, fs::Permissions::from_mode(access.mode()))
}

/// A socket file this instance replaced on reload, kept by a second link
/// in a private directory next to its path until the reload commits, so
/// that a failure can put it back (FR-API-1).
#[derive(Debug)]
pub struct Previous {
    aside: PathBuf,
    published: Published,
}

/// A socket bound in its staging directory with its final owner, group and
/// mode, not published yet.
#[derive(Debug)]
pub struct Staged {
    pub listener: std::os::unix::net::UnixListener,
    staged: PathBuf,
    /// The path with the staged socket's device and inode, which the
    /// rename keeps: recorded before the publication, so that a crash
    /// after it leaves an identified socket (FR-API-1).
    pub published: Published,
    /// The identified socket at the path when it was staged, if any.
    current: Option<Published>,
}

/// Stages the listener of `path` with `access` (FR-API-1) under the name
/// `slot` (one character, distinct per socket of a directory). `known`
/// lists the sockets this instance or the record identifies as PolyWAN's;
/// any other object at the path refuses it.
pub fn stage(path: &Path, access: Access, known: &[Published], slot: char) -> io::Result<Staged> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other(format!("{}: no parent directory", path.display())))?;
    // The directory must be root's alone, also through symbolic links.
    let trust = checks::ownership(parent, "api socket directory");
    if let Some(e) = trust.errors().first() {
        return Err(io::Error::other(e.clone()));
    }
    // FR-API-1: the intended clients must reach it.
    match traversal(parent, access) {
        Traversal::Refused(why) => return Err(io::Error::other(why)),
        Traversal::Uncertain(why) => tracing::warn!("{}: {why}", path.display()),
        Traversal::Allowed => {}
    }
    let current = identified(path, known)?;
    sweep(parent);
    let staging = staging(parent);
    match fs::DirBuilder::new().mode(0o700).create(&staging) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let staged = staging.join(slot.to_string());
    let _ = fs::remove_file(&staged);
    let bound = (|| {
        let listener = std::os::unix::net::UnixListener::bind(&staged)?;
        apply_access(&staged, access)?;
        let m = fs::symlink_metadata(&staged)?;
        Ok(Staged {
            listener,
            staged: staged.clone(),
            published: Published {
                path: path.to_owned(),
                dev: m.dev(),
                ino: m.ino(),
            },
            current: current.clone(),
        })
    })();
    if bound.is_err() {
        let _ = fs::remove_file(&staged);
        let _ = fs::remove_dir(&staging);
    }
    bound
}

/// The socket at `path` that `known` identifies; `None` when the path is
/// free; any other object is an error, `AlreadyExists` marking it (the
/// start is refused, §9, 78).
fn identified(path: &Path, known: &[Published]) -> io::Result<Option<Published>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
        Ok(m) => known
            .iter()
            .find(|k| m.file_type().is_socket() && k.path == path && (k.dev, k.ino) == (m.dev(), m.ino()))
            .map(|k| Some(k.clone()))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "{} is occupied by an object PolyWAN cannot identify as its own; remove it if it is a stale socket (FR-API-1)",
                        path.display()
                    ),
                )
            }),
    }
}

/// Publishes a staged socket by rename (FR-API-1), once the path still
/// holds what it held when staged; with `keep_previous`, the socket it
/// replaces is kept aside ([`restore`], [`release`]). A failure discards
/// the staged socket.
pub fn publish(
    s: Staged,
    keep_previous: bool,
) -> io::Result<(std::os::unix::net::UnixListener, Published, Option<Previous>)> {
    let path = s.published.path.clone();
    let result = (|| {
        let now = identified(&path, s.current.as_slice())?;
        let previous = match (keep_previous, now) {
            (true, Some(old)) => Some(keep_aside(old)?),
            _ => None,
        };
        let renamed = crate::test_hooks::step(format!("api: publish {}", path.display()))
            .map_err(io::Error::other)
            .and_then(|()| fs::rename(&s.staged, &path));
        match renamed {
            Ok(()) => Ok(previous),
            Err(e) => {
                if let Some(p) = previous {
                    release(p);
                }
                Err(e)
            }
        }
    })();
    remove_staging(&s.staged);
    result.map(|previous| (s.listener, s.published, previous))
}

/// Removes a staged socket that is not published.
pub fn discard(s: Staged) {
    remove_staging(&s.staged);
}

/// The staged socket, if still there, and its directory once empty.
fn remove_staging(staged: &Path) {
    let _ = fs::remove_file(staged);
    if let Some(dir) = staged.parent() {
        let _ = fs::remove_dir(dir);
    }
}

/// A second link to the socket `old`, revalidated by device and inode.
fn keep_aside(old: Published) -> io::Result<Previous> {
    let parent = old
        .path
        .parent()
        .ok_or_else(|| io::Error::other(format!("{}: no parent directory", old.path.display())))?;
    let dir = aside_dir(parent);
    match fs::DirBuilder::new().mode(0o700).create(&dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let name = old
        .path
        .file_name()
        .ok_or_else(|| io::Error::other(format!("{}: no file name", old.path.display())))?;
    let aside = dir.join(name);
    let _ = fs::remove_file(&aside);
    fs::hard_link(&old.path, &aside)?;
    let m = fs::symlink_metadata(&aside)?;
    if (m.dev(), m.ino()) != (old.dev, old.ino) {
        let _ = fs::remove_file(&aside);
        return Err(io::Error::other(format!(
            "{} changed while it was being replaced",
            old.path.display()
        )));
    }
    Ok(Previous { aside, published: old })
}

/// Puts a replaced socket back at its path while the path still holds
/// `replacement` (a failed commit); a path that holds something else
/// (replaced by the administrator) is left alone and the socket forgotten.
/// `false` when the rename failed: the replacement stays at the path, to
/// be recorded, and the second link is kept.
pub fn restore(previous: Previous, replacement: &Published) -> bool {
    let holds = fs::symlink_metadata(&previous.published.path)
        .is_ok_and(|m| m.file_type().is_socket() && (m.dev(), m.ino()) == (replacement.dev, replacement.ino));
    if !holds {
        release(previous);
        return true;
    }
    match fs::rename(&previous.aside, &previous.published.path) {
        Ok(()) => {
            remove_aside_dir(&previous.aside);
            true
        }
        Err(e) => {
            tracing::error!(
                "putting the API socket {} back failed ({e}): the replacement stays there, recorded, and the socket in service is kept at {}; restart PolyWAN",
                previous.published.path.display(),
                previous.aside.display()
            );
            false
        }
    }
}

/// Forgets a replaced socket (a committed reload): its second link goes.
pub fn release(previous: Previous) {
    let _ = fs::remove_file(&previous.aside);
    remove_aside_dir(&previous.aside);
}

fn remove_aside_dir(aside: &Path) {
    if let Some(dir) = aside.parent() {
        let _ = fs::remove_dir(dir);
    }
}

/// Whether the intended clients can reach a socket in `dir` (FR-API-1):
/// every directory traversed must be searchable by others, or, for a
/// socket of a group, by that group. Only what the mode bits prove is
/// refused: a directory whose group class allows the search for another
/// group may still allow it to this one through an ACL.
#[derive(Debug, PartialEq, Eq)]
pub enum Traversal {
    Allowed,
    Uncertain(String),
    Refused(String),
}

pub fn traversal(dir: &Path, access: Access) -> Traversal {
    let Ok(dirs) = checks::traversed_directories(dir) else {
        // The ownership check reports a path that cannot be resolved.
        return Traversal::Allowed;
    };
    let who = || match access.gid {
        None => "local processes".to_owned(),
        Some(g) => match nix::unistd::Group::from_gid(nix::unistd::Gid::from_raw(g)) {
            Ok(Some(group)) => format!("members of group {}", group.name),
            _ => format!("members of group {g}"),
        },
    };
    let mut uncertain = None;
    for d in dirs {
        let Ok(m) = fs::metadata(&d) else { continue };
        match search(m.mode(), m.gid(), access.gid) {
            Search::Allowed => {}
            Search::Refused => {
                return Traversal::Refused(format!(
                    "Allow the search of {} (chmod o+x {}), or choose a socket path in another directory. Why: {} cannot reach the socket, since the directory's mode {:o} does not let them search it (FR-API-1)",
                    d.display(),
                    d.display(),
                    who(),
                    m.mode() & 0o7777
                ));
            }
            Search::Uncertain => {
                uncertain.get_or_insert(format!(
                    "{} may not reach the socket: the directory {} lets only its own group search it (mode {:o}), unless an ACL allows them",
                    who(),
                    d.display(),
                    m.mode() & 0o7777
                ));
            }
        }
    }
    uncertain.map_or(Traversal::Allowed, Traversal::Uncertain)
}

/// Whether one directory may be searched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Search {
    Allowed,
    Uncertain,
    Refused,
}

/// [`Search`] of one directory with `mode` and group `gid`, for the
/// clients of `client_gid` (every local process without one). A process
/// in the directory's group gets the group class, never the others'. ACLs
/// are not read (no dependency offers them): with one, the group class is
/// its mask, so the refusals hold, while an entry denying the search
/// beyond what the mode bits show is not seen (documented).
fn search(mode: u32, gid: u32, client_gid: Option<u32>) -> Search {
    let (group, other) = (mode & 0o010 != 0, mode & 0o001 != 0);
    match client_gid {
        Some(client) if client == gid => {
            if group {
                Search::Allowed
            } else {
                Search::Refused
            }
        }
        // Another group: a named entry of an ACL may grant it.
        Some(_) if !other && group => Search::Uncertain,
        // Every local process: the directory's group's members get the
        // group class.
        None if other && !group => Search::Uncertain,
        _ if other => Search::Allowed,
        _ => Search::Refused,
    }
}

/// Removes a published socket if its path still holds it (FR-API-1).
pub fn unpublish(p: &Published) {
    if let Ok(m) = fs::symlink_metadata(&p.path)
        && m.file_type().is_socket()
        && m.dev() == p.dev
        && m.ino() == p.ino
    {
        let _ = fs::remove_file(&p.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_follows_the_mode_bits() {
        use Search::{Allowed, Refused, Uncertain};
        // Others may search: everyone reaches it.
        assert_eq!(search(0o755, 0, None), Allowed);
        assert_eq!(search(0o711, 0, Some(5)), Allowed);
        // The status socket for every local process needs others' search.
        assert_eq!(search(0o750, 5, None), Refused);
        // A group's socket: the group class decides for the directory's
        // own group, whatever the others' bits; an ACL can grant no more
        // than that class.
        assert_eq!(search(0o750, 5, Some(5)), Allowed);
        assert_eq!(search(0o701, 5, Some(5)), Refused);
        assert_eq!(search(0o700, 5, Some(5)), Refused);
        assert_eq!(search(0o700, 0, Some(5)), Refused);
        assert_eq!(search(0o750, 0, Some(5)), Uncertain);
        // Every local process: the members of a group other than root's
        // get its class.
        assert_eq!(search(0o711, 0, None), Allowed);
        assert_eq!(search(0o701, 0, None), Uncertain);
        assert_eq!(search(0o701, 4, None), Uncertain);
    }

    #[test]
    fn access_modes() {
        assert_eq!(Access { gid: Some(5) }.mode(), 0o660);
        assert_eq!(Access { gid: None }.mode(), 0o666);
    }

    #[test]
    fn staging_suffix_bound() {
        assert_eq!(STAGING_SUFFIX_MAX, "/.polywan-staging-4294967295/s".len());
        let parent = Path::new("/run/polywan");
        let staged = staging(parent).join("c");
        assert!(staged.as_os_str().len() <= parent.as_os_str().len() + STAGING_SUFFIX_MAX);
    }
}
