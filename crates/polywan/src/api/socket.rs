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

/// The private directory a socket is staged in, next to its path, named
/// after the process.
const STAGING: &str = ".polywan-staging-";
/// The socket's name in the staging directory.
const STAGED: &str = "s";

/// The most that staging adds to the path of a socket's directory: the
/// staging directory of the largest process id and the staged socket
/// (FR-API-1: the staged path must fit `sun_path` too).
pub const STAGING_SUFFIX_MAX: usize = 1 + STAGING.len() + (u32::MAX.ilog10() + 1) as usize + 1 + STAGED.len();

fn staging(parent: &Path) -> PathBuf {
    parent.join(format!("{STAGING}{}", std::process::id()))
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

/// The private directory replaced sockets are kept in, next to their path.
const ASIDE: &str = ".polywan-previous-";

fn aside_dir(parent: &Path) -> PathBuf {
    parent.join(format!("{ASIDE}{}", std::process::id()))
}

/// A bound socket, published at its path.
pub struct Bound {
    pub listener: std::os::unix::net::UnixListener,
    pub published: Published,
    /// The socket it replaced while serving it, with `keep_previous`.
    pub previous: Option<Previous>,
}

/// Binds the listener of `path` with `access` (FR-API-1). `known` lists the
/// sockets this instance or the record identifies as PolyWAN's; with
/// `keep_previous`, one of them found at the path is kept aside
/// ([`restore`], [`release`]).
pub fn bind(path: &Path, access: Access, known: &[Published], keep_previous: bool) -> io::Result<Bound> {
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
    let current = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
        Ok(m) => {
            let ours = known
                .iter()
                .find(|k| m.file_type().is_socket() && k.path == path && k.dev == m.dev() && k.ino == m.ino());
            match ours {
                Some(k) => Some(k.clone()),
                // `AlreadyExists` marks it: the start is refused (§9, 78).
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "{} is occupied by an object PolyWAN cannot identify as its own; remove it if it is a stale socket (FR-API-1)",
                            path.display()
                        ),
                    ));
                }
            }
        }
    };
    let staging = staging(parent);
    // A leftover of this process id (a crash) is root's and private.
    let _ = fs::remove_dir_all(&staging);
    fs::DirBuilder::new().mode(0o700).create(&staging)?;
    let mut previous = None;
    let result = (|| {
        let staged = staging.join(STAGED);
        let listener = std::os::unix::net::UnixListener::bind(&staged)?;
        apply_access(&staged, access)?;
        if let (true, Some(old)) = (keep_previous, current) {
            previous = Some(keep_aside(parent, old)?);
        }
        crate::test_hooks::step(format!("api: publish {}", path.display())).map_err(io::Error::other)?;
        fs::rename(&staged, path)?;
        let m = fs::symlink_metadata(path)?;
        Ok(Bound {
            listener,
            published: Published {
                path: path.to_owned(),
                dev: m.dev(),
                ino: m.ino(),
            },
            previous: None,
        })
    })();
    // The staged socket is left there when a step after the bind failed.
    let _ = fs::remove_dir_all(&staging);
    match result {
        Ok(b) => Ok(Bound { previous, ..b }),
        Err(e) => {
            if let Some(p) = previous {
                release(p);
            }
            Err(e)
        }
    }
}

/// A second link to the socket `old`, revalidated by device and inode.
fn keep_aside(parent: &Path, old: Published) -> io::Result<Previous> {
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
/// `replacement` (a rolled back reload); otherwise forgets it.
pub fn restore(previous: Previous, replacement: &Published) {
    let holds = fs::symlink_metadata(&previous.published.path)
        .is_ok_and(|m| m.file_type().is_socket() && (m.dev(), m.ino()) == (replacement.dev, replacement.ino));
    if holds && fs::rename(&previous.aside, &previous.published.path).is_ok() {
        remove_aside_dir(&previous.aside);
        return;
    }
    release(previous);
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
/// clients of `client_gid` (every local process without one).
fn search(mode: u32, gid: u32, client_gid: Option<u32>) -> Search {
    if mode & 0o001 != 0 {
        return Search::Allowed;
    }
    let Some(client) = client_gid else {
        return Search::Refused;
    };
    match (mode & 0o010 != 0, gid == client) {
        // With an ACL, the group class is its mask: nothing grants more.
        (false, _) => Search::Refused,
        (true, true) => Search::Allowed,
        (true, false) => Search::Uncertain,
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
        // own group; an ACL can grant no more than that class.
        assert_eq!(search(0o750, 5, Some(5)), Allowed);
        assert_eq!(search(0o700, 5, Some(5)), Refused);
        assert_eq!(search(0o700, 0, Some(5)), Refused);
        assert_eq!(search(0o750, 0, Some(5)), Uncertain);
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
        let staged = staging(parent).join(STAGED);
        assert!(staged.as_os_str().len() <= parent.as_os_str().len() + STAGING_SUFFIX_MAX);
    }
}
