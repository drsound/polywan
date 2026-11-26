//! The framing of every state file (SPEC.md IMPL-5, "Formats"): one ASCII
//! header line `polywan KIND MAJOR FORMAT`, then the JSON body. The header
//! is read before the body, so that a file of another kind, major version
//! or format is recognised before it is decoded, whatever the body's
//! encoding; a 2.0 file, a bare JSON object, has no header.
//!
//! Files are read as root from a directory that FR-CFG-5 keeps root-owned:
//! never through a symbolic link, only regular files of the daemon's user
//! that others cannot write, and never beyond a bound per kind.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;

/// The major version whose formats this release reads and writes.
pub const MAJOR: u32 = 2;

/// The kinds of state files (IMPL-5, §12.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Manifest,
    Window,
    Overlays,
    Drain,
    Email,
    Run,
    Health,
    /// The runtime record of the state directory's path (IMPL-5).
    StateDir,
    /// The attachment record, whose entries also hold the launches (§12.5).
    Attachment,
    /// The runtime directory's clock record (FR-OFL-3's pppd reader).
    Clock,
    /// The runtime directory's record of the portal-login windows whose
    /// connections are still to be swept (FR-KS-4).
    Portal,
    /// The runtime directory's record of the local addresses' holders
    /// (FR-DISC-2).
    Holders,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Kind; 12] = [
        Kind::Manifest,
        Kind::Window,
        Kind::Overlays,
        Kind::Drain,
        Kind::Email,
        Kind::Run,
        Kind::Health,
        Kind::StateDir,
        Kind::Attachment,
        Kind::Clock,
        Kind::Portal,
        Kind::Holders,
    ];

    pub fn word(self) -> &'static str {
        match self {
            Kind::Manifest => "manifest",
            Kind::Window => "window",
            Kind::Overlays => "overlays",
            Kind::Drain => "drain",
            Kind::Email => "email",
            Kind::Run => "run",
            Kind::Health => "health",
            Kind::StateDir => "state-dir",
            Kind::Attachment => "attachment",
            Kind::Clock => "clock",
            Kind::Portal => "portal",
            Kind::Holders => "holders",
        }
    }

    /// This release's format of the kind.
    pub fn format(self) -> u32 {
        1
    }

    /// The largest file of the kind that is read; a longer one is corrupt.
    /// The email state's bound is FR-MAIL-5's (its messages plus 1 MiB).
    pub fn bound(self) -> u64 {
        const KIB: u64 = 1024;
        match self {
            // The overlay record: 16 overlays of up to 1,024 prefixes
            // (FR-KS-12).
            Kind::Manifest | Kind::Health | Kind::Overlays => 1024 * KIB,
            // The attachment record: up to 4096 attachments (FR-GRP-1),
            // each with its path and a launch's data (FR-GRP-5); a user's
            // application paths reach about 4.3 KiB (unit names, slices
            // nested at most 16 deep), an entry about 5 KiB (M1).
            Kind::Attachment => 32 * 1024 * KIB,
            Kind::Email => crate::mail::WAITING_BYTES as u64 + 1024 * KIB,
            _ => 64 * KIB,
        }
    }

    pub(crate) fn header(self, format: u32) -> String {
        format!("polywan {} {MAJOR} {format}\n", self.word())
    }
}

/// Why a state file cannot be used.
#[derive(Debug)]
pub enum Problem {
    /// Opening or reading failed (other than a missing file).
    Io(io::Error),
    /// Not a file of this kind and major version: no PolyWAN header,
    /// another kind or another major version (a 2.0 file has no header).
    /// A manifest is then unrecognised (IMPL-6); a data file has another
    /// format than this release's and is discarded (IMPL-5).
    Foreign(String),
    /// Not a file PolyWAN can trust: a symbolic link, not a regular file
    /// of the daemon's user, writable by group or others, or longer than
    /// the kind's bound.
    Untrusted(String),
    /// A file of this kind and major version, of a format this release
    /// does not read (IMPL-5: data files are then discarded, a later
    /// manifest is a downgrade).
    Format(u32),
    /// The body does not decode, or fails validation.
    Corrupt(String),
}

#[derive(Debug)]
pub struct StateError {
    pub path: PathBuf,
    pub problem: Problem,
}

impl StateError {
    pub fn new(path: &Path, problem: Problem) -> StateError {
        StateError {
            path: path.to_owned(),
            problem,
        }
    }

    pub fn corrupt(path: &Path, message: impl Into<String>) -> StateError {
        StateError::new(path, Problem::Corrupt(message.into()))
    }

    fn io(path: &Path) -> impl FnOnce(io::Error) -> StateError + '_ {
        move |e| StateError::new(path, Problem::Io(e))
    }
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let p = self.path.display();
        match &self.problem {
            Problem::Io(e) => write!(f, "{p}: {e}"),
            Problem::Foreign(m) => write!(f, "{p}: not recognised: {m}"),
            Problem::Untrusted(m) => write!(f, "{p}: not trusted: {m}"),
            Problem::Format(n) => write!(f, "{p}: format {n}, which this release does not read"),
            Problem::Corrupt(m) => write!(f, "{p}: corrupt: {m}"),
        }
    }
}

impl std::error::Error for StateError {}

/// A file read and its header checked: its format and its body.
pub struct Framed {
    pub format: u32,
    pub body: Vec<u8>,
}

impl Framed {
    /// Decodes the body.
    pub fn decode<T: DeserializeOwned>(&self, path: &Path) -> Result<T, StateError> {
        serde_json::from_slice(&self.body).map_err(|e| StateError::corrupt(path, e.to_string()))
    }
}

/// Reads a state file of `kind`: `None` when it does not exist. The
/// format is the caller's to compare.
pub fn read(path: &Path, kind: Kind) -> Result<Option<Framed>, StateError> {
    match read_trusted(path, kind)? {
        None => Ok(None),
        Some(text) => frame(path, kind, text).map(Some).map_err(|(e, _)| e),
    }
}

/// Reads a trusted file of `kind`, unframed: never through a symbolic
/// link, a regular file of the daemon's user that others cannot write,
/// within the kind's bound.
pub(super) fn read_trusted(path: &Path, kind: Kind) -> Result<Option<Vec<u8>>, StateError> {
    read_bounded(path, kind.bound())
}

/// Reads a trusted file of at most `bound` bytes, as [`read_trusted`]: the
/// state files, and the configuration files of other software that
/// PolyWAN inspects (design note 9 D11).
pub fn read_bounded(path: &Path, bound: u64) -> Result<Option<Vec<u8>>, StateError> {
    Ok(read_bounded_with(path, bound)?.map(|(text, _)| text))
}

/// [`read_bounded`] with the file's metadata, read from the descriptor the
/// text came from.
pub fn read_bounded_with(path: &Path, bound: u64) -> Result<Option<(Vec<u8>, std::fs::Metadata)>, StateError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    // Only a regular file is opened: opening a device node can act (a
    // watchdog armed, a terminal acquired; security review 11a 3c, M1).
    // The descriptor's checks below hold against a replacement meanwhile:
    // a symbolic link fails to open, and only root can link or create a
    // device node where this one was.
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(StateError::new(path, Problem::Untrusted("a symbolic link".into())));
        }
        Ok(m) if !m.is_file() => {
            return Err(StateError::new(path, Problem::Untrusted("not a regular file".into())));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(StateError::new(path, Problem::Io(e))),
    }
    let file = match OpenOptions::new()
        .read(true)
        // O_NONBLOCK: opening a FIFO must not wait for a writer before the
        // descriptor's type is checked; O_NOCTTY: a terminal never becomes
        // the daemon's.
        .custom_flags(
            (nix::fcntl::OFlag::O_NOFOLLOW
                | nix::fcntl::OFlag::O_CLOEXEC
                | nix::fcntl::OFlag::O_NONBLOCK
                | nix::fcntl::OFlag::O_NOCTTY)
                .bits(),
        )
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        // ELOOP: the last component is a symbolic link.
        Err(e) if e.raw_os_error() == Some(nix::libc::ELOOP) => {
            return Err(StateError::new(path, Problem::Untrusted("a symbolic link".into())));
        }
        Err(e) => return Err(StateError::new(path, Problem::Io(e))),
    };
    let m = file.metadata().map_err(StateError::io(path))?;
    let untrusted = |m: String| Err(StateError::new(path, Problem::Untrusted(m)));
    if !m.is_file() {
        return untrusted("not a regular file".into());
    }
    if m.uid() != nix::unistd::geteuid().as_raw() {
        return untrusted(format!("owned by uid {}, not by the daemon's user", m.uid()));
    }
    if m.mode() & 0o022 != 0 {
        return untrusted("writable by group or others".into());
    }
    let mut text = Vec::new();
    file.take(bound + 1)
        .read_to_end(&mut text)
        .map_err(StateError::io(path))?;
    if text.len() as u64 > bound {
        return untrusted(format!("longer than {bound} bytes"));
    }
    Ok(Some((text, m)))
}

/// Checks the header of a file of `kind`. A file without this kind's and
/// major version's header is [`Problem::Foreign`], returned with its body
/// as far as it can be told: what follows a PolyWAN header, the whole
/// file without one.
pub(crate) fn frame(path: &Path, kind: Kind, mut text: Vec<u8>) -> Result<Framed, (StateError, Vec<u8>)> {
    let foreign = |m: String, body: Vec<u8>| Err((StateError::new(path, Problem::Foreign(m)), body));
    // The header is short: a first line beyond 64 bytes is none.
    let header = text.iter().take(64).position(|b| *b == b'\n').and_then(|end| {
        let words: Vec<&str> = std::str::from_utf8(&text[..end]).ok()?.split(' ').collect();
        let number = |s: &str| s.parse::<u32>().ok().filter(|n| n.to_string() == s);
        match words[..] {
            ["polywan", word, major, format] => Some((end, word.to_owned(), number(major)?, number(format)?)),
            _ => None,
        }
    });
    let Some((end, word, major, format)) = header else {
        return foreign("no PolyWAN header".into(), text);
    };
    let body = text.split_off(end + 1);
    if word != kind.word() {
        return foreign(format!("a {word} file, not a {} file", kind.word()), body);
    }
    if major != MAJOR {
        return foreign(format!("written by PolyWAN {major}, not by PolyWAN {MAJOR}"), body);
    }
    Ok(Framed { format, body })
}

/// Reads a file of this release's format of `kind`; another format is
/// [`Problem::Format`].
pub fn read_current<T: DeserializeOwned>(path: &Path, kind: Kind) -> Result<Option<T>, StateError> {
    match read(path, kind)? {
        None => Ok(None),
        Some(f) if f.format != kind.format() => Err(StateError::new(path, Problem::Format(f.format))),
        Some(f) => f.decode(path).map(Some),
    }
}

/// Writes `value` as a file of this release's format of `kind`,
/// atomically.
pub fn write<T: Serialize>(path: &Path, kind: Kind, value: &T) -> Result<(), StateError> {
    let body = serde_json::to_vec_pretty(value).map_err(|e| StateError::corrupt(path, e.to_string()))?;
    write_body(path, kind, &body)
}

/// Writes an already serialised `body` as a file of this release's format
/// of `kind`, atomically (the email state's writer serialises before
/// handing the body to its thread).
pub fn write_body(path: &Path, kind: Kind, body: &[u8]) -> Result<(), StateError> {
    let mut text = kind.header(kind.format()).into_bytes();
    text.extend_from_slice(body);
    text.push(b'\n');
    // Never a file that the reader refuses: the previous one stays.
    if text.len() as u64 > kind.bound() {
        return Err(StateError::new(
            path,
            Problem::Untrusted(format!("would be longer than {} bytes; not written", kind.bound())),
        ));
    }
    write_atomic(path, &text)
}

/// Writes a file atomically: temporary file, fsync, rename, fsync of the
/// directory (IMPL-5). The temporary file is always a new one, created
/// with mode 0600 (the umask can only remove bits) without following a
/// symbolic link: the state directory may be readable by others (an
/// existing one keeps its mode), and a file left behind could be open
/// elsewhere.
pub fn write_atomic(path: &Path, content: &[u8]) -> Result<(), StateError> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = path.with_extension("tmp");
    if let Err(e) = fs::remove_file(&tmp)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(StateError::io(&tmp)(e));
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(StateError::io(&tmp))?;
    f.write_all(content).map_err(StateError::io(&tmp))?;
    f.sync_all().map_err(StateError::io(&tmp))?;
    drop(f);
    fs::rename(&tmp, path).map_err(StateError::io(path))?;
    sync_dir(dir)
}

/// Makes a directory's entries durable (a rename or a removal in it).
pub fn sync_dir(dir: &Path) -> Result<(), StateError> {
    File::open(dir).and_then(|d| d.sync_all()).map_err(StateError::io(dir))
}

/// Removes a file; a missing one is no error.
pub fn remove(path: &Path) -> Result<(), StateError> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(StateError::new(path, Problem::Io(e))),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tempdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("polywan-file-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn problem(r: Result<Option<Framed>, StateError>) -> String {
        match r {
            Err(e) => match e.problem {
                Problem::Foreign(m) => format!("foreign: {m}"),
                Problem::Untrusted(m) => format!("untrusted: {m}"),
                Problem::Format(n) => format!("format {n}"),
                Problem::Corrupt(m) => format!("corrupt: {m}"),
                Problem::Io(e) => format!("io: {e}"),
            },
            Ok(None) => "missing".into(),
            Ok(Some(f)) => format!("format {} body {}", f.format, String::from_utf8_lossy(&f.body)),
        }
    }

    #[test]
    fn headers_are_recognised_before_the_body() {
        let d = tempdir("headers");
        let p = d.join("f");
        let case = |text: &str| {
            fs::write(&p, text).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
            problem(read(&p, Kind::Manifest))
        };
        assert_eq!(problem(read(&d.join("none"), Kind::Manifest)), "missing");
        assert_eq!(case("polywan manifest 2 1\n{}"), "format 1 body {}");
        assert_eq!(case("polywan manifest 2 7\n\x00binary"), "format 7 body \x00binary");
        for (text, why) in [
            ("{\"version\": 1}\n", "no PolyWAN header"),
            ("{\"version\": 1}", "no PolyWAN header"),
            ("polywan manifest 2\n{}", "no PolyWAN header"),
            ("polywan manifest 2 01\n{}", "no PolyWAN header"),
            ("polywan manifest 2 -1\n{}", "no PolyWAN header"),
            ("polywan  manifest 2 1\n{}", "no PolyWAN header"),
            ("PolyWAN manifest 2 1\n{}", "no PolyWAN header"),
            ("polywan drain 2 1\n{}", "a drain file, not a manifest file"),
            ("polywan manifest 3 1\n{}", "written by PolyWAN 3, not by PolyWAN 2"),
        ] {
            assert_eq!(case(text), format!("foreign: {why}"), "{text:?}");
        }
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn only_trusted_regular_files_within_their_bound_are_read() {
        let d = tempdir("trust");
        let p = d.join("f");
        fs::write(&p, "polywan drain 2 1\n{}").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o620)).unwrap();
        assert_eq!(problem(read(&p, Kind::Drain)), "untrusted: writable by group or others");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read(&p, Kind::Drain).unwrap().is_some(), "readable by others is fine");
        let link = d.join("link");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert_eq!(problem(read(&link, Kind::Drain)), "untrusted: a symbolic link");
        assert_eq!(problem(read(&d, Kind::Drain)), "untrusted: not a regular file");
        let fifo = d.join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        assert_eq!(
            problem(read(&fifo, Kind::Drain)),
            "untrusted: not a regular file",
            "a FIFO without a writer does not block"
        );
        // A device node is never opened (security review 11a 3c, M1).
        assert_eq!(
            problem(read(Path::new("/dev/null"), Kind::Drain)),
            "untrusted: not a regular file"
        );
        let mut big = b"polywan drain 2 1\n".to_vec();
        big.resize(64 * 1024 + 1, b' ');
        fs::write(&p, &big).unwrap();
        assert_eq!(
            problem(read(&p, Kind::Drain)),
            format!("untrusted: longer than {} bytes", 64 * 1024)
        );
        big.pop();
        fs::write(&p, &big).unwrap();
        assert!(read(&p, Kind::Drain).unwrap().is_some(), "exactly the bound");
        // The writer never replaces a file with one the reader refuses
        // (Codex PK3-R1): the previous one stays.
        let before = fs::read(&p).unwrap();
        let long = vec!["x".repeat(1024); 64];
        assert_eq!(
            problem(write(&p, Kind::Drain, &long).map(|()| None::<Framed>)),
            format!("untrusted: would be longer than {} bytes; not written", 64 * 1024)
        );
        assert_eq!(fs::read(&p).unwrap(), before);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn written_files_read_back_and_other_formats_are_named() {
        let d = tempdir("write");
        let p = d.join("f");
        write(&p, Kind::Run, &vec![1, 2]).unwrap();
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(fs::read_to_string(&p).unwrap().starts_with("polywan run 2 1\n["));
        assert_eq!(read_current::<Vec<u8>>(&p, Kind::Run).unwrap(), Some(vec![1, 2]));
        fs::write(&p, "polywan run 2 2\n[1]").unwrap();
        assert!(matches!(
            read_current::<Vec<u8>>(&p, Kind::Run),
            Err(StateError {
                problem: Problem::Format(2),
                ..
            })
        ));
        fs::write(&p, "polywan run 2 1\n[1,").unwrap();
        assert!(matches!(
            read_current::<Vec<u8>>(&p, Kind::Run),
            Err(StateError {
                problem: Problem::Corrupt(_),
                ..
            })
        ));
        fs::remove_dir_all(&d).unwrap();
    }
}
