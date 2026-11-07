//! The state directory (SPEC.md §12.3): the manifest and the data files,
//! each a versioned file written atomically (IMPL-5), the runtime record of
//! the state directory's path, and the instance lock (IMPL-6).

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub mod data;
pub mod file;
pub mod manifest;

pub use data::{
    CHECKPOINT_MAX_AGE_MS, Checkpoint, ClockRecord, Data, DrainState, LastGateway, OverlayRecord, PathCheckpoint,
    Prefix, Reachability, RememberedOverlay, RunRecord, RunState, ServiceResult, StateDirRecord, WindowRecord,
};
pub use file::{Kind, Problem, StateError, write_atomic};
pub use manifest::{Forgotten, Manifest, ManifestConflict, Mode, NatHistory, PendingClear, RecordedStructure};

pub const MANIFEST: &str = "manifest.json";
pub const WINDOW: &str = "window.json";
pub const OVERLAYS: &str = "overlays.json";
pub const DRAIN: &str = "drain.json";
pub const CHECKPOINT: &str = "health.json";
pub const RUN: &str = "run.json";
pub const LOCK_PATH: &str = "/run/polywan/lock";
/// In the runtime directory, the lock's (IMPL-5).
pub const STATE_DIR_RECORD: &str = "state-dir";
/// Where PolyWAN pins its group programs' links (§12, FR-GRP-1).
pub const PIN_DIR: &str = "/sys/fs/bpf/polywan";

/// The state directory.
#[derive(Clone, Debug)]
pub struct StateDir {
    pub path: PathBuf,
}

impl StateDir {
    /// Creates the directory, and any missing parent, with mode 0700 (the
    /// umask can only remove bits). An existing directory keeps its mode:
    /// FR-CFG-5 already refused it if others can write it, and changing it
    /// would lock out of a directory like /var/lib whoever else uses it,
    /// after a mistyped `state_dir`.
    pub fn open(path: &Path) -> Result<StateDir, StateError> {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|e| StateError::new(path, Problem::Io(e)))?;
        Ok(StateDir { path: path.to_owned() })
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// The manifest, decoded and validated; any error means that this
    /// release does not recognise it (IMPL-6): it cannot be read, is not
    /// trusted, not a manifest of this major version, of a later format,
    /// or corrupt.
    pub fn manifest(&self) -> Result<Option<Manifest>, StateError> {
        let path = self.file(MANIFEST);
        match file::read(&path, Kind::Manifest)? {
            None => Ok(None),
            Some(framed) => Manifest::decode(&path, &framed).map(Some),
        }
    }

    /// Writes the manifest (write-ahead); its first write is preceded by
    /// the window record's creation, so that no crash leaves a manifest
    /// without one (IMPL-5).
    pub fn write_manifest(&self, m: &Manifest) -> Result<(), StateError> {
        let window = self.file(WINDOW);
        if !self.file(MANIFEST).exists() && fs::symlink_metadata(&window).is_err() {
            file::write(&window, Kind::Window, &WindowRecord::default())?;
        }
        file::write(&self.file(MANIFEST), Kind::Manifest, m)
    }

    /// The window record (FR-KS-10, IMPL-5).
    pub fn window(&self) -> Result<Data<WindowRecord>, StateError> {
        data::read(&self.file(WINDOW), Kind::Window)
    }

    /// Writes the window record before a bootstrap window opens.
    pub fn write_window(&self, w: &WindowRecord) -> Result<(), StateError> {
        file::write(&self.file(WINDOW), Kind::Window, w)
    }

    /// The overlay record (FR-KS-12, IMPL-5).
    pub fn overlays(&self) -> Result<Data<OverlayRecord>, StateError> {
        data::read(&self.file(OVERLAYS), Kind::Overlays)
    }

    pub fn write_overlays(&self, o: &OverlayRecord) -> Result<(), StateError> {
        file::write(&self.file(OVERLAYS), Kind::Overlays, o)
    }

    pub fn drain(&self) -> Result<Data<DrainState>, StateError> {
        data::read(&self.file(DRAIN), Kind::Drain)
    }

    pub fn write_drain(&self, d: &DrainState) -> Result<(), StateError> {
        file::write(&self.file(DRAIN), Kind::Drain, d)
    }

    pub fn checkpoint(&self) -> Result<Data<Checkpoint>, StateError> {
        data::read(&self.file(CHECKPOINT), Kind::Health)
    }

    pub fn write_checkpoint(&self, c: &Checkpoint) -> Result<(), StateError> {
        file::write(&self.file(CHECKPOINT), Kind::Health, c)
    }

    pub fn run_record(&self) -> Result<Data<RunRecord>, StateError> {
        data::read(&self.file(RUN), Kind::Run)
    }

    pub fn write_run_record(&self, r: &RunRecord) -> Result<(), StateError> {
        file::write(&self.file(RUN), Kind::Run, r)
    }

    /// Removes the run record and makes the removal durable.
    pub fn remove_run_record(&self) -> Result<(), StateError> {
        file::remove(&self.file(RUN))?;
        file::sync_dir(&self.path)
    }

    /// `run --reset-state`: discards the drain state and the health
    /// checkpoint; never the manifest or the window record (IMPL-6).
    pub fn reset(&self) -> Result<(), StateError> {
        file::remove(&self.file(DRAIN))?;
        self.remove_checkpoint()
    }

    /// Cleanup removes the checkpoint, so that the next start is cold, and
    /// keeps the drain state, the window record and the email state
    /// (FR-REC-4).
    pub fn remove_checkpoint(&self) -> Result<(), StateError> {
        file::remove(&self.file(CHECKPOINT))
    }

    /// Cleanup's last step (FR-REC-4).
    pub fn remove_manifest(&self) -> Result<(), StateError> {
        file::remove(&self.file(MANIFEST))
    }
}

/// IMPL-6's refusal of a manifest this release does not recognise: why,
/// and the clean-start procedure (callers prefix the code where their
/// output carries it).
pub fn unrecognised(e: &StateError) -> String {
    format!("the manifest is not recognised: {e}. {}", clean_start(&e.path))
}

/// [`unrecognised`] with its code, as the log and the commands' errors
/// carry it.
pub fn unrecognised_coded(e: &StateError) -> String {
    format!("{} {}", crate::doc::Code::StateUnrecognised.as_str(), unrecognised(e))
}

/// The clean-start procedure of IMPL-6, for a manifest this release does
/// not recognise.
pub fn clean_start(path: &Path) -> String {
    format!(
        "PolyWAN does not use, change or remove this file. To start clean: move {} out of the state directory, then {}",
        path.display(),
        clean_start_without_manifest()
    )
}

/// The rest of the procedure, which is the whole of it when the manifest
/// is missing (IMPL-6).
pub fn clean_start_without_manifest() -> &'static str {
    "run `polywan cleanup`, which without a manifest removes PolyWAN's tagged rules and routes in the configured ranges, the `inet polywan` table (in managed firewall mode) and PolyWAN's pinned group links (it cannot remove objects of other ranges or with another route protocol, left by a configuration whose structural settings differed, nor restore sysctls; a reboot clears all of these); then start PolyWAN (IMPL-6)"
}

/// The runtime directory: the instance lock's (IMPL-10).
pub fn runtime_dir(lock: &Path) -> &Path {
    lock.parent().unwrap_or(Path::new("/run/polywan"))
}

/// Writes the runtime record of the state directory this run uses
/// (IMPL-5), after the instance lock is taken.
pub fn write_state_dir_record(runtime_dir: &Path, state_dir: &Path) -> Result<(), StateError> {
    let record = StateDirRecord {
        state_dir: state_dir.to_owned(),
        pid: std::process::id(),
    };
    file::write(&runtime_dir.join(STATE_DIR_RECORD), Kind::StateDir, &record)
}

/// Removes the runtime record of the state directory.
pub fn remove_state_dir_record(runtime_dir: &Path) -> Result<(), StateError> {
    file::remove(&runtime_dir.join(STATE_DIR_RECORD))
}

/// The state directory a daemon recorded, with its process.
pub fn state_dir_record(runtime_dir: &Path) -> Result<Option<StateDirRecord>, StateError> {
    file::read_current(&runtime_dir.join(STATE_DIR_RECORD), Kind::StateDir)
}

/// Whether a group program's link is pinned (§12): any entry under
/// [`PIN_DIR`]. A directory that cannot be listed is an error, never
/// absence.
pub fn pins_exist(dir: &Path) -> io::Result<bool> {
    match fs::read_dir(dir) {
        Ok(mut entries) => Ok(entries.next().transpose()?.is_some()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// `/proc/sys/kernel/random/boot_id`.
pub fn boot_id() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim().to_owned())
}

/// `CLOCK_BOOTTIME` in milliseconds, from `/proc/uptime` (which reports it,
/// suspend included, with centisecond resolution); with the tests' shift
/// and injected suspend.
pub fn boottime_ms() -> io::Result<u64> {
    Ok(uptime_ms()? + crate::test_hooks::boottime_shift_ms() + crate::test_hooks::suspended_ms())
}

/// [`boottime_ms`] as the kernel reports it, without the tests' shift: the
/// clock of the processes' start times.
pub fn uptime_ms() -> io::Result<u64> {
    let text = fs::read_to_string("/proc/uptime")?;
    let secs = text.split_whitespace().next().unwrap_or("");
    let (int, frac) = secs.split_once('.').unwrap_or((secs, "0"));
    let int: u64 = int.parse().map_err(|_| io::Error::other("bad /proc/uptime"))?;
    let frac: u64 = format!("{frac:0<3}")[..3]
        .parse()
        .map_err(|_| io::Error::other("bad /proc/uptime"))?;
    Ok(int * 1000 + frac)
}

/// How long [`InstanceLock::acquire`] waits for a lock whose holder has
/// ended, which a process it forked keeps until its exec.
const LOCK_WAIT: Duration = Duration::from_secs(1);

/// The exclusive instance lock (IMPL-6), held while the value lives.
pub struct InstanceLock {
    _file: File,
}

impl InstanceLock {
    /// IMPL-6: the lock is a regular file of the daemon's user (root) with
    /// mode 0600, created so from the outset, never opened through a
    /// symbolic link, never replaced or unlinked. Its directory is created
    /// with mode 0755 when missing (IMPL-10).
    pub fn acquire(path: &Path) -> io::Result<InstanceLock> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

        if let Some(dir) = path.parent()
            && !dir.exists()
        {
            fs::DirBuilder::new().recursive(true).mode(0o755).create(dir)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .open(path)?;
        let m = file.metadata()?;
        if !m.is_file() || m.uid() != nix::unistd::geteuid().as_raw() || m.mode() & 0o077 != 0 {
            return Err(io::Error::other(format!(
                "{}: the instance lock must be a regular file owned by root with mode 0600 (IMPL-6)",
                path.display()
            )));
        }
        // A process that an instance forked shares the lock's open file
        // until its exec closes it (close-on-exec): an instance that has
        // just ended can leave the lock held, under the name of its gone
        // process, for tens of milliseconds under load (measured on 6.1:
        // up to 40 ms after the reap of a killed process that spawned
        // programs). While the holder is gone, the lock is waited for, up
        // to LOCK_WAIT; a live holder is refused at once.
        let deadline = Instant::now() + LOCK_WAIT;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(InstanceLock { _file: file }),
                Err(fs::TryLockError::WouldBlock) => {}
                Err(fs::TryLockError::Error(e)) => return Err(e),
            }
            // No holder listed any more: released since the try, tried
            // again. A listing that cannot be read keeps the refusal.
            let gone = holder_of(m.dev(), m.ino()).is_ok_and(|h| h.is_none_or(ended));
            if !gone || Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "{} is held by another instance (daemon, cleanup or offline forget)",
                        path.display()
                    ),
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The process holding the lock, if any, without taking it (taking it
    /// even for an instant would make a daemon starting meanwhile fail):
    /// from `/proc/locks`, which lists every `flock` with the process that
    /// took it, its device and inode. A missing lock file is not held.
    pub fn holder(path: &Path) -> io::Result<Option<u32>> {
        use std::os::unix::fs::MetadataExt;
        let m = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        holder_of(m.dev(), m.ino())
    }
}

/// The process of a granted `flock` on the inode, from `/proc/locks`.
fn holder_of(dev: u64, ino: u64) -> io::Result<Option<u32>> {
    Ok(flock_holder(&fs::read_to_string("/proc/locks")?, dev, ino))
}

/// Whether process `pid` has ended (and been reaped).
fn ended(pid: u32) -> bool {
    !Path::new(&format!("/proc/{pid}")).exists()
}

/// The process of a granted `flock` on the inode in `/proc/locks`: lines
/// such as `1: FLOCK  ADVISORY  WRITE 1234 fd:01:5678 0 EOF` (the process,
/// then the device as hexadecimal major and minor, `fs/locks.c`); waiters
/// (`->`) hold nothing.
fn flock_holder(locks: &str, dev: u64, ino: u64) -> Option<u32> {
    let wanted = format!(
        "{:02x}:{:02x}:{ino}",
        nix::sys::stat::major(dev),
        nix::sys::stat::minor(dev)
    );
    locks.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.get(1) == Some(&"FLOCK") && f.get(5) == Some(&wanted.as_str()))
            .then(|| f.get(4)?.parse().ok())
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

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

    fn tempdir() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "polywan-state-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn files_round_trip_atomically() {
        let dir = StateDir::open(&tempdir()).unwrap();
        let cfg = config::resolved(CONFIG);
        assert!(dir.manifest().unwrap().is_none());
        let mut m = Manifest::new(&cfg);
        m.record_sysctl("net/ipv4/ip_forward", "0", "1");
        m.record_sysctl("net/ipv4/ip_forward", "1", "1");
        dir.write_manifest(&m).unwrap();
        assert!(
            matches!(data::read::<WindowRecord>(&dir.file(WINDOW), Kind::Window), Ok(Data::Found(w)) if w == WindowRecord::default()),
            "the window record is created with the first manifest"
        );
        let back = dir.manifest().unwrap().unwrap();
        assert_eq!(back, m);
        assert_eq!(
            back.sysctl_baseline["net/ipv4/ip_forward"], "0",
            "the first baseline is kept"
        );
        let drain = DrainState::of(["b".to_owned()]);
        dir.write_drain(&drain).unwrap();
        assert!(matches!(dir.drain(), Ok(Data::Found(d)) if d == drain));
        assert!(!dir.path.join("drain.tmp").exists());
        dir.reset().unwrap();
        assert!(matches!(dir.drain(), Ok(Data::Missing)));
        assert!(dir.manifest().unwrap().is_some(), "reset never discards the manifest");
        assert!(dir.file(WINDOW).exists(), "nor the window record");
        fs::remove_dir_all(&dir.path).unwrap();
    }

    #[test]
    fn a_window_record_left_by_cleanup_is_kept() {
        let dir = StateDir::open(&tempdir()).unwrap();
        let kept = WindowRecord {
            boot_id: "b".into(),
            opened: [("wg0".to_owned(), 7)].into(),
        };
        file::write(&dir.file(WINDOW), Kind::Window, &kept).unwrap();
        dir.write_manifest(&Manifest::new(&config::resolved(CONFIG))).unwrap();
        assert!(matches!(data::read::<WindowRecord>(&dir.file(WINDOW), Kind::Window), Ok(Data::Found(w)) if w == kept));
        fs::remove_dir_all(&dir.path).unwrap();
    }

    #[test]
    fn open_creates_0700_and_leaves_an_existing_directory_alone() {
        use std::os::unix::fs::PermissionsExt;
        let base = tempdir();
        let new = base.join("a/b");
        StateDir::open(&new).unwrap();
        for d in [&base.join("a"), &new] {
            assert_eq!(
                fs::metadata(d).unwrap().permissions().mode() & 0o777,
                0o700,
                "{}",
                d.display()
            );
        }
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        StateDir::open(&base).unwrap();
        assert_eq!(fs::metadata(&base).unwrap().permissions().mode() & 0o777, 0o755);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_leftover_temporary_file_is_replaced_not_reused() {
        use std::io::{Seek, SeekFrom, Write};
        use std::os::unix::fs::PermissionsExt;
        let dir = StateDir::open(&tempdir()).unwrap();
        let tmp = dir.path.join("drain.tmp");
        fs::write(&tmp, "").unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o666)).unwrap();
        let mut held = OpenOptions::new().write(true).open(&tmp).unwrap();
        let drain = DrainState::of(["a".to_owned()]);
        dir.write_drain(&drain).unwrap();
        let mode = fs::metadata(dir.path.join(DRAIN)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        held.seek(SeekFrom::Start(0)).unwrap();
        held.write_all(b"forged").unwrap();
        assert!(
            matches!(dir.drain(), Ok(Data::Found(d)) if d == drain),
            "the held descriptor is not the published file"
        );
        fs::remove_dir_all(&dir.path).unwrap();
    }

    #[test]
    fn as47_unrecognised_manifests_are_never_interpreted() {
        let dir = StateDir::open(&tempdir()).unwrap();
        let path = dir.file(MANIFEST);
        let m = Manifest::new(&config::resolved(CONFIG));
        let body = serde_json::to_string(&m).unwrap();
        for (text, why) in [
            ("{\"version\": 1, \"uplinks\": []}\n".to_owned(), "no PolyWAN header"),
            (format!("polywan manifest 3 1\n{body}"), "PolyWAN 3"),
            (format!("polywan manifest 2 2\n{body}"), "format 2"),
            ("polywan manifest 2 1\n{".to_owned(), "corrupt"),
        ] {
            fs::write(&path, &text).unwrap();
            let e = dir.manifest().unwrap_err();
            assert!(e.to_string().contains(why), "{why}: {e}");
            assert_eq!(fs::read_to_string(&path).unwrap(), text, "left as it is");
        }
        fs::remove_dir_all(&dir.path).unwrap();
    }

    #[test]
    fn the_state_dir_record_round_trips() {
        let dir = tempdir();
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(state_dir_record(&dir).unwrap(), None);
        write_state_dir_record(&dir, Path::new("/var/lib/polywan")).unwrap();
        assert_eq!(
            state_dir_record(&dir).unwrap(),
            Some(StateDirRecord {
                state_dir: PathBuf::from("/var/lib/polywan"),
                pid: std::process::id(),
            })
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A holder that has ended while a process it forked keeps the lock's
    /// open file (the daemon's child until its exec; here `sleep` until it
    /// exits): the lock is taken once that process lets it go, within
    /// LOCK_WAIT. A live holder is refused at once (below).
    #[test]
    fn a_lock_left_by_an_ended_holder_is_waited_for() {
        let dir = tempdir();
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("lock");
        drop(InstanceLock::acquire(&p).unwrap());
        // flock(1) locks the shell's descriptor and exits; the shell leaves
        // it to `sleep` and exits.
        let script = format!("exec 9>>'{}'; flock -x 9; sleep 0.3 & exit 0", p.display());
        let status = std::process::Command::new("sh").args(["-c", &script]).status().unwrap();
        assert!(status.success());
        let holder = InstanceLock::holder(&p).unwrap().expect("held");
        assert!(ended(holder), "the holder has ended");
        let start = std::time::Instant::now();
        let lock = InstanceLock::acquire(&p).expect("taken once released");
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(100),
            "{:?}",
            start.elapsed()
        );
        drop(lock);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_lock_is_exclusive_and_seen_held_without_taking_it() {
        let dir = tempdir();
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("lock");
        assert_eq!(InstanceLock::holder(&p).unwrap(), None, "no file, not held");
        let held = InstanceLock::acquire(&p).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(
            InstanceLock::acquire(&p).err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        assert_eq!(InstanceLock::holder(&p).unwrap(), Some(std::process::id()));
        drop(held);
        // A child forked meanwhile by another test shares the descriptor
        // until its exec closes it, keeping the flock for that moment.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while InstanceLock::holder(&p).unwrap().is_some() {
            assert!(std::time::Instant::now() < deadline, "still held after its release");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(InstanceLock::acquire(&p).is_ok());
        // Never through a symbolic link, never a permissive file (IMPL-6).
        let link = dir.join("link");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(InstanceLock::acquire(&link).is_err());
        let open = dir.join("open");
        fs::write(&open, "").unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(InstanceLock::acquire(&open).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn proc_locks_lines_are_matched_by_device_and_inode() {
        let dev = nix::sys::stat::makedev(0xfd, 1);
        let locks = "1: POSIX  ADVISORY  WRITE 10 fd:01:42 0 EOF\n\
                     2: FLOCK  ADVISORY  WRITE 11 fd:01:43 0 EOF\n\
                     2: -> FLOCK  ADVISORY  WRITE 12 fd:01:44 0 EOF\n";
        assert_eq!(flock_holder(locks, dev, 43), Some(11));
        assert_eq!(
            flock_holder(locks, dev, 42),
            None,
            "a POSIX lock is not the instance lock"
        );
        assert_eq!(flock_holder(locks, dev, 44), None, "a waiter holds nothing");
        assert_eq!(flock_holder(locks, nix::sys::stat::makedev(0xfd, 2), 43), None);
    }

    #[test]
    fn pins_are_seen() {
        let dir = tempdir();
        assert!(!pins_exist(&dir).unwrap());
        fs::create_dir_all(&dir).unwrap();
        assert!(!pins_exist(&dir).unwrap());
        fs::write(dir.join("g1"), "").unwrap();
        assert!(pins_exist(&dir).unwrap());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn uptime_is_parsed() {
        assert!(boottime_ms().unwrap() > 0);
    }
}
