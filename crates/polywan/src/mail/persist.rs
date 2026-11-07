//! The persisted email state (SPEC.md FR-MAIL-5, IMPL-5; Codex PK13-D11,
//! D12): `state_dir/email`, read and validated at startup while the
//! instance lock is held, and replaced after each change by one writer
//! thread outside the routing executor, which coalesces the changes made
//! while a write runs into the next one (one pending write at most) and
//! retries a failed write.

use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use tracing::{info, warn};

use super::queue::State;
use crate::state::file::{self, Kind, Problem, StateError};

/// The file's name in the state directory.
pub const FILE: &str = "email";

/// When a failed write is tried again (with the newest state).
const RETRY: Duration = Duration::from_secs(5);

/// What the startup read found.
#[derive(Debug)]
pub enum Loaded {
    Missing,
    Found(Box<State>),
    /// Another format (IMPL-5): discarded, with one log line.
    Discarded(String),
    /// Unreadable or undecodable: ignored with the warning finding
    /// `email_state_unreadable` until the next start.
    Unreadable(String),
}

/// Reads the email state: a regular file of the daemon's user, mode 0600,
/// not through a symbolic link, within FR-MAIL-5's bound before it is
/// decoded.
pub fn load(dir: &Path) -> Loaded {
    use std::os::unix::fs::MetadataExt;
    let path = dir.join(FILE);
    let (text, meta) = match file::read_bounded_with(&path, Kind::Email.bound()) {
        Ok(None) => return Loaded::Missing,
        Ok(Some(found)) => found,
        Err(e) => return Loaded::Unreadable(e.to_string()),
    };
    if meta.mode() & 0o077 != 0 {
        return Loaded::Unreadable(format!("{}: mode {:o}, not 0600", path.display(), meta.mode() & 0o777));
    }
    match file::frame(&path, Kind::Email, text) {
        Ok(f) if f.format != Kind::Email.format() => {
            Loaded::Discarded(StateError::new(&path, Problem::Format(f.format)).to_string())
        }
        Ok(f) => match f.decode::<State>(&path) {
            Ok(s) => Loaded::Found(Box::new(s)),
            Err(e) => Loaded::Unreadable(e.to_string()),
        },
        Err((e, _)) => match e.problem {
            Problem::Foreign(_) | Problem::Format(_) => Loaded::Discarded(e.to_string()),
            _ => Loaded::Unreadable(e.to_string()),
        },
    }
}

/// The outcome of the writes so far: the version last written and whether
/// that attempt succeeded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Written {
    /// The newest version whose write ended (successfully or not).
    pub version: u64,
    /// Whether the last write succeeded (none yet: true).
    pub ok: bool,
}

struct Slot {
    /// The newest state to write, and its version.
    pending: Option<(u64, Vec<u8>)>,
    stop: bool,
}

/// The writer: a thread with one pending state at most.
pub struct Writer {
    slot: Arc<(Mutex<Slot>, Condvar)>,
    written: watch::Receiver<Written>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Writer {
    /// `lock`: the instance lock, held by the thread until it ends, so that
    /// a write never outlives it (Codex PK13B-C12).
    pub fn start(dir: &Path, lock: Option<Arc<crate::state::InstanceLock>>) -> std::io::Result<Writer> {
        let slot = Arc::new((
            Mutex::new(Slot {
                pending: None,
                stop: false,
            }),
            Condvar::new(),
        ));
        let (tx, written) = watch::channel(Written { version: 0, ok: true });
        let path = dir.join(FILE);
        let thread = std::thread::Builder::new().name("polywan-email-state".into()).spawn({
            let slot = Arc::clone(&slot);
            move || {
                run(&path, &slot, &tx);
                drop(lock);
            }
        })?;
        Ok(Writer {
            slot,
            written,
            thread: Some(thread),
        })
    }

    /// Hands the writer the state of `version`, replacing a pending one.
    pub fn submit(&self, version: u64, state: &State) {
        let body = match serde_json::to_vec(state) {
            Ok(b) => b,
            Err(e) => return warn!("email state: {e}"),
        };
        let (lock, cv) = &*self.slot;
        lock.lock().unwrap_or_else(|e| e.into_inner()).pending = Some((version, body));
        cv.notify_one();
    }

    pub fn written(&self) -> watch::Receiver<Written> {
        self.written.clone()
    }

    /// Lets the thread end once the pending state is written (or its write
    /// failed), waiting for that at most `within`, never for the thread
    /// itself (Codex PK13B-C11): a write still running past the bound
    /// completes under the instance lock, which the process holds until it
    /// exits, and the rename keeps the file whole if the exit cuts it.
    pub async fn finish(self, version: u64, within: Duration) {
        {
            let (lock, cv) = &*self.slot;
            lock.lock().unwrap_or_else(|e| e.into_inner()).stop = true;
            cv.notify_one();
        }
        let mut rx = self.written.clone();
        let done = async {
            while rx.borrow_and_update().version < version {
                if rx.changed().await.is_err() {
                    return;
                }
            }
        };
        if tokio::time::timeout(within, done).await.is_err() {
            warn!("the email state's last write did not end within the shutdown's bound");
        }
        drop(self.thread);
    }
}

fn run(path: &Path, slot: &(Mutex<Slot>, Condvar), tx: &watch::Sender<Written>) {
    let (lock, cv) = slot;
    let mut failed: Option<(u64, Vec<u8>)> = None;
    let mut written: Option<Vec<u8>> = None;
    loop {
        let job = {
            let mut s = lock.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if let Some(job) = s.pending.take() {
                    break Some(job);
                }
                if s.stop {
                    break failed.take();
                }
                if failed.is_some() {
                    let (next, timeout) = cv.wait_timeout(s, RETRY).unwrap_or_else(|e| e.into_inner());
                    s = next;
                    if timeout.timed_out() && s.pending.is_none() {
                        break failed.take();
                    }
                } else {
                    s = cv.wait(s).unwrap_or_else(|e| e.into_inner());
                }
            }
        };
        let Some((version, body)) = job else { return };
        let stopping = lock.lock().unwrap_or_else(|e| e.into_inner()).stop;
        // The same state as the last one written: nothing to do (the
        // State's decisions often change nothing that is persisted).
        if written.as_deref() == Some(body.as_slice()) {
            failed = None;
            tx.send_replace(Written { version, ok: true });
            continue;
        }
        match write(path, &body) {
            Ok(()) => {
                if failed.take().is_some() || !tx.borrow().ok {
                    info!("the email state is persisted again");
                }
                tx.send_replace(Written { version, ok: true });
                written = Some(body);
            }
            Err(e) => {
                // The file may hold anything now (a rename can succeed
                // before the directory's fsync fails): compare with nothing
                // until a write succeeds (Codex PK13B-C18).
                written = None;
                warn!("email state not persisted: {e}");
                tx.send_replace(Written { version, ok: false });
                if !stopping {
                    failed = Some((version, body));
                }
            }
        }
        if stopping && lock.lock().unwrap_or_else(|e| e.into_inner()).pending.is_none() {
            return;
        }
    }
}

/// The file's header and the serialised state, atomically (IMPL-5).
fn write(path: &Path, body: &[u8]) -> Result<(), StateError> {
    file::write_body(path, Kind::Email, body)
}
