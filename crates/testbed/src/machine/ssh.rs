//! SSH to a guest with OpenSSH's client, every command bounded in time.
//!
//! The management address is every target's (one runs at a time), so the
//! host key says which machine answers: each target has its own
//! `known_hosts.<target>`, checked strictly. After every restart the old
//! connections are closed and a probe opens a new one, never a multiplexed
//! connection that could still lead to the previous boot. A target whose
//! firewall limits new SSH connections (Omarchy's ufw `limit`: six in 30 s)
//! gets one multiplexing master per boot, named by the boot so that the
//! lease service and the driver share it, and its new connections (probes
//! and the master) spaced accordingly.

use std::cell::Cell;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use super::{Heartbeat, SshConfig};
use crate::netns::check_output;

/// A shell word: single-quoted.
pub fn quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

#[derive(Clone, Copy)]
enum Control {
    /// A connection of its own.
    None,
    /// A connection of its own, with a short connection timeout.
    Probe,
    /// Through the master.
    Use,
    /// The master itself.
    Master,
}

pub struct Ssh {
    target: String,
    destination: String,
    port: u16,
    key: PathBuf,
    known_hosts: PathBuf,
    /// The multiplexing master's socket directory, for rate-limited
    /// targets.
    control_dir: Option<PathBuf>,
    /// The boot the master belongs to, once a probe found it: a new boot
    /// never reuses an old master.
    boot: Option<String>,
    /// When the last new connection started: they keep the target's
    /// spacing whoever opens them.
    last_new: Cell<Option<Instant>>,
    /// The machine's time scale ([`super::Machine::scaled`]): the
    /// connection and keepalive bounds grow with it.
    time_scale: u32,
}

impl Ssh {
    pub fn new(
        c: &SshConfig,
        target: &str,
        address: String,
        port: u16,
        rate_limited: bool,
        state_dir: &Path,
        time_scale: u32,
    ) -> Result<Ssh> {
        let known_hosts = c.known_hosts_dir.join(format!("known_hosts.{target}"));
        anyhow::ensure!(
            known_hosts.is_file(),
            "{target}: no recorded host key ({}): the target's setup records it at its first connection",
            known_hosts.display()
        );
        Ok(Ssh {
            target: target.to_owned(),
            destination: format!("{}@{address}", c.user),
            port,
            key: c.key.clone(),
            known_hosts,
            control_dir: rate_limited.then(|| state_dir.to_owned()),
            boot: None,
            last_new: Cell::new(None),
            time_scale,
        })
    }

    fn options(&self, c: &mut Command, control: Control) {
        // OpenSSH keeps the first value of a repeated option: the
        // multiplexing options and the connection timeout come first.
        let connect = if matches!(control, Control::Probe) { 3 } else { 5 };
        c.arg("-o").arg(format!("ConnectTimeout={}", connect * self.time_scale));
        // A guest silent for 10 s (times the scale) has lost the session.
        c.arg("-o").arg(format!("ServerAliveCountMax={}", 2 * self.time_scale));
        match control {
            Control::None | Control::Probe => {
                c.args(["-o", "ControlMaster=no", "-o", "ControlPath=none"]);
            }
            Control::Use => {
                c.args(["-o", "ControlMaster=no", "-o"]);
                c.arg(format!("ControlPath={}", self.control_path().display()));
            }
            Control::Master => {
                c.args(["-o", "ControlMaster=yes", "-o", "ControlPersist=yes", "-o"]);
                c.arg(format!("ControlPath={}", self.control_path().display()));
            }
        }
        for o in [
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null",
            "IdentitiesOnly=yes",
            "ServerAliveInterval=5",
            "LogLevel=ERROR",
        ] {
            c.arg("-o").arg(o);
        }
        c.arg("-o")
            .arg(format!("UserKnownHostsFile={}", self.known_hosts.display()));
        c.arg("-i").arg(&self.key);
    }

    /// `seconds` times the machine's time scale: the outer bound of an
    /// SSH command whose own timeouts are scaled.
    fn scaled(&self, seconds: u64) -> Duration {
        Duration::from_secs(seconds * u64::from(self.time_scale))
    }

    /// Commands go through this boot's master where the target has one
    /// and the boot is known.
    fn usual(&self) -> Control {
        if self.control_dir.is_some() && self.boot.is_some() {
            Control::Use
        } else {
            Control::None
        }
    }

    /// Only called when [`Ssh::usual`] is `Use`.
    fn control_path(&self) -> PathBuf {
        let dir = self.control_dir.as_deref().unwrap_or(Path::new(""));
        let boot = self.boot.as_deref().unwrap_or_default();
        dir.join(format!("ssh-{}-{}", self.target, &boot[..boot.len().min(8)]))
    }

    /// Waits until a new connection keeps the target's spacing.
    fn gate(&self, beat: &Heartbeat) {
        let interval = if self.control_dir.is_some() {
            Duration::from_secs(6)
        } else {
            Duration::from_secs(1)
        };
        if let Some(last) = self.last_new.get() {
            beat.sleep(interval.saturating_sub(last.elapsed()));
        }
        self.last_new.set(Some(Instant::now()));
    }

    fn ssh(&self, control: Control) -> Command {
        let mut c = Command::new("ssh");
        self.options(&mut c, control);
        c.arg("-p").arg(self.port.to_string());
        c
    }

    /// Opens this boot's multiplexing master if the target needs one and
    /// none is up: standard streams detached, since the master outlives the
    /// command and would hold a captured stream open.
    fn master(&self, beat: &Heartbeat) -> Result<()> {
        if !matches!(self.usual(), Control::Use) {
            return Ok(());
        }
        let mut check = self.ssh(Control::Use);
        check.args(["-O", "check", &self.destination]);
        if bounded(check, None, Stdio::null(), self.scaled(10), beat).is_ok_and(|o| o.status.success()) {
            return Ok(());
        }
        self.gate(beat);
        let mut m = self.ssh(Control::Master);
        m.args(["-N", "-f", &self.destination]);
        let out = bounded(m, None, Stdio::null(), self.scaled(30), beat)?;
        check_output(&format!("{}: opening the SSH master", self.target), out)?;
        Ok(())
    }

    /// Runs a command; its output (any exit status).
    pub fn run(&self, command: &str, input: Option<&[u8]>, timeout: Duration, beat: &Heartbeat) -> Result<Output> {
        self.exec(command, input, Stdio::piped(), timeout, beat)
    }

    /// Runs a command with its standard output going to `out`.
    pub fn run_to(&self, command: &str, out: File, timeout: Duration, beat: &Heartbeat) -> Result<Output> {
        self.exec(command, None, Stdio::from(out), timeout, beat)
    }

    fn exec(
        &self,
        command: &str,
        input: Option<&[u8]>,
        stdout: Stdio,
        timeout: Duration,
        beat: &Heartbeat,
    ) -> Result<Output> {
        self.master(beat)?;
        let mut c = self.ssh(self.usual());
        c.arg(&self.destination).arg("--").arg(command);
        bounded(c, input, stdout, timeout, beat).with_context(|| format!("{}: `{command}`", self.target))
    }

    /// The guest's boot identifier over a new connection, if it answers
    /// now. Probes are spaced as the target needs (rate-limited targets
    /// accept six new connections in 30 s), beating while they wait.
    pub fn probe_boot(&self, beat: &Heartbeat) -> Option<String> {
        self.gate(beat);
        let mut c = self.ssh(Control::Probe);
        c.arg(&self.destination).arg("cat /proc/sys/kernel/random/boot_id");
        let out = bounded(c, None, Stdio::piped(), self.scaled(10), beat).ok()?;
        let boot = check_output("probe", out).ok()?.trim().to_owned();
        (!boot.is_empty()).then_some(boot)
    }

    /// Closes this boot's master, if any.
    pub fn close(&self) {
        if !matches!(self.usual(), Control::Use) {
            return;
        }
        let mut c = self.ssh(Control::Use);
        c.args(["-O", "exit", &self.destination]);
        let _ = bounded(c, None, Stdio::null(), self.scaled(10), &Heartbeat::new(None));
        let _ = std::fs::remove_file(self.control_path());
    }

    /// A new boot is coming: the old connections are closed, and none is
    /// multiplexed until [`Ssh::set_boot`] names the new boot.
    pub fn new_boot(&mut self) {
        self.close();
        self.boot = None;
    }

    /// The boot a probe found.
    pub fn set_boot(&mut self, boot: &str) {
        self.boot = Some(boot.to_owned());
    }

    fn scp(&self) -> Command {
        let mut c = Command::new("scp");
        c.arg("-q");
        self.options(&mut c, self.usual());
        c.arg("-P").arg(self.port.to_string());
        c
    }

    pub fn push(&self, local: &Path, remote: &str, beat: &Heartbeat) -> Result<()> {
        let to = format!("{}:{remote}", self.destination);
        self.copy(local.as_os_str(), to.as_ref(), beat)
    }

    pub fn pull(&self, remote: &str, local: &Path, beat: &Heartbeat) -> Result<()> {
        let from = format!("{}:{remote}", self.destination);
        self.copy(from.as_ref(), local.as_os_str(), beat)
    }

    fn copy(&self, from: &std::ffi::OsStr, to: &std::ffi::OsStr, beat: &Heartbeat) -> Result<()> {
        self.master(beat)?;
        let mut c = self.scp();
        c.arg(from).arg(to);
        let what = format!("{}: copying {} to {}", self.target, from.display(), to.display());
        check_output(&what, bounded(c, None, Stdio::piped(), self.scaled(300), beat)?)?;
        Ok(())
    }
}

impl Drop for Ssh {
    fn drop(&mut self) {
        self.close();
    }
}

/// Runs a command for at most `timeout`, beating while it runs: `input` on
/// its standard input, its standard output to `stdout` (captured when
/// piped), its standard error captured. Killed at the bound.
pub(crate) fn bounded(
    mut c: Command,
    input: Option<&[u8]>,
    stdout: Stdio,
    timeout: Duration,
    beat: &Heartbeat,
) -> Result<Output> {
    c.stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(stdout)
        .stderr(Stdio::piped());
    let program = c.get_program().to_string_lossy().into_owned();
    let mut child = c.spawn().with_context(|| format!("spawning {program}"))?;
    let writer = match (input, child.stdin.take()) {
        (Some(bytes), Some(mut stdin)) => {
            let bytes = bytes.to_vec();
            Some(std::thread::spawn(move || {
                let _ = stdin.write_all(&bytes);
            }))
        }
        _ => None,
    };
    let reader = |r: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            if let Some(mut r) = r {
                let _ = r.read_to_end(&mut v);
            }
            v
        })
    };
    let out = reader(child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>));
    let err = reader(child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>));
    let end = Instant::now() + timeout;
    let status: ExitStatus = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        let ended = beat.driver_ended();
        if ended || Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            if ended {
                bail!("{program} stopped: the driver ended");
            }
            bail!("{program} timed out after {} s", timeout.as_secs());
        }
        beat.beat();
        std::thread::sleep(Duration::from_millis(50));
    };
    if let Some(w) = writer {
        let _ = w.join();
    }
    Ok(Output {
        status,
        stdout: out.join().unwrap_or_default(),
        stderr: err.join().unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_survives_single_quotes() {
        assert_eq!(quote("vm.nics"), "'vm.nics'");
        assert_eq!(quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn bounded_captures_and_kills() {
        let beat = Heartbeat::new(None);
        let mut c = Command::new("sh");
        c.args(["-c", "cat; echo err >&2"]);
        let out = bounded(c, Some(b"in"), Stdio::piped(), Duration::from_secs(5), &beat).unwrap();
        assert_eq!(
            (out.stdout.as_slice(), out.stderr.as_slice()),
            (&b"in"[..], &b"err\n"[..])
        );
        let mut c = Command::new("sleep");
        c.arg("5");
        let t = Instant::now();
        assert!(bounded(c, None, Stdio::piped(), Duration::from_millis(200), &beat).is_err());
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    /// The lease's acquisition (an SSH command, a copy) stops when the
    /// driver ends, long before the command's own bound.
    #[test]
    fn bounded_stops_when_the_driver_ends() {
        use rustix::process::{Pid, PidfdFlags, pidfd_open};
        let mut driver = Command::new("sleep").arg("30").spawn().unwrap();
        let pid = Pid::from_raw(i32::try_from(driver.id()).unwrap()).unwrap();
        let beat = Heartbeat::new(None).watching(pidfd_open(pid, PidfdFlags::empty()).unwrap());
        let killer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            driver.kill().unwrap();
            driver.wait().unwrap();
        });
        let mut c = Command::new("sleep");
        c.arg("30");
        let t = Instant::now();
        let e = bounded(c, None, Stdio::piped(), Duration::from_secs(60), &beat).unwrap_err();
        killer.join().unwrap();
        assert!(e.to_string().contains("the driver ended"), "{e}");
        assert!(t.elapsed() < Duration::from_secs(5));
    }
}
