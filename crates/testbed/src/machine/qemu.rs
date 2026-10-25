//! The local QEMU backend: a machine run as a QEMU process on the driving
//! host, for the emulated armv7 target (TCG, no nested KVM; the level's one
//! emulated machine), and what a KVM CI runner would use.
//!
//! The machine has the targets' shape (`tests/vm/targets/common.sh`):
//! management on `net0` with the management MAC and address, QEMU's user
//! network with the guest's SSH forwarded to a port of the driving host's
//! loopback and nothing else reachable (`restrict=on`: no route to the host
//! or beyond, PK8-D10); the four NIC pairs on `net1` to `net8` with the
//! pairs' MACs, each pair's two NICs joined like a cable by UDP on the
//! loopback (ports `ssh_port + 1` to `ssh_port + 8`). Every device has a
//! fixed PCI slot, so that the guest's names never change.
//!
//! The clean state is a pristine disk image, never written: a rollback
//! replaces the machine's overlay with an empty one backed by it (the
//! analogue of a snapshot rollback); the overlay keeps what the guest
//! writes across power cuts and resets until the next rollback. Power is
//! the QEMU process (started daemonized, cut by SIGKILL); reset and the
//! NICs' links go through QMP. No hot-plug (the manifest says so). The
//! serial console goes to a file, the machine's pre-SSH log (PK8-D14),
//! which the lease keeps with the results.

use std::io::{BufRead, BufReader, Write};
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Backend, Nic};
use crate::topology::remove_file;

/// A QEMU target.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// `qemu-system-arm`, for example.
    pub binary: String,
    /// `-M` (`virt` for armv7).
    pub machine: String,
    pub cpu: Option<String>,
    pub cpus: u32,
    pub memory_mib: u64,
    /// The kernel QEMU loads in place of a boot loader (the image's own).
    pub kernel: PathBuf,
    pub initrd: Option<PathBuf>,
    /// The kernel command line.
    pub append: String,
    /// The pristine root disk, a raw image: never written, the backing
    /// file of the machine's overlay.
    pub disk: PathBuf,
    /// The driving host's loopback port forwarded to the guest's SSH; the
    /// NIC pairs use the eight UDP ports after it, on the loopback.
    pub ssh_port: u16,
    /// QEMU's pid file, QMP socket, serial log and the machine's overlay.
    pub run_dir: PathBuf,
    /// The factor by which the driver's bounds on this machine (boot,
    /// commands, operations, collection) grow: emulation is slower than
    /// the hardware it stands for. 1 by default.
    pub time_scale: Option<u32>,
}

pub struct Qemu {
    name: String,
    t: Target,
    /// The guest's management address (the configuration's SSH address).
    guest: Ipv4Addr,
}

/// The management NIC's MAC (`net0`, VLAN 10 on the Proxmox targets).
fn management_nic() -> Nic {
    Nic::of(10, 2)
}

/// The NIC of a pair slot: `net1` to `net8`, in [`Nic::pairs`]' order.
fn pair_slot(slot: &str) -> Option<Nic> {
    let n: usize = slot.strip_prefix("net")?.parse().ok()?;
    Nic::pairs().get(n.checked_sub(1)?).cloned()
}

impl Qemu {
    /// `guest` is the guest's management address, the targets' common one.
    pub fn new(name: &str, t: &Target, guest: &str) -> Result<Qemu> {
        let guest: Ipv4Addr = guest
            .parse()
            .with_context(|| format!("{name}: the management address {guest:?} (an IPv4 address)"))?;
        for p in [&t.kernel, &t.disk, &t.run_dir].into_iter().chain(t.initrd.as_ref()) {
            ensure!(p.is_absolute(), "{name}: {} is not an absolute path", p.display());
        }
        Ok(Qemu {
            name: name.to_owned(),
            t: t.clone(),
            guest,
        })
    }

    fn file(&self, what: &str, ext: &str) -> PathBuf {
        self.t.run_dir.join(format!("{what}-{}.{ext}", self.name))
    }

    fn pid_file(&self) -> PathBuf {
        self.file("qemu", "pid")
    }

    fn qmp_socket(&self) -> PathBuf {
        self.file("qmp", "sock")
    }

    /// The serial console's log.
    pub fn serial_log(&self) -> PathBuf {
        self.file("serial", "log")
    }

    /// What the guest writes, on the pristine disk.
    fn overlay(&self) -> PathBuf {
        self.file("overlay", "qcow2")
    }

    /// QEMU's command line.
    pub fn command(&self) -> Command {
        let t = &self.t;
        let mut c = Command::new(&t.binary);
        c.args([
            "-M",
            &t.machine,
            "-smp",
            &t.cpus.to_string(),
            "-m",
            &t.memory_mib.to_string(),
        ]);
        if let Some(cpu) = &t.cpu {
            c.args(["-cpu", cpu]);
        }
        c.arg("-kernel").arg(&t.kernel);
        if let Some(i) = &t.initrd {
            c.arg("-initrd").arg(i);
        }
        c.args(["-append", &t.append]);
        c.arg("-drive")
            .arg(format!(
                "file={},if=none,id=disk,format=qcow2",
                self.overlay().display()
            ))
            .args(["-device", "virtio-blk-pci,drive=disk,addr=0x1"]);
        // Management: the guest's address on a /24 whose .1 is the host
        // side, as on the targets' management VLAN.
        let [a, b, n, _] = self.guest.octets();
        c.arg("-netdev").arg(format!(
            "user,id=mgmt,net={a}.{b}.{n}.0/24,host={a}.{b}.{n}.1,restrict=on,hostfwd=tcp:127.0.0.1:{}-{}:22",
            t.ssh_port, self.guest
        ));
        c.arg("-device").arg(format!(
            "virtio-net-pci,netdev=mgmt,id=net0,mac={},addr=0x2",
            management_nic().mac
        ));
        // Each pair is a cable: its two NICs exchange frames over UDP on
        // the loopback (`net1` with `net2`, …), so that a NIC whose far
        // side is down loses its frames as on a wire. A QEMU hub instead
        // holds the sender's queue while a receiver cannot take frames
        // (its interface down), and the guest's transmit watchdog fires.
        for (i, nic) in Nic::pairs().iter().enumerate() {
            let slot = i + 1;
            let peer = if slot % 2 == 1 { slot + 1 } else { slot - 1 };
            c.arg("-netdev").arg(format!(
                "dgram,id=pair{slot},local.type=inet,local.host=127.0.0.1,local.port={},\
                 remote.type=inet,remote.host=127.0.0.1,remote.port={}",
                self.pair_port(slot),
                self.pair_port(peer)
            ));
            c.arg("-device").arg(format!(
                "virtio-net-pci,netdev=pair{slot},id=net{slot},mac={},addr={:#x}",
                nic.mac,
                slot + 2
            ));
        }
        c.args(["-device", "virtio-rng-pci,addr=0xb"]);
        c.args(["-display", "none", "-monitor", "none"]);
        // Every boot of the lease in one log (a rollback starts it anew).
        c.arg("-chardev")
            .arg(format!("file,id=serial,path={},append=on", self.serial_log().display()))
            .args(["-serial", "chardev:serial"]);
        c.arg("-qmp")
            .arg(format!("unix:{},server=on,wait=off", self.qmp_socket().display()));
        c.arg("-daemonize").arg("-pidfile").arg(self.pid_file());
        c
    }

    /// The loopback UDP port of a pair slot's NIC: the SSH port plus the
    /// slot (`net1` to `net8`).
    fn pair_port(&self, slot: usize) -> u16 {
        self.t.ssh_port + u16::try_from(slot).unwrap_or(0)
    }

    /// The machine's QEMU process, with a pidfd on it: the pid file's
    /// process while its command line names this machine's pid file (after
    /// a crash or a host reboot the file can name another process, or
    /// none). A pid file that cannot be read or parsed is an error, never
    /// "stopped".
    fn process(&self) -> Result<Option<(u32, OwnedFd)>> {
        let path = self.pid_file();
        let text = match std::fs::read_to_string(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            r => r.with_context(|| format!("reading {}", path.display()))?,
        };
        let pid: u32 = text
            .trim()
            .parse()
            .with_context(|| format!("{}: {text:?} is no process identifier", path.display()))?;
        let raw = i32::try_from(pid)
            .ok()
            .and_then(Pid::from_raw)
            .with_context(|| format!("{}: {pid}", path.display()))?;
        // The pidfd first: the check below is then about the process it
        // names, whatever happens to the identifier.
        let fd = match pidfd_open(raw, PidfdFlags::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::SRCH) => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("opening a pidfd on QEMU {pid}")),
        };
        // A read that fails because the process ended is no error; one
        // that fails while it runs is no answer.
        let cmdline = std::fs::read(format!("/proc/{pid}/cmdline"));
        if ended(&fd) {
            return Ok(None);
        }
        let cmdline = cmdline.with_context(|| format!("reading the command line of process {pid}"))?;
        Ok(self.is_ours(&cmdline).then_some((pid, fd)))
    }

    /// The QEMU processes this service launched for the machine, with
    /// pidfds: in the service's own control group (the lease's unit, which
    /// a daemonized QEMU never leaves), started as the configured binary
    /// with this machine's `-pidfile`. Found whether or not QEMU wrote its
    /// pid file yet. A live candidate whose files cannot be read is an
    /// error.
    fn launched(&self) -> Result<Vec<(i32, OwnedFd)>> {
        let own = std::fs::read("/proc/self/cgroup").context("reading this process's control group")?;
        let mut found = Vec::new();
        for entry in std::fs::read_dir("/proc").context("listing /proc")? {
            let Some(pid) = entry?.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else {
                continue;
            };
            let Some(raw) = Pid::from_raw(pid) else { continue };
            let fd = match pidfd_open(raw, PidfdFlags::empty()) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::SRCH) => continue,
                Err(e) => return Err(e).with_context(|| format!("opening a pidfd on process {pid}")),
            };
            let cgroup = std::fs::read(format!("/proc/{pid}/cgroup"));
            let cmdline = std::fs::read(format!("/proc/{pid}/cmdline"));
            if ended(&fd) {
                continue;
            }
            if cgroup.with_context(|| format!("reading the control group of process {pid}"))? != own {
                continue;
            }
            let cmdline = cmdline.with_context(|| format!("reading the command line of process {pid}"))?;
            if self.is_ours(&cmdline) {
                found.push((pid, fd));
            }
        }
        Ok(found)
    }

    /// Whether a command line is this machine's QEMU: the configured
    /// binary with this machine's `-pidfile`.
    fn is_ours(&self, cmdline: &[u8]) -> bool {
        let pidfile = self.pid_file();
        let args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
        args.first() == Some(&self.t.binary.as_bytes())
            && args
                .windows(2)
                .any(|w| w[0] == b"-pidfile" && w[1] == pidfile.as_os_str().as_bytes())
    }

    /// Kills the machine's QEMU: the pid file's process and those this
    /// service launched; an error unless all have exited within 10 s.
    fn kill_all(&self) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let mut left: Vec<(i32, OwnedFd)> = self.launched()?;
            if let Some((pid, fd)) = self.process()? {
                left.push((i32::try_from(pid).unwrap_or(0), fd));
            }
            if left.is_empty() {
                return Ok(());
            }
            let pids: Vec<i32> = left.iter().map(|(p, _)| *p).collect();
            ensure!(Instant::now() < end, "QEMU {pids:?} still running after SIGKILL");
            for (pid, fd) in &left {
                pidfd_send_signal(fd, Signal::KILL).with_context(|| format!("killing QEMU {pid}"))?;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn unsupported<T>(&self, what: &str) -> Result<T> {
        bail!("{}: {what} is not supported by the local QEMU backend", self.name)
    }

    /// One QMP command; its `return`.
    fn qmp(&self, command: &str, arguments: Value) -> Result<Value> {
        ensure!(self.running()?, "{} is not running", self.describe());
        let s = UnixStream::connect(self.qmp_socket())
            .with_context(|| format!("{}: QMP at {}", self.name, self.qmp_socket().display()))?;
        s.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut w = s.try_clone()?;
        let mut r = BufReader::new(s);
        let greeting = qmp_read(&mut r)?;
        ensure!(greeting.get("QMP").is_some(), "QMP greeting: {greeting}");
        let mut call = |cmd: &str, args: Value| -> Result<Value> {
            writeln!(w, "{}", json!({"execute": cmd, "arguments": args}))?;
            let v = qmp_read(&mut r)?;
            if let Some(e) = v.get("error") {
                bail!("{}: QMP {cmd}: {e}", self.name);
            }
            v.get("return").cloned().context("QMP: no return")
        };
        call("qmp_capabilities", json!({}))?;
        call(command, arguments)
    }
}

/// `c` under coreutils' `timeout`, killed 10 s after its SIGTERM: a local
/// command that cannot hang the lease.
fn within(seconds: u32, c: &Command) -> Command {
    let mut t = Command::new("timeout");
    t.args(["-k", "10"])
        .arg(seconds.to_string())
        .arg(c.get_program())
        .args(c.get_args());
    t
}

/// Whether the process of `pidfd` has ended (the pidfd readable; a zombie
/// has).
fn ended(pidfd: &OwnedFd) -> bool {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut fds = [PollFd::new(pidfd, PollFlags::IN)];
    poll(&mut fds, Some(&Timespec { tv_sec: 0, tv_nsec: 0 })).is_ok_and(|n| n > 0)
}

/// QMP's next message that is not an asynchronous event.
fn qmp_read(r: &mut BufReader<UnixStream>) -> Result<Value> {
    loop {
        let mut line = String::new();
        ensure!(r.read_line(&mut line)? > 0, "QMP closed the connection");
        let v: Value = serde_json::from_str(&line).with_context(|| format!("QMP: {line:?}"))?;
        if v.get("event").is_none() {
            return Ok(v);
        }
    }
}

impl Backend for Qemu {
    fn describe(&self) -> String {
        format!("local QEMU machine {}", self.name)
    }

    fn memory_mib(&self) -> Result<u64> {
        Ok(self.t.memory_mib)
    }

    fn free_memory_mib(&self) -> Result<u64> {
        let m = std::fs::read_to_string("/proc/meminfo")?;
        let kib: u64 = m
            .lines()
            .find_map(|l| l.strip_prefix("MemAvailable:"))
            .and_then(|v| v.split_whitespace().next()?.parse().ok())
            .context("MemAvailable in /proc/meminfo")?;
        Ok(kib / 1024)
    }

    fn others_running(&self) -> Result<Vec<String>> {
        // The level's lock is the only other machine's guard here.
        Ok(Vec::new())
    }

    fn running(&self) -> Result<bool> {
        Ok(self.process()?.is_some() || !self.launched()?.is_empty())
    }

    /// A fresh overlay on the pristine disk.
    fn rollback(&self) -> Result<()> {
        ensure!(!self.running()?, "{} is running", self.describe());
        ensure!(
            self.t.disk.is_file(),
            "{}: no pristine disk at {} (tests/vm/targets/{}/build-image.sh builds it)",
            self.name,
            self.t.disk.display(),
            self.name
        );
        std::fs::create_dir_all(&self.t.run_dir)?;
        let overlay = self.overlay();
        remove_file(&overlay)?;
        remove_file(&self.serial_log())?;
        let mut c = Command::new("qemu-img");
        c.args(["create", "-q", "-f", "qcow2", "-F", "raw", "-b"])
            .arg(&self.t.disk)
            .arg(&overlay);
        crate::netns::checked(within(60, &c)).context("creating the machine's overlay")?;
        Ok(())
    }

    fn start(&self) -> Result<()> {
        ensure!(
            self.overlay().is_file(),
            "{}: no overlay: the machine is restored (rolled back) before its first start",
            self.name
        );
        remove_file(&self.qmp_socket())?;
        // `-daemonize`: QEMU returns once the machine runs. Its output goes
        // to a file, not to pipes, which a daemonized child hanging in its
        // initialisation would hold open; such a child is killed.
        let log_path = self.file("start", "log");
        let log = std::fs::File::create(&log_path).with_context(|| format!("creating {}", log_path.display()))?;
        let mut c = within(120, &self.command());
        c.stdin(Stdio::null()).stdout(log.try_clone()?).stderr(log);
        let status = c.status().context("starting QEMU")?;
        if !status.success() {
            let out = std::fs::read_to_string(&log_path).unwrap_or_default();
            let killed = self.kill_all().err().map_or(String::new(), |e| format!("; {e:#}"));
            bail!("{}: QEMU did not start ({status}): {}{killed}", self.name, out.trim());
        }
        ensure!(self.running()?, "{} did not stay up", self.describe());
        Ok(())
    }

    /// Power cut: the process killed, the overlay kept.
    fn stop(&self) -> Result<()> {
        self.kill_all()?;
        // Nothing of the machine runs: the pid file (stale or not) goes.
        remove_file(&self.pid_file())?;
        remove_file(&self.qmp_socket())
    }

    fn reset(&self) -> Result<()> {
        self.qmp("system_reset", json!({}))?;
        Ok(())
    }

    fn console_log(&self) -> Option<PathBuf> {
        Some(self.serial_log())
    }

    fn nic(&self, slot: &str) -> Result<Option<Nic>> {
        Ok(pair_slot(slot))
    }

    fn plug(&self, _slot: &str, _nic: &Nic) -> Result<()> {
        self.unsupported("NIC hot-plug")
    }

    fn unplug(&self, _slot: &str) -> Result<()> {
        self.unsupported("NIC hot-unplug")
    }

    fn set_link(&self, slot: &str, up: bool) -> Result<()> {
        ensure!(
            pair_slot(slot).is_some(),
            "{}: {slot} is not a NIC pair's slot (net1 to net8)",
            self.name
        );
        self.qmp("set_link", json!({"name": slot, "up": up}))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> Target {
        Target {
            binary: "qemu-system-arm".into(),
            machine: "virt".into(),
            cpu: Some("cortex-a15".into()),
            cpus: 2,
            memory_mib: 1024,
            kernel: "/k".into(),
            initrd: None,
            append: "root=/dev/vda console=ttyAMA0".into(),
            disk: "/d.img".into(),
            ssh_port: 10022,
            run_dir: "/run/x".into(),
            time_scale: None,
        }
    }

    /// Only the machine's own QEMU is ever killed: never another program
    /// naming its pid file, never another machine's QEMU.
    #[test]
    fn only_the_machines_qemu_is_its_own() {
        let q = Qemu::new("armv7", &target(), "192.0.2.2").unwrap();
        let mut line: Vec<u8> = Vec::new();
        for a in std::iter::once(q.command().get_program()).chain(q.command().get_args()) {
            line.extend_from_slice(a.as_bytes());
            line.push(0);
        }
        assert!(q.is_ours(&line));
        assert!(!q.is_ours(b"tail\0-f\0/run/x/qemu-armv7.pid\0"));
        assert!(!q.is_ours(b"qemu-system-arm\0-pidfile\0/run/x/qemu-other.pid\0"));
        assert!(!q.is_ours(b"qemu-system-arm\0/run/x/qemu-armv7.pid\0"));
    }

    #[test]
    fn command_line_has_the_targets_shape() {
        let q = Qemu::new("armv7", &target(), "192.0.2.2").unwrap();
        let args: Vec<String> = q
            .command()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let line = args.join(" ");
        for want in [
            "file=/run/x/overlay-armv7.qcow2,if=none,id=disk,format=qcow2",
            "user,id=mgmt,net=192.0.2.0/24,host=192.0.2.1,restrict=on,hostfwd=tcp:127.0.0.1:10022-192.0.2.2:22",
            "id=net0,mac=BC:24:11:F8:0A:02,addr=0x2",
            "dgram,id=pair1,local.type=inet,local.host=127.0.0.1,local.port=10023,remote.type=inet,remote.host=127.0.0.1,remote.port=10024",
            "id=net1,mac=BC:24:11:F8:0B:01,addr=0x3",
            "dgram,id=pair2,local.type=inet,local.host=127.0.0.1,local.port=10024,remote.type=inet,remote.host=127.0.0.1,remote.port=10023",
            "id=net2,mac=BC:24:11:F8:0B:02,addr=0x4",
            "remote.port=10029",
            "id=net8,mac=BC:24:11:F8:0E:02,addr=0xa",
            "file,id=serial,path=/run/x/serial-armv7.log,append=on",
            "unix:/run/x/qmp-armv7.sock,server=on,wait=off",
        ] {
            assert!(line.contains(want), "{want} in {line}");
        }
        assert!(!line.contains("-snapshot") && !line.contains("-nographic"), "{line}");
    }

    #[test]
    fn slots_follow_the_pairs() {
        assert_eq!(pair_slot("net1"), Some(Nic::router(11)));
        assert_eq!(pair_slot("net8"), Some(Nic::peer(14)));
        assert_eq!(pair_slot("net0"), None);
        assert_eq!(pair_slot("net9"), None);
        let q = Qemu::new("armv7", &target(), "192.0.2.2").unwrap();
        assert!(q.plug("net9", &Nic::router(15)).is_err());
        assert!(q.set_link("net0", false).is_err());
        assert!(Qemu::new("armv7", &target(), "host.example").is_err());
    }
}
