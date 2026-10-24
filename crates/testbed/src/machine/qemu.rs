//! The local QEMU backend: a machine run as a QEMU process on the driving
//! host, for the emulated armv7 target (TCG, no nested KVM), and what a
//! KVM CI runner would use.
//!
//! A skeleton for now: the configuration, the command line and the
//! process's power (start, power cut, running) are here, the rest refuses.
//! Every start boots the image with `-snapshot` (writes go to a temporary
//! overlay), so the clean state is the image itself and a rollback has
//! nothing to do; management is QEMU's user network with the guest's SSH
//! forwarded to a port on the driving host's loopback, and the serial
//! console goes to a file (the armv7 machine's pre-SSH diagnostics,
//! PK8-D14).

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

use super::{Backend, Nic};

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
    pub kernel: PathBuf,
    pub initrd: Option<PathBuf>,
    /// The kernel command line.
    pub append: String,
    /// The root disk image (never written: `-snapshot`).
    pub disk: PathBuf,
    /// The driving host's loopback port forwarded to the guest's SSH.
    pub ssh_port: u16,
    /// Where QEMU's pid file and the serial log go.
    pub run_dir: PathBuf,
}

pub struct Qemu {
    name: String,
    t: Target,
}

impl Qemu {
    pub fn new(name: &str, t: &Target) -> Qemu {
        Qemu {
            name: name.to_owned(),
            t: t.clone(),
        }
    }

    fn pid_file(&self) -> PathBuf {
        self.t.run_dir.join(format!("qemu-{}.pid", self.name))
    }

    /// The serial console's log.
    fn serial_log(&self) -> PathBuf {
        self.t.run_dir.join(format!("serial-{}.log", self.name))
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
        c.args(["-append", &t.append, "-snapshot", "-nographic", "-daemonize"]);
        c.arg("-drive")
            .arg(format!("file={},if=virtio,format=qcow2", t.disk.display()));
        c.arg("-netdev")
            .arg(format!("user,id=mgmt,hostfwd=tcp:127.0.0.1:{}-:22", t.ssh_port))
            .args(["-device", "virtio-net-device,netdev=mgmt"]);
        c.arg("-serial").arg(format!("file:{}", self.serial_log().display()));
        c.arg("-monitor").arg("none");
        c.arg("-pidfile").arg(self.pid_file());
        c
    }

    fn pid(&self) -> Option<u32> {
        std::fs::read_to_string(self.pid_file()).ok()?.trim().parse().ok()
    }

    fn unsupported<T>(&self, what: &str) -> Result<T> {
        bail!("{}: {what} is not supported by the local QEMU backend yet", self.name)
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
        Ok(self.pid().is_some_and(|p| !crate::netns::exited(p)))
    }

    fn rollback(&self) -> Result<()> {
        // Every start is from the image itself (`-snapshot`).
        ensure!(!self.running()?, "{} is running", self.describe());
        Ok(())
    }

    fn start(&self) -> Result<()> {
        std::fs::create_dir_all(&self.t.run_dir)?;
        crate::netns::checked(self.command())?;
        ensure!(self.running()?, "{} did not stay up", self.describe());
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        let Some(pid) = self.pid() else { return Ok(()) };
        crate::netns::host("kill", ["-KILL", &pid.to_string()])?;
        let end = Instant::now() + Duration::from_secs(10);
        while self.running()? {
            ensure!(Instant::now() < end, "QEMU {pid} still running after SIGKILL");
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = std::fs::remove_file(self.pid_file());
        Ok(())
    }

    fn reset(&self) -> Result<()> {
        self.unsupported("reset")
    }

    fn nic(&self, _slot: &str) -> Result<Option<Nic>> {
        Ok(None)
    }

    fn plug(&self, _slot: &str, _nic: &Nic) -> Result<()> {
        self.unsupported("NIC hot-plug")
    }

    fn unplug(&self, _slot: &str) -> Result<()> {
        self.unsupported("NIC hot-unplug")
    }

    fn set_link(&self, _slot: &str, _up: bool) -> Result<()> {
        self.unsupported("NIC link changes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_boots_the_image_read_only() {
        let t = Target {
            binary: "qemu-system-arm".into(),
            machine: "virt".into(),
            cpu: Some("cortex-a15".into()),
            cpus: 2,
            memory_mib: 1024,
            kernel: "/k".into(),
            initrd: None,
            append: "root=/dev/vda console=ttyAMA0".into(),
            disk: "/d.qcow2".into(),
            ssh_port: 10022,
            run_dir: "/run/x".into(),
        };
        let q = Qemu::new("armv7", &t);
        let args: Vec<String> = q
            .command()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let line = args.join(" ");
        assert!(
            line.contains("-snapshot") && line.contains("hostfwd=tcp:127.0.0.1:10022-:22"),
            "{line}"
        );
        assert!(line.contains("-serial file:/run/x/serial-armv7.log"), "{line}");
        assert!(q.plug("net9", &Nic::router(15)).is_err());
    }
}
