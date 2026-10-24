//! Running commands inside network namespaces.
//!
//! Every command goes through `ip netns exec`, so the harness itself never
//! changes namespace and needs no unsafe code.

use std::ffi::OsStr;
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// Where `ip netns` keeps the names of namespaces.
pub const RUN_DIR: &str = "/run/netns";

/// A network namespace, addressed by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ns {
    name: String,
    /// The `cgroup.procs` file that every command joins first: the helpers
    /// a run starts in a borrowed namespace (`root.rs`).
    cgroup: Option<PathBuf>,
}

impl Ns {
    pub fn new(name: impl Into<String>) -> Ns {
        Ns {
            name: name.into(),
            cgroup: None,
        }
    }

    /// The same namespace, its commands first joining the cgroup whose
    /// `cgroup.procs` is `procs`.
    pub(crate) fn joining(self, procs: PathBuf) -> Ns {
        Ns {
            cgroup: Some(procs),
            ..self
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// A command that runs `program` inside the namespace.
    ///
    /// With a cgroup to join, a host-side `sh -c` writes its own pid to the
    /// cgroup's `cgroup.procs` and then becomes `ip netns exec ...` (as
    /// [`crate::Topology::command_as`] does): every process the command
    /// starts belongs to the cgroup, daemons that detach included.
    pub fn command(&self, program: impl AsRef<OsStr>) -> Command {
        match &self.cgroup {
            None => {
                let mut c = Command::new("ip");
                c.args(["netns", "exec", &self.name]).arg(program);
                c
            }
            Some(procs) => {
                let mut c = Command::new("sh");
                c.arg("-c")
                    .arg(r#"echo $$ > "$1" || exit 125; shift; exec ip netns exec "$@""#)
                    .arg("sh")
                    .arg(procs)
                    .arg(&self.name)
                    .arg(program);
                c
            }
        }
    }

    /// Runs `program args...` and returns its standard output; fails on a
    /// non-zero exit status, with the command and its standard error.
    pub fn run<I, S>(&self, program: &str, args: I) -> Result<String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut c = self.command(program);
        c.args(args);
        checked(c)
    }

    /// Like [`Ns::run`], splitting `args` on whitespace (for literal commands).
    pub fn cmd(&self, program: &str, args: &str) -> Result<String> {
        self.run(program, args.split_whitespace())
    }

    /// Runs an `ip` command given as one whitespace-separated string.
    pub fn ip(&self, args: &str) -> Result<String> {
        self.cmd("ip", args)
    }

    /// Runs `ip -j ...` and parses the JSON output (an empty output is `[]`).
    pub fn ip_json(&self, args: &str) -> Result<serde_json::Value> {
        let out = self.run("ip", std::iter::once("-j").chain(args.split_whitespace()))?;
        if out.trim().is_empty() {
            return Ok(serde_json::Value::Array(Vec::new()));
        }
        serde_json::from_str(&out).with_context(|| format!("parsing `ip -j {args}` in {}", self.name))
    }

    /// Runs a shell script with `sh -c`.
    pub fn sh(&self, script: &str) -> Result<String> {
        self.run("sh", ["-c", script])
    }

    /// Runs a command and returns its output whatever the exit status.
    pub fn output<I, S>(&self, program: &str, args: I) -> Result<Output>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut c = self.command(program);
        c.args(args).stdin(Stdio::null());
        c.output()
            .with_context(|| format!("spawning {program} in {}", self.name))
    }

    /// Applies an nftables ruleset given as text (`nft -f -`).
    pub fn nft(&self, ruleset: &str) -> Result<()> {
        let mut c = self.command("nft");
        c.args(["-f", "-"]);
        with_stdin(c, ruleset.as_bytes()).with_context(|| format!("nft ruleset in {}:\n{ruleset}", self.name))?;
        Ok(())
    }

    /// Sets sysctls (`key=value` pairs) inside the namespace.
    pub fn sysctl(&self, settings: &[&str]) -> Result<()> {
        self.run("sysctl", std::iter::once("-qw").chain(settings.iter().copied()))?;
        Ok(())
    }

    /// The value of a sysctl inside the namespace (`net.ipv4.ip_forward`).
    pub fn sysctl_get(&self, key: &str) -> Result<String> {
        Ok(self.run("sysctl", ["-n", key])?.trim().to_owned())
    }

    /// Sets a sysctl inside the namespace.
    pub fn sysctl_set(&self, key: &str, value: &str) -> Result<()> {
        self.run("sysctl", ["-qw", &format!("{key}={value}")])?;
        Ok(())
    }

    /// The packets of a named nftables counter in the namespace.
    pub fn counter(&self, family: &str, table: &str, name: &str) -> Result<u64> {
        let out = self.run("nft", ["-j", "list", "counter", family, table, name])?;
        let v: serde_json::Value = serde_json::from_str(&out)?;
        v["nftables"]
            .as_array()
            .into_iter()
            .flatten()
            .find_map(|o| o["counter"]["packets"].as_u64())
            .ok_or_else(|| anyhow::anyhow!("counter {name} not found in {family} {table}"))
    }

    /// Spawns a long-running process with stdout and stderr appended to `log`.
    pub fn spawn<I, S>(&self, program: &str, args: I, log: &Path) -> Result<Child>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.spawn_env(program, args, &[], log)
    }

    /// [`Ns::spawn`] with environment variables.
    pub fn spawn_env<I, S>(&self, program: &str, args: I, env: &[(String, String)], log: &Path) -> Result<Child>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut c = self.command(program);
        c.args(args).envs(env.iter().map(|(k, v)| (k, v)));
        logged(&mut c, log)?;
        c.spawn()
            .with_context(|| format!("spawning {program} in {}", self.name))
    }

    /// Process ids of every process running in the namespace.
    pub fn pids(&self) -> Result<Vec<u32>> {
        let out = host("ip", ["netns", "pids", &self.name])?;
        Ok(out.split_whitespace().filter_map(|p| p.parse().ok()).collect())
    }
}

/// The identity of a network namespace: the device and inode of its
/// namespace file, the same through every name or `/proc/PID/ns/net` link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NsId {
    pub dev: u64,
    pub ino: u64,
}

impl NsId {
    /// The identity of the namespace file at `path`.
    pub fn of(path: &Path) -> Result<NsId> {
        let m = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
        Ok(NsId {
            dev: m.dev(),
            ino: m.ino(),
        })
    }

    /// The namespace of a name of `ip netns`.
    pub fn named(name: &str) -> Result<NsId> {
        NsId::of(&Path::new(RUN_DIR).join(name))
    }

    /// The namespace of a process.
    pub fn of_pid(pid: u32) -> Result<NsId> {
        NsId::of(Path::new(&format!("/proc/{pid}/ns/net")))
    }

    /// The root network namespace: PID 1's.
    pub fn init() -> Result<NsId> {
        NsId::of_pid(1)
    }
}

/// Gives a command no standard input and appends its standard output and
/// error to `log`.
pub fn logged(c: &mut Command, log: &Path) -> Result<()> {
    let out = File::options()
        .create(true)
        .append(true)
        .open(log)
        .with_context(|| format!("opening {}", log.display()))?;
    c.stdin(Stdio::null()).stderr(out.try_clone()?).stdout(out);
    Ok(())
}

/// Whether a process has ended. A zombie counts as ended: a daemon that
/// detached itself is reaped by PID 1, which some minimal inits (virtme-ng's)
/// never do.
pub fn exited(pid: u32) -> bool {
    // A thread group's leader is a zombie as soon as it exits, while its
    // other threads may still be closing the files they share, the
    // daemon's instance lock among them: the process has exited once the
    // leader is alone.
    let zombie = std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |s| s.contains(") Z "));
    zombie && std::fs::read_dir(format!("/proc/{pid}/task")).map_or(true, |d| d.count() <= 1)
}

/// Runs a command in the host namespace and returns its standard output.
pub fn host<I, S>(program: &str, args: I) -> Result<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut c = Command::new(program);
    c.args(args);
    checked(c)
}

/// Names of all network namespaces of the host.
pub fn list() -> Result<Vec<String>> {
    let out = host("ip", ["netns", "list"])?;
    Ok(out
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_owned)
        .collect())
}

fn describe(c: &Command) -> String {
    std::iter::once(c.get_program())
        .chain(c.get_args())
        .map(|a| a.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

fn checked(mut c: Command) -> Result<String> {
    c.stdin(Stdio::null());
    let what = describe(&c);
    let out = c.output().with_context(|| format!("spawning `{what}`"))?;
    if !out.status.success() {
        bail!(
            "`{what}` failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Runs a command feeding `input` on its standard input.
pub fn with_stdin(mut c: Command, input: &[u8]) -> Result<String> {
    let what = describe(&c);
    c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().with_context(|| format!("spawning `{what}`"))?;
    child.stdin.take().context("stdin")?.write_all(input)?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "`{what}` failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Link notifications of a namespace as a netlink listener receives them
/// (`ip -o monitor link`), each with the instant it arrived: deadlines that
/// start at the kernel's notification, which the kernel itself can delay
/// (its link-state work waits for the locks that tearing down other
/// namespaces holds).
pub struct LinkMonitor {
    child: Child,
    lines: std::sync::Arc<std::sync::Mutex<Vec<(std::time::Instant, String)>>>,
}

impl LinkMonitor {
    /// The arrival of the first notification whose line contains every one
    /// of `words`.
    pub fn first(&self, words: &[&str]) -> Option<std::time::Instant> {
        self.lines
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(_, l)| words.iter().all(|w| l.contains(w)))
            .map(|(at, _)| *at)
    }
}

impl Drop for LinkMonitor {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Ns {
    /// Starts a [`LinkMonitor`]; it listens once this returns.
    pub fn monitor_links(&self) -> Result<LinkMonitor> {
        use std::io::BufRead;

        let mut child = self
            .command("ip")
            .args(["-o", "monitor", "link"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("ip monitor link")?;
        let stdout = child.stdout.take().context("ip monitor output")?;
        let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = std::sync::Arc::clone(&lines);
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout)
                .lines()
                .map_while(std::result::Result::ok)
            {
                sink.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((std::time::Instant::now(), line));
            }
        });
        let monitor = LinkMonitor { child, lines };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !subscribed(monitor.child.id()) {
            anyhow::ensure!(
                std::time::Instant::now() < deadline,
                "ip monitor link did not subscribe in {}",
                self.name
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        Ok(monitor)
    }
}

/// Whether process `pid` holds a routing netlink socket bound to multicast
/// groups (`ip monitor` once subscribed): its namespace's
/// `/proc/net/netlink` lists the socket's protocol (0), groups and inode.
fn subscribed(pid: u32) -> bool {
    let inodes: Vec<String> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| std::fs::read_link(e.path()).ok())
        .filter_map(|l| {
            let l = l.to_str()?;
            Some(l.strip_prefix("socket:[")?.strip_suffix(']')?.to_owned())
        })
        .collect();
    std::fs::read_to_string(format!("/proc/{pid}/net/netlink"))
        .unwrap_or_default()
        .lines()
        .skip(1)
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .any(|w| w.len() >= 10 && w[1] == "0" && w[3] != "00000000" && inodes.iter().any(|i| i == w[9]))
}
