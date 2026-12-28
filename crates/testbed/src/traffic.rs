//! Traffic generation, uplink attribution and leak counters.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::process::{Child, ChildStdin, ChildStdout, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::plan::{self, Family, Node, Uplink};
use crate::topology::{Topology, counter_name};

/// How a connection attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Connected and got the server's answer.
    Ok,
    /// ICMP destination unreachable (`ENETUNREACH` or `EHOSTUNREACH`).
    Unreachable,
    /// Connection refused (TCP RST or ICMP port unreachable).
    Refused,
    /// No answer before the timeout.
    Timeout,
    /// Any other error.
    Error,
}

/// One connection opened by the `connect` agent.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConnResult {
    pub dst: SocketAddr,
    pub local: Option<SocketAddr>,
    /// Source address and port as seen by the server.
    pub observed: Option<SocketAddr>,
    pub outcome: Outcome,
    pub errno: Option<i32>,
    pub millis: u64,
}

impl ConnResult {
    /// The uplink the connection left through, from the address the server saw.
    pub fn uplink(&self) -> Option<Uplink> {
        self.observed.and_then(|o| plan::attribute(o.ip()))
    }
}

/// Result of a long-lived flow.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FlowReport {
    pub local: Option<SocketAddr>,
    pub observed: Option<SocketAddr>,
    pub sent: u64,
    pub received: u64,
    /// Longest interval between two consecutive echoed messages.
    pub max_gap_ms: u64,
    pub error: Option<String>,
    pub errno: Option<i32>,
    pub millis: u64,
}

impl FlowReport {
    pub fn uplink(&self) -> Option<Uplink> {
        self.observed.and_then(|o| plan::attribute(o.ip()))
    }

    /// The flow ran without errors and never stalled longer than `max_gap`.
    pub fn continuous(&self, max_gap: Duration) -> bool {
        self.error.is_none() && self.received > 0 && u128::from(self.max_gap_ms) <= max_gap.as_millis()
    }
}

/// A connection or datagram logged by the test servers.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerEvent {
    pub proto: String,
    pub port: u16,
    pub peer: SocketAddr,
    pub local: Option<SocketAddr>,
    pub bytes: usize,
}

impl ServerEvent {
    pub fn uplink(&self) -> Option<Uplink> {
        plan::attribute(self.peer.ip())
    }
}

/// Result of a single ping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PingOutcome {
    Reply,
    Unreachable,
    Timeout,
}

/// Connections counted by egress uplink (`None`: failed or unattributable).
pub fn tally(results: &[ConnResult]) -> BTreeMap<Option<Uplink>, usize> {
    let mut m = BTreeMap::new();
    for r in results {
        *m.entry(r.uplink()).or_insert(0) += 1;
    }
    m
}

/// A running long-lived flow; [`Flow::stop`] ends it and returns the report.
pub struct Flow {
    stdin: Option<ChildStdin>,
    agent: Option<AgentChild>,
}

impl Flow {
    /// Closes the agent's standard input, which ends the flow, and returns its report.
    pub fn stop(mut self) -> Result<FlowReport> {
        drop(self.stdin.take());
        let agent = self.agent.take().context("flow already stopped")?;
        let mut reports: Vec<FlowReport> = agent.lines()?;
        anyhow::ensure!(reports.len() == 1, "flow agent output: {reports:?}");
        Ok(reports.remove(0))
    }

    /// Waits for the flow to be reset, and fails if it still runs after
    /// `within` (its packets pass, or are dropped without an answer) or ends
    /// otherwise. A flow meets a reset only at its next message: one stopped
    /// before it reports no error.
    pub fn wait_reset(mut self, within: Duration) -> Result<FlowReport> {
        let deadline = Instant::now() + within;
        while let Some(a) = self.agent.as_mut()
            && a.child.try_wait()?.is_none()
        {
            if Instant::now() >= deadline {
                let report = self.stop()?;
                anyhow::bail!("not reset within {within:?}: {report:?}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let report = self.stop()?;
        anyhow::ensure!(
            report.errno == Some(nix::libc::ECONNRESET),
            "ended, but not by a reset: {report:?}"
        );
        Ok(report)
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        if let Some(mut a) = self.agent.take() {
            let _ = a.child.kill();
            let _ = a.child.wait();
        }
    }
}

/// Sockets of [`Topology::connect_as_later`], created and not connected.
pub struct Later {
    stdin: Option<ChildStdin>,
    agent: Option<AgentChild>,
}

impl Later {
    /// Connects the sockets one after another and reports each connection.
    pub fn connect(mut self) -> Result<Vec<ConnResult>> {
        let mut stdin = self.stdin.take().context("connect agent input")?;
        writeln!(stdin, "go")?;
        drop(stdin);
        let mut agent = self.agent.take().context("connect agent")?;
        let mut text = String::new();
        agent.stdout.read_to_string(&mut text)?;
        let out = agent.child.wait_with_output()?;
        anyhow::ensure!(
            out.status.success(),
            "connect agent: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_str(&text).context("parsing connect agent output")
    }
}

impl Drop for Later {
    fn drop(&mut self) {
        if let Some(mut a) = self.agent.take() {
            let _ = a.child.kill();
            let _ = a.child.wait();
        }
    }
}

/// Reads the [`crate::agent::READY`] line of `child`'s standard output,
/// until `deadline`, and returns the output that follows it. Fails with
/// what the child printed instead (killed then), or when the deadline
/// passes (killed too).
pub(crate) fn read_ready(child: &mut Child, deadline: Instant) -> Result<BufReader<ChildStdout>> {
    let stdout = child.stdout.take().context("agent output")?;
    // A thread reads the line: a blocking read has no deadline.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut stdout = BufReader::new(stdout);
        let mut line = String::new();
        let read = stdout.read_line(&mut line);
        let _ = tx.send((stdout, read.map(|_| line)));
    });
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok((stdout, Ok(line))) if line.trim_end() == crate::agent::READY => Ok(stdout),
        got => {
            let _ = child.kill();
            let status = child.wait()?;
            let mut stderr = String::new();
            if let Some(mut e) = child.stderr.take() {
                let _ = e.read_to_string(&mut stderr);
            }
            match got {
                Ok((_, line)) => anyhow::bail!("not ready ({status}): {}{stderr}", line.unwrap_or_default()),
                Err(_) => anyhow::bail!("not ready in time: {stderr}"),
            }
        }
    }
}

/// The arguments of the `connect` agent.
fn connect_args(
    dsts: &[String],
    count: usize,
    udp: bool,
    timeout: Duration,
    binding: &crate::agent::Binding,
) -> Vec<String> {
    let mut args = vec![
        "agent".to_owned(),
        "connect".into(),
        "--count".into(),
        count.to_string(),
        "--timeout-ms".into(),
        timeout.as_millis().to_string(),
    ];
    if udp {
        args.push("--udp".into());
    }
    if let Some(a) = binding.source {
        args.extend(["--bind".to_owned(), a.to_string()]);
    }
    if let Some(d) = &binding.device {
        args.extend(["--device".to_owned(), d.clone()]);
    }
    args.extend(dsts.iter().cloned());
    args
}

impl Topology {
    /// Opens `count` TCP (or UDP) connections from `node` to `destinations`
    /// distinct test servers, cycling over them, and reports each one.
    pub fn connect_many(
        &self,
        node: Node,
        family: Family,
        destinations: u8,
        count: usize,
        udp: bool,
    ) -> Result<Vec<ConnResult>> {
        let port = if udp { plan::UDP_PORT } else { plan::TCP_PORT };
        let dsts: Vec<String> = plan::servers(family, destinations)
            .into_iter()
            .map(|a| SocketAddr::new(a, port).to_string())
            .collect();
        self.connect_to(node, &dsts, count, udp, Duration::from_secs(2))
    }

    /// Opens `count` connections from `node`, cycling over `dsts` (`ip:port`).
    pub fn connect_to(
        &self,
        node: Node,
        dsts: &[String],
        count: usize,
        udp: bool,
        timeout: Duration,
    ) -> Result<Vec<ConnResult>> {
        self.connect_bound(node, dsts, count, udp, timeout, &crate::agent::Binding::default())
    }

    /// Like [`Topology::connect_to`], with sockets bound to a source address
    /// and/or an interface.
    pub fn connect_bound(
        &self,
        node: Node,
        dsts: &[String],
        count: usize,
        udp: bool,
        timeout: Duration,
        binding: &crate::agent::Binding,
    ) -> Result<Vec<ConnResult>> {
        let args = connect_args(dsts, count, udp, timeout, binding);
        let out = self.ns(node).run(&self.agent_bin().to_string_lossy(), &args)?;
        serde_json::from_str(&out).context("parsing connect agent output")
    }

    /// Like [`Topology::connect_bound`], run as a local user in its cgroup
    /// ([`Topology::command_as`]). The agent is the public copy
    /// ([`Topology::public_agent`]): the original may sit under `/root`,
    /// which other users cannot enter.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_as(
        &self,
        node: Node,
        local: &crate::local::Local,
        dsts: &[String],
        count: usize,
        udp: bool,
        timeout: Duration,
        binding: &crate::agent::Binding,
    ) -> Result<Vec<ConnResult>> {
        let agent = self.public_agent()?;
        let mut c = self.command_as(node, local, &agent.to_string_lossy())?;
        c.args(connect_args(dsts, count, udp, timeout, binding))
            .stdin(Stdio::null());
        let out = c.output().context("spawning the connect agent")?;
        anyhow::ensure!(
            out.status.success(),
            "connect agent as uid {} failed ({}): {}",
            local.uid,
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
        serde_json::from_slice(&out.stdout).context("parsing connect agent output")
    }

    /// Like [`Topology::connect_as`], the sockets created now and connected
    /// one after another by [`Later::connect`] (`agent connect --later`).
    #[allow(clippy::too_many_arguments)]
    pub fn connect_as_later(
        &self,
        node: Node,
        local: &crate::local::Local,
        dsts: &[String],
        count: usize,
        udp: bool,
        timeout: Duration,
        binding: &crate::agent::Binding,
    ) -> Result<Later> {
        let agent = self.public_agent()?;
        let mut c = self.command_as(node, local, &agent.to_string_lossy())?;
        let mut args = connect_args(dsts, count, udp, timeout, binding);
        args.insert(2, "--later".into());
        let mut child = c
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawning the connect agent")?;
        let stdin = child.stdin.take();
        let stdout = read_ready(&mut child, Instant::now() + Duration::from_secs(10))
            .with_context(|| format!("connect agent as uid {}", local.uid))?;
        Ok(Later {
            stdin,
            agent: Some(AgentChild { child, stdout }),
        })
    }

    /// Transfers `bytes` bytes to a test server and back (`agent bulk`).
    pub fn bulk(&self, node: Node, dst: IpAddr, bytes: usize, timeout: Duration) -> Result<FlowReport> {
        let out = self.ns(node).run(
            &self.agent_bin().to_string_lossy(),
            [
                "agent".to_owned(),
                "bulk".into(),
                "--bytes".into(),
                bytes.to_string(),
                "--timeout-ms".into(),
                timeout.as_millis().to_string(),
                SocketAddr::new(dst, plan::TCP_PORT).to_string(),
            ],
        )?;
        serde_json::from_str(&out).context("parsing bulk agent output")
    }

    /// Starts a long-lived TCP flow from `node` to `dst`; it is established
    /// once this returns ([`Topology::start_flows`]).
    pub fn start_flow(&self, node: Node, dst: IpAddr, interval: Duration) -> Result<Flow> {
        let mut flows = self.start_flows(node, [dst], interval)?;
        Ok(flows.remove(0))
    }

    /// Starts long-lived TCP flows from `node`, one to each of `dsts`, all
    /// at once, and returns when each has exchanged its first message: a
    /// flow still connecting when a scenario changes the routing would
    /// connect after the change.
    pub fn start_flows(
        &self,
        node: Node,
        dsts: impl IntoIterator<Item = IpAddr>,
        interval: Duration,
    ) -> Result<Vec<Flow>> {
        self.start_flows_to(
            node,
            dsts.into_iter().map(|d| SocketAddr::new(d, plan::TCP_PORT)),
            interval,
        )
    }

    /// [`Topology::start_flow`] to another port of a test server
    /// ([`plan::TCP_PORT_SMB`]).
    pub fn start_flow_to(&self, node: Node, dst: SocketAddr, interval: Duration) -> Result<Flow> {
        let mut flows = self.start_flows_to(node, [dst], interval)?;
        Ok(flows.remove(0))
    }

    /// [`Topology::start_flow_to`] as the local user `local` (its uid, gid
    /// and control group), for local policies (AS-61).
    pub fn start_flow_as(
        &self,
        node: Node,
        local: &crate::local::Local,
        dst: SocketAddr,
        interval: Duration,
    ) -> Result<Flow> {
        let agent = self.public_agent()?;
        let mut c = self.command_as(node, local, &agent.to_string_lossy())?;
        c.args(["agent", "flow", "--interval-ms", &interval.as_millis().to_string()])
            .arg(dst.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().context("spawning flow agent")?;
        let stdin = child.stdin.take();
        let stdout = read_ready(&mut child, Instant::now() + Duration::from_secs(10)).with_context(|| {
            format!(
                "the flow to {dst} as uid {}, before its first message came back",
                local.uid
            )
        })?;
        Ok(Flow {
            stdin,
            agent: Some(AgentChild { child, stdout }),
        })
    }

    fn start_flows_to(
        &self,
        node: Node,
        dsts: impl IntoIterator<Item = SocketAddr>,
        interval: Duration,
    ) -> Result<Vec<Flow>> {
        let mut children = dsts
            .into_iter()
            .map(|dst| {
                let mut c = self.ns(node).command(self.agent_bin());
                c.args(["agent", "flow", "--interval-ms", &interval.as_millis().to_string()])
                    .arg(dst.to_string())
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                Ok((dst, c.spawn().context("spawning flow agent")?))
            })
            .collect::<Result<Vec<_>>>()?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut flows = Vec::with_capacity(children.len());
        for (dst, mut child) in children.drain(..) {
            let stdin = child.stdin.take();
            let stdout = read_ready(&mut child, deadline)
                .with_context(|| format!("the flow to {dst}, before its first message came back"))?;
            flows.push(Flow {
                stdin,
                agent: Some(AgentChild { child, stdout }),
            });
        }
        Ok(flows)
    }

    /// Sends a one-way UDP flow from `node` (fixed source port) to the UDP sink at `dst`.
    pub fn udp_send(&self, node: Node, dst: IpAddr, src_port: u16, count: u32, interval: Duration) -> Result<()> {
        self.ns(node).run(
            &self.agent_bin().to_string_lossy(),
            [
                "agent".to_owned(),
                "udp-send".into(),
                "--src-port".into(),
                src_port.to_string(),
                "--count".into(),
                count.to_string(),
                "--interval-ms".into(),
                interval.as_millis().to_string(),
                SocketAddr::new(dst, plan::UDP_SINK_PORT).to_string(),
            ],
        )?;
        Ok(())
    }

    /// Starts one-way UDP flows from `node` to the UDP sink at `dst` in the
    /// background ([`UdpFlows`]): from `src` when given, one from each
    /// source port of `ports`, a datagram per port every `interval`, for
    /// `count` rounds; stopped when dropped.
    pub fn udp_flows(
        &self,
        node: Node,
        src: Option<IpAddr>,
        dst: IpAddr,
        ports: std::ops::Range<u16>,
        count: u32,
        interval: Duration,
    ) -> Result<UdpFlows> {
        self.udp_flows_in(&self.ns(node), src, dst, ports, count, interval)
    }

    /// [`Topology::udp_flows`] from any namespace `ns` (one a case made).
    pub fn udp_flows_in(
        &self,
        ns: &crate::netns::Ns,
        src: Option<IpAddr>,
        dst: IpAddr,
        ports: std::ops::Range<u16>,
        count: u32,
        interval: Duration,
    ) -> Result<UdpFlows> {
        let mut c = ns.command(self.agent_bin());
        c.args(["agent", "udp-send", "--src-port", &ports.start.to_string()])
            .args(["--ports", &ports.len().to_string(), "--count", &count.to_string()])
            .args(["--interval-ms", &interval.as_millis().to_string()]);
        if let Some(s) = src {
            c.args(["--src", &s.to_string()]);
        }
        c.arg(SocketAddr::new(dst, plan::UDP_SINK_PORT).to_string())
            .stdout(Stdio::null());
        Ok(UdpFlows(c.spawn().context("spawning udp-send")?))
    }

    /// One HTTP request on a Unix socket, from the router namespace
    /// (`agent http`): the status code and the body.
    pub fn http(&self, socket: &std::path::Path, method: &str, path: &str) -> Result<(u16, String)> {
        let out = self.ns(Node::Router).run(
            &self.agent_bin().to_string_lossy(),
            [
                "agent".to_owned(),
                "http".into(),
                socket.display().to_string(),
                method.into(),
                path.into(),
            ],
        )?;
        let (code, body) = out.split_once('\n').unwrap_or((out.as_str(), ""));
        Ok((code.trim().parse().context("agent http status")?, body.to_owned()))
    }

    /// Starts the agent's `hold` or `flood` with `args` in the router's
    /// namespace, its output captured, and returns once it is under way (its
    /// [`crate::agent::READY`] line); [`Topology::agent_lines`] waits for its
    /// end.
    pub fn agent_child(&self, args: &[&str]) -> Result<AgentChild> {
        let mut child = self
            .ns(Node::Router)
            .command(self.agent_bin())
            .arg("agent")
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdout = read_ready(&mut child, Instant::now() + Duration::from_secs(10))
            .with_context(|| format!("agent {args:?}"))?;
        Ok(AgentChild { child, stdout })
    }

    /// The JSON lines a child of [`Topology::agent_child`] printed after
    /// its ready line.
    pub fn agent_lines<T: serde::de::DeserializeOwned>(&self, agent: AgentChild) -> Result<Vec<T>> {
        agent.lines()
    }

    /// A copy of the agent that any user can run: the agent itself may live
    /// in a directory only root can enter (`/root` on the test hosts).
    pub fn public_agent(&self) -> Result<std::path::PathBuf> {
        use std::os::unix::fs::PermissionsExt;
        let path = self.exec_dir()?.join("polywan-testbed");
        // A hard link where it can be (the same file system): a copy is a
        // file open for writing, which a child forked meanwhile by another
        // test of this process holds until its own exec, and executing it
        // then fails with "Text file busy" (seen in the gate, m11).
        let public = |p: &std::path::Path| fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o005 == 0o005);
        if !path.exists() && !(public(self.agent_bin()) && fs::hard_link(self.agent_bin(), &path).is_ok()) {
            fs::copy(self.agent_bin(), &path)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        }
        Ok(path)
    }

    /// `program` with `args` in the router's namespace, as `nobody` (user
    /// and group 65534) with the supplementary `groups` only (AS-51).
    pub fn as_nobody(
        &self,
        groups: &[&str],
        program: impl AsRef<std::ffi::OsStr>,
        args: &[&str],
    ) -> Result<std::process::Output> {
        let mut c = self.ns(Node::Router).command("setpriv");
        c.args(["--reuid=65534", "--regid=65534"]);
        if groups.is_empty() {
            c.arg("--clear-groups");
        } else {
            c.arg(format!("--groups={}", groups.join(",")));
        }
        Ok(c.arg(program).args(args).output()?)
    }

    /// The agent with `args`, as [`Topology::as_nobody`].
    pub fn agent_as_nobody(&self, groups: &[&str], args: &[&str]) -> Result<std::process::Output> {
        let agent = self.public_agent()?;
        let args: Vec<&str> = std::iter::once("agent").chain(args.iter().copied()).collect();
        self.as_nobody(groups, agent, &args)
    }

    /// `GET`/`POST` as `nobody` with `groups` on a socket: the status code,
    /// or `None` when the request got no response (connection refused).
    pub fn http_as_nobody(
        &self,
        groups: &[&str],
        socket: &std::path::Path,
        method: &str,
        path: &str,
    ) -> Result<Option<u16>> {
        let socket = socket.display().to_string();
        let out = self.agent_as_nobody(groups, &["http", &socket, method, path])?;
        if !out.status.success() {
            return Ok(None);
        }
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text.lines().next().and_then(|c| c.trim().parse().ok()))
    }

    /// Everything the test servers logged so far.
    pub fn server_events(&self) -> Result<Vec<ServerEvent>> {
        let p = self.dir().join("server-events.jsonl");
        let text = match fs::read_to_string(&p) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        text.lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).context("server event"))
            .collect()
    }

    /// One ping from `node` to `dst` (1 s timeout).
    pub fn ping(&self, node: Node, dst: IpAddr) -> Result<PingOutcome> {
        let out = self
            .ns(node)
            .output("ping", ["-n", "-c", "1", "-W", "1", &dst.to_string()])?;
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(if out.status.success() {
            PingOutcome::Reply
        } else if text.contains("Unreachable") || text.contains("unreachable") {
            PingOutcome::Unreachable
        } else {
            PingOutcome::Timeout
        })
    }

    /// IPv4 packets routed by an operating-system default route of the router
    /// (realm match) since the last [`Topology::reset_counters`]. Any non-zero
    /// value while PolyWAN is installed is a leak (INV-3). Refused when the
    /// distribution's network manager configures the lines: its routes
    /// carry no realm, and the counter would stay at zero through a leak.
    pub fn ipv4_leaks(&self) -> Result<u64> {
        anyhow::ensure!(
            self.options().lines == crate::LineManager::Harness,
            "IPv4 leaks are counted by the realm of the harness's own default routes, which the \
             distribution's network manager does not set: count egress packets on the provider side \
             (Topology::capture_uplinks) instead"
        );
        self.router().counter("ip", "tb_observe", "leak4")
    }

    /// IPv6 packets routed by the main table's default route (through the
    /// harness's leak sink, [`Topology::leak_sink`]) since the last
    /// [`Topology::reset_counters`].
    /// Any non-zero value while PolyWAN manages IPv6 is a leak (INV-3).
    pub fn ipv6_leaks(&self) -> Result<u64> {
        self.router().counter("inet", "tb_egress", "leak6")
    }

    /// The leaks of a family ([`Topology::ipv4_leaks`], [`Topology::ipv6_leaks`]).
    pub fn leaks(&self, family: Family) -> Result<u64> {
        match family {
            Family::V4 => self.ipv4_leaks(),
            Family::V6 => self.ipv6_leaks(),
        }
    }

    /// Packets of `family` that left the router through `uplink` since the last reset.
    pub fn egress_packets(&self, uplink: Uplink, family: Family) -> Result<u64> {
        self.router()
            .counter("inet", "tb_egress", &counter_name(uplink, family))
    }

    /// Resets the harness counters of the router. nftables 1.0.6 can fail
    /// a reset with `EINTR` while the ruleset changes (the daemon applying
    /// a transaction): it is tried again, a few times.
    pub fn reset_counters(&self) -> Result<()> {
        for table in ["ip tb_observe", "inet tb_egress"] {
            let command = format!("reset counters table {table}");
            let mut attempt = 0;
            loop {
                match self.router().cmd("nft", &command) {
                    Ok(_) => break,
                    Err(e) if attempt < 5 && format!("{e:#}").contains("Interrupted system call") => {
                        attempt += 1;
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }
}

/// Background UDP flows of [`Topology::udp_flows`], stopped when dropped.
pub struct UdpFlows(std::process::Child);

impl UdpFlows {
    /// Stops sending (SIGSTOP), so that an entry deleted meanwhile is not
    /// created again by the next packet.
    pub fn pause(&self) -> Result<()> {
        self.signal(nix::sys::signal::Signal::SIGSTOP)
    }

    /// Sends again after [`UdpFlows::pause`] (SIGCONT).
    pub fn resume(&self) -> Result<()> {
        self.signal(nix::sys::signal::Signal::SIGCONT)
    }

    fn signal(&self, signal: nix::sys::signal::Signal) -> Result<()> {
        // `ip netns exec` executes the agent itself: the child is the sender.
        let pid = nix::unistd::Pid::from_raw(i32::try_from(self.0.id()).context("the sender's pid")?);
        nix::sys::signal::kill(pid, signal).with_context(|| format!("{signal} to the UDP sender"))
    }
}

impl Drop for UdpFlows {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A background agent of [`Topology::agent_child`], its output after the
/// ready line still to read.
pub struct AgentChild {
    child: Child,
    stdout: BufReader<ChildStdout>,
}

impl AgentChild {
    /// The JSON lines printed after the ready line, once the agent ends.
    fn lines<T: serde::de::DeserializeOwned>(mut self) -> Result<Vec<T>> {
        let mut text = String::new();
        self.stdout.read_to_string(&mut text)?;
        let out = self.child.wait_with_output()?;
        anyhow::ensure!(out.status.success(), "agent: {}", String::from_utf8_lossy(&out.stderr));
        text.lines().map(|l| Ok(serde_json::from_str(l)?)).collect()
    }
}
