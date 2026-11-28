//! The reference topology (SPEC.md §14.2).
//!
//! ```text
//!                         inet (probe targets, test servers)
//!                  isp-a /        | isp-b         \ isp-c
//!                ispa            ispb              ispc
//!     DHCPv4/v6 + RA |   CGNAT + RA |    PPPoE + RA |
//!                wana            wanb              wanc (ppp0)
//!                    \            |               /
//!                             router  (under test)
//!                                | lan
//!                              client
//! ```
//!
//! Line B's `wanb` can be another kind of device than a veth end
//! ([`LineB`]): a VLAN over one, or a bridge with one as its port.
//!
//! With [`Downlink::Bridge`] the router's `lan` is a bridge with two ports,
//! one to `client` and one to a `container` namespace; with
//! [`Downlink::None`] (host mode, [`Options::host`]) the router is the host
//! itself: no `lan`, no client.
//!
//! The router gets its uplink configuration the way an operating system
//! would: DHCPv4 leases through `udhcpc`, IPv6 addresses and default routes
//! from Router Advertisements (kernel SLAAC, `accept_ra = 2`, also over the
//! PPP link), and a PPPoE session through `pppd`. Its main table therefore
//! holds operating-system default routes for every uplink (IPv4: metrics
//! 100, 200 and 300, realm [`OS_ROUTE_REALM`]; IPv6: the kernel's Router
//! Advertisement routes), as the acceptance scenarios require, and an IPv6
//! default route through the harness's `leak6` device that catches IPv6
//! leaks (see [`Topology::observability`]).

use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};

use crate::netns::{self, Ns, NsId};
use crate::plan::{self, Family, Node, OS_ROUTE_REALM, Uplink};
use crate::root::{self, Devices, LineManager, Owned, RouterNs};

/// Build options.
#[derive(Clone, Debug)]
pub struct Options {
    /// Run identifier; random when absent. Namespaces are `tb-<run>-<node>`.
    pub run_id: Option<String>,
    /// Parent of the run's working directory (configuration files, logs, leases).
    pub work_root: PathBuf,
    /// The `polywan-testbed` executable, used to run test agents inside namespaces.
    pub agent_bin: PathBuf,
    /// Configure IPv6 (RA, SLAAC, DHCPv6) on the providers.
    pub ipv6: bool,
    /// Bring up provider C (PPPoE).
    pub pppoe: bool,
    /// Start the router's uplink clients (`udhcpc`, `pppd`) and wait for
    /// their configuration while building. When false, the router has no
    /// lease, no global address and no default route on its uplinks until
    /// [`Topology::start_uplink_clients`] (AS-44).
    pub uplink_clients: bool,
    /// How long to wait for leases, addresses and default routes.
    pub ready_timeout: Duration,
    /// Value of `net.ipv4.conf.default.rp_filter` in the router namespace
    /// before its interfaces are created (2 is the systemd default); a
    /// borrowed router keeps its own.
    pub router_default_rp_filter: u8,
    /// Keep the kernel's ICMP rate limits. Disabled by default, so that every
    /// rejected packet produces its ICMP error and tests stay deterministic.
    pub icmp_ratelimit: bool,
    /// Egress delay of the client's LAN interface. Without it the round trip
    /// through the namespaces takes microseconds, and an ICMP error can reach
    /// a connecting TCP socket while `connect()` still owns it; the kernel
    /// then records only a soft error and waits for the SYN retransmission
    /// (observed with IPv6). One millisecond is enough.
    pub lan_delay: Option<Duration>,
    /// Keep namespaces and files when the topology is dropped (debugging).
    pub keep: bool,
    /// What the router's downlink looks like. [`Downlink::Veth`] is the
    /// 2.0 topology.
    pub downlink: Downlink,
    /// The IPv6 leak sink: a dummy device `leak6` with a metric-1 IPv6
    /// default route on the router, which catches any packet that reaches
    /// the main table's default route. Without it the providers' Router
    /// Advertisement defaults are the main table's IPv6 defaults, which tests
    /// that capture on the provider side, or that look at a tunnel's default
    /// route at a worse metric, need.
    pub ipv6_leak_sink: bool,
    /// Which namespace the router is: its own (the namespace level), or a
    /// borrowed one, the machine's root namespace in a virtual machine
    /// (see [`crate::root`]).
    pub router: RouterNs,
    /// The NIC pairs that replace the router's veth pairs (a borrowed
    /// router only, which requires them).
    pub uplink_devices: Option<Devices>,
    /// Who configures the router's lines.
    pub lines: LineManager,
    /// What kind of device the router's line B is (its own router
    /// namespace only).
    pub line_b: LineB,
}

/// The kind of the router's line B. In every kind the router's interface
/// that carries its addresses is `wanb` and provider B's is `wan`, so
/// leases, Router Advertisements and the configuration are the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum LineB {
    /// A veth pair `wanb` to provider B (the 2.0 topology).
    Veth,
    /// An 802.1Q VLAN `wanb` (VLAN [`LINE_B_VLAN`]) over the veth end
    /// [`LINE_B_PORT`]; provider B's `wan` is the same VLAN over its end
    /// `trunk`.
    Vlan,
    /// A bridge `wanb` whose port is the veth end [`LINE_B_PORT`].
    Bridge,
    /// A bridge `wanb` that filters VLANs, as Proxmox VE makes a VLAN-aware
    /// one: its port [`LINE_B_PORT`] a trunk (VLANs 2 to 4094 tagged) with
    /// the bridge's own VLAN 1 untagged, which carries the line.
    VlanAwareBridge,
}

/// Line B's VLAN in [`LineB::Vlan`].
pub const LINE_B_VLAN: u16 = 20;

/// The router's veth end under `wanb` in every [`LineB`] but
/// [`LineB::Veth`]: the VLAN's lower device or the bridge's port.
pub const LINE_B_PORT: &str = "wanb-eth";

/// The router's downlink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Downlink {
    /// A veth pair `lan` to the client namespace.
    Veth,
    /// A bridge `lan` on the router with two ports: one to the client
    /// namespace and one to the `container` namespace.
    Bridge,
    /// Host mode: no `lan`, no client namespace.
    None,
}

impl Options {
    /// Host mode: the router namespace stands for a host that is not a
    /// router (no downlink, no forwarding).
    pub fn host() -> Options {
        Options {
            downlink: Downlink::None,
            ..Options::default()
        }
    }
}

impl Default for Options {
    fn default() -> Options {
        Options {
            run_id: None,
            work_root: std::env::var_os("POLYWAN_TESTBED_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(WORK_ROOT)),
            agent_bin: default_agent_bin(),
            ipv6: true,
            pppoe: true,
            uplink_clients: true,
            ready_timeout: Duration::from_secs(45),
            router_default_rp_filter: 2,
            icmp_ratelimit: false,
            lan_delay: Some(Duration::from_millis(1)),
            keep: std::env::var_os("POLYWAN_TESTBED_KEEP").is_some_and(|v| v == "1"),
            downlink: Downlink::Veth,
            ipv6_leak_sink: true,
            router: RouterNs::Own,
            uplink_devices: None,
            lines: LineManager::Harness,
            line_b: LineB::Veth,
        }
    }
}

/// `POLYWAN_TESTBED_BIN`, or the current executable when it is `polywan-testbed`.
fn default_agent_bin() -> PathBuf {
    if let Some(p) = std::env::var_os("POLYWAN_TESTBED_BIN") {
        return PathBuf::from(p);
    }
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("polywan-testbed"))
}

/// A running topology. Dropping it tears everything down unless `keep` is set.
pub struct Topology {
    run_id: String,
    dir: PathBuf,
    opts: Options,
    server: Option<Child>,
    torn_down: bool,
    /// The `cgroup.procs` of the helpers started in a borrowed router
    /// namespace ([`Topology::borrow`]).
    helpers: Option<PathBuf>,
}

/// Where scenarios keep the daemon's configuration and state: the daemon
/// refuses configuration files whose parent directories are writable by
/// group or others (FR-CFG-5), which excludes `/tmp`.
pub const POLYWAN_ROOT: &str = "/run/polywan-tests";

/// Where scenarios keep executables that the daemon runs (an `nft_path`
/// wrapper): owned by root up to `/` like [`POLYWAN_ROOT`], but not under `/run`,
/// which may be mounted `noexec`.
pub const EXEC_ROOT: &str = "/var/lib/polywan-tests";

/// Default parent of the runs' working directories, where root writes the
/// scripts it then runs (`udhcpc-script`, `pppd-ip-up`, `dhclient-script`):
/// a directory only root can create, unlike a fixed name under `/tmp` that
/// any user can take first, and not under `/run` for the reason of
/// [`EXEC_ROOT`].
pub const WORK_ROOT: &str = "/var/lib/polywan-testbed";

/// Reserves a run identifier: its working directory, created exclusively,
/// and no namespace of that run. `None` when the identifier is taken.
fn reserve(work_root: &Path, id: &str) -> Result<Option<PathBuf>> {
    fs::create_dir_all(work_root).with_context(|| format!("creating {}", work_root.display()))?;
    check_work_root(work_root)?;
    let dir = work_root.join(id);
    match fs::DirBuilder::new().mode(0o755).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("creating {}", dir.display())),
    }
    if netns::list()?.iter().any(|n| n.starts_with(&prefix(id))) {
        let _ = fs::remove_dir(&dir);
        return Ok(None);
    }
    Ok(Some(dir))
}

/// Refuses a work root that another user could have created or can still
/// change: whoever controls it controls the run directories inside it. The
/// directory must be owned by root and not a symbolic link; sticky, like
/// `/tmp`, if group or others can write it.
fn check_work_root(work_root: &Path) -> Result<()> {
    // Rebuilt from its components: a trailing slash would make lstat follow a link.
    let path: PathBuf = work_root.components().collect();
    let meta = fs::symlink_metadata(&path).with_context(|| format!("reading {}", work_root.display()))?;
    let mode = meta.mode();
    if !meta.is_dir() || meta.uid() != 0 || (mode & 0o022 != 0 && mode & 0o1000 == 0) {
        bail!(
            "{} must be a directory owned by root, not a symbolic link, and sticky if group or others can write it \
             (owner {}, mode {:o}); choose another POLYWAN_TESTBED_DIR or --work-root",
            work_root.display(),
            meta.uid(),
            mode & 0o7777
        );
    }
    Ok(())
}

/// Namespace name prefix of a run.
pub fn prefix(run_id: &str) -> String {
    format!("tb-{run_id}-")
}

pub(crate) fn random_run_id() -> String {
    // Parallel tests can read the same clock value (a coarse clock source
    // in a virtual machine): a per-process sequence number tells them apart.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mixed = (nanos as u64)
        ^ (u64::from(std::process::id()) << 32)
        ^ (nanos >> 64) as u64
        ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    // Fold to 24 bits: short names keep `ip netns list` readable.
    format!("{:06x}", (mixed ^ (mixed >> 24) ^ (mixed >> 48)) & 0xff_ffff)
}

impl Topology {
    /// Builds the topology and waits until the router has leases, addresses
    /// and operating-system default routes on every configured uplink.
    pub fn build(opts: Options) -> Result<Topology> {
        if !crate::is_root() {
            bail!("the test harness needs root (network namespaces, nftables, PPPoE)");
        }
        root::check_options(&opts)?;
        let (run_id, dir) = match &opts.run_id {
            Some(id) => {
                if !id.chars().all(|c| c.is_ascii_alphanumeric()) || id.is_empty() || id.len() > 12 {
                    bail!("run id must be 1-12 alphanumeric characters");
                }
                let dir = reserve(&opts.work_root, id)?.with_context(|| format!("run {id} already exists"))?;
                (id.clone(), dir)
            }
            None => loop {
                let id = random_run_id();
                if let Some(dir) = reserve(&opts.work_root, &id)? {
                    break (id, dir);
                }
            },
        };
        let mut topo = Topology {
            run_id,
            dir,
            opts,
            server: None,
            torn_down: false,
            helpers: None,
        };
        if let Err(e) = topo.setup() {
            let diag = topo.diagnostics();
            if !topo.opts.keep {
                let _ = topo.teardown();
            }
            return Err(e.context(format!("building topology {}\n{diag}", topo.run_id)));
        }
        Ok(topo)
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// The run's working directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn options(&self) -> &Options {
        &self.opts
    }

    /// The namespace of a node. A borrowed router's commands join the
    /// run's cgroup of helpers.
    pub fn ns(&self, node: Node) -> Ns {
        let ns = Ns::new(format!("{}{}", prefix(&self.run_id), node.short()));
        match &self.helpers {
            Some(procs) if node == Node::Router => ns.joining(procs.clone()),
            _ => ns,
        }
    }

    pub fn router(&self) -> Ns {
        self.ns(Node::Router)
    }

    /// The router namespace under its host-mode name: with
    /// [`Options::host`] it stands for the host under test.
    pub fn host(&self) -> Ns {
        self.router()
    }

    pub fn client(&self) -> Ns {
        self.ns(Node::Client)
    }

    /// The container namespace of the bridge downlink.
    pub fn container(&self) -> Ns {
        self.ns(Node::Container)
    }

    /// The nodes this run creates: the internet, the providers and the
    /// router always; the client unless the downlink is [`Downlink::None`];
    /// the container with [`Downlink::Bridge`].
    pub fn nodes(&self) -> Vec<Node> {
        let mut nodes = vec![Node::Inet, Node::IspA, Node::IspB, Node::IspC, Node::Router];
        if self.opts.downlink != Downlink::None {
            nodes.push(Node::Client);
        }
        if self.opts.downlink == Downlink::Bridge {
            nodes.push(Node::Container);
        }
        nodes
    }

    /// The nodes whose namespaces the run creates: all of
    /// [`Topology::nodes`] but a borrowed router.
    fn owned_nodes(&self) -> Vec<Node> {
        let mut nodes = self.nodes();
        nodes.retain(|n| *n != Node::Router || !self.borrowed());
        nodes
    }

    pub fn inet(&self) -> Ns {
        self.ns(Node::Inet)
    }

    /// Uplinks brought up by this run.
    pub fn uplinks(&self) -> Vec<Uplink> {
        Uplink::ALL
            .into_iter()
            .filter(|u| *u != Uplink::C || self.opts.pppoe)
            .collect()
    }

    /// Families configured on an uplink by this run.
    pub fn families(&self, _uplink: Uplink) -> Vec<Family> {
        Family::ALL
            .into_iter()
            .filter(|f| *f == Family::V4 || self.opts.ipv6)
            .collect()
    }

    /// The per-namespace configuration directory of a node: `ip netns exec`
    /// bind-mounts each entry over the one with the same name in `/etc`
    /// (for example `systemd` over `/etc/systemd`). Removed with the run.
    pub fn netns_etc(&self, node: Node) -> PathBuf {
        Path::new("/etc/netns").join(self.ns(node).name())
    }

    /// The router's index of an interface, if it exists.
    pub fn ifindex(&self, ifc: &str) -> Option<u64> {
        self.router()
            .ip_json(&format!("link show dev {ifc}"))
            .ok()
            .and_then(|v| v[0]["ifindex"].as_u64())
    }

    /// This run's directory under [`EXEC_ROOT`], created on first use and
    /// removed with the run.
    pub fn exec_dir(&self) -> Result<PathBuf> {
        let dir = Path::new(EXEC_ROOT).join(&self.run_id);
        fs::create_dir_all(&dir)?;
        for d in [Path::new(EXEC_ROOT), dir.as_path()] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o755))?;
        }
        Ok(dir)
    }

    /// Path of the agent executable.
    pub fn agent_bin(&self) -> &Path {
        &self.opts.agent_bin
    }

    /// A handle on run `opts.run_id`, built earlier by another process
    /// with these options (the `vm` level's fixture service): every helper
    /// works on it, but it never tears the run down, on drop or by
    /// [`Topology::teardown`]; [`destroy`] does.
    pub fn attach(opts: Options) -> Result<Topology> {
        let run_id = opts.run_id.clone().context("attaching needs the run id")?;
        let dir = opts.work_root.join(&run_id);
        ensure!(
            dir.is_dir(),
            "run {run_id} does not exist ({} is missing)",
            dir.display()
        );
        Ok(Topology {
            run_id,
            dir,
            opts,
            server: None,
            torn_down: true,
            helpers: None,
        })
    }

    /// The long-running helpers the build started, by name: the internet's
    /// test server and the providers' servers (DHCP and Router
    /// Advertisements of A and B, PPPoE of C). The per-session servers of
    /// provider C come and go with its sessions and are not listed.
    pub fn helpers(&self) -> Result<Vec<(String, u32)>> {
        let mut v = Vec::new();
        if let Some(s) = &self.server {
            v.push(("the internet's test server".to_owned(), s.id()));
        }
        let pid = |file: PathBuf| -> Result<u32> {
            fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?
                .trim()
                .parse()
                .with_context(|| format!("the pid in {}", file.display()))
        };
        for u in [Uplink::A, Uplink::B] {
            let name = format!("provider {u}'s DHCP and Router Advertisement server (dnsmasq)");
            v.push((name, pid(self.dnsmasq_file(dnsmasq_name(u)?, "pid"))?));
        }
        if self.opts.pppoe {
            v.push((
                "provider C's PPPoE server".to_owned(),
                pid(self.dir.join("pppoe-server.pid"))?,
            ));
        }
        Ok(v)
    }

    /// Disarms teardown on drop and returns the run identifier.
    pub fn keep(mut self) -> String {
        self.torn_down = true;
        if let Some(mut s) = self.server.take() {
            // The server keeps running inside the namespace; just forget the handle.
            let _ = s.try_wait();
        }
        self.run_id.clone()
    }

    fn setup(&mut self) -> Result<()> {
        for m in ["veth", "dummy", "pppoe", "sch_netem", "nf_tables", "nft_masq", "nf_nat"] {
            // Best effort: the module may be built in, or loaded already.
            let _ = netns::host("modprobe", [m]);
        }
        if let Some(pid) = self.opts.router.borrowed() {
            self.helpers = Some(self.borrow(pid)?);
        }
        for node in self.owned_nodes() {
            netns::host("ip", ["netns", "add", self.ns(node).name()])?;
        }
        self.sysctls()?;
        self.links()?;
        self.internet()?;
        self.provider_a()?;
        self.provider_b()?;
        if self.opts.pppoe {
            self.provider_c()?;
        }
        self.lan()?;
        self.router_uplink_settings()?;
        self.observability()?;
        // The distribution's manager configures the lines once the case
        // told it how.
        if self.opts.lines == LineManager::Harness {
            if self.opts.uplink_clients {
                self.start_uplink_clients()?;
                self.wait_ready()?;
            }
            self.warm_up()?;
        }
        if self.borrowed() {
            self.record_prerequisites()?;
        }
        Ok(())
    }

    /// The settings of every node; a borrowed router keeps its own.
    fn sysctls(&self) -> Result<()> {
        for node in self.owned_nodes() {
            self.node_sysctls(node)?;
        }
        Ok(())
    }

    /// The settings of one node's namespace, also applied to a node created
    /// later ([`Topology::add_bridge_downlink`]). The client and the
    /// container do not forward; the router does unless in host mode.
    fn node_sysctls(&self, node: Node) -> Result<()> {
        let ns = self.ns(node);
        ns.ip("link set lo up")?;
        let forward = match node {
            Node::Client | Node::Container => false,
            // A host under test is not a router; a scenario that needs it
            // forwarding sets the sysctls itself (AS-52).
            Node::Router => self.opts.downlink != Downlink::None,
            _ => true,
        };
        let fwd = if forward { "1" } else { "0" };
        ns.sysctl(&[
            &format!("net.ipv4.ip_forward={fwd}"),
            &format!("net.ipv6.conf.all.forwarding={fwd}"),
        ])?;
        if !self.opts.icmp_ratelimit {
            ns.sysctl(&["net.ipv4.icmp_ratelimit=0", "net.ipv6.icmp.ratelimit=0"])?;
            // Per-namespace only on recent kernels.
            let _ = ns.sysctl(&["net.ipv4.icmp_msgs_per_sec=1000000", "net.ipv4.icmp_msgs_burst=1000000"]);
        }
        if node == Node::Router {
            let rp = self.opts.router_default_rp_filter;
            ns.sysctl(&[
                "net.ipv4.conf.all.rp_filter=0",
                &format!("net.ipv4.conf.default.rp_filter={rp}"),
            ])?;
        } else {
            // Only the router performs duplicate address detection: it
            // keeps the other nodes quick to start.
            ns.sysctl(&[
                "net.ipv6.conf.all.keep_addr_on_down=1",
                "net.ipv6.conf.default.keep_addr_on_down=1",
                "net.ipv4.ip_nonlocal_bind=1",
                "net.ipv6.ip_nonlocal_bind=1",
                "net.ipv6.conf.all.accept_dad=0",
                "net.ipv6.conf.default.accept_dad=0",
                "net.ipv4.conf.all.rp_filter=0",
                "net.ipv4.conf.default.rp_filter=0",
            ])?;
        }
        Ok(())
    }

    fn veth(&self, a: Node, a_if: &str, b: Node, b_if: &str) -> Result<()> {
        self.ns(a).run(
            "ip",
            [
                "link",
                "add",
                a_if,
                "type",
                "veth",
                "peer",
                "name",
                b_if,
                "netns",
                self.ns(b).name(),
            ],
        )?;
        self.ns(a).run("ip", ["link", "set", a_if, "up"])?;
        self.ns(b).run("ip", ["link", "set", b_if, "up"])?;
        Ok(())
    }

    /// The links: veth pairs between the internet and the providers, and
    /// between the router and the providers and client unless NIC pairs
    /// replace them ([`Topology::adopt_devices`]).
    fn links(&self) -> Result<()> {
        self.veth(Node::Inet, "isp-a", Node::IspA, "core")?;
        self.veth(Node::Inet, "isp-b", Node::IspB, "core")?;
        if self.opts.pppoe {
            self.veth(Node::Inet, "isp-c", Node::IspC, "core")?;
        }
        if self.opts.uplink_devices.is_some() {
            return self.adopt_nics();
        }
        self.veth(Node::Router, "wana", Node::IspA, "wan")?;
        self.line_b()?;
        if self.opts.pppoe {
            self.veth(Node::Router, "wanc", Node::IspC, "wan")?;
            // Checksums computed before the frame leaves, as a line's card
            // does: provider C's PPPoE server runs in user space and reads
            // frames from a packet socket, which over veth hands it a TCP
            // segment still awaiting its checksum (CHECKSUM_PARTIAL from a
            // client behind veth, forwarded by the flowtable's PPPoE
            // transmission, which skips ppp0): the server's peer then
            // drops it as corrupt (measured on cur, 7.1, 2026-11-01: the
            // server's TcpInCsumErrors at 17 and the LAN clients
            // retransmitting; with this, 4 runs of 4 clean).
            self.ns(Node::Router).run("ethtool", ["-K", "wanc", "tx", "off"])?;
        }
        if self.opts.downlink == Downlink::Veth {
            self.veth(Node::Router, "lan", Node::Client, "lan")?;
        }
        Ok(())
    }

    /// Line B between the router and provider B, of its [`LineB`] kind.
    /// The device under `wanb` has no IPv6, so that only `wanb` takes
    /// addresses and routes.
    fn line_b(&self) -> Result<()> {
        let (r, p) = (self.router(), self.ns(Node::IspB));
        match self.opts.line_b {
            LineB::Veth => return self.veth(Node::Router, "wanb", Node::IspB, "wan"),
            LineB::Vlan => {
                self.veth(Node::Router, LINE_B_PORT, Node::IspB, "trunk")?;
                r.ip(&format!(
                    "link add link {LINE_B_PORT} name wanb type vlan id {LINE_B_VLAN}"
                ))?;
                p.ip(&format!("link add link trunk name wan type vlan id {LINE_B_VLAN}"))?;
                p.ip("link set wan up")?;
            }
            LineB::Bridge | LineB::VlanAwareBridge => {
                // STP off, so that the port forwards at once.
                let filtering = if self.opts.line_b == LineB::VlanAwareBridge {
                    " vlan_filtering 1"
                } else {
                    ""
                };
                r.ip(&format!(
                    "link add wanb type bridge stp_state 0 mcast_snooping 0{filtering}"
                ))?;
                self.veth(Node::Router, LINE_B_PORT, Node::IspB, "wan")?;
                r.ip(&format!("link set {LINE_B_PORT} master wanb"))?;
                if !filtering.is_empty() {
                    // Proxmox VE's `bridge-vids 2-4094`; VLAN 1 stays the
                    // port's and the bridge's own, untagged.
                    r.run("bridge", ["vlan", "add", "vid", "2-4094", "dev", LINE_B_PORT])?;
                }
            }
        }
        r.sysctl(&[&format!("net.ipv6.conf.{LINE_B_PORT}.disable_ipv6=1")])?;
        r.ip("link set wanb up")?;
        Ok(())
    }

    fn internet(&mut self) -> Result<()> {
        let ns = self.inet();
        ns.ip("addr add 198.18.0.1/30 dev isp-a")?;
        ns.ip("addr add 198.18.0.5/30 dev isp-b")?;
        ns.ip("route add 192.0.2.0/24 via 198.18.0.2")?;
        if self.opts.pppoe {
            ns.ip("addr add 198.18.0.9/30 dev isp-c")?;
            ns.ip("route add 203.0.113.0/24 via 198.18.0.10")?;
            ns.ip("addr add 2001:db8:fff0:c::1/64 dev isp-c nodad")?;
            ns.ip("-6 route add 2001:db8:c::/48 via 2001:db8:fff0:c::2")?;
        }
        ns.ip("addr add 2001:db8:fff0:a::1/64 dev isp-a nodad")?;
        ns.ip("addr add 2001:db8:fff0:b::1/64 dev isp-b nodad")?;
        ns.ip("-6 route add 2001:db8:a::/48 via 2001:db8:fff0:a::2")?;
        ns.ip("-6 route add 2001:db8:b::/48 via 2001:db8:fff0:b::2")?;
        ns.ip("link add targets type dummy")?;
        ns.ip("link set targets up")?;
        for a in plan::PROBE_TARGETS_V4 {
            ns.ip(&format!("addr add {a}/32 dev targets"))?;
        }
        for a in plan::PROBE_TARGETS_V6 {
            ns.ip(&format!("addr add {a}/128 dev targets nodad"))?;
        }
        ns.ip(&format!("route add local {} dev lo", plan::SERVERS_V4))?;
        ns.ip(&format!("-6 route add local {} dev lo", plan::SERVERS_V6))?;
        let log = self.dir.join("server.log");
        let events = self.dir.join("server-events.jsonl");
        let bin = self.opts.agent_bin.clone();
        let child = ns.spawn_ready(
            &bin.to_string_lossy(),
            ["agent", "serve", "--log", &events.to_string_lossy()],
            &log,
            "agent: serving",
        )?;
        self.server = Some(child);
        Ok(())
    }

    /// A file of the dnsmasq instance `name` in the run directory:
    /// `dnsmasq-<name>.<ext>`.
    fn dnsmasq_file(&self, name: &str, ext: &str) -> PathBuf {
        self.dir.join(format!("dnsmasq-{name}.{ext}"))
    }

    fn dnsmasq(&self, node: Node, name: &str, extra: &[&str]) -> Result<()> {
        let mut args: Vec<String> = DNSMASQ_ARGS.iter().map(|s| s.to_string()).collect();
        args.extend([
            "--interface=wan".into(),
            "--log-dhcp".into(),
            format!("--pid-file={}", self.dnsmasq_file(name, "pid").display()),
            format!("--dhcp-leasefile={}", self.dnsmasq_file(name, "leases").display()),
            format!("--log-facility={}", self.dnsmasq_file(name, "log").display()),
        ]);
        args.extend(extra.iter().map(|s| s.to_string()));
        self.ns(node).run("dnsmasq", &args)?;
        Ok(())
    }

    fn provider_a(&self) -> Result<()> {
        let ns = self.ns(Node::IspA);
        ns.ip("addr add 198.18.0.2/30 dev core")?;
        ns.ip("route add default via 198.18.0.1")?;
        ns.ip("addr add 2001:db8:fff0:a::2/64 dev core nodad")?;
        ns.ip("-6 route add default via 2001:db8:fff0:a::1")?;
        ns.ip("addr add 192.0.2.1/24 dev wan")?;
        if self.opts.ipv6 {
            ns.ip("addr add 2001:db8:a:ffff::1/64 dev wan nodad")?;
        }
        self.provider_dnsmasq(Uplink::A, 1800)
    }

    fn provider_b(&self) -> Result<()> {
        let ns = self.ns(Node::IspB);
        ns.ip("addr add 198.18.0.6/30 dev core")?;
        ns.ip("route add default via 198.18.0.5")?;
        ns.ip("addr add 2001:db8:fff0:b::2/64 dev core nodad")?;
        ns.ip("-6 route add default via 2001:db8:fff0:b::1")?;
        ns.ip("addr add 100.64.0.1/24 dev wan")?;
        ns.nft(
            "table ip tb_cgnat {\n  chain post {\n    type nat hook postrouting priority 100;\n    oifname \"core\" ip saddr 100.64.0.0/10 masquerade\n  }\n}\n",
        )?;
        if self.opts.ipv6 {
            ns.ip("addr add 2001:db8:b:ffff::1/64 dev wan nodad")?;
        }
        self.provider_dnsmasq(Uplink::B, 1800)
    }

    /// The DHCP and Router Advertisement server of provider A or B, with
    /// the given router lifetime in seconds.
    fn provider_dnsmasq(&self, uplink: Uplink, router_lifetime: u32) -> Result<()> {
        let ra = format!("--ra-param=wan,4,{router_lifetime}");
        let name = dnsmasq_name(uplink)?;
        let mut extra = if uplink == Uplink::A {
            vec![
                "--dhcp-range=192.0.2.100,192.0.2.199,255.255.255.0,2m",
                "--dhcp-option=option:router,192.0.2.1",
            ]
        } else {
            vec![
                "--dhcp-range=100.64.0.100,100.64.0.199,255.255.255.0,2m",
                "--dhcp-option=option:router,100.64.0.1",
            ]
        };
        if self.opts.ipv6 {
            extra.push("--enable-ra");
            extra.push(if uplink == Uplink::A {
                "--dhcp-range=2001:db8:a:ffff::1000,2001:db8:a:ffff::1fff,slaac,64,2m"
            } else {
                "--dhcp-range=2001:db8:b:ffff::,ra-only,64"
            });
            extra.push(&ra);
        }
        self.dnsmasq(uplink.provider(), name, &extra)
    }

    /// Restarts the DHCP and Router Advertisement server of provider A or B
    /// with another router lifetime (AS-28: expiry of the default router).
    /// Leases survive in the lease file.
    /// A stopped server is started (after
    /// [`Topology::stop_router_advertisements`]).
    pub fn set_router_lifetime(&self, uplink: Uplink, seconds: u32) -> Result<()> {
        self.stop_router_advertisements(uplink)?;
        self.provider_dnsmasq(uplink, seconds)
    }

    /// Stops the DHCP and Router Advertisement server of provider A or B
    /// (AS-83: advertisements stopping), if it runs. Leases survive in the
    /// lease file.
    pub fn stop_router_advertisements(&self, uplink: Uplink) -> Result<()> {
        let pid_file = self.dnsmasq_file(dnsmasq_name(uplink)?, "pid");
        let Ok(text) = fs::read_to_string(&pid_file) else {
            return Ok(());
        };
        let pid: u32 = text.trim().parse()?;
        if !netns::exited(pid) {
            netns::host("kill", ["-TERM", &pid.to_string()])?;
            self.wait_for(
                &format!("dnsmasq of provider {uplink} to exit"),
                Duration::from_secs(5),
                || Ok(netns::exited(pid)),
            )?;
        }
        // dnsmasq removes it when it exits.
        match fs::remove_file(&pid_file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    fn provider_c(&self) -> Result<()> {
        let ns = self.ns(Node::IspC);
        ns.ip("addr add 198.18.0.10/30 dev core")?;
        ns.ip("route add default via 198.18.0.9")?;
        ns.ip("addr add 2001:db8:fff0:c::2/64 dev core nodad")?;
        ns.ip("-6 route add default via 2001:db8:fff0:c::1")?;
        ns.sysctl(&["net.ipv6.conf.wan.disable_ipv6=1"])?;
        let opts = self.dir.join("pppoe-server.options");
        // IPv6CP with fixed interface identifiers: the server is fe80::1,
        // the router fe80::2.
        let ipv6 = if self.opts.ipv6 {
            "+ipv6\nipv6 ::1,::2\n"
        } else {
            "noipv6\n"
        };
        // The server ends a session after 3 unanswered echoes, 1 s apart;
        // on the emulated armv7 machine (QEMU TCG, the vm level's
        // substitute) the server ended sessions 10 s after IPCP ("LCP
        // terminated by peer (Peer not responding)", 2026-11-27, PolyWAN
        // not even installed): echoes or their answers late under the
        // emulation, which one not measured. There 30.
        let failures = if cfg!(target_arch = "arm") { 30 } else { 3 };
        fs::write(
            &opts,
            format!(
                "noauth\n{ipv6}mtu 1492\nmru 1492\nlcp-echo-interval 1\nlcp-echo-failure {failures}\nip-up-script /bin/true\nip-down-script /bin/true\n"
            ),
        )?;
        if self.opts.ipv6 {
            self.ppp_ipv6_scripts()?;
        }
        self.start_pppoe_server("203.0.113.10")
    }

    /// Provider C's IPv6 on each PPP session: pppd 2.4.9 (Debian 12) runs
    /// only `/etc/ppp/ipv6-up` and `ipv6-down`, so they live in the
    /// namespace's own `/etc/ppp`. Their `PATH` names the sbin directories:
    /// RHEL 10's pppd runs scripts with `/usr/local/bin:/usr/bin`, where
    /// neither `ip` nor dnsmasq is. The server's end of the link gets an
    /// address of 2001:db8:c:ffff::/64 and a dnsmasq instance that announces
    /// that prefix for SLAAC, with the server's link-local address as the
    /// router.
    fn ppp_ipv6_scripts(&self) -> Result<()> {
        let dir = self.netns_etc(Node::IspC).join("ppp");
        fs::create_dir_all(&dir)?;
        let d = self.dir.display();
        let common = DNSMASQ_ARGS.join(" ");
        let up = format!(
            r#"#!/bin/sh
# polywan-testbed provider C, pppd ipv6-up: $1 is the interface.
PATH=/usr/local/sbin:/usr/sbin:/sbin:$PATH
ip -6 addr add 2001:db8:c:ffff::1/64 dev "$1" nodad
exec dnsmasq {common} \
  --interface="$1" --enable-ra --dhcp-range=::,constructor:"$1",ra-only,64 \
  --ra-param="$1",4,1800 --pid-file={d}/dnsmasq-c-"$1".pid \
  --dhcp-leasefile={d}/dnsmasq-c.leases --log-facility={d}/dnsmasq-c.log
"#
        );
        let down = format!(
            "#!/bin/sh\n# polywan-testbed provider C, pppd ipv6-down.\nPATH=/usr/local/sbin:/usr/sbin:/sbin:$PATH\n[ -f {d}/dnsmasq-c-\"$1\".pid ] && kill \"$(cat {d}/dnsmasq-c-\"$1\".pid)\"\nexit 0\n"
        );
        for (name, text) in [("ipv6-up", up), ("ipv6-down", down)] {
            let p = dir.join(name);
            write_executable(&p, &text)?;
        }
        Ok(())
    }

    /// Provider C's PPPoE server, handing out remote addresses from `first`
    /// (ten of them, in 203.0.113.0/24, which the internet node routes to C).
    pub(crate) fn start_pppoe_server(&self, first: &str) -> Result<()> {
        let opts = self.dir.join("pppoe-server.options");
        // User-mode PPPoE on the server side: the kernel-mode plugin path is
        // hard-coded differently across rp-pppoe versions. Its own /run (a
        // tmpfs in the mount namespace `ip netns exec` gives it): the
        // server's pppd names its device ppp0 like the router's line, and
        // its pid file would replace the router's pppd's /run/ppp0.pid, so
        // that PolyWAN would read the server's user-mode pppd as the line's
        // (measured on ubuntu2604-server: `ppp_not_pppoe`).
        self.ns(Node::IspC).run(
            "sh",
            [
                "-c",
                "mount -t tmpfs polywan-testbed /run && exec pppoe-server \"$@\"",
                "sh",
                "-I",
                "wan",
                "-L",
                "203.0.113.1",
                "-R",
                first,
                "-N",
                "10",
                "-O",
                &opts.to_string_lossy(),
                "-X",
                &self.dir.join("pppoe-server.pid").to_string_lossy(),
            ],
        )?;
        Ok(())
    }

    fn lan(&self) -> Result<()> {
        match self.opts.downlink {
            Downlink::None => Ok(()),
            Downlink::Veth => {
                if self.opts.lines == LineManager::Harness {
                    self.router_lan_addresses()?;
                }
                self.lan_host(Node::Client, "lan", plan::LAN_CLIENT_V4, plan::LAN_CLIENT_V6)
            }
            Downlink::Bridge => self.add_bridge_downlink(),
        }
    }

    /// The router's LAN addresses on `lan` (the veth end, the NIC or the
    /// bridge).
    fn router_lan_addresses(&self) -> Result<()> {
        let r = self.router();
        for (address, flags) in [
            (format!("{}/24", plan::LAN_ROUTER_V4), ""),
            (format!("{}/64", plan::LAN_ROUTER_V6), " nodad"),
        ] {
            self.own(Owned::Address {
                dev: "lan".into(),
                address: address.clone(),
            })?;
            r.ip(&format!("addr add {address} dev lan{flags}"))?;
        }
        Ok(())
    }

    /// Addresses, default routes via the router and the egress delay of a
    /// LAN host (the client's `lan`, the container's `eth0`).
    fn lan_host(&self, node: Node, ifc: &str, v4: std::net::Ipv4Addr, v6: std::net::Ipv6Addr) -> Result<()> {
        let c = self.ns(node);
        c.ip(&format!("addr add {v4}/24 dev {ifc}"))?;
        c.ip(&format!("addr add {v6}/64 dev {ifc} nodad"))?;
        c.ip(&format!("route add default via {}", plan::LAN_ROUTER_V4))?;
        c.ip(&format!("-6 route add default via {}", plan::LAN_ROUTER_V6))?;
        if let Some(d) = self.opts.lan_delay {
            c.run(
                "tc",
                [
                    "qdisc",
                    "add",
                    "dev",
                    ifc,
                    "root",
                    "netem",
                    "delay",
                    &format!("{}us", d.as_micros()),
                ],
            )?;
        }
        Ok(())
    }

    /// Whether the namespace of a node exists.
    fn ns_exists(&self, node: Node) -> Result<bool> {
        Ok(Path::new("/run/netns").join(self.ns(node).name()).exists())
    }

    /// Adds the bridge downlink at run time (a reload that adds a bridge, a
    /// Docker-like bridge on a host): the bridge `lan` with the router's LAN
    /// addresses and a port to the container namespace, created if absent,
    /// and to the client namespace when it exists. Fails when the router
    /// already has a `lan`. Returns once the container reaches the router.
    pub fn add_bridge_downlink(&self) -> Result<()> {
        self.owned_router("the bridge downlink")?;
        let r = self.router();
        if iface_exists(&r, "lan")? {
            bail!("the router already has a lan interface");
        }
        if !self.ns_exists(Node::Container)? {
            netns::host("ip", ["netns", "add", self.container().name()])?;
            self.node_sysctls(Node::Container)?;
        }
        let with_client = self.ns_exists(Node::Client)?;
        // STP off, so that the ports forward at once; snooping off, so that
        // neighbour discovery and MLD flood deterministically.
        r.ip("link add lan type bridge stp_state 0 mcast_snooping 0")?;
        r.ip("link set lan up")?;
        self.router_lan_addresses()?;
        self.veth(Node::Router, "lan-ctr", Node::Container, "eth0")?;
        r.ip("link set lan-ctr master lan")?;
        self.lan_host(Node::Container, "eth0", plan::LAN_CONTAINER_V4, plan::LAN_CONTAINER_V6)?;
        if with_client {
            self.veth(Node::Router, "lan-client", Node::Client, "lan")?;
            r.ip("link set lan-client master lan")?;
            self.lan_host(Node::Client, "lan", plan::LAN_CLIENT_V4, plan::LAN_CLIENT_V6)?;
        }
        let c = self.container();
        self.wait_for(
            "the container to reach the router on the bridge",
            Duration::from_secs(5),
            || {
                let v4 = plan::LAN_ROUTER_V4.to_string();
                if !c
                    .output("ping", ["-n", "-c", "1", "-W", "1", v4.as_str()])?
                    .status
                    .success()
                {
                    return Ok(false);
                }
                if self.opts.ipv6 {
                    let v6 = plan::LAN_ROUTER_V6.to_string();
                    return Ok(c
                        .output("ping", ["-n", "-c", "1", "-W", "1", v6.as_str()])?
                        .status
                        .success());
                }
                Ok(true)
            },
        )?;
        Ok(())
    }

    /// Removes the bridge downlink: the bridge and its ports (absent ones
    /// are ignored), then the container namespace with its processes.
    pub fn remove_bridge_downlink(&self) -> Result<()> {
        let r = self.router();
        for ifc in ["lan", "lan-ctr", "lan-client"] {
            // Absent is fine; the output is not needed.
            let _ = r.output("ip", ["link", "del", ifc])?;
        }
        if self.ns_exists(Node::Container)? {
            kill_processes(&[self.container()], NsId::init()?)?;
            netns::host("ip", ["netns", "del", self.container().name()])?;
        }
        let etc = self.netns_etc(Node::Container);
        if etc.exists() {
            let _ = fs::remove_dir_all(etc);
        }
        Ok(())
    }

    /// The per-device settings of the router's lines (none when the
    /// distribution's manager configures them: Router Advertisements are
    /// its business, FR-SYS-3).
    pub(crate) fn router_uplink_settings(&self) -> Result<()> {
        if self.opts.lines == LineManager::Distribution {
            return Ok(());
        }
        for u in [Uplink::A, Uplink::B] {
            let ifc = u.carrier_iface();
            self.router_sysctl(&format!("net.ipv6.conf.{ifc}.accept_ra"), self.accept_ra())?;
            if !self.opts.ipv6 {
                self.router_sysctl(&format!("net.ipv6.conf.{ifc}.autoconf"), "0")?;
            }
        }
        if self.opts.pppoe {
            self.router_sysctl("net.ipv6.conf.wanc.disable_ipv6", "1")?;
            // ppp0 does not exist yet: it inherits the defaults, which a
            // borrowed namespace keeps (the ip-up script sets ppp0's own).
            if !self.borrowed() {
                self.router_sysctl("net.ipv6.conf.default.accept_ra", self.accept_ra())?;
            }
        }
        Ok(())
    }

    /// The `accept_ra` of the harness's lines: 2 (Router Advertisements
    /// also while forwarding) with IPv6, else 0.
    fn accept_ra(&self) -> &'static str {
        if self.opts.ipv6 { "2" } else { "0" }
    }

    /// `accept_ra` of each new `ppp0`, which a borrowed namespace's
    /// defaults do not give it.
    fn ppp_accept_ra(&self) -> Option<&'static str> {
        self.borrowed().then(|| self.accept_ra())
    }

    /// Starts the router's DHCPv4 clients and, with provider C, `pppd`; the
    /// build does it unless [`Options::uplink_clients`] is false. Use
    /// [`Topology::wait_ready`] to wait for their configuration.
    pub fn start_uplink_clients(&self) -> Result<()> {
        anyhow::ensure!(
            self.opts.lines == LineManager::Harness,
            "the distribution's network manager configures the lines"
        );
        let r = self.router();
        let script = self.dir.join("udhcpc-script");
        write_executable(&script, udhcpc_script())?;
        for u in [Uplink::A, Uplink::B] {
            let ifc = u.carrier_iface();
            self.own(Owned::Line { dev: ifc.to_owned() })?;
            let mut c = r.command("env");
            c.arg(format!("TB_METRIC={}", u.os_metric()))
                .arg(format!("TB_REALM={OS_ROUTE_REALM}"))
                .arg("udhcpc")
                .args(["-i", ifc, "-s"])
                .arg(&script)
                .arg("-p")
                .arg(self.dir.join(format!("udhcpc-{ifc}.pid")))
                .args(["-t", "10", "-T", "1", "-A", "2", "-b", "-S"]);
            let out = c.output().context("spawning udhcpc")?;
            if !out.status.success() {
                bail!("udhcpc on {ifc} failed: {}", String::from_utf8_lossy(&out.stderr));
            }
        }
        if self.opts.pppoe {
            let up = self.dir.join("pppd-ip-up");
            write_executable(&up, &ppp_ip_up_script(Uplink::C.os_metric(), self.ppp_accept_ra()))?;
            // The options in a peers file, started with `call` as Debian's
            // `pon` and ifupdown do: PolyWAN reads them there to identify
            // the line as kernel-mode PPPoE (FR-OFL-3, AS-72).
            let ipv6 = if self.opts.ipv6 { "+ipv6" } else { "noipv6" };
            let options = format!(
                "plugin pppoe.so\nnic-wanc\nnoauth\n{ipv6}\n\
                 # The interface identifier the server suggests (::2).\n\
                 ipv6cp-accept-local\npersist\nmaxfail 0\nholdoff 1\nunit 0\nlinkname {link}\nuser testbed\n\
                 noipdefault\nnodefaultroute\nmtu 1492\nmru 1492\nlcp-echo-interval 1\nlcp-echo-failure 3\n\
                 ip-up-script \"{up}\"\nip-down-script /bin/true\nlogfile \"{log}\"\n",
                link = self.ppp_linkname(),
                up = up.display(),
                log = self.dir.join("pppd.log").display(),
            );
            let peers = self.ppp_peers_file();
            fs::write(&peers, options).with_context(|| format!("writing {}", peers.display()))?;
            r.run("pppd", ["call", &self.ppp_linkname()])?;
        }
        Ok(())
    }

    fn ppp_linkname(&self) -> String {
        format!("tb-{}-c", self.run_id)
    }

    /// Provider C's pppd options, a peers file named like its link.
    fn ppp_peers_file(&self) -> PathBuf {
        Path::new("/etc/ppp/peers").join(self.ppp_linkname())
    }

    /// Counters installed in the router namespace (table `tb_observe`, owned
    /// by the harness, never by the daemon under test):
    ///
    /// - `leak4`: IPv4 packets routed by an operating-system default route
    ///   (matched by realm, see [`OS_ROUTE_REALM`]);
    /// - `leak6` (table `inet tb_egress`): unicast IPv6 packets routed by
    ///   the main table's default route. IPv6 routes have no realm, so the harness
    ///   adds a dummy device `leak6` with a device default route of metric
    ///   1, the best default of the main table, while the Router
    ///   Advertisement routes stay there for discovery: any IPv6 packet that
    ///   reaches the main table's default route leaves through `leak6` and
    ///   is dropped;
    /// - `<uplink><family>` (for example `a4`, `c4`, `b6`): packets leaving
    ///   through each uplink, by family.
    fn observability(&self) -> Result<()> {
        let sink = self.opts.ipv6 && self.opts.ipv6_leak_sink;
        let leak = self.leak_sink();
        if sink {
            let r = self.router();
            self.own(Owned::Link { name: leak.into() })?;
            r.ip(&format!("link add {leak} type dummy"))?;
            // No Router Solicitations from it (it inherits accept_ra = 2,
            // which sends them while forwarding).
            r.sysctl_set(&format!("net.ipv6.conf.{leak}.accept_ra"), "0")?;
            r.ip(&format!("link set {leak} up"))?;
            r.ip(&format!("-6 route add default dev {leak} metric 1"))?;
        }
        for (family, name) in [("ip", "tb_observe"), ("inet", "tb_egress")] {
            self.own(Owned::Table {
                family: family.into(),
                name: name.into(),
            })?;
        }
        let mut rules = String::from(
            "table ip tb_observe {\n  counter leak4 {}\n  chain post {\n    type filter hook postrouting priority 400; policy accept;\n",
        );
        rules.push_str(&format!(
            "    meta rtclassid {OS_ROUTE_REALM} counter name \"leak4\"\n  }}\n}}\n"
        ));
        rules.push_str("table inet tb_egress {\n  counter leak6 {}\n");
        for u in Uplink::ALL {
            for f in Family::ALL {
                rules.push_str(&format!("  counter {} {{}}\n", counter_name(u, f)));
            }
        }
        rules.push_str("  chain post {\n    type filter hook postrouting priority 400; policy accept;\n");
        // Multicast never takes the main table's default route; the
        // device's own control traffic (DAD, MLD) is not a leak.
        if sink {
            rules.push_str(&format!(
                "    oifname \"{leak}\" meta nfproto ipv6 ip6 daddr != ff00::/8 counter name \"leak6\"\n"
            ));
        }
        for u in Uplink::ALL {
            for f in Family::ALL {
                let proto = if f == Family::V4 { "ipv4" } else { "ipv6" };
                rules.push_str(&format!(
                    "    oifname \"{}\" meta nfproto {proto} counter name \"{}\"\n",
                    u.l3_iface(),
                    counter_name(u, f)
                ));
            }
        }
        rules.push_str("  }\n}\n");
        self.router().nft(&rules)
    }

    /// The device of the IPv6 leak sink: `leak6`, or `tbxleak6` in a
    /// borrowed namespace, where every device the fixture creates carries
    /// the prefix that the distributions' network managers are told to
    /// leave alone.
    pub fn leak_sink(&self) -> &'static str {
        if self.borrowed() { "tbxleak6" } else { "leak6" }
    }

    /// Resolves the neighbours between the LAN hosts (client, container) and
    /// the router in both directions, so that the first test packets are not
    /// queued behind address resolution.
    fn warm_up(&self) -> Result<()> {
        for node in self.nodes() {
            if !matches!(node, Node::Client | Node::Container) {
                continue;
            }
            let c = self.ns(node);
            c.run("ping", ["-n", "-c", "1", "-W", "2", &plan::LAN_ROUTER_V4.to_string()])?;
            if self.opts.ipv6 {
                c.run("ping", ["-n", "-c", "1", "-W", "2", &plan::LAN_ROUTER_V6.to_string()])?;
            }
        }
        Ok(())
    }

    /// Waits until every configured uplink has its addresses and default routes.
    pub fn wait_ready(&self) -> Result<()> {
        let deadline = Instant::now() + self.opts.ready_timeout;
        loop {
            let missing = self.missing()?;
            if missing.is_empty() {
                return Ok(());
            }
            if Instant::now() > deadline {
                bail!(
                    "router not ready after {:?}: missing {}",
                    self.opts.ready_timeout,
                    missing.join(", ")
                );
            }
            sleep(Duration::from_millis(200));
        }
    }

    /// What [`Topology::uplink_address`] and [`Topology::os_default_route`]
    /// do not find yet, from one listing of the router's addresses and one
    /// of its default routes per family.
    fn missing(&self) -> Result<Vec<String>> {
        let r = self.router();
        let addresses = parse_addresses(&r.ip_json("addr show scope global -tentative")?);
        let mut routes = Vec::new();
        for f in Family::ALL {
            let v = r.ip_json(&format!("{} route show table main default", f.flag()))?;
            for route in v.as_array().into_iter().flatten() {
                if let Some(dev) = route["dev"].as_str() {
                    routes.push((f, dev.to_owned()));
                }
            }
        }
        let mut missing = Vec::new();
        for u in self.uplinks() {
            let ifc = u.l3_iface();
            for f in self.families(u) {
                if !addresses
                    .iter()
                    .any(|(i, a)| i == ifc && Family::of(a.local) == f && a.usable())
                {
                    missing.push(format!("{u} {f} address"));
                }
                if !routes.iter().any(|(rf, dev)| *rf == f && dev == ifc) {
                    missing.push(format!("{u} {f} default route"));
                }
            }
        }
        Ok(missing)
    }

    /// The router's addresses of a family on an interface, of scope
    /// `global` or `link`, in the order `ip addr` lists them; none when the
    /// interface does not exist.
    pub fn addresses(&self, iface: &str, family: Family, scope: &str) -> Result<Vec<Address>> {
        let r = self.router();
        if !iface_exists(&r, iface)? {
            return Ok(Vec::new());
        }
        let v = r.ip_json(&format!("{} addr show dev {iface} scope {scope}", family.flag()))?;
        Ok(parse_addresses(&v).into_iter().map(|(_, a)| a).collect())
    }

    /// First global, non-tentative address of an uplink, if any.
    pub fn uplink_address(&self, uplink: Uplink, family: Family) -> Result<Option<IpAddr>> {
        Ok(self
            .addresses(uplink.l3_iface(), family, "global")?
            .into_iter()
            .find(Address::usable)
            .map(|a| a.local))
    }

    /// The operating-system default route of an uplink in the router's main
    /// table, as `Some(gateway)` (`None` inside for a device-only route).
    pub fn os_default_route(&self, uplink: Uplink, family: Family) -> Result<Option<Option<IpAddr>>> {
        let ifc = uplink.l3_iface();
        let r = self.router();
        if !iface_exists(&r, ifc)? {
            return Ok(None);
        }
        let v = r.ip_json(&format!("{} route show table main default dev {ifc}", family.flag()))?;
        Ok(v.as_array()
            .and_then(|a| a.first())
            .map(|route| route["gateway"].as_str().and_then(|g| g.parse().ok())))
    }

    /// Collected state of the router and process logs, for error messages.
    pub fn diagnostics(&self) -> String {
        let mut out = String::new();
        let r = self.router();
        for cmd in [
            "-br addr",
            "route show table all",
            "-6 route show table all",
            "rule",
            "-6 rule",
        ] {
            out.push_str(&format!("--- router: ip {cmd}\n"));
            out.push_str(&r.ip(cmd).unwrap_or_else(|e| format!("{e:#}\n")));
        }
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.extension().is_some_and(|x| x == "log") {
                    let text = fs::read_to_string(&p).unwrap_or_default();
                    let tail: Vec<&str> = text.lines().rev().take(15).collect();
                    out.push_str(&format!("--- {} (tail)\n", p.display()));
                    for l in tail.into_iter().rev() {
                        out.push_str(l);
                        out.push('\n');
                    }
                }
            }
        }
        out
    }

    /// Removes every namespace, process and file of the run.
    pub fn teardown(&mut self) -> Result<()> {
        if self.torn_down {
            return Ok(());
        }
        self.torn_down = true;
        let res = destroy(&self.run_id, &self.opts.work_root);
        if let Some(mut s) = self.server.take() {
            let _ = s.kill();
            let _ = s.wait();
        }
        res
    }
}

impl Drop for Topology {
    fn drop(&mut self) {
        if self.opts.keep && !self.torn_down {
            eprintln!(
                "polywan-testbed: keeping run {} (POLYWAN_TESTBED_KEEP=1); remove it with `polywan-testbed down {}`",
                self.run_id, self.run_id
            );
            return;
        }
        if let Err(e) = self.teardown() {
            eprintln!("polywan-testbed: teardown of run {} failed: {e:#}", self.run_id);
        }
    }
}

/// An address of a router interface, as `ip -j addr` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub local: IpAddr,
    pub prefixlen: u8,
    /// Valid lifetime in seconds (4294967295: forever).
    pub valid_lft: Option<u64>,
    /// Duplicate address detection has not completed (or failed).
    pub tentative: bool,
    pub dadfailed: bool,
}

impl Address {
    /// Past duplicate address detection, and not a duplicate.
    pub fn usable(&self) -> bool {
        !self.tentative && !self.dadfailed
    }
}

/// The addresses of an `ip -j addr show` listing with their interfaces.
/// iproute2 lists addresses that its filters exclude as empty entries:
/// they are skipped.
fn parse_addresses(v: &serde_json::Value) -> Vec<(String, Address)> {
    let mut out = Vec::new();
    for link in v.as_array().into_iter().flatten() {
        let ifname = link["ifname"].as_str().unwrap_or_default();
        for a in link["addr_info"].as_array().into_iter().flatten() {
            let (Some(local), Some(prefixlen)) = (
                a["local"].as_str().and_then(|s| s.parse::<IpAddr>().ok()),
                a["prefixlen"].as_u64(),
            ) else {
                continue;
            };
            out.push((
                ifname.to_owned(),
                Address {
                    local,
                    prefixlen: prefixlen as u8,
                    valid_lft: a["valid_life_time"].as_u64(),
                    tentative: a["tentative"].as_bool() == Some(true),
                    dadfailed: a["dadfailed"].as_bool() == Some(true),
                },
            ));
        }
    }
    out
}

/// The fixed arguments of the providers' dnsmasq instances: no
/// configuration file, no DNS, bound to the interface they serve.
const DNSMASQ_ARGS: [&str; 6] = [
    "--conf-file=/dev/null",
    "--no-resolv",
    "--no-hosts",
    "--port=0",
    "--user=root",
    "--bind-interfaces",
];

/// The name of the dnsmasq instance of provider A or B.
fn dnsmasq_name(uplink: Uplink) -> Result<&'static str> {
    match uplink {
        Uplink::A => Ok("a"),
        Uplink::B => Ok("b"),
        Uplink::C => bail!("provider C runs a dnsmasq per PPP session"),
    }
}

/// Name of the egress counter of an uplink and family in table `inet tb_egress`.
pub fn counter_name(uplink: Uplink, family: Family) -> String {
    let u = uplink.to_string().to_ascii_lowercase();
    match family {
        Family::V4 => format!("{u}4"),
        Family::V6 => format!("{u}6"),
    }
}

pub(crate) fn iface_exists(ns: &Ns, ifc: &str) -> Result<bool> {
    Ok(ns.output("ip", ["link", "show", "dev", ifc])?.status.success())
}

/// Run identifiers present on the host (from namespace names).
pub fn runs() -> Result<Vec<String>> {
    let mut ids: Vec<String> = netns::list()?
        .into_iter()
        .filter_map(|n| {
            n.strip_prefix("tb-")
                .and_then(|r| r.split_once('-'))
                .map(|(id, _)| id.to_owned())
        })
        .collect();
    ids.sort();
    ids.dedup();
    Ok(ids)
}

/// Terminates, then kills, every process of the namespaces, but refuses
/// the namespace `init` (the root one, PID 1's, or a namespace a test lets
/// stand for it), always the real root namespace as well, and a namespace
/// whose identity cannot be read: their processes are the machine's, never
/// a run's.
fn kill_processes(spaces: &[Ns], init: NsId) -> Result<()> {
    let real = NsId::init().context("refusing to kill any process: the root network namespace is unknown")?;
    let (refused, spaces) = killable(spaces, &[init, real], NsId::named);
    for signal in ["-TERM", "-KILL"] {
        let mut any = false;
        for ns in &spaces {
            let pids = ns.pids().unwrap_or_default();
            for pid in pids {
                any = true;
                let _ = netns::host("kill", [signal, &pid.to_string()]);
            }
        }
        if any && signal == "-TERM" {
            sleep(Duration::from_millis(500));
        }
    }
    if !refused.is_empty() {
        bail!("refusing to kill the processes of {}", refused.join("; "));
    }
    Ok(())
}

/// Splits `spaces` into the refusals (a reason each) and the namespaces
/// whose processes may be killed: those whose identity, by `id_of`, is
/// readable and none of `protected`.
fn killable<'a>(
    spaces: &'a [Ns],
    protected: &[NsId],
    id_of: impl Fn(&str) -> Result<NsId>,
) -> (Vec<String>, Vec<&'a Ns>) {
    let (mut refused, mut kill) = (Vec::new(), Vec::new());
    for ns in spaces {
        match id_of(ns.name()) {
            Ok(id) if protected.contains(&id) => refused.push(format!("{}: the root network namespace", ns.name())),
            Ok(_) => kill.push(ns),
            Err(e) => refused.push(format!("{}: its identity cannot be read ({e:#})", ns.name())),
        }
    }
    (refused, kill)
}

/// Destroys a run: kills its processes, deletes its namespaces, removes its
/// files. In a borrowed router namespace (`root.rs`) only what the run
/// recorded is undone and only its helpers are killed; a namespace that is
/// PID 1's never loses a process.
pub fn destroy(run_id: &str, work_root: &Path) -> Result<()> {
    destroy_protecting(run_id, work_root, NsId::init()?)
}

/// [`destroy`] with `init` standing for the root namespace: the harness's
/// own test of the protection, which must not risk the host's processes.
#[doc(hidden)]
pub fn destroy_protecting(run_id: &str, work_root: &Path, init: NsId) -> Result<()> {
    let pre = prefix(run_id);
    let names: Vec<String> = netns::list()?.into_iter().filter(|n| n.starts_with(&pre)).collect();
    let dir = work_root.join(run_id);
    let record = if dir.exists() {
        check_work_root(work_root)?;
        root::read_record(&dir)?
    } else {
        Vec::new()
    };
    let borrowed = root::borrowed(&record);
    let mut errors = Vec::new();
    // The namespaces the run owns, and the name of the one it borrowed.
    let (mut spaces, mut lent) = (Vec::new(), None);
    let router = format!("{pre}{}", Node::Router.short());
    // The real root namespace is protected even when a test lets `init`
    // stand for it; unknown, nothing is killed.
    let real = NsId::init().context("refusing to destroy the run: the root network namespace is unknown")?;
    if borrowed.is_some() && borrowed == Some(init) && init == real && !names.contains(&router) {
        // A reboot emptied /run/netns: the root namespace is named again,
        // for the record's undo.
        netns::host("ip", ["netns", "attach", &router, "1"])?;
        lent = Some(router.as_str());
    }
    for name in &names {
        match NsId::named(name) {
            Ok(id) if Some(id) == borrowed => lent = Some(name.as_str()),
            Ok(id) if id == init || id == real => errors.push(format!(
                "{name} names the root network namespace but the run has no record of borrowing it: \
                 its processes were not killed; check it and remove the name with `ip netns del {name}`"
            )),
            Ok(_) => spaces.push(Ns::new(name)),
            Err(e) => errors.push(format!(
                "the network namespace of {name} cannot be identified ({e:#}): its processes were not killed; \
                 check it and remove the name with `ip netns del {name}`"
            )),
        }
    }
    // `kill_processes` checks the same identities again: the guard holds
    // for every caller even if this classification goes wrong.
    if let Err(e) = kill_processes(&spaces, init) {
        errors.push(format!("{e:#}"));
    }
    // The processes are gone: the control groups of `local.rs` (with the
    // helpers of a borrowed namespace) can be removed. If they cannot, the
    // run directory keeps their record, so that a later `down` retries.
    let mut keep_dir = false;
    if dir.exists()
        && let Err(e) = crate::local::teardown_cgroups(run_id, &dir)
    {
        errors.push(format!("{e:#}"));
        keep_dir = true;
    }
    if let Err(e) = crate::local::teardown_pins(run_id) {
        errors.push(format!("{e:#}"));
    }
    if let Err(e) = crate::local::teardown_mounts(run_id) {
        errors.push(format!("{e:#}"));
    }
    // Before the owned namespaces go: NICs moved into them come back. Not
    // while the helpers may still run on the lines.
    // The record's network entries are undone in the namespace the router
    // name holds: only when that is the one the run borrowed (or, without
    // a borrowed one, not the root namespace), else nothing is undone.
    let undo_safe = match borrowed {
        Some(_) => lent == Some(router.as_str()),
        None => {
            !Path::new(netns::RUN_DIR).join(&router).exists()
                || NsId::named(&router).is_ok_and(|id| id != init && id != real)
        }
    };
    let undone = if keep_dir && !record.is_empty() {
        errors.push("the record is kept for a retry: the run's helpers may still run".into());
        false
    } else if !undo_safe && !record.is_empty() {
        errors.push(format!(
            "{router} does not name the network namespace the run recorded: nothing of its record was undone; \
             the record is kept for a retry"
        ));
        false
    } else {
        let undo = root::undo(run_id, &record);
        let undone = undo.is_empty();
        errors.extend(undo);
        undone
    };
    keep_dir |= !undone;
    // A namespace that may still hold a NIC is kept for the retry: a veth
    // peer dies with it, a physical NIC returns to the initial namespace
    // under another name.
    let holders = root::holders(&record);
    let deleted = spaces.iter().filter(|ns| undone || !holders.contains(ns.name()));
    for ns in deleted.chain(lent.filter(|_| undone).map(Ns::new).as_ref()) {
        if let Err(e) = netns::host("ip", ["netns", "del", ns.name()]) {
            errors.push(format!("{e:#}"));
        }
        let etc = Path::new("/etc/netns").join(ns.name());
        if etc.exists() {
            let _ = fs::remove_dir_all(etc);
        }
    }
    for root in [POLYWAN_ROOT, EXEC_ROOT] {
        let _ = fs::remove_dir_all(Path::new(root).join(run_id));
    }
    let _ = fs::remove_file(format!("/run/ppp-tb-{run_id}-c.pid"));
    let _ = fs::remove_file(format!("/var/run/ppp-tb-{run_id}-c.pid"));
    let _ = fs::remove_file(format!("/run/pppd/ppp-tb-{run_id}-c.pid"));
    let _ = fs::remove_file(format!("/etc/ppp/peers/tb-{run_id}-c"));
    if dir.exists() && !keep_dir {
        // As at creation: whoever controls the work root chose what `dir` is.
        check_work_root(work_root)?;
        fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
    }
    if errors.is_empty() {
        Ok(())
    } else {
        bail!("{}", errors.join("; "))
    }
}

/// Writes a script that root will run, as a new file created with mode
/// 0755 (less under a stricter umask): never writable by others, not even
/// for a moment, and no descriptor to an earlier file reaches it.
pub(crate) fn write_executable(p: &Path, text: &str) -> Result<()> {
    write_new(p, text, 0o755)
}

/// Writes `text` to `p` as a new file created with `mode` (less under a
/// stricter umask), removing an earlier file first: no descriptor to an
/// earlier file reaches it and it is never more open than `mode`.
pub(crate) fn write_new(p: &Path, text: &str, mode: u32) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    remove_file(p)?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(p)
        .with_context(|| format!("creating {}", p.display()))?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

/// Removes a file; an absent one is fine.
pub(crate) fn remove_file(p: &Path) -> Result<()> {
    match fs::remove_file(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {}", p.display()))
        }
        _ => Ok(()),
    }
}

/// Whether a record of the run directory exists; an error unless it is a
/// root-owned file only root can write: teardown acts as root on what a
/// record names.
pub(crate) fn trusted_record(p: &Path) -> Result<bool> {
    let Ok(meta) = fs::symlink_metadata(p) else {
        return Ok(false);
    };
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        bail!("{} is not a root-owned file only root can write", p.display());
    }
    Ok(true)
}

/// The DHCPv4 client script: what a distribution's DHCP client does with a
/// lease (address plus default route with a per-interface metric), with the
/// harness realm on the route.
fn udhcpc_script() -> &'static str {
    r#"#!/bin/sh
# polywan-testbed udhcpc script: address and default route with a per-interface
# metric (TB_METRIC) and realm (TB_REALM).
metric=${TB_METRIC:-100}
realm=${TB_REALM:-99}
case "$1" in
  deconfig)
    ip -4 addr flush dev "$interface" scope global
    ;;
  bound|renew)
    for c in $(ip -4 -o addr show dev "$interface" scope global | awk '{print $4}'); do
      [ "${c%/*}" = "$ip" ] || ip -4 addr del "$c" dev "$interface"
    done
    ip -4 addr replace "$ip/$mask" dev "$interface" valid_lft "${lease:-forever}" preferred_lft "${lease:-forever}"
    for r in $router; do
      ip -4 route replace default via "$r" dev "$interface" metric "$metric" realm "$realm" proto dhcp
      break
    done
    # Done: the harness waits for this line (Topology::dhcp_pause).
    echo "$1" >> "${0%/*}/udhcpc-$interface.done"
    ;;
esac
exit 0
"#
}

/// The router's pppd `ip-up`: the operating-system default route and, in
/// a borrowed namespace, the link's `accept_ra` (IPv6CP runs alongside
/// IPCP; a Router Advertisement missed meanwhile comes again).
fn ppp_ip_up_script(metric: u32, accept_ra: Option<&str>) -> String {
    let ra = accept_ra
        .map(|v| format!("sysctl -qw \"net.ipv6.conf.$1.accept_ra={v}\"\n"))
        .unwrap_or_default();
    format!(
        "#!/bin/sh\n# polywan-testbed pppd ip-up: $1 is the interface.\n{ra}ip -4 route replace default dev \"$1\" metric {metric} realm {OS_ROUTE_REALM} proto static\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The guard of `kill_processes`, without a process or namespace of
    /// the host: the protected identities and an unreadable one are
    /// refused, the others killed.
    #[test]
    fn the_root_namespace_and_an_unknown_one_are_never_killed() {
        let (root, test, other) = (
            NsId { dev: 4, ino: 1 },
            NsId { dev: 4, ino: 2 },
            NsId { dev: 4, ino: 3 },
        );
        let spaces: Vec<Ns> = ["root", "substitute", "owned", "unreadable"]
            .into_iter()
            .map(Ns::new)
            .collect();
        let (refused, kill) = killable(&spaces, &[test, root], |name| match name {
            "root" => Ok(root),
            "substitute" => Ok(test),
            "owned" => Ok(other),
            _ => bail!("gone"),
        });
        let kill: Vec<&str> = kill.iter().map(|ns| ns.name()).collect();
        assert_eq!(kill, ["owned"]);
        assert_eq!(refused.len(), 3, "{refused:?}");
        assert!(
            refused[0].starts_with("root: the root network namespace"),
            "{refused:?}"
        );
        assert!(
            refused[1].starts_with("substitute: the root network namespace"),
            "{refused:?}"
        );
        assert!(
            refused[2].contains("unreadable: its identity cannot be read (gone)"),
            "{refused:?}"
        );
    }

    #[test]
    fn a_script_is_a_new_file_others_cannot_write() -> Result<()> {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("polywan-testbed-script-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir)?;
        let p = dir.join("script");
        fs::write(&p, "old")?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o666))?;
        let mut held = fs::OpenOptions::new().write(true).open(&p)?;
        write_executable(&p, "#!/bin/sh\n")?;
        held.write_all(b"injected")?;
        let mode = fs::metadata(&p)?.mode() & 0o7777;
        assert_eq!(mode & 0o022, 0, "mode {mode:o}");
        assert_ne!(mode & 0o100, 0, "mode {mode:o}");
        assert_eq!(fs::read_to_string(&p)?, "#!/bin/sh\n");
        fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
