//! Helpers shared by the acceptance scenarios of `m1.rs` to `m4.rs`.

// Each scenario file uses part of them.
#![allow(dead_code, unused_macros)]

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use testbed::plan::{Family, Node, Uplink};
use testbed::polywan::{self, HealthSpec, UplinkSpec};
use testbed::sendmail::Stub;
use testbed::traffic::tally;
use testbed::{Options, Outcome, Topology};

pub fn build() -> Topology {
    build_with(Options::default())
}

/// `opts` with the agent of this build unless `POLYWAN_TESTBED_BIN` names one.
pub fn build_with(opts: Options) -> Topology {
    assert!(testbed::is_root(), "these tests need root: tests/vm/run-suite.sh");
    let agent_bin = std::env::var_os("POLYWAN_TESTBED_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_polywan-testbed")));
    Topology::build(Options { agent_bin, ..opts }).unwrap_or_else(|e| panic!("{e:#}"))
}

/// The IPv4 and IPv6 variants of scenarios written for either family:
/// tests `<scenario>::ipv4` and `<scenario>::ipv6`, which run
/// `<scenario>(Family::V4)` and `<scenario>(Family::V6)`.
macro_rules! per_family {
    ($($scenario:ident),+ $(,)?) => {$(
        mod $scenario {
            use super::*;

            #[test]
            #[ignore = "needs root and network namespaces"]
            fn ipv4() -> Result<()> {
                super::$scenario(Family::V4)
            }

            #[test]
            #[ignore = "needs root and network namespaces"]
            fn ipv6() -> Result<()> {
                super::$scenario(Family::V6)
            }
        }
    )+};
}

/// An interface the router does not manage (`wanx`), linked to the internet
/// node, which reaches the LAN through it from the returned address of the
/// test servers' prefix, an address the router reaches only through its
/// uplinks (AS-50).
pub fn unmanaged_link(t: &Topology, fam: Family) -> Result<IpAddr> {
    testbed::netns::host(
        "ip",
        [
            "link",
            "add",
            "wanx",
            "netns",
            t.router().name(),
            "type",
            "veth",
            "peer",
            "name",
            "rx",
            "netns",
            t.inet().name(),
        ],
    )?;
    let i = t.inet();
    let remote = testbed::plan::server(fam, 50);
    t.router().ip("link set wanx up")?;
    i.ip("link set rx up")?;
    if fam == Family::V4 {
        t.router().ip("addr add 10.250.0.1/30 dev wanx")?;
        i.ip("addr add 10.250.0.2/30 dev rx")?;
        i.ip("addr add 198.18.100.50/32 dev lo")?;
        i.ip("route add 198.51.100.0/24 via 10.250.0.1 src 198.18.100.50")?;
        for k in ["all", "default", "rx"] {
            i.sysctl(&[&format!("net.ipv4.conf.{k}.rp_filter=0")])?;
        }
        for name in i.run("ls", ["/proc/sys/net/ipv4/conf"])?.split_whitespace() {
            let _ = i.output("sysctl", ["-qw", &format!("net.ipv4.conf.{name}.rp_filter=0")]);
        }
    } else {
        // The test servers' prefix is local to the internet node (AnyIP),
        // and IPv6 has no reverse-path filter.
        t.router().ip("addr add 2001:db8:250::1/64 dev wanx nodad")?;
        i.ip("addr add 2001:db8:250::2/64 dev rx nodad")?;
        // A route's source must be an assigned address (AnyIP is not one).
        i.ip(&format!("addr add {remote}/128 dev lo nodad"))?;
        i.ip(&format!(
            "-6 route add 2001:db8:1::/64 via 2001:db8:250::1 src {remote}"
        ))?;
    }
    Ok(remote)
}

/// Starts the test servers in another node (ports 7000/tcp and 7001/udp).
pub fn serve_in(t: &Topology, node: Node) -> Result<std::process::Child> {
    let log = t.dir().join(format!("server-{}.log", node.short()));
    // The servers listen once the agent says so: a connection made before
    // would be refused (seen on a loaded 6.1 machine, AS-16).
    t.ns(node).spawn_ready(
        &t.agent_bin().to_string_lossy(),
        ["agent", "serve"],
        &log,
        "agent: serving",
    )
}

/// The configuration of a scenario variant over `uplinks`: IPv4 alone for
/// the IPv4 variant; both families for the IPv6 variant, so that IPv6's
/// artifacts coexist with IPv4's (the dual-stack variants).
pub fn stack(fam: Family, uplinks: &[UplinkSpec]) -> String {
    polywan::config(uplinks, stack_families(fam), &HealthSpec::fast(), "", "")
}

/// The families a [`stack`] configuration manages.
pub fn stack_families(fam: Family) -> &'static [Family] {
    match fam {
        Family::V4 => &[Family::V4],
        Family::V6 => &Family::ALL,
    }
}

/// The nftables protocol keyword of a family (`ip`, `ip6`).
pub fn ip(fam: Family) -> &'static str {
    match fam {
        Family::V4 => "ip",
        Family::V6 => "ip6",
    }
}

/// The nftables ICMP keyword of a family (`icmp`, `icmpv6`).
pub fn icmp(fam: Family) -> &'static str {
    match fam {
        Family::V4 => "icmp",
        Family::V6 => "icmpv6",
    }
}

/// The nftables address type of a family.
pub fn addr_type(fam: Family) -> &'static str {
    match fam {
        Family::V4 => "ipv4_addr",
        Family::V6 => "ipv6_addr",
    }
}

/// The prefix of the test servers of a family.
pub fn servers_prefix(fam: Family) -> &'static str {
    match fam {
        Family::V4 => testbed::plan::SERVERS_V4,
        Family::V6 => testbed::plan::SERVERS_V6,
    }
}

/// The LAN client's address of a family.
pub fn lan_client(fam: Family) -> IpAddr {
    match fam {
        Family::V4 => testbed::plan::LAN_CLIENT_V4.into(),
        Family::V6 => testbed::plan::LAN_CLIENT_V6.into(),
    }
}

/// `address:port`, with brackets for IPv6.
pub fn endpoint(address: &str, port: u16) -> String {
    match address.parse::<IpAddr>() {
        Ok(a) => SocketAddr::new(a, port).to_string(),
        Err(_) => format!("{address}:{port}"),
    }
}

/// Rules of PolyWAN (protocol 249) of a family in the router, as `ip rule`
/// lines.
pub fn polywan_rules(t: &Topology, fam: Family) -> Result<Vec<String>> {
    Ok(t.router()
        .run("ip", [fam.flag(), "rule", "show"])?
        .lines()
        .filter(|l| l.contains("proto 249"))
        .map(str::to_owned)
        .collect())
}

/// The route of a family in table `table`, as `ip route` prints it.
pub fn path_route(t: &Topology, fam: Family, table: u32) -> Result<String> {
    let out = t
        .router()
        .output("ip", [fam.flag(), "route", "show", "table", &table.to_string()])?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

pub fn ab() -> Vec<UplinkSpec> {
    vec![UplinkSpec::new(Uplink::A), UplinkSpec::new(Uplink::B)]
}

pub fn abc() -> Vec<UplinkSpec> {
    vec![
        UplinkSpec::new(Uplink::A),
        UplinkSpec::new(Uplink::B),
        UplinkSpec::new(Uplink::C),
    ]
}

/// The members of a family's balancing route (table 1000), by interface
/// name.
pub fn balancing_members(t: &Topology, f: Family) -> Result<Vec<String>> {
    table_members(t, f, 1000)
}

/// The devices of a table's routes, sorted (a selection table: T + 64 + s).
pub fn table_members(t: &Topology, f: Family, table: u32) -> Result<Vec<String>> {
    // A table without routes does not exist: an empty set.
    let out = t
        .router()
        .output("ip", [f.flag(), "route", "show", "table", &table.to_string()])?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut v: Vec<String> = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .filter(|w| w[0] == "dev")
        .map(|w| w[1].to_owned())
        .collect();
    v.sort();
    v.dedup();
    Ok(v)
}

pub fn wait_members(t: &Topology, f: Family, expected: &[&str], timeout: Duration) -> Result<Duration> {
    t.wait_for(&format!("{f} balancing members {expected:?}"), timeout, || {
        Ok(balancing_members(t, f)? == expected)
    })
}

/// Long-lived flows from the client to test servers `first..first+count`.
pub fn start_flows(t: &Topology, f: Family, first: u8, count: u8) -> Result<Vec<testbed::traffic::Flow>> {
    t.start_flows(
        Node::Client,
        (first..first + count).map(|n| testbed::plan::server(f, n)),
        Duration::from_millis(50),
    )
}

/// Stops `flows` and checks, for each of `uplinks`, that at least one ran on
/// it and that every flow on it was uninterrupted (no stall longer than a
/// second): a check that cannot pass because no flow happened to use it.
/// Flows are hashed, so over two equal uplinks 12 flows leave one of them
/// without a flow once in 4,096 runs, 20 flows once in a million.
pub fn flows_on_continuous(flows: Vec<testbed::traffic::Flow>, uplinks: &[Uplink]) -> Result<()> {
    let reports: Vec<_> = flows.into_iter().map(|f| f.stop()).collect::<Result<_>>()?;
    for &u in uplinks {
        let on_u: Vec<_> = reports.iter().filter(|r| r.uplink() == Some(u)).collect();
        assert!(!on_u.is_empty(), "no flow ran on {u}: {reports:?}");
        for r in on_u {
            assert!(r.continuous(Duration::from_secs(1)), "flow on {u} interrupted: {r:?}");
        }
    }
    Ok(())
}

/// The client's pool of source addresses for sample `sample` (0–4) of the
/// statistical scenarios (§14.3): 20 addresses beside its own on the LAN,
/// distinct for every sample, so that with 50 destinations each of the
/// 5,000 connections has a distinct address pair.
pub fn client_sources(t: &Topology, f: Family, sample: u8) -> Result<Vec<IpAddr>> {
    let c = t.ns(Node::Client);
    let mut v = Vec::new();
    for n in 100 + 20 * sample..120 + 20 * sample {
        let a: IpAddr = match f {
            Family::V4 => std::net::Ipv4Addr::new(198, 51, 100, n).into(),
            Family::V6 => format!("2001:db8:1::{n:x}").parse()?,
        };
        let (len, nodad) = if f == Family::V4 { (24, "") } else { (64, " nodad") };
        // Already there from an earlier sample.
        let _ = c.output(
            "ip",
            ["addr", "add", &format!("{a}/{len}"), "dev", "lan"]
                .into_iter()
                .chain(nodad.split_whitespace()),
        );
        v.push(a);
    }
    Ok(v)
}

/// A statistical split (§14.3): five samples of 1,000 connections, each
/// between its own pair of a client source address and one of 50
/// destinations, each through A or B; A's share of the 5,000 is within
/// `centre ± half` per mille, and of each sample within twice that.
/// `one_pair`: every connection between the client's own address and one
/// destination instead (AS-01 with `multipath_hash = "layer4"`).
pub fn split(t: &Topology, f: Family, centre: usize, half: usize) -> Result<()> {
    split_over(t, f, centre, half, false)
}

pub fn split_over(t: &Topology, f: Family, centre: usize, half: usize, one_pair: bool) -> Result<()> {
    let dsts = servers(f, 1, 50, testbed::plan::TCP_PORT);
    let mut on_a = Vec::new();
    for sample in 0..5 {
        let mut r = Vec::new();
        if one_pair {
            r = t.connect_to(Node::Client, &dsts[..1], 1000, false, Duration::from_secs(2))?;
        } else {
            for s in &client_sources(t, f, sample)? {
                let b = testbed::agent::Binding {
                    source: Some(*s),
                    device: None,
                };
                r.extend(t.connect_bound(Node::Client, &dsts, 50, false, Duration::from_secs(2), &b)?);
            }
        }
        let counts = tally(&r);
        assert!(
            r.len() == 1000
                && r.iter().all(|c| c.outcome == Outcome::Ok)
                && counts.keys().all(|u| matches!(u, Some(Uplink::A | Uplink::B))),
            "{f} sample {sample}: every connection succeeds through A or B: {counts:?}"
        );
        on_a.push(counts.get(&Some(Uplink::A)).copied().unwrap_or(0));
    }
    eprintln!("{f} connections through A per sample of 1,000: {on_a:?}");
    let total: usize = on_a.iter().sum();
    assert!(
        (5 * (centre - half)..=5 * (centre + half)).contains(&total),
        "{f}: A got {total} of 5,000 (per sample: {on_a:?})"
    );
    for (sample, n) in on_a.iter().enumerate() {
        assert!(
            (centre - 2 * half..=centre + 2 * half).contains(n),
            "{f} sample {sample}: A got {n} of 1,000 (per sample: {on_a:?})"
        );
    }
    Ok(())
}

pub fn gateway(t: &Topology, f: Family, u: Uplink) -> Result<String> {
    Ok(t.os_default_route(u, f)?
        .flatten()
        .map(|g| g.to_string())
        .unwrap_or_default())
}

pub fn address(t: &Topology, f: Family, u: Uplink) -> Result<String> {
    Ok(t.uplink_address(u, f)?.map(|a| a.to_string()).unwrap_or_default())
}

/// Destinations `ip:port` (`[ip]:port` for IPv6) on test servers
/// `first..first+count`, for example on [`testbed::plan::TCP_PORT`].
pub fn servers(f: Family, first: u8, count: u8, port: u16) -> Vec<String> {
    (first..first + count)
        .map(|n| SocketAddr::new(testbed::plan::server(f, n), port).to_string())
        .collect()
}

/// A counter in the router namespace (table `inet t_<name>`, postrouting
/// priority 300) counting packets that match `selector`.
/// PolyWAN's nftables table as `nft list table` prints it (empty when it
/// does not exist).
pub fn polywan_table(t: &Topology) -> Result<String> {
    let out = t.router().output("nft", ["list", "table", "inet", "polywan"])?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// PolyWAN's table once two listings in a row are equal and `done` holds,
/// within `timeout`: nft lists a table that a transaction changes meanwhile
/// with chains repeated, without an error (measured without PolyWAN on
/// 1.0.6 and 1.1.7: a few listings in a hundred while another process
/// replaces chains of that table; none while it changes another table),
/// and the daemon may still be committing (its offload's transactions).
pub fn settled_polywan_table(t: &Topology, timeout: Duration, done: impl Fn(&str) -> bool) -> Result<String> {
    let mut previous = String::new();
    let mut last = String::new();
    t.wait_for("PolyWAN's table, the same twice in a row", timeout, || {
        last = polywan_table(t)?;
        let settled = last == previous && done(&last);
        previous.clone_from(&last);
        Ok(settled)
    })?;
    Ok(last)
}

pub fn counter(t: &Topology, name: &str, selector: &str) -> Result<()> {
    t.router().nft(&format!(
        "table inet t_{name} {{\n  counter c {{}}\n  chain post {{\n    type filter hook postrouting priority 300; policy accept;\n    {selector} counter name c\n  }}\n}}\n"
    ))
}

pub fn counter_value(t: &Topology, name: &str) -> Result<u64> {
    t.router().counter("inet", &format!("t_{name}"), "c")
}

/// The anonymous counters of an nftables listing, in order.
pub fn counters(listing: &str) -> Vec<u64> {
    listing
        .split("counter packets ")
        .skip(1)
        .filter_map(|c| c.split_whitespace().next()?.parse().ok())
        .collect()
}

/// A named counter of table `<family> <table>` in a node's namespace (the
/// providers' counters of DHCP messages, AS-44).
pub fn provider_counter(t: &Topology, node: Node, family: &str, table: &str, name: &str) -> Result<u64> {
    t.ns(node).counter(family, table, name)
}

/// The IPv6 settings that PolyWAN changes on uplinks A and B and gives back when
/// it no longer manages IPv6 (AS-45, FR-REC-9), as paths under
/// `/proc/sys`.
pub const IPV6_SETTINGS: [&str; 5] = [
    "net/ipv6/conf/all/forwarding",
    "net/ipv6/fib_multipath_hash_policy",
    "net/ipv6/fib_multipath_hash_fields",
    "net/ipv6/conf/wana/ignore_routes_with_linkdown",
    "net/ipv6/conf/wanb/ignore_routes_with_linkdown",
];

/// The values of sysctls in the router.
pub fn sysctl_values(t: &Topology, keys: &[&str]) -> Result<Vec<String>> {
    keys.iter().map(|k| t.router().sysctl_get(k)).collect()
}

/// PolyWAN's IPv6 artifacts in the router, one line each: its IPv6 rules and
/// routes (protocol 249, in any table) and the IPv6 rules of its nftables
/// table. Empty when PolyWAN manages no IPv6 (AS-45).
pub fn ipv6_artifacts(t: &Topology) -> Result<Vec<String>> {
    let mut left = polywan_rules(t, Family::V6)?;
    let routes = t
        .router()
        .run("ip", ["-6", "route", "show", "table", "all", "proto", "249"])?;
    let table = t.router().run("nft", ["list", "table", "inet", "polywan"])?;
    left.extend(
        routes
            .lines()
            .filter(|l| !l.trim().is_empty())
            .chain(table.lines().filter(|l| l.contains("meta nfproto ipv6 ")))
            .map(str::to_owned),
    );
    Ok(left)
}

/// Starts PolyWAN with `config` while the router holds a foreign object that
/// collides with it: online `check-config` fails and startup is refused,
/// both naming `needle` (AS-33).
pub fn assert_refused(t: &Topology, config: &str, needle: &str) -> Result<()> {
    let mut f = t.prepare_polywan(config)?;
    let check = f.cli_config(&["check-config"])?;
    let text = polywan::output_text(&check);
    assert!(!check.status.success() && text.contains(needle), "check-config: {text}");
    f.start(t)?;
    f.wait_exit(t, Duration::from_secs(10))?;
    // Waited for: once (2026-10-06, under the unit) the log was read empty
    // after the exit; the units' record shows how the start went.
    let logged = t.wait_for("the refusal in the daemon log", Duration::from_secs(5), || {
        Ok(f.log().contains(needle))
    });
    assert!(
        logged.is_ok(),
        "expected {needle:?} in:\n{}\nunits:\n{}",
        f.log(),
        std::fs::read_to_string(t.dir().join("units.log")).unwrap_or_default()
    );
    Ok(())
}

/// The [`nft_wrapper`] action that makes an invocation fail. A `-f`
/// invocation reads its input first, as nft does: one that exited without
/// it would fail the daemon's write instead ("Broken pipe", seen on a
/// GitHub runner), without the failure's message.
pub const NFT_FAILS: &str =
    "case \" $* \" in *\" -f \"*) cat > /dev/null ;; esac; echo 'injected nft failure' >&2; exit 1";

/// An `nft` wrapper for `firewall.nft_path` that, while the returned flag
/// file exists, runs the shell commands `action` (for example [`NFT_FAILS`])
/// before its invocations containing one of `matching` (for example
/// `list flowtables`).
pub fn nft_wrapper(t: &Topology, f: &polywan::Polywan, matching: &[&str], action: &str) -> Result<(PathBuf, PathBuf)> {
    let nft = t.router().sh("command -v nft")?.trim().to_owned();
    let flag = f.dir.join("nft-armed");
    let wrapper = t.exec_dir()?.join("nft");
    let patterns: Vec<String> = matching.iter().map(|p| format!("*\" {p} \"*")).collect();
    std::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nif [ -e {flag} ]; then\n  case \" $* \" in {}) {action} ;; esac\nfi\nexec {nft} \"$@\"\n",
            patterns.join("|"),
            flag = flag.display()
        ),
    )?;
    std::fs::set_permissions(&wrapper, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    Ok((wrapper, flag))
}

/// The exit status of a refused startup and its diagnostics, or a failure
/// naming both.
pub fn refused(out: &std::process::Output, status: i32, needle: &str) -> Result<()> {
    let text = polywan::output_text(out);
    anyhow::ensure!(
        out.status.code() == Some(status) && text.contains(needle),
        "expected exit status {status} with {needle:?}, got {:?}:\n{text}",
        out.status
    );
    Ok(())
}

/// The rules (both families) and routes (every table) tagged with
/// `protocol`, as `ip` shows them.
pub fn tagged(t: &Topology, protocol: &str) -> Result<usize> {
    let mut n = 0;
    for args in [
        "-4 -d rule show",
        "-6 -d rule show",
        "-4 route show table all",
        "-6 route show table all",
    ] {
        let v = t.router().ip_json(args)?;
        n += v
            .as_array()
            .into_iter()
            .flatten()
            .filter(|o| o["protocol"].as_str() == Some(protocol))
            .count();
    }
    Ok(n)
}

/// The JSON body of a state file of `kind`, read as a black box: its
/// header line must be `polywan KIND 2 FORMAT` (IMPL-5).
pub fn state_body(path: &std::path::Path, kind: &str) -> Result<serde_json::Value> {
    let text = std::fs::read_to_string(path)?;
    let (header, body) = text
        .split_once('\n')
        .ok_or_else(|| anyhow::anyhow!("{}: no header", path.display()))?;
    anyhow::ensure!(
        header.starts_with(&format!("polywan {kind} 2 ")),
        "{}: header {header:?}",
        path.display()
    );
    Ok(serde_json::from_str(body)?)
}

/// The daemon's stall control file (`POLYWAN_TEST_STALL_FILE`, a test hook
/// of the `test-hooks` build, AS-86): the tasks it names stop between two
/// operations until it no longer names them.
pub struct Stall {
    path: PathBuf,
}

impl Stall {
    pub fn new(f: &mut polywan::Polywan) -> Result<Stall> {
        let path = f.dir.join("stall");
        std::fs::write(&path, "")?;
        f.set_env("POLYWAN_TEST_STALL_FILE", &path.display().to_string());
        Ok(Stall { path })
    }

    /// Stalls `task` (`state`, `observer`, `reconciler`, `prober`,
    /// `reconciler-op`, `stop`).
    pub fn set(&self, task: &str) -> Result<()> {
        self.write(&format!("{task}\n"))
    }

    /// [`Stall::set`] while the daemon runs, returning once it has read the
    /// file: what the scenario does next meets the stall.
    pub fn set_running(&self, t: &Topology, f: &polywan::Polywan, task: &str) -> Result<()> {
        let line = format!("stall file in effect: {task:?}");
        let before = f.log().matches(&line).count();
        self.set(task)?;
        f.wait_log(t, &line, before + 1, Duration::from_secs(10)).map(drop)
    }

    pub fn clear(&self) -> Result<()> {
        self.write("")
    }

    /// Replaced at once: the daemon never reads a truncated file.
    fn write(&self, text: &str) -> Result<()> {
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, text)?;
        Ok(std::fs::rename(&tmp, &self.path)?)
    }
}

/// The daemon's failure-injection control file (`POLYWAN_TEST_FAULTS`, a test
/// hook of the `test-hooks` build): armed with n, the next n steps of the
/// reconciler or of cleanup succeed and the following ones fail until it is
/// disarmed; the steps are listed in `<file>.steps`.
pub struct Faults {
    path: PathBuf,
}

impl Faults {
    pub fn new(f: &mut polywan::Polywan) -> Faults {
        let path = f.dir.join("faults");
        f.set_env("POLYWAN_TEST_FAULTS", &path.display().to_string());
        Faults { path }
    }

    pub fn steps_path(&self) -> PathBuf {
        let mut p = self.path.clone().into_os_string();
        p.push(".steps");
        PathBuf::from(p)
    }

    pub fn arm(&self, n: usize) -> Result<()> {
        let _ = std::fs::remove_file(self.steps_path());
        std::fs::write(&self.path, n.to_string())?;
        Ok(())
    }

    /// Fails every step whose name contains `text`, until disarmed.
    pub fn arm_matching(&self, text: &str) -> Result<()> {
        let _ = std::fs::remove_file(self.steps_path());
        std::fs::write(&self.path, format!("match:{text}"))?;
        Ok(())
    }

    /// Every step whose name contains `text` runs, then reports a failure
    /// (`after:`), until disarmed.
    pub fn arm_matching_after(&self, text: &str) -> Result<()> {
        let _ = std::fs::remove_file(self.steps_path());
        std::fs::write(&self.path, format!("after:{text}"))?;
        Ok(())
    }

    /// Like [`Faults::arm_matching`], and a failing route replacement also
    /// removes the route: the empty-table outcome of an IPv6 multipath
    /// replacement that fails after the first insertion (FR-ROUTE-2).
    pub fn arm_empty(&self, text: &str) -> Result<()> {
        let _ = std::fs::remove_file(self.steps_path());
        std::fs::write(&self.path, format!("empty:{text}"))?;
        Ok(())
    }

    /// Aborts the daemon at the first step whose name contains `text`.
    pub fn arm_crash(&self, text: &str) -> Result<()> {
        let _ = std::fs::remove_file(self.steps_path());
        std::fs::write(&self.path, format!("crash:{text}"))?;
        Ok(())
    }

    pub fn disarm(&self) -> Result<()> {
        let _ = std::fs::remove_file(&self.path);
        Ok(())
    }

    pub fn steps(&self) -> Vec<String> {
        std::fs::read_to_string(self.steps_path())
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    pub fn injected(&self) -> bool {
        self.steps().iter().any(|l| l.ends_with(" failed"))
    }
}

/// Nothing a failed attempt sent reached a provider: no TCP SYN, UDP
/// datagram or ICMP echo request to a test server on any uplink.
pub fn no_server_traffic(all: &[(Uplink, testbed::capture::Packet)], what: &str) {
    let servers: [testbed::plan::Prefix; 2] = [
        testbed::plan::SERVERS_V4.parse().unwrap(),
        testbed::plan::SERVERS_V6.parse().unwrap(),
    ];
    let leaked: Vec<&testbed::capture::Packet> = all
        .iter()
        .map(|(_, p)| p)
        .filter(|p| servers.iter().any(|s| p.to(s)) && !p.is_plumbing())
        .collect();
    assert!(
        leaked.is_empty(),
        "{what}: {}",
        testbed::capture::listing(leaked.into_iter())
    );
}

/// Whether PolyWAN's flowtable exists in the router namespace.
pub fn flowtable_exists(t: &Topology) -> Result<bool> {
    Ok(t.router().sh("nft list flowtables")?.contains("ofl_ft"))
}

#[allow(unused_imports)]
pub use testbed::schema::validate;

/// The active finding of `code` in a status document.
pub fn finding(status: &serde_json::Value, code: ::polywan::doc::Code) -> Option<&serde_json::Value> {
    status["findings"]["entries"]
        .as_array()?
        .iter()
        .find(|f| f["code"] == code.as_str())
}

/// The router namespace's conntrack entries, read by
/// PolyWAN's own ctnetlink dump from a thread that enters the namespace:
/// `conntrack -L` shows labels only by the names of a `connlabel.conf`.
pub fn conntrack(t: &Topology) -> Result<Vec<::polywan::netlink::conntrack::Entry>> {
    in_router(t, || {
        ::polywan::netlink::conntrack::dump_blocking(::polywan::netlink::conntrack::Filter::All)
            .map_err(|e| anyhow::anyhow!("conntrack dump: {e}"))
    })
}

/// Runs `f` in a thread inside the router namespace.
fn in_router<T: Send + 'static>(t: &Topology, f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    let path = std::path::Path::new(testbed::netns::RUN_DIR).join(t.router().name());
    std::thread::spawn(move || -> Result<T> {
        let ns = std::fs::File::open(&path)?;
        nix::sched::setns(&ns, nix::sched::CloneFlags::CLONE_NEWNET)?;
        f()
    })
    .join()
    .map_err(|_| anyhow::anyhow!("the reader in the router namespace panicked"))?
}

/// The router namespace's nftables generation (the fixtures' capture: read before the
/// listings, so that the kernel's dumps can be checked against them).
pub fn nft_generation(t: &Topology) -> Result<u32> {
    in_router(t, || {
        ::polywan::netlink::nftables::generation_blocking().map_err(|e| anyhow::anyhow!("generation: {e}"))
    })
}

/// The kernel's dumps of the rules of iptables-nft's tables in the router
/// namespace, as the fixtures keep them: `[family, table, [datagram
/// in hex…]]` for `filter`, `nat`, `mangle`, `raw` and `security` of `ip`
/// and `ip6` (an absent table dumps no rule).
pub fn xt_dumps(t: &Topology) -> Result<serde_json::Value> {
    use ::polywan::netlink::nftables::{IPV4, IPV6, rule_datagrams_blocking};
    in_router(t, || {
        let mut out = Vec::new();
        for (name, family) in [("ip", IPV4), ("ip6", IPV6)] {
            for table in ["filter", "nat", "mangle", "raw", "security"] {
                let d = rule_datagrams_blocking(family, table).map_err(|e| anyhow::anyhow!("{name} {table}: {e}"))?;
                let hex: Vec<String> = d
                    .iter()
                    .map(|x| x.iter().map(|b| format!("{b:02x}")).collect())
                    .collect();
                out.push(serde_json::json!([name, table, hex]));
            }
        }
        Ok(serde_json::Value::Array(out))
    })
}

/// The UDP entry whose original direction leaves `src` from `port`.
pub fn udp_entry(
    entries: &[::polywan::netlink::conntrack::Entry],
    src: IpAddr,
    port: u16,
) -> Option<&::polywan::netlink::conntrack::Entry> {
    use ::polywan::netlink::conntrack::{IPPROTO_UDP, Ports};
    entries.iter().find(|e| {
        e.original.protocol == IPPROTO_UDP
            && e.original.src == src
            && matches!(e.original.ports, Ports::Ports { src, .. } if src == port)
    })
}

/// The overlay's table, as a wg-quick file sets it.
pub const TABLE: u32 = 51820;

/// The overlay's transport mark: the lowest from wg-quick's 51820 outside
/// the PolyWAN field and Tailscale's byte, the one FR-ROUTE-7's remedy
/// proposes first (`0xca6c` with the default field).
pub fn transport_mark() -> u32 {
    free_mark(51820)
}

/// The lowest mark from `from` outside the PolyWAN field and Tailscale's
/// byte: another overlay's transport mark is `free_mark(transport_mark() +
/// 1)` (with the field 0x000000ff, `transport_mark() | 1` is in it).
pub fn free_mark(from: u32) -> u32 {
    let forbidden = polywan::mask() | ::polywan::overlay::TAILSCALE_MASK;
    let mut v = from;
    while v & forbidden != 0 {
        let b = 31 - (v & forbidden).leading_zeros();
        v = ((v >> b) + 1) << b;
    }
    v
}

/// A configuration over A and B in `families` declaring the overlays
/// `overlays`, with `routing` keys and `extra` appended.
pub fn overlay_config(families: &[Family], overlays: &[&str], routing: &str, extra: &str) -> String {
    let mut text = String::new();
    for o in overlays {
        text += &format!("[[overlay]]\ninterface = \"{o}\"\n");
    }
    text += extra;
    polywan::config(&ab(), families, &HealthSpec::fast(), routing, &text)
}

/// The router's wg0 to WireGuard server 1 over `fam`, like a wg-quick
/// file with `Table = 51820` and `FwMark = 0xca6c`, and the administrator's
/// masquerade on wg0 so that the server routes the replies of forwarded
/// traffic (FR-ROUTE-9's documentation).
pub fn wg_quick(t: &Topology, fam: Family, keepalive: Option<u16>) -> Result<testbed::vpn::WgPeer> {
    let peer = t.start_wireguard_peer(1)?;
    t.wireguard_client(
        &peer,
        &testbed::vpn::WgClient {
            endpoint: fam,
            fwmark: Some(transport_mark()),
            table: Some(TABLE),
            keepalive,
            ..testbed::vpn::WgClient::default()
        },
    )?;
    t.router().nft(
        "table inet wgnat {\n  chain post {\n    type nat hook postrouting priority 100; policy accept;\n    oifname \"wg0\" masquerade\n  }\n}\n",
    )?;
    Ok(peer)
}

/// An IPv4 configuration over A and B with `extra` appended.
pub fn with(extra: &str) -> String {
    polywan::config(&ab(), &[Family::V4], &HealthSpec::fast(), "", extra)
}

/// A `[notify.email]` table from `from` to `to`, with `more` keys.
pub fn email(from: &str, to: &[&str], more: &str) -> String {
    let to: Vec<String> = to.iter().map(|a| format!("\"{a}\"")).collect();
    format!("[notify.email]\nfrom = \"{from}\"\nto = [{}]\n{more}", to.join(", "))
}

/// `[notify]` with the `notify` keys, and email from router@example.com to
/// `to` through `sendmail` with `more` (keys of `[notify.email]`, then
/// other tables).
pub fn notify_email(sendmail: &std::path::Path, notify: &str, to: &[&str], more: &str) -> String {
    let more = format!("sendmail = \"{}\"\n{more}", sendmail.display());
    format!("[notify]\n{notify}{}", email("router@example.com", to, &more))
}

/// The event types that email selects by default (FR-MAIL-2).
pub const MAILED: [&str; 12] = [
    "daemon_started",
    "daemon_stopping",
    "config_reloaded",
    "reload_failed",
    "path_state_changed",
    "active_set_changed",
    "uplink_drained",
    "uplink_undrained",
    "status_degraded",
    "status_recovered",
    "outage_started",
    "outage_ended",
];

/// Waits until every event after sequence number `after` of the types
/// `kinds` is in a message that the stub accepted: none waits in a batch
/// or for a retry.
pub fn wait_mailed(t: &Topology, f: &polywan::Polywan, stub: &Stub, after: u64, kinds: &[&str]) -> Result<()> {
    t.wait_for("the emails of the events", Duration::from_secs(20), || {
        let bodies: String = stub
            .calls()?
            .into_iter()
            .filter(|c| c.mode == "accept")
            .filter_map(|c| Some(c.message?.body))
            .collect();
        Ok(f.events()?
            .iter()
            .filter(|(seq, kind, _)| *seq > after && kinds.contains(&kind.as_str()))
            .all(|(_, kind, l)| bodies.contains(&format!("{} {kind}", l.split(' ').next().unwrap_or("")))))
    })
    .map(|_| ())
}

/// Every event after `after` of the types `kinds` is in exactly one
/// message the stub accepted: none sent twice (a
/// slow start can split the startup's events across two batches, each
/// event once: FR-MAIL-2's coalescing, with these cases' 1 s window).
pub fn assert_mailed_once(f: &polywan::Polywan, stub: &Stub, after: u64, kinds: &[&str]) -> Result<()> {
    let bodies: Vec<String> = stub
        .calls()?
        .into_iter()
        .filter(|c| c.mode == "accept")
        .filter_map(|c| Some(c.message?.body))
        .collect();
    for (_, kind, l) in f
        .events()?
        .iter()
        .filter(|(seq, kind, _)| *seq > after && kinds.contains(&kind.as_str()))
    {
        let line = format!("{} {kind}", l.split(' ').next().unwrap_or(""));
        let n = bodies.iter().filter(|b| b.contains(&line)).count();
        anyhow::ensure!(n == 1, "{line} in {n} accepted messages: {bodies:?}");
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Recording hooks and rapid toggling (FR-EV-4, FR-HOOK-2: AS-87, AS-93).

/// A hook that records each run: the event's JSON from its standard input
/// and its whole environment, one pair of files per run (`PID.json`, then
/// `PID.done`, the environment, renamed into place once complete). It runs
/// as the configured hook user, so the directory is open to everyone.
pub struct RecordingHook {
    dir: PathBuf,
}

/// One run of a [`RecordingHook`].
#[derive(Debug, Clone)]
pub struct Record {
    /// The event as the hook read it on standard input.
    pub event: serde_json::Value,
    /// The hook's environment.
    pub env: std::collections::BTreeMap<String, String>,
}

impl RecordingHook {
    /// A hook recording into a new directory `name` of the run's directory.
    pub fn new(t: &Topology, name: &str) -> Result<RecordingHook> {
        use std::os::unix::fs::PermissionsExt;
        let dir = t.exec_dir()?.join(name);
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777))?;
        Ok(RecordingHook { dir })
    }

    /// The `[[notify.hook]]` table, for the event types `events` (every
    /// type when `None`).
    pub fn table(&self, events: Option<&[&str]>) -> String {
        let script = format!(
            "f={}/$$; cat > $f.json; env -0 > $f.tmp; mv $f.tmp $f.done",
            self.dir.display()
        );
        let mut table = format!("[[notify.hook]]\ncommand = [\"/bin/sh\", \"-c\", {script:?}]\n");
        if let Some(events) = events {
            let list: Vec<String> = events.iter().map(|e| format!("{e:?}")).collect();
            table += &format!("events = [{}]\n", list.join(", "));
        }
        table
    }

    /// The runs completed so far, in the order of their events.
    pub fn records(&self) -> Result<Vec<Record>> {
        let mut records = Vec::new();
        for entry in std::fs::read_dir(&self.dir)?.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(base) = name.strip_suffix(".done") else {
                continue;
            };
            let env = std::fs::read(entry.path())?;
            let env = String::from_utf8_lossy(&env)
                .split('\0')
                .filter_map(|l| l.split_once('='))
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
            let json = std::fs::read_to_string(self.dir.join(format!("{base}.json")))?;
            records.push(Record {
                event: serde_json::from_str(&json).with_context(|| format!("hook input {json:?}"))?,
                env,
            });
        }
        records.sort_by_key(|r| r.event["seq"].as_u64());
        Ok(records)
    }

    /// The runs for events of `kind`.
    pub fn of(&self, kind: &str) -> Result<Vec<Record>> {
        Ok(self
            .records()?
            .into_iter()
            .filter(|r| r.event["type"] == kind)
            .collect())
    }
}

/// A shell loop in the router namespace that runs `add`, waits 50 ms, runs
/// `remove` and waits 50 ms again, for `secs` seconds, the last command
/// being a removal.
pub struct Toggle {
    child: std::process::Child,
    started: std::time::Instant,
    secs: u64,
}

impl Toggle {
    pub fn start(t: &Topology, add: &str, remove: &str, secs: u64) -> Result<Toggle> {
        let script = format!(
            "end=$(( $(date +%s) + {secs} )); while [ $(date +%s) -lt $end ]; do {add}; sleep 0.05; {remove}; sleep 0.05; done"
        );
        let log = t.dir().join("toggle.log");
        let started = std::time::Instant::now();
        let child = t.router().spawn("sh", ["-c", script.as_str()], &log)?;
        Ok(Toggle { child, started, secs })
    }

    /// When the loop began.
    pub fn started(&self) -> std::time::Instant {
        self.started
    }

    /// Whether the loop has ended (a failure of one of its commands is
    /// not detected: the cases check what the loop is for).
    pub fn finished(&mut self) -> Result<bool> {
        Ok(self.child.try_wait()?.is_some())
    }

    /// Waits for the loop to end.
    pub fn wait(&mut self) -> Result<()> {
        let status = self.child.wait()?;
        anyhow::ensure!(
            status.success(),
            "the toggling loop ({} s) ended with {status}",
            self.secs
        );
        Ok(())
    }
}

impl Drop for Toggle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The time of an event of the ring (millisecond precision).
pub fn event_time(e: &serde_json::Value) -> Result<std::time::SystemTime> {
    e["time"]
        .as_str()
        .and_then(::polywan::events::parse_rfc3339)
        .with_context(|| format!("no time in {e}"))
}

/// FR-EV-4 on the damped events of one object, in order: each with its
/// previous and current states (the first may have no previous one: an
/// object's first appearance) and a count of at least 1, the first with
/// 1, and consecutive ones at least 10 s apart (50 ms for the milliseconds
/// of the timestamps).
pub fn assert_damped(events: &[serde_json::Value], what: &str) -> Result<()> {
    for (i, e) in events.iter().enumerate() {
        anyhow::ensure!(
            (i == 0 || !e["old"].is_null()) && !e["new"].is_null() && e["changes"].as_u64().is_some_and(|c| c >= 1),
            "{what}: an event without old, new or changes: {e}"
        );
    }
    if let Some(first) = events.first() {
        anyhow::ensure!(first["changes"] == 1, "{what}: the first event's changes: {first}");
    }
    for pair in events.windows(2) {
        anyhow::ensure!(
            pair[1]["old"] == pair[0]["new"],
            "{what}: an event's old is not the state reported before: {} then {}",
            pair[0],
            pair[1]
        );
        let gap = event_time(&pair[1])?.duration_since(event_time(&pair[0])?)?;
        anyhow::ensure!(
            gap >= Duration::from_millis(9950),
            "{what}: events {gap:?} apart (< 10 s): {} then {}",
            pair[0],
            pair[1]
        );
    }
    Ok(())
}

/// The log's lines (since `from`, a byte offset) of the damped event type
/// `kind`: the lines the daemon writes for emitted events.
pub fn damped_log_lines(f: &polywan::Polywan, from: usize, kind: &str) -> Vec<String> {
    let log = f.log();
    log.get(from..)
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains(&format!("{kind}: ")) && !l.contains("DEBUG"))
        .map(str::to_owned)
        .collect()
}

/// The log lines, the ring's events and the hook's runs of one damped
/// object are the same events: one line per event with its message, the
/// hook's records of the same `seq`, `old`, `new` and `changes`, with
/// `POLYWAN_EVENT` and without `POLYWAN_CODE` for an event with no `code`.
pub fn assert_same_everywhere(
    ring: &[serde_json::Value],
    lines: &[String],
    records: &[Record],
    what: &str,
) -> Result<()> {
    anyhow::ensure!(
        lines.len() == ring.len(),
        "{what}: {} log lines for {} events:\n{}\n{ring:#?}",
        lines.len(),
        ring.len(),
        lines.join("\n")
    );
    // In order: two events can have the same message (a count repeated).
    // The line's fields: the object as KIND:NAME, the code, old and new as
    // JSON (FR-EV-4: the same events).
    for (e, line) in ring.iter().zip(lines) {
        let message = e["message"].as_str().context("message")?;
        let o = &e["object"];
        let changes = format!("changes={}", e["changes"]);
        anyhow::ensure!(
            line.split_whitespace().any(|w| w == changes),
            "{what}: the log line {line:?} lacks {changes:?} of the event {e}"
        );
        let mut fields = vec![format!(
            "{message} object={}:{}",
            o["kind"].as_str().unwrap_or(""),
            o["name"].as_str().unwrap_or("")
        )];
        if let Some(code) = e["code"].as_str() {
            anyhow::ensure!(
                line.contains(&format!("code={code} ")) || line.contains(&format!("code=\"{code}\"")),
                "{what}: the log line {line:?} lacks the code field {code:?} of the event {e}"
            );
        }
        for k in ["old", "new"] {
            if !e[k].is_null() {
                fields.push(format!("{k}={}", e[k]));
            }
        }
        for field in fields {
            anyhow::ensure!(
                line.contains(&field),
                "{what}: the log line {line:?} lacks {field:?} of the event {e}"
            );
        }
    }
    anyhow::ensure!(
        records.len() == ring.len(),
        "{what}: {} hook runs for {} events",
        records.len(),
        ring.len()
    );
    for (e, r) in ring.iter().zip(records) {
        for field in ["seq", "type", "old", "new", "changes", "message"] {
            anyhow::ensure!(
                e[field] == r.event[field],
                "{what}: {field} differs: {e} vs {}",
                r.event
            );
        }
        anyhow::ensure!(
            r.env.get("POLYWAN_EVENT").map(String::as_str) == e["type"].as_str(),
            "{what}: POLYWAN_EVENT {:?}",
            r.env
        );
        anyhow::ensure!(
            r.env.contains_key("POLYWAN_CODE") == e.get("code").is_some(),
            "{what}: POLYWAN_CODE {:?} for {e}",
            r.env
        );
    }
    Ok(())
}

/// FR-HOOK-2 on one run of a recording hook: `POLYWAN_OBJECT` is
/// `KIND:NAME` of the event's object, `POLYWAN_UPLINK` and `POLYWAN_FAMILY`
/// are set exactly when the object has them, `POLYWAN_CODE` exactly when the
/// event has `code`, `POLYWAN_REASON`, `POLYWAN_OLD` and `POLYWAN_NEW`
/// exactly when it has the field (a string as it is, another value as
/// JSON), no other
/// `POLYWAN_*` variable, `PATH` as specified and nothing else but what the
/// shell running the hook adds (`PWD`, `OLDPWD`, `SHLVL`, `_`).
pub fn assert_hook_environment(r: &Record) -> Result<()> {
    let (e, env) = (&r.event, &r.env);
    let var = |k: &str| env.get(k).map(String::as_str);
    anyhow::ensure!(var("POLYWAN_EVENT") == e["type"].as_str(), "event: {env:?} for {e}");
    let object = e["object"].as_object().map(|o| {
        format!(
            "{}:{}",
            o.get("kind").and_then(|v| v.as_str()).unwrap_or(""),
            o.get("name").and_then(|v| v.as_str()).unwrap_or("")
        )
    });
    anyhow::ensure!(var("POLYWAN_OBJECT") == object.as_deref(), "object: {env:?} for {e}");
    for (variable, field) in [("POLYWAN_UPLINK", "uplink"), ("POLYWAN_FAMILY", "family")] {
        anyhow::ensure!(
            var(variable) == e["object"][field].as_str(),
            "{variable}: {env:?} for {e}"
        );
    }
    anyhow::ensure!(
        var("POLYWAN_CODE") == e["code"].as_str(),
        "POLYWAN_CODE: {env:?} for {e}"
    );
    // Strings as they are, other values as JSON, absent without the field.
    for (variable, field) in [
        ("POLYWAN_OLD", "old"),
        ("POLYWAN_NEW", "new"),
        ("POLYWAN_REASON", "reason"),
    ] {
        let ok = match (&e[field], var(variable)) {
            (serde_json::Value::Null, v) => v.is_none(),
            (serde_json::Value::String(s), v) => v == Some(s.as_str()),
            (other, Some(v)) => serde_json::from_str::<serde_json::Value>(v).is_ok_and(|v| &v == other),
            (_, None) => false,
        };
        anyhow::ensure!(ok, "{variable}: {env:?} for {e}");
    }
    let known = [
        "POLYWAN_EVENT",
        "POLYWAN_OBJECT",
        "POLYWAN_UPLINK",
        "POLYWAN_FAMILY",
        "POLYWAN_OLD",
        "POLYWAN_NEW",
        "POLYWAN_REASON",
        "POLYWAN_CODE",
    ];
    anyhow::ensure!(
        env.keys()
            .all(|k| known.contains(&k.as_str()) || ["PATH", "PWD", "OLDPWD", "SHLVL", "_"].contains(&k.as_str())),
        "unexpected variables: {env:?}"
    );
    anyhow::ensure!(var("PATH") == Some("/usr/sbin:/usr/bin:/sbin:/bin"), "PATH: {env:?}");
    Ok(())
}

/// The events after `cursor` that `keep` selects, once the last of them is
/// 11 s old: an object's held change is due 10 s after its previous event
/// (FR-EV-4), so nothing more follows. Fails after `within`, or when there
/// is none.
pub fn events_until_quiet(
    f: &polywan::Polywan,
    cursor: u64,
    keep: impl Fn(&serde_json::Value) -> bool,
    within: Duration,
) -> Result<Vec<serde_json::Value>> {
    let start = std::time::Instant::now();
    loop {
        let events: Vec<serde_json::Value> = f.events_json(cursor)?.into_iter().filter(|e| keep(e)).collect();
        if let Some(last) = events.last() {
            let age = std::time::SystemTime::now()
                .duration_since(event_time(last)?)
                .unwrap_or_default();
            if age >= Duration::from_secs(11) {
                return Ok(events);
            }
        }
        anyhow::ensure!(start.elapsed() < within, "no quiet after the events: {events:#?}");
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// A wg-quick file in the host's /etc/wireguard for interface `name`,
/// removed when dropped (scenarios side by side use their own names); an
/// existing file is never overwritten, and the directory goes too when
/// the test created it.
pub struct WgQuickFile {
    path: std::path::PathBuf,
    created_dir: bool,
}

impl WgQuickFile {
    pub fn write(name: &str, endpoint: &str) -> Result<WgQuickFile> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let dir = std::path::Path::new("/etc/wireguard");
        let created_dir = !dir.exists();
        if created_dir {
            std::fs::DirBuilder::new().mode(0o700).create(dir)?;
        }
        let path = dir.join(format!("{name}.conf"));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("{} (never overwritten)", path.display()))?;
        std::io::Write::write_all(
            &mut file,
            format!(
                "[Interface]\nPrivateKey = not-a-key\n\n[Peer]\nPublicKey = not-a-key\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0\n"
            )
            .as_bytes(),
        )?;
        Ok(WgQuickFile { path, created_dir })
    }
}

impl Drop for WgQuickFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        if self.created_dir {
            let _ = std::fs::remove_dir("/etc/wireguard");
        }
    }
}

/// Whether a connection was observed through WireGuard tunnel 1.
pub fn in_wg1(c: &testbed::ConnResult) -> bool {
    c.observed.map(|o| testbed::plan::tunnel_of(o.ip())) == Some(Some(testbed::plan::Tunnel::Wireguard(1)))
}

/// Whether every connection succeeded through WireGuard tunnel 1.
pub fn through_tunnel(r: &[testbed::ConnResult]) -> bool {
    !r.is_empty() && r.iter().all(|c| c.outcome == Outcome::Ok && in_wg1(c))
}

/// Whether PolyWAN's table holds the kill switch's stages.
pub fn stages_installed(t: &Topology) -> bool {
    t.router().sh("nft list chain inet polywan ks_post").is_ok()
}

/// A private network on A's link in each family (FR-KS-12): provider A
/// holds its first address, the router only an on-link route through
/// wana.
pub fn private_on_a(t: &Topology) -> Result<()> {
    t.ns(Node::IspA).ip("addr add 10.71.0.1/24 dev wan")?;
    t.ns(Node::IspA).ip("addr add fd71::1/64 dev wan nodad")?;
    t.router().ip("route add 10.71.0.0/24 dev wana")?;
    t.router().ip("-6 route add fd71::/64 dev wana")?;
    Ok(())
}

/// The status's local networks of uplink `name` in `fam`.
pub fn local_of<'a>(s: &'a serde_json::Value, name: &str, fam: Family) -> &'a serde_json::Value {
    s["kill_switch"]["local_networks"]
        .as_array()
        .and_then(|v| v.iter().find(|l| l["uplink"] == name))
        .map_or(&serde_json::Value::Null, |l| &l["families"][fam.to_string().as_str()])
}

/// Why groups cannot attach on this platform with this release, if they
/// cannot: the eBPF loader misreads the kernel's version (Raspberry Pi OS,
/// FR-GRP-1's `Loader`; aya's epoch parsing), which the daemon reports as
/// groups unavailable with that reason.
/// Only that misread on ARM: any other failure, and any failure on the
/// x86_64 targets, leaves the tests to run and fail.
pub fn group_links_unavailable() -> Option<String> {
    use ::polywan::groups::program::{Error, loader_creates_links};
    let e = loader_creates_links().err()?;
    // Debian's epoch (`1:6.18.50`) read as the major version (`1.6.18`);
    // no kernel PolyWAN supports is below 3.
    let epoch_as_major = |v: &str| {
        v.split('.')
            .next()
            .and_then(|m| m.parse::<u32>().ok())
            .is_some_and(|m| m < 3)
    };
    let misread = matches!(&e, Error::LoaderCannotLink { version: Some(v) } if epoch_as_major(v));
    (misread && cfg!(any(target_arch = "aarch64", target_arch = "arm"))).then(|| e.to_string())
}

/// A line for the operator that libtest does not capture (a passing
/// test's `eprintln!` is shown only on failure): a skip, a cause left out,
/// a tolerated outcome.
pub fn notice(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// For a test that needs groups to attach: true, with a line saying the
/// test is skipped and why, where [`group_links_unavailable`] says so; the
/// daemon's report of that state is checked by AS-92 and the kernel tests.
pub fn skip_without_group_links() -> bool {
    let Some(why) = group_links_unavailable() else {
        return false;
    };
    let test = std::thread::current().name().unwrap_or("this test").to_owned();
    notice(&format!(
        "{test}: groups are unavailable on this platform ({why}): skipped"
    ));
    true
}

/// Whether the running kernel is one of those that see a new interval set
/// empty while they commit a ruleset: measured on 6.18.50, 7.0 and 7.1,
/// not on 6.1 and 6.12 (6.13 to 6.17 unmeasured; upstream's fix
/// 1e3b9e1c77fe is in no release yet), so 6.18 and later. It also excuses
/// a reset on a release that carries the fix: bound it once a fixed
/// release (or a stable backport) enters the test matrix.
pub fn set_commit_bug() -> bool {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut v = release.trim().split(['.', '-', '+']).map(|n| n.parse::<u32>().ok());
    matches!((v.next().flatten(), v.next().flatten()), (Some(major), Some(minor)) if (major, minor) >= (6, 18))
}

/// The bindings of `kind` (`uplink`, `overlay`, `selection`, `group`) that
/// `status` shows: key, number, in use, by number.
pub fn bindings(f: &polywan::Polywan, kind: &str) -> Result<Vec<(String, u64, bool)>> {
    let status = f.status()?;
    let kinds = status["bindings"]["kinds"].as_array().context("bindings")?;
    let of = kinds
        .iter()
        .find(|k| k["kind"] == kind)
        .with_context(|| format!("{kind} bindings"))?;
    let mut v: Vec<(String, u64, bool)> = of["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|b| {
            (
                b["key"].as_str().unwrap_or_default().to_owned(),
                b["number"].as_u64().unwrap_or(0),
                b["in_use"] == true,
            )
        })
        .collect();
    v.sort_by_key(|b| b.1);
    Ok(v)
}
