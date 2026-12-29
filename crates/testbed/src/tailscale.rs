//! Tailscale with a self-hosted control server in the namespaces: headscale on
//! the internet node, an exit node on the
//! internet node and tailscaled on the router, the release binaries found
//! in `PATH` (Tailscale 1.104.1 and headscale 0.29.4, provisioned on the
//! test machines by checksum). The control server's DERP map names one
//! region that answers nothing, so the nodes use direct paths and nothing
//! leaves the topology (spike S6a). Each daemon has its own state directory
//! and socket in the run directory and is stopped when dropped.

use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Child;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::plan::{self, Family};
use crate::topology::Topology;

/// A daemon of the harness, stopped when dropped.
pub struct Daemon {
    child: Child,
    pub log: PathBuf,
}

impl Daemon {
    /// Whether it has exited, and with success.
    pub fn exited(&mut self) -> Result<Option<bool>> {
        Ok(self.child.try_wait()?.map(|s| s.success()))
    }
}

/// The last 64 KiB of the log at `path`, for a failure's report.
fn log_tail(path: &std::path::Path) -> String {
    use std::io::{Read as _, Seek as _};
    let tail = || -> std::io::Result<String> {
        let mut f = fs::File::open(path)?;
        let len = f.metadata()?.len();
        f.seek(std::io::SeekFrom::Start(len.saturating_sub(64 * 1024)))?;
        let mut b = Vec::new();
        f.take(64 * 1024).read_to_end(&mut b)?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    };
    tail().unwrap_or_else(|e| format!("{} unreadable: {e}", path.display()))
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// headscale on the internet node.
pub struct Headscale {
    _daemon: Daemon,
    config: PathBuf,
    /// A reusable pre-authorised key.
    pub key: String,
    /// The URL the nodes log in with.
    pub url: String,
    /// The same by address, for nodes without the test's DNS.
    pub address_url: String,
}

/// A tailscaled.
pub struct Tailscaled {
    pub daemon: Daemon,
    pub socket: PathBuf,
    node: plan::Node,
}

impl Topology {
    fn headscale_cli(&self, config: &std::path::Path, args: &[&str]) -> Result<String> {
        let mut all = vec!["-c", config.to_str().context("path")?];
        all.extend(args);
        self.inet().run("headscale", all)
    }

    /// headscale serving plain HTTP on `port` of the internet node's
    /// control-server addresses ([`plan::control_server`]); the nodes log
    /// in through `host` (a name the test's DNS answers, or the IPv4
    /// address when `None`). On 443, which the internet node's test
    /// servers hold on every address, headscale listens on 8443 and the
    /// control-server addresses' port 443 is redirected to it: the nodes
    /// and the kill switch see 443.
    pub fn start_headscale(&self, port: u16, host: Option<&str>) -> Result<Headscale> {
        let (v4, v6) = (plan::control_server(Family::V4), plan::control_server(Family::V6));
        self.add_endpoints_pub([v4, v6])?;
        let listen = if port == 443 {
            self.inet().nft(&format!(
                "table inet tb_headscale {{\n  chain pre {{\n    type nat hook prerouting priority -100; policy accept;\n    ip daddr {v4} tcp dport 443 redirect to :8443\n    ip6 daddr {v6} tcp dport 443 redirect to :8443\n  }}\n  chain out {{\n    type nat hook output priority -100; policy accept;\n    ip daddr {v4} tcp dport 443 redirect to :8443\n    ip6 daddr {v6} tcp dport 443 redirect to :8443\n  }}\n}}\n"
            ))?;
            8443
        } else {
            port
        };
        let dir = self.dir().join("headscale");
        fs::create_dir_all(&dir)?;
        let url = format!("http://{}:{port}", host.map_or_else(|| v4.to_string(), str::to_owned));
        let address_url = format!("http://{v4}:{port}");
        let d = dir.display();
        let config = dir.join("config.yaml");
        let yaml = [
            format!("server_url: {url}"),
            format!("listen_addr: 0.0.0.0:{listen}"),
            "metrics_listen_addr: 127.0.0.1:0".into(),
            "grpc_listen_addr: 127.0.0.1:0".into(),
            "grpc_allow_insecure: false".into(),
            "noise:".into(),
            format!("  private_key_path: {d}/noise_private.key"),
            "prefixes:".into(),
            "  v4: 100.64.0.0/10".into(),
            "  v6: fd7a:115c:a1e0::/48".into(),
            "  allocation: sequential".into(),
            "derp:".into(),
            "  server:".into(),
            "    enabled: false".into(),
            "  urls: []".into(),
            format!("  paths: [{d}/derp.yaml]"),
            "  auto_update_enabled: false".into(),
            "disable_check_updates: true".into(),
            "database:".into(),
            "  type: sqlite".into(),
            "  sqlite:".into(),
            format!("    path: {d}/db.sqlite"),
            "log:".into(),
            "  level: info".into(),
            "dns:".into(),
            "  magic_dns: false".into(),
            "  override_local_dns: false".into(),
            "  base_domain: tb.example".into(),
            "  nameservers:".into(),
            "    global: []".into(),
            format!("unix_socket: {d}/headscale.sock"),
            "unix_socket_permission: \"0770\"".into(),
            "logtail:".into(),
            "  enabled: false".into(),
        ];
        fs::write(&config, yaml.join("\n") + "\n")?;
        fs::write(
            dir.join("derp.yaml"),
            format!(
                "regions:\n  900:\n    regionid: 900\n    regioncode: tb\n    regionname: tb unreachable\n    nodes:\n      - name: 900a\n        regionid: 900\n        hostname: derp.tb.invalid\n        ipv4: {v4}\n        ipv6: {v6}\n        stunport: 3478\n        derpport: 443\n"
            ),
        )?;
        let log = dir.join("serve.log");
        fs::write(&log, "")?;
        let child = self
            .inet()
            .spawn("headscale", ["-c", config.to_str().context("path")?, "serve"], &log)?;
        let daemon = Daemon { child, log };
        let socket = dir.join("headscale.sock");
        // 60 s as for tailscaled's: a test host stood still for 18 s once
        // (2026-12-28).
        self.wait_for("headscale's socket", Duration::from_secs(60), || Ok(socket.exists()))
            .with_context(|| log_tail(&daemon.log))?;
        self.headscale_cli(&config, &["users", "create", "tb"])?;
        let users: serde_json::Value =
            serde_json::from_str(&self.headscale_cli(&config, &["users", "list", "-o", "json"])?)?;
        let id = users[0]["id"].as_u64().context("headscale's user")?.to_string();
        let key: serde_json::Value = serde_json::from_str(&self.headscale_cli(
            &config,
            &[
                "preauthkeys",
                "create",
                "-u",
                &id,
                "--reusable",
                "-e",
                "2h",
                "-o",
                "json",
            ],
        )?)?;
        Ok(Headscale {
            _daemon: daemon,
            config,
            key: key["key"].as_str().context("the key")?.to_owned(),
            url,
            address_url,
        })
    }

    /// tailscaled on `node` with its device `tun` and UDP port `port`, its
    /// own state and socket, away from the host's message bus.
    pub fn start_tailscaled(&self, node: plan::Node, tun: &str, port: u16) -> Result<Tailscaled> {
        self.start_tailscaled_mode(node, tun, port, "nftables")
    }

    /// [`Topology::start_tailscaled`] with its firewall mode
    /// (`TS_DEBUG_FIREWALL_MODE`: `nftables`, `iptables` or `auto`).
    pub fn start_tailscaled_mode(&self, node: plan::Node, tun: &str, port: u16, mode: &str) -> Result<Tailscaled> {
        self.start_tailscaled_with(node, tun, port, mode, &mut || Ok(()))
    }

    /// [`Topology::start_tailscaled`] calling `during` at each poll of
    /// its wait for the socket (every 100 ms), so that a test can sample
    /// what tailscaled's start-up changes, such as its device and rules.
    pub fn start_tailscaled_polling(
        &self,
        node: plan::Node,
        tun: &str,
        port: u16,
        during: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Tailscaled> {
        self.start_tailscaled_with(node, tun, port, "nftables", during)
    }

    fn start_tailscaled_with(
        &self,
        node: plan::Node,
        tun: &str,
        port: u16,
        mode: &str,
        during: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Tailscaled> {
        let dir = self.dir().join(format!("tailscaled-{tun}"));
        fs::create_dir_all(&dir)?;
        let socket = dir.join("sock");
        let log = dir.join("log");
        fs::write(&log, "")?;
        let env = [
            (
                "DBUS_SYSTEM_BUS_ADDRESS".to_owned(),
                format!("unix:path={}", dir.join("no-dbus").display()),
            ),
            ("TS_DEBUG_FIREWALL_MODE".to_owned(), mode.to_owned()),
        ];
        let child = self.ns(node).spawn_env(
            "tailscaled",
            [
                format!("--statedir={}", dir.display()),
                format!("--socket={}", socket.display()),
                format!("--tun={tun}"),
                format!("--port={port}"),
                "--no-logs-no-support".into(),
            ],
            &env,
            &log,
        )?;
        let daemon = Daemon { child, log };
        // Before it opens its socket, tailscaled runs 20 iptables commands,
        // one after the other, to remove what an earlier run left: 0.4 s in
        // all on an idle host, over 15 s when each takes 0.75 s, as nftables
        // changes can on a loaded one. A timeout gives tailscaled's log,
        // with the stacks of its goroutines, which Go writes to standard
        // error on SIGQUIT, to show where its start-up waits.
        let began = std::time::Instant::now();
        self.wait_for("tailscaled's socket", Duration::from_secs(60), || {
            during()?;
            Ok(socket.exists())
        })
        .with_context(|| {
            let pid = i32::try_from(daemon.child.id()).ok().map(nix::unistd::Pid::from_raw);
            if pid.is_some_and(|p| nix::sys::signal::kill(p, nix::sys::signal::Signal::SIGQUIT).is_ok()) {
                std::thread::sleep(Duration::from_secs(1));
            }
            // The stacks are at the log's end.
            log_tail(&daemon.log)
        })?;
        if began.elapsed() > Duration::from_secs(15) {
            eprintln!("MEASURE tailscaled's socket after {:?}", began.elapsed());
        }
        Ok(Tailscaled { daemon, socket, node })
    }

    /// `tailscale ARGS` against `t`.
    pub fn tailscale<S: AsRef<str>>(&self, t: &Tailscaled, args: &[S]) -> Result<String> {
        let mut all = vec![format!("--socket={}", t.socket.display())];
        all.extend(args.iter().map(|a| a.as_ref().to_owned()));
        self.ns(t.node).run("tailscale", all)
    }

    /// Logs `t` in to `hs` as `hostname` with `extra` flags (`tailscale
    /// up`, at most 60 s: under the gate's kind of load on min, a login
    /// done in 1 s took 15 s more to run, tailscaled waiting on its own
    /// "subscriber for controlclient.AutoUpdate is slow"); its output on
    /// failure, and the time when over 20 s. 60 s is the CLI's own timeout
    /// (`--timeout`). On the router under test with PolyWAN running, the
    /// scenarios measure PolyWAN's derivation during the login instead
    /// (m5.rs `Derivation`), so that a slow login cannot hide it.
    pub fn tailscale_up(&self, t: &Tailscaled, hs: &Headscale, hostname: &str, extra: &[&str]) -> Result<()> {
        let began = std::time::Instant::now();
        self.tailscale(t, &up_args(&hs.url, hs, hostname, extra, 60))?;
        if began.elapsed() > Duration::from_secs(20) {
            eprintln!("MEASURE tailscale up as {hostname} after {:?}", began.elapsed());
        }
        Ok(())
    }

    /// [`Topology::tailscale_up`] in the background, for at most `seconds`.
    pub fn tailscale_up_child(
        &self,
        t: &Tailscaled,
        hs: &Headscale,
        hostname: &str,
        extra: &[&str],
        seconds: u32,
    ) -> Result<Daemon> {
        let mut args = vec![format!("--socket={}", t.socket.display())];
        args.extend(up_args(&hs.url, hs, hostname, extra, seconds));
        let log = self.dir().join(format!("tailscale-up-{hostname}.log"));
        fs::write(&log, "")?;
        let child = self.ns(t.node).spawn("tailscale", &args, &log)?;
        Ok(Daemon { child, log })
    }

    /// An exit node on the internet node, logged in to `hs` by address and
    /// approved; its tailnet IPv4 address.
    pub fn start_exit_node(&self, hs: &Headscale) -> Result<(Tailscaled, IpAddr)> {
        let exit = self.start_tailscaled(plan::Node::Inet, "tsexit0", 41642)?;
        // The scenarios' fixture, not their subject: up to 60 s (its login
        // by address took over 20 s under the load reproduction on min,
        // 2026-11-23), the time printed.
        let began = std::time::Instant::now();
        self.tailscale(
            &exit,
            &up_args(&hs.address_url, hs, "exit", &["--advertise-exit-node"], 60),
        )
        // Over 60 s several times on a loaded host (2026-12-28 and 29),
        // before PolyWAN's start: the logs say which of the two waited.
        .with_context(|| {
            format!(
                "== the exit node's tailscaled\n{}\n== headscale\n{}",
                log_tail(&exit.daemon.log),
                log_tail(&hs._daemon.log)
            )
        })?;
        eprintln!("MEASURE the exit node logged in after {:?}", began.elapsed());
        let nodes: serde_json::Value =
            serde_json::from_str(&self.headscale_cli(&hs.config, &["nodes", "list", "-o", "json"])?)?;
        let id = nodes
            .as_array()
            .into_iter()
            .flatten()
            .find(|n| n["given_name"] == "exit" || n["name"] == "exit")
            .and_then(|n| n["id"].as_u64())
            .context("the exit node in headscale")?
            .to_string();
        self.headscale_cli(
            &hs.config,
            &[
                "nodes",
                "approve-routes",
                "--identifier",
                &id,
                "--routes",
                "0.0.0.0/0,::/0",
            ],
        )?;
        let ip = self.tailscale(&exit, &["ip", "-4"])?.trim().parse()?;
        Ok((exit, ip))
    }
}

/// `tailscale up`'s arguments.
fn up_args(url: &str, hs: &Headscale, hostname: &str, extra: &[&str], seconds: u32) -> Vec<String> {
    let mut v = vec![
        "up".to_owned(),
        format!("--login-server={url}"),
        format!("--authkey={}", hs.key),
        format!("--hostname={hostname}"),
        "--accept-dns=false".into(),
        format!("--timeout={seconds}s"),
    ];
    v.extend(extra.iter().map(|a| (*a).to_owned()));
    v
}
