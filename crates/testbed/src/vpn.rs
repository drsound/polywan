//! VPN servers on the internet node and their router-side clients (SPEC.md
//! §14.2): WireGuard and OpenVPN, for the scenarios in which a tunnel is one
//! of the router's paths (AS-65 and the VPN cases around it).
//!
//! The servers listen on addresses of a dummy device (`vpnep`) of the
//! internet node, so that the router reaches them through its uplinks like
//! any other host of the internet; the addresses are in [`crate::plan`]. The
//! clients are configured like `wg-quick` or a stock OpenVPN client would
//! configure them, but without any `ip rule`: the scenario writes the policy
//! shape it tests.
//!
//! `wg` and `openvpn` run as copies in the run's executable directory,
//! because the distributions confine them by path (AppArmor).

use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::netns::with_stdin;
use crate::plan::{self, Family};
use crate::topology::{Topology, iface_exists, write_new};

/// The dummy device of the internet node that carries the endpoints.
const ENDPOINT_DEV: &str = "vpnep";

/// A WireGuard key pair in the text form `wg` reads and prints.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct WgKeys {
    pub private: String,
    pub public: String,
}

/// A fresh key pair, generated on the host with `wg genkey` and `wg pubkey`.
fn wg_keys(wg: &Path) -> Result<WgKeys> {
    let private = crate::netns::host(&wg.to_string_lossy(), ["genkey"])?.trim().to_owned();
    let mut c = Command::new(wg);
    c.arg("pubkey");
    let public = with_stdin(c, private.as_bytes())?.trim().to_owned();
    Ok(WgKeys { private, public })
}

/// Writes a secret into a new file only its owner can read.
fn write_secret(path: &Path, content: &str) -> Result<()> {
    write_new(path, content, 0o600)
}

/// Adds a node's addresses in a tunnel of the plan (`host` .1 or .2 of
/// each family's network) to `ifc`.
fn tunnel_addresses(ns: &crate::Ns, ifc: &str, tunnel: fn(u8, Family) -> plan::Prefix, n: u8, host: u8) -> Result<()> {
    for f in Family::ALL {
        let net = tunnel(n, f);
        let addr = plan::host_in(net, host);
        let nodad = if f == Family::V6 { " nodad" } else { "" };
        ns.ip(&format!("addr add {addr}/{} dev {ifc}{nodad}", net.len))?;
    }
    Ok(())
}

impl Topology {
    /// The copy of `program` in the run's executable directory, made on first
    /// use: copying over a running binary fails, so later calls reuse it.
    fn tool(&self, program: &str) -> Result<PathBuf> {
        let bin = self.exec_dir()?.join(program);
        if bin.exists() {
            Ok(bin)
        } else {
            self.unconfined(program)
        }
    }

    /// Adds `addrs` to the internet node's endpoint device, creating it first.
    pub(crate) fn add_endpoints_pub(&self, addrs: [IpAddr; 2]) -> Result<()> {
        self.add_endpoints(addrs)
    }

    /// [`Topology::add_endpoints_pub`] for those of `addrs` the device does
    /// not hold yet (the `vm` level's helpers, which a retry may start
    /// again after a partial setup).
    pub(crate) fn ensure_endpoints(&self, addrs: [IpAddr; 2]) -> Result<()> {
        let inet = self.inet();
        if !iface_exists(&inet, ENDPOINT_DEV)? {
            return self.add_endpoints(addrs);
        }
        let held = inet.ip(&format!("-o addr show dev {ENDPOINT_DEV}"))?;
        for a in addrs {
            let have = held
                .split_whitespace()
                .any(|w| w.split('/').next() == Some(a.to_string().as_str()));
            if !have {
                match a {
                    IpAddr::V4(_) => inet.ip(&format!("addr add {a}/32 dev {ENDPOINT_DEV}"))?,
                    IpAddr::V6(_) => inet.ip(&format!("addr add {a}/128 dev {ENDPOINT_DEV} nodad"))?,
                };
            }
        }
        Ok(())
    }

    /// Adds `addrs` to the internet node's endpoint device, creating it first.
    fn add_endpoints(&self, addrs: [IpAddr; 2]) -> Result<()> {
        let inet = self.inet();
        if !iface_exists(&inet, ENDPOINT_DEV)? {
            inet.ip(&format!("link add {ENDPOINT_DEV} type dummy"))?;
            inet.ip(&format!("link set {ENDPOINT_DEV} up"))?;
        }
        for a in addrs {
            match a {
                IpAddr::V4(_) => inet.ip(&format!("addr add {a}/32 dev {ENDPOINT_DEV}"))?,
                IpAddr::V6(_) => inet.ip(&format!("addr add {a}/128 dev {ENDPOINT_DEV} nodad"))?,
            };
        }
        Ok(())
    }

    /// Runs the copied `wg` in a node, `args` split on whitespace.
    fn wg_in(&self, ns: &crate::Ns, args: &str) -> Result<String> {
        let wg = self.tool("wg")?;
        ns.cmd(&wg.to_string_lossy(), args)
    }

    /// Waits for "Initialization Sequence Completed" in an OpenVPN log, and
    /// fails with the log when the process exits first.
    fn wait_openvpn(&self, what: &str, child: &mut Child, log: &Path, timeout: Duration) -> Result<()> {
        self.wait_for(what, timeout, || {
            let text = fs::read_to_string(log).unwrap_or_default();
            if text.contains("Initialization Sequence Completed") {
                return Ok(true);
            }
            if let Some(status) = child.try_wait()? {
                bail!("{what}: openvpn exited ({status}):\n{text}");
            }
            if text.contains("Exiting due to fatal error") {
                bail!("{what}: openvpn failed:\n{text}");
            }
            Ok(false)
        })
        .with_context(|| format!("{what}, log:\n{}", fs::read_to_string(log).unwrap_or_default()))?;
        Ok(())
    }
}

/// A WireGuard server on the internet node with one peer, the router.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct WgPeer {
    /// Instance index, 1 to 16 (see [`crate::plan::wg_endpoint`]).
    pub n: u8,
    pub server: WgKeys,
    pub router: WgKeys,
    /// The server's interface on the internet node (`wgs<n>`).
    pub ifname: String,
}

impl Topology {
    /// Starts the `n`-th WireGuard server on the internet node: its endpoint
    /// addresses, an interface `wgs<n>` with the tunnel addresses (server .1
    /// and ::1) and the router as its only peer, allowed to use only its own
    /// tunnel addresses until [`WgPeer::route`] adds more. The server has
    /// fresh key pairs for both ends; [`Topology::wireguard_client`] uses the
    /// router's.
    pub fn start_wireguard_peer(&self, n: u8) -> Result<WgPeer> {
        let (v4, v6) = (Family::V4, Family::V6);
        let wg = self.tool("wg")?;
        let peer = WgPeer {
            n,
            server: wg_keys(&wg)?,
            router: wg_keys(&wg)?,
            ifname: format!("wgs{n}"),
        };
        self.add_endpoints([plan::wg_endpoint(n, v4), plan::wg_endpoint(n, v6)])?;
        let inet = self.inet();
        let ifc = &peer.ifname;
        inet.ip(&format!("link add {ifc} type wireguard"))?;
        let key = self.dir().join(format!("wg{n}-server.key"));
        write_secret(&key, &peer.server.private)?;
        let allowed = format!("{}/32,{}/128", plan::wg_router_addr(n, v4), plan::wg_router_addr(n, v6));
        self.wg_in(
            &inet,
            &format!(
                "set {ifc} listen-port {} private-key {} peer {} allowed-ips {allowed}",
                plan::wg_port(n),
                key.display(),
                peer.router.public
            ),
        )?;
        tunnel_addresses(&inet, ifc, plan::wg_tunnel, n, 1)?;
        inet.ip(&format!("link set {ifc} up"))?;
        Ok(peer)
    }
}

impl WgPeer {
    /// Makes the server route `prefix` (a downlink network behind the
    /// router, AS-65) into the tunnel: the prefix joins the peer's allowed
    /// addresses and the internet node gets a route through the interface.
    pub fn route(&self, t: &Topology, prefix: &str) -> Result<()> {
        let inet = t.inet();
        let shown = t.wg_in(&inet, &format!("show {} allowed-ips", self.ifname))?;
        let mut ips: Vec<String> = shown
            .lines()
            .filter_map(|l| l.split_once('\t'))
            .filter(|(k, _)| *k == self.router.public)
            .flat_map(|(_, v)| v.split_whitespace().map(str::to_owned))
            .collect();
        if !ips.iter().any(|p| p == prefix) {
            ips.push(prefix.to_owned());
        }
        t.wg_in(
            &inet,
            &format!(
                "set {} peer {} allowed-ips {}",
                self.ifname,
                self.router.public,
                ips.join(",")
            ),
        )?;
        let family = Family::of(prefix.parse::<plan::Prefix>()?.addr);
        inet.ip(&format!("{} route add {prefix} dev {}", family.flag(), self.ifname))?;
        Ok(())
    }
}

/// The internet node's DNS server, stopped when dropped.
pub struct DnsServer {
    child: Child,
    pub log: PathBuf,
}

impl Drop for DnsServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The router's `wg set` resolving its peer's endpoint by name, as
/// `wg-quick`'s `wg setconf` does before the interface is up; stopped when
/// dropped.
pub struct WgResolving {
    child: Child,
    pub log: PathBuf,
}

impl WgResolving {
    /// Whether `wg` has exited, and with success.
    pub fn exited(&mut self) -> Result<Option<bool>> {
        Ok(self.child.try_wait()?.map(|s| s.success()))
    }
}

impl Drop for WgResolving {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The router's WireGuard interface, like a `wg-quick` configuration.
#[derive(Clone, Debug)]
pub struct WgClient {
    pub ifname: String,
    /// Family of the server address the tunnel is carried over.
    pub endpoint: Family,
    /// `FwMark` of `wg-quick`: the mark of the tunnel's own packets.
    pub fwmark: Option<u32>,
    /// `Table` of `wg-quick`: a routing table receiving the default routes
    /// through the tunnel (none: no route at all).
    pub table: Option<u32>,
    pub keepalive: Option<u16>,
    pub mtu: Option<u32>,
}

impl Default for WgClient {
    fn default() -> Self {
        WgClient {
            ifname: "wg0".to_owned(),
            endpoint: Family::V4,
            fwmark: None,
            table: None,
            keepalive: None,
            mtu: None,
        }
    }
}

impl Topology {
    /// Configures the router's side of `peer`: the interface with its
    /// addresses (.2 and ::2 of the tunnel), the server as its only peer
    /// allowed to carry any address, and the default routes in `table` when
    /// the client asks for one.
    pub fn wireguard_client(&self, peer: &WgPeer, c: &WgClient) -> Result<()> {
        self.owned_router("the harness's WireGuard client")?;
        let (n, ifc) = (peer.n, &c.ifname);
        let r = self.router();
        r.ip(&format!("link add {ifc} type wireguard"))?;
        let key = self.dir().join(format!("wg{n}-router.key"));
        write_secret(&key, &peer.router.private)?;
        let endpoint = match plan::wg_endpoint(n, c.endpoint) {
            IpAddr::V4(a) => format!("{a}:{}", plan::wg_port(n)),
            IpAddr::V6(a) => format!("[{a}]:{}", plan::wg_port(n)),
        };
        let fwmark = c.fwmark.map(|m| format!("fwmark {m:#x}")).unwrap_or_default();
        let keepalive = c
            .keepalive
            .map(|k| format!("persistent-keepalive {k}"))
            .unwrap_or_default();
        self.wg_in(
            &r,
            &format!(
                "set {ifc} private-key {} {fwmark} peer {} endpoint {endpoint} allowed-ips 0.0.0.0/0,::/0 {keepalive}",
                key.display(),
                peer.server.public
            ),
        )?;
        tunnel_addresses(&r, ifc, plan::wg_tunnel, n, 2)?;
        if let Some(mtu) = c.mtu {
            r.ip(&format!("link set {ifc} mtu {mtu}"))?;
        }
        r.ip(&format!("link set {ifc} up"))?;
        if let Some(t) = c.table {
            r.ip(&format!("route replace default dev {ifc} table {t}"))?;
            r.ip(&format!("-6 route replace default dev {ifc} table {t}"))?;
        }
        Ok(())
    }

    /// A DNS server on the internet node ([`plan::dns_server`], both
    /// families) answering `names` (exact names) with their addresses, and
    /// the router's `/etc/resolv.conf` pointing to it (FR-KS-10's
    /// scenarios).
    pub fn start_dns(&self, names: &[(&str, IpAddr)]) -> Result<DnsServer> {
        self.owned_router("the router's /etc/netns entries")?;
        let (v4, v6) = (plan::dns_server(Family::V4), plan::dns_server(Family::V6));
        self.add_endpoints([v4, v6])?;
        let log = self.dir().join("dns.log");
        fs::write(&log, "")?;
        let mut args = vec![
            "--keep-in-foreground".to_owned(),
            // Its own: the default /var/run/dnsmasq.pid is the host's, and
            // a parallel scenario's instance holding it stops this one.
            format!("--pid-file={}", self.dir().join("dns.pid").display()),
            "--conf-file=/dev/null".into(),
            "--no-resolv".into(),
            "--no-hosts".into(),
            "--port=53".into(),
            "--user=root".into(),
            "--bind-interfaces".into(),
            format!("--listen-address={v4}"),
            format!("--listen-address={v6}"),
            "--log-queries".into(),
            "--log-facility=-".into(),
        ];
        // Authoritative for what it serves, as a real resolver answers: a
        // name's other family is an empty answer (NODATA) and any other
        // name does not exist (NXDOMAIN). With `--address=` and no
        // upstream, dnsmasq refused both (EDE "not ready"); in AS-69's
        // login past its 20 s under load (2026-11-23), tailscaled tried its
        // bootstrap DNS for its control server, whose A had been answered
        // and its AAAA refused (servers the testbed does not have, 3 s per
        // IPv6 attempt). dnsmasq 2.91 on cur: `--host-record` with
        // `--local=/#/` answers NODATA and NXDOMAIN; `--address=` with it,
        // NXDOMAIN for the AAAA.
        args.push("--local=/#/".into());
        args.extend(names.iter().map(|(n, a)| format!("--host-record={n},{a}")));
        let mut child = self.inet().spawn("dnsmasq", &args, &log)?;
        // Serving, or the reason it is not.
        self.wait_for("the test's DNS server", Duration::from_secs(5), || {
            if let Some(status) = child.try_wait()? {
                anyhow::bail!(
                    "dnsmasq exited ({status}): {}",
                    fs::read_to_string(&log).unwrap_or_default()
                );
            }
            Ok(fs::read_to_string(&log)?.contains("started"))
        })?;
        let etc = self.netns_etc(crate::plan::Node::Router);
        fs::create_dir_all(&etc)?;
        fs::write(
            etc.join("resolv.conf"),
            format!("nameserver {v4}\noptions timeout:1 attempts:1\n"),
        )?;
        // The libc resolver itself: a host's systemd-resolved (nss-resolve)
        // would answer from the initial namespace.
        fs::write(
            etc.join("nsswitch.conf"),
            "passwd: files\ngroup: files\nshadow: files\nhosts: files dns\nnetworks: files\nprotocols: files\nservices: files\n",
        )?;
        Ok(DnsServer { child, log })
    }

    /// The router's side of `peer` like [`Topology::wireguard_client`], its
    /// endpoint given as `host` (resolved by `wg` in the background, which
    /// retries a temporary failure): the interface exists, down and
    /// without a peer, until the name resolves; then [`Topology::wg_finish`]
    /// adds the addresses, brings it up and adds the routes.
    pub fn wireguard_client_resolving(&self, peer: &WgPeer, c: &WgClient, host: &str) -> Result<WgResolving> {
        self.owned_router("the harness's WireGuard client")?;
        let (n, ifc) = (peer.n, &c.ifname);
        let r = self.router();
        r.ip(&format!("link add {ifc} type wireguard"))?;
        let key = self.dir().join(format!("wg{n}-router.key"));
        write_secret(&key, &peer.router.private)?;
        let mut args = vec![
            "set".to_owned(),
            ifc.clone(),
            "private-key".into(),
            key.display().to_string(),
        ];
        if let Some(m) = c.fwmark {
            args.extend(["fwmark".to_owned(), format!("{m:#x}")]);
        }
        args.extend([
            "peer".to_owned(),
            peer.server.public.clone(),
            "endpoint".into(),
            format!("{host}:{}", plan::wg_port(n)),
            "allowed-ips".into(),
            "0.0.0.0/0,::/0".into(),
        ]);
        if let Some(k) = c.keepalive {
            args.extend(["persistent-keepalive".to_owned(), k.to_string()]);
        }
        let log = self.dir().join(format!("wg{n}-resolving.log"));
        fs::write(&log, "")?;
        let wg = self.tool("wg")?;
        let child = r.spawn(&wg.to_string_lossy(), &args, &log)?;
        Ok(WgResolving { child, log })
    }

    /// The router's side of `peer` like [`Topology::wireguard_client`], its
    /// peer without an endpoint (a peer deliberately without one, or one
    /// whose name is not resolved yet, FR-KS-10), the interface down and
    /// without routes as wg-quick leaves it until `wg setconf` returns;
    /// [`Topology::wg_finish`] does the rest.
    pub fn wireguard_client_without_endpoint(&self, peer: &WgPeer, c: &WgClient) -> Result<()> {
        self.owned_router("the harness's WireGuard client")?;
        let (n, ifc) = (peer.n, &c.ifname);
        let r = self.router();
        r.ip(&format!("link add {ifc} type wireguard"))?;
        let key = self.dir().join(format!("wg{n}-router.key"));
        write_secret(&key, &peer.router.private)?;
        let fwmark = c.fwmark.map(|m| format!("fwmark {m:#x}")).unwrap_or_default();
        self.wg_in(
            &r,
            &format!(
                "set {ifc} private-key {} {fwmark} peer {} allowed-ips 0.0.0.0/0,::/0",
                key.display(),
                peer.server.public
            ),
        )?;
        Ok(())
    }

    /// Gives `peer`'s endpoint (its address) to the router's interface.
    pub fn wg_set_endpoint(&self, peer: &WgPeer, c: &WgClient) -> Result<()> {
        let endpoint = match plan::wg_endpoint(peer.n, c.endpoint) {
            IpAddr::V4(a) => format!("{a}:{}", plan::wg_port(peer.n)),
            IpAddr::V6(a) => format!("[{a}]:{}", plan::wg_port(peer.n)),
        };
        self.router_wg(&format!(
            "set {} peer {} endpoint {endpoint}",
            c.ifname, peer.server.public
        ))
        .map(|_| ())
    }

    /// The rest of [`Topology::wireguard_client_resolving`] once `wg` has
    /// set the peer.
    pub fn wg_finish(&self, peer: &WgPeer, c: &WgClient) -> Result<()> {
        let (n, ifc) = (peer.n, &c.ifname);
        let r = self.router();
        tunnel_addresses(&r, ifc, plan::wg_tunnel, n, 2)?;
        r.ip(&format!("link set {ifc} up"))?;
        if let Some(t) = c.table {
            r.ip(&format!("route replace default dev {ifc} table {t}"))?;
            r.ip(&format!("-6 route replace default dev {ifc} table {t}"))?;
        }
        Ok(())
    }

    /// Runs the copied `wg` in the router's namespace, `args` split on
    /// whitespace (for example `set wg0 fwmark 0x1000000`).
    pub fn router_wg(&self, args: &str) -> Result<String> {
        self.wg_in(&self.router(), args)
    }

    /// Runs the copied `wg` in the internet node's namespace, where the
    /// servers of [`Topology::start_wireguard_peer`] run.
    pub fn inet_wg(&self, args: &str) -> Result<String> {
        self.wg_in(&self.inet(), args)
    }

    /// Seconds since the epoch of the latest handshake on the router's
    /// interface `ifname`; `None` before the first one.
    pub fn wg_latest_handshake(&self, ifname: &str) -> Result<Option<u64>> {
        let out = self.wg_in(&self.router(), &format!("show {ifname} latest-handshakes"))?;
        let at = out
            .lines()
            .filter_map(|l| l.split_whitespace().nth(1))
            .filter_map(|s| s.parse::<u64>().ok())
            .max()
            .filter(|t| *t > 0);
        Ok(at)
    }

    /// Waits for the first handshake of the router's interface `ifname`.
    pub fn wait_wireguard_handshake(&self, ifname: &str, timeout: Duration) -> Result<()> {
        self.wait_for(&format!("a WireGuard handshake on {ifname}"), timeout, || {
            Ok(self.wg_latest_handshake(ifname)?.is_some())
        })?;
        Ok(())
    }
}

/// A test authority with a server and a client certificate for OpenVPN.
#[derive(Clone, Debug)]
pub struct OvpnPki {
    pub ca: String,
    pub server_cert: String,
    pub server_key: String,
    pub client_cert: String,
    pub client_key: String,
}

impl OvpnPki {
    /// Makes a fresh authority and both certificates, with the key usages
    /// OpenVPN's `remote-cert-tls` checks.
    pub fn new() -> Result<Self> {
        use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose};
        let (ca, issuer) = crate::smtp::authority("PolyWAN test VPN authority")?;
        let leaf = |name: &str, san: Vec<String>, eku: ExtendedKeyUsagePurpose| -> Result<(String, String)> {
            let mut p = CertificateParams::new(san)?;
            p.distinguished_name.push(DnType::CommonName, name);
            p.extended_key_usages = vec![eku];
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyAgreement];
            p.use_authority_key_identifier_extension = true;
            let key = KeyPair::generate()?;
            let cert = p.signed_by(&key, &issuer)?;
            Ok((cert.pem(), key.serialize_pem()))
        };
        let host = "vpn.polywan.test";
        let (server_cert, server_key) = leaf(host, vec![host.to_owned()], ExtendedKeyUsagePurpose::ServerAuth)?;
        let (client_cert, client_key) = leaf("router.polywan.test", Vec::new(), ExtendedKeyUsagePurpose::ClientAuth)?;
        Ok(OvpnPki {
            ca,
            server_cert,
            server_key,
            client_cert,
            client_key,
        })
    }
}

/// An OpenVPN server on the internet node, killed when dropped.
pub struct OvpnServer {
    pub n: u8,
    child: Child,
    pub log: PathBuf,
    dir: PathBuf,
}

impl Drop for OvpnServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Topology {
    /// Starts the `n`-th OpenVPN server on the internet node, once it has
    /// finished initializing: UDP [`plan::ovpn_port`] on both endpoint addresses (one
    /// dual-stack socket), subnet topology, `.1` and `::1` for itself and
    /// the clients drawn from the rest of the tunnel networks.
    ///
    /// `--server` and `--server-ipv6` set up the pool and the pushed
    /// settings, which spelling out by hand would only repeat. `--multihome`
    /// makes replies leave from the address the client wrote to, as the
    /// wildcard socket otherwise picks the source by routing.
    pub fn start_openvpn_server(&self, n: u8, pki: &OvpnPki) -> Result<OvpnServer> {
        let (v4, v6) = (Family::V4, Family::V6);
        self.add_endpoints([plan::ovpn_endpoint(n, v4), plan::ovpn_endpoint(n, v6)])?;
        let bin = self.tool("openvpn")?;
        let dir = self.dir().join(format!("ovpn{n}"));
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("ca.crt"), &pki.ca)?;
        fs::write(dir.join("server.crt"), &pki.server_cert)?;
        write_secret(&dir.join("server.key"), &pki.server_key)?;
        let args = format!(
            "--server {} 255.255.255.0 --server-ipv6 {} --topology subnet --dev ovpns{n} --dev-type tun \
             --proto udp6 --port {} --multihome --ca {ca} --cert {cert} --key {key} --remote-cert-tls client \
             --dh none --keepalive 1 5 --disable-dco --verb 3",
            plan::ovpn_tunnel(n, v4).addr,
            plan::ovpn_tunnel(n, v6),
            plan::ovpn_port(n),
            ca = dir.join("ca.crt").display(),
            cert = dir.join("server.crt").display(),
            key = dir.join("server.key").display(),
        );
        let log = self.dir().join(format!("openvpn{n}-server.log"));
        fs::write(&log, "")?;
        let child = self
            .inet()
            .spawn(&bin.to_string_lossy(), args.split_whitespace(), &log)?;
        let mut server = OvpnServer { n, child, log, dir };
        self.wait_openvpn(
            &format!("OpenVPN server {n}"),
            &mut server.child,
            &server.log,
            Duration::from_secs(10),
        )?;
        Ok(server)
    }
}

/// How the router's OpenVPN client treats routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OvpnRoutes {
    /// The client adds none (`--route-noexec`); it still configures the
    /// device's addresses.
    None,
    /// `--redirect-gateway def1 ipv6`: two half-default routes per family
    /// through the tunnel, as a stock full-tunnel client does.
    Def1,
    /// [`OvpnRoutes::Def1`] with `local`: without the host route to the
    /// server, whose route the harness sets. A stock client adds that route
    /// through the main table's preferred default when it connects, ahead of
    /// an existing route of the same prefix, so a failure of that line takes
    /// the tunnel down until it reconnects.
    Def1Local,
    /// `--redirect-gateway` without `def1` (IPv4): when it connects, the
    /// client adds a host route to the server through the main table's
    /// default gateway, deletes that default route and adds its own; when it
    /// stops, it deletes its default, adds the line's back (metric 0) and
    /// deletes the host route (FR-DISC-3, AS-83).
    Redirect,
}

/// The router's OpenVPN client.
#[derive(Clone, Debug)]
pub struct OvpnClient {
    pub ifname: String,
    /// Family of the server address the tunnel is carried over.
    pub endpoint: Family,
    pub routes: OvpnRoutes,
    /// Whether to leave the kernel data-channel offload enabled.
    pub dco: bool,
    /// Whether to wait for the tunnel: off, the client is only started (a
    /// kill switch may keep it from ever connecting).
    pub wait: bool,
    /// `--persist-tun`: the device and its routes stay across the client's
    /// restarts (a kill switch blocking its transport makes it restart).
    pub persist_tun: bool,
}

impl Default for OvpnClient {
    fn default() -> Self {
        OvpnClient {
            ifname: "vpn0".to_owned(),
            endpoint: Family::V4,
            routes: OvpnRoutes::None,
            dco: false,
            wait: true,
            persist_tun: false,
        }
    }
}

/// The router's OpenVPN client process, killed when dropped.
pub struct OvpnTunnel {
    child: Child,
    pub log: PathBuf,
}

impl Drop for OvpnTunnel {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl OvpnTunnel {
    /// Stops the client as a user does (SIGTERM), so that it undoes its
    /// routes, and waits for it to exit.
    pub fn stop(mut self) -> Result<()> {
        crate::netns::host("kill", ["-TERM".to_owned(), self.child.id().to_string()])?;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while self.child.try_wait()?.is_none() {
            anyhow::ensure!(
                std::time::Instant::now() < deadline,
                "the OpenVPN client did not exit after SIGTERM"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }
}

impl Topology {
    /// Starts the router's OpenVPN client for `server`, once the tunnel is
    /// up (the log says "Initialization Sequence Completed").
    pub fn openvpn_client(&self, server: &OvpnServer, pki: &OvpnPki, c: &OvpnClient) -> Result<OvpnTunnel> {
        self.owned_router("the harness's OpenVPN client")?;
        let n = server.n;
        let bin = self.tool("openvpn")?;
        let dir = &server.dir;
        fs::write(dir.join("ca.crt"), &pki.ca)?;
        fs::write(dir.join("client.crt"), &pki.client_cert)?;
        write_secret(&dir.join("client.key"), &pki.client_key)?;
        let args = format!(
            "--client --dev {} --dev-type tun --proto {} --remote {} {} --nobind --ca {} --cert {} --key {} \
             --remote-cert-tls server --verb 3 {} {}{}",
            c.ifname,
            if c.endpoint == Family::V6 { "udp6" } else { "udp" },
            plan::ovpn_endpoint(n, c.endpoint),
            plan::ovpn_port(n),
            dir.join("ca.crt").display(),
            dir.join("client.crt").display(),
            dir.join("client.key").display(),
            if c.dco { "" } else { "--disable-dco" },
            match c.routes {
                OvpnRoutes::None => "--route-noexec",
                OvpnRoutes::Def1 => "--redirect-gateway def1 ipv6",
                OvpnRoutes::Def1Local => "--redirect-gateway local def1 ipv6",
                OvpnRoutes::Redirect => "--redirect-gateway",
            },
            if c.persist_tun { " --persist-tun" } else { "" },
        );
        let log = self.dir().join(format!("openvpn{n}-client.log"));
        fs::write(&log, "")?;
        let child = self
            .router()
            .spawn(&bin.to_string_lossy(), args.split_whitespace(), &log)?;
        let mut tunnel = OvpnTunnel { child, log };
        if !c.wait {
            return Ok(tunnel);
        }
        self.wait_openvpn(
            &format!("OpenVPN client {}", c.ifname),
            &mut tunnel.child,
            &tunnel.log,
            Duration::from_secs(20),
        )?;
        Ok(tunnel)
    }
}
