//! The fixture's simulated Wi-Fi (pkg8-design.md PK8-D29, PK8-D30): four
//! `mac80211_hwsim` radios created together in the machine's root
//! namespace. Two are access points of one network (one SSID, WPA2-PSK,
//! channels 1 and 6, distinct BSSIDs), their radios moved into provider
//! W's namespace and bridged on its one subnet, which W's dnsmasq serves
//! (DHCPv4 and Router Advertisements) and routes to the internet's test
//! servers. One is the machine's station, left to the distribution's own
//! network manager, as a laptop's. The fourth is the fixture's probe
//! station, in a namespace of its own: it associates with each access
//! point and takes a lease and a SLAAC address through it before the
//! fixture is ready.
//!
//! Frames go through the fixture's own medium ([`super::medium`]), where
//! each radio's transmit power decides the signal the others receive.
//! Two distinct operations change what the station sees, each with its own
//! report, never mixed:
//!
//! - [`roam`]: the access point in use is turned down (its transmit power
//!   lowered, the access point kept running); the station's supplicant
//!   moves to the other one on its own.
//! - [`carrier_loss`]: an injected carrier loss of a requested length: the
//!   access point disassociates the station ("inactivity", which its
//!   supplicant retries at once) and the medium carries none of its frames
//!   until the time is over, the other access point out of reach; the
//!   station then associates again by itself, with the same access point.
//!
//! The access points' radios and the probe's are excluded from
//! NetworkManager by their addresses before the module loads
//! ([`NM_EXCLUSION`]); the fixture's stop unloads the module and removes
//! the exclusion.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::GUEST_BIN;
use super::fixture::{self, RUN_ID, Spec};
use super::medium::{self, Control};
use crate::netns::{self, Ns};
use crate::plan::{self, Family};
use crate::topology::{Topology, prefix};
use crate::traffic::{ConnResult, FlowReport, Outcome};

/// The network's name and passphrase.
pub const SSID: &str = "polywan-testbed";
pub const PSK: &str = "polywan-testbed-psk";
/// The radios: the two access points, the station, the probe.
pub const RADIOS: u8 = 4;
pub const ACCESS_POINTS: [u8; 2] = [0, 1];
pub const STATION: u8 = 2;
pub const PROBE: u8 = 3;
/// The access points' channels.
const CHANNELS: [u8; 2] = [1, 6];
/// The NetworkManager configuration that leaves the access points' and
/// the probe's radios alone.
pub const NM_EXCLUSION: &str = "/etc/NetworkManager/conf.d/95-polywan-testbed-wifi.conf";
/// Provider W's subnet behind its access points, and its public prefixes
/// (no translation: the servers see the station's own addresses).
pub const GATEWAY_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 66, 1);
pub const GATEWAY_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xd, 0xffff, 0, 0, 0, 1);

/// Whether `ip` is an address of provider W (its subnet, as the servers
/// see it).
pub fn is_w(ip: IpAddr) -> bool {
    match plan::canonical(ip) {
        IpAddr::V4(a) => a.octets()[..3] == [198, 18, 66],
        IpAddr::V6(a) => a.segments()[..3] == [0x2001, 0xdb8, 0xd],
    }
}

/// Radio `idx`'s own address (an access point's BSSID, the station's).
pub fn mac(idx: u8) -> String {
    format!("02:00:00:00:{idx:02x}:00")
}

/// The BSSID of access point `n` (1 or 2).
pub fn bssid(n: u8) -> String {
    mac(ACCESS_POINTS[usize::from(n - 1)])
}

fn ns_w() -> Ns {
    Ns::new(format!("{}ispw", prefix(RUN_ID)))
}

fn ns_probe() -> Ns {
    Ns::new(format!("{}wprobe", prefix(RUN_ID)))
}

fn loaded() -> bool {
    Path::new("/sys/module/mac80211_hwsim").exists()
}

/// The phy of the radio with address `mac`, in any namespace (sysfs lists
/// every wiphy).
fn phy_of(mac: &str) -> Option<String> {
    fs::read_dir("/sys/class/ieee80211").ok()?.flatten().find_map(|e| {
        let a = fs::read_to_string(e.path().join("macaddress")).ok()?;
        (a.trim().eq_ignore_ascii_case(mac)).then(|| e.file_name().to_string_lossy().into_owned())
    })
}

/// The interface of `ns` whose address or permanent address is `mac` (not
/// a bridge, which takes its first port's address).
fn iface_in(ns: Option<&Ns>, mac: &str) -> Result<Option<String>> {
    let out = match ns {
        Some(n) => n.run("ip", ["-j", "-d", "link", "show"])?,
        None => netns::host("ip", ["-j", "-d", "link", "show"])?,
    };
    let links: Value = serde_json::from_str(&out)?;
    Ok(links.as_array().into_iter().flatten().find_map(|l| {
        if l["linkinfo"]["info_kind"] == "bridge" {
            return None;
        }
        let ours = ["address", "permaddr"]
            .iter()
            .any(|k| l[*k].as_str().is_some_and(|a| a.eq_ignore_ascii_case(mac)));
        ours.then(|| l["ifname"].as_str().map(str::to_owned)).flatten()
    }))
}

/// The station's interface in the root namespace: by its permanent
/// address, since NetworkManager randomises the address it scans with.
pub fn station_iface() -> Result<String> {
    iface_in(None, &mac(STATION))?.with_context(|| format!("no station interface with {}", mac(STATION)))
}

fn ap_iface(n: u8) -> Result<String> {
    iface_in(Some(&ns_w()), &bssid(n))?.with_context(|| format!("access point {n}'s interface is not in provider W"))
}

fn ctrl_dir(t: &Topology) -> PathBuf {
    t.dir().join("hostapd")
}

/// Builds provider W, its access points and the medium; returns the
/// helpers to watch.
pub fn start(t: &Topology, spec: &Spec) -> Result<Vec<(String, u32)>> {
    if loaded() {
        // An earlier start of this boot (the service restarted).
        netns::host("modprobe", ["-r", "mac80211_hwsim"]).context("unloading an earlier mac80211_hwsim")?;
    }
    let excluded: Vec<String> = ACCESS_POINTS
        .iter()
        .chain(&[PROBE])
        .map(|&r| format!("mac:{}", mac(r)))
        .collect();
    fs::create_dir_all(Path::new(NM_EXCLUSION).parent().context("exclusion path")?)?;
    crate::topology::write_new(
        Path::new(NM_EXCLUSION),
        &format!(
            "# polywan-testbed: the vm level's simulated access points and probe station are not\n\
             # NetworkManager's (removed when the fixture stops).\n[keyfile]\nunmanaged-devices+={}\n",
            excluded.join(";")
        ),
        0o644,
    )?;
    crate::installed::restorecon(Path::new(NM_EXCLUSION))?;
    if netns::host("systemctl", ["-q", "is-active", "NetworkManager.service"]).is_ok() {
        netns::host("nmcli", ["general", "reload", "conf"])?;
    }
    Control::default().write()?;
    netns::host("modprobe", ["mac80211_hwsim", &format!("radios={RADIOS}")])?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let phys = loop {
        let p: Vec<Option<String>> = (0..RADIOS).map(|r| phy_of(&mac(r))).collect();
        if p.iter().all(Option::is_some) {
            break p.into_iter().flatten().collect::<Vec<_>>();
        }
        ensure!(
            Instant::now() < deadline,
            "mac80211_hwsim's {RADIOS} radios did not appear"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    let medium = t
        .router()
        .spawn_ready(
            GUEST_BIN,
            ["vm", "fixture", "medium", &RADIOS.to_string()],
            &t.dir().join("medium.log"),
            medium::READY,
        )
        .context("the Wi-Fi medium")?;

    let (w, inet) = (ns_w(), t.inet());
    netns::host("ip", ["netns", "add", w.name()])?;
    netns::host("ip", ["netns", "add", ns_probe().name()])?;
    w.sysctl(&[
        "net.ipv4.ip_forward=1",
        "net.ipv6.conf.all.forwarding=1",
        "net.ipv6.conf.all.accept_dad=0",
        "net.ipv6.conf.default.accept_dad=0",
    ])?;
    w.ip("link set lo up")?;
    inet.run(
        "ip",
        [
            "link",
            "add",
            "isp-w",
            "type",
            "veth",
            "peer",
            "name",
            "core",
            "netns",
            w.name(),
        ],
    )?;
    inet.ip("link set isp-w up")?;
    inet.ip("addr add 198.18.0.13/30 dev isp-w")?;
    inet.ip("addr add 2001:db8:fff0:d::1/64 dev isp-w nodad")?;
    inet.ip("route add 198.18.66.0/24 via 198.18.0.14")?;
    inet.ip("-6 route add 2001:db8:d::/48 via 2001:db8:fff0:d::2")?;
    w.ip("link set core up")?;
    w.ip("addr add 198.18.0.14/30 dev core")?;
    w.ip("route add default via 198.18.0.13")?;
    w.ip("addr add 2001:db8:fff0:d::2/64 dev core nodad")?;
    w.ip("-6 route add default via 2001:db8:fff0:d::1")?;
    for &r in &ACCESS_POINTS {
        netns::host("iw", ["phy", &phys[usize::from(r)], "set", "netns", "name", w.name()])?;
    }
    netns::host(
        "iw",
        [
            "phy",
            &phys[usize::from(PROBE)],
            "set",
            "netns",
            "name",
            ns_probe().name(),
        ],
    )?;
    w.ip("link add br0 type bridge")?;
    w.ip(&format!("addr add {GATEWAY_V4}/24 dev br0"))?;
    if spec.ipv6 {
        w.ip(&format!("addr add {GATEWAY_V6}/64 dev br0 nodad"))?;
    }
    w.ip("link set br0 up")?;
    let ctrl = ctrl_dir(t);
    fs::create_dir_all(&ctrl)?;
    let mut helpers = vec![("the Wi-Fi medium".to_owned(), medium.id())];
    for n in 1..=2u8 {
        let iface = ap_iface(n)?;
        let conf = t.dir().join(format!("hostapd-{n}.conf"));
        fs::write(
            &conf,
            format!(
                "interface={iface}\nbridge=br0\ndriver=nl80211\nctrl_interface={}\nssid={SSID}\n\
                 hw_mode=g\nchannel={}\nwpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase={PSK}\n",
                ctrl.display(),
                CHANNELS[usize::from(n - 1)]
            ),
        )?;
        let pid = t.dir().join(format!("hostapd-{n}.pid"));
        let log = t.dir().join(format!("hostapd-{n}.log"));
        let started = w.output(
            "hostapd",
            [
                "-B".as_ref(),
                "-P".as_ref(),
                pid.as_os_str(),
                "-f".as_ref(),
                log.as_os_str(),
                conf.as_os_str(),
            ],
        )?;
        ensure!(
            started.status.success(),
            "access point {n}'s hostapd did not start: {}\n{}",
            crate::polywan::output_text(&started),
            fs::read_to_string(&log).unwrap_or_default()
        );
        helpers.push((format!("access point {n}'s hostapd"), read_pid(&pid)?));
    }
    let leases = t.dir().join("dnsmasq-w.leases");
    let pid = t.dir().join("dnsmasq-w.pid");
    let mut args = vec![
        "--conf-file=/dev/null".to_owned(),
        "--no-resolv".into(),
        "--no-hosts".into(),
        "--port=0".into(),
        "--user=root".into(),
        "--bind-interfaces".into(),
        "--interface=br0".into(),
        "--log-dhcp".into(),
        format!("--pid-file={}", pid.display()),
        format!("--dhcp-leasefile={}", leases.display()),
        format!("--log-facility={}", t.dir().join("dnsmasq-w.log").display()),
        "--dhcp-range=198.18.66.100,198.18.66.199,255.255.255.0,2m".into(),
        format!("--dhcp-option=option:router,{GATEWAY_V4}"),
    ];
    if spec.ipv6 {
        args.extend([
            "--enable-ra".to_owned(),
            "--dhcp-range=2001:db8:d:ffff::1000,2001:db8:d:ffff::1fff,slaac,64,2m".into(),
            "--ra-param=br0,4,1800".into(),
        ]);
    }
    w.run("dnsmasq", &args)?;
    helpers.push((
        "provider W's DHCP and Router Advertisement server (dnsmasq)".to_owned(),
        read_pid(&pid)?,
    ));
    Ok(helpers)
}

fn read_pid(file: &Path) -> Result<u32> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(p) = fs::read_to_string(file).ok().and_then(|t| t.trim().parse().ok()) {
            return Ok(p);
        }
        ensure!(Instant::now() < deadline, "no pid in {}", file.display());
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The probes of PK8-D13 for provider W: it reaches the test server, and
/// the probe station associates with each access point and gets a DHCPv4
/// lease and a SLAAC address through it.
pub fn probe(t: &Topology, spec: &Spec) -> Result<Vec<String>> {
    let mut proved = Vec::new();
    for f in spec.families() {
        let dst = SocketAddr::new(plan::servers(f, 1)[0], plan::TCP_PORT).to_string();
        let out = ns_w().run(
            GUEST_BIN,
            ["agent", "connect", "--count", "1", "--timeout-ms", "3000", &dst],
        )?;
        let r: Vec<ConnResult> = serde_json::from_str(out.trim()).context("the connect agent's output")?;
        ensure!(
            !r.is_empty() && r.iter().all(|c| c.outcome == Outcome::Ok),
            "provider W does not reach the internet's test server {dst}: {r:?}"
        );
    }
    proved.push("provider W reaches the test server".to_owned());
    let ns = ns_probe();
    let dev = iface_in(Some(&ns), &mac(PROBE))?.context("the probe station's interface")?;
    ns.sysctl(&[&format!("net.ipv6.conf.{dev}.accept_dad=0")])?;
    ns.ip("link set lo up")?;
    for n in 1..=2u8 {
        let conf = t.dir().join("wpa-probe.conf");
        fs::write(
            &conf,
            format!(
                "network={{\n\tssid=\"{SSID}\"\n\tpsk=\"{PSK}\"\n\tkey_mgmt=WPA-PSK\n\tbssid={}\n\tscan_freq={}\n}}\n",
                bssid(n),
                2407 + 5 * u32::from(CHANNELS[usize::from(n - 1)])
            ),
        )?;
        let pid = t.dir().join("wpa-probe.pid");
        let log = t.dir().join(format!("wpa-probe-{n}.log"));
        let _ = fs::remove_file(&pid);
        ns.run(
            "wpa_supplicant",
            [
                "-B".as_ref(),
                "-D".as_ref(),
                "nl80211".as_ref(),
                "-i".as_ref(),
                dev.as_ref(),
                "-c".as_ref(),
                conf.as_os_str(),
                "-P".as_ref(),
                pid.as_os_str(),
                "-f".as_ref(),
                log.as_os_str(),
            ],
        )?;
        let found = (|| -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                let link = ns.run("iw", ["dev", &dev, "link"])?;
                if link
                    .to_ascii_lowercase()
                    .contains(&format!("connected to {}", bssid(n)))
                {
                    break;
                }
                ensure!(
                    Instant::now() < deadline,
                    "the probe station did not associate with access point {n} ({}) in 20 s: {}",
                    bssid(n),
                    fs::read_to_string(&log).unwrap_or_default()
                );
                std::thread::sleep(Duration::from_millis(250));
            }
            fixture::dhcp_probe(&ns, &dev).with_context(|| format!("provider W through access point {n}"))?;
            if spec.ipv6 {
                fixture::slaac_probe(&ns, &dev).with_context(|| format!("provider W through access point {n}"))?;
            }
            Ok(())
        })();
        let stopped = read_pid(&pid).and_then(|p| {
            netns::host("kill", [p.to_string()])?;
            let deadline = Instant::now() + Duration::from_secs(5);
            while !netns::exited(p) {
                ensure!(
                    Instant::now() < deadline,
                    "the probe's wpa_supplicant (pid {p}) did not exit"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(())
        });
        let _ = ns.run("ip", ["addr", "flush", "dev", &dev]);
        found?;
        stopped?;
        proved.push(format!("access point {n} associates a station"));
        proved.push(format!("provider W answers DHCPv4 through access point {n}"));
        if spec.ipv6 {
            proved.push(format!(
                "provider W answers Router Solicitations through access point {n}"
            ));
        }
    }
    ns.run("ip", ["link", "set", "dev", &dev, "down"])?;
    Ok(proved)
}

/// The fixture's stop, after its run is destroyed: the radios removed
/// (the module unloaded), then their exclusion from NetworkManager. Does
/// nothing where the fixture built no Wi-Fi.
pub fn stop() -> Result<()> {
    if !Path::new(NM_EXCLUSION).exists() {
        return Ok(());
    }
    if loaded() {
        // The namespaces just deleted hand their radios back
        // asynchronously: the module may be busy for a moment.
        let deadline = Instant::now() + Duration::from_secs(10);
        while let Err(e) = netns::host("modprobe", ["-r", "mac80211_hwsim"]) {
            ensure!(Instant::now() < deadline, "unloading mac80211_hwsim: {e:#}");
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    let _ = fs::remove_file(medium::CONTROL);
    fs::remove_file(NM_EXCLUSION).with_context(|| format!("removing {NM_EXCLUSION}"))?;
    if netns::host("systemctl", ["-q", "is-active", "NetworkManager.service"]).is_ok() {
        netns::host("nmcli", ["general", "reload", "conf"])?;
    }
    Ok(())
}

/// What the station looks like.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Station {
    pub iface: String,
    /// The access point it is associated with, if any.
    pub bssid: Option<String>,
    pub signal_dbm: Option<i32>,
    pub carrier: bool,
    /// The kernel's carrier transitions on the interface since it exists.
    pub carrier_down_count: u64,
    /// Its IPv4 addresses and global IPv6 addresses (`address/len`), the
    /// temporary ones (RFC 8981, Ubuntu's default) apart: a new connection
    /// makes new ones.
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub ipv6_temporary: Vec<String>,
    /// Its default routes' gateways, per family.
    pub default_v4: Vec<String>,
    pub default_v6: Vec<String>,
    /// NetworkManager's device state (`100 (connected)`).
    pub manager_state: Option<String>,
}

impl Station {
    /// Addresses (but the temporary ones) and default routes, which a roam
    /// or a short carrier loss must leave as they were.
    pub fn configuration(&self) -> (Vec<String>, Vec<String>, Vec<String>, Vec<String>) {
        (
            self.ipv4.clone(),
            self.ipv6.clone(),
            self.default_v4.clone(),
            self.default_v6.clone(),
        )
    }
}

/// `wifi.station`.
pub fn station(_: ()) -> Result<Station> {
    let iface = station_iface()?;
    let link = netns::host("iw", ["dev", &iface, "link"]).unwrap_or_default();
    let bssid = link
        .lines()
        .find_map(|l| l.trim().strip_prefix("Connected to "))
        .and_then(|r| r.split_whitespace().next())
        .map(str::to_ascii_lowercase);
    let signal_dbm = link
        .lines()
        .find_map(|l| l.trim().strip_prefix("signal:"))
        .and_then(|r| r.split_whitespace().next()?.parse().ok());
    let sys = Path::new("/sys/class/net").join(&iface);
    let read = |f: &str| fs::read_to_string(sys.join(f)).unwrap_or_default().trim().to_owned();
    let addrs = |flag: &str, temporary: bool| -> Result<Vec<String>> {
        let v: Value = serde_json::from_str(&netns::host(
            "ip",
            ["-j", flag, "addr", "show", "dev", &iface, "scope", "global"],
        )?)?;
        Ok(v.as_array()
            .into_iter()
            .flatten()
            .flat_map(|i| i["addr_info"].as_array().cloned().unwrap_or_default())
            .filter(|a| (a["temporary"] == true) == temporary)
            .filter_map(|a| Some(format!("{}/{}", a["local"].as_str()?, a["prefixlen"].as_u64()?)))
            .collect())
    };
    let defaults = |flag: &str| -> Result<Vec<String>> {
        let v: Value = serde_json::from_str(&netns::host(
            "ip",
            ["-j", flag, "route", "show", "default", "dev", &iface],
        )?)?;
        let mut g: Vec<String> = v
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r["gateway"].as_str().map(str::to_owned))
            .collect();
        g.sort();
        g.dedup();
        Ok(g)
    };
    let manager_state = netns::host("nmcli", ["-g", "GENERAL.STATE", "device", "show", &iface])
        .ok()
        .map(|s| s.trim().to_owned());
    Ok(Station {
        bssid,
        signal_dbm,
        carrier: read("carrier") == "1",
        carrier_down_count: read("carrier_down_count").parse().unwrap_or(0),
        ipv4: addrs("-4", false)?,
        ipv6: addrs("-6", false)?,
        ipv6_temporary: addrs("-6", true)?,
        default_v4: defaults("-4")?,
        default_v6: defaults("-6")?,
        manager_state,
        iface,
    })
}

/// Sets access point `n`'s transmit power: the kernel's setting on its
/// interface and the medium's.
fn set_tx_power(n: u8, dbm: i32) -> Result<()> {
    ensure!((0..=30).contains(&dbm), "transmit power {dbm} dBm out of 0 to 30");
    let iface = ap_iface(n)?;
    ns_w().run(
        "iw",
        ["dev", &iface, "set", "txpower", "fixed", &(dbm * 100).to_string()],
    )?;
    let mut c = Control::read();
    c.tx_power_dbm.insert(ACCESS_POINTS[usize::from(n - 1)], dbm);
    c.write()
}

/// The access point (1 or 2) with BSSID `b`.
fn ap_of(b: &str) -> Option<u8> {
    (1..=2).find(|&n| bssid(n).eq_ignore_ascii_case(b))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TxPower {
    /// Access point 1 or 2.
    pub ap: u8,
    pub dbm: i32,
}

/// `wifi.tx_power`.
pub fn tx_power(p: TxPower) -> Result<()> {
    ensure!(matches!(p.ap, 1 | 2), "access point {} (1 or 2)", p.ap);
    set_tx_power(p.ap, p.dbm)
}

/// A TCP flow from the station's own address, bound to its interface, to
/// a test server: one counter every 50 ms, echoed. In this process: an
/// operation's flows end with it.
struct BoundFlow {
    family: Family,
    stop: Arc<AtomicBool>,
    handle: JoinHandle<FlowReport>,
}

fn bound_flow(iface: &str, source: IpAddr) -> Result<BoundFlow> {
    let family = Family::of(source);
    let dst = SocketAddr::new(plan::servers(family, 1)[0], plan::TCP_PORT);
    let stop = Arc::new(AtomicBool::new(false));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (dev, flag) = (iface.to_owned(), stop.clone());
    let handle = std::thread::spawn(move || {
        let mut rep = FlowReport::default();
        let start = Instant::now();
        let mut ready = Some(ready_tx);
        let res = (|| -> std::io::Result<()> {
            use socket2::{Domain, Protocol, Socket, Type};
            let s = Socket::new(Domain::for_address(dst), Type::STREAM, Some(Protocol::TCP))?;
            s.bind_device(Some(dev.as_bytes()))?;
            s.bind(&SocketAddr::new(source, 0).into())?;
            s.connect_timeout(&dst.into(), Duration::from_secs(3))?;
            let mut s: TcpStream = s.into();
            rep.local = s.local_addr().ok();
            // Longer than any outage a case makes: the flow waits it out.
            s.set_read_timeout(Some(Duration::from_secs(60)))?;
            s.set_nodelay(true)?;
            let mut first = Vec::new();
            let mut b = [0u8; 1];
            while s.read(&mut b)? == 1 && b[0] != b'\n' {
                first.push(b[0]);
            }
            rep.observed = String::from_utf8_lossy(&first).trim().parse().ok();
            let mut last = Instant::now();
            let mut seq: u64 = 0;
            while !flag.load(Ordering::SeqCst) {
                s.write_all(&seq.to_be_bytes())?;
                rep.sent += 1;
                let mut echo = [0u8; 8];
                s.read_exact(&mut echo)?;
                if u64::from_be_bytes(echo) != seq {
                    return Err(std::io::Error::other("echo out of sequence"));
                }
                rep.received += 1;
                if let Some(r) = ready.take() {
                    let _ = r.send(());
                }
                rep.max_gap_ms = rep.max_gap_ms.max(last.elapsed().as_millis() as u64);
                last = Instant::now();
                seq += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(())
        })();
        if let Err(e) = res {
            rep.error = Some(e.to_string());
            rep.errno = e.raw_os_error();
        }
        rep.millis = start.elapsed().as_millis() as u64;
        rep
    });
    match ready_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(()) => Ok(BoundFlow { family, stop, handle }),
        Err(_) => {
            stop.store(true, Ordering::SeqCst);
            let r = handle.join().unwrap_or_default();
            bail!("the {family} flow from {source} on {iface:?} to {dst} did not start: {r:?}")
        }
    }
}

fn flows(st: &Station) -> Result<Vec<BoundFlow>> {
    let mut v = Vec::new();
    for a in st.ipv4.iter().take(1).chain(st.ipv6.iter().take(1)) {
        let ip: IpAddr = a.split('/').next().unwrap_or_default().parse()?;
        v.push(bound_flow(&st.iface, ip)?);
    }
    Ok(v)
}

fn finish(flows: Vec<BoundFlow>) -> Vec<(Family, FlowReport)> {
    flows
        .into_iter()
        .map(|f| {
            f.stop.store(true, Ordering::SeqCst);
            (f.family, f.handle.join().unwrap_or_default())
        })
        .collect()
}

/// The station's carrier, sampled until `until` says stop: the longest
/// time it was down, in milliseconds.
struct CarrierWatch {
    path: PathBuf,
    down_since: Option<Instant>,
    longest_ms: u64,
}

impl CarrierWatch {
    fn new(iface: &str) -> CarrierWatch {
        CarrierWatch {
            path: Path::new("/sys/class/net").join(iface).join("carrier"),
            down_since: None,
            longest_ms: 0,
        }
    }

    /// Samples the carrier once; returns it.
    fn sample(&mut self) -> bool {
        let up = fs::read_to_string(&self.path).is_ok_and(|c| c.trim() == "1");
        match (up, self.down_since) {
            (false, None) => self.down_since = Some(Instant::now()),
            (true, Some(t)) => {
                self.longest_ms = self.longest_ms.max(t.elapsed().as_millis() as u64);
                self.down_since = None;
            }
            _ => {}
        }
        up
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Roam {
    /// The transmit power the access point in use is turned down to.
    pub dbm: i32,
    pub timeout_s: u64,
}

/// What a roam did.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoamReport {
    pub from: String,
    /// The access point the station ended on (the same one if it did not
    /// roam in time).
    pub to: Option<String>,
    /// From the transmit power's change to the association with `to`.
    pub seconds: f64,
    /// The carrier losses the station's interface had meanwhile, and the
    /// longest.
    pub carrier_losses: u64,
    pub longest_carrier_loss_ms: u64,
    pub before: Station,
    pub after: Station,
    /// A flow per family from the station's addresses, across the roam.
    pub flows: Vec<(Family, FlowReport)>,
}

/// `wifi.roam`: turns the access point in use down to `dbm` and waits for
/// the station's own supplicant to move to the other one, with flows from
/// the station's addresses running.
pub fn roam(r: Roam) -> Result<RoamReport> {
    let before = station(())?;
    let from = before.bssid.clone().context("the station is not associated")?;
    let n = ap_of(&from).with_context(|| format!("the station is on {from}, not one of the access points"))?;
    let running = flows(&before)?;
    let mut watch = CarrierWatch::new(&before.iface);
    let t0 = Instant::now();
    set_tx_power(n, r.dbm)?;
    let deadline = t0 + Duration::from_secs(r.timeout_s);
    let mut last_link = Instant::now() - Duration::from_secs(1);
    let mut to = None;
    let mut seconds = 0.0;
    while Instant::now() < deadline {
        let up = watch.sample();
        if up && last_link.elapsed() >= Duration::from_millis(200) {
            last_link = Instant::now();
            let s = station(())?;
            if let Some(b) = s.bssid.filter(|b| *b != from) {
                seconds = t0.elapsed().as_secs_f64();
                to = Some(b);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // Let addresses, routes and the flows settle on the new access point.
    let settle = Instant::now() + Duration::from_secs(5);
    while Instant::now() < settle {
        watch.sample();
        std::thread::sleep(Duration::from_millis(10));
    }
    let after = station(())?;
    Ok(RoamReport {
        from,
        to,
        seconds,
        carrier_losses: after.carrier_down_count.saturating_sub(before.carrier_down_count),
        longest_carrier_loss_ms: watch.longest_ms,
        flows: finish(running),
        before,
        after,
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Loss {
    /// How long the station's frames are carried nowhere.
    pub ms: u64,
    /// How long, after that, it may take the station to come back.
    pub timeout_s: u64,
}

/// What an injected carrier loss did.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LossReport {
    pub requested_ms: u64,
    /// From the disassociation to the carrier's loss.
    pub to_loss_ms: u64,
    /// From the carrier's loss to the interface being up again, keys
    /// negotiated (measured every 5 ms); `None` if it did not come back in
    /// time. The station's supplicant decides it: an
    /// attempt that fails while the station hears nothing puts the access
    /// point on its ignore list for 10 s.
    pub down_ms: Option<u64>,
    /// Whether the station kept its addresses and default routes all along
    /// (sampled every 500 ms during the loss and until `configured_ms`).
    pub configuration_kept: bool,
    /// From the carrier's return to the addresses and default routes being
    /// those of before (polled every 500 ms, up to 30 s).
    pub configured_ms: Option<u64>,
    pub before: Station,
    pub after: Station,
    /// A flow per family from the station's addresses, across the loss.
    pub flows: Vec<(Family, FlowReport)>,
}

/// `wifi.carrier_loss`: the access point in use disassociates the station
/// and the medium carries none of its frames for `ms` from the carrier's
/// loss (the other access point out of reach meanwhile); the station
/// associates again on its own, with the same access point.
pub fn carrier_loss(l: Loss) -> Result<LossReport> {
    let before = station(())?;
    let bssid = before.bssid.clone().context("the station is not associated")?;
    let running = flows(&before)?;
    // The address it associated with: NetworkManager may give the
    // connection another than the radio's own (Fedora's default).
    let sta = fs::read_to_string(Path::new("/sys/class/net").join(&before.iface).join("address"))?
        .trim()
        .to_owned();
    let n = ap_of(&bssid).with_context(|| format!("the station is on {bssid}, not one of the access points"))?;
    let (iface, ctrl) = (ap_iface(n)?, ctrl_dir(&fixture::topology()?));
    // The other access point out of reach for the whole operation: the
    // station can only come back to the one it lost, and this stays a
    // carrier loss, never a roam.
    let other = ACCESS_POINTS[usize::from(2 - n)];
    let mut c = Control::read();
    c.silenced_until_ms.insert(other, medium::now_ms() + 600_000);
    // The station hears the disassociation, then nothing for `ms`.
    c.silence_after_disassociation_ms.insert(STATION, l.ms);
    c.write()?;
    // The medium reads its control every 5 ms.
    std::thread::sleep(Duration::from_millis(50));
    let mut kept = true;
    let measured = (|| -> Result<(u64, Option<u64>)> {
        let t0 = Instant::now();
        // Disassociated "due to inactivity" (reason 4), which the station's
        // supplicant treats as recoverable: it tries the same access point
        // again at once, without a scan, as after a laptop's short drop.
        ns_w().run(
            "hostapd_cli",
            [
                "-p".as_ref(),
                ctrl.as_os_str(),
                "-i".as_ref(),
                iface.as_ref(),
                "disassociate".as_ref(),
                sta.as_ref(),
                "reason=4".as_ref(),
            ],
        )?;
        let sys = Path::new("/sys/class/net").join(&before.iface);
        let carrier = || fs::read_to_string(sys.join("carrier")).is_ok_and(|c| c.trim() == "1");
        // Back once usable: the key handshake done, the supplicant has the
        // interface leave `dormant`.
        let up = || fs::read_to_string(sys.join("operstate")).is_ok_and(|c| c.trim() == "up");
        let lost = loop {
            if !carrier() {
                break Instant::now();
            }
            ensure!(
                t0.elapsed() < Duration::from_secs(3),
                "the station kept its carrier 3 s after its disassociation"
            );
            std::thread::sleep(Duration::from_millis(1));
        };
        let deadline = lost + Duration::from_millis(l.ms) + Duration::from_secs(l.timeout_s);
        let mut sampled = Instant::now();
        while Instant::now() < deadline {
            if up() {
                return Ok(((lost - t0).as_millis() as u64, Some(lost.elapsed().as_millis() as u64)));
            }
            if sampled.elapsed() >= Duration::from_millis(500) {
                sampled = Instant::now();
                kept &= station(())?.configuration() == before.configuration();
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(((lost - t0).as_millis() as u64, None))
    })();
    let mut c = Control::read();
    c.silenced_until_ms.remove(&other);
    c.silence_after_disassociation_ms.remove(&STATION);
    c.write()?;
    let (to_loss_ms, down_ms) = measured?;
    let returned = Instant::now();
    let mut configured_ms = None;
    let mut after = station(())?;
    while down_ms.is_some() && returned.elapsed() < Duration::from_secs(30) {
        if after.configuration() == before.configuration() {
            configured_ms = Some(returned.elapsed().as_millis() as u64);
            break;
        }
        kept = false;
        std::thread::sleep(Duration::from_millis(500));
        after = station(())?;
    }
    // The flows a while longer on the access point again.
    std::thread::sleep(Duration::from_secs(3));
    Ok(LossReport {
        requested_ms: l.ms,
        to_loss_ms,
        down_ms,
        configuration_kept: kept,
        configured_ms,
        flows: finish(running),
        before,
        after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radios_and_addresses_follow_hwsims_scheme() {
        assert_eq!(bssid(1), "02:00:00:00:00:00");
        assert_eq!(bssid(2), "02:00:00:00:01:00");
        assert_eq!(mac(STATION), "02:00:00:00:02:00");
        assert_eq!(ap_of("02:00:00:00:01:00"), Some(2));
        assert_eq!(ap_of("02:00:00:00:02:00"), None);
        assert!(is_w("198.18.66.150".parse().unwrap()));
        assert!(is_w("2001:db8:d:ffff::1234".parse().unwrap()));
        assert!(!is_w("198.18.0.14".parse().unwrap()) && !is_w("2001:db8:a:ffff::1".parse().unwrap()));
        // The servers attribute W's addresses to no wired uplink.
        assert_eq!(plan::attribute("198.18.66.150".parse().unwrap()), None);
    }
}
