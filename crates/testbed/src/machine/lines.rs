//! The router's lines configured the way the machine's own network manager
//! configures them (pkg8-design.md, D5 change; `LineManager::Distribution`):
//! a NetworkManager connection matched by the NIC's address (keyfile), an
//! ifupdown stanza naming the interface, or a netplan file matching the
//! NIC's address (rendered by systemd-networkd), as the distribution's
//! users write them. Each is recorded in the case's record
//! ([`super::case::CASE_DIR`]) before it is written, and taken down and
//! removed at the case's teardown.
//!
//! Under netplan, systemd-networkd keeps its defaults until a case
//! configures lines: then the documented remedy of PolyWAN's startup
//! refusal (FR-COEX-1, PK8-D19) goes first, the `networkd.conf` drop-in
//! that stops networkd from managing foreign routes and rules, as a user
//! following that message writes it.
//!
//! PPPoE (provider C, PK8-D21) as the target's capability manifest says
//! ([`Pppoe`]): NetworkManager's PPPoE connection of `wanc`, matched by its
//! address; ifupdown's
//! `ppp` provider (a peer file and a `inet ppp` stanza, `pon`/`poff`); or,
//! where netplan has no PPPoE, the same peer file under a systemd unit, its
//! PPP link left out of systemd-networkd by name. On the pppd
//! configurations the PPP link takes Router Advertisements while
//! forwarding (`accept_ra 2`) from a script in `/etc/ppp/ipv6-up.d`; under
//! NetworkManager its IPv6 method `auto` does. The PPP interface is `ppp0`
//! in all three.
//!
//! The fixture renames the router-side NICs to the topology's names
//! (`wana`, `wanb`, `wanc`, `lan`) before `network-pre.target` at every
//! boot ([`super::fixture`]), so that a stanza or a pppd peer naming them
//! finds them when the manager starts; NetworkManager and netplan match
//! lines by address whatever the name.

use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use super::capabilities::Pppoe;
use super::case::CASE_DIR;
use super::{fixture, wifi};
use crate::installed;
use crate::netns;
use crate::plan::{self, Uplink};
use crate::root::{self, Owned};
use crate::topology::write_new;
use crate::unit;

/// The machine's network manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Manager {
    /// NetworkManager (Fedora, AlmaLinux, Ubuntu Desktop, Omarchy).
    Nm,
    /// ifupdown (Debian's installer default).
    Ifupdown,
    /// netplan rendered by systemd-networkd (Ubuntu Server).
    Netplan,
}

impl Manager {
    fn record_name(self) -> &'static str {
        match self {
            Manager::Nm => "nm",
            Manager::Ifupdown => "ifupdown",
            Manager::Netplan => "netplan",
        }
    }
}

/// The lines a case configures.
#[derive(Debug, Serialize, Deserialize)]
pub struct Lines {
    /// The machine's network manager, as the target's capability manifest
    /// says ([`super::capabilities`]).
    pub manager: Manager,
    /// DHCPv4 and Router Advertisements on A and B; PPPoE on C, configured
    /// as `pppoe` says.
    pub uplinks: Vec<Uplink>,
    /// The target's PPPoE configuration (its capability manifest's), used
    /// when `uplinks` holds C.
    #[serde(default = "no_pppoe")]
    pub pppoe: Pppoe,
    /// The LAN's static addresses on `lan` (not in host mode).
    pub lan: bool,
    /// The station's connection to the fixture's Wi-Fi network
    /// (NetworkManager only, as the desktops ship it).
    #[serde(default)]
    pub wifi: bool,
}

fn no_pppoe() -> Pppoe {
    Pppoe::None
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Configured {
    pub manager: Manager,
    /// The connections (NetworkManager), interfaces (ifupdown, netplan's
    /// files) and PPPoE configurations.
    pub names: Vec<String>,
}

/// One line: its interface (the topology's name), the NIC's address, and
/// what it is.
struct Line {
    iface: &'static str,
    mac: String,
    kind: Kind,
}

enum Kind {
    Dhcp { metric: u32 },
    Lan,
}

/// The PPPoE line's names: its peer (pppd's `call` name, ifupdown's
/// logical interface), the PPP interface, the parent NIC.
const PPP_PEER: &str = "polywan-testbed-c";
/// The unit that runs the peer where netplan has no PPPoE.
const PPP_UNIT: &str = "polywan-testbed-pppoe-c.service";
/// PK8-D19's remedy, at the path PolyWAN's refusal names.
const NETWORKD_DROPIN: &str = "/etc/systemd/networkd.conf.d/polywan.conf";

/// `lines.configure`: writes each line in the manager's native form and
/// brings it up.
pub fn configure(l: Lines) -> Result<Configured> {
    let spec = fixture::read_spec()?;
    let mut lines = Vec::new();
    let mut ppp = None;
    for u in &l.uplinks {
        let pair = match u {
            Uplink::A => &spec.devices.a,
            Uplink::B => &spec.devices.b,
            Uplink::C => {
                let c = spec.devices.c.as_ref().context("the fixture has no PPPoE provider")?;
                ppp = Some((l.pppoe, c.router.clone()));
                continue;
            }
        };
        lines.push(Line {
            iface: u.carrier_iface(),
            mac: pair.router.clone(),
            kind: Kind::Dhcp { metric: u.os_metric() },
        });
    }
    if l.lan {
        let pair = spec
            .devices
            .lan
            .as_ref()
            .context("the fixture has no LAN pair (host mode)")?;
        lines.push(Line {
            iface: "lan",
            mac: pair.router.clone(),
            kind: Kind::Lan,
        });
    }
    let manager = l.manager;
    let mut names: Vec<String> = match manager {
        Manager::Nm => lines.iter().map(nm).collect::<Result<_>>()?,
        Manager::Ifupdown => lines.iter().map(ifupdown).collect::<Result<_>>()?,
        Manager::Netplan => netplan(&lines)?,
    };
    match ppp {
        None => {}
        Some((Pppoe::None, _)) => {
            bail!("the target has no PPPoE configuration (capability manifest: pppoe = \"none\")")
        }
        Some((Pppoe::Nm, mac)) => {
            ensure!(
                manager == Manager::Nm,
                "a NetworkManager PPPoE line needs NetworkManager's lines"
            );
            names.push(nm_pppoe(&mac)?);
        }
        Some((Pppoe::Ifupdown, _)) => {
            ensure!(
                manager == Manager::Ifupdown,
                "an ifupdown PPPoE line needs ifupdown's lines"
            );
            names.push(ifupdown_pppoe()?);
        }
        Some((Pppoe::Pppd, _)) => names.push(pppd_unit()?),
    }
    if l.wifi {
        ensure!(spec.wifi, "the fixture has no Wi-Fi");
        ensure!(
            manager == Manager::Nm,
            "the station's Wi-Fi is written for NetworkManager only (the desktops' manager)"
        );
        names.push(nm_wifi()?);
    }
    super::case::durable()?;
    Ok(Configured { manager, names })
}

/// The station's connection, as a desktop user makes it (the network
/// chosen once both access points are in the list, its passphrase, no
/// other setting), in a keyfile tied to the station's radio; activated.
fn nm_wifi() -> Result<String> {
    let iface = wifi::station_iface()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let _ = netns::host("nmcli", ["device", "wifi", "rescan", "ifname", &iface]);
        let list = netns::host(
            "nmcli",
            ["-t", "-f", "BSSID", "device", "wifi", "list", "ifname", &iface],
        )
        .unwrap_or_default()
        .replace('\\', "")
        .to_ascii_lowercase();
        if (1..=2).all(|n| list.contains(&wifi::bssid(n))) {
            break;
        }
        ensure!(
            std::time::Instant::now() < deadline,
            "NetworkManager does not list both access points on {iface} in 60 s: {list}"
        );
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    let id = "polywan-testbed-wifi".to_owned();
    let s = format!(
        "# polywan-testbed: the station of the vm level's Wi-Fi, removed at the case's teardown.\n\
         [connection]\nid={id}\ntype=wifi\nautoconnect=true\n\
         [wifi]\nmode=infrastructure\nssid={}\nmac-address={}\n\
         [wifi-security]\nkey-mgmt=wpa-psk\npsk={}\n\
         [ipv4]\nmethod=auto\n[ipv6]\nmethod=auto\n",
        wifi::SSID,
        wifi::mac(wifi::STATION).to_ascii_uppercase(),
        wifi::PSK
    );
    let path = format!("/etc/NetworkManager/system-connections/{id}.nmconnection");
    write_line(Manager::Nm, &path, &id, &s, 0o600)?;
    netns::host("nmcli", ["connection", "reload"])?;
    netns::host("nmcli", ["--wait", "60", "connection", "up", "id", &id])
        .with_context(|| format!("activating {id}"))?;
    Ok(id)
}

/// Records the line, then writes `text` at `path`.
fn write_line(manager: Manager, path: &str, name: &str, text: &str, mode: u32) -> Result<()> {
    let dir = Path::new(CASE_DIR);
    let path = Path::new(path);
    installed::make_dirs(dir, path.parent().context("a line's directory")?)?;
    root::record(
        dir,
        &Owned::NativeLine {
            manager: manager.record_name().into(),
            path: path.into(),
            name: name.into(),
        },
    )?;
    write_new(path, text, mode)?;
    installed::restorecon(path)
}

/// A NetworkManager keyfile connection matched by address, activated.
fn nm(l: &Line) -> Result<String> {
    let id = format!("polywan-testbed-{}", l.iface);
    let mut s = format!(
        "# polywan-testbed: a line of the vm level's fixture, removed at the case's teardown.\n\
         [connection]\nid={id}\ntype=ethernet\nautoconnect=true\nautoconnect-priority=50\n\
         [ethernet]\nmac-address={}\n",
        l.mac.to_ascii_uppercase()
    );
    match l.kind {
        Kind::Dhcp { metric } => {
            let _ = write!(
                s,
                "[ipv4]\nmethod=auto\nroute-metric={metric}\n[ipv6]\nmethod=auto\nroute-metric={metric}\n"
            );
        }
        Kind::Lan => {
            let _ = write!(
                s,
                "[ipv4]\nmethod=manual\naddress1={}/24\n[ipv6]\nmethod=manual\naddress1={}/64\n",
                plan::LAN_ROUTER_V4,
                plan::LAN_ROUTER_V6
            );
        }
    }
    let path = format!("/etc/NetworkManager/system-connections/{id}.nmconnection");
    write_line(Manager::Nm, &path, &id, &s, 0o600)?;
    netns::host("nmcli", ["connection", "reload"])?;
    netns::host("nmcli", ["--wait", "60", "connection", "up", "id", &id])
        .with_context(|| format!("activating {id}"))?;
    Ok(id)
}

/// An ifupdown stanza for the interface, brought up.
fn ifupdown(l: &Line) -> Result<String> {
    let interfaces = std::fs::read_to_string("/etc/network/interfaces")?;
    ensure!(
        interfaces
            .lines()
            .any(|x| x.trim_start().starts_with("source") && x.contains("interfaces.d")),
        "/etc/network/interfaces does not read /etc/network/interfaces.d"
    );
    let i = l.iface;
    let mut s =
        format!("# polywan-testbed: a line of the vm level's fixture, removed at the case's teardown.\nauto {i}\n");
    match l.kind {
        Kind::Dhcp { metric } => {
            let _ = write!(
                s,
                "iface {i} inet dhcp\n\tmetric {metric}\niface {i} inet6 auto\n\taccept_ra 2\n\tdhcp 0\n"
            );
        }
        Kind::Lan => {
            let _ = write!(
                s,
                "iface {i} inet static\n\taddress {}/24\niface {i} inet6 static\n\taddress {}/64\n\tdad-attempts 0\n",
                plan::LAN_ROUTER_V4,
                plan::LAN_ROUTER_V6
            );
        }
    }
    let path = format!("/etc/network/interfaces.d/60-polywan-testbed-{i}");
    write_line(Manager::Ifupdown, &path, i, &s, 0o644)?;
    netns::host("ifup", [i]).with_context(|| format!("ifup {i}"))?;
    Ok(i.to_owned())
}

/// A file of a line's configuration that is not the line itself (a peer,
/// a script, a unit), its first change recorded: removed (or restored) at
/// the teardown after what uses it.
fn write_part(path: &str, text: &str, mode: u32) -> Result<()> {
    let dir = Path::new(CASE_DIR);
    let path = Path::new(path);
    installed::make_dirs(dir, path.parent().context("a file's directory")?)?;
    installed::keep(dir, path)?;
    write_new(path, text, mode)?;
    installed::restorecon(path)
}

/// netplan files for the lines, one per line matched by the NIC's
/// address, applied together after PK8-D19's remedy.
fn netplan(lines: &[Line]) -> Result<Vec<String>> {
    networkd_remedy()?;
    let mut names = Vec::new();
    for l in lines {
        let name = format!("polywan-testbed-{}", l.iface);
        // `optional`: a line without carrier never holds the boot up in
        // systemd-networkd-wait-online.
        let mut s = format!(
            "# polywan-testbed: a line of the vm level's fixture, removed at the case's teardown.\n\
             network:\n  version: 2\n  renderer: networkd\n  ethernets:\n    {name}:\n      \
             match:\n        macaddress: \"{}\"\n      optional: true\n",
            l.mac.to_ascii_lowercase()
        );
        match l.kind {
            Kind::Dhcp { metric } => {
                let _ = write!(
                    s,
                    "      dhcp4: true\n      dhcp4-overrides:\n        route-metric: {metric}\n      \
                     dhcp6: false\n      accept-ra: true\n"
                );
            }
            Kind::Lan => {
                let _ = write!(
                    s,
                    "      addresses:\n        - \"{}/24\"\n        - \"{}/64\"\n      accept-ra: false\n",
                    plan::LAN_ROUTER_V4,
                    plan::LAN_ROUTER_V6
                );
            }
        }
        // netplan warns about files others can read.
        let path = format!("/etc/netplan/60-{name}.yaml");
        write_line(Manager::Netplan, &path, &name, &s, 0o600)?;
        names.push(name);
    }
    netns::host("netplan", ["apply"]).context("netplan apply")?;
    Ok(names)
}

/// PK8-D19: the drop-in PolyWAN's FR-COEX-1 refusal names, then
/// systemd-networkd restarted, as its message says. Recorded so that the
/// teardown removes the drop-in first and restarts networkd after.
fn networkd_remedy() -> Result<()> {
    let dir = Path::new(CASE_DIR);
    let networkd = "systemd-networkd.service";
    let known = root::read_record(dir)?;
    if !known
        .iter()
        .any(|e| matches!(e, Owned::Started { unit, .. } if unit == networkd))
    {
        root::record(
            dir,
            &Owned::Started {
                unit: networkd.into(),
                was_active: unit::active_state(networkd)?.starts_with("active"),
            },
        )?;
    }
    write_part(
        NETWORKD_DROPIN,
        "# polywan-testbed: PolyWAN's routes and rules are not systemd-networkd's to remove (FR-COEX-1).\n\
         [Network]\nManageForeignRoutingPolicyRules=no\nManageForeignRoutes=no\n",
        0o644,
    )?;
    netns::host("systemctl", ["restart", networkd]).context("restarting systemd-networkd")?;
    Ok(())
}

/// The PPPoE line's parent NIC.
fn ppp_parent() -> &'static str {
    Uplink::C.carrier_iface()
}

/// NetworkManager's PPPoE connection on `wanc`, matched by the NIC's
/// address (NetworkManager starts, restarts and stops pppd; its IPv6
/// method `auto` takes the Router Advertisements on the PPP link). The
/// connection is the Ethernet device's own (no `pppoe.parent`), as `nmcli
/// connection add type pppoe ifname …` makes it: it replaces whatever the
/// device had (Ubuntu Desktop's automatic "Wired connection" running DHCP
/// there, whose failure would take a PPPoE connection on top of it down).
/// The PPP interface is the first, `ppp0`. `addr-gen-mode=default`, as
/// nmcli writes it: a keyfile without it means EUI-64, and NetworkManager
/// 1.54 and 1.56 (Ubuntu 26.04, Fedora 44) then make no SLAAC address on
/// the PPP link ("can't generate an EUI-64 address: no interface
/// identifier"; 1.58 does). Activated.
fn nm_pppoe(mac: &str) -> Result<String> {
    let id = PPP_PEER.to_owned();
    let metric = Uplink::C.os_metric();
    let s = format!(
        "# polywan-testbed: provider C's PPPoE line of the vm level's fixture, removed at the case's teardown.\n\
         [connection]\nid={id}\ntype=pppoe\nautoconnect=true\nautoconnect-priority=50\n\
         [ethernet]\nmac-address={}\n[pppoe]\nusername=testbed\npassword=testbed\n\
         [ipv4]\nmethod=auto\nroute-metric={metric}\n\
         [ipv6]\nmethod=auto\naddr-gen-mode=default\nroute-metric={metric}\n",
        mac.to_ascii_uppercase()
    );
    let path = format!("/etc/NetworkManager/system-connections/{id}.nmconnection");
    write_line(Manager::Nm, &path, &id, &s, 0o600)?;
    netns::host("nmcli", ["connection", "reload"])?;
    nm_activated(&id)?;
    Ok(id)
}

/// Waits until NetworkManager has activated connection `id`. Its own
/// autoconnection usually starts it right after the reload; an explicit
/// activation racing with that one fails ("new-activation"), so it is
/// asked for only when nothing started within 5 s (the device busy with
/// another connection).
fn nm_activated(id: &str) -> Result<()> {
    let start = std::time::Instant::now();
    let mut asked = false;
    loop {
        let state =
            netns::host("nmcli", ["-t", "-g", "GENERAL.STATE", "connection", "show", "id", id]).unwrap_or_default();
        let state = state.trim();
        if state == "activated" {
            return Ok(());
        }
        if state.is_empty() && !asked && start.elapsed() > std::time::Duration::from_secs(5) {
            asked = true;
            // Its failure shows below, as the state never reached.
            let _ = netns::host("nmcli", ["--wait", "60", "connection", "up", "id", id]);
            continue;
        }
        ensure!(
            start.elapsed() < std::time::Duration::from_secs(90),
            "NetworkManager has not activated {id} in 90 s (state {state:?})"
        );
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

/// pppd's peer for provider C, as `pppoeconf` writes one (IPv6CP added),
/// and the script that lets the PPP link take Router Advertisements while
/// forwarding.
fn ppp_peer() -> Result<()> {
    write_part(
        &format!("/etc/ppp/peers/{PPP_PEER}"),
        &format!(
            "# polywan-testbed: provider C's PPPoE line of the vm level's fixture, removed at the case's teardown.\n\
             plugin pppoe.so\nnic-{}\nuser \"testbed\"\nnoauth\nnoipdefault\ndefaultroute\n+ipv6\n\
             persist\nmaxfail 0\nunit 0\nmtu 1492\nmru 1492\nlcp-echo-interval 20\nlcp-echo-failure 3\n",
            ppp_parent()
        ),
        0o640,
    )?;
    write_part(
        "/etc/ppp/ipv6-up.d/polywan-testbed",
        "#!/bin/sh\n# polywan-testbed: the PPP link takes Router Advertisements while forwarding.\n\
         iface=${PPP_IFACE:-$1}\nsysctl -q -w \"net.ipv6.conf.$iface.accept_ra=2\"\n",
        0o755,
    )
}

/// ifupdown's `ppp` provider: the peer and an `inet ppp` stanza that
/// brings the parent up and runs `pon`; brought up.
fn ifupdown_pppoe() -> Result<String> {
    ppp_peer()?;
    let parent = ppp_parent();
    let s = format!(
        "# polywan-testbed: provider C's PPPoE line of the vm level's fixture, removed at the case's teardown.\n\
         auto {PPP_PEER}\niface {PPP_PEER} inet ppp\n\tpre-up ip link set dev {parent} up\n\tprovider {PPP_PEER}\n"
    );
    let path = format!("/etc/network/interfaces.d/60-{PPP_PEER}");
    write_line(Manager::Ifupdown, &path, PPP_PEER, &s, 0o644)?;
    netns::host("ifup", [PPP_PEER]).with_context(|| format!("ifup {PPP_PEER}"))?;
    Ok(PPP_PEER.to_owned())
}

/// Where netplan has no PPPoE: the peer under a systemd unit (`pppd call`,
/// in the foreground), the PPP link left out of systemd-networkd by name;
/// enabled and started.
fn pppd_unit() -> Result<String> {
    ppp_peer()?;
    let ppp = Uplink::C.l3_iface();
    let parent = ppp_parent();
    write_part(
        &format!("/etc/systemd/network/10-{PPP_PEER}.network"),
        &format!(
            "# polywan-testbed: the PPP link is pppd's, not systemd-networkd's.\n[Match]\nName={ppp}\n[Link]\nUnmanaged=yes\n"
        ),
        0o644,
    )?;
    let _ = netns::host("networkctl", ["reload"]);
    write_part(
        &format!("/etc/systemd/system/{PPP_UNIT}"),
        &format!(
            "# polywan-testbed: provider C's PPPoE line of the vm level's fixture, removed at the case's teardown.\n\
             [Unit]\nDescription=PPPoE line {PPP_PEER}\n\
             BindsTo=sys-subsystem-net-devices-{parent}.device\nAfter=sys-subsystem-net-devices-{parent}.device\n\
             [Service]\nExecStartPre=ip link set dev {parent} up\n\
             ExecStart=pppd call {PPP_PEER} nodetach\nRestart=on-failure\n\
             [Install]\nWantedBy=multi-user.target\n"
        ),
        0o644,
    )?;
    netns::host("systemctl", ["daemon-reload"])?;
    let dir = Path::new(CASE_DIR);
    for verb in ["enable", "start"] {
        let out = installed::systemctl_recorded(dir, PPP_UNIT, &[verb])?;
        ensure!(
            out.status.success(),
            "systemctl {verb} {PPP_UNIT}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(PPP_UNIT.to_owned())
}
