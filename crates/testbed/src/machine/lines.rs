//! The router's lines configured the way the machine's own network manager
//! configures them (pkg8-design.md, D5 change; `LineManager::Distribution`):
//! a NetworkManager connection matched by the NIC's address (keyfile), or
//! an ifupdown stanza naming the interface, as the distribution's users
//! write them. Each is recorded in the case's record
//! ([`super::case::CASE_DIR`]) before it is written, and taken down and
//! removed at the case's teardown.
//!
//! The fixture renames the router-side NICs to the topology's names
//! (`wana`, `wanb`, `lan`) before `network-pre.target` at every boot
//! ([`super::fixture`]), so that a stanza naming them finds them when the
//! manager starts; NetworkManager matches by address whatever the name.
//!
//! Not yet: PPPoE lines (PK8-D21) and netplan with systemd-networkd (the
//! Ubuntu server targets, with PK8-D19's remedy); both refuse.

use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use super::case::CASE_DIR;
use super::{fixture, wifi};
use crate::installed;
use crate::netns;
use crate::plan::{self, Uplink};
use crate::root::{self, Owned};
use crate::topology::write_new;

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

/// The manager that configures the machine's networks: NetworkManager if
/// it runs, else netplan if it has configuration, else ifupdown.
pub fn detect() -> Result<Manager> {
    let nm = std::process::Command::new("systemctl")
        .args(["-q", "is-active", "NetworkManager.service"])
        .status()
        .is_ok_and(|s| s.success());
    if nm {
        return Ok(Manager::Nm);
    }
    let netplan = std::fs::read_dir("/etc/netplan")
        .is_ok_and(|d| d.flatten().any(|e| e.path().extension().is_some_and(|x| x == "yaml")));
    if netplan {
        return Ok(Manager::Netplan);
    }
    if Path::new("/etc/network/interfaces").exists() {
        return Ok(Manager::Ifupdown);
    }
    bail!("no network manager found (NetworkManager, netplan or ifupdown)")
}

/// The lines a case configures.
#[derive(Debug, Serialize, Deserialize)]
pub struct Lines {
    /// DHCPv4 and Router Advertisements on each (A and B).
    pub uplinks: Vec<Uplink>,
    /// The LAN's static addresses on `lan` (not in host mode).
    pub lan: bool,
    /// The station's connection to the fixture's Wi-Fi network
    /// (NetworkManager only, as the desktops ship it).
    #[serde(default)]
    pub wifi: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Configured {
    pub manager: Manager,
    /// The connections (NetworkManager) or interfaces (ifupdown).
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

/// `lines.configure`: writes each line in the manager's native form and
/// brings it up.
pub fn configure(l: Lines) -> Result<Configured> {
    let spec = fixture::read_spec()?;
    let mut lines = Vec::new();
    for u in &l.uplinks {
        let pair = match u {
            Uplink::A => &spec.devices.a,
            Uplink::B => &spec.devices.b,
            Uplink::C => bail!("PPPoE lines in the distribution's manager are not written yet (PK8-D21)"),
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
    let manager = detect()?;
    let mut names: Vec<String> = match manager {
        Manager::Nm => lines.iter().map(nm).collect::<Result<_>>()?,
        Manager::Ifupdown => lines.iter().map(ifupdown).collect::<Result<_>>()?,
        Manager::Netplan => {
            bail!("netplan lines (systemd-networkd, with PK8-D19's remedy for its foreign routes) are not written yet")
        }
    };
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
