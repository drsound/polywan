//! `polywan interfaces [--json]` (§9, FR-CFG-12, design note 16 D10,
//! C10, R2-6): the machine's network interfaces, read-only, without the
//! daemon: one netlink dump of the links, the addresses and the main
//! table's routes, as the Observer reads them.
//!
//! The kind comes from `IFLA_INFO_KIND` (bridge, VLAN, WireGuard, the
//! tunnels), PPP from the link type, Wi-Fi from sysfs (`wireless` or
//! `phy80211`), Ethernet for the other Ethernet-type devices without a
//! kind. The permanent address is `IFLA_PERM_ADDRESS` as the
//! identification reads it (zero is none); a current address that differs
//! from it is said to differ, "locally administered" only with that bit
//! set (never "randomised": PolyWAN cannot know why it differs). The line
//! to copy is `permanent_mac = "…"` only when the identification's matcher
//! would match that device by it alone (a permanent address no other
//! device shares), `interface = "…"` otherwise; the role is what the
//! configuration, when readable, gives the device through the same
//! matcher. Names are shown printable (an interface name may hold control
//! characters). A port (a device whose master is not a VRF, §9) has no
//! line: it is listed with its master and the device to name instead, as
//! `interface_is_port` names it (FR-CFG-12, [`identify::port_of`]).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::config::{Config, Identity, MacAddr};
use crate::identify::{self, Block, Match, address_text};
use crate::model::Family;
use crate::netlink::msg::{self, ObservedAddress, ObservedLink, ObservedRoute};

/// One interface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Interface {
    pub name: String,
    pub index: u32,
    /// `ethernet`, `wifi`, `bridge`, `vlan`, `ppp`, `wireguard`, `tunnel`
    /// or `other`.
    pub kind: &'static str,
    /// The kernel's kind (`IFLA_INFO_KIND`), when it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_kind: Option<String>,
    pub up: bool,
    /// The current hardware address; an IP tunnel's local address as an
    /// IP address (its link-layer address is that address).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permanent_address: Option<String>,
    /// `no_permanent_address`, `differs_from_permanent`,
    /// `locally_administered_differs_from_permanent` or
    /// `chosen_by_device` (a USB device whose permanent address is locally
    /// administered: it chose the address itself, as a phone's tethering
    /// does, and may change it when it restarts); absent when the current
    /// address is the permanent one or the device has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_note: Option<&'static str>,
    /// The IP addresses with their prefix lengths.
    pub addresses: Vec<String>,
    /// The main table's default routes through it.
    pub default_routes: Vec<DefaultRoute>,
    /// The role the configuration gives it (`uplink NAME`, `downlink`,
    /// `overlay`), when the configuration was read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// The line that identifies it in the configuration; absent when no
    /// line can (a name the configuration does not accept, no permanent
    /// address of its own) or should (a port, a device whose name follows
    /// the address it chose: [`Interface::fixed_name`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<String>,
    /// For a USB device that chose its own address and whose name follows
    /// that address (`enx` and the address), the fixed name to give it
    /// first, with the systemd link file that gives it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_name: Option<FixedName>,
    /// For such a device that a link file could not tell apart from other
    /// network devices (the same USB serial number, or the same vendor
    /// without a plain serial number), those devices: no fixed name is
    /// offered, since one file would rename them all.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub same_usb_match: Vec<String>,
    /// A port's immediate master: the bridge, bond, team or Open vSwitch
    /// datapath it belongs to (§9).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_of: Option<String>,
    /// For a port, the devices to identify instead: the first up its chain
    /// of masters that is not a port, then the VLAN devices over it that
    /// have an address of broader scope than link-local; empty for a port of
    /// Open vSwitch, whose bridge the kernel does not name.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub identify_instead: Vec<String>,
    /// The port, for the human listing's advice.
    #[serde(skip)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub port: Option<identify::Port>,
}

/// A fixed name for a device whose name follows the address it chose: the
/// name, then `interface = "NAME"` in the configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FixedName {
    /// The name to give (`phone0`, or the first free number).
    pub name: String,
    /// The systemd link file to create, which sorts before the
    /// distribution's own (`73-usb-net-by-mac.link` names a USB device by
    /// its address).
    pub file: String,
    /// Its contents: the device matched by its USB serial number, or by its
    /// vendor when the serial number is missing or not plain letters and
    /// digits; never by the product, which a phone changes with its USB
    /// mode.
    pub contents: String,
}

/// What sysfs says of a USB network device: its USB device's serial number
/// and vendor id, as udev's `ID_SERIAL_SHORT` and `ID_VENDOR_ID` give them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Usb {
    pub serial: Option<String>,
    pub vendor_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DefaultRoute {
    pub family: Family,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway: Option<IpAddr>,
    pub metric: u32,
}

/// The listing.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Listing {
    pub interfaces: Vec<Interface>,
    /// Whether the configuration was read (the roles shown), or why not.
    pub config: ConfigRead,
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case", tag = "state", content = "reason")]
pub enum ConfigRead {
    Read,
    NotRead(String),
}

fn shown(s: &str) -> String {
    crate::doc::printable(s, 256)
}

/// What the dump gives, for [`list`].
pub struct Observed<'a> {
    pub links: &'a BTreeMap<u32, ObservedLink>,
    pub addresses: Vec<&'a ObservedAddress>,
    pub routes: Vec<&'a ObservedRoute>,
}

/// The interfaces of `seen`; `wifi` says whether a device is a wireless
/// one, `usb` what sysfs says of a USB device; the roles from `config`
/// when given; `link_files` the systemd link files of
/// `/etc/systemd/network` (path, contents), which the fixed names avoid.
pub fn list(
    seen: &Observed<'_>,
    wifi: impl Fn(&str) -> bool,
    usb: impl Fn(&str) -> Option<Usb>,
    config: Option<&Config>,
    link_files: Option<&BTreeMap<String, Option<String>>>,
) -> Vec<Interface> {
    // The roles, by the matcher the daemon uses.
    let mut roles: BTreeMap<u32, String> = BTreeMap::new();
    if let Some(c) = config {
        let blocks = identify::blocks_of(c);
        let (matched, _) = identify::matches(blocks.iter().map(|(b, i)| (*b, i)), seen.links);
        for (block, m) in matched {
            let Match::Device(d) = m else { continue };
            let role = match block {
                Block::Uplink(id) => c
                    .uplinks
                    .get(usize::from(id.get()) - 1)
                    .map_or_else(|| "uplink".to_owned(), |u| format!("uplink {}", u.name)),
                Block::Downlink(_) => "downlink".to_owned(),
            };
            roles.insert(d.index, role);
        }
        for o in &c.overlays {
            if let Some(l) = seen.links.values().find(|l| l.name == o.interface) {
                roles.entry(l.index).or_insert_with(|| "overlay".to_owned());
            }
        }
    }
    let addressed = identify::addressed(seen.addresses.iter().copied());
    // What sysfs says of each USB network device, and the link-file match
    // each would get: one shared by two devices tells neither apart.
    let usbs: BTreeMap<u32, Usb> = seen
        .links
        .values()
        .filter_map(|l| Some((l.index, usb(&l.name)?)))
        .collect();
    // The devices a link file's match would select: every USB network
    // device whose properties satisfy it, not only those it was made for.
    let matched_by = |m: &str| -> Vec<String> {
        usbs.iter()
            .filter(|(_, u)| usb_matches(m, u))
            .filter_map(|(i, _)| seen.links.get(i))
            .map(|l| shown(&l.name))
            .collect()
    };
    // The names a fixed name must not take: every device's, every name the
    // configuration gives (a device absent now), and those advised above.
    let mut taken: std::collections::BTreeSet<String> = seen.links.values().map(|l| l.name.clone()).collect();
    if let Some(c) = config {
        let named = c
            .uplinks
            .iter()
            .map(|u| &u.identity)
            .chain(c.downlinks.iter().map(|d| &d.identity));
        taken.extend(named.filter_map(Identity::interface).map(str::to_owned));
        taken.extend(c.overlays.iter().map(|o| o.interface.clone()));
    }
    seen.links
        .values()
        .filter(|l| l.name != "lo")
        .map(|l| {
            let port = identify::port_of(l, seen.links, &addressed);
            let kind = kind_of(l, &wifi);
            let tunnel = tunnel_address(&l.stack.address);
            let current = (!l.stack.address.is_empty())
                .then(|| tunnel.map_or_else(|| address_text(&l.stack.address), |a| a.to_string()));
            let permanent = l.permanent_address.as_deref().map(address_text);
            // A USB device whose permanent address is locally administered
            // chose it itself (a phone's tethering: Android draws one,
            // possibly again at each restart): never offered as its
            // identity.
            let chosen = l
                .permanent_address
                .as_deref()
                .is_some_and(|p| p.len() == 6 && p[0] & 0x02 != 0)
                .then(|| usbs.get(&l.index))
                .flatten();
            let address_note = match (&l.permanent_address, current.is_some()) {
                _ if tunnel.is_some() => None,
                // Before the notes of a current address that differs: the
                // permanent one was chosen by the device too.
                (Some(_), true) if chosen.is_some() => Some("chosen_by_device"),
                (None, true) => Some("no_permanent_address"),
                (Some(p), true) if *p != l.stack.address => Some(if l.stack.address[0] & 0x02 != 0 {
                    "locally_administered_differs_from_permanent"
                } else {
                    "differs_from_permanent"
                }),
                _ => None,
            };
            let mut addresses: Vec<&&ObservedAddress> = seen.addresses.iter().filter(|a| a.index == l.index).collect();
            addresses.sort_by_key(|a| (a.family, a.address));
            let mut default_routes: Vec<DefaultRoute> = seen
                .routes
                .iter()
                .filter(|r| r.table == msg::TABLE_MAIN && r.destination.is_none())
                .flat_map(|r| {
                    r.nexthops
                        .iter()
                        .filter(|h| h.ifindex == l.index)
                        .map(|h| DefaultRoute {
                            family: r.family,
                            gateway: h.gateway,
                            metric: r.metric,
                        })
                })
                .collect();
            default_routes.sort_by_key(|r| (r.family, r.metric));
            let needs_name = chosen.filter(|_| port.is_none() && follows_address(l));
            let same_usb_match: Vec<String> = needs_name
                .and_then(usb_match)
                .map(|m| matched_by(&m))
                .filter(|devices| devices.len() > 1)
                .map(|devices| devices.into_iter().filter(|n| *n != shown(&l.name)).collect())
                .unwrap_or_default();
            let fixed_name = needs_name
                .filter(|_| same_usb_match.is_empty())
                .and_then(|u| fixed_name(u, &taken, link_files?));
            if let Some(f) = &fixed_name {
                taken.insert(f.name.clone());
            }
            Interface {
                name: shown(&l.name),
                index: l.index,
                kind,
                kernel_kind: l.kind.as_deref().map(shown),
                up: l.up,
                address: current,
                permanent_address: permanent,
                address_note,
                addresses: addresses
                    .iter()
                    .map(|a| format!("{}/{}", a.address, a.prefix_len))
                    .collect(),
                default_routes,
                role: roles.get(&l.index).cloned(),
                line: if port.is_some() || needs_name.is_some() {
                    None
                } else {
                    line_for(l, seen.links, chosen.is_some())
                },
                fixed_name,
                same_usb_match,
                identify_instead: port
                    .as_ref()
                    .map_or_else(Vec::new, |p| p.names().into_iter().map(shown).collect()),
                port_of: port.as_ref().map(|p| shown(&p.master)),
                port,
            }
        })
        .collect()
}

fn kind_of(l: &ObservedLink, wifi: impl Fn(&str) -> bool) -> &'static str {
    match l.kind.as_deref() {
        _ if l.ppp => "ppp",
        Some("bridge") => "bridge",
        Some("vlan") => "vlan",
        Some("wireguard") => "wireguard",
        Some(
            "tun" | "ovpn" | "ipip" | "sit" | "gre" | "gretap" | "ip6gre" | "ip6gretap" | "ip6tnl" | "vti" | "vti6"
            | "vxlan" | "geneve" | "xfrm" | "erspan" | "ip6erspan",
        ) => "tunnel",
        Some(_) => "other",
        None if l.stack.ether && wifi(&l.name) => "wifi",
        None if l.stack.ether => "ethernet",
        None => "other",
    }
}

/// `permanent_mac = "…"` when the matcher would match this device alone by
/// its permanent address and the device did not choose that address
/// (`chosen`), `interface = "…"` otherwise, when the configuration
/// accepts its name (C11; such a name needs no quoting).
fn line_for(l: &ObservedLink, links: &BTreeMap<u32, ObservedLink>, chosen: bool) -> Option<String> {
    if !chosen && let Some(Ok(mac)) = l.permanent_address.as_deref().map(<[u8; 6]>::try_from) {
        let identity = Identity::PermanentMac(MacAddr(mac));
        let (matched, _) = identify::matches([(Block::Downlink(0), &identity)], links);
        if matches!(matched.get(&Block::Downlink(0)), Some(Match::Device(d)) if d.index == l.index) {
            return Some(format!("permanent_mac = \"{}\"", address_text(&mac)));
        }
    }
    crate::config::check_interface_name(&l.name)
        .is_ok()
        .then(|| format!("interface = \"{}\"", l.name))
}

/// Whether the device's name is `enx` and its permanent address, as
/// systemd names a USB device by its address (`73-usb-net-by-mac.link`):
/// the name changes when the address does.
fn follows_address(l: &ObservedLink) -> bool {
    l.permanent_address.as_deref().is_some_and(|p| {
        let hex: String = p.iter().map(|b| format!("{b:02x}")).collect();
        l.name.strip_prefix("enx") == Some(hex.as_str())
    })
}

/// Whether `s` is plain letters and digits, as a match on a udev property
/// needs no quoting.
fn plain(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The udev property a link file matches a USB device by: its serial
/// number, or its vendor; none when sysfs gives neither in a plain form.
fn usb_match(u: &Usb) -> Option<String> {
    match (&u.serial, &u.vendor_id) {
        (Some(s), _) if plain(s) => Some(format!("ID_SERIAL_SHORT={s}")),
        (_, Some(v)) if plain(v) => Some(format!("ID_VENDOR_ID={v}")),
        _ => None,
    }
}

/// Whether a device with the properties `u` satisfies the match `m` of
/// [`usb_match`].
fn usb_matches(m: &str, u: &Usb) -> bool {
    match m.split_once('=') {
        Some(("ID_SERIAL_SHORT", s)) => u.serial.as_deref() == Some(s),
        Some(("ID_VENDOR_ID", v)) => u.vendor_id.as_deref() == Some(v),
        _ => false,
    }
}

/// The fixed name for a USB device: `phone0`, or the first number not
/// `taken` and that no other link file of `link_files` gives; its own
/// file is an obstacle unless it was read with the same contents.
fn fixed_name(
    u: &Usb,
    taken: &std::collections::BTreeSet<String>,
    link_files: &BTreeMap<String, Option<String>>,
) -> Option<FixedName> {
    let matcher = usb_match(u)?;
    (0..)
        .map(|n| format!("phone{n}"))
        .filter(|n| !taken.contains(n))
        .find_map(|name| {
            let file = format!("/etc/systemd/network/10-{name}.link");
            let contents = format!("[Match]\nProperty={matcher}\n[Link]\nName={name}\n");
            let other = link_files.iter().any(|(path, text)| {
                if *path == file {
                    text.as_deref() != Some(contents.as_str())
                } else {
                    text.as_deref().is_some_and(|t| {
                        t.lines().any(|l| {
                            l.split_once('=')
                                .is_some_and(|(k, v)| k.trim() == "Name" && v.trim() == name)
                        })
                    })
                }
            });
            (!other).then_some(FixedName { name, file, contents })
        })
}

/// The systemd link files of `/etc/systemd/network`: each path, with its
/// contents when it is a regular file read whole within 64 KiB (none
/// otherwise: its name still counts); none at all when the directory
/// exists but cannot be listed whole, so that no name is advised blindly.
fn link_files() -> Option<BTreeMap<String, Option<String>>> {
    let dir = match std::fs::read_dir("/etc/systemd/network") {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(BTreeMap::new()),
        Err(_) => return None,
    };
    let mut files = BTreeMap::new();
    for e in dir {
        let p = e.ok()?.path();
        if p.extension().is_none_or(|x| x != "link") {
            continue;
        }
        files.insert(p.display().to_string(), read_regular(&p, 64 * 1024));
    }
    Some(files)
}

/// `path`'s contents when it is a regular file of at most `bound` bytes:
/// opened without blocking (a FIFO put in its place stays unread), its type
/// checked on the opened file.
fn read_regular(path: &Path, bound: u64) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    (f.take(bound + 1).read_to_string(&mut text).ok()? as u64 <= bound).then_some(text)
}

/// What sysfs says of `name` when it is a USB device.
fn usb_of(name: &str) -> Option<Usb> {
    usb_in(Path::new("/sys/class/net"), name)
}

/// [`usb_of`] under the class directory `class`: the nearest device up the
/// interface's canonical device path whose `uevent` says
/// `DEVTYPE=usb_device`, that device itself included (usbnet's interface
/// sits below a USB interface, other drivers deeper): the USB device's own
/// serial number and vendor, never a hub's above it.
fn usb_in(class: &Path, name: &str) -> Option<Usb> {
    let mut dir = std::fs::canonicalize(class.join(name).join("device")).ok()?;
    for _ in 0..32 {
        let uevent = std::fs::read_to_string(dir.join("uevent")).unwrap_or_default();
        if uevent.lines().any(|l| l.trim() == "DEVTYPE=usb_device") {
            let read = |f: &str| {
                std::fs::read_to_string(dir.join(f))
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
            };
            return Some(Usb {
                serial: read("serial"),
                vendor_id: read("idVendor"),
            });
        }
        if !dir.pop() {
            break;
        }
    }
    None
}

/// The human listing.
pub fn text(l: &Listing) -> String {
    let mut out = String::new();
    for i in &l.interfaces {
        let kind = match (i.kind, &i.kernel_kind) {
            ("ethernet", _) => "Ethernet".to_owned(),
            ("wifi", _) => "Wi-Fi".to_owned(),
            ("bridge", _) => "bridge".to_owned(),
            ("vlan", _) => "VLAN".to_owned(),
            ("ppp", _) => "PPP".to_owned(),
            ("wireguard", _) => "WireGuard".to_owned(),
            ("tunnel", Some(k)) => format!("tunnel ({k})"),
            (_, Some(k)) => format!("other ({k})"),
            _ => "other".to_owned(),
        };
        out += &format!("{}  {kind}  {}\n", i.name, if i.up { "up" } else { "down" });
        if let Some(a) = &i.address {
            let note = match i.address_note {
                Some("no_permanent_address") => " (no permanent address)".to_owned(),
                Some("differs_from_permanent") => format!(
                    " (differs from its permanent address {})",
                    i.permanent_address.as_deref().unwrap_or("")
                ),
                Some("chosen_by_device") => match i.permanent_address.as_deref() {
                    Some(p) if p != a.as_str() => {
                        // Only the permanent address is known to be the
                        // device's choice; the current one may be set here.
                        let local = a
                            .get(..2)
                            .and_then(|o| u8::from_str_radix(o, 16).ok())
                            .is_some_and(|o| o & 0x02 != 0);
                        format!(
                            " ({}differs from its permanent address {p}, which the device chose and may change when it restarts)",
                            if local { "locally administered; " } else { "" }
                        )
                    }
                    _ => " (chosen by the device; may change when it restarts)".to_owned(),
                },
                Some(_) => format!(
                    " (locally administered; differs from its permanent address {})",
                    i.permanent_address.as_deref().unwrap_or("")
                ),
                None if i.permanent_address.is_some() => " (permanent)".to_owned(),
                None => String::new(),
            };
            let what = if a.parse::<std::net::IpAddr>().is_ok() {
                "tunnel address"
            } else {
                "hardware address"
            };
            out += &format!("  {what} {a}{note}\n");
        }
        if !i.addresses.is_empty() {
            out += &format!("  addresses {}\n", i.addresses.join(", "));
        }
        for r in &i.default_routes {
            let family = if r.family == Family::V4 { "IPv4" } else { "IPv6" };
            match r.gateway {
                Some(g) => out += &format!("  {family} default route via {g}, metric {}\n", r.metric),
                None => out += &format!("  {family} default route, metric {}\n", r.metric),
            }
        }
        if let Some(r) = &i.role {
            out += &format!("  in the configuration: {r}\n");
        }
        match (&i.line, &i.port, &i.fixed_name) {
            (_, Some(port), _) => {
                out += &format!(
                    "  a port of {}: {} (a port's traffic goes through the device it belongs to)\n",
                    shown(&port.master),
                    shown(&port.advice(&i.name))
                );
            }
            (Some(line), _, _) => out += &format!("  to identify it: {line}\n"),
            (None, None, Some(f)) => {
                out += &format!(
                    "  to identify it: give it a fixed name, then write interface = \"{}\". Create {} with the four lines below, then unplug the device and plug it in again.\n",
                    f.name, f.file
                );
                for l in f.contents.lines() {
                    out += &format!("      {l}\n");
                }
                out += "    Why: this USB device, probably a phone's tethering, chooses its own address and may change it when it restarts, and here its name follows its address.\n";
            }
            (None, None, None) if !i.same_usb_match.is_empty() => {
                out += &format!(
                    "  to identify it: no line can yet. Give it a fixed name with a systemd link file that matches its USB port (Path=, the ID_PATH that udevadm info /sys/class/net/{} shows), then write interface = \"that name\".\n    Why: this USB device chooses its own address and its name follows it, and a link file matching its USB serial number or vendor would also rename {}.\n",
                    i.name,
                    i.same_usb_match.join(", ")
                );
            }
            // Its name follows the address it chose, and no fixed name could be
            // proposed: no plain USB serial number nor vendor, or the
            // existing link files could not be read.
            (None, None, None)
                if i.address_note == Some("chosen_by_device")
                    && i.permanent_address
                        .as_deref()
                        .is_some_and(|p| i.name == format!("enx{}", p.replace(':', ""))) =>
            {
                out += "  to identify it: no line can yet. Give it a fixed name with a systemd link file that matches it (Path=, the ID_PATH that udevadm info shows, for its USB port), then write interface = \"that name\"; PolyWAN could not propose one (no plain USB serial number or vendor, or the link files of /etc/systemd/network could not be read).\n    Why: this USB device chooses its own address and its name follows it.\n";
            }
            _ => {
                out += "  to identify it: no line can (rename the device: the configuration accepts names of 1 to 15 characters among A-Z a-z 0-9 _ - . : +)\n"
            }
        }
    }
    if let ConfigRead::NotRead(why) = &l.config {
        out += &format!("\nRoles are not shown: the configuration could not be read ({why}).\n");
    }
    out
}

/// The command.
pub async fn run(config: &Path, json: bool) -> Result<()> {
    let read = std::fs::read_to_string(config)
        .map_err(|e| format!("{}: {e}", config.display()))
        .and_then(|t| {
            crate::config::parse(&t).map_err(|d| {
                format!(
                    "{}: {}",
                    config.display(),
                    d.first().map_or_else(String::new, ToString::to_string)
                )
            })
        });
    let (cfg, state) = match read {
        Ok(c) => (Some(c), ConfigRead::Read),
        Err(e) => (None, ConfigRead::NotRead(shown(&e))),
    };
    let l = listing(cfg.as_ref(), state).await?;
    if json {
        crate::doc::Document::print(&l);
    } else {
        crate::cli::write_stdout(format_args!("{}", text(&l)), false);
    }
    Ok(())
}

/// [`listing`] within FR-API-9's bounds, for the diagnostic report: each
/// dump on a socket of its own, read as it comes, `deadline` for each and
/// at most `max` records of each kind and family; of the routes only the
/// main table's default routes are kept (the listing shows no other). The
/// notes say where a dump stopped early.
pub async fn listing_bounded(
    cfg: Option<&Config>,
    state: ConfigRead,
    deadline: std::time::Duration,
    max: usize,
) -> (Listing, Vec<String>) {
    use netlink_packet_route::RouteNetlinkMessage;
    use std::ops::ControlFlow;
    let scope = scope();
    let mut sys = crate::system::System::default();
    let mut notes = Vec::new();
    for (what, filter) in dumps() {
        let (mut n, mut over) = (0usize, false);
        let dump = crate::netlink::dump_each(crate::netlink::Message::Route(filter), deadline, |m| {
            n += 1;
            if n > max {
                over = true;
                return ControlFlow::Break(());
            }
            let keep = match &m {
                crate::netlink::Message::Route(RouteNetlinkMessage::NewRoute(r)) => {
                    msg::ObservedRoute::parse(r).is_some_and(|o| o.destination.is_none())
                }
                _ => true,
            };
            if keep {
                sys.apply_message(&scope, &m);
            }
            ControlFlow::Continue(())
        });
        let result = tokio::time::timeout(deadline, dump).await;
        notes.extend(crate::report::collect::stopped(
            result,
            over,
            &what,
            &format!("at most {max}"),
            deadline,
        ));
    }
    (assemble(&sys, cfg, state), notes)
}

/// The listing, with the roles of `cfg` when given (`state` says whether
/// it was read, or why not).
pub async fn listing(cfg: Option<&Config>, state: ConfigRead) -> Result<Listing> {
    let client = crate::netlink::Client::new().context("netlink socket")?;
    let scope = scope();
    let mut sys = crate::system::System::default();
    for (_, filter) in dumps() {
        let d = crate::observer::dump(&client, filter)
            .await
            .map_err(|e| anyhow::anyhow!("netlink dump: {e}"))?;
        for m in &d.messages {
            sys.apply_message(&scope, m);
        }
    }
    Ok(assemble(&sys, cfg, state))
}

/// A link-layer address that is an IP address: an IP tunnel's local
/// address (ipip, sit, gre and vti give 4 bytes, ip6tnl, ip6gre and vti6
/// give 16), shown as the address it is, as `ip link` shows it, so that it
/// reads, and the diagnostic report redacts it, as an address (FR-API-9).
fn tunnel_address(bytes: &[u8]) -> Option<std::net::IpAddr> {
    match bytes.len() {
        4 => <[u8; 4]>::try_from(bytes).ok().map(std::net::IpAddr::from),
        16 => <[u8; 16]>::try_from(bytes).ok().map(std::net::IpAddr::from),
        _ => None,
    }
}

/// What the listing reads: every main-table route (only the default
/// routes are shown).
fn scope() -> crate::system::Scope {
    crate::system::Scope {
        all_main: true,
        ..crate::system::Scope::default()
    }
}

/// The listing's dumps, each with what it reads in words.
fn dumps() -> Vec<(String, netlink_packet_route::RouteNetlinkMessage)> {
    let mut filters = vec![("interfaces".to_owned(), msg::link_dump())];
    for f in Family::ALL {
        filters.push((format!("{f} addresses"), msg::address_dump(f)));
        filters.push((format!("{f} routes"), msg::route_dump(f, Some(msg::TABLE_MAIN))));
    }
    filters
}

/// The listing of what the dumps gave.
fn assemble(sys: &crate::system::System, cfg: Option<&Config>, state: ConfigRead) -> Listing {
    let seen = Observed {
        links: &sys.links,
        addresses: sys.addresses.values().collect(),
        routes: sys.routes.values().collect(),
    };
    let wifi = |name: &str| {
        let d = Path::new("/sys/class/net").join(name);
        d.join("wireless").exists() || d.join("phy80211").exists()
    };
    Listing {
        interfaces: list(&seen, wifi, usb_of, cfg, link_files().as_ref()),
        config: state,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::msg::{LinkStack, ObservedHop};

    fn link(index: u32, name: &str, kind: Option<&str>, address: &[u8], permanent: Option<&[u8]>) -> ObservedLink {
        ObservedLink {
            index,
            name: name.into(),
            up: true,
            lower_up: true,
            point_to_point: false,
            kind: kind.map(str::to_owned),
            ppp: false,
            mtu: None,
            stack: LinkStack {
                ether: !address.is_empty(),
                address: address.to_vec(),
                ..LinkStack::default()
            },
            permanent_address: permanent.map(<[u8]>::to_vec),
        }
    }

    /// AS-99 (D10, C10, R2-6): kinds, addresses and their notes, the line
    /// to copy only when the matcher accepts it alone, roles through the
    /// matcher, default routes of main.
    #[test]
    fn as99_interfaces_say_how_to_identify_each_device() {
        let a = [0x52, 0x54, 0, 0, 0, 1];
        let rnd = [0x06, 0x11, 0x22, 0x33, 0x44, 0x55];
        let hw = [0x00, 0x11, 0x22, 0x33, 0x44, 0x66];
        let mut links = BTreeMap::new();
        for l in [
            link(1, "lo", None, &[], None),
            link(2, "wana", None, &a, Some(&a)),
            link(3, "wlan0", None, &rnd, Some(&hw)),
            link(4, "br0", Some("bridge"), &a, None),
            link(5, "wg0", Some("wireguard"), &[], None),
            link(6, "dup1", None, &[2, 0, 0, 0, 0, 9], Some(&[0, 1, 2, 3, 4, 5])),
            link(7, "dup2", None, &[2, 0, 0, 0, 0, 8], Some(&[0, 1, 2, 3, 4, 5])),
            link(8, "eth\u{1b}x", Some("vlan"), &[0, 9, 9, 9, 9, 9], None),
            link(
                9,
                "ens1",
                None,
                &[0, 0x11, 0x22, 0x33, 0x44, 0x77],
                Some(&[0, 0x11, 0x22, 0x33, 0x44, 0x78]),
            ),
        ] {
            links.insert(l.index, l);
        }
        let route = ObservedRoute {
            family: Family::V4,
            table: msg::TABLE_MAIN,
            protocol: 0,
            metric: 100,
            destination: None,
            kind: netlink_packet_route::route::RouteType::Unicast,
            source: None,
            source_prefix: None,
            tos: 0,
            nexthops: vec![ObservedHop {
                ifindex: 2,
                gateway: Some("192.0.2.1".parse().unwrap()),
                weight: 0,
                onlink: false,
                dead: false,
                linkdown: false,
            }],
            nexthop_id: None,
            encap: false,
            preference: 0,
            expires_at: None,
        };
        let config = crate::config::parse(
            "[[uplink]]\nname = \"a\"\npermanent_mac = \"52:54:00:00:00:01\"\npriority = 1\n[uplink.ipv4]\n[[overlay]]\ninterface = \"wg0\"\n",
        )
        .unwrap();
        let seen = Observed {
            links: &links,
            addresses: Vec::new(),
            routes: vec![&route],
        };
        let l = list(&seen, |n| n == "wlan0", |_| None, Some(&config), Some(&BTreeMap::new()));
        let by = |n: &str| l.iter().find(|i| i.name == n).unwrap();
        assert!(l.iter().all(|i| i.name != "lo"));
        let wana = by("wana");
        assert_eq!((wana.kind, wana.address_note), ("ethernet", None));
        assert_eq!(wana.line.as_deref().unwrap(), "permanent_mac = \"52:54:00:00:00:01\"");
        assert_eq!(wana.role.as_deref(), Some("uplink a"));
        assert_eq!(wana.default_routes.len(), 1);
        let wlan = by("wlan0");
        assert_eq!(wlan.kind, "wifi");
        assert_eq!(wlan.address_note, Some("locally_administered_differs_from_permanent"));
        assert_eq!(wlan.line.as_deref().unwrap(), "permanent_mac = \"00:11:22:33:44:66\"");
        let br = by("br0");
        assert_eq!((br.kind, br.address_note), ("bridge", Some("no_permanent_address")));
        assert_eq!(
            br.line.as_deref().unwrap(),
            "interface = \"br0\"",
            "an inherited address is no identity"
        );
        assert_eq!(br.role, None, "the matcher never matches a current address");
        let wg = by("wg0");
        assert_eq!((wg.kind, wg.role.as_deref()), ("wireguard", Some("overlay")));
        assert_eq!(
            by("dup1").line.as_deref().unwrap(),
            "interface = \"dup1\"",
            "a shared permanent address"
        );
        assert_eq!(by("ens1").address_note, Some("differs_from_permanent"));
        let vlan = l.iter().find(|i| i.kind == "vlan").unwrap();
        assert_eq!(vlan.name, "eth x", "printable");
        assert_eq!(
            vlan.line, None,
            "a name the configuration does not accept has no line (C11)"
        );
        let t = text(&Listing {
            interfaces: l.clone(),
            config: ConfigRead::Read,
        });
        assert!(t.contains("wlan0  Wi-Fi  up"), "{t}");
        assert!(
            t.contains("locally administered; differs from its permanent address 00:11:22:33:44:66"),
            "{t}"
        );
        assert!(t.contains("IPv4 default route via 192.0.2.1, metric 100"), "{t}");
        assert!(!t.contains("randomi"), "{t}");
    }

    /// AS-99, §9: a bridge's port is listed with its role, the bridge to
    /// name and no line; a port of a bond under a bridge names the bridge
    /// and the VLAN over it carrying an address; the text says so instead
    /// of the rename advice.
    #[test]
    fn as99_a_port_is_listed_with_the_device_to_name() {
        let a = [0x52, 0x54, 0, 0, 0, 1];
        let b = [0x52, 0x54, 0, 0, 0, 2];
        let mut links = BTreeMap::new();
        let mut eno1 = link(2, "eno1", None, &a, Some(&a));
        eno1.stack.master = Some(4);
        let mut eno2 = link(3, "eno2", None, &b, Some(&b));
        eno2.stack.master = Some(5);
        let mut bond = link(5, "bond0", Some("bond"), &b, None);
        bond.stack.master = Some(6);
        let mut vlan = link(7, "br1.100", Some("vlan"), &b, None);
        vlan.stack.link = Some(6);
        vlan.stack.vlan = Some(crate::netlink::msg::Vlan {
            id: 100,
            protocol: crate::netlink::msg::ETH_P_8021Q,
        });
        for l in [
            eno1,
            eno2,
            link(4, "vmbr0", Some("bridge"), &a, None),
            bond,
            link(6, "br1", Some("bridge"), &b, None),
            vlan,
        ] {
            links.insert(l.index, l);
        }
        let on_vlan = ObservedAddress {
            index: 7,
            family: Family::V4,
            address: "192.0.2.2".parse().unwrap(),
            prefix_len: 24,
            peer: None,
            scope: 0,
            flags: netlink_packet_route::address::AddressFlags::empty(),
        };
        let config = crate::config::parse(
            "[[uplink]]\nname = \"a\"\npermanent_mac = \"52:54:00:00:00:01\"\npriority = 1\n[uplink.ipv4]\n",
        )
        .unwrap();
        let seen = Observed {
            links: &links,
            addresses: vec![&on_vlan],
            routes: Vec::new(),
        };
        let l = list(&seen, |_| false, |_| None, Some(&config), Some(&BTreeMap::new()));
        let by = |n: &str| l.iter().find(|i| i.name == n).unwrap();
        let eno1 = by("eno1");
        assert_eq!(
            (eno1.line.as_deref(), eno1.port_of.as_deref(), eno1.role.as_deref()),
            (None, Some("vmbr0"), Some("uplink a")),
            "no line, the master, the role kept"
        );
        assert_eq!(eno1.identify_instead, ["vmbr0"]);
        let eno2 = by("eno2");
        assert_eq!(eno2.port_of.as_deref(), Some("bond0"));
        assert_eq!(eno2.identify_instead, ["br1", "br1.100"]);
        assert_eq!(by("bond0").port_of.as_deref(), Some("br1"));
        assert_eq!(by("vmbr0").port_of, None);
        assert_eq!(by("vmbr0").line.as_deref(), Some("interface = \"vmbr0\""));
        let json = serde_json::to_value(eno1).unwrap();
        assert_eq!(json["port_of"], "vmbr0");
        assert!(json.get("line").is_none() && json.get("port").is_none(), "{json}");
        let t = text(&Listing {
            interfaces: l.clone(),
            config: ConfigRead::Read,
        });
        assert!(
            t.contains("eno1  Ethernet  up\n") && t.contains("  a port of vmbr0: identify vmbr0 instead (a port's traffic goes through the device it belongs to)\n"),
            "{t}"
        );
        assert!(
            t.contains("  a port of bond0: identify br1, or the VLAN device over it that carries the line's addresses (br1.100), instead"),
            "{t}"
        );
        assert!(!t.contains("rename the device"), "{t}");
    }

    /// An IP tunnel's link-layer address is its local address (4 bytes
    /// for sit, 16 for ip6tnl): shown as that address, so that the
    /// diagnostic report redacts it like any other (FR-API-9).
    #[test]
    fn tunnel_link_addresses_are_shown_as_addresses() {
        let v6: std::net::Ipv6Addr = "2620:fe::fe".parse().unwrap();
        let mut links = BTreeMap::new();
        for l in [
            link(2, "sit1", Some("sit"), &[149, 112, 112, 112], None),
            link(3, "t6", Some("ip6tnl"), &v6.octets(), None),
            link(4, "sit0", Some("sit"), &[0, 0, 0, 0], None),
        ] {
            links.insert(l.index, l);
        }
        let seen = Observed {
            links: &links,
            addresses: Vec::new(),
            routes: Vec::new(),
        };
        let l = Listing {
            interfaces: list(&seen, |_| false, |_| None, None, Some(&BTreeMap::new())),
            config: ConfigRead::Read,
        };
        let by = |n: &str| l.interfaces.iter().find(|i| i.name == n).unwrap();
        assert_eq!(by("sit1").address.as_deref(), Some("149.112.112.112"));
        assert_eq!(by("sit1").address_note, None);
        assert_eq!(by("t6").address.as_deref(), Some("2620:fe::fe"));
        assert_eq!(by("sit0").address.as_deref(), Some("0.0.0.0"));
        let shown = text(&l);
        assert!(shown.contains("  tunnel address 149.112.112.112\n"), "{shown}");
        assert!(shown.contains("  tunnel address 2620:fe::fe\n"), "{shown}");
        assert!(
            !shown.contains("95:70:70:70") && !shown.contains("hardware address"),
            "{shown}"
        );
    }

    /// A phone's USB tethering (H2, AS-99): a USB device whose permanent
    /// address is locally administered is never offered `permanent_mac`;
    /// named `enx` and that address, it gets the fixed-name advice (by its
    /// serial number, by its vendor without a plain one, phone1 when phone0
    /// exists) and no line; named otherwise, its name. A USB dock with its
    /// manufacturer's address keeps `permanent_mac`.
    #[test]
    fn as99_a_device_that_chose_its_address_gets_a_fixed_name() {
        let phone = [0x1e, 0xcd, 0xaf, 0x84, 0x7d, 0x3f];
        let other = [0x2a, 0x01, 0x02, 0x03, 0x04, 0x05];
        let dock = [0xd0, 0x37, 0x45, 0x0a, 0x1b, 0x2c];
        let mut links = BTreeMap::new();
        for l in [
            link(2, "enx1ecdaf847d3f", None, &phone, Some(&phone)),
            link(3, "usb0", None, &other, Some(&other)),
            link(4, "enxd037450a1b2c", None, &dock, Some(&dock)),
            link(
                5,
                "enx2a0102030406",
                None,
                &[0x2a, 1, 2, 3, 4, 6],
                Some(&[0x2a, 1, 2, 3, 4, 6]),
            ),
            link(
                6,
                "phone0",
                None,
                &[0x52, 0x54, 0, 0, 0, 9],
                Some(&[0x52, 0x54, 0, 0, 0, 9]),
            ),
            // The current address differs from the one the device chose.
            link(
                7,
                "enx1ecdaf847d40",
                None,
                &[0x1e, 0xcd, 0xaf, 0x84, 0x7d, 0x41],
                Some(&[0x1e, 0xcd, 0xaf, 0x84, 0x7d, 0x40]),
            ),
        ] {
            links.insert(l.index, l);
        }
        let seen = Observed {
            links: &links,
            addresses: Vec::new(),
            routes: Vec::new(),
        };
        let usb = |n: &str| {
            let serial = match n {
                "enx1ecdaf847d3f" => "4A161FDAQ000XY",
                "usb0" => "0123456789AB",
                "enxd037450a1b2c" => "D0CK0001",
                "enx1ecdaf847d40" => "4A161FDAQ000ZZ",
                "enx2a0102030406" => "serial with spaces",
                _ => return None,
            };
            Some(Usb {
                serial: Some(serial.into()),
                vendor_id: Some("18d1".into()),
            })
        };
        // phone2's file exists with another device's match, and the
        // configuration names phone3 (a device absent now).
        let files = BTreeMap::from([(
            "/etc/systemd/network/10-phone2.link".to_owned(),
            Some("[Match]\nProperty=ID_SERIAL_SHORT=OTHER\n[Link]\nName=phone2\n".to_owned()),
        )]);
        let config =
            crate::config::parse("[[uplink]]\nname = \"a\"\ninterface = \"phone3\"\npriority = 1\n[uplink.ipv4]\n")
                .unwrap();
        let l = list(&seen, |_| false, usb, Some(&config), Some(&files));
        let by = |n: &str| l.iter().find(|i| i.name == n).unwrap();
        let p = by("enx1ecdaf847d3f");
        assert_eq!((p.address_note, p.line.as_deref()), (Some("chosen_by_device"), None));
        let f = p.fixed_name.as_ref().unwrap();
        assert_eq!(
            (f.name.as_str(), f.file.as_str(), f.contents.as_str()),
            (
                "phone1",
                "/etc/systemd/network/10-phone1.link",
                "[Match]\nProperty=ID_SERIAL_SHORT=4A161FDAQ000XY\n[Link]\nName=phone1\n"
            ),
            "phone0 is taken"
        );
        let u = by("usb0");
        assert_eq!(
            (u.address_note, u.line.as_deref(), u.fixed_name.is_none()),
            (Some("chosen_by_device"), Some("interface = \"usb0\""), true),
            "a name that does not follow the address"
        );
        let d = by("enxd037450a1b2c");
        assert_eq!(
            (d.address_note, d.line.as_deref(), d.fixed_name.is_none()),
            (None, Some("permanent_mac = \"d0:37:45:0a:1b:2c\""), true),
            "a manufacturer's address"
        );
        // Without a plain serial number its match is the vendor's, which the
        // other devices of that vendor satisfy too: no fixed name.
        let v = by("enx2a0102030406");
        assert_eq!(
            (v.fixed_name.is_none(), v.same_usb_match.clone()),
            (
                true,
                ["enx1ecdaf847d3f", "usb0", "enxd037450a1b2c", "enx1ecdaf847d40"]
                    .map(String::from)
                    .to_vec()
            ),
            "a vendor's match selects every device of that vendor"
        );
        // The second phone: its permanent address chosen too, its current
        // one differs; the next free name (phone1 advised above, phone2's
        // file another device's, phone3 configured).
        let q = by("enx1ecdaf847d40");
        assert_eq!(
            (q.address_note, q.fixed_name.as_ref().map(|f| f.name.as_str())),
            (Some("chosen_by_device"), Some("phone4"))
        );
        let json = serde_json::to_value(p).unwrap();
        assert!(
            json.get("line").is_none() && json.get("same_usb_match").is_none(),
            "{json}"
        );
        assert_eq!(json["fixed_name"]["name"], "phone1");
        let t = text(&Listing {
            interfaces: l.clone(),
            config: ConfigRead::Read,
        });
        assert!(
            t.contains("  hardware address 1e:cd:af:84:7d:3f (chosen by the device; may change when it restarts)\n"),
            "{t}"
        );
        assert!(
            t.contains("  hardware address 1e:cd:af:84:7d:41 (locally administered; differs from its permanent address 1e:cd:af:84:7d:40, which the device chose and may change when it restarts)\n"),
            "{t}"
        );
        assert!(
            t.contains("  to identify it: give it a fixed name, then write interface = \"phone1\". Create /etc/systemd/network/10-phone1.link with the four lines below, then unplug the device and plug it in again.\n      [Match]\n      Property=ID_SERIAL_SHORT=4A161FDAQ000XY\n      [Link]\n      Name=phone1\n    Why: this USB device, probably a phone's tethering, chooses its own address and may change it when it restarts, and here its name follows its address.\n"),
            "{t}"
        );
        assert!(!t.contains("permanent_mac = \"1e:cd"), "never offered: {t}");
        assert!(!t.contains("1e:cd:af:84:7d:3f (permanent)"), "{t}");
        // Its own file already written with the same contents: the same
        // name (unplug and plug again).
        let own = BTreeMap::from([(f.file.clone(), Some(f.contents.clone()))]);
        let again = list(&seen, |_| false, usb, None, Some(&own));
        assert_eq!(
            again
                .iter()
                .find(|i| i.name == "enx1ecdaf847d3f")
                .unwrap()
                .fixed_name
                .as_ref()
                .unwrap()
                .name,
            "phone1"
        );
    }

    /// Two phones a link file cannot tell apart (the same vendor, no plain
    /// serial number): no fixed name for either, each naming the other.
    #[test]
    fn as99_devices_a_link_file_cannot_tell_apart_get_no_fixed_name() {
        let a = [0x1e, 0, 0, 0, 0, 1];
        let b = [0x1e, 0, 0, 0, 0, 2];
        let mut links = BTreeMap::new();
        for l in [
            link(2, "enx1e0000000001", None, &a, Some(&a)),
            link(3, "enx1e0000000002", None, &b, Some(&b)),
        ] {
            links.insert(l.index, l);
        }
        let seen = Observed {
            links: &links,
            addresses: Vec::new(),
            routes: Vec::new(),
        };
        let usb = |_: &str| {
            Some(Usb {
                serial: None,
                vendor_id: Some("18d1".into()),
            })
        };
        let l = list(&seen, |_| false, usb, None, Some(&BTreeMap::new()));
        for (i, other) in l.iter().zip(["enx1e0000000002", "enx1e0000000001"]) {
            assert_eq!(
                (i.fixed_name.is_none(), i.line.as_deref(), i.same_usb_match.clone()),
                (true, None, vec![other.to_owned()])
            );
        }
        let t = text(&Listing {
            interfaces: l,
            config: ConfigRead::Read,
        });
        assert!(
            t.contains("  to identify it: no line can yet. Give it a fixed name with a systemd link file that matches its USB port (Path=, the ID_PATH that udevadm info /sys/class/net/enx1e0000000001 shows), then write interface = \"that name\".\n    Why: this USB device chooses its own address and its name follows it, and a link file matching its USB serial number or vendor would also rename enx1e0000000002.\n"),
            "{t}"
        );
    }

    /// No fixed name can be proposed (no plain serial number nor vendor, or
    /// the link files unreadable): no line, and the advice says so.
    #[test]
    fn as99_no_fixed_name_proposed_says_why() {
        let a = [0x1e, 0, 0, 0, 0, 3];
        let links = BTreeMap::from([(2, link(2, "enx1e0000000003", None, &a, Some(&a)))]);
        let seen = Observed {
            links: &links,
            addresses: Vec::new(),
            routes: Vec::new(),
        };
        let usb = |_: &str| {
            Some(Usb {
                serial: Some("with spaces".into()),
                vendor_id: None,
            })
        };
        for files in [Some(BTreeMap::new()), None] {
            let usb_ok = |_: &str| {
                Some(Usb {
                    serial: Some("PLAIN1".into()),
                    vendor_id: None,
                })
            };
            let l = if files.is_some() {
                list(&seen, |_| false, usb, None, files.as_ref())
            } else {
                list(&seen, |_| false, usb_ok, None, None)
            };
            assert_eq!((l[0].line.as_deref(), l[0].fixed_name.is_none()), (None, true));
            let t = text(&Listing {
                interfaces: l,
                config: ConfigRead::Read,
            });
            assert!(t.contains("PolyWAN could not propose one"), "{t}");
        }
    }

    /// The USB device is the nearest `usb_device` up the interface's
    /// device path: below a USB interface or deeper, never a hub's.
    #[test]
    fn the_usb_device_is_the_nearest_up_the_device_path() {
        let root = std::env::temp_dir().join(format!("polywan-usb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = root.join("devices/usb1/1-1");
        let dev = hub.join("1-1.2");
        let deep = dev.join("1-1.2:1.0/child");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::create_dir_all(root.join("class/net")).unwrap();
        for (d, serial) in [(&hub, "HUB1"), (&dev, "PHONE1")] {
            std::fs::write(d.join("uevent"), "MAJOR=189\nDEVTYPE=usb_device\n").unwrap();
            std::fs::write(d.join("serial"), format!("{serial}\n")).unwrap();
            std::fs::write(d.join("idVendor"), "18d1\n").unwrap();
        }
        std::fs::write(dev.join("1-1.2:1.0/uevent"), "DEVTYPE=usb_interface\n").unwrap();
        for (name, target) in [
            ("usb0", dev.join("1-1.2:1.0")),
            ("usb1", deep.clone()),
            ("eth0", root.join("devices")),
        ] {
            let d = root.join("class/net").join(name);
            std::fs::create_dir_all(&d).unwrap();
            std::os::unix::fs::symlink(&target, d.join("device")).unwrap();
        }
        let class = root.join("class/net");
        let phone = Some(Usb {
            serial: Some("PHONE1".into()),
            vendor_id: Some("18d1".into()),
        });
        assert_eq!(usb_in(&class, "usb0"), phone);
        assert_eq!(usb_in(&class, "usb1"), phone, "a device below the USB interface");
        assert_eq!(usb_in(&class, "eth0"), None);
        assert_eq!(usb_in(&class, "lo"), None, "no device");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
