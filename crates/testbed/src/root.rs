//! A borrowed router namespace (the `vm` level, package 8).
//!
//! In a virtual machine the router under test is the machine itself: its
//! root network namespace, whose uplinks are NICs with permanent hardware
//! addresses. [`RouterNs::Root`] names that namespace `tb-<run>-router`
//! (`ip netns attach ... 1`), so that every helper of the harness works on
//! it unchanged; [`Options::uplink_devices`] replaces the veth pairs by NIC
//! pairs, each a router-side NIC and a peer NIC on the same network, the
//! peer moved into the provider's (or the client's) namespace.
//!
//! The namespace is borrowed, not owned: the run records what it changes
//! there (`owned.jsonl` in the run directory, an entry written before each
//! change) and teardown undoes exactly that, in reverse order: the devices
//! and nftables tables it created, the addresses it added, the per-device
//! settings it wrote, the NICs it renamed or moved (brought back with their
//! names), the lines whose configuration its clients owned, the files of
//! the installed service ([`crate::installed`]). Processes it starts there
//! join the run's cgroup `helpers` and die with it; nothing else in the
//! namespace is killed, and a namespace that is PID 1's is never emptied
//! ([`crate::topology::destroy`]).
//!
//! Settings: with a borrowed router the harness writes only per-device
//! settings of the topology's own devices (`net.*.conf.<dev>.*`), never
//! `all`, `default` or namespace-wide ones, and none at all on the lines
//! when the distribution's network manager configures them
//! ([`LineManager::Distribution`]). [`Topology::prerequisites`] reads the
//! effective values that the scenarios depend on.

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::netns::{self, Ns, NsId};
use crate::plan::{Node, Uplink};
use crate::topology::{Downlink, LineB, Options, Topology, iface_exists, prefix, remove_file, trusted_record};

/// Which network namespace the router is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouterNs {
    /// A namespace the run creates and deletes (the namespace level).
    #[default]
    Own,
    /// The machine's root network namespace, PID 1's, borrowed.
    Root,
    /// The network namespace of a process, borrowed like [`RouterNs::Root`]:
    /// the harness's own tests simulate the root namespace with it.
    Process(u32),
}

impl RouterNs {
    /// The process whose namespace a borrowed router is.
    pub fn borrowed(self) -> Option<u32> {
        match self {
            RouterNs::Own => None,
            RouterNs::Root => Some(1),
            RouterNs::Process(pid) => Some(pid),
        }
    }
}

/// Two NICs on one network, by hardware address: `router` stays in the
/// router namespace, `peer` is moved into the provider's or the client's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pair {
    pub router: String,
    pub peer: String,
}

/// The NIC pairs of a borrowed router: one per uplink the run brings up
/// (`c` with PPPoE) and one for the veth-like downlink (`lan`, absent in
/// host mode).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Devices {
    pub a: Pair,
    pub b: Pair,
    pub c: Option<Pair>,
    pub lan: Option<Pair>,
}

impl Devices {
    /// Each pair with the router-side name, the peer's node and its name
    /// there.
    fn pairs(&self) -> Vec<(&Pair, &'static str, Node, &'static str)> {
        let mut v = vec![
            (&self.a, Uplink::A.carrier_iface(), Node::IspA, "wan"),
            (&self.b, Uplink::B.carrier_iface(), Node::IspB, "wan"),
        ];
        if let Some(c) = &self.c {
            v.push((c, Uplink::C.carrier_iface(), Node::IspC, "wan"));
        }
        if let Some(lan) = &self.lan {
            v.push((lan, "lan", Node::Client, "lan"));
        }
        v
    }
}

/// Who configures the router's lines (uplinks and LAN).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LineManager {
    /// The harness: `udhcpc`, `pppd`, kernel SLAAC with the per-device
    /// `accept_ra` it writes, the LAN addresses (the namespace level).
    #[default]
    Harness,
    /// The distribution's network manager (borrowed router only): the
    /// harness writes nothing on the lines and starts no client; the case
    /// configures them the manager's way and waits with
    /// [`Topology::wait_ready`].
    Distribution,
}

/// Refuses the combinations a run cannot honour.
pub(crate) fn check_options(o: &Options) -> Result<()> {
    let borrowed = o.router.borrowed().is_some();
    ensure!(o.router != RouterNs::Process(0), "RouterNs::Process needs a process id");
    match (&o.uplink_devices, borrowed) {
        (None, true) => bail!("a borrowed router namespace needs uplink_devices (its NIC pairs)"),
        (Some(_), false) => bail!("uplink_devices need a borrowed router namespace (RouterNs::Root)"),
        _ => {}
    }
    ensure!(
        borrowed || o.lines == LineManager::Harness,
        "LineManager::Distribution needs a borrowed router namespace"
    );
    ensure!(
        !(borrowed && o.downlink == Downlink::Bridge),
        "the bridge downlink is not available with a borrowed router namespace"
    );
    ensure!(
        !borrowed || o.line_b == LineB::Veth,
        "line B's kinds other than a veth are not available with a borrowed router namespace"
    );
    let Some(d) = &o.uplink_devices else {
        return Ok(());
    };
    ensure!(
        d.c.is_some() == o.pppoe,
        "uplink_devices.c must be given exactly when provider C (PPPoE) is up"
    );
    ensure!(
        d.lan.is_some() == (o.downlink == Downlink::Veth),
        "uplink_devices.lan must be given exactly with the veth downlink"
    );
    let mut seen = HashSet::new();
    for (pair, ..) in d.pairs() {
        for mac in [&pair.router, &pair.peer] {
            ensure!(
                is_mac(mac),
                "{mac:?} is not a hardware address (lowercase xx:xx:xx:xx:xx:xx)"
            );
            ensure!(seen.insert(mac), "hardware address {mac} is given twice");
        }
    }
    Ok(())
}

/// A lowercase Ethernet address as `ip -j link` prints it.
fn is_mac(s: &str) -> bool {
    s.len() == 17
        && s.split(':')
            .all(|b| b.len() == 2 && b.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
}

/// What a run changed in a borrowed namespace, or on the machine, and
/// teardown undoes ([`undo`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Owned {
    /// The router namespace is borrowed: its identity.
    Borrowed { id: NsId },
    /// A device the run created in the router namespace.
    Link { name: String },
    /// An nftables table of the router namespace.
    Table { family: String, name: String },
    /// An address added on a device of the router namespace.
    Address { dev: String, address: String },
    /// A sysctl of the router namespace and its previous value.
    Sysctl { key: String, previous: String },
    /// A NIC renamed in the router namespace: its original name and
    /// administrative state.
    Renamed { mac: String, name: String, up: bool },
    /// A NIC moved from the router namespace into `into`.
    Moved {
        mac: String,
        name: String,
        up: bool,
        into: String,
    },
    /// A line whose configuration the harness's clients own: their
    /// addresses and routes are flushed.
    Line { dev: String },
    /// A file the run wrote: restored from `backup`, or removed.
    File { path: PathBuf, backup: Option<PathBuf> },
    /// A directory the run created, removed if empty.
    Dir { path: PathBuf },
    /// A systemd drop-in of `unit`: removed, then `daemon-reload`, and the
    /// unit restarted if it runs (back on what the drop-in replaced).
    DropIn { path: PathBuf, unit: String },
    /// The drop-in that runs `unit` in the run's own router namespace
    /// (the package lifecycle's cases, [`crate::installed`]): the unit is
    /// stopped first, then the drop-in removed and the manager reloaded,
    /// never restarted, so that the unit never starts in the host's
    /// namespace.
    RouterDropIn { path: PathBuf, unit: String },
    /// A service the run started: stopped, or restarted if it was active
    /// before.
    Started { unit: String, was_active: bool },
    /// A service the run enabled or disabled: its earlier state.
    Enabled { unit: String, was: bool },
    /// A line configured in the distribution's network manager (the `vm`
    /// level): `manager` is `nm`, `ifupdown` or `netplan`, `path` the file
    /// written, `name` the connection's identifier (NetworkManager), the
    /// interface (ifupdown) or the netplan file's name. Taken down,
    /// removed, the manager told (`netplan apply`).
    NativeLine {
        manager: String,
        path: PathBuf,
        name: String,
    },
}

/// The record of a run directory.
const RECORD: &str = "owned.jsonl";

/// Appends `entry` to the record of `dir`, durably, before the change it
/// describes.
pub(crate) fn record(dir: &Path, entry: &Owned) -> Result<()> {
    let path = dir.join(RECORD);
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o644)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    let mut line = serde_json::to_string(entry)?;
    line.push('\n');
    f.write_all(line.as_bytes())?;
    f.sync_data()?;
    Ok(())
}

/// The record of `dir` (empty without one). Only a root-owned file that
/// only root can write is trusted: teardown acts as root on what it names.
pub(crate) fn read_record(dir: &Path) -> Result<Vec<Owned>> {
    let path = dir.join(RECORD);
    if !trusted_record(&path)? {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)?;
    parse_record(&text).with_context(|| format!("reading {}", path.display()))
}

/// The entries of a record. An unterminated last line is an entry whose
/// writing was cut (a crash): its change was never made, so it is left
/// out.
fn parse_record(text: &str) -> Result<Vec<Owned>> {
    let complete = text.rfind('\n').map_or("", |i| &text[..i]);
    complete
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).with_context(|| format!("entry {l}")))
        .collect()
}

/// The borrowed namespace a record names.
pub(crate) fn borrowed(entries: &[Owned]) -> Option<NsId> {
    entries.iter().find_map(|e| match e {
        Owned::Borrowed { id } => Some(*id),
        _ => None,
    })
}

/// The entries to undo, last first, the renames and moves of NICs after
/// everything else: the other entries name the NICs by the topology's
/// names (a NIC adopted again after it came back has entries on both
/// sides of its latest rename). Of the renames and moves of one NIC only
/// the latest counts: its original name is the one the NIC came back with.
fn undo_order(entries: &[Owned]) -> Vec<&Owned> {
    let nic = |e: &&Owned| matches!(e, Owned::Renamed { .. } | Owned::Moved { .. });
    let mut seen = HashSet::new();
    let nics = entries.iter().rev().filter(nic).filter(|e| match e {
        Owned::Renamed { mac, .. } | Owned::Moved { mac, .. } => seen.insert(mac.as_str()),
        _ => true,
    });
    entries.iter().rev().filter(|e| !nic(e)).chain(nics).collect()
}

/// The namespaces a record moved NICs into.
pub(crate) fn holders(entries: &[Owned]) -> HashSet<&str> {
    entries
        .iter()
        .filter_map(|e| match e {
            Owned::Moved { into, .. } => Some(into.as_str()),
            _ => None,
        })
        .collect()
}

/// Undoes a run's record in reverse order ([`undo_order`]); an object
/// already gone is no error. Returns the errors.
pub(crate) fn undo(run_id: &str, entries: &[Owned]) -> Vec<String> {
    let router = Ns::new(format!("{}{}", prefix(run_id), Node::Router.short()));
    undo_order(entries)
        .into_iter()
        .filter_map(|e| undo_one(&router, e).err().map(|err| format!("undoing {e:?}: {err:#}")))
        .collect()
}

fn undo_one(r: &Ns, entry: &Owned) -> Result<()> {
    match entry {
        Owned::Borrowed { .. } => {}
        Owned::Link { name } => {
            if iface_exists(r, name)? {
                r.run("ip", ["link", "del", name])?;
            }
        }
        Owned::Table { family, name } => {
            if r.output("nft", ["list", "table", family, name])?.status.success() {
                r.run("nft", ["delete", "table", family, name])?;
            }
        }
        Owned::Address { dev, address } => {
            // Gone with its device, or removed by whoever manages it.
            let _ = r.output("ip", ["addr", "del", address, "dev", dev])?;
        }
        Owned::Sysctl { key, previous } => {
            // A per-device setting goes with its device.
            if r.sysctl_get(key).is_ok() {
                r.sysctl_set(key, previous)?;
            }
        }
        Owned::Line { dev } => {
            if iface_exists(r, dev)? {
                r.run("ip", ["addr", "flush", "dev", dev, "scope", "global"])?;
                r.run("ip", ["-4", "route", "flush", "dev", dev, "proto", "dhcp"])?;
                r.run("ip", ["-6", "route", "flush", "dev", dev, "proto", "ra"])?;
            }
        }
        Owned::Renamed { mac, name, up } => {
            if let Some(nic) = by_mac(r, mac)? {
                restore(r, &nic.name, name, *up)?;
            }
        }
        Owned::Moved { mac, name, up, into } => {
            let ns = Ns::new(into.as_str());
            let held = Path::new(netns::RUN_DIR).join(into).exists();
            match held.then(|| by_mac(&ns, mac)).transpose()?.flatten() {
                Some(nic) => {
                    // Renamed where it is, so that it arrives under its
                    // name; a veth peer would die with that namespace.
                    restore(&ns, &nic.name, name, false)?;
                    ns.run("ip", ["link", "set", "dev", name, "netns", r.name()])?;
                    restore(r, name, name, *up)?;
                }
                // Back already (its namespace went), perhaps renamed.
                None => {
                    if let Some(nic) = by_mac(r, mac)? {
                        restore(r, &nic.name, name, *up)?;
                    }
                }
            }
        }
        Owned::File { path, backup } => match backup {
            // The copy keeps the file's mode, its owner and group as well.
            Some(b) => {
                fs::copy(b, path).with_context(|| format!("restoring {}", path.display()))?;
                let meta = fs::metadata(b)?;
                std::os::unix::fs::chown(path, Some(meta.uid()), Some(meta.gid()))?;
            }
            None => remove_file(path)?,
        },
        Owned::Dir { path } => match fs::remove_dir(path) {
            // Something else keeps a file there: not the run's to remove.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
            }
            other => other.with_context(|| format!("removing {}", path.display()))?,
        },
        Owned::DropIn { path, unit } => {
            remove_file(path)?;
            netns::host("systemctl", ["daemon-reload"])?;
            netns::host("systemctl", ["try-restart", unit])?;
        }
        Owned::RouterDropIn { path, unit } => {
            // A unit no longer loaded (its package removed) has nothing to
            // stop; one not known to be stopped keeps its drop-in.
            let _ = netns::host("systemctl", ["stop", unit]);
            let state = crate::unit::property(unit, "ActiveState")?;
            ensure!(
                matches!(state.as_str(), "inactive" | "failed"),
                "{unit} is {state}, not stopped: its namespace drop-in {} is kept",
                path.display()
            );
            remove_file(path)?;
            netns::host("systemctl", ["daemon-reload"])?;
        }
        Owned::Started { unit, was_active } => {
            netns::host("systemctl", [if *was_active { "restart" } else { "stop" }, unit])?;
        }
        Owned::Enabled { unit, was } => {
            netns::host("systemctl", [if *was { "enable" } else { "disable" }, unit])?;
        }
        Owned::NativeLine { manager, path, name } => match manager.as_str() {
            "nm" => {
                // Not active (any more) is fine.
                let _ = netns::host("nmcli", ["connection", "down", "id", name]);
                remove_file(path)?;
                netns::host("nmcli", ["connection", "reload"])?;
            }
            "ifupdown" => {
                let _ = netns::host("ifdown", ["--force", name]);
                remove_file(path)?;
            }
            "netplan" => {
                remove_file(path)?;
                netns::host("netplan", ["apply"])?;
            }
            other => bail!("unknown network manager {other}"),
        },
    }
    Ok(())
}

/// Gives device `current` of `ns` the name `name` (down while renamed, as
/// the kernel requires) and the administrative state `up`. An alternative
/// name `name` of the device goes first: udev gives a renamed NIC its
/// former name as an alternative name, and Linux 6.1 refuses a rename to
/// it ("File exists"; Debian 12).
fn restore(ns: &Ns, current: &str, name: &str, up: bool) -> Result<()> {
    if current != name {
        ns.run("ip", ["link", "set", "dev", current, "down"])?;
        let altnames = ns.ip_json(&format!("link show dev {current}"))?;
        let has_altname = altnames
            .pointer("/0/altnames")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|a| a.iter().any(|n| n.as_str() == Some(name)));
        if has_altname {
            ns.run("ip", ["link", "property", "del", "dev", current, "altname", name])?;
        }
        ns.run("ip", ["link", "set", "dev", current, "name", name])?;
    }
    ns.run("ip", ["link", "set", "dev", name, if up { "up" } else { "down" }])?;
    Ok(())
}

/// A device found by hardware address.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Nic {
    pub name: String,
    /// Administratively up.
    pub up: bool,
}

/// The device of `ns` whose address or permanent address is `mac`.
pub(crate) fn by_mac(ns: &Ns, mac: &str) -> Result<Option<Nic>> {
    find_mac(&ns.ip_json("link show")?, mac).with_context(|| format!("in {}", ns.name()))
}

fn find_mac(links: &serde_json::Value, mac: &str) -> Result<Option<Nic>> {
    let found: Vec<Nic> = links
        .as_array()
        .into_iter()
        .flatten()
        .filter(|l| l["address"] == mac || l["permaddr"] == mac)
        .filter_map(|l| {
            Some(Nic {
                name: l["ifname"].as_str()?.to_owned(),
                up: l["flags"].as_array().is_some_and(|f| f.iter().any(|x| x == "UP")),
            })
        })
        .collect();
    ensure!(found.len() <= 1, "several devices have address {mac}");
    Ok(found.into_iter().next())
}

/// `sysctl`'s `key = value` lines.
fn parse_sysctl(out: &str) -> std::collections::HashMap<String, String> {
    out.lines()
        .filter_map(|l| l.split_once(" = "))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect()
}

/// `rp_filter` as the kernel applies it: the larger of `all` and the
/// device's value.
fn effective_rp_filter(all: &str, dev: &str) -> Option<u8> {
    Some(all.parse::<u8>().ok()?.max(dev.parse().ok()?))
}

impl Topology {
    /// Whether the router namespace is borrowed.
    pub fn borrowed(&self) -> bool {
        self.options().router.borrowed().is_some()
    }

    /// Records `entry` when the router namespace is borrowed: an owned
    /// namespace goes with everything in it.
    pub(crate) fn own(&self, entry: Owned) -> Result<()> {
        if self.borrowed() {
            record(self.dir(), &entry)?;
        }
        Ok(())
    }

    /// Fails with a borrowed router namespace: `what` does not record what
    /// it changes there yet.
    pub(crate) fn owned_router(&self, what: &str) -> Result<()> {
        ensure!(
            !self.borrowed(),
            "{what} is not available with a borrowed router namespace (RouterNs::Root)"
        );
        Ok(())
    }

    /// Names the borrowed namespace of process `pid` as the router's and
    /// creates the cgroup of the helpers the run starts there; returns its
    /// `cgroup.procs`. A namespace another run's name already holds is
    /// refused.
    pub(crate) fn borrow(&self, pid: u32) -> Result<PathBuf> {
        let id = NsId::of_pid(pid)?;
        // A process standing for the root namespace in the harness's own
        // tests must not be in the real one (yet, or any more).
        if matches!(self.options().router, RouterNs::Process(_)) {
            ensure!(
                id != NsId::init()?,
                "process {pid} is in the root network namespace: RouterNs::Process stands for it, RouterNs::Root borrows it"
            );
        }
        for name in netns::list()? {
            if name.starts_with("tb-") && NsId::named(&name).is_ok_and(|n| n == id) {
                bail!("{name} already names the network namespace of process {pid}: another run borrows it");
            }
        }
        let name = self.router().name().to_owned();
        self.own(Owned::Borrowed { id })?;
        netns::host("ip", ["netns", "attach", &name, &pid.to_string()])?;
        ensure!(
            NsId::named(&name)? == id,
            "process {pid} changed network namespace while it was borrowed"
        );
        Ok(self.cgroup("helpers")?.join("cgroup.procs"))
    }

    /// Takes the NIC pairs of [`Options::uplink_devices`] into the
    /// topology, and again after a NIC came back (hot-plug, a new slot):
    /// each router-side NIC renamed to the topology's name and up (left as
    /// it was with [`LineManager::Distribution`]), each
    /// peer moved into its namespace as `wan` (`lan` in the client) and up;
    /// then the per-device settings of the router (none on the lines with
    /// [`LineManager::Distribution`]). Every change is recorded.
    pub fn adopt_devices(&self) -> Result<()> {
        self.adopt_nics()?;
        self.router_uplink_settings()
    }

    /// The renames and moves of [`Topology::adopt_devices`].
    pub(crate) fn adopt_nics(&self) -> Result<()> {
        let devices = self
            .options()
            .uplink_devices
            .clone()
            .context("the topology has no uplink_devices")?;
        let r = self.router();
        for (pair, router_name, node, peer_name) in devices.pairs() {
            let nic = by_mac(&r, &pair.router)?
                .with_context(|| format!("no device has address {} in the router namespace", pair.router))?;
            if nic.name != router_name {
                self.own(Owned::Renamed {
                    mac: pair.router.clone(),
                    name: nic.name.clone(),
                    up: nic.up,
                })?;
            }
            // A line the distribution's manager configures keeps the state
            // it had: brought up before the manager starts (a boot), it
            // would carry the kernel's own IPv6 addresses, and
            // NetworkManager takes such a device as configured by someone
            // else and leaves it alone.
            let up = self.options().lines == LineManager::Harness || nic.up;
            restore(&r, &nic.name, router_name, up)?;
            let ns = self.ns(node);
            let current = match by_mac(&ns, &pair.peer)? {
                Some(nic) => nic.name,
                None => {
                    let nic = by_mac(&r, &pair.peer)?
                        .with_context(|| format!("no device has address {} in the router namespace", pair.peer))?;
                    self.own(Owned::Moved {
                        mac: pair.peer.clone(),
                        name: nic.name.clone(),
                        up: nic.up,
                        into: ns.name().to_owned(),
                    })?;
                    r.run("ip", ["link", "set", "dev", &nic.name, "netns", ns.name()])?;
                    nic.name
                }
            };
            restore(&ns, &current, peer_name, true)?;
        }
        Ok(())
    }

    /// Writes a router sysctl; with a borrowed router namespace, only a
    /// per-device one, its previous value recorded first.
    pub(crate) fn router_sysctl(&self, key: &str, value: &str) -> Result<()> {
        let r = self.router();
        if self.borrowed() {
            ensure!(
                key.contains(".conf.") && !key.contains(".conf.all.") && !key.contains(".conf.default."),
                "a borrowed router namespace takes per-device settings only, not {key}"
            );
            let previous = r.sysctl_get(key)?;
            self.own(Owned::Sysctl {
                key: key.to_owned(),
                previous,
            })?;
        }
        r.sysctl_set(key, value)
    }

    /// The topology's devices of the router that exist now, from one
    /// listing.
    fn router_devices(&self) -> Result<Vec<String>> {
        let mut names: Vec<&str> = self.uplinks().iter().map(|u| u.carrier_iface()).collect();
        if self.options().pppoe {
            names.push(Uplink::C.l3_iface());
        }
        if self.options().downlink != Downlink::None {
            names.push("lan");
        }
        let links = self.router().ip_json("link show")?;
        let present: HashSet<&str> = links
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|l| l["ifname"].as_str())
            .collect();
        Ok(names
            .into_iter()
            .filter(|n| present.contains(n))
            .map(str::to_owned)
            .collect())
    }

    /// The effective values of the router's settings the scenarios depend
    /// on (FR-SYS-1 to FR-SYS-3, the harness's determinism): forwarding,
    /// ICMP rate limits and, for each topology device that exists,
    /// `rp_filter` (`effective`: the larger of `all` and the device's),
    /// `src_valid_mark`, `accept_ra`, `autoconf`, `disable_ipv6` and IPv6
    /// forwarding. A setting the kernel does not have is null.
    pub fn prerequisites(&self) -> Result<serde_json::Value> {
        const GLOBAL: [&str; 5] = [
            "net.ipv4.ip_forward",
            "net.ipv6.conf.all.forwarding",
            "net.ipv4.icmp_ratelimit",
            "net.ipv6.icmp.ratelimit",
            "net.ipv4.conf.all.rp_filter",
        ];
        const DEVICE: [(&str, &str); 6] = [
            ("rp_filter", "net.ipv4.conf.{}.rp_filter"),
            ("src_valid_mark", "net.ipv4.conf.{}.src_valid_mark"),
            ("accept_ra", "net.ipv6.conf.{}.accept_ra"),
            ("autoconf", "net.ipv6.conf.{}.autoconf"),
            ("disable_ipv6", "net.ipv6.conf.{}.disable_ipv6"),
            ("forwarding", "net.ipv6.conf.{}.forwarding"),
        ];
        let devices = self.router_devices()?;
        let mut keys: Vec<String> = GLOBAL.iter().map(|k| (*k).to_owned()).collect();
        for dev in &devices {
            keys.extend(DEVICE.iter().map(|(_, k)| k.replace("{}", dev)));
        }
        // One read: `-e` leaves out the keys this kernel lacks.
        let out = self
            .router()
            .run("sysctl", std::iter::once("-e").chain(keys.iter().map(String::as_str)))?;
        let values = parse_sysctl(&out);
        let get = |k: &str| values.get(k).cloned();
        let global: serde_json::Map<_, _> = GLOBAL.iter().map(|k| ((*k).to_owned(), get(k).into())).collect();
        let all_rp = get("net.ipv4.conf.all.rp_filter");
        let mut per_device = serde_json::Map::new();
        for dev in devices {
            let mut d: serde_json::Map<_, _> = DEVICE
                .iter()
                .map(|(name, k)| ((*name).to_owned(), get(&k.replace("{}", &dev)).into()))
                .collect();
            let effective = all_rp
                .as_deref()
                .zip(d["rp_filter"].as_str())
                .and_then(|(a, v)| effective_rp_filter(a, v));
            d.insert("rp_filter_effective".into(), effective.into());
            per_device.insert(dev, d.into());
        }
        Ok(serde_json::json!({ "global": global, "devices": per_device }))
    }

    /// Records [`Topology::prerequisites`] in the run's `prerequisites.json`.
    pub(crate) fn record_prerequisites(&self) -> Result<()> {
        let path = self.dir().join("prerequisites.json");
        fs::write(&path, serde_json::to_string_pretty(&self.prerequisites()?)?)
            .with_context(|| format!("writing {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(n: u8) -> Pair {
        Pair {
            router: format!("02:00:00:00:{n:02x}:01"),
            peer: format!("02:00:00:00:{n:02x}:02"),
        }
    }

    fn devices() -> Devices {
        Devices {
            a: pair(1),
            b: pair(2),
            c: Some(pair(3)),
            lan: Some(pair(4)),
        }
    }

    fn root() -> Options {
        Options {
            router: RouterNs::Root,
            uplink_devices: Some(devices()),
            ..Options::default()
        }
    }

    #[test]
    fn options_must_agree() {
        assert!(check_options(&Options::default()).is_ok());
        assert!(check_options(&root()).is_ok());
        let msg = |o: Options| format!("{:#}", check_options(&o).unwrap_err());
        assert!(
            msg(Options {
                router: RouterNs::Root,
                ..Options::default()
            })
            .contains("needs uplink_devices")
        );
        assert!(
            msg(Options {
                uplink_devices: Some(devices()),
                ..Options::default()
            })
            .contains("need a borrowed")
        );
        assert!(
            msg(Options {
                lines: LineManager::Distribution,
                ..Options::default()
            })
            .contains("Distribution")
        );
        assert!(
            msg(Options {
                downlink: Downlink::Bridge,
                ..root()
            })
            .contains("bridge")
        );
        assert!(msg(Options { pppoe: false, ..root() }).contains(".c"));
        let host = Options {
            downlink: Downlink::None,
            ..root()
        };
        assert!(msg(host.clone()).contains(".lan"));
        let mut d = devices();
        d.lan = None;
        assert!(
            check_options(&Options {
                uplink_devices: Some(d),
                ..host
            })
            .is_ok()
        );
        let mut d = devices();
        d.b.peer = d.a.router.clone();
        assert!(
            msg(Options {
                uplink_devices: Some(d),
                ..root()
            })
            .contains("twice")
        );
        let mut d = devices();
        d.a.router = "02:00:00:00:01:0A".into();
        assert!(
            msg(Options {
                uplink_devices: Some(d),
                ..root()
            })
            .contains("not a hardware address")
        );
        assert!(
            msg(Options {
                router: RouterNs::Process(0),
                ..root()
            })
            .contains("process id")
        );
    }

    #[test]
    fn undo_runs_backwards_and_restores_each_nic_once() {
        let renamed = |name: &str| Owned::Renamed {
            mac: "02:00:00:00:01:01".into(),
            name: name.into(),
            up: true,
        };
        let entries = vec![
            Owned::Borrowed {
                id: NsId {
                    dev: 4,
                    ino: 4026531840,
                },
            },
            renamed("ens4"),
            Owned::Sysctl {
                key: "net.ipv6.conf.wana.accept_ra".into(),
                previous: "1".into(),
            },
            Owned::Link {
                name: "tbxleak6".into(),
            },
            renamed("ens5"),
        ];
        let order = undo_order(&entries);
        assert_eq!(
            order,
            vec![&entries[3], &entries[2], &entries[0], &entries[4]],
            "everything else last first, then the latest rename of each NIC"
        );
    }

    #[test]
    fn a_cut_last_entry_is_left_out() -> Result<()> {
        let link = |n: &str| Owned::Link { name: n.into() };
        let full = format!(
            "{}\n{}\n",
            serde_json::to_string(&link("tbxa"))?,
            serde_json::to_string(&link("tbxb"))?
        );
        assert_eq!(parse_record(&full)?, vec![link("tbxa"), link("tbxb")]);
        assert_eq!(parse_record(&full[..full.len() - 5])?, vec![link("tbxa")]);
        assert_eq!(parse_record("")?, vec![]);
        // A damaged entry before the last is an error, never skipped.
        assert!(parse_record(&format!("{{\"kind\":\n{full}")).is_err());
        Ok(())
    }

    #[test]
    fn records_round_trip() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("polywan-testbed-record-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir)?;
        let entries = vec![
            Owned::Moved {
                mac: "02:00:00:00:01:02".into(),
                name: "ens5".into(),
                up: false,
                into: "tb-abc-ispa".into(),
            },
            Owned::File {
                path: "/etc/polywan/config.toml".into(),
                backup: None,
            },
        ];
        for e in &entries {
            record(&dir, e)?;
        }
        let text = fs::read_to_string(dir.join(RECORD))?;
        assert!(
            text.starts_with(r#"{"kind":"moved","mac":"02:00:00:00:01:02""#),
            "{text}"
        );
        if crate::is_root() {
            assert_eq!(read_record(&dir)?, entries);
        } else {
            // Only a record root owns is trusted.
            assert!(read_record(&dir).is_err());
        }
        fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn devices_are_found_by_address_or_permanent_address() -> Result<()> {
        let links = serde_json::json!([
            {"ifname": "lo", "address": "00:00:00:00:00:00", "flags": ["LOOPBACK", "UP"]},
            {"ifname": "wana", "address": "02:00:00:00:01:01", "flags": ["BROADCAST", "UP", "LOWER_UP"]},
            {"ifname": "ens5", "address": "02:aa:00:00:00:01", "permaddr": "02:00:00:00:01:02", "flags": ["BROADCAST"]}
        ]);
        assert_eq!(
            find_mac(&links, "02:00:00:00:01:01")?,
            Some(Nic {
                name: "wana".into(),
                up: true
            })
        );
        assert_eq!(
            find_mac(&links, "02:00:00:00:01:02")?,
            Some(Nic {
                name: "ens5".into(),
                up: false
            })
        );
        assert_eq!(find_mac(&links, "02:00:00:00:09:09")?, None);
        let twice = serde_json::json!([
            {"ifname": "a", "address": "02:00:00:00:01:01"},
            {"ifname": "b", "address": "02:00:00:00:01:01"}
        ]);
        assert!(find_mac(&twice, "02:00:00:00:01:01").is_err());
        Ok(())
    }

    #[test]
    fn sysctl_lines_are_parsed() {
        let v = parse_sysctl("net.ipv4.ip_forward = 1\nnet.ipv6.conf.wana.accept_ra = 2\n");
        assert_eq!(v["net.ipv4.ip_forward"], "1");
        assert_eq!(v["net.ipv6.conf.wana.accept_ra"], "2");
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn rp_filter_takes_the_larger_value() {
        assert_eq!(effective_rp_filter("0", "2"), Some(2));
        assert_eq!(effective_rp_filter("1", "0"), Some(1));
        assert_eq!(effective_rp_filter("x", "0"), None);
    }
}
