//! FR-OFL-3's eligibility of a configured interface (design note 11 D3),
//! pure over the observed links and the PPP devices' identification: plain
//! Ethernet devices (veth and Wi-Fi included), bridges whose ports are
//! plain Ethernet or TAP devices (owner O1; VLAN-filtering ones too, owner
//! 2026-11-01, measured in 11c; before 6.19 only while no port sends the
//! bridge's own VLAN tagged, owner 2026-11-03), VLANs (802.1Q) over plain Ethernet, and identified PPPoE devices whose
//! sessions' devices are plain Ethernet or VLANs over plain Ethernet. Each
//! eligible interface comes with its whole stack, which the flowtable lists
//! (S8a: Linux 7.1 misdelivers when only the upper device is listed, 7.2
//! refuses partial stacks).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::netlink::msg::{BridgeVlans, ETH_P_8021Q, ObservedLink};
use crate::nft;

use super::kernel::Release;
use super::ppp::PppIdentity;

/// Whether a configured interface's connections can be accelerated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Eligibility {
    /// Eligible, with the names of its stack's devices.
    Eligible(BTreeSet<String>),
    NotEligible(Reason),
}

/// Why a configured interface is not eligible (FR-OFL-3: the status shows
/// it per interface), in the words and texts the owner approved (night
/// decisions 18 and 23).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    /// `offload = false` on its `[[uplink]]` or `[[downlink]]`.
    Disabled,
    /// The interface does not exist.
    Absent,
    /// A device offload does not support, and why.
    Unsupported(Unsupported),
    /// A PPP device PolyWAN cannot identify as PPPoE, or whose sessions'
    /// devices it cannot list.
    PppUnidentified,
    /// A PPP device identified as another PPP link: a serial line, L2TP,
    /// PPTP, or PPPoE run by a user-mode client.
    PppNotPppoe,
    /// An identified PPPoE device that would be eligible, on a kernel whose
    /// flowtable sends its packets without the peer's hardware address
    /// (PLAT-6, [`Release::pppoe_transmission_broken`]): the release read.
    KernelPppoe(Release),
    /// A VLAN-filtering bridge that would be eligible, with a port that
    /// sends the bridge's own VLAN (its PVID, the routed traffic's) tagged,
    /// on a kernel whose flowtable leaves that tag out
    /// ([`Release::bridge_vlan_tag_dropped`]): the release, the port and
    /// the VLAN (`None` when the bridge's PVID is unknown: then any tagged
    /// VLAN counts).
    KernelTaggedVlan {
        kernel: Release,
        port: String,
        vlan: Option<u16>,
    },
}

/// The device kinds offload does not support (FR-OFL-3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unsupported {
    /// A device of this link kind (bond, VRF, macvlan, tunnels, overlays,
    /// VPN-type devices, and TAP devices outside a bridge).
    Kind(String),
    /// A device whose link type is not Ethernet, without a link kind.
    NotEthernet,
    /// A port of a DSA switch.
    DsaPort,
    /// The configured interface is a port of another device (a bridge, a
    /// bond, a VRF).
    Port(String),
    /// A VLAN of another protocol than 802.1Q (802.1ad).
    VlanProtocol(u16),
    /// A device below the configured interface (a bridge's port, a VLAN's
    /// lower device, a PPPoE session's device) that offload does not
    /// support, or that does not exist.
    Below { device: String, why: Box<Unsupported> },
    /// A device that the stack names and that does not exist.
    Missing,
    /// A device of another network namespace.
    OtherNamespace,
    /// A device whose name nftables cannot list (quotes, `*`, spaces).
    Name,
    /// A stack whose devices would take the flowtable beyond the devices
    /// it can list ([`nft::FLOWTABLE_DEVICES_MAX`]).
    TooManyDevices,
}

impl Reason {
    /// The reason's word in the status.
    pub fn code(&self) -> &'static str {
        match self {
            Reason::Disabled => "disabled",
            Reason::Absent => "absent",
            Reason::Unsupported(_) => "unsupported_device",
            Reason::PppUnidentified => "ppp_unidentified",
            Reason::PppNotPppoe => "ppp_not_pppoe",
            Reason::KernelPppoe(_) => "kernel_pppoe",
            Reason::KernelTaggedVlan { .. } => "kernel_tagged_vlan",
        }
    }
}

impl Reason {
    /// The status line of `interface`'s reason.
    pub fn summary(&self, interface: &str) -> String {
        match self {
            Reason::Disabled => "not accelerated: offload = false on this interface".to_owned(),
            Reason::Absent => "not accelerated: the interface does not exist".to_owned(),
            Reason::Unsupported(why) => format!("not accelerated: offload does not support {why}"),
            Reason::PppUnidentified => {
                format!("not accelerated: PolyWAN cannot tell which Ethernet device {interface} runs over")
            }
            Reason::PppNotPppoe => format!(
                "not accelerated: {interface} is not a kernel-mode PPPoE line (it is a serial, L2TP or PPTP link, or PPPoE run by a user-mode client), and flow offload supports kernel-mode PPPoE only"
            ),
            Reason::KernelPppoe(kernel) => format!(
                "not accelerated: Linux {kernel} sends accelerated PPPoE packets without the provider's hardware address"
            ),
            Reason::KernelTaggedVlan {
                kernel,
                port,
                vlan: Some(vlan),
            } => format!(
                "not accelerated: {port} sends VLAN {vlan}, this bridge's own, tagged, and Linux {kernel} sends accelerated packets there without the tag"
            ),
            Reason::KernelTaggedVlan {
                kernel,
                port,
                vlan: None,
            } => format!(
                "not accelerated: {port} sends tagged VLANs, and Linux {kernel} can send accelerated packets there without their tag"
            ),
        }
    }

    /// The detailed status, when there is more to say than the summary.
    pub fn detail(&self) -> Option<&'static str> {
        match self {
            Reason::Disabled => Some("Remove `offload = false` from its [[uplink]] or [[downlink]] to accelerate it."),
            Reason::Unsupported(_) => Some(
                "Offload accelerates plain Ethernet and Wi-Fi devices, bridges whose ports are such devices or TAP devices, 802.1Q VLANs over plain Ethernet, and kernel-mode PPPoE over those; everything else works as it is, on the normal path.",
            ),
            Reason::PppUnidentified => Some(
                "To accelerate this line, start its PPPoE connection with NetworkManager, or with pppd and its kernel-mode PPPoE plugin, with the options on pppd's command line or in a file of /etc/ppp/peers, and restart the connection after editing them. Why: the kernel does not say which Ethernet device a PPP device runs over, so PolyWAN reads it from the program that started the connection, and offload must list that device.",
            ),
            Reason::KernelPppoe(_) => Some(
                "Update the kernel to 7.1 or later to accelerate this line; everything else works as it is, and this line's connections take the normal path. Why: from Linux 6.19 to 7.0 flow offload sends PPPoE packets with an empty destination address, which the provider's equipment discards (fixed in Linux 7.1).",
            ),
            Reason::KernelTaggedVlan { .. } => Some(
                "Update the kernel to 6.19 or later to accelerate this bridge, or send the bridge's own VLAN (its PVID) untagged on that port; everything else works as it is, and this bridge's connections take the normal path. Why: before Linux 6.19 flow offload leaves out the VLAN tag the bridge adds on a port, so the packets would reach another network.",
            ),
            Reason::Absent | Reason::PppNotPppoe => None,
        }
    }
}

impl Unsupported {
    /// `why` of `device`, a device below the configured interface.
    pub fn below(device: &str, why: Unsupported) -> Unsupported {
        Unsupported::Below {
            device: device.to_owned(),
            why: Box::new(why),
        }
    }
}

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unsupported::Kind(k) => write!(f, "a device of kind {k}"),
            Unsupported::NotEthernet => f.write_str("a device that is not Ethernet"),
            Unsupported::DsaPort => f.write_str("a port of a DSA switch"),
            Unsupported::Port(m) => write!(f, "a port of {m}"),
            Unsupported::VlanProtocol(p) => write!(f, "a VLAN of protocol {p:#06x}, not 802.1Q"),
            Unsupported::Below { device, why } => write!(f, "{device} below it is {why}"),
            Unsupported::Missing => f.write_str("missing"),
            Unsupported::OtherNamespace => f.write_str("in another network namespace"),
            Unsupported::Name => f.write_str("named in a way nftables cannot list"),
            Unsupported::TooManyDevices => {
                write!(f, "beyond the {} devices offload can list", nft::FLOWTABLE_DEVICES_MAX)
            }
        }
    }
}

/// How a device below a configured interface relates to it (FR-CT-2,
/// night decision 26): the first step down from the interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relation {
    /// The interface is a bridge: a port, or a device below one.
    Port,
    /// The interface is a VLAN: its lower device, or a device below it.
    VlanLower,
    /// The interface is a PPPoE line: its session's device, or the device
    /// below that VLAN.
    Pppoe,
}

/// A device below a configured interface ([`Inputs::below`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Below {
    pub device: String,
    pub relation: Relation,
    /// One step below the interface (its port, its lower device, its
    /// session's device), not further down.
    pub direct: bool,
}

impl Below {
    /// How the device relates to the `role` (uplink, downlink) `name`, in
    /// the words of night decision 26's texts.
    pub fn relation_text(&self) -> &'static str {
        match (self.relation, self.direct) {
            (Relation::Port, true) => "a port of the bridge",
            (Relation::Port, false) => "a device below the bridge",
            (Relation::VlanLower, true) => "the device below the VLAN",
            (Relation::VlanLower, false) => "a device below the VLAN",
            (Relation::Pppoe, _) => "a device of the PPPoE line",
        }
    }
}

/// What the eligibility reads: the observed links, the PPP devices'
/// identification by name (an absent name is unidentified), and the
/// devices `/proc/net/pppoe` lists for the namespace's sessions (the
/// kernel does not tie a session to its PPP device).
#[derive(Clone, Copy, Debug)]
pub struct Inputs<'a> {
    pub links: &'a BTreeMap<u32, ObservedLink>,
    pub ppp: &'a BTreeMap<String, PppIdentity>,
    pub pppoe_devices: &'a BTreeSet<String>,
    /// The VLANs of bridge ports and bridges
    /// ([`crate::system::System::bridge_vlans`]).
    pub bridge_vlans: &'a BTreeMap<u32, BridgeVlans>,
}

impl Inputs<'_> {
    /// The ports of bridge `l`.
    fn ports(&self, l: &ObservedLink) -> impl Iterator<Item = &ObservedLink> + use<'_> {
        let bridge = Some(l.index);
        self.links.values().filter(move |p| p.stack.master == bridge)
    }

    fn by_name(&self, name: &str) -> Option<&ObservedLink> {
        self.links.values().find(|l| l.name == name)
    }

    fn name_of(&self, index: u32) -> String {
        self.links
            .get(&index)
            .map_or_else(|| format!("device {index}"), |l| l.name.clone())
    }

    /// Plain Ethernet (FR-OFL-3): link type Ethernet, without a link kind
    /// (Ethernet cards, Wi-Fi) or a veth; with `tap`, a TAP device too (a
    /// bridge's port, owner O1). A device without a kind that names another
    /// as its link is a DSA port (`IFLA_LINK` is its conduit): Linux before
    /// 6.2 gives DSA ports no kind.
    fn plain(&self, l: &ObservedLink, tap: bool) -> Result<(), Unsupported> {
        match l.kind.as_deref() {
            Some("dsa") => Err(Unsupported::DsaPort),
            None if l.stack.link_elsewhere => Err(Unsupported::below("its lower device", Unsupported::OtherNamespace)),
            None if l.stack.ether && l.stack.link.is_some() => Err(Unsupported::DsaPort),
            None | Some("veth") if l.stack.ether => Ok(()),
            Some("tun") if tap && l.stack.ether => Ok(()),
            None => Err(Unsupported::NotEthernet),
            Some(k) => Err(Unsupported::Kind(k.to_owned())),
        }
    }

    /// A VLAN (802.1Q) over plain Ethernet: the VLAN and its lower device.
    fn vlan(&self, l: &ObservedLink) -> Result<BTreeSet<String>, Unsupported> {
        let vlan = l.stack.vlan.ok_or_else(|| Unsupported::Kind("vlan".into()))?;
        if vlan.protocol != ETH_P_8021Q {
            return Err(Unsupported::VlanProtocol(vlan.protocol));
        }
        if l.stack.link_elsewhere {
            // Its index is another namespace's: never look it up here.
            return Err(Unsupported::below("its lower device", Unsupported::OtherNamespace));
        }
        let Some(lower) = l.stack.link.and_then(|i| self.links.get(&i)) else {
            let name = l
                .stack
                .link
                .map_or_else(|| "its lower device".to_owned(), |i| self.name_of(i));
            return Err(Unsupported::below(&name, Unsupported::Missing));
        };
        self.plain(lower, false)
            .map_err(|why| Unsupported::below(&lower.name, why))?;
        Ok(BTreeSet::from([l.name.clone(), lower.name.clone()]))
    }

    /// A VLAN over plain Ethernet or plain Ethernet: a PPPoE session's
    /// device and its stack.
    fn vlan_or_plain(&self, l: &ObservedLink) -> Result<BTreeSet<String>, Unsupported> {
        if l.kind.as_deref() == Some("vlan") {
            self.vlan(l)
        } else {
            self.plain(l, false).map(|()| BTreeSet::from([l.name.clone()]))
        }
    }

    /// A bridge whose ports are all plain Ethernet or TAP devices: the
    /// bridge and its ports, VLAN filtering or not: the flowtable follows
    /// the bridge's VLANs, untagged on every kernel, tagged from 6.19
    /// ([`Inputs::eligibility`] holds the rest back; m7
    /// `kernel_vlan_filtering_bridge_*`).
    fn bridge(&self, l: &ObservedLink) -> Result<BTreeSet<String>, Unsupported> {
        let mut stack = BTreeSet::from([l.name.clone()]);
        for port in self.ports(l) {
            self.plain(port, true)
                .map_err(|why| Unsupported::below(&port.name, why))?;
            stack.insert(port.name.clone());
        }
        Ok(stack)
    }

    /// An identified PPPoE device: the PPP device and every device the
    /// namespace's sessions use, each plain Ethernet or a VLAN over plain
    /// Ethernet (with its lower device). The line's own session must be
    /// listed; another session on a device offload cannot list is left out
    /// rather than refusing the line: any local user can open a session on
    /// any device (security review 11a 3a, L1).
    fn pppoe(&self, l: &ObservedLink) -> Result<BTreeSet<String>, Reason> {
        let parent = match self.ppp.get(&l.name) {
            Some(PppIdentity::Pppoe { parent, .. }) => parent,
            Some(PppIdentity::NotPppoe) => return Err(Reason::PppNotPppoe),
            Some(PppIdentity::Unidentified) | None => return Err(Reason::PppUnidentified),
        };
        if !self.pppoe_devices.contains(parent) {
            return Err(Reason::PppUnidentified);
        }
        let mut stack = BTreeSet::from([l.name.clone()]);
        for name in self.pppoe_devices {
            let below = self
                .by_name(name)
                .ok_or(Unsupported::Missing)
                .and_then(|d| self.vlan_or_plain(d));
            match below {
                Ok(below) => stack.extend(below),
                Err(_) if name != parent => {}
                Err(why) => return Err(Reason::Unsupported(Unsupported::below(name, why))),
            }
        }
        Ok(stack)
    }

    /// The stack of the configured interface `name`, `offload` its
    /// configuration key, or why it is not eligible.
    fn stack(&self, name: &str, offload: bool) -> Result<BTreeSet<String>, Reason> {
        if !offload {
            return Err(Reason::Disabled);
        }
        let l = self.by_name(name).ok_or(Reason::Absent)?;
        if let Some(m) = l.stack.master {
            return Err(Reason::Unsupported(Unsupported::Port(self.name_of(m))));
        }
        let stack = if l.ppp {
            self.pppoe(l)?
        } else {
            match l.kind.as_deref() {
                Some("bridge") => self.bridge(l),
                _ => self.vlan_or_plain(l),
            }
            .map_err(Reason::Unsupported)?
        };
        match stack.iter().find(|d| !nft::listable_device(d)) {
            Some(d) => Err(Reason::Unsupported(Unsupported::below(d, Unsupported::Name))),
            None => Ok(stack),
        }
    }

    /// A port of the VLAN-filtering bridge `l` that sends the bridge's own
    /// VLAN tagged, the first by name, with that VLAN: the kernel tags the
    /// routed traffic with the bridge's PVID and keeps the tag on a port
    /// that sends it tagged (`br_vlan_fill_forward_path_mode`), which the
    /// flowtable does not push before 6.19; a port that sends it untagged,
    /// whatever else it trunks tagged (Proxmox VE's VLAN-aware bridges),
    /// is right on every kernel (measured on 6.1, 6.12, 7.0 and 7.1). With
    /// the bridge's PVID unknown, any tagged VLAN counts.
    fn tagged_port(&self, l: &ObservedLink) -> Option<(&str, Option<u16>)> {
        if l.kind.as_deref() != Some("bridge") || l.stack.vlan_filtering == Some(false) {
            return None;
        }
        let pvid = self.bridge_vlans.get(&l.index).and_then(|v| v.pvid);
        self.ports(l)
            .filter(|p| {
                self.bridge_vlans.get(&p.index).is_some_and(|v| match pvid {
                    Some(id) => v.sends_tagged(id),
                    None => !v.tagged.is_empty(),
                })
            })
            .map(|p| (p.name.as_str(), pvid))
            .min()
    }

    /// The devices one step below `l`, and how they relate to it: a
    /// bridge's ports, a VLAN's lower device, an identified PPPoE line's
    /// session device (the devices a flowtable lists to accelerate `l`'s
    /// connections, FR-OFL-3).
    fn under(&self, l: &ObservedLink) -> Option<(Relation, Vec<String>)> {
        if l.ppp {
            return match self.ppp.get(&l.name) {
                Some(PppIdentity::Pppoe { parent, .. }) => Some((Relation::Pppoe, vec![parent.clone()])),
                _ => None,
            };
        }
        match l.kind.as_deref() {
            Some("bridge") => {
                let ports = self.ports(l);
                Some((Relation::Port, ports.map(|p| p.name.clone()).collect()))
            }
            // A lower device of another namespace: its index is not one of
            // this namespace's.
            Some("vlan") if !l.stack.link_elsewhere => {
                let lower = l.stack.link.and_then(|i| self.links.get(&i))?;
                Some((Relation::VlanLower, vec![lower.name.clone()]))
            }
            _ => None,
        }
    }

    /// The devices known below the configured interface `name` (FR-CT-2,
    /// night decision 26), whatever its eligibility: its bridge's ports,
    /// its VLAN's lower device, its PPPoE line's session device when
    /// identified, and theirs in turn, each once, with the relation of
    /// the first step. Nothing below a missing interface or an
    /// unidentified PPP device.
    pub fn below(&self, name: &str) -> Vec<Below> {
        let Some((relation, first)) = self.by_name(name).and_then(|l| self.under(l)) else {
            return Vec::new();
        };
        let mut seen = BTreeSet::from([name.to_owned()]);
        let mut queue: std::collections::VecDeque<(String, bool)> = first.into_iter().map(|d| (d, true)).collect();
        let mut found = Vec::new();
        while let Some((device, direct)) = queue.pop_front() {
            if !seen.insert(device.clone()) {
                continue;
            }
            if let Some((_, more)) = self.by_name(&device).and_then(|d| self.under(d)) {
                queue.extend(more.into_iter().map(|d| (d, false)));
            }
            found.push(Below {
                device,
                relation,
                direct,
            });
        }
        found
    }

    /// [`Inputs::below`] of each of `names` that has devices below.
    pub fn below_each<'n>(&self, names: impl IntoIterator<Item = &'n str>) -> BTreeMap<String, Vec<Below>> {
        names
            .into_iter()
            .filter_map(|n| {
                let below = self.below(n);
                (!below.is_empty()).then(|| (n.to_owned(), below))
            })
            .collect()
    }

    /// The eligibility of the configured interface `name`, `offload` its
    /// configuration key, on the running `kernel`: an eligible PPPoE line
    /// is not on a kernel that breaks its transmission, nor a bridge with a
    /// tagged port on a kernel that drops the tag (PLAT-6); the other
    /// reasons first, since their remedies apply on any kernel.
    pub fn eligibility(&self, name: &str, offload: bool, kernel: Option<&Release>) -> Eligibility {
        let stack = match self.stack(name, offload) {
            Ok(s) => s,
            Err(r) => return Eligibility::NotEligible(r),
        };
        let (Some(k), Some(l)) = (kernel, self.by_name(name)) else {
            return Eligibility::Eligible(stack);
        };
        if l.ppp && k.pppoe_transmission_broken() {
            return Eligibility::NotEligible(Reason::KernelPppoe(k.clone()));
        }
        if k.bridge_vlan_tag_dropped()
            && let Some((port, vlan)) = self.tagged_port(l)
        {
            return Eligibility::NotEligible(Reason::KernelTaggedVlan {
                kernel: k.clone(),
                port: port.to_owned(),
                vlan,
            });
        }
        Eligibility::Eligible(stack)
    }
}
