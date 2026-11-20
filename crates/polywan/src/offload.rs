//! PolyWAN's software flow offload (SPEC.md §4.8.1, design note 11): which
//! configured interfaces are eligible (FR-OFL-3, [`eligible`]), whether
//! offload can be active at all (FR-OFL-1, PLAT-6's kernel floor,
//! [`kernel`]), and the plan of the offload objects the generator installs
//! (FR-OFL-2, [`nft::OffloadPlan`]); the retirement scheduler
//! ([`retire`]), the suspension state ([`state`]) and what the State's
//! triggers compare ([`link_retires`], [`routing_differs`]).

pub mod eligible;
pub mod evidence;
pub mod kernel;
pub mod neigh;
pub mod ppp;
pub mod pppd;
pub mod remove;
pub mod retire;
pub mod scan;
pub mod state;
pub mod status;
pub mod storm;

use std::collections::{BTreeMap, BTreeSet};

use crate::config::{FirewallMode, FlowOffload, Resolved};
use crate::identify::Identification;
use crate::model::UplinkId;
use crate::nft::{self, End};

use eligible::{Eligibility, Inputs, Reason, Unsupported};
use kernel::Release;
use ppp::PppIdentity;

use crate::netlink::msg::ObservedLink;

/// Why offload is inactive (FR-API-6's reasons; owner O4 for `kernel`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inactive {
    /// `routing.flow_offload = "off"`.
    Off,
    /// External firewall mode (FR-FW-2).
    ExternalMode,
    /// Host mode: no downlink to pair with a line (FR-CFG-11).
    HostMode,
    /// A kernel without the fixes offload relies on (PLAT-6): the release
    /// read, `None` when no source gave one.
    Kernel(Option<Release>),
}

impl Inactive {
    /// The reason's word in the status (FR-API-6).
    pub fn code(&self) -> &'static str {
        match self {
            Inactive::Off => "off",
            Inactive::ExternalMode => "external_mode",
            Inactive::HostMode => "host_mode",
            Inactive::Kernel(_) => "kernel",
        }
    }
}

/// A configured interface's role and eligibility (FR-OFL-3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    /// The uplink's name and id, `None` for a downlink.
    pub uplink: Option<(String, UplinkId)>,
    pub eligibility: Eligibility,
}

/// What offload does on a configuration and an observed system.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// `None` when offload can be active.
    pub inactive: Option<Inactive>,
    /// Every configured uplink and downlink, in configuration order.
    pub interfaces: Vec<Interface>,
    /// The objects to install: `None` when inactive or when no pair of
    /// eligible interfaces exists.
    pub objects: Option<nft::OffloadPlan>,
}

/// The inactive reason that applies, the first in the order `off`,
/// `external_mode`, `host_mode`, `kernel`: the configuration's choices
/// first, which the user can change at once (night decision 21, the
/// owner's choice).
pub(crate) fn inactive(cfg: &Resolved, kernel: Option<&Release>) -> Option<Inactive> {
    if cfg.routing.flow_offload == FlowOffload::Off {
        Some(Inactive::Off)
    } else if cfg.firewall.mode != FirewallMode::Managed {
        Some(Inactive::ExternalMode)
    } else if cfg.downlinks.is_empty() {
        Some(Inactive::HostMode)
    } else if !kernel.is_some_and(Release::offload_supported) {
        Some(Inactive::Kernel(kernel.cloned()))
    } else {
        None
    }
}

/// The offload plan of `cfg` on the observed system (FR-OFL-1 to FR-OFL-4):
/// each configured interface's eligibility, and while offload can be
/// active, the flowtable's devices (every eligible stack) and the eligible
/// interfaces as the ends the admission pairs. The interfaces are named as
/// in `names`, the generator's snapshot, so that the plan and the rest of
/// the table always agree (Fable PK11A-F17: package 12's `permanent_mac`
/// names interfaces by what the system shows); an interface the snapshot
/// does not name is absent. `suspended` are the interfaces whose stacks
/// leave the objects (FR-OFL-7's bridge filter), still eligible.
pub fn plan(
    cfg: &Resolved,
    names: &nft::Snapshot,
    kernel: Option<&Release>,
    inputs: &Inputs,
    suspended: &BTreeSet<String>,
) -> Plan {
    // Interfaces are unique across uplinks and downlinks (FR-CFG-12).
    let mut interfaces = Vec::new();
    // An interface the snapshot does not name keeps its configured
    // identity as its name: its interface name, or the permanent address
    // of a device not present (FR-DISC-1).
    let mut add = |name: Option<&String>, configured: &crate::config::Identity, uplink, offload| {
        interfaces.push(Interface {
            name: name.map_or_else(|| configured.to_string(), Clone::clone),
            uplink,
            eligibility: match name {
                Some(n) => inputs.eligibility(n, offload, kernel),
                None if offload => Eligibility::NotEligible(Reason::Absent),
                None => Eligibility::NotEligible(Reason::Disabled),
            },
        });
    };
    for u in &cfg.uplinks {
        add(
            names.uplinks.get(&u.id),
            &u.identity,
            Some((u.name.clone(), u.id)),
            u.offload,
        );
    }
    for (i, d) in cfg.downlinks.iter().enumerate() {
        add(names.downlinks.get(&i), &d.identity, None, d.offload);
    }
    let inactive = inactive(cfg, kernel);
    let objects = if inactive.is_some() {
        None
    } else {
        let mut seen = BTreeSet::new();
        let collisions: BTreeSet<String> = interfaces
            .iter()
            .filter(|i| !seen.insert(i.name.clone()))
            .map(|i| i.name.clone())
            .collect();
        let mut plan = nft::OffloadPlan::default();
        for i in &mut interfaces {
            let Eligibility::Eligible(stack) = &i.eligibility else {
                continue;
            };
            // Interfaces in configuration order until the flowtable is full.
            if plan.devices.union(stack).count() > nft::FLOWTABLE_DEVICES_MAX {
                i.eligibility = Eligibility::NotEligible(Reason::Unsupported(Unsupported::TooManyDevices));
                continue;
            }
            if collisions.contains(i.name.as_str()) || suspended.contains(&i.name) {
                // Never an end for a name two interfaces claim (FR-CFG-12
                // refuses it today; package 12's permanent addresses), nor
                // for a suspended bridge (FR-OFL-7).
                continue;
            }
            plan.devices.extend(stack.iter().cloned());
            let end = match &i.uplink {
                Some((_, id)) => End::Uplink(BTreeSet::from([*id])),
                None => End::Downlink,
            };
            plan.ends.insert(i.name.clone(), end);
        }
        (!plan.pairs().is_empty()).then(|| {
            plan.incarnations = inputs
                .links
                .values()
                .filter(|l| plan.devices.contains(&l.name))
                .map(|l| (l.name.clone(), l.index))
                .collect();
            plan
        })
    };
    Plan {
        inactive,
        interfaces,
        objects,
    }
}

/// The scanner's scope (FR-OFL-8): the configured interfaces by the
/// generator's names (the zone pass, also without offload) and, while
/// offload can be active, every eligible interface as an end (a suspended
/// bridge included, so that its filter's end is seen), the admitted pairs
/// (FR-OFL-4), the stacks' devices and the bridges' ports.
pub fn scan_scope(
    names: &nft::Snapshot,
    plan: Option<&Plan>,
    links: &BTreeMap<u32, ObservedLink>,
    overlay_marks: Vec<u32>,
    field: u32,
) -> scan::Scope {
    let mut s = scan::Scope {
        overlay_marks,
        field,
        ..scan::Scope::default()
    };
    for n in names.uplinks.values().chain(names.downlinks.values()) {
        if !s.configured.contains(n) {
            s.configured.push(n.clone());
        }
    }
    let Some(p) = plan.filter(|p| p.inactive.is_none()) else {
        return s;
    };
    let mut downlink = Vec::new();
    for i in &p.interfaces {
        let Eligibility::Eligible(stack) = &i.eligibility else {
            continue;
        };
        if s.ends.contains(&i.name) {
            continue;
        }
        s.ends.push(i.name.clone());
        downlink.push(i.uplink.is_none());
        s.devices.extend(stack.iter().cloned());
        let bridge = links
            .values()
            .any(|l| l.name == i.name && l.kind.as_deref() == Some("bridge"));
        if bridge {
            s.bridges.insert(
                i.name.clone(),
                stack.iter().filter(|d| **d != i.name).cloned().collect(),
            );
        }
    }
    for a in 0..s.ends.len() {
        for b in 0..s.ends.len() {
            if a != b && (downlink[a] || downlink[b]) {
                s.pairs.push((a, b));
            }
        }
    }
    s
}

/// Why the planned table leaves the offload objects out for now, without
/// a suspension: no state change is reported meanwhile (FR-OFL-9; owner,
/// 2026-10-31).
#[derive(Clone, Debug)]
pub enum Withheld {
    /// This replacement carrying them failed twice: the same table without
    /// them follows at once, and its outcome tells whether the kernel
    /// refused the objects (`offload_install_failed`) or the table. Another
    /// table (a reload meanwhile) attributes nothing (Codex PK11A-R46).
    Probe(std::sync::Arc<nft::Table>),
    /// The table failed without them too: its retries under FR-REC-5 go
    /// without them until one applies, one transaction per retry (Fable
    /// PK11A-F41).
    TableFailed,
}

/// What a completed nftables application means for FR-OFL-9's sequence
/// ([`Runtime::sequence`]).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Sequence {
    /// A failed retirement retried at once, outside the backoff.
    pub retry: bool,
    /// A replacement carrying the objects failed twice: the same table
    /// without them follows at once.
    pub withhold: bool,
    /// A retirement that only re-creates the objects failed twice:
    /// `offload_retirement_failed` (never for an application of an earlier
    /// epoch, Codex PK11A-R51).
    pub suspend: bool,
    /// The outcome of that table without the objects: `Some(true)` means
    /// the kernel refused the objects (`offload_install_failed`).
    pub probe: Option<bool>,
}

/// Offload's runtime in the State (design note 11 D5 to D7): the kernel
/// read at startup, the suspension state, the retirement scheduler and the
/// last plan.
#[derive(Debug)]
pub struct Runtime {
    pub kernel: Option<Release>,
    pub state: state::Offload,
    pub retire: retire::Retirements,
    /// The retirement storm's counts (D11).
    pub storm: storm::Storm,
    /// The last plan: each configured interface's eligibility (FR-OFL-3).
    pub plan: Option<Plan>,
    /// A replacement carrying the objects completed since the start: the
    /// first one is the start's retirement (FR-OFL-5 `startup`, CG-F6).
    pub started: bool,
    /// The neighbour and forwarding-database cache (FR-OFL-5, owner O2),
    /// and whether a dump of the watched devices completed since the
    /// subscription started: until then no object is installed (Codex
    /// PK11A-R19).
    pub neigh: neigh::Cache,
    pub neigh_synced: bool,
    /// The scope of the ruleset scanner's last verdict: until a first one
    /// no object is installed, so that a start with an incompatible ruleset
    /// never installs them (design note 11 D8), and a verdict for another
    /// scope is taken again before admitting (Codex PK11B-T46).
    pub scanned: Option<scan::Scope>,
    /// The devices the subscription watches (Codex PK11A-R23, Fable
    /// PK11A-F29), and the subscription itself, running only while offload
    /// can be active (security review 11a 3b2, I3), with the count of those
    /// started.
    pub neigh_watched: BTreeSet<u32>,
    pub neigh_task: Option<crate::netlink::neigh::Handle>,
    pub neigh_generation: u64,
    /// The device `offload_neighbour_overflow` names, while reported.
    pub neigh_overflow: Option<String>,
    /// The traffic-control subscription (FR-OFL-7, owner O7), running with
    /// the neighbours' on the same devices, the count of those started,
    /// the devices it watches, and whether a reading covered them all:
    /// until then no object is installed, as for the scanner's scope
    /// (Codex PK11B-T46).
    pub tc_task: Option<crate::netlink::tc::Handle>,
    pub tc_generation: u64,
    pub tc_watched: BTreeSet<u32>,
    pub tc_synced: bool,
    /// Each watched device's last complete reading, and the error of a
    /// later one that failed: a failure adds "inspection incomplete"
    /// without clearing what the device showed (Codex PK11B-T58).
    pub tc_read: BTreeMap<u32, Vec<crate::netlink::tc::Classifier>>,
    pub tc_failed: BTreeMap<u32, String>,
    /// The IPsec subscription (FR-OFL-5), running with the neighbours',
    /// the count of those started, and whether it answered (subscribed, or
    /// nothing to follow): until then no object is installed, so that a
    /// policy installed meanwhile cannot leave stale evidence.
    pub xfrm_task: Option<crate::netlink::xfrm::Handle>,
    pub xfrm_generation: u64,
    pub xfrm_ready: bool,
    /// Whether the running subscription found no IPsec netlink interface,
    /// and whether the older PF_KEY interface was present at the last read
    /// of offload's inputs: both make `offload_ipsec_unfollowed` (night
    /// decision 28).
    pub xfrm_unavailable: bool,
    pub pfkey: bool,
    /// PolyWAN's own failures (FR-OFL-9, design note 11 D9): whether the
    /// kernel may hold the offload objects (a change carrying them was
    /// dispatched since the last removal verified by reading back); whether
    /// the last retirement failed, so that the next is its retry; whether
    /// a removal is owed at once (a replacement without the objects whose
    /// read-back did not verify their absence), or failed
    /// (`offload_removal_failed`); and whether the full reconciliation
    /// that may end `offload_retirement_failed` completed, its first pass
    /// with nothing to repair ending it.
    pub may_hold: bool,
    /// On a kernel whose flush is conditional, a flowtable PolyWAN deleted
    /// may still be under destruction (no barrier committed since): the
    /// next change carrying the objects runs with the barrier (Codex
    /// PK11B-T16).
    pub unfenced: bool,
    /// The next application carrying the objects (a replacement, or the
    /// objects alone) is the retry of a failed retirement whose second
    /// transaction failed: it counts as that retirement's retry (FR-OFL-9,
    /// Codex PK11B-T17).
    pub retry_by_replacement: bool,
    /// Objects a previous run left that the start could not remove: until
    /// they are, a pass makes only the withdrawals FR-HEALTH-5 requires
    /// (IMPL-7: their removal comes before any other mutation; owner,
    /// 2026-10-30, after Codex PK11A-R36, R42).
    pub left_at_start: bool,
    /// The kind of the last failed retirement (`true`: a replacement
    /// carrying the objects), whose retry the next of that kind is: each
    /// kind gets its own (Fable PK11A-F37). Any successful retirement and
    /// a verified absence of the objects end it (Codex PK11A-R47).
    pub retry: Option<bool>,
    /// Why the planned table leaves the objects out for now (FR-OFL-9).
    pub withheld: Option<Withheld>,
    /// The inventory of the offload objects the kernel holds, installed
    /// or left inert by a removal by name, since the last whole
    /// replacement (`nft::Table::offload_inventory`, Codex PK11B-T82):
    /// what a change of the objects alone deletes before creating the new
    /// ones. `None` when unknown, and then such a change replaces the
    /// table.
    pub installed: Option<std::sync::Arc<nft::Table>>,
    /// The configuration's generation for that sequence: a reload's commit
    /// starts a new one, and an application dispatched before it no longer
    /// updates it (Codex PK11A-R50).
    pub epoch: u64,
    pub removal_owed: bool,
    pub removal_failed: bool,
    pub failed_check: bool,
    /// The UDP stream timeout and the flowtable's UDP timeout last read
    /// (seconds, PolyWAN's namespace), on a kernel before 6.14 only (night
    /// decision 22).
    pub udp_timeouts: Option<(u64, u64)>,
    /// The evidence sets' failed updates (FR-OFL-4), the last sample of
    /// their occupancy and of the flowtable's connections, when the last
    /// one began, and the sample in flight with the count of changes that
    /// re-create or delete the sets when it began: one spanning such a
    /// change is discarded.
    pub failures: evidence::Failures,
    pub sample: Option<evidence::Sample>,
    pub sample_began: Option<tokio::time::Instant>,
    pub sample_flight: Option<(u64, u64)>,
    pub sets_changes: u64,
    /// The applied flowtable's evidence sets, built once per inputs and
    /// families.
    pub evidence_sets: evidence::SetCache,
    /// The system's inputs read off the State's thread (IMPL-4, [`read`]):
    /// FR-OFL-3's PPP inputs (owner O6), the pppd finding of each
    /// configured interface that is a PPP device and the devices
    /// `/proc/net/pppoe` lists, with the offsets between the wall and boot
    /// clocks the pppd reader compares with; and night decision 22's UDP
    /// timeouts. PPP devices go by name and index, so that a device created
    /// again under the same name is read again (Codex PK11A-R37). Read
    /// again when due (startup, full reconciliations, a link or address
    /// change of a PPP device) or when a configured PPP device has no
    /// finding yet, one read at a time; whether one completed.
    pub pppd: BTreeMap<PppDevice, ppp::Finding>,
    pub pppoe_sessions: BTreeSet<String>,
    pub ppp_clock: pppd::Clock,
    pub read_due: bool,
    pub read_flight: Option<ReadFlight>,
    pub read_once: bool,
    /// The PPP devices' identifications last logged, by name.
    pub ppp_logged: BTreeMap<String, PppIdentity>,
}

/// A configured interface that is a PPP device: its name and index.
pub type PppDevice = (String, u32);

/// The read of offload's inputs in flight: its sequence number, the PPP
/// devices it reads, and whether the State took an answer already (the
/// read outlived [`READ_DEADLINE`]: its devices were left unidentified).
#[derive(Clone, Debug)]
pub struct ReadFlight {
    pub seq: u64,
    pub asked: BTreeSet<PppDevice>,
    pub answered: bool,
}

/// How long a read of offload's inputs may take before its PPP devices
/// count as unidentified (a user database or home directory that does not
/// answer, Codex PK11A-R38); no other read starts until it ends.
pub const READ_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// What [`read`] found.
#[derive(Clone, Debug)]
pub struct Read {
    pub pppd: BTreeMap<PppDevice, ppp::Finding>,
    pub sessions: BTreeSet<String>,
    pub clock: pppd::Clock,
    pub udp_timeouts: Option<(u64, u64)>,
    /// Whether `/proc/net/pfkey` exists (night decision 28).
    pub pfkey: bool,
}

/// Reads offload's inputs from the system (blocking: small files of
/// `/proc`, `/run` and `/etc/ppp`, the user database, the clock record's
/// write): the pppd finding of each PPP device of `configured`, whose
/// lower devices are plain Ethernet when in `ether`, the PPPoE sessions'
/// devices when there are any, the clock offsets observed into `clock`,
/// the UDP timeouts on `kernel`, and whether PF_KEY is present.
pub fn read(
    configured: BTreeSet<PppDevice>,
    ether: BTreeSet<String>,
    mut clock: pppd::Clock,
    kernel: Option<Release>,
) -> Read {
    clock.observe();
    let sessions = if configured.is_empty() {
        BTreeSet::new()
    } else {
        ppp::read_session_devices().unwrap_or_default()
    };
    let paths = pppd::Paths::system();
    let is_ether = |n: &str| ether.contains(n);
    let pppd = configured
        .into_iter()
        .map(|d| {
            let finding = pppd::read(&paths, &d.0, &is_ether, &clock);
            (d, finding)
        })
        .collect();
    Read {
        pppd,
        sessions,
        clock,
        udp_timeouts: udp_timeouts(kernel.as_ref(), netfilter_sysctl),
        pfkey: crate::netlink::xfrm::pfkey_present(),
    }
}

/// A configuration's PPP devices identified once (FR-OFL-3), as the daemon
/// identifies them, with the PPPoE sessions' devices: for the checks that
/// run outside the daemon's own reading (startup, online `check-config`,
/// a reload's proposed configuration).
#[derive(Clone, Debug, Default)]
pub struct PppOnce {
    pub ppp: BTreeMap<String, PppIdentity>,
    pub sessions: BTreeSet<String>,
}

impl PppOnce {
    /// The PPP devices of `cfg` among `links`, read once with `clock`'s
    /// offsets (never recorded) and NetworkManager's findings
    /// (`network_manager`, asked only when there is a PPP device to
    /// identify); nothing is read without one.
    pub async fn read<F>(
        cfg: &Resolved,
        identification: &Identification,
        links: &BTreeMap<u32, ObservedLink>,
        clock: pppd::Clock,
        network_manager: F,
    ) -> PppOnce
    where
        F: std::future::Future<Output = Option<BTreeMap<String, ppp::Finding>>>,
    {
        let names = nft::Snapshot::of(cfg, identification);
        let configured = Runtime::ppp_configured(&names, links);
        if configured.is_empty() {
            return PppOnce::default();
        }
        let kernel = Release::running();
        let mut rt = Runtime::new(kernel.clone());
        let nm = network_manager.await;
        let ether = links
            .values()
            .filter(|l| l.stack.ether)
            .map(|l| l.name.clone())
            .collect();
        let (asked, clock) = (configured.clone(), clock.unrecorded());
        let found = tokio::time::timeout(
            READ_DEADLINE,
            tokio::task::spawn_blocking(move || read(asked, ether, clock, kernel)),
        )
        .await;
        match found {
            Ok(Ok(r)) => rt.take_read(r),
            _ => rt.read_failed(configured.clone()),
        }
        PppOnce {
            ppp: rt.ppp_identities(&configured, nm.as_ref()),
            sessions: rt.pppoe_sessions,
        }
    }

    /// The eligibility's inputs on `links` and `bridge_vlans`.
    pub fn inputs<'a>(
        &'a self,
        links: &'a BTreeMap<u32, ObservedLink>,
        bridge_vlans: &'a BTreeMap<u32, crate::netlink::msg::BridgeVlans>,
    ) -> Inputs<'a> {
        Inputs {
            links,
            ppp: &self.ppp,
            pppoe_devices: &self.sessions,
            bridge_vlans,
        }
    }
}

impl Runtime {
    pub fn new(kernel: Option<Release>) -> Runtime {
        // A previous run's objects, removed by the start or by
        // `remove-offload`, may still be under destruction on a kernel
        // whose flush is conditional: the first installation keeps the
        // barrier (Codex PK11B-T23).
        let unfenced = kernel.as_ref().is_none_or(Release::conditional_flush);
        Runtime {
            kernel,
            state: state::Offload::default(),
            retire: retire::Retirements::default(),
            storm: storm::Storm::default(),
            plan: None,
            started: false,
            neigh: neigh::Cache::default(),
            neigh_synced: false,
            scanned: None,
            neigh_watched: BTreeSet::new(),
            neigh_task: None,
            neigh_generation: 0,
            tc_task: None,
            tc_generation: 0,
            tc_watched: BTreeSet::new(),
            tc_synced: false,
            tc_read: BTreeMap::new(),
            tc_failed: BTreeMap::new(),
            xfrm_task: None,
            xfrm_generation: 0,
            xfrm_ready: false,
            xfrm_unavailable: false,
            pfkey: false,
            neigh_overflow: None,
            may_hold: false,
            unfenced,
            retry_by_replacement: false,
            left_at_start: false,
            retry: None,
            withheld: None,
            installed: None,
            epoch: 0,
            removal_owed: false,
            removal_failed: false,
            failed_check: false,
            udp_timeouts: None,
            failures: evidence::Failures::default(),
            sample: None,
            sample_began: None,
            sample_flight: None,
            sets_changes: 0,
            evidence_sets: evidence::SetCache::default(),
            pppd: BTreeMap::new(),
            pppoe_sessions: BTreeSet::new(),
            ppp_clock: pppd::Clock::default(),
            read_due: true,
            read_flight: None,
            read_once: false,
            ppp_logged: BTreeMap::new(),
        }
    }

    /// The configured interfaces that are PPP devices, under the
    /// generator's `names`.
    pub fn ppp_configured(names: &nft::Snapshot, links: &BTreeMap<u32, ObservedLink>) -> BTreeSet<PppDevice> {
        let configured: BTreeSet<&String> = names.uplinks.values().chain(names.downlinks.values()).collect();
        links
            .values()
            .filter(|l| l.ppp && configured.contains(&l.name))
            .map(|l| (l.name.clone(), l.index))
            .collect()
    }

    /// Whether the plan must wait for a read: none completed yet, or a
    /// configured PPP device has no pppd finding.
    pub fn read_pending(&self, configured: &BTreeSet<PppDevice>) -> bool {
        !self.read_once || configured.iter().any(|d| !self.pppd.contains_key(d))
    }

    /// A read failed or outlived [`READ_DEADLINE`]: the PPP devices it
    /// read are unidentified until the next one; the rest stays.
    pub fn read_failed(&mut self, asked: BTreeSet<PppDevice>) {
        let read = Read {
            pppd: asked.into_iter().map(|d| (d, ppp::Finding::Unknown)).collect(),
            sessions: self.pppoe_sessions.clone(),
            clock: self.ppp_clock.clone(),
            udp_timeouts: self.udp_timeouts,
            pfkey: self.pfkey,
        };
        self.take_read(read);
    }

    /// A read's results.
    pub fn take_read(&mut self, read: Read) {
        self.pppd = read.pppd;
        self.pppoe_sessions = read.sessions;
        self.ppp_clock = read.clock;
        self.read_once = true;
    }

    /// Logs each PPP device's identification that changed since the last
    /// one logged (which source told, for troubleshooting); forgets the
    /// devices no longer configured. Whether any identification changed.
    pub fn log_ppp_identities(&mut self, ppp: &BTreeMap<String, PppIdentity>) -> bool {
        for (device, identity) in ppp {
            if self.ppp_logged.get(device) != Some(identity) {
                tracing::info!("{device}: {identity}");
            }
        }
        let changed = self.ppp_logged != *ppp;
        self.ppp_logged.clone_from(ppp);
        changed
    }

    /// FR-OFL-3's identification of the `configured` PPP devices, from
    /// NetworkManager's findings (`network_manager`, by interface) and
    /// pppd's last read.
    pub fn ppp_identities(
        &self,
        configured: &BTreeSet<PppDevice>,
        network_manager: Option<&BTreeMap<String, ppp::Finding>>,
    ) -> BTreeMap<String, PppIdentity> {
        configured
            .iter()
            .map(|device| {
                let nm = network_manager
                    .and_then(|m| m.get(&device.0))
                    .unwrap_or(&ppp::Finding::Unknown);
                let pppd = self.pppd.get(device).unwrap_or(&ppp::Finding::Unknown);
                (device.0.clone(), ppp::identify(nm, pppd, &self.pppoe_sessions))
            })
            .collect()
    }

    /// The objects the table should carry on `cfg` and the observed system
    /// (the plan with the suspended bridges left out; `None` while
    /// inactive or suspended as a whole, FR-OFL-7), and the state's
    /// transition since its last report, if any. While offload could be
    /// active but the neighbour subscription's first dump is `pending`,
    /// there are no objects and nothing is reported yet (Codex PK11A-R19,
    /// R28).
    pub fn objects(
        &mut self,
        cfg: &Resolved,
        names: &nft::Snapshot,
        inputs: &Inputs,
        pending: bool,
    ) -> (Option<nft::OffloadPlan>, Option<state::Transition>) {
        let mode = cfg.routing.flow_offload;
        let suspended = self.state.suspended_interfaces(mode);
        let plan = plan(cfg, names, self.kernel.as_ref(), inputs, &suspended);
        if pending && plan.inactive.is_none() {
            self.plan = Some(plan);
            return (None, None);
        }
        let objects = plan
            .objects
            .clone()
            .filter(|_| self.withheld.is_none() && self.state.wants_objects(mode, plan.inactive.as_ref()));
        let transition = self.state.refresh(mode, plan.inactive.as_ref(), self.removal_failed);
        self.plan = Some(plan);
        (objects, transition)
    }

    /// FR-OFL-9's sequence at the completion of an application of `table`
    /// dispatched in `epoch` (`replace`: a whole replacement, `objects`:
    /// carrying the offload objects, `retirement`: counted as one), which
    /// succeeded when `ok`. An application dispatched before the current
    /// epoch leaves the sequence alone, its outcome going the core's way
    /// (Codex PK11A-R50). A
    /// failed retirement is retried once at once; a second failure of a
    /// replacement carrying the objects withholds them, and the same table
    /// without them tells whether the kernel refused the objects or the
    /// table (owner, 2026-10-31; design note 11, security M2 of 3a).
    pub fn sequence(
        &mut self,
        epoch: u64,
        table: &std::sync::Arc<nft::Table>,
        replace: bool,
        objects: bool,
        retirement: bool,
        ok: bool,
    ) -> Sequence {
        let mut s = Sequence::default();
        if epoch != self.epoch {
            return s;
        }
        // Only the refused table's own fallback is attributed (Codex
        // PK11A-R46), by structure: the runtime sets' elements drift on
        // their own; a table that fails without the objects keeps them out
        // of its retries until one applies (Fable PK11A-F41).
        if replace && !objects {
            if let Some(Withheld::Probe(failed)) = self.withheld.take()
                && failed.without_offload().same_structure(&table.without_offload())
            {
                s.probe = Some(ok);
            }
            match ok {
                // The kernel holds no objects: nothing to retry (Codex
                // PK11A-R47).
                true => {
                    self.retry = None;
                    self.retry_by_replacement = false;
                }
                false => self.withheld = Some(Withheld::TableFailed),
            }
        }
        if retirement {
            // A replacement that retries a retirement counts as the
            // retirement (Codex PK11B-T17), as does a change of the
            // objects alone, which consumes the mark too.
            let by_replacement = objects && std::mem::take(&mut self.retry_by_replacement);
            let kind = replace && !by_replacement;
            // Any successful retirement ends the retry (Fable PK11A-F34);
            // each kind has its own (PK11A-F37).
            s.retry = !ok && self.retry != Some(kind);
            self.retry = s.retry.then_some(kind);
            s.withhold = !ok && !s.retry && kind;
            s.suspend = !ok && !s.retry && !kind;
            // Set here, never cleared: only the fallback consumes it
            // (PK11A-F38).
            if s.withhold {
                self.withheld = Some(Withheld::Probe(std::sync::Arc::clone(table)));
            }
        }
        s
    }

    /// A new configuration restarts FR-OFL-9's sequence: no earlier failure
    /// counts for its table (Fable PK11A-F40, Codex PK11A-R50).
    pub fn restart_sequence(&mut self) {
        self.withheld = None;
        self.retry = None;
        self.retry_by_replacement = false;
        self.epoch += 1;
    }
}

/// The margin of night decision 22 (FR-OFL-5, FR-OFL-7): on a kernel before
/// 6.14 every retirement leaves an accelerated UDP connection's conntrack
/// entry the stream timeout minus the flowtable's UDP timeout to live;
/// below this, a silence of a call, a game or a tunnel can end it.
pub const UDP_TIMEOUT_MARGIN: u64 = 60;

/// The two timeouts of night decision 22 on `kernel`: read from `read` (a
/// sysctl's name below `net/netfilter` to its value) only before 6.14,
/// where the kernel shortens the entries; `None` from 6.14 or when either
/// cannot be read.
pub fn udp_timeouts(kernel: Option<&Release>, read: impl Fn(&str) -> Option<u64>) -> Option<(u64, u64)> {
    kernel.filter(|k| k.version < (6, 14, 0))?;
    Some((
        read("nf_conntrack_udp_timeout_stream")?,
        read("nf_flowtable_udp_timeout")?,
    ))
}

/// Whether the timeouts leave less than [`UDP_TIMEOUT_MARGIN`].
pub fn udp_timeouts_short((stream, flowtable): (u64, u64)) -> bool {
    stream < flowtable + UDP_TIMEOUT_MARGIN
}

/// Reads a sysctl below `/proc/sys/net/netfilter`.
pub fn netfilter_sysctl(name: &str) -> Option<u64> {
    crate::sysctl::read(&format!("net/netfilter/{name}")).ok()?.parse().ok()
}

/// Whether a link notification of a device in a listed stack retires
/// (FR-OFL-5): its operational state, master, MTU, link-layer address or
/// name changed, or a bridge's VLAN filtering, VLAN protocol or default
/// VLAN (they change the VLAN its frames carry, which an accelerated
/// connection's path keeps); not its promiscuity (S8b Q5) nor anything
/// else.
pub fn link_retires(old: &crate::netlink::msg::ObservedLink, new: &crate::netlink::msg::ObservedLink) -> bool {
    let (o, n) = (&old.stack, &new.stack);
    old.name != new.name
        || old.mtu != new.mtu
        || o.operstate != n.operstate
        || o.master != n.master
        || o.address != n.address
        || (o.vlan_filtering, o.vlan_protocol, o.vlan_default_pvid)
            != (n.vlan_filtering, n.vlan_protocol, n.vlan_default_pvid)
}

/// Whether a resynchronisation's dump shows other routes, rules or
/// nexthop objects than the view had (FR-OFL-5's re-reads, design note 11
/// F15): every fact of a route that a forwarding decision reads, its
/// remaining lifetime excepted (a countdown or a refresh decides nothing;
/// a route that expires is gone from the dump).
pub fn routing_differs(old: &crate::system::System, new: &crate::system::System) -> bool {
    old.nexthops != new.nexthops
        || rules(&old.rules) != rules(&new.rules)
        || routes(old.routes.iter()) != routes(new.routes.iter())
}

/// The rules as [`routing_differs`] compares them: their messages, in a
/// stable order.
pub fn rules(rules: &[crate::netlink::msg::ObservedRule]) -> Vec<netlink_packet_route::rule::RuleMessage> {
    let mut v: Vec<_> = rules.iter().map(|r| r.message.clone()).collect();
    v.sort_by_cached_key(|m| format!("{m:?}"));
    v
}

/// What a route is for [`routing_differs`] and [`table_routes`]: its key,
/// next hops, nexthop object, source, type, IPv6 router preference and
/// whether it has a lifetime (Codex PK11A-R14), not the lifetime left.
type RouteFacts = (
    crate::system::RouteKey,
    Vec<crate::netlink::msg::ObservedHop>,
    Option<u32>,
    Option<std::net::IpAddr>,
    netlink_packet_route::route::RouteType,
    i8,
    bool,
);

fn routes<'a>(
    it: impl Iterator<Item = (&'a crate::system::RouteKey, &'a crate::netlink::msg::ObservedRoute)>,
) -> Vec<RouteFacts> {
    it.map(|(k, r)| {
        (
            *k,
            r.nexthops.clone(),
            r.nexthop_id,
            r.source,
            r.kind,
            r.preference,
            r.expires_at.is_some(),
        )
    })
    .collect()
}

/// The routes of one table as [`routing_differs`] compares them: a
/// re-read's difference retires (FR-OFL-5).
pub fn table_routes(system: &crate::system::System, family: crate::model::Family, table: u32) -> Vec<RouteFacts> {
    routes(system.table_routes(family, table))
}

#[cfg(test)]
mod tests;
