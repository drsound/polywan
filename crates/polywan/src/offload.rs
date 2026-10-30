//! PolyWAN's software flow offload (SPEC.md §4.8.1, design note 11): which
//! configured interfaces are eligible (FR-OFL-3, [`eligible`]), whether
//! offload can be active at all (FR-OFL-1, PLAT-6's kernel floor,
//! [`kernel`]), and the plan of the offload objects the generator installs
//! (FR-OFL-2, [`nft::OffloadPlan`]).

pub mod eligible;
pub mod kernel;
pub mod ppp;

use std::collections::BTreeSet;

use crate::config::{FirewallMode, FlowOffload, Resolved};
use crate::model::UplinkId;
use crate::nft::{self, End};

use eligible::{Eligibility, Inputs, Reason, Unsupported};
use kernel::Release;

/// Why offload is inactive (FR-API-6's reasons; owner O4 for `kernel`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inactive {
    /// `routing.flow_offload = "off"`.
    Off,
    /// External firewall mode (FR-FW-2).
    ExternalMode,
    /// Host mode: nothing is forwarded (FR-CFG-11).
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
/// first, which the user can change at once (night decision 21's
/// recommendation, pending the owner).
fn inactive(cfg: &Resolved, kernel: Option<&Release>) -> Option<Inactive> {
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
/// interfaces as the ends the admission pairs.
pub fn plan(cfg: &Resolved, kernel: Option<&Release>, inputs: &Inputs) -> Plan {
    // Interfaces are unique across uplinks and downlinks (FR-CFG-12).
    let mut interfaces = Vec::new();
    for u in &cfg.uplinks {
        interfaces.push(Interface {
            name: u.interface.clone(),
            uplink: Some((u.name.clone(), u.id)),
            eligibility: inputs.eligibility(&u.interface, u.offload),
        });
    }
    for d in &cfg.config.downlinks {
        if let Some(name) = d.identity.interface() {
            interfaces.push(Interface {
                name: name.to_owned(),
                uplink: None,
                eligibility: inputs.eligibility(name, d.offload),
            });
        }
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
            if collisions.contains(i.name.as_str()) {
                // Never an end for a name two interfaces claim (FR-CFG-12
                // refuses it today; package 12's permanent addresses).
                continue;
            }
            plan.devices.extend(stack.iter().cloned());
            let end = match &i.uplink {
                Some((_, id)) => End::Uplink(BTreeSet::from([*id])),
                None => End::Downlink,
            };
            plan.ends.insert(i.name.clone(), end);
        }
        (!plan.pairs().is_empty()).then_some(plan)
    };
    Plan {
        inactive,
        interfaces,
        objects,
    }
}

#[cfg(test)]
mod tests;
