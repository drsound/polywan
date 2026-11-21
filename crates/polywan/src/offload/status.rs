//! Offload in the status (FR-API-6, design note 11 D12): the `offload`
//! section, each configured interface's eligibility for the rows of
//! `uplinks` and `downlinks` (FR-OFL-3), and the findings of offload's
//! state and reasons (FR-API-8), in the texts the owner approved
//! (`impl-2.1-notes/pkg11-texts.md`). The scanner's reasons (package 11b)
//! bring their own texts.

use std::collections::BTreeMap;

use crate::config::Resolved;
use crate::doc::finding::logged;
use crate::doc::{Code, Finding, Object, ObjectKind, Severity};
use crate::events::rfc3339;
use crate::status::{
    EvidenceSetStatus, FlowtableCounters, InterfaceOffload, LastRetirement, OffloadEvidence, OffloadReason,
    OffloadRetirements, OffloadStatus,
};

use super::eligible::Eligibility;
use super::{Inactive, Runtime};

/// What the status shows of offload.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Published {
    pub section: OffloadStatus,
    /// Per configured interface by name, while the engine runs.
    pub interfaces: BTreeMap<String, InterfaceOffload>,
    pub findings: Vec<Finding>,
}

/// The status of `rt` under `cfg`, with the flowtable the kernel was last
/// given, if any; `since` is when `offload_inactive` began.
pub fn published(rt: &Runtime, cfg: &Resolved, applied: Option<&crate::nft::Flowtable>, since: &str) -> Published {
    let mode = cfg.routing.flow_offload;
    let plan = rt.plan.as_ref();
    let inactive = match plan {
        Some(p) => p.inactive.clone(),
        None => super::inactive(cfg, rt.kernel.as_ref()),
    };
    let removal_failed = rt.removal_failed;
    let shown = rt.state.shown(mode, inactive.as_ref(), removal_failed);
    let reason = |(r, since): (&super::state::Reason, &String)| OffloadReason {
        code: r.code,
        interface: r.interface.clone(),
        since: since.clone(),
    };
    let reasons: Vec<OffloadReason> = rt.state.reasons().iter().map(reason).collect();
    let mut p = Published {
        section: OffloadStatus {
            state: shown.as_str(),
            reason: inactive.as_ref().map(Inactive::code),
            reasons: reasons.iter().cloned().collect(),
            retirements: retirements(rt),
            evidence: evidence(rt, applied),
            flowtable: flowtable(rt, applied),
        },
        ..Published::default()
    };
    for i in plan.map(|p| p.interfaces.as_slice()).unwrap_or_default() {
        let row = match &i.eligibility {
            Eligibility::Eligible(_) => InterfaceOffload {
                eligible: true,
                suspended: reasons
                    .iter()
                    .filter(|r| r.interface.as_deref() == Some(i.name.as_str()))
                    .cloned()
                    .collect(),
                ..InterfaceOffload::default()
            },
            Eligibility::NotEligible(why) => InterfaceOffload {
                eligible: false,
                reason: Some(why.code()),
                summary: Some(why.summary(&i.name)),
                detail: why.detail(),
                suspended: Vec::new(),
            },
        };
        p.interfaces.insert(i.name.clone(), row);
    }
    if let Some(i) = &inactive {
        let (summary, detail) = inactive_texts(i);
        p.findings.extend(logged(Finding::new(
            Code::OffloadInactive,
            Severity::Info,
            Object::new(ObjectKind::Offload, i.code()),
            summary,
            detail,
            since.to_owned(),
        )));
    }
    if removal_failed {
        p.findings.extend(logged(Finding::new(
            Code::OffloadRemovalFailed,
            Severity::Degraded,
            Object::new(ObjectKind::Offload, "offload"),
            "offload removal failed: guarantees unavailable",
            "PolyWAN retries by itself; if this lasts, look in the log for the nftables error and fix it. If it cannot be fixed while PolyWAN runs, stop PolyWAN: its stop, then the `polywan remove-offload` its service runs afterwards, try the removal again (while PolyWAN runs, `remove-offload` does nothing); `nft list flowtables` shows whether flowtable ofl_ft of table inet polywan is gone. Why: PolyWAN could not remove its flowtable, or could not verify by reading it back that it is gone, so connections accelerated before may still skip PolyWAN's line choice and kill switch.",
            since.to_owned(),
        )));
    }
    for r in &reasons {
        let Some((summary, detail)) = reason_texts(r, cfg, rt.udp_timeouts) else {
            continue;
        };
        let object = match &r.interface {
            Some(i) => Object::new(ObjectKind::Interface, i),
            None => Object::new(ObjectKind::Offload, "offload"),
        };
        p.findings.extend(logged(Finding::new(
            r.code,
            Severity::Warning,
            object,
            summary,
            detail,
            r.since.clone(),
        )));
    }
    p
}

/// The retirements of `rt` (FR-OFL-5, FR-MET-2).
fn retirements(rt: &Runtime) -> OffloadRetirements {
    let c = rt.retire.counts();
    OffloadRetirements {
        by_cause: c.by_cause.iter().map(|(k, v)| (k.as_str(), *v)).collect(),
        last: c.last.map(|(cause, at, succeeded)| LastRetirement {
            cause: cause.as_str(),
            at: rfc3339(at),
            succeeded,
        }),
        last_success: c.last_success.map(rfc3339),
    }
}

/// The evidence sets of the flowtable `applied` (FR-OFL-4), with the last
/// sample's occupancy.
fn evidence(rt: &Runtime, applied: Option<&crate::nft::Flowtable>) -> OffloadEvidence {
    let sample = rt.sample.as_ref();
    OffloadEvidence {
        failed_updates: rt.failures.total(),
        sampled: sample.filter(|_| applied.is_some()).map(|s| rfc3339(s.at)),
        sets: applied
            .map(|f| rt.evidence_sets.of(f))
            .unwrap_or_default()
            .iter()
            .map(|e| EvidenceSetStatus {
                elements: sample.and_then(|s| s.elements.get(&e.name).copied()),
                capacity: crate::nft::evidence_size(),
                failed_updates: rt.failures.of(&e.name),
                interface: e.input.clone(),
                family: e.family.key(),
                protocol: e.protocol.word(),
                direction: e.direction.word(),
            })
            .collect(),
    }
}

/// The connections the flowtable `applied` held at the last sample.
fn flowtable(rt: &Runtime, applied: Option<&crate::nft::Flowtable>) -> Option<FlowtableCounters> {
    applied?;
    let s = rt.sample.as_ref()?;
    let accounted = |n: fn(&crate::netlink::conntrack::Offloaded) -> u64| {
        s.offloaded.as_ref().filter(|_| s.accounting == Some(true)).map(n)
    };
    Some(FlowtableCounters {
        sampled: rfc3339(s.at),
        accounting: s.accounting,
        connections: s.offloaded.map(|o| o.connections),
        packets: accounted(|o| o.packets),
        bytes: accounted(|o| o.bytes),
    })
}

/// `offload_inactive`'s texts (PLAT-6 and owner O4 for `kernel`).
pub fn inactive_texts(i: &Inactive) -> (String, String) {
    match i {
        Inactive::Off => (
            "flow offload is off: flow_offload = \"off\"".to_owned(),
            "Set flow_offload = \"auto\" in [routing] to accelerate established forwarded connections.".to_owned(),
        ),
        Inactive::ExternalMode => (
            "flow offload is off in external firewall mode".to_owned(),
            "Use the managed firewall mode (firewall.mode = \"managed\") to use flow offload; everything else works as it is. Why: in external mode the administrator loads PolyWAN's table, and PolyWAN installs no flowtable.".to_owned(),
        ),
        Inactive::HostMode => (
            "flow offload is off: it accelerates only the traffic of declared downlinks, and there are none".to_owned(),
            "Declare the bridges of this machine's containers or virtual machines as [[downlink]] to accelerate their traffic; offload then starts by itself. Why: in host mode PolyWAN routes their traffic like the machine's own, but offload accelerates only connections of declared downlinks.".to_owned(),
        ),
        Inactive::Kernel(release) => {
            let summary = match release {
                Some(r) => format!("flow offload is off: Linux {r} lacks fixes it needs"),
                None => "flow offload is off: PolyWAN cannot read the kernel's release".to_owned(),
            };
            const WHY: &str = "Why: earlier kernels lack nf_tables fixes that PolyWAN's offload relies on, for returning connections to the normal path and for the expiring entries it keeps.";
            let detail = match release.as_ref().and_then(super::kernel::Release::floor) {
                Some((a, b, c)) => format!(
                    "Update the kernel to {a}.{b}.{c} or later, or to any release from 6.6, to use flow offload; everything else works as it is. {WHY}"
                ),
                None if release.as_ref().is_some_and(|r| (6, 2) <= (r.version.0, r.version.1) && r.version < (6, 5, 0)) => {
                    "Update the kernel to 6.6 or later to use flow offload; everything else works as it is. Why: no 6.2, 6.3 or 6.4 release has all the nf_tables fixes that PolyWAN's offload relies on, for returning connections to the normal path and for the expiring entries it keeps.".to_owned()
                }
                None => format!(
                    "Update the kernel to 6.6 or later to use flow offload; everything else works as it is. {WHY}"
                ),
            };
            (summary, detail)
        }
    }
}

/// `offload_udp_timeout`'s texts (night decision 22, approved by the owner):
/// `(stream, flowtable)` in seconds, `reconcile` the full reconciliation's
/// interval as written.
pub fn udp_timeout_texts(
    mode: crate::config::FlowOffload,
    (stream, flowtable): (u64, u64),
    reconcile: &str,
) -> (String, String) {
    let left = stream.saturating_sub(flowtable);
    let what = format!(
        "UDP connections keep only {left} s of silence after each offload refresh (UDP stream timeout {stream} s, offload's UDP timeout {flowtable} s)"
    );
    let on = mode == crate::config::FlowOffload::On;
    let summary = if on {
        what
    } else {
        format!(
            "flow offload is suspended: UDP connections would keep only {left} s of silence after each offload refresh (UDP stream timeout {stream} s, offload's UDP timeout {flowtable} s)"
        )
    };
    let mut detail = format!(
        "Restore the kernel's defaults (`net.netfilter.nf_conntrack_udp_timeout_stream = 120`, `net.netfilter.nf_flowtable_udp_timeout = 30`) or keep the first at least {} s above the second, for example in a file of /etc/sysctl.d; PolyWAN notices the change at its next full check, within {reconcile}. Why: on Linux before 6.14, each time PolyWAN returns accelerated connections to the normal path, the kernel lets an accelerated UDP connection's conntrack entry live only for the difference of the two settings; a connection silent longer than that loses its entry, and its next packet starts a new one with a new address translation, so calls, games and tunnels can drop.",
        super::UDP_TIMEOUT_MARGIN
    );
    if on {
        detail.push_str(" With flow_offload = \"on\" PolyWAN keeps offload active anyway; set it to \"auto\" to suspend offload while the settings are like this.");
    }
    (summary, detail)
}

/// `offload_ipsec_unfollowed`'s texts (night decision 28), `reconcile` the
/// full reconciliation's interval as written.
pub fn ipsec_unfollowed_texts(reconcile: &str) -> (String, String) {
    (
        "flow offload cannot notice IPsec tunnels set up through PF_KEY: a connection accelerated before such a tunnel comes up can stay in cleartext".to_owned(),
        format!(
            "If IPsec on this machine is set up through PF_KEY (racoon, strongSwan's kernel-pfkey plugin), make the kernel's xfrm_user module available (`modprobe xfrm_user`, or install the package that has it) and restart PolyWAN, or set flow_offload = \"off\". If nothing uses PF_KEY, unload it (`modprobe -r af_key`): the warning ends at the next full check, within {reconcile}. Why: PolyWAN learns that an IPsec tunnel comes up from the kernel's IPsec netlink interface, which this kernel lacks, while its older PF_KEY interface is loaded; a connection accelerated before a tunnel set up through PF_KEY comes up keeps its cleartext path until offload's next refresh or until it ends. New connections are protected in every case."
        ),
    )
}

/// The texts of a reason's finding, for PolyWAN's own reasons (FR-OFL-5,
/// FR-OFL-9); `None` for a reason with a finding of its own elsewhere
/// (`foreign_flowtable`, `ownership_conflict`).
// The approved texts below write these numbers out ("16 384 addresses",
// "after 5 minutes").
const _: () = assert!(super::neigh::CAPACITY == 16_384 && super::evidence::PRESSURE_CLEAR_MS == 300_000);

fn reason_texts(r: &OffloadReason, cfg: &Resolved, udp: Option<(u64, u64)>) -> Option<(String, String)> {
    let reconcile = crate::duration::format(cfg.routing.reconcile_interval);
    Some(match r.code {
        Code::OffloadRetirementFailed => (
            "flow offload is suspended: returning accelerated connections to the normal path failed twice".to_owned(),
            format!(
                "Look in the log for the nftables error; offload resumes by itself at the next full check that finds PolyWAN's table consistent, within {reconcile}. Why: while accelerated connections cannot be returned to the normal path, they could keep a line or a filter that no longer applies."
            ),
        ),
        Code::OffloadInstallFailed => (
            "flow offload is suspended: the kernel refused PolyWAN's offload objects".to_owned(),
            format!(
                "Look in the log for the nftables error; offload tries again by itself at the next full check, within {reconcile}; everything else works as it is. Why: PolyWAN's table with the offload objects was refused twice, and without them it applied, so PolyWAN keeps it without them rather than hold back the kill switch and routing."
            ),
        ),
        // D11 (owner, 2026-11-02; texts awaiting the owner's approval).
        Code::OffloadRetirementStorm => (
            if cfg.routing.flow_offload == crate::config::FlowOffload::On {
                "accelerated connections were returned to the normal path more than 60 times in 30 s, which costs more than offload saves".to_owned()
            } else {
                "flow offload is suspended: accelerated connections were returned to the normal path more than 60 times in 30 s".to_owned()
            },
            "Look in the status (offload.retirements) for the cause that keeps recurring, usually routes or rules that another program changes again and again, nftables changes, or devices whose addresses move, and stop it from repeating. Why: each return sends every accelerated connection through the normal path again before it is accelerated anew; more than about two per second costs more processor time than offload saves. Offload resumes by itself after a minute with at most 6 returns.".to_owned(),
        ),
        Code::OffloadResync => (
            "flow offload is suspended while PolyWAN reads the system again after lost notifications".to_owned(),
            "Nothing to do: offload resumes once the reading completes. Why: the kernel dropped notifications that tell PolyWAN when to return accelerated connections to the normal path.".to_owned(),
        ),
        Code::OffloadUdpTimeout => udp_timeout_texts(cfg.routing.flow_offload, udp?, &reconcile),
        Code::OffloadIpsecUnfollowed => ipsec_unfollowed_texts(&reconcile),
        Code::OffloadEvidencePressure => (
            "flow offload cannot record every new connection: some stay unaccelerated".to_owned(),
            format!(
                "Nothing to do if it is brief: those connections work normally, only without acceleration. If it lasts, look in the status (offload.evidence) for the interface whose sets are full, usually many short connections from one device (a scan or a flood). Why: offload accelerates a connection only after recording that its packets passed in both directions, in sets of {} entries per interface, family, protocol and direction; a full set refuses new records. The warning ends after 5 minutes without refusals.",
                crate::nft::EVIDENCE_SIZE
            ),
        ),
        Code::OffloadNeighbourOverflow => {
            let device = r.interface.as_deref().unwrap_or("a device");
            (
                format!("{device} has more addresses than offload can follow: each new one returns accelerated connections to the normal path"),
                format!(
                    "Look for a device that sends from many MAC addresses (a faulty or hostile device), limit the addresses the bridge learns (`ip link set {device} type bridge fdb_max_learned 4096`, Linux 6.8 or later), or set `offload = false` on this interface. Why: PolyWAN remembers up to 16 384 addresses of each kind to notice a client that moves; beyond that it treats every address it forgot as possibly moved and returns accelerated connections to the normal path each time, and with flow_offload = \"auto\" a storm of these suspends offload."
                ),
            )
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::offload::kernel::Release;

    /// The kernel's texts name the release, the floor of its series or
    /// 6.6 (owner O4, `pkg11-texts.md`).
    #[test]
    fn the_udp_timeout_texts_follow_the_mode() {
        use crate::config::FlowOffload;
        let (s, d) = udp_timeout_texts(FlowOffload::Auto, (60, 30), "1m");
        assert_eq!(
            s,
            "flow offload is suspended: UDP connections would keep only 30 s of silence after each offload refresh (UDP stream timeout 60 s, offload's UDP timeout 30 s)"
        );
        assert!(d.contains("within 1m.") && !d.contains("keeps offload active anyway"));
        let (s, d) = udp_timeout_texts(FlowOffload::On, (20, 30), "1m");
        assert!(s.starts_with("UDP connections keep only 0 s of silence"), "{s}");
        assert!(d.ends_with("set it to \"auto\" to suspend offload while the settings are like this."));
    }

    #[test]
    fn the_kernel_texts_name_the_remedy() {
        let release = |v, name: &str| {
            Some(Release {
                version: v,
                name: name.into(),
            })
        };
        let (s, d) = inactive_texts(&Inactive::Kernel(release((6, 1, 27), "6.1.0-9-amd64")));
        assert_eq!(
            s,
            "flow offload is off: Linux 6.1.27 (6.1.0-9-amd64) lacks fixes it needs"
        );
        assert!(d.starts_with("Update the kernel to 6.1.56 or later, or to any release from 6.6, to use flow offload"));
        let (_, d) = inactive_texts(&Inactive::Kernel(release((6, 3, 1), "6.3.1")));
        assert!(d.starts_with("Update the kernel to 6.6 or later") && d.contains("no 6.2, 6.3 or 6.4 release"));
        let (s, _) = inactive_texts(&Inactive::Kernel(None));
        assert!(s.contains("cannot read"));
    }

    /// Before its first plan, offload is inactive with the reason the
    /// configuration and the kernel give; every reason with a text of its own gives a
    /// finding that the registry accepts.
    #[test]
    fn the_section_and_its_findings() {
        let cfg = crate::config::resolved(
            "[routing]\nflow_offload = \"on\"\n[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\n[uplink.ipv4]\n",
        );
        let p = published(&Runtime::new(None), &cfg, None, "t");
        assert_eq!((p.section.state, p.section.reason), ("inactive", Some("kernel")));
        assert_eq!(p.findings.len(), 1);
        crate::doc::testing::expect_code(&p.findings, Code::OffloadInactive);
        let mut rt = Runtime::new(Some(Release {
            version: (6, 12, 0),
            name: "6.12.0".into(),
        }));
        rt.state
            .set(super::super::state::Reason::global(Code::OffloadResync), true, "t1");
        rt.state.set(
            super::super::state::Reason {
                code: Code::OffloadNeighbourOverflow,
                interface: Some("lan".into()),
            },
            true,
            "t2",
        );
        rt.removal_failed = true;
        let p = published(&rt, &cfg, None, "t");
        assert_eq!(p.section.state, "removal_failed");
        assert_eq!(p.section.reasons.len(), 2);
        crate::doc::testing::expect_code(&p.findings, Code::OffloadNeighbourOverflow);
        let codes: Vec<Code> = p.findings.iter().map(Finding::code).collect();
        assert_eq!(
            codes,
            [
                Code::OffloadRemovalFailed,
                Code::OffloadResync,
                Code::OffloadNeighbourOverflow
            ]
        );
        // `remove-offload` skips while the daemon holds the instance lock:
        // the remedy is the daemon's own retry, then stopping it.
        let detail = serde_json::to_value(&p.findings[0]).unwrap()["detail"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(detail.starts_with("PolyWAN retries by itself;"), "{detail}");
        assert!(
            detail.contains("stop PolyWAN") && detail.contains("while PolyWAN runs, `remove-offload` does nothing"),
            "{detail}"
        );
    }
}
