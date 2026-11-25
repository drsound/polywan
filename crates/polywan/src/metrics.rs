//! Metrics (SPEC.md §10, FR-MET-2) in the Prometheus text format, rendered
//! from the published status, the State task's totals and the notifiers'
//! failure counts; served by the API's listener manager on
//! `metrics.listen` (FR-MET-1).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::model::{Family, UplinkId};
use crate::reconcile::FailureKind;
use crate::status::Status;

/// The totals of FR-MET-2 that the State task counts. They change with
/// every probe round but only a scrape reads them, so they are shared with
/// the scrape instead of being copied into each status snapshot; uplinks
/// are named when rendered. A scrape copies them under the lock and
/// formats the copy, so that the State task never waits for a rendering
/// (IMPL-4).
/// The values the producers give two enumerated labels (FR-MET-2): probe
/// sample results, and the notifiers (`notifier`, `channel`).
pub const PROBE_RESULTS: [&str; 2] = ["ok", "lost"];
pub const NOTIFIERS: [&str; 2] = ["email", "hooks"];

#[derive(Clone, Debug, Default)]
pub struct Totals {
    /// Health transitions by path and new state.
    pub transitions: BTreeMap<(UplinkId, Family, crate::doc::HealthState), u64>,
    /// Probe samples by path, target as configured (FR-MET-2: as written
    /// in the configuration) and result (`ok`, `lost`).
    pub probe_samples: BTreeMap<(UplinkId, Family, String, &'static str), u64>,
    /// Probe attempts counted as cancelled, by path (FR-PROBE-3).
    pub cancelled: BTreeMap<(UplinkId, Family), u64>,
    /// The kill switch's named counters (its stages' and the local-network
    /// exception's), accumulated from the start (M2).
    pub kill_switch: Accumulated,
    /// The packets each stage rejected from the start, never pruned: a
    /// removed uplink's counts stay in its stage's total.
    pub kill_switch_stages: BTreeMap<&'static str, u64>,
    pub repairs: BTreeMap<crate::doc::RepairedKind, u64>,
    pub apply_failures: BTreeMap<FailureKind, u64>,
    pub events_dropped: Vec<(&'static str, u64)>,
    /// Entries resets tried to delete, by result (FR-UDP-6).
    pub flows_reset: BTreeMap<&'static str, u64>,
    /// UDP recovery's counts by uplink name (a removed uplink's included)
    /// and family (FR-UDP-4).
    pub recovery: BTreeMap<(String, Family), Recovery>,
    /// Failed group attachments by group key (FR-GRP-1), as the groups
    /// task counts them.
    pub group_failures: BTreeMap<String, u64>,
}

/// Named nftables counters accumulated from the daemon's start (FR-MET-2,
/// design note 17 M2): the kernel's counters restart with each replacement
/// of the table. A reading carries its epoch (the replacements dispatched
/// since the start): the first reading of the start's epoch is a baseline
/// (the counters of a table that survived the start count from there), a
/// reading of a new epoch adds its values whole, and within an epoch each
/// counter adds its increase, or its value when it decreased (another
/// writer replaced it). Packets counted between a third party's
/// destruction of a counter and the reading before it are lost: the
/// totals are lower bounds (documented).
#[derive(Clone, Debug, Default)]
pub struct Accumulated {
    epoch: Option<u64>,
    last: BTreeMap<String, u64>,
    pub totals: BTreeMap<String, u64>,
}

impl Accumulated {
    /// Takes a reading; returns what it added to each counter.
    pub fn read(&mut self, epoch: u64, values: BTreeMap<String, u64>) -> BTreeMap<String, u64> {
        let baseline = self.epoch.is_none() && epoch == 0;
        let same = self.epoch == Some(epoch);
        let mut added = BTreeMap::new();
        for (name, v) in &values {
            let add = match self.last.get(name) {
                _ if baseline => 0,
                Some(last) if same && v >= last => v - last,
                _ => *v,
            };
            *self.totals.entry(name.clone()).or_default() += add;
            if add > 0 {
                added.insert(name.clone(), add);
            }
        }
        self.epoch = Some(epoch);
        self.last = values;
        added
    }
}

/// One path's UDP recovery totals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recovery {
    pub counts: crate::doc::event::RecoveryCounts,
    pub reselected: u64,
}

impl Totals {
    /// Forgets what the configuration `cfg` no longer names (FR-MET-3):
    /// the paths of removed uplinks, the targets a kept uplink no longer
    /// lists, and UDP recovery's counts of removed uplinks' names (those an
    /// evaluation of a removed path adds later are not rendered, and go at
    /// the next reload).
    pub fn prune(&mut self, cfg: &crate::config::Resolved) {
        let configured = |id: UplinkId| cfg.uplink(id).is_some();
        self.transitions.retain(|k, _| configured(k.0));
        self.cancelled.retain(|k, _| configured(k.0));
        self.probe_samples.retain(|(id, family, target, _), _| {
            cfg.uplink(*id)
                .is_some_and(|u| u.health.target_text(*family).any(|t| &t == target))
        });
        self.recovery
            .retain(|(name, _), _| cfg.uplinks.iter().any(|u| &u.name == name));
        // The stages' totals are apart (`kill_switch_stages`).
        self.kill_switch.totals.retain(|name, _| {
            crate::nft::parse_kill_switch_counter(name)
                .map(|(_, id, _)| id)
                .or_else(|| crate::nft::parse_local_counter(name).map(|(id, _)| id))
                .is_some_and(configured)
        });
    }

    pub fn count<K: Ord>(map: &mut BTreeMap<K, u64>, key: K) -> u64 {
        let n = map.entry(key).or_default();
        *n += 1;
        *n
    }
}

/// Failed notifications by channel, counted by the notifiers on the I/O
/// runtime: each failed sendmail submission (retries included) and each
/// hook run that did not exit with 0. Notification tests are not counted.
#[derive(Debug, Default)]
pub struct Failures {
    pub email: AtomicU64,
    pub hook: AtomicU64,
}

impl Failures {
    pub fn add(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// A label value, escaped for the text format.
fn label(v: &str) -> String {
    let mut s = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => s.push_str("\\\\"),
            '"' => s.push_str("\\\""),
            '\n' => s.push_str("\\n"),
            c => s.push(c),
        }
    }
    s
}

/// The text of `GET /metrics`.
pub fn render(status: &Status, totals: &Mutex<Totals>, failures: &Failures) -> String {
    let mut out = String::new();
    let mut family = |name: &str, kind: &str, help: &str, samples: Vec<(String, String)>| {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
        for (labels, value) in samples {
            if labels.is_empty() {
                let _ = writeln!(out, "{name} {value}");
            } else {
                let _ = writeln!(out, "{name}{{{labels}}} {value}");
            }
        }
    };
    let flag = |b: bool| if b { "1" } else { "0" }.to_owned();
    let path = |uplink: &str, family: &str| format!("uplink=\"{}\",family=\"{}\"", label(uplink), family);
    family(
        "polywan_build_info",
        "gauge",
        "The running PolyWAN version.",
        vec![(format!("version=\"{}\"", label(status.daemon.version)), "1".into())],
    );
    family(
        "polywan_status_degraded",
        "gauge",
        "1 while the overall status is degraded.",
        vec![(
            String::new(),
            flag(status.status.state == crate::status::StatusState::Degraded),
        )],
    );
    family(
        "polywan_findings",
        "gauge",
        "The number of active findings of the code at the severity; every runtime code and severity, 0 while none is active.",
        crate::doc::Code::ALL
            .iter()
            .flat_map(|c| {
                c.meta().runtime.iter().map(move |s| {
                    let n = status.features.by_severity.get(&(*c, *s)).copied().unwrap_or(0);
                    (
                        format!("code=\"{}\",severity=\"{}\"", c.as_str(), s.as_str()),
                        n.to_string(),
                    )
                })
            })
            .collect(),
    );
    let per_path = |f: &dyn Fn(&crate::status::PathStatus) -> Option<String>| {
        status
            .paths
            .iter()
            .filter_map(|p| Some((path(&p.uplink, p.family), f(p)?)))
            .collect::<Vec<_>>()
    };
    family(
        "polywan_path_up",
        "gauge",
        "1 while the path's health is up.",
        per_path(&|p| Some(flag(p.state == crate::doc::HealthState::Up))),
    );
    family(
        "polywan_path_ready",
        "gauge",
        "1 while the path is ready (carrier, address, gateway).",
        per_path(&|p| Some(flag(p.ready))),
    );
    family(
        "polywan_path_active",
        "gauge",
        "1 while the path is in its family's active set.",
        per_path(&|p| {
            Some(flag(
                status
                    .active_sets
                    .get(p.family)
                    .is_some_and(|set| set.contains(&p.uplink)),
            ))
        }),
    );
    family(
        "polywan_path_in_use",
        "gauge",
        "1 while the path is in use: its family's traffic leaves through it.",
        per_path(&|p| Some(flag(p.probing.role == Some("in_use")))),
    );
    family(
        "polywan_selection_member",
        "gauge",
        "1 while the uplink is a selected member of the selection in the family.",
        status
            .selections
            .iter()
            .flat_map(|s| {
                s.families.iter().flat_map(move |(f, sel)| {
                    s.uplinks.iter().map(move |u| {
                        (
                            format!("selection=\"{}\",uplink=\"{}\",family=\"{f}\"", label(&s.key), label(u)),
                            flag(sel.members.contains(u)),
                        )
                    })
                })
            })
            .collect(),
    );
    family(
        "polywan_uplink_drained",
        "gauge",
        "1 while the uplink is drained.",
        status
            .uplinks
            .iter()
            .map(|u| (format!("uplink=\"{}\"", label(&u.name)), flag(u.drained)))
            .collect(),
    );
    family(
        "polywan_path_rtt_seconds",
        "gauge",
        "Median probe round-trip time over the quality window.",
        per_path(&|p| p.statistics.rtt_seconds.map(|v| v.to_string())),
    );
    family(
        "polywan_path_jitter_seconds",
        "gauge",
        "Median absolute difference of consecutive round-trip times over the quality window.",
        per_path(&|p| p.statistics.jitter_seconds.map(|v| v.to_string())),
    );
    family(
        "polywan_path_loss_ratio",
        "gauge",
        "Lost probe samples over the quality window.",
        per_path(&|p| p.statistics.loss.map(|v| v.to_string())),
    );
    family(
        "polywan_path_cadence",
        "gauge",
        "1 for the path's current probe cadence, 0 for the others, all 0 while the path is not probed.",
        status
            .paths
            .iter()
            .flat_map(|p| {
                crate::schedule::Cadence::ALL.into_iter().map(move |c| {
                    let labels = format!("{},cadence=\"{}\"", path(&p.uplink, p.family), c.as_str());
                    (labels, flag(p.probing.cadence == Some(c.as_str())))
                })
            })
            .collect(),
    );
    family(
        "polywan_path_last_round_timestamp_seconds",
        "gauge",
        "The end of the path's last completed probe round, as a Unix time.",
        per_path(&|p| {
            let at = p.probing.last_round_at?.duration_since(std::time::UNIX_EPOCH).ok()?;
            Some(at.as_secs_f64().to_string())
        }),
    );
    family(
        "polywan_probe_rounds_total",
        "counter",
        "Probe rounds started, by cadence (immediate: started by a trigger).",
        status
            .paths
            .iter()
            .flat_map(|p| {
                let r = p.probing.rounds;
                [r.normal, r.standby, r.fast, r.immediate]
                    .into_iter()
                    .zip(crate::schedule::Start::ALL)
                    .map(move |(n, kind)| {
                        let labels = format!("{},cadence=\"{}\"", path(&p.uplink, p.family), kind.as_str());
                        (labels, n.to_string())
                    })
            })
            .collect(),
    );
    family(
        "polywan_overlay_usable",
        "gauge",
        "1 while the overlay is usable for some destination of the family.",
        status
            .overlays
            .iter()
            .flat_map(|o| {
                o.families.iter().map(|(f, st)| {
                    (
                        format!("overlay=\"{}\",family=\"{f}\"", label(&o.interface)),
                        // Overlay::usable: only a derived overlay offers
                        // coverage; one that waits for an endpoint is usable
                        // for nothing (FR-ROUTE-7).
                        flag(st.usable),
                    )
                })
            })
            .collect(),
    );
    family(
        "polywan_vpn_default_active",
        "gauge",
        "1 while the family's VPN default is in use.",
        status
            .vpn_default
            .iter()
            .map(|(f, p)| {
                (
                    format!("family=\"{f}\""),
                    flag(p.state == crate::doc::VpnDefaultState::InUse),
                )
            })
            .collect(),
    );
    family(
        "polywan_kill_switch_enabled",
        "gauge",
        "1 while the kill switch is on.",
        vec![(String::new(), flag(status.kill_switch.state == "on"))],
    );
    family(
        "polywan_outage_active",
        "gauge",
        "1 during an outage: no path of any uplink up (FR-MAIL-5).",
        vec![(String::new(), flag(status.notifications.outage.is_some()))],
    );
    family(
        "polywan_notifications_delayed",
        "gauge",
        "The number of delayed email messages, combined into one backlog retried until accepted (FR-MAIL-3).",
        vec![(
            String::new(),
            status.notifications.email.as_ref().map_or(0, |e| e.delayed).to_string(),
        )],
    );
    family(
        "polywan_offload_active",
        "gauge",
        "1 while flow offload is active (FR-OFL-1).",
        vec![(String::new(), flag(status.offload.state == "active"))],
    );
    family(
        "polywan_portal_login_active",
        "gauge",
        "1 while the uplink's portal-login window is open (FR-PORTAL-1).",
        status
            .uplinks
            .iter()
            .map(|u| {
                let open = status.portal_login.as_ref().is_some_and(|p| p.uplink == u.name);
                (format!("uplink=\"{}\"", label(&u.name)), flag(open))
            })
            .collect(),
    );
    family(
        "polywan_offload_retirements_total",
        "counter",
        "Completed retirements of the accelerated connections, by the cause of their batch (FR-OFL-5).",
        crate::offload::retire::Cause::ALL
            .iter()
            .map(|c| {
                let n = status
                    .offload
                    .retirements
                    .by_cause
                    .get(c.as_str())
                    .copied()
                    .unwrap_or(0);
                (format!("cause=\"{}\"", c.as_str()), n.to_string())
            })
            .collect(),
    );
    family(
        "polywan_group_cgroups",
        "gauge",
        "The control groups attached for the group (FR-GRP-1).",
        status
            .groups
            .groups
            .iter()
            .map(|g| (format!("group=\"{}\"", label(&g.key)), g.attached.total().to_string()))
            .collect(),
    );
    family(
        "polywan_offload_evidence_update_failures_total",
        "counter",
        "Evidence updates a full set refused: those connections stayed on the slow path (FR-OFL-4).",
        vec![(String::new(), status.offload.evidence.failed_updates.to_string())],
    );
    let names: BTreeMap<UplinkId, &str> = status
        .uplinks
        .iter()
        .filter_map(|u| Some((UplinkId::new(u.id)?, u.name.as_str())))
        .collect();
    // Totals of a path whose uplink the published status does not name yet
    // (a reload being applied) wait for the next scrape.
    let path_of = |id: &UplinkId, f: &Family| Some(path(names.get(id)?, f.key()));
    fn by(key: &str, list: impl IntoIterator<Item = (&'static str, u64)>) -> Vec<(String, String)> {
        list.into_iter()
            .map(|(k, n)| (format!("{key}=\"{k}\""), n.to_string()))
            .collect()
    }
    {
        let c = totals.lock().unwrap_or_else(|e| e.into_inner()).clone();
        family(
            "polywan_group_attachment_failures_total",
            "counter",
            "Failed attachments of the group's control groups (FR-GRP-1).",
            status
                .groups
                .groups
                .iter()
                .map(|g| {
                    let n = c.group_failures.get(&g.key).copied().unwrap_or(0);
                    (format!("group=\"{}\"", label(&g.key)), n.to_string())
                })
                .collect(),
        );
        family(
            "polywan_path_transitions_total",
            "counter",
            "Health transitions of the path, by new state.",
            c.transitions
                .iter()
                .filter_map(|((u, f, to), n)| {
                    Some((format!("{},to=\"{}\"", path_of(u, f)?, to.as_str()), n.to_string()))
                })
                .collect(),
        );
        family(
            "polywan_probe_samples_total",
            "counter",
            "Probe samples of the path, by target and result.",
            c.probe_samples
                .iter()
                .filter_map(|((u, f, target, result), n)| {
                    Some((
                        format!("{},target=\"{}\",result=\"{result}\"", path_of(u, f)?, label(target)),
                        n.to_string(),
                    ))
                })
                .collect(),
        );
        family(
            "polywan_probe_attempts_cancelled_total",
            "counter",
            "Probe attempts of the path counted as cancelled.",
            c.cancelled
                .iter()
                .filter_map(|((u, f), n)| Some((path_of(u, f)?, n.to_string())))
                .collect(),
        );
        let mut stages: BTreeMap<&'static str, u64> = [
            crate::nft::Stage::Forward,
            crate::nft::Stage::Output,
            crate::nft::Stage::Post,
        ]
        .iter()
        .map(|s| (s.title(), 0))
        .collect();
        for (stage, n) in &c.kill_switch_stages {
            *stages.entry(stage).or_default() += n;
        }
        let mut local = Vec::new();
        for (name, n) in &c.kill_switch.totals {
            if let Some((u, f)) = crate::nft::parse_local_counter(name)
                && let Some(p) = path_of(&u, &f)
            {
                local.push((p, n.to_string()));
            }
        }
        family(
            "polywan_kill_switch_rejected_total",
            "counter",
            "Packets the kill switch rejected or dropped, by stage, from the daemon's start (a lower bound: a counter another program destroys loses what it counted since the last reading); the forward and output stages leave out the TCP resets they reject.",
            stages
                .into_iter()
                .map(|(s, n)| (format!("stage=\"{s}\""), n.to_string()))
                .collect(),
        );
        family(
            "polywan_kill_switch_local_network_total",
            "counter",
            "Packets the local-network exception permitted, counted once in the final stage, from the daemon's start.",
            local,
        );
        family(
            "polywan_artifact_repairs_total",
            "counter",
            "Artifacts re-created after a removal by a third party, by kind.",
            by("kind", c.repairs.iter().map(|(k, n)| (k.as_str(), *n))),
        );
        family(
            "polywan_apply_failures_total",
            "counter",
            "Failed operations of the reconciler, by kind.",
            by(
                "kind",
                FailureKind::ALL
                    .into_iter()
                    .map(|k| (k.as_str(), c.apply_failures.get(&k).copied().unwrap_or(0))),
            ),
        );
        family(
            "polywan_udp_flows_reset_total",
            "counter",
            "Entries resets tried to delete, by result; dry runs are not counted.",
            by(
                "result",
                ["deleted", "ended", "refused", "failed"].map(|r| (r, c.flows_reset.get(r).copied().unwrap_or(0))),
            ),
        );
        // FR-MET-3: configured names only (an evaluation of a removed
        // path counts under its former name).
        let configured = |u: &String| status.uplinks.iter().any(|s| &s.name == u);
        let recovery = |f: &dyn Fn(&Recovery) -> u64| {
            c.recovery
                .iter()
                .filter(|((u, _), _)| configured(u))
                .map(|((u, fam), r)| (path(u, fam.key()), f(r).to_string()))
                .collect::<Vec<_>>()
        };
        family(
            "polywan_udp_recovery_examined_total",
            "counter",
            "Entries examined by UDP recovery's evaluations.",
            recovery(&|r| r.counts.examined),
        );
        family(
            "polywan_udp_recovery_entries_total",
            "counter",
            "Entries UDP recovery tried to delete, by result.",
            c.recovery
                .iter()
                .filter(|((u, _), _)| configured(u))
                .flat_map(|((u, fam), r)| {
                    let c = &r.counts;
                    [
                        ("deleted", c.deleted),
                        ("ended", c.ended),
                        ("refused", c.refused),
                        ("failed", c.failed),
                    ]
                    .map(|(result, n)| (format!("{},result=\"{result}\"", path(u, fam.key())), n.to_string()))
                })
                .collect(),
        );
        family(
            "polywan_udp_recovery_reselected_total",
            "counter",
            "Deleted entries whose destination, at deletion time, the main-table bypass routes through the failed path.",
            recovery(&|r| r.reselected),
        );
        family(
            "polywan_events_dropped_total",
            "counter",
            "Events dropped because a notifier's queue was full.",
            by("notifier", c.events_dropped.iter().copied()),
        );
    }
    family(
        "polywan_notifications_failed_total",
        "counter",
        "Failed notifications: each failed sendmail submission, retries included, and each hook run that did not exit with 0; notification tests are not counted.",
        by(
            "channel",
            [
                (NOTIFIERS[0], failures.email.load(Ordering::Relaxed)),
                (NOTIFIERS[1], failures.hook.load(Ordering::Relaxed)),
            ],
        ),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{IdentityStatus, PathStatus, Statistics, UplinkStatus};

    fn status() -> Status {
        let path = |uplink: &str, state: crate::doc::HealthState, rtt: Option<f64>| PathStatus {
            uplink: uplink.into(),
            family: "ipv4",
            state,
            reason: crate::doc::TransitionReason::ProbesRecovered,
            since: String::new(),
            ready: true,
            readiness_reason: None,
            active: false,
            violated: Vec::new(),
            udp_recovery: None,
            source: None,
            gateway: None,
            gateway_origin: None,
            retained_beside: None,
            addresses: Default::default(),
            statistics: Statistics {
                samples: 4,
                loss: Some(0.25),
                rtt_seconds: rtt,
                jitter_seconds: rtt.map(|_| 0.004),
            },
            probing: crate::status::Probing {
                role: Some("in_use"),
                cadence: Some("normal"),
                last_round: Some("1970-01-01T00:00:10Z".into()),
                last_round_at: Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(10)),
                rounds: crate::status::Rounds {
                    normal: 7,
                    immediate: 1,
                    ..Default::default()
                },
                ..Default::default()
            },
        };
        Status {
            daemon: crate::status::DaemonSection {
                version: "2.0.0",
                ..Default::default()
            },
            status: crate::status::OverallStatus {
                state: crate::status::StatusState::Degraded,
                ..Default::default()
            },
            uplinks: vec![
                UplinkStatus {
                    name: "a".into(),
                    id: 1,
                    interface: Some("wana".into()),
                    identity: IdentityStatus {
                        identity: "interface",
                        configured: "wana".into(),
                        device: None,
                        unmatched: None,
                        seen: None,
                        conflicting: Vec::new(),
                    },
                    drained: true,
                    offload: None,
                },
                UplinkStatus {
                    name: "b\"x".into(),
                    id: 2,
                    interface: Some("wanb".into()),
                    identity: IdentityStatus {
                        identity: "interface",
                        configured: "wanb".into(),
                        device: None,
                        unmatched: None,
                        seen: None,
                        conflicting: Vec::new(),
                    },
                    drained: false,
                    offload: None,
                },
            ],
            paths: vec![
                path("a", crate::doc::HealthState::Down, None),
                path("b\"x", crate::doc::HealthState::Up, Some(0.02)),
            ],
            active_sets: [("ipv4", vec!["b\"x".to_owned()])].into_iter().collect(),
            overlays: vec![crate::status::OverlayStatus {
                interface: "wg0".into(),
                kind: Some("wireguard"),
                id: 3,
                derivation: "derived",
                finding: None,
                reason: None,
                selector: Some("0xca6c/0x00ffffff".into()),
                table: Some(51820),
                families: [(
                    "ipv4",
                    crate::status::OverlayFamily {
                        coverage: "partial",
                        default_route: "never_present",
                        rejecting: Default::default(),
                        usable: true,
                    },
                )]
                .into_iter()
                .collect(),
                waiting: None,
            }],
            vpn_default: [(
                "ipv4",
                crate::vpn::Published {
                    state: crate::doc::VpnDefaultState::InUse,
                    interface: Some("tun0".into()),
                    prefixes: ["default".to_owned()].into_iter().collect(),
                    findings: Vec::new(),
                },
            )]
            .into_iter()
            .collect(),
            groups: crate::status::GroupsStatus {
                groups: vec![crate::status::GroupStatus {
                    key: "unit:backup.service".into(),
                    number: 1,
                    unit: Some(Some("backup.service".into())),
                    attached: [crate::status::AttachedCgroup {
                        cgroup: "/system.slice/backup.service".into(),
                        unit: Some("backup.service".into()),
                        in_place: false,
                        coverage_unknown: false,
                        since: String::new(),
                    }]
                    .into_iter()
                    .collect(),
                    pending: Default::default(),
                    failed: Default::default(),
                    covered: Default::default(),
                }],
                ..crate::status::GroupsStatus::default()
            },
            ..Status::default()
        }
    }

    #[test]
    fn the_families_of_fr_met_2_are_rendered() {
        let f = Failures::default();
        Failures::add(&f.email);
        let a = UplinkId::new(1).unwrap();
        let mut c = Totals::default();
        c.transitions.insert((a, Family::V4, crate::doc::HealthState::Down), 2);
        c.probe_samples
            .insert((a, Family::V4, "icmp:192.0.2.1".into(), "lost"), 3);
        c.cancelled.insert((a, Family::V4), 5);
        let named = |v: [(&str, u64); 3]| v.into_iter().map(|(n, v)| (n.to_owned(), v)).collect();
        c.kill_switch.read(
            1,
            named([("ks_forward_1_ipv4", 3), ("ks_post_2_ipv4", 1), ("ks_local_1_ipv4", 6)]),
        );
        c.kill_switch_stages = [("forward", 3), ("final", 1)].into_iter().collect();
        // Not named by the status: left out.
        c.transitions
            .insert((UplinkId::new(3).unwrap(), Family::V4, crate::doc::HealthState::Up), 1);
        c.apply_failures.insert(FailureKind::Route, 1);
        c.repairs.insert(crate::doc::RepairedKind::Rule, 4);
        c.events_dropped = vec![("hooks", 0), ("email", 5)];
        c.flows_reset.insert("deleted", 7);
        c.group_failures.insert("unit:backup.service".into(), 2);
        c.recovery.insert(
            ("a".into(), Family::V4),
            Recovery {
                counts: crate::doc::event::RecoveryCounts {
                    examined: 9,
                    deleted: 4,
                    refused: 1,
                    ..Default::default()
                },
                reselected: 2,
            },
        );
        // Recovery counts of a name the configuration no longer has.
        c.recovery.insert(("gone".into(), Family::V4), Recovery::default());
        let mut st = status();
        st.features.by_severity.insert(
            (crate::doc::Code::ForeignRuleBeforeRange, crate::doc::Severity::Warning),
            2,
        );
        st.selections = vec![crate::status::SelectionStatus {
            key: "voice".into(),
            number: 1,
            uplinks: vec!["a".into(), "b\"x".into()],
            families: [(
                "ipv4",
                crate::status::SelectedStatus {
                    tier: Some(1),
                    members: vec!["b\"x".into()],
                    reason: crate::doc::SelectionReason::Healthy,
                    when_empty: Vec::new(),
                    message: String::new(),
                },
            )]
            .into_iter()
            .collect(),
        }];
        st.paths[0].probing.role = Some("standby");
        st.paths[1].probing.role = Some("in_use");
        let text = render(&st, &Mutex::new(c), &f);
        for line in [
            "polywan_findings{code=\"foreign_rule_before_range\",severity=\"warning\"} 2",
            "polywan_findings{code=\"foreign_rule_in_range\",severity=\"degraded\"} 0",
            "polywan_path_in_use{uplink=\"a\",family=\"ipv4\"} 0",
            "polywan_path_in_use{uplink=\"b\\\"x\",family=\"ipv4\"} 1",
            "polywan_selection_member{selection=\"voice\",uplink=\"a\",family=\"ipv4\"} 0",
            "polywan_selection_member{selection=\"voice\",uplink=\"b\\\"x\",family=\"ipv4\"} 1",
            "polywan_kill_switch_enabled 0",
            "polywan_probe_attempts_cancelled_total{uplink=\"a\",family=\"ipv4\"} 5",
            "polywan_kill_switch_rejected_total{stage=\"forward\"} 3",
            "polywan_kill_switch_rejected_total{stage=\"output\"} 0",
            "polywan_kill_switch_rejected_total{stage=\"final\"} 1",
            "polywan_kill_switch_local_network_total{uplink=\"a\",family=\"ipv4\"} 6",
            "polywan_build_info{version=\"2.0.0\"} 1",
            "polywan_status_degraded 1",
            "polywan_path_up{uplink=\"a\",family=\"ipv4\"} 0",
            "polywan_path_up{uplink=\"b\\\"x\",family=\"ipv4\"} 1",
            "polywan_path_ready{uplink=\"a\",family=\"ipv4\"} 1",
            "polywan_path_active{uplink=\"a\",family=\"ipv4\"} 0",
            "polywan_path_active{uplink=\"b\\\"x\",family=\"ipv4\"} 1",
            "polywan_uplink_drained{uplink=\"a\"} 1",
            "polywan_overlay_usable{overlay=\"wg0\",family=\"ipv4\"} 1",
            "polywan_vpn_default_active{family=\"ipv4\"} 1",
            "polywan_path_rtt_seconds{uplink=\"b\\\"x\",family=\"ipv4\"} 0.02",
            "polywan_path_loss_ratio{uplink=\"a\",family=\"ipv4\"} 0.25",
            "polywan_path_cadence{uplink=\"a\",family=\"ipv4\",cadence=\"normal\"} 1",
            "polywan_path_cadence{uplink=\"a\",family=\"ipv4\",cadence=\"standby\"} 0",
            "polywan_path_last_round_timestamp_seconds{uplink=\"a\",family=\"ipv4\"} 10",
            "polywan_probe_rounds_total{uplink=\"a\",family=\"ipv4\",cadence=\"normal\"} 7",
            "polywan_probe_rounds_total{uplink=\"a\",family=\"ipv4\",cadence=\"immediate\"} 1",
            "polywan_probe_rounds_total{uplink=\"a\",family=\"ipv4\",cadence=\"fast\"} 0",
            "polywan_path_transitions_total{uplink=\"a\",family=\"ipv4\",to=\"down\"} 2",
            "polywan_probe_samples_total{uplink=\"a\",family=\"ipv4\",target=\"icmp:192.0.2.1\",result=\"lost\"} 3",
            "polywan_apply_failures_total{kind=\"route\"} 1",
            "polywan_artifact_repairs_total{kind=\"rule\"} 4",
            "polywan_apply_failures_total{kind=\"rule\"} 0",
            "polywan_events_dropped_total{notifier=\"email\"} 5",
            "polywan_udp_flows_reset_total{result=\"deleted\"} 7",
            "polywan_udp_recovery_examined_total{uplink=\"a\",family=\"ipv4\"} 9",
            "polywan_udp_recovery_entries_total{uplink=\"a\",family=\"ipv4\",result=\"refused\"} 1",
            "polywan_udp_recovery_reselected_total{uplink=\"a\",family=\"ipv4\"} 2",
            "polywan_udp_flows_reset_total{result=\"refused\"} 0",
            "polywan_notifications_failed_total{channel=\"email\"} 1",
            "polywan_group_cgroups{group=\"unit:backup.service\"} 1",
            "polywan_group_attachment_failures_total{group=\"unit:backup.service\"} 2",
            "polywan_notifications_failed_total{channel=\"hooks\"} 0",
            "# TYPE polywan_path_transitions_total counter",
            "# TYPE polywan_path_jitter_seconds gauge",
            "# TYPE polywan_artifact_repairs_total counter",
        ] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
        registry_lines(&text);
        // A statistic without its inputs is absent, not zero.
        assert!(!text.contains("polywan_path_rtt_seconds{uplink=\"a\""));
        assert!(!text.contains("polywan_path_jitter_seconds{uplink=\"a\""));
        assert!(text.contains("polywan_path_jitter_seconds{uplink=\"b\\\"x\",family=\"ipv4\"} 0.004"));
        assert!(!text.contains("to=\"up\""));
        assert!(!text.contains("uplink=\"gone\""), "FR-MET-3: a removed name");
    }

    /// The kill switch's totals from the start (M2): a baseline at the
    /// start's epoch, increases within an epoch, a decrease as a restart,
    /// a new epoch's values whole.
    #[test]
    fn counters_accumulate_across_epochs() {
        let mut a = Accumulated::default();
        let read = |a: &mut Accumulated, epoch, v: u64| a.read(epoch, [("ks_forward_1_ipv4".to_owned(), v)].into());
        let total = |a: &Accumulated| a.totals.get("ks_forward_1_ipv4").copied().unwrap_or(0);
        read(&mut a, 0, 100);
        assert_eq!(total(&a), 0, "a surviving table's counters are the baseline");
        read(&mut a, 0, 130);
        assert_eq!(total(&a), 30);
        read(&mut a, 0, 5);
        assert_eq!(total(&a), 35, "a decrease is a restart by another writer");
        read(&mut a, 1, 7);
        assert_eq!(total(&a), 42, "a replacement's first reading adds whole");
        let mut cold = Accumulated::default();
        read(&mut cold, 2, 9);
        assert_eq!(total(&cold), 9, "a table PolyWAN installed counts from zero");
        assert_eq!(
            cold.read(2, [("ks_forward_1_ipv4".to_owned(), 12)].into()),
            [("ks_forward_1_ipv4".to_owned(), 3)].into(),
            "what a reading adds"
        );
    }

    /// Every line follows FR-MET-2's registry (crates/polywan/src/doc/
    /// registry.rs): a metric of §10, of its declared type, with its labels
    /// in order and an enumerated label's values among those §10 lists.
    fn registry_lines(text: &str) {
        use crate::doc::{METRICS, MetricKind};
        let meta = |name: &str| {
            METRICS
                .iter()
                .find(|m| m.name == name)
                .unwrap_or_else(|| panic!("{name} is not a metric of §10"))
        };
        // Every family rendered has a sample here, so that its labels and
        // values are checked.
        for line in text.lines().filter_map(|l| l.strip_prefix("# TYPE ")) {
            let name = line.split(' ').next().unwrap();
            assert!(
                text.lines()
                    .any(|l| l.starts_with(&format!("{name}{{")) || l.starts_with(&format!("{name} "))),
                "no sample of {name} in the fixture"
            );
        }
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                let (name, kind) = rest.split_once(' ').unwrap();
                let want = match meta(name).kind {
                    MetricKind::Gauge => "gauge",
                    MetricKind::Counter => "counter",
                };
                assert_eq!(kind, want, "{line}");
                continue;
            }
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let series = line.rsplit_once(' ').unwrap().0;
            let (name, labels) = match series.split_once('{') {
                Some((n, l)) => (n, l.trim_end_matches('}')),
                None => (series, ""),
            };
            let m = meta(name);
            let pairs: Vec<(&str, &str)> = if labels.is_empty() {
                Vec::new()
            } else {
                // Values here hold no `",`: split on the separators.
                labels
                    .split("\",")
                    .map(|p| p.split_once("=\"").unwrap())
                    .map(|(k, v)| (k, v.trim_end_matches('"')))
                    .collect()
            };
            let names: Vec<&str> = pairs.iter().map(|(k, _)| *k).collect();
            assert_eq!(names, m.labels, "{line}");
            for (k, v) in pairs {
                if let Some((_, values)) = m.values.iter().find(|(l, _)| *l == k) {
                    assert!(values.contains(&v), "{line}: {k}={v:?} is not a value of §10");
                }
            }
        }
    }

    /// Every value a producer can give an enumerated label is one of §10's,
    /// also for branches the rendering fixture does not reach.
    #[test]
    fn producers_label_values_are_the_registrys() {
        use crate::doc::{HealthState, METRICS, RepairedKind};
        let values = |metric: &str, label: &str| -> &'static [&'static str] {
            let m = METRICS.iter().find(|m| m.name == metric).unwrap();
            m.values.iter().find(|(l, _)| *l == label).unwrap().1
        };
        let check = |metric: &str, label: &str, produced: &[&str]| {
            for v in produced {
                assert!(
                    values(metric, label).contains(v),
                    "{metric}{{{label}={v:?}}} is not in §10"
                );
            }
        };
        check("polywan_probe_samples_total", "result", &PROBE_RESULTS);
        let cadences: Vec<&str> = crate::schedule::Cadence::ALL.iter().map(|c| c.as_str()).collect();
        check("polywan_path_cadence", "cadence", &cadences);
        let starts: Vec<&str> = crate::schedule::Start::ALL.iter().map(|s| s.as_str()).collect();
        check("polywan_probe_rounds_total", "cadence", &starts);
        check("polywan_events_dropped_total", "notifier", &NOTIFIERS);
        check("polywan_notifications_failed_total", "channel", &NOTIFIERS);
        let states: Vec<&str> = HealthState::ALL.iter().map(|s| s.as_str()).collect();
        check("polywan_path_transitions_total", "to", &states);
        let repaired: Vec<&str> = RepairedKind::ALL.iter().map(|k| k.as_str()).collect();
        check("polywan_artifact_repairs_total", "kind", &repaired);
        let failed: Vec<&str> = FailureKind::ALL.iter().map(|k| k.as_str()).collect();
        check("polywan_apply_failures_total", "kind", &failed);
        let causes: Vec<&str> = crate::offload::retire::Cause::ALL.iter().map(|c| c.as_str()).collect();
        check("polywan_offload_retirements_total", "cause", &causes);
    }
}
