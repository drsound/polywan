//! Metrics (SPEC.md §10, FR-MET-2) in the Prometheus text format, rendered
//! from the published status, the State task's totals and the notifiers'
//! failure counts; served by the API's listener manager on
//! `metrics.listen` (FR-MET-1).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config::Target;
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
    /// Probe samples by path, target and result (`ok`, `lost`).
    pub probe_samples: BTreeMap<(UplinkId, Family, Target, &'static str), u64>,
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

/// One path's UDP recovery totals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recovery {
    pub counts: crate::doc::event::RecoveryCounts,
    pub reselected: u64,
}

impl Totals {
    /// Forgets the paths of the uplinks that are no longer configured.
    pub fn retain_uplinks(&mut self, configured: impl Fn(UplinkId) -> bool) {
        self.transitions.retain(|k, _| configured(k.0));
        self.probe_samples.retain(|k, _| configured(k.0));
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
                        // Only a derived overlay offers coverage.
                        flag(st.coverage != crate::overlay::Coverage::None.as_str()),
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
                        format!(
                            "{},target=\"{}\",result=\"{result}\"",
                            path_of(u, f)?,
                            label(&target.to_string())
                        ),
                        n.to_string(),
                    ))
                })
                .collect(),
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
                [
                    FailureKind::Route,
                    FailureKind::Rule,
                    FailureKind::Nftables,
                    FailureKind::Sysctl,
                ]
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
        let recovery = |f: &dyn Fn(&Recovery) -> u64| {
            c.recovery
                .iter()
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
                    },
                )]
                .into_iter()
                .collect(),
                kill_switch: None,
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
            .insert((a, Family::V4, Target::Icmp([192, 0, 2, 1].into()), "lost"), 3);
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
        let text = render(&status(), &Mutex::new(c), &f);
        for line in [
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
        let failed: Vec<&str> = [
            FailureKind::Route,
            FailureKind::Rule,
            FailureKind::Nftables,
            FailureKind::Sysctl,
        ]
        .iter()
        .map(|k| k.as_str())
        .collect();
        check("polywan_apply_failures_total", "kind", &failed);
        let causes: Vec<&str> = crate::offload::retire::Cause::ALL.iter().map(|c| c.as_str()).collect();
        check("polywan_offload_retirements_total", "cause", &causes);
    }
}
