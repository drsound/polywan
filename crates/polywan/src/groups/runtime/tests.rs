use std::sync::{Arc, Mutex};

use super::*;
use crate::groups::manager::{Handshake, Script};
use crate::groups::pins::Facts;

/// The fake kernel's world: control groups by path (inode), pins with the
/// facts their links report, the record.
#[derive(Default)]
struct World {
    cgroups: BTreeMap<String, u64>,
    pins: BTreeMap<PathBuf, Option<Facts>>,
    foreign: Vec<String>,
    record: Option<Record>,
    attach_errno: Option<i32>,
    attaches: u32,
    unlinks: Vec<PathBuf>,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<World>>);

const TAG: u64 = 0xabc;

fn facts(cgroup_id: u64, tag: u64) -> Facts {
    Facts {
        link_type: "cgroup".into(),
        link_id: 1,
        prog_id: 1,
        prog_tag: tag,
        cgroup_id: Some(cgroup_id),
        attach_type: Some(pins::ATTACH_SOCK_CREATE),
    }
}

fn pin_path(group: u8, id: u64) -> PathBuf {
    pins::dir().join(
        Name::Group {
            group: Number::new(group).unwrap(),
            cgroup_id: id,
        }
        .to_string(),
    )
}

impl Kernel for Fake {
    fn inventory(&mut self) -> io::Result<Inventory> {
        let w = self.0.lock().unwrap();
        let mut inv = Inventory::default();
        for p in w.pins.keys() {
            let name = Name::parse(p.file_name().unwrap().to_str().unwrap()).unwrap();
            inv.pins.insert(name, p.clone());
        }
        inv.foreign = w.foreign.clone();
        Ok(inv)
    }

    fn remove_abandoned_tests(&mut self, _: &Inventory) {}

    fn tag(&mut self, _: FieldValue) -> Result<u64, String> {
        Ok(TAG)
    }

    fn open(&mut self, path: &str) -> Result<Opened, OpenError> {
        let inode = *self.0.lock().unwrap().cgroups.get(path).ok_or(OpenError::Gone)?;
        Ok(Opened {
            path: path.to_owned(),
            dir: std::fs::File::open("/").unwrap(),
            inode,
        })
    }

    fn inspect(&mut self, pin: &Path) -> Inspection {
        match self.0.lock().unwrap().pins.get(pin) {
            None => Inspection::Gone,
            Some(None) => Inspection::Unknown("unreadable".into()),
            Some(Some(f)) => Inspection::Facts(f.clone()),
        }
    }

    fn attach(&mut self, group: Number, _: FieldValue, cg: &Opened) -> Result<(PathBuf, u64), AttachError> {
        let mut w = self.0.lock().unwrap();
        if let Some(e) = w.attach_errno {
            return Err(AttachError {
                errno: Some(e),
                detail: "refused".into(),
            });
        }
        w.attaches += 1;
        let p = pin_path(group.get(), cg.inode);
        w.pins.insert(p.clone(), Some(facts(cg.inode, TAG)));
        Ok((p, cg.inode))
    }

    fn remove(&mut self, pin: &Path) -> io::Result<()> {
        let mut w = self.0.lock().unwrap();
        w.pins.remove(pin);
        w.unlinks.push(pin.to_owned());
        Ok(())
    }

    fn write_record(&mut self, record: &Record) -> Result<(), String> {
        self.0.lock().unwrap().record = Some(record.clone());
        Ok(())
    }

    fn read_record(&mut self) -> Option<Record> {
        self.0.lock().unwrap().record.clone()
    }
}

fn group(n: u8, unit: &str, terminal: bool) -> GroupSpec {
    GroupSpec {
        key: GroupKey::Unit(unit.into()),
        number: Number::new(n).unwrap(),
        terminal,
    }
}

fn setup(groups: Vec<GroupSpec>, availability: Availability) -> Setup {
    // What `effective::expected` derives from a configuration with these
    // groups and the default socket.
    let expected = groups
        .iter()
        .filter(|g| g.is_service() && !crate::groups::generator::known_conflict(g.unit().unwrap_or_default()))
        .map(|g| {
            let name = g.unit().unwrap_or_default().to_owned();
            let e = effective::Expected {
                name: name.clone(),
                socket: None,
                fail_closed: g.terminal,
            };
            (name, e)
        })
        .collect();
    Setup {
        mask: FwMask::DEFAULT,
        groups,
        tested: Some(Tested {
            availability,
            invocation: Invocation::Startup,
            at: now(),
        }),
        bus_missing: false,
        expected,
    }
}

fn running(id: &str, cg: Option<&str>) -> Result<Unit, String> {
    Ok(Unit {
        id: id.into(),
        names: vec![id.into()],
        load_state: "loaded".into(),
        active_state: if cg.is_some() { "active" } else { "inactive" }.into(),
        control_group: cg.map(str::to_owned),
        control_group_id: 0,
    })
}

fn connected(units: &[(&str, Option<&str>)]) -> Units {
    Units {
        link: Link::Connected,
        units: units.iter().map(|(n, cg)| ((*n).to_owned(), running(n, *cg))).collect(),
        reloads: 0,
    }
}

fn task(fake: &Fake, s: Setup) -> Task<Fake> {
    let (units_tx, _) = tokio::sync::watch::channel(None);
    let (link_tx, _) = watch::channel(None);
    let (view_tx, _) = watch::channel(View {
        setup: s.clone(),
        manager: None,
    });
    let mut t = Task::new(
        fake.clone(),
        None,
        units_tx,
        tokio::runtime::Handle::current(),
        link_tx,
        view_tx,
    );
    t.setup = s;
    t
}

const SVC: &str = "/system.slice/a.service";

#[tokio::test]
async fn fr_grp_1_a_resolved_unit_is_attached_pinned_and_recorded() {
    let fake = Fake::default();
    fake.0.lock().unwrap().cgroups.insert(SVC.into(), 100);
    let mut t = task(
        &fake,
        setup(vec![group(1, "a.service", false)], Availability::Available),
    );
    // Not connected: nothing is attached.
    t.pass().await;
    assert_eq!(fake.0.lock().unwrap().attaches, 0);
    t.units = Some(connected(&[("a.service", Some(SVC))]));
    t.pass().await;
    {
        let w = fake.0.lock().unwrap();
        assert_eq!(w.attaches, 1);
        assert!(w.pins.contains_key(&pin_path(1, 100)));
        let r = w.record.as_ref().unwrap();
        assert_eq!(r.attachments.len(), 1);
        assert!(r.attachments[0].in_place, "a running service is attached in place");
    }
    let s = t.snapshot();
    assert_eq!(s.services[0].attachment, ServiceAttachment::AttachedInPlace);
    // Another pass keeps it: no second attachment.
    t.pass().await;
    assert_eq!(fake.0.lock().unwrap().attaches, 1);
}

#[tokio::test]
async fn as88_adoption_only_of_links_on_the_current_control_group() {
    let fake = Fake::default();
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(SVC.into(), 100);
        w.cgroups.insert("/system.slice/b.service".into(), 200);
        w.cgroups.insert("/system.slice/c.service".into(), 300);
        // a: on the current control group, with a record.
        w.pins.insert(pin_path(1, 100), Some(facts(100, TAG)));
        // b: its control group was recreated at the same path (old ID 150).
        w.pins.insert(pin_path(2, 150), Some(facts(0, TAG)));
        // c: another program (an old value).
        w.pins.insert(pin_path(3, 300), Some(facts(300, 0xdef)));
        // A group no configured group needs.
        w.pins.insert(pin_path(9, 900), Some(facts(900, TAG)));
        w.foreign.push("someone-else".into());
        w.record = Some(Record {
            attachments: vec![RecordEntry {
                group: "unit:a.service".into(),
                number: 1,
                cgroup: SVC.into(),
                cgroup_id: 100,
                in_place: false,
                coverage_unknown: false,
                since: "2026-11-12T00:00:00Z".into(),
            }],
        });
    }
    let mut t = task(
        &fake,
        setup(
            vec![
                group(1, "a.service", false),
                group(2, "b.service", false),
                group(3, "c.service", false),
            ],
            Availability::Available,
        ),
    );
    t.units = Some(connected(&[
        ("a.service", Some(SVC)),
        ("b.service", Some("/system.slice/b.service")),
        ("c.service", Some("/system.slice/c.service")),
    ]));
    t.pass().await;
    let w = fake.0.lock().unwrap();
    // a adopted without a second attachment; b and c removed and attached
    // anew; group 9's pin removed; the foreign file left.
    assert!(w.pins.contains_key(&pin_path(1, 100)));
    assert!(!w.unlinks.contains(&pin_path(1, 100)));
    assert!(w.unlinks.contains(&pin_path(2, 150)));
    assert!(w.unlinks.contains(&pin_path(3, 300)));
    assert!(w.unlinks.contains(&pin_path(9, 900)));
    assert_eq!(w.attaches, 2);
    assert!(w.pins.contains_key(&pin_path(2, 200)) && w.pins.contains_key(&pin_path(3, 300)));
    drop(w);
    let s = t.snapshot();
    assert_eq!(s.foreign, vec!["someone-else".to_owned()]);
    assert_eq!(
        s.services[0].attachment,
        ServiceAttachment::Attached,
        "the record keeps its handshake attachment"
    );
}

#[tokio::test]
async fn as88_a_pin_without_record_is_coverage_unknown_and_an_unreadable_one_is_kept() {
    let fake = Fake::default();
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(SVC.into(), 100);
        w.cgroups.insert("/system.slice/b.service".into(), 200);
        w.pins.insert(pin_path(1, 100), Some(facts(100, TAG)));
        w.pins.insert(pin_path(2, 200), None);
    }
    let mut t = task(
        &fake,
        setup(
            vec![group(1, "a.service", false), group(2, "b.service", false)],
            Availability::Available,
        ),
    );
    t.units = Some(connected(&[
        ("a.service", Some(SVC)),
        ("b.service", Some("/system.slice/b.service")),
    ]));
    t.pass().await;
    let s = t.snapshot();
    assert_eq!(s.services[0].attachment, ServiceAttachment::CoverageUnknown);
    assert_eq!(s.services[1].attachment, ServiceAttachment::CoverageUnknown);
    assert_eq!(s.unknown.len(), 1);
    let w = fake.0.lock().unwrap();
    assert!(w.pins.contains_key(&pin_path(2, 200)), "kept and inspected again");
    assert_eq!(w.attaches, 0, "never a second attachment beside an unread pin");
}

#[tokio::test]
async fn fr_grp_1_a_nesting_attachment_is_not_made_and_the_existing_stays() {
    let fake = Fake::default();
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert("/s.slice".into(), 10);
        w.cgroups.insert("/s.slice/a.service".into(), 11);
    }
    let mut t = task(
        &fake,
        setup(
            vec![group(1, "s.slice", false), group(2, "a.service", true)],
            Availability::Available,
        ),
    );
    t.units = Some(connected(&[
        ("s.slice", Some("/s.slice")),
        ("a.service", Some("/s.slice/a.service")),
    ]));
    t.pass().await;
    let s = t.snapshot();
    assert_eq!(fake.0.lock().unwrap().attaches, 1);
    assert_eq!(s.conflicts.len(), 1);
    assert_eq!(s.conflicts[0].group, GroupKey::Unit("a.service".into()));
    assert_eq!(
        s.services[0].attachment,
        ServiceAttachment::Unattached(Some(UnattachedReason::GroupConflict))
    );
    // Reported once, whatever the passes.
    let p = t.publish().unwrap();
    assert_eq!(p.new_failures.len(), 1);
    assert_eq!(p.new_failures[0].reason, AttachmentFailure::GroupConflict);
    t.retry = None;
    t.pass().await;
    assert!(t.publish().is_none_or(|p| p.new_failures.is_empty()));
    assert_eq!(t.snapshot().failures_total["unit:a.service"], 1);
}

#[tokio::test]
async fn fr_rec_5_a_failed_attachment_is_reported_once_and_retried() {
    let fake = Fake::default();
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(SVC.into(), 100);
        w.attach_errno = Some(12);
    }
    let mut t = task(
        &fake,
        setup(vec![group(1, "a.service", false)], Availability::Available),
    );
    t.units = Some(connected(&[("a.service", Some(SVC))]));
    t.pass().await;
    assert!(t.retry.is_some());
    assert_eq!(t.publish().unwrap().new_failures[0].errno, Some(12));
    t.retry = None;
    t.pass().await;
    assert!(t.publish().is_none_or(|p| p.new_failures.is_empty()));
    fake.0.lock().unwrap().attach_errno = None;
    t.retry = None;
    t.pass().await;
    assert_eq!(fake.0.lock().unwrap().attaches, 1);
    assert!(t.snapshot().failures.is_empty());
}

#[tokio::test]
async fn fr_grp_1_a_missing_feature_unlinks_and_a_transient_one_keeps() {
    let fake = Fake::default();
    fake.0
        .lock()
        .unwrap()
        .pins
        .insert(pin_path(1, 100), Some(facts(100, TAG)));
    let transient = Availability::Transient {
        reason: "ENOMEM".into(),
    };
    let mut t = task(&fake, setup(vec![group(1, "a.service", false)], transient));
    t.pass().await;
    assert!(fake.0.lock().unwrap().unlinks.is_empty());
    t.setup = setup(
        vec![group(1, "a.service", false)],
        Availability::Unavailable {
            missing: Missing::CapBpf,
            reason: "no CAP_BPF".into(),
        },
    );
    t.pass().await;
    assert_eq!(fake.0.lock().unwrap().unlinks, vec![pin_path(1, 100)]);
}

#[tokio::test]
async fn fr_grp_1_attachments_stay_while_the_manager_is_unreachable() {
    let fake = Fake::default();
    fake.0.lock().unwrap().cgroups.insert(SVC.into(), 100);
    let mut t = task(
        &fake,
        setup(vec![group(1, "a.service", false)], Availability::Available),
    );
    t.units = Some(connected(&[("a.service", Some(SVC))]));
    t.pass().await;
    t.units = Some(Units {
        link: Link::Unreachable,
        units: BTreeMap::new(),
        reloads: 0,
    });
    t.pass().await;
    assert!(fake.0.lock().unwrap().unlinks.is_empty());
    // The unit stopped (its control group gone): detached once known.
    fake.0.lock().unwrap().cgroups.clear();
    t.units = Some(connected(&[("a.service", None)]));
    t.pass().await;
    assert_eq!(fake.0.lock().unwrap().unlinks, vec![pin_path(1, 100)]);
    assert_eq!(t.snapshot().services[0].attachment, ServiceAttachment::Stopped);
}

#[tokio::test]
async fn fr_grp_1_a_restarted_service_is_attached_to_its_new_control_group() {
    let fake = Fake::default();
    fake.0.lock().unwrap().cgroups.insert(SVC.into(), 100);
    let mut t = task(
        &fake,
        setup(vec![group(1, "a.service", false)], Availability::Available),
    );
    t.units = Some(connected(&[("a.service", Some(SVC))]));
    t.pass().await;
    {
        // The same path, another control group; the old link's ID reads 0.
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(SVC.into(), 101);
        w.pins.insert(pin_path(1, 100), Some(facts(0, TAG)));
    }
    t.pass().await;
    let w = fake.0.lock().unwrap();
    assert!(w.unlinks.contains(&pin_path(1, 100)));
    assert!(w.pins.contains_key(&pin_path(1, 101)));
    assert_eq!(w.attaches, 2);
}

#[tokio::test]
async fn fr_grp_1_without_the_bus_unit_groups_are_unavailable() {
    let fake = Fake::default();
    fake.0
        .lock()
        .unwrap()
        .pins
        .insert(pin_path(1, 100), Some(facts(100, TAG)));
    let mut s = setup(vec![group(1, "a.service", true)], Availability::Available);
    s.bus_missing = true;
    let mut t = task(&fake, s);
    t.pass().await;
    assert_eq!(fake.0.lock().unwrap().unlinks, vec![pin_path(1, 100)]);
    let snap = t.snapshot();
    assert!(snap.bus_missing);
    assert_eq!(
        snap.services[0].attachment,
        ServiceAttachment::Unattached(Some(UnattachedReason::GroupsUnavailable))
    );
}

#[test]
fn availability_reads_the_childs_outcome() {
    let killed = avail::Outcome {
        bpf_allowed: Some(false),
        groups: None,
    };
    assert!(matches!(
        Availability::of(&killed),
        Availability::Unavailable {
            missing: Missing::BpfFiltered,
            ..
        }
    ));
    let lost = avail::Outcome {
        bpf_allowed: None,
        groups: None,
    };
    assert!(matches!(Availability::of(&lost), Availability::Transient { .. }));
}

/// A handshake request from this test process, as the peer in `cg`.
fn request(name: &str, unit: Result<Unit, String>, cg: &str) -> handshake::Request {
    handshake::Request {
        name: name.into(),
        unit: unit.unwrap(),
        cgroup: cg.into(),
        peer: crate::groups::cgroup::Process::current().unwrap(),
        attach_by: Instant::now() + Duration::from_secs(5),
    }
}

/// This process's control group: the peer's revalidation reads it.
fn own_cgroup() -> String {
    crate::groups::cgroup::Process::current().unwrap().cgroup().unwrap()
}

#[tokio::test]
async fn fr_grp_2_a_handshake_attaches_once_and_reuses_the_live_attachment() {
    let fake = Fake::default();
    let cg = own_cgroup();
    fake.0.lock().unwrap().cgroups.insert(cg.clone(), 100);
    let mut t = task(
        &fake,
        setup(vec![group(1, "a.service", false)], Availability::Available),
    );
    t.units = Some(connected(&[("a.service", None)]));
    let o = t
        .handshake(request("a.service", running("a.service", Some(&cg)), &cg))
        .await;
    assert_eq!(o, Outcome::Attached);
    assert_eq!(fake.0.lock().unwrap().attaches, 1);
    assert!(!fake.0.lock().unwrap().record.as_ref().unwrap().attachments[0].in_place);
    // The snapshot the manager published with the fresh resolution (before
    // answering it): a pass keeps the attachment; a second handshake (a
    // restart in the same control group) reuses it.
    t.units = Some(connected(&[("a.service", Some(&cg))]));
    t.pass().await;
    let o = t
        .handshake(request("a.service", running("a.service", Some(&cg)), &cg))
        .await;
    assert_eq!(o, Outcome::Attached);
    assert_eq!(fake.0.lock().unwrap().attaches, 1);
    assert_eq!(t.snapshot().services[0].attachment, ServiceAttachment::Attached);
}

#[tokio::test]
async fn fr_grp_2_an_attachment_in_place_reused_by_a_handshake_covers_the_new_start() {
    let fake = Fake::default();
    let cg = own_cgroup();
    fake.0.lock().unwrap().cgroups.insert(cg.clone(), 100);
    let mut t = task(
        &fake,
        setup(vec![group(1, "a.service", false)], Availability::Available),
    );
    // Seen running (activating) before its handshake: attached in place.
    t.units = Some(connected(&[("a.service", Some(&cg))]));
    t.pass().await;
    assert_eq!(t.snapshot().services[0].attachment, ServiceAttachment::AttachedInPlace);
    let o = t
        .handshake(request("a.service", running("a.service", Some(&cg)), &cg))
        .await;
    assert_eq!(o, Outcome::Attached);
    assert_eq!(fake.0.lock().unwrap().attaches, 1);
    assert_eq!(t.snapshot().services[0].attachment, ServiceAttachment::Attached);
}

#[tokio::test]
async fn fr_grp_2_a_former_incarnations_link_is_replaced_never_doubled() {
    let fake = Fake::default();
    let cg = own_cgroup();
    fake.0.lock().unwrap().cgroups.insert(cg.clone(), 100);
    let mut t = task(
        &fake,
        setup(vec![group(1, "a.service", false)], Availability::Available),
    );
    t.units = Some(connected(&[("a.service", Some(&cg))]));
    t.pass().await;
    // The control group is recreated at the same path: the old link's
    // `cgroup_id` reads 0.
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(cg.clone(), 101);
        w.pins.insert(pin_path(1, 100), Some(facts(0, TAG)));
    }
    let o = t
        .handshake(request("a.service", running("a.service", Some(&cg)), &cg))
        .await;
    assert_eq!(o, Outcome::Attached);
    let w = fake.0.lock().unwrap();
    assert!(w.unlinks.contains(&pin_path(1, 100)));
    assert_eq!(w.attaches, 2);
    assert_eq!(w.pins.len(), 1);
}

#[tokio::test]
async fn fr_grp_1_two_names_of_one_service_are_never_attached() {
    let fake = Fake::default();
    let cg = own_cgroup();
    fake.0.lock().unwrap().cgroups.insert(cg.clone(), 100);
    for terminal in [false, true] {
        let mut t = task(
            &fake,
            setup(
                vec![group(1, "real.service", false), group(2, "alias.service", terminal)],
                Availability::Available,
            ),
        );
        t.units = Some(connected(&[]));
        let mut unit = running("real.service", Some(&cg)).unwrap();
        unit.names.push("alias.service".into());
        let o = t.handshake(request("real.service", Ok(unit), &cg)).await;
        if terminal {
            assert!(matches!(o, Outcome::Refused(crate::doc::ErrorCode::GroupConflict, _)));
        } else {
            assert_eq!(o, Outcome::Unattached(UnattachedReason::GroupConflict));
        }
    }
    assert_eq!(fake.0.lock().unwrap().attaches, 0);
}

#[tokio::test]
async fn fr_grp_2_no_attachment_after_the_deadline_and_a_vanished_peer_is_refused() {
    let fake = Fake::default();
    let cg = own_cgroup();
    fake.0.lock().unwrap().cgroups.insert(cg.clone(), 100);
    let mut t = task(&fake, setup(vec![group(1, "a.service", true)], Availability::Available));
    t.units = Some(connected(&[("a.service", None)]));
    let mut late = request("a.service", running("a.service", Some(&cg)), &cg);
    late.attach_by = Instant::now() - Duration::from_millis(1);
    assert!(matches!(
        t.handshake(late).await,
        Outcome::Refused(crate::doc::ErrorCode::AttachmentFailed, _)
    ));
    assert_eq!(fake.0.lock().unwrap().attaches, 0);
    // Another process (a start time that is not this one's).
    let mut gone = request("a.service", running("a.service", Some(&cg)), &cg);
    gone.peer.start += 1;
    assert!(matches!(
        t.handshake(gone).await,
        Outcome::Refused(crate::doc::ErrorCode::TargetChanged, _)
    ));
    // Groups unavailable: a terminal group is refused, nothing attached.
    t.setup.tested = Some(Tested {
        availability: Availability::Unavailable {
            missing: avail::Missing::CapBpf,
            reason: "x".into(),
        },
        invocation: Invocation::Startup,
        at: now(),
    });
    assert!(matches!(
        t.handshake(request("a.service", running("a.service", Some(&cg)), &cg))
            .await,
        Outcome::Refused(crate::doc::ErrorCode::GroupsUnavailable, _)
    ));
}

#[tokio::test]
async fn fr_grp_2_a_service_kept_from_starting_until_it_runs() {
    let fake = Fake::default();
    let mut t = task(&fake, setup(vec![group(1, "a.service", true)], Availability::Available));
    t.units = Some(connected(&[("a.service", None)]));
    t.answered.insert(
        "a.service".into(),
        Answered::new(Outcome::Unattached(UnattachedReason::ManagerUnreachable), true, None),
    );
    assert_eq!(t.snapshot().services[0].attachment, ServiceAttachment::KeptFromStarting);
    // It runs (started some other way): no longer kept.
    fake.0.lock().unwrap().cgroups.insert(SVC.into(), 100);
    t.units = Some(connected(&[("a.service", Some(SVC))]));
    t.pass().await;
    assert!(t.answered.is_empty());
    assert_eq!(t.snapshot().services[0].attachment, ServiceAttachment::AttachedInPlace);
}

/// A handshake entry as systemd reports it: the binary under test (the
/// effective check compares with `/proc/self/exe`), `attach --unit NAME`
/// and the flags.
fn entry(name: &str, fail_closed: bool, flags: &[&str]) -> effective::Exec {
    let binary = effective::own_binary().unwrap();
    let mut argv = vec![binary.clone(), "attach".into(), "--unit".into(), name.into()];
    if fail_closed {
        argv.push("--fail-closed".into());
    }
    effective::Exec {
        path: binary,
        argv,
        flags: flags.iter().map(|f| (*f).to_owned()).collect(),
    }
}

/// The generator's drop-in, as `DropInPaths` lists it.
fn generated(name: &str) -> Vec<String> {
    vec![format!("{}/{name}.d/{}", effective::GENERATOR_DIR, effective::DROP_IN)]
}

fn effective_entry(name: &str, fail_closed: bool) -> Handshake {
    (vec![entry(name, fail_closed, &["privileged"])], generated(name))
}

fn missing_entry() -> Handshake {
    (Vec::new(), Vec::new())
}

type Shared = Arc<Mutex<Script>>;

/// A task with the scripted manager, connected, the services of `groups`
/// known and running.
fn task_with_manager(groups: Vec<GroupSpec>, script: &Shared) -> Task<Fake> {
    let fake = Fake::default();
    let names: Vec<String> = groups.iter().filter_map(|g| g.unit().map(str::to_owned)).collect();
    let mut t = task(&fake, setup(groups, Availability::Available));
    t.manager = Some(Manager::scripted(script.clone()));
    t.units = Some(Units {
        link: Link::Connected,
        units: names
            .iter()
            .map(|n| (n.clone(), running(n, Some(&format!("/system.slice/{n}")))))
            .collect(),
        reloads: 1,
    });
    t
}

fn script(before: &[(&str, Handshake)], after: &[(&str, Handshake)]) -> Shared {
    Arc::new(Mutex::new(Script {
        before: before.iter().map(|(n, h)| ((*n).to_owned(), h.clone())).collect(),
        after: after.iter().map(|(n, h)| ((*n).to_owned(), h.clone())).collect(),
        ..Default::default()
    }))
}

#[tokio::test]
async fn fr_grp_2_startup_reloads_the_manager_only_when_a_handshake_is_not_effective() {
    // Every handshake effective: read once, no reload.
    let s = script(
        &[
            ("a.service", effective_entry("a.service", true)),
            ("b.service", effective_entry("b.service", false)),
        ],
        &[],
    );
    let mut t = task_with_manager(vec![group(1, "a.service", true), group(2, "b.service", false)], &s);
    t.check_effective().await;
    assert_eq!(s.lock().unwrap().reloads, 0);
    assert_eq!(t.effective["a.service"], effective::State::Effective);
    assert_eq!(t.effective["b.service"], effective::State::Effective);
    assert_eq!(t.owed, None);
    assert_eq!(t.confirmed, None, "a startup's check confirms nothing");
    // Nothing owed and no manager reload since: not read again.
    t.check_effective().await;
    assert_eq!(s.lock().unwrap().reads.len(), 1);

    // One missing (the configuration was written after the generator ran):
    // one reload, then read again, effective.
    let s = script(
        &[("a.service", missing_entry())],
        &[("a.service", effective_entry("a.service", true))],
    );
    let mut t = task_with_manager(vec![group(1, "a.service", true)], &s);
    t.check_effective().await;
    let sc = s.lock().unwrap();
    assert_eq!(sc.reloads, 1);
    assert_eq!(sc.reads.len(), 2);
    drop(sc);
    assert_eq!(t.effective["a.service"], effective::State::Effective);
    assert_eq!(t.snapshot().services[0].handshake, Some(effective::State::Effective));
}

#[tokio::test]
async fn fr_grp_2_a_mismatch_the_reload_does_not_fix_stays_in_the_status() {
    // An administrator's drop-in of the same name shadows the generated
    // one: the reload changes nothing.
    let shadowed = (
        Vec::new(),
        vec!["/etc/systemd/system/a.service.d/polywan-attach.conf".to_owned()],
    );
    let s = script(&[("a.service", shadowed.clone())], &[("a.service", shadowed)]);
    let mut t = task_with_manager(vec![group(1, "a.service", false)], &s);
    t.check_effective().await;
    assert_eq!(s.lock().unwrap().reloads, 1);
    assert_eq!(t.effective["a.service"], effective::State::Shadowed);
    assert_eq!(t.snapshot().services[0].handshake, Some(effective::State::Shadowed));
}

#[tokio::test]
async fn fr_grp_2_a_reload_names_only_the_services_it_changed() {
    // b's handshake is ignored (`-`) before the reload; the reload makes a
    // terminal and the manager's reload leaves a without --fail-closed.
    let ignored = (
        vec![entry("b.service", false, &["privileged", "ignore-failure"])],
        generated("b.service"),
    );
    let s = script(
        &[
            ("a.service", effective_entry("a.service", false)),
            ("b.service", ignored.clone()),
        ],
        &[
            ("a.service", effective_entry("a.service", false)),
            ("b.service", ignored),
        ],
    );
    let mut t = task_with_manager(vec![group(1, "a.service", false), group(2, "b.service", false)], &s);
    t.setup.groups[0].terminal = true;
    t.setup.expected.get_mut("a.service").unwrap().fail_closed = true;
    t.owed = Some(Owed::Reload {
        seq: 7,
        changed: true,
        services: ["a.service".to_owned()].into(),
    });
    t.check_effective().await;
    assert_eq!(s.lock().unwrap().reloads, 1);
    let (seq, failed) = t.confirmed.clone().unwrap();
    assert_eq!(seq, 7);
    assert_eq!(
        failed,
        vec![Failed::Mismatch {
            unit: "a.service".into(),
            state: effective::State::WrongArguments,
        }],
        "b's mismatch, which the reload did not cause, is not in its answer"
    );
    assert_eq!(t.effective["b.service"], effective::State::Ignored);
    assert_eq!(t.owed, None);
}

#[tokio::test]
async fn fr_grp_2_a_reload_that_changes_no_handshake_asks_no_manager_reload() {
    let s = script(&[("a.service", missing_entry())], &[]);
    let mut t = task_with_manager(vec![group(1, "a.service", false)], &s);
    t.owed = Some(Owed::Reload {
        seq: 3,
        changed: false,
        services: BTreeSet::new(),
    });
    t.check_effective().await;
    let sc = s.lock().unwrap();
    assert_eq!(sc.reloads, 0);
    assert_eq!(sc.reads.len(), 1, "read again for the status");
    drop(sc);
    assert_eq!(t.confirmed, Some((3, Vec::new())));
    assert_eq!(t.effective["a.service"], effective::State::Missing);
}

#[tokio::test]
async fn fr_grp_2_a_failed_manager_reload_is_a_failed_step() {
    let s = script(&[("a.service", missing_entry())], &[]);
    s.lock().unwrap().reload_error = Some("access denied".into());
    let mut t = task_with_manager(vec![group(1, "a.service", false)], &s);
    t.owed = Some(Owed::Reload {
        seq: 4,
        changed: true,
        services: ["a.service".to_owned()].into(),
    });
    t.check_effective().await;
    let (_, failed) = t.confirmed.clone().unwrap();
    assert!(
        failed.contains(&Failed::ManagerReload("access denied".into())),
        "{failed:?}"
    );
    assert!(
        failed.contains(&Failed::Mismatch {
            unit: "a.service".into(),
            state: effective::State::Missing,
        }),
        "{failed:?}"
    );

    // A failed reading: the earlier states kept, the step failed.
    let s = script(&[], &[]);
    s.lock().unwrap().read_error = Some("timed out".into());
    let mut t = task_with_manager(vec![group(1, "a.service", false)], &s);
    t.effective.insert("a.service".into(), effective::State::Effective);
    t.owed = Some(Owed::Reload {
        seq: 5,
        changed: false,
        services: BTreeSet::new(),
    });
    t.check_effective().await;
    assert_eq!(t.confirmed, Some((5, vec![Failed::Read("timed out".into())])));
    assert_eq!(t.effective["a.service"], effective::State::Effective);
}

#[tokio::test]
async fn fr_grp_2_a_reload_while_the_manager_is_unreachable() {
    let s = script(&[], &[]);
    let mut t = task_with_manager(vec![group(1, "a.service", false)], &s);
    t.units.as_mut().unwrap().link = Link::Unreachable;
    // Nothing to ask the manager for: confirmed at once, without failure.
    t.owed = Some(Owed::Reload {
        seq: 1,
        changed: false,
        services: BTreeSet::new(),
    });
    t.check_effective().await;
    assert_eq!(t.confirmed.take(), Some((1, Vec::new())));
    // Changed handshakes need the manager: a failed step.
    t.owed = Some(Owed::Reload {
        seq: 2,
        changed: true,
        services: ["a.service".to_owned()].into(),
    });
    t.check_effective().await;
    assert!(matches!(
        t.confirmed.take(),
        Some((2, f)) if matches!(f.as_slice(), [Failed::ManagerReload(_)])
    ));
    // At startup: owed until the connection.
    t.owed = Some(Owed::Startup);
    t.check_effective().await;
    assert_eq!(t.owed, Some(Owed::Startup));
    assert!(s.lock().unwrap().reads.is_empty());
}

#[tokio::test]
async fn fr_grp_2_an_unrelated_manager_reload_reads_the_handshakes_again() {
    let s = script(&[("a.service", effective_entry("a.service", false))], &[]);
    let mut t = task_with_manager(vec![group(1, "a.service", false)], &s);
    t.check_effective().await;
    assert_eq!(t.effective["a.service"], effective::State::Effective);
    // An administrator's drop-in resets ExecStartPre=, then daemon-reload:
    // the reload count moves, the handshakes are read again, no manager
    // reload is asked for (nothing owed).
    s.lock().unwrap().before.insert("a.service".into(), missing_entry());
    t.units.as_mut().unwrap().reloads += 1;
    t.check_effective().await;
    assert_eq!(s.lock().unwrap().reloads, 0);
    assert_eq!(s.lock().unwrap().reads.len(), 2);
    assert_eq!(t.effective["a.service"], effective::State::Missing);
}

#[tokio::test]
async fn fr_grp_2_unknown_services_and_a_missing_bus_are_not_read() {
    let s = script(&[("a.service", effective_entry("a.service", false))], &[]);
    let mut t = task_with_manager(vec![group(1, "a.service", false), group(2, "gone.service", false)], &s);
    t.units.as_mut().unwrap().units.insert(
        "gone.service".into(),
        Ok(Unit {
            load_state: "not-found".into(),
            ..running("gone.service", None).unwrap()
        }),
    );
    t.check_effective().await;
    // Every registered service is asked (the manager resolves each afresh
    // and skips those it does not know, as the scripted one does).
    assert_eq!(
        s.lock().unwrap().reads,
        vec![vec!["a.service".to_owned(), "gone.service".to_owned()]]
    );
    assert!(!t.effective.contains_key("gone.service"));
    // A slice and a known conflict have no handshake to check.
    let s = script(&[], &[]);
    let mut t = task_with_manager(
        vec![group(1, "a.slice", false), group(2, "systemd-resolved.service", false)],
        &s,
    );
    t.check_effective().await;
    assert_eq!(s.lock().unwrap().reads, vec![Vec::<String>::new()]);
    assert_eq!(s.lock().unwrap().reloads, 0);
    // No bus: nothing read, a reload confirmed at once.
    let s = script(&[], &[]);
    let mut t = task_with_manager(vec![group(1, "a.service", false)], &s);
    t.effective.insert("a.service".into(), effective::State::Missing);
    t.setup.bus_missing = true;
    t.owed = Some(Owed::Reload {
        seq: 9,
        changed: true,
        services: ["a.service".to_owned()].into(),
    });
    t.check_effective().await;
    assert!(t.effective.is_empty());
    assert_eq!(t.confirmed, Some((9, Vec::new())));
    assert!(s.lock().unwrap().reads.is_empty());
}

#[tokio::test]
async fn fr_grp_2_kept_from_starting_while_the_manager_cannot_say_whether_it_runs() {
    // No bus: a terminal service's handshake was refused; the status says
    // it was kept from starting, not that it runs unattached.
    let fake = Fake::default();
    let mut s = setup(
        vec![group(1, "a.service", true), group(2, "b.service", false)],
        Availability::Available,
    );
    s.bus_missing = true;
    let mut t = task(&fake, s);
    t.answered.insert(
        "a.service".into(),
        Answered::new(
            Outcome::Refused(crate::doc::ErrorCode::GroupsUnavailable, String::new()),
            true,
            None,
        ),
    );
    let snap = t.snapshot();
    assert_eq!(snap.services[0].attachment, ServiceAttachment::KeptFromStarting);
    assert_eq!(
        snap.services[1].attachment,
        ServiceAttachment::Unattached(Some(UnattachedReason::GroupsUnavailable))
    );
    // The manager not answering (a cold boot with the bus late).
    let mut t = task(&fake, setup(vec![group(1, "a.service", true)], Availability::Available));
    t.units = Some(Units {
        link: Link::Unreachable,
        units: BTreeMap::new(),
        reloads: 0,
    });
    t.answered.insert(
        "a.service".into(),
        Answered::new(
            Outcome::Refused(crate::doc::ErrorCode::ManagerUnreachable, String::new()),
            true,
            None,
        ),
    );
    assert_eq!(t.snapshot().services[0].attachment, ServiceAttachment::KeptFromStarting);
}

#[test]
fn fr_grp_2_kept_from_starting_ends_only_with_a_later_run() {
    let refused = Outcome::Refused(crate::doc::ErrorCode::AttachmentFailed, String::new());
    let unit = |active: &str, cg: Option<&str>, id: u64| Unit {
        active_state: active.into(),
        control_group: cg.map(str::to_owned),
        control_group_id: id,
        ..running("a.service", None).unwrap()
    };
    let mut a = Answered::new(refused.clone(), true, Some(5));
    // The refused start's own control group, while it fails.
    assert!(!a.ran_since(&unit("activating", Some(SVC), 5)));
    assert!(!a.ran_since(&unit("deactivating", Some(SVC), 5)));
    // Another start (another control group), or the service active.
    assert!(a.ran_since(&unit("activating", Some(SVC), 6)));
    assert!(a.ran_since(&unit("active", Some(SVC), 5)));
    // Without a resolution: only after a stop seen, or active.
    let mut b = Answered::new(refused, true, None);
    assert!(!b.ran_since(&unit("activating", Some(SVC), 7)));
    b.gone = true;
    assert!(b.ran_since(&unit("activating", Some(SVC), 7)));
    a.gone = true;
    assert!(a.ran_since(&unit("activating", Some(SVC), 5)));
}

#[tokio::test]
async fn fr_grp_2_a_handshake_for_a_name_now_designating_another_unit_is_refused() {
    let fake = Fake::default();
    let cg = own_cgroup();
    fake.0.lock().unwrap().cgroups.insert(cg.clone(), 100);
    let mut t = task(
        &fake,
        setup(vec![group(1, "alias.service", false)], Availability::Available),
    );
    // The request resolved the alias to a.service; the manager has since
    // published it designating b.service (re-pointed).
    let mut units = connected(&[]);
    units.units.insert(
        "alias.service".into(),
        running("b.service", Some("/system.slice/b.service")),
    );
    t.units = Some(units);
    let o = t
        .handshake(request("alias.service", running("a.service", Some(&cg)), &cg))
        .await;
    assert!(
        matches!(o, Outcome::Refused(crate::doc::ErrorCode::TargetChanged, _)),
        "{o:?}"
    );
    assert_eq!(fake.0.lock().unwrap().attaches, 0);
}

#[tokio::test]
async fn fr_grp_2_a_handshake_keeps_an_attachment_it_cannot_inspect() {
    let fake = Fake::default();
    let cg = own_cgroup();
    fake.0.lock().unwrap().cgroups.insert(cg.clone(), 100);
    let mut t = task(
        &fake,
        setup(vec![group(1, "a.service", false)], Availability::Available),
    );
    t.units = Some(connected(&[("a.service", Some(&cg))]));
    t.pass().await;
    // Its link cannot be read now: kept (the requester may run in a live
    // service), the handshake refused.
    fake.0.lock().unwrap().pins.insert(pin_path(1, 100), None);
    let o = t
        .handshake(request("a.service", running("a.service", Some(&cg)), &cg))
        .await;
    assert!(
        matches!(o, Outcome::Refused(crate::doc::ErrorCode::AttachmentFailed, _)),
        "{o:?}"
    );
    let w = fake.0.lock().unwrap();
    assert!(w.unlinks.is_empty());
    assert_eq!(w.attaches, 1);
}
