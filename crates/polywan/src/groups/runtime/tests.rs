use std::sync::{Arc, Mutex};

use super::*;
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
    Setup {
        mask: FwMask::DEFAULT,
        groups,
        tested: Some(Tested {
            availability,
            invocation: Invocation::Startup,
            at: now(),
        }),
        bus_missing: false,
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
    }
}

fn task(fake: &Fake, s: Setup) -> Task<Fake> {
    let (units_tx, _) = mpsc::channel(1);
    let (link_tx, _) = watch::channel(None);
    let mut t = Task::new(fake.clone(), None, units_tx, tokio::runtime::Handle::current(), link_tx);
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
