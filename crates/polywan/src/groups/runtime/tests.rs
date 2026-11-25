use std::sync::{Arc, Mutex};

use super::apps::{PER_UID, WANTS_PER_UID};
use super::follow;
use super::tree::{PER_MANAGER, WALK_PER_UID};
use super::*;
use crate::doc::ErrorCode;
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
    /// The link attached and not pinned yet (its control group's ID).
    held: Option<u64>,
    pin_fails: bool,
    /// The record as it was when each pin was made.
    record_at_pin: Vec<Option<Record>>,
    find_error: Option<String>,
    finds: u32,
    /// Watched directories by path, with their descriptors.
    watched: BTreeMap<String, i32>,
    /// The last watch descriptor given (never reused, as inotify's).
    next_wd: i32,
    watch_fails: bool,
    unwatched: Vec<i32>,
    /// PolyWAN's own control group cannot be read.
    own_unknown: bool,
    /// PolyWAN's program cannot be loaded.
    tag_fails: bool,
    /// Paths whose opening fails with an I/O error (EACCES).
    unreadable: BTreeSet<String>,
    /// Pins cannot be removed.
    remove_fails: bool,
    /// The record cannot be written.
    record_fails: bool,
    /// Link inspections made.
    inspects: u32,
    /// Processes by PID (design note 16 D5).
    procs: BTreeMap<u32, cgroup::ProcInfo>,
    /// PIDs whose reading fails (EACCES).
    proc_unreadable: BTreeSet<u32>,
    /// The attachments made and the pins removed, in order.
    calls: Vec<String>,
    /// The control groups opened, in order.
    opened: Vec<String>,
    /// Control groups whose attachment the kernel refuses.
    attach_fails_at: BTreeSet<String>,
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
        if self.0.lock().unwrap().tag_fails {
            return Err("not loaded".into());
        }
        Ok(TAG)
    }

    fn open(&mut self, path: &str) -> Result<Opened, OpenError> {
        self.0.lock().unwrap().opened.push(path.to_owned());
        if self.0.lock().unwrap().unreadable.contains(path) {
            return Err(OpenError::Io(io::Error::from_raw_os_error(13)));
        }
        let inode = *self.0.lock().unwrap().cgroups.get(path).ok_or(OpenError::Gone)?;
        Ok(Opened {
            path: path.to_owned(),
            dir: std::fs::File::open("/").unwrap(),
            inode,
        })
    }

    fn inspect(&mut self, pin: &Path) -> Inspection {
        let mut w = self.0.lock().unwrap();
        w.inspects += 1;
        match w.pins.get(pin) {
            None => Inspection::Gone,
            Some(None) => Inspection::Unknown("unreadable".into()),
            Some(Some(f)) => Inspection::Facts(f.clone()),
        }
    }

    fn attach(&mut self, group: Number, _: FieldValue, cg: &Opened) -> Result<(PathBuf, u64), AttachError> {
        let mut w = self.0.lock().unwrap();
        if w.attach_fails_at.contains(&cg.path) {
            return Err(AttachError {
                errno: Some(12),
                detail: "refused".into(),
            });
        }
        if let Some(e) = w.attach_errno {
            return Err(AttachError {
                errno: Some(e),
                detail: "refused".into(),
            });
        }
        w.attaches += 1;
        w.calls.push(format!("attach {} {}", group.get(), cg.path));
        let p = pin_path(group.get(), cg.inode);
        w.pins.insert(p.clone(), Some(facts(cg.inode, TAG)));
        Ok((p, cg.inode))
    }

    fn remove(&mut self, pin: &Path) -> io::Result<()> {
        let mut w = self.0.lock().unwrap();
        if w.remove_fails {
            return Err(io::Error::from_raw_os_error(1));
        }
        w.pins.remove(pin);
        w.unlinks.push(pin.to_owned());
        w.calls
            .push(format!("remove {}", pin.file_name().unwrap().to_string_lossy()));
        Ok(())
    }

    fn write_record(&mut self, record: &Record) -> Result<(), String> {
        let mut w = self.0.lock().unwrap();
        if w.record_fails {
            return Err("no space left on device".into());
        }
        w.record = Some(record.clone());
        Ok(())
    }

    fn read_record(&mut self) -> Option<Record> {
        self.0.lock().unwrap().record.clone()
    }

    fn attach_held(&mut self, _: FieldValue, cg: &Opened) -> Result<u64, AttachError> {
        let mut w = self.0.lock().unwrap();
        if w.attach_fails_at.contains(&cg.path) {
            return Err(AttachError {
                errno: Some(12),
                detail: "refused".into(),
            });
        }
        if let Some(e) = w.attach_errno {
            return Err(AttachError {
                errno: Some(e),
                detail: "refused".into(),
            });
        }
        w.attaches += 1;
        w.held = Some(cg.inode);
        Ok(cg.inode)
    }

    fn pin_held(&mut self, group: Number, cgroup_id: u64) -> Result<PathBuf, AttachError> {
        let mut w = self.0.lock().unwrap();
        let held = w.held.take();
        if w.pin_fails || held != Some(cgroup_id) {
            return Err(AttachError {
                errno: None,
                detail: "pin refused".into(),
            });
        }
        let record = w.record.clone();
        w.record_at_pin.push(record);
        let p = pin_path(group.get(), cgroup_id);
        w.pins.insert(p.clone(), Some(facts(cgroup_id, TAG)));
        Ok(p)
    }

    fn drop_held(&mut self) {
        self.0.lock().unwrap().held = None;
    }

    fn find(&mut self, ids: &BTreeSet<u64>) -> Result<BTreeMap<u64, String>, String> {
        let mut w = self.0.lock().unwrap();
        w.finds += 1;
        if let Some(e) = &w.find_error {
            return Err(e.clone());
        }
        Ok(w.cgroups
            .iter()
            .filter(|(_, i)| ids.contains(i))
            .map(|(p, i)| (*i, p.clone()))
            .collect())
    }

    fn own_cgroup(&mut self) -> Option<String> {
        let unknown = self.0.lock().unwrap().own_unknown;
        (!unknown).then(|| OWN.into())
    }

    fn watch(&mut self, dir: &Opened) -> io::Result<i32> {
        let mut w = self.0.lock().unwrap();
        if w.watch_fails {
            return Err(io::Error::from_raw_os_error(28));
        }
        if let Some(wd) = w.watched.get(&dir.path) {
            return Ok(*wd);
        }
        w.next_wd += 1;
        let wd = w.next_wd;
        w.watched.insert(dir.path.clone(), wd);
        Ok(wd)
    }

    fn unwatch(&mut self, wd: i32) -> bool {
        let mut w = self.0.lock().unwrap();
        let had = w.watched.values().any(|d| *d == wd);
        w.watched.retain(|_, d| *d != wd);
        w.unwatched.push(wd);
        had
    }

    fn events(&mut self) -> io::Result<WatchStream> {
        Err(io::Error::other("no watcher in the fake"))
    }

    fn watch_events(&mut self, dir: &Opened) -> io::Result<i32> {
        let mut w = self.0.lock().unwrap();
        if w.watch_fails {
            return Err(io::Error::from_raw_os_error(28));
        }
        let path = format!("{}/cgroup.events", dir.path);
        if let Some(wd) = w.watched.get(&path) {
            return Ok(*wd);
        }
        w.next_wd += 1;
        let wd = w.next_wd;
        w.watched.insert(path, wd);
        Ok(wd)
    }

    fn process(&mut self, pid: u32) -> io::Result<Option<cgroup::ProcInfo>> {
        let w = self.0.lock().unwrap();
        if w.proc_unreadable.contains(&pid) {
            return Err(io::Error::from_raw_os_error(13));
        }
        Ok(w.procs.get(&pid).cloned())
    }

    fn stat(&mut self, pid: u32) -> io::Result<Option<(u32, u64)>> {
        Ok(self.process(pid)?.map(|p| (p.ppid, p.start)))
    }

    fn procs(&mut self, dir: &Opened, max: usize) -> io::Result<Vec<u32>> {
        let w = self.0.lock().unwrap();
        Ok(w.procs
            .iter()
            .filter(|(_, p)| p.cgroup.as_deref() == Some(dir.path.as_str()))
            .map(|(pid, _)| *pid)
            .take(max)
            .collect())
    }

    fn open_root(&mut self) -> Result<Opened, OpenError> {
        Ok(Opened {
            path: "/".into(),
            dir: std::fs::File::open("/").unwrap(),
            inode: 1,
        })
    }

    fn children(&mut self, dir: &Opened) -> io::Result<Vec<String>> {
        let w = self.0.lock().unwrap();
        if w.unreadable.contains(&dir.path) {
            return Err(io::Error::from_raw_os_error(13));
        }
        let prefix = if dir.path == "/" {
            "/".to_owned()
        } else {
            format!("{}/", dir.path)
        };
        let mut names: Vec<String> = w
            .cgroups
            .range(prefix.clone()..)
            .map(|(p, _)| p)
            .take_while(|p| p.starts_with(&prefix))
            .filter_map(|p| {
                let name = &p[prefix.len()..];
                (!name.contains('/')).then(|| name.to_owned())
            })
            .collect();
        names.sort();
        Ok(names)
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

/// The fake kernel's PolyWAN control group.
const OWN: &str = "/system.slice/polywan.service";

/// Night decision 40 (c): a slice holding PolyWAN is never attached, shown,
/// not retried, while the others are attached.
#[tokio::test]
async fn d40_a_slice_holding_polywan_is_never_attached() {
    let fake = Fake::default();
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert("/system.slice".into(), 10);
        w.cgroups.insert("/s.slice".into(), 20);
    }
    let mut t = task(
        &fake,
        setup(
            vec![group(1, "system.slice", true), group(2, "s.slice", false)],
            Availability::Available,
        ),
    );
    t.units = Some(connected(&[
        ("system.slice", Some("/system.slice")),
        ("s.slice", Some("/s.slice")),
    ]));
    t.pass().await;
    let s = t.snapshot();
    {
        let w = fake.0.lock().unwrap();
        assert_eq!(w.attaches, 1);
        assert!(w.pins.contains_key(&pin_path(2, 20)));
    }
    assert_eq!(
        s.holds_own,
        vec![HoldsOwn {
            group: GroupKey::Unit("system.slice".into()),
            cgroup: "/system.slice".into(),
            own: OWN.into(),
        }]
    );
    assert!(s.failures.is_empty() && t.retry.is_none(), "not a failure, not retried");
    assert!(s.groups[0].pending.is_empty() && s.groups[0].attached.is_empty());
    // Every pass keeps it unattached and shown.
    t.pass().await;
    assert_eq!(fake.0.lock().unwrap().attaches, 1);
    assert_eq!(t.snapshot().holds_own.len(), 1);
    // The configuration corrected: shown no more.
    t.setup = setup(vec![group(2, "s.slice", false)], Availability::Available);
    t.pass().await;
    assert!(t.snapshot().holds_own.is_empty());
}

/// Decision 40 (c) at start and later: a pin on a slice holding PolyWAN is
/// removed, not adopted; an attachment kept on one is detached.
#[tokio::test]
async fn d40_a_pin_or_an_attachment_on_a_slice_holding_polywan_is_removed() {
    let fake = Fake::default();
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert("/system.slice".into(), 10);
        w.pins.insert(pin_path(1, 10), Some(facts(10, TAG)));
    }
    let mut t = task(
        &fake,
        setup(vec![group(1, "system.slice", false)], Availability::Available),
    );
    t.units = Some(connected(&[("system.slice", Some("/system.slice"))]));
    t.pass().await;
    {
        let w = fake.0.lock().unwrap();
        assert!(
            w.unlinks.contains(&pin_path(1, 10)),
            "the pin found at start is removed"
        );
        assert!(w.pins.is_empty() && w.attaches == 0);
    }
    assert!(t.attachments.is_empty() && t.waiting.is_empty());
    assert_eq!(t.snapshot().holds_own.len(), 1);
    // An attachment the task holds (made before PolyWAN's control group
    // was known to be inside it) is detached by the next pass.
    let pin = pin_path(1, 10);
    fake.0.lock().unwrap().pins.insert(pin.clone(), Some(facts(10, TAG)));
    t.attachments.insert(
        (Number::new(1).unwrap(), 10),
        Attachment {
            group: Number::new(1).unwrap(),
            key: GroupKey::Unit("system.slice".into()),
            cgroup: "/system.slice".into(),
            cgroup_id: 10,
            pin: pin.clone(),
            in_place: false,
            coverage_unknown: false,
            since: now(),
            origin: None,
        },
    );
    // While its removal fails, the group is still shown (Codex R6).
    fake.0.lock().unwrap().remove_fails = true;
    t.pass().await;
    assert_eq!(t.attachments.len(), 1);
    assert_eq!(t.snapshot().holds_own.len(), 1, "shown while the removal fails");
    fake.0.lock().unwrap().remove_fails = false;
    t.pass().await;
    assert!(t.attachments.is_empty());
    assert!(!fake.0.lock().unwrap().pins.contains_key(&pin));
    assert_eq!(fake.0.lock().unwrap().attaches, 0);
}

/// Decision 40 (c), never open: while PolyWAN's own control group cannot
/// be read, no `unit` group is attached (a failure, retried), a pin found
/// at start is kept and not adopted, and a handshake is refused; once it
/// can be read, the attachment is made.
#[tokio::test]
async fn d40_an_unreadable_own_control_group_attaches_nothing() {
    let fake = Fake::default();
    {
        let mut w = fake.0.lock().unwrap();
        w.own_unknown = true;
        w.cgroups.insert(SVC.into(), 100);
        w.cgroups.insert("/s.slice".into(), 20);
        w.pins.insert(pin_path(2, 20), Some(facts(20, TAG)));
    }
    let mut t = task(
        &fake,
        setup(
            vec![group(1, "a.service", false), group(2, "s.slice", false)],
            Availability::Available,
        ),
    );
    t.units = Some(connected(&[("a.service", Some(SVC)), ("s.slice", Some("/s.slice"))]));
    t.pass().await;
    {
        let w = fake.0.lock().unwrap();
        assert_eq!(w.attaches, 0);
        assert!(w.unlinks.is_empty(), "the pin is kept");
    }
    let s = t.snapshot();
    assert_eq!(s.failures.len(), 1);
    assert!(s.holds_own.is_empty());
    assert_eq!(s.unknown.len(), 1, "the kept pin is shown");
    assert!(t.retry.is_some());
    let o = t
        .handshake(request("a.service", running("a.service", Some(SVC)), SVC))
        .await;
    assert!(matches!(o, Outcome::Refused(ErrorCode::AttachmentFailed, _)), "{o:?}");
    fake.0.lock().unwrap().own_unknown = false;
    t.retry = None;
    t.pass().await;
    let w = fake.0.lock().unwrap();
    assert_eq!(w.attaches, 1);
    assert!(w.pins.contains_key(&pin_path(2, 20)), "adopted once it can be read");
    drop(w);
    assert!(t.snapshot().failures.is_empty());
}

/// Decision 40 (c) needs nothing but the resolution: with PolyWAN's
/// program not loadable, a pin and an attachment on a slice holding PolyWAN
/// are still removed; a failure recorded while PolyWAN's own control group
/// was unknown ends once it is known to be inside.
#[tokio::test]
async fn d40_removal_needs_no_program_and_ends_an_earlier_failure() {
    let fake = Fake::default();
    {
        let mut w = fake.0.lock().unwrap();
        w.own_unknown = true;
        w.cgroups.insert("/system.slice".into(), 10);
        w.cgroups.insert("/x.slice".into(), 30);
    }
    let mut t = task(
        &fake,
        setup(
            vec![group(1, "system.slice", false), group(2, "x.slice", false)],
            Availability::Available,
        ),
    );
    t.units = Some(connected(&[
        ("system.slice", Some("/system.slice")),
        ("x.slice", Some("/x.slice")),
    ]));
    t.pass().await;
    assert_eq!(t.snapshot().failures.len(), 2);
    {
        let mut w = fake.0.lock().unwrap();
        w.own_unknown = false;
        w.tag_fails = true;
        w.pins.insert(pin_path(1, 10), Some(facts(10, TAG)));
    }
    // A pin found at start, and an attachment the task holds.
    t.started = false;
    // (An attachment on the hierarchy's root, which holds PolyWAN.)
    let x = pin_path(2, 31);
    fake.0.lock().unwrap().pins.insert(x.clone(), Some(facts(31, TAG)));
    t.attachments.insert(
        (Number::new(2).unwrap(), 31),
        Attachment {
            group: Number::new(2).unwrap(),
            key: GroupKey::Unit("x.slice".into()),
            cgroup: "/".into(),
            cgroup_id: 31,
            pin: x.clone(),
            in_place: false,
            coverage_unknown: false,
            since: now(),
            origin: None,
        },
    );
    t.retry = None;
    t.pass().await;
    let w = fake.0.lock().unwrap();
    assert!(w.unlinks.contains(&pin_path(1, 10)), "removed without the program");
    assert!(
        w.unlinks.contains(&x),
        "the attachment holding PolyWAN is detached without the program"
    );
    drop(w);
    let s = t.snapshot();
    assert_eq!(s.holds_own.len(), 1);
    assert!(
        s.failures
            .iter()
            .all(|f| f.key != GroupKey::Unit("system.slice".into())),
        "the earlier failure ended: {:?}",
        s.failures
    );
}

/// Decision 40 (c) on the handshake path.
#[tokio::test]
async fn d40_a_handshake_for_a_control_group_holding_polywan_is_refused() {
    let fake = Fake::default();
    fake.0.lock().unwrap().cgroups.insert(OWN.into(), 7);
    let mut t = task(
        &fake,
        setup(vec![group(1, "polywan.service", false)], Availability::Available),
    );
    t.units = Some(connected(&[("polywan.service", None)]));
    let o = t
        .handshake(request("polywan.service", running("polywan.service", Some(OWN)), OWN))
        .await;
    assert!(matches!(o, Outcome::Refused(ErrorCode::InvalidScope, _)), "{o:?}");
    assert_eq!(fake.0.lock().unwrap().attaches, 0);
}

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
                origin: None,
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

// Launch attachments (FR-GRP-3, design note 15 D3–D7).

fn launcher(n: u8, name: &str) -> GroupSpec {
    GroupSpec {
        key: GroupKey::Launcher(name.into()),
        number: Number::new(n).unwrap(),
        terminal: false,
    }
}

/// A launch request from this process, for its own control group, which
/// the fake knows with inode `inode`.
fn launch_request(fake: &Fake, name: &str, inode: u64) -> super::super::request::Request {
    let path = own_cgroup();
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(path.clone(), inode);
        // Its parent, which the watcher watches, and the other ancestors.
        if let Some((parent, _)) = path.rsplit_once('/')
            && !parent.is_empty()
        {
            w.cgroups.entry(parent.to_owned()).or_insert(400);
            let mut up = parent;
            let mut inode = 300;
            while let Some((above, _)) = up.rsplit_once('/')
                && !above.is_empty()
            {
                w.cgroups.entry(above.to_owned()).or_insert(inode);
                inode -= 1;
                up = above;
            }
        }
    }
    super::super::request::Request {
        name: name.into(),
        pid: false,
        target: crate::groups::cgroup::Process::current().unwrap(),
        uid: nix::unistd::getuid().as_raw(),
        opened: fake.clone().open(&path).unwrap(),
        attach_by: Instant::now() + Duration::from_secs(5),
    }
}

fn launch_task(fake: &Fake, groups: Vec<GroupSpec>) -> Task<Fake> {
    task(fake, setup(groups, Availability::Available))
}

/// A launch's scope, whatever control group runs the tests (a system
/// service on CI runners, which the repair's shape check refuses).
const LAUNCH_SCOPE: &str = "/system.slice/run-r1.scope";

/// Launcher group 1's attachment of [`LAUNCH_SCOPE`] as ID `id`, without
/// its pin.
fn insert_launch_attachment(t: &mut Task<Fake>, id: u64) {
    t.attachments.insert(
        (Number::new(1).unwrap(), id),
        Attachment {
            group: Number::new(1).unwrap(),
            key: GroupKey::Launcher("web".into()),
            cgroup: LAUNCH_SCOPE.into(),
            cgroup_id: id,
            pin: pin_path(1, id),
            in_place: false,
            coverage_unknown: false,
            since: now(),
            origin: None,
        },
    );
}

#[tokio::test]
async fn fr_grp_3_a_launch_is_recorded_before_its_pin_and_idempotent() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    t.pass().await;
    assert_eq!(t.launch(launch_request(&fake, "web", 500)).await, Outcome::Attached);
    {
        let w = fake.0.lock().unwrap();
        assert_eq!(w.attaches, 1);
        let at_pin = w.record_at_pin[0]
            .as_ref()
            .expect("the record was written before the pin");
        assert_eq!(at_pin.attachments.len(), 1);
        assert_eq!(at_pin.attachments[0].cgroup, own_cgroup());
        assert_eq!(at_pin.attachments[0].group, "launcher:web");
        assert!(w.pins.contains_key(&pin_path(1, 500)));
    }
    let a = &t.attachments[&(Number::new(1).unwrap(), 500)];
    assert!(!a.in_place && !a.coverage_unknown);
    // A repeated request for the scope reuses the live attachment.
    assert_eq!(t.launch(launch_request(&fake, "web", 500)).await, Outcome::Attached);
    assert_eq!(fake.0.lock().unwrap().attaches, 1, "never attached twice");
    // `--pid`: attached in place.
    let mut r = launch_request(&fake, "web", 501);
    r.pid = true;
    t.attachments.clear();
    assert_eq!(t.launch(r).await, Outcome::Attached);
    assert!(t.attachments[&(Number::new(1).unwrap(), 501)].in_place);
}

#[tokio::test]
async fn fr_grp_3_unknown_and_unavailable_launcher_groups() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    let Outcome::Refused(code, _) = t.launch(launch_request(&fake, "mail", 500)).await else {
        panic!("an unknown launcher group is refused");
    };
    assert_eq!(code, ErrorCode::UnknownLauncher);
    let mut terminal = launcher(1, "web");
    terminal.terminal = true;
    t.setup = setup(
        vec![terminal],
        Availability::Unavailable {
            missing: Missing::BpfFiltered,
            reason: "x".into(),
        },
    );
    let Outcome::Refused(code, _) = t.launch(launch_request(&fake, "web", 500)).await else {
        panic!("a terminal group is refused while groups are unavailable");
    };
    assert_eq!(code, ErrorCode::GroupsUnavailable);
    t.setup = setup(
        vec![launcher(1, "web")],
        Availability::Unavailable {
            missing: Missing::BpfFiltered,
            reason: "x".into(),
        },
    );
    assert_eq!(
        t.launch(launch_request(&fake, "web", 500)).await,
        Outcome::Unattached(UnattachedReason::GroupsUnavailable)
    );
    assert_eq!(fake.0.lock().unwrap().attaches, 0);
}

#[tokio::test]
async fn fr_grp_3_a_scope_holding_or_nesting_another_groups_control_group_is_refused() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web"), launcher(2, "mail")]);
    t.pass().await;
    assert_eq!(t.launch(launch_request(&fake, "mail", 500)).await, Outcome::Attached);
    let Outcome::Refused(code, m) = t.launch(launch_request(&fake, "web", 500)).await else {
        panic!("a scope holding another group's attachment is refused");
    };
    assert_eq!(code, ErrorCode::InvalidScope, "{m}");
    assert_eq!(fake.0.lock().unwrap().attaches, 1);
    // An ended launch of the other group nested with it is verified first
    // (F3): its scope gone, it no longer conflicts.
    t.attachments.clear();
    let below = format!("{}/sub.scope", own_cgroup());
    let pin = pin_path(2, 600);
    fake.0.lock().unwrap().pins.insert(pin.clone(), Some(facts(600, TAG)));
    t.attachments.insert(
        (Number::new(2).unwrap(), 600),
        Attachment {
            group: Number::new(2).unwrap(),
            key: GroupKey::Launcher("mail".into()),
            cgroup: below,
            cgroup_id: 600,
            pin: pin.clone(),
            in_place: false,
            coverage_unknown: false,
            since: now(),
            origin: None,
        },
    );
    assert_eq!(t.launch(launch_request(&fake, "web", 500)).await, Outcome::Attached);
    assert!(fake.0.lock().unwrap().unlinks.contains(&pin));
}

/// A `unit` group resolved above the scope and not attached is no
/// obstacle: only its own attachment covers (FR-GRP-1's precedence), so the
/// launch is accepted. Once the slice is attached, the launch's attachment
/// is removed and a new request refused with `covered_by_unit`; unless the
/// slice holds PolyWAN itself (wherever the tests run), which is never
/// attached and covers nothing.
#[tokio::test]
async fn fr_grp_3_a_scope_below_a_unit_groups_control_group_is_covered_once_the_unit_is_attached() {
    let fake = Fake::default();
    let parent = own_cgroup().rsplit_once('/').unwrap().0.to_owned();
    let parent = if parent.is_empty() { "/".to_owned() } else { parent };
    let mut t = launch_task(&fake, vec![launcher(1, "web"), group(2, "x.slice", false)]);
    t.units = Some(connected(&[("x.slice", Some(parent.as_str()))]));
    assert_eq!(t.launch(launch_request(&fake, "web", 500)).await, Outcome::Attached);
    t.pass().await;
    let o = t.launch(launch_request(&fake, "web", 500)).await;
    if cgroup::at_or_below(OWN, &parent) {
        assert_eq!(o, Outcome::Attached, "the slice holds PolyWAN: never attached");
        assert!(t.attachments.values().all(Attachment::dynamic));
    } else {
        assert!(matches!(o, Outcome::Refused(ErrorCode::CoveredByUnit, _)), "{o:?}");
        assert_eq!(t.attachments.len(), 1, "the slice's attachment alone");
        assert!(t.attachments.values().all(|a| !a.dynamic()));
        assert_eq!(fake.0.lock().unwrap().attaches, 2, "the launch, then the slice");
    }
}

#[tokio::test]
async fn fr_grp_3_a_failed_attachment_is_answered_reported_once_and_not_retried() {
    let fake = Fake::default();
    fake.0.lock().unwrap().attach_errno = Some(12);
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    for _ in 0..2 {
        let Outcome::Refused(code, _) = t.launch(launch_request(&fake, "web", 500)).await else {
            panic!("an injected failure is refused");
        };
        assert_eq!(code, ErrorCode::AttachmentFailed);
    }
    assert_eq!(t.failures_total.get("launcher:web"), Some(&1), "reported once");
    assert_eq!(t.new_failures.len(), 1);
    assert!(t.failures.is_empty(), "never retried in the background");
    t.pass().await;
    assert_eq!(fake.0.lock().unwrap().attaches, 0);
    // A pin that cannot be made: no attachment, no record entry.
    fake.0.lock().unwrap().attach_errno = None;
    fake.0.lock().unwrap().pin_fails = true;
    let Outcome::Refused(code, _) = t.launch(launch_request(&fake, "web", 501)).await else {
        panic!("a failed pin is refused");
    };
    assert_eq!(code, ErrorCode::AttachmentFailed);
    assert!(t.attachments.is_empty());
    assert!(fake.0.lock().unwrap().record.as_ref().unwrap().attachments.is_empty());
}

#[tokio::test]
async fn fr_grp_3_a_changed_requester_is_refused_and_only_its_fresh_attachment_removed() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    let mut r = launch_request(&fake, "web", 500);
    r.target.start += 1;
    let Outcome::Refused(code, _) = t.launch(r).await else {
        panic!("another process with the PID is refused");
    };
    assert_eq!(code, ErrorCode::TargetChanged);
    assert!(t.attachments.is_empty(), "the request's own attachment is removed (F7)");
    assert!(fake.0.lock().unwrap().unlinks.contains(&pin_path(1, 500)));
    // A reused attachment stays.
    assert_eq!(t.launch(launch_request(&fake, "web", 500)).await, Outcome::Attached);
    let mut r = launch_request(&fake, "web", 500);
    r.target.start += 1;
    assert!(matches!(
        t.launch(r).await,
        Outcome::Refused(ErrorCode::TargetChanged, _)
    ));
    assert_eq!(t.attachments.len(), 1);
    // `--pid`: a target whose owner changed is refused.
    t.attachments.clear();
    let mut r = launch_request(&fake, "web", 502);
    r.pid = true;
    r.uid += 1;
    assert!(matches!(
        t.launch(r).await,
        Outcome::Refused(ErrorCode::TargetChanged, _)
    ));
    assert!(t.attachments.is_empty());
}

/// Fills the task with `n` launch attachments of group 1 at paths the
/// fake knows (`present`) or not.
fn fill(t: &mut Task<Fake>, fake: &Fake, n: usize, present: bool) {
    let mut w = fake.0.lock().unwrap();
    for i in 0..n {
        let id = 10_000 + u64::try_from(i).unwrap();
        let path = format!("/user.slice/x{i}.scope");
        if present {
            w.cgroups.insert(path.clone(), id);
        }
        let pin = pin_path(1, id);
        w.pins.insert(pin.clone(), Some(facts(id, TAG)));
        t.attachments.insert(
            (Number::new(1).unwrap(), id),
            Attachment {
                group: Number::new(1).unwrap(),
                key: GroupKey::Launcher("web".into()),
                cgroup: path,
                cgroup_id: id,
                pin,
                in_place: false,
                coverage_unknown: false,
                since: now(),
                origin: None,
            },
        );
    }
}

#[tokio::test]
async fn fr_grp_3_at_capacity_ended_launches_free_their_place_first() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    t.started = true;
    fill(&mut t, &fake, CAPACITY, true);
    let Outcome::Refused(code, m) = t.launch(launch_request(&fake, "web", 500)).await else {
        panic!("over capacity");
    };
    assert_eq!(code, ErrorCode::AttachmentFailed);
    assert!(m.contains("4096"), "{m}");
    t.attachments.clear();
    fill(&mut t, &fake, CAPACITY, false);
    fake.0.lock().unwrap().cgroups.clear();
    assert_eq!(t.launch(launch_request(&fake, "web", 500)).await, Outcome::Attached);
    assert_eq!(t.attachments.len(), 1);
}

#[tokio::test]
async fn fr_grp_3_a_gone_scope_is_found_by_its_parents_event_and_by_an_overflow() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    t.watch.running = true;
    t.pass().await;
    assert_eq!(t.launch(launch_request(&fake, "web", 500)).await, Outcome::Attached);
    t.pass().await;
    let (parent, name) = own_cgroup()
        .rsplit_once('/')
        .map(|(p, n)| (p.to_owned(), n.to_owned()))
        .unwrap();
    let wd = *fake
        .0
        .lock()
        .unwrap()
        .watched
        .get(&parent)
        .expect("the parent is watched");
    assert!(t.sweep.is_none(), "watched: no periodic check");
    // An event for a scope still there (an older removal) changes nothing.
    assert!(t.on_watch_event(Some(WatchEvent::Deleted { wd, name: name.clone() })));
    t.pass().await;
    assert_eq!(t.attachments.len(), 1, "events are hints");
    // The scope removed: its parent's event removes the attachment.
    fake.0.lock().unwrap().cgroups.remove(&own_cgroup());
    t.on_watch_event(Some(WatchEvent::Deleted { wd, name }));
    t.pass().await;
    assert!(t.attachments.is_empty());
    assert!(
        fake.0.lock().unwrap().unwatched.contains(&wd),
        "the last child's watch removed"
    );
    // An overflow verifies every launch attachment.
    assert_eq!(t.launch(launch_request(&fake, "web", 501)).await, Outcome::Attached);
    t.pass().await;
    fake.0.lock().unwrap().cgroups.remove(&own_cgroup());
    t.on_watch_event(Some(WatchEvent::Overflow));
    t.pass().await;
    assert!(t.attachments.is_empty());
    // A watcher that stops: checks every minute.
    assert_eq!(t.launch(launch_request(&fake, "web", 502)).await, Outcome::Attached);
    assert!(!t.on_watch_event(None));
    t.pass().await;
    assert!(t.sweep.is_some());
}

#[tokio::test]
async fn fr_grp_3_an_unwatchable_scope_is_checked_every_minute() {
    let fake = Fake::default();
    fake.0.lock().unwrap().watch_fails = true;
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    t.watch.running = true;
    assert_eq!(t.launch(launch_request(&fake, "web", 500)).await, Outcome::Attached);
    t.pass().await;
    assert_eq!(t.watch.unwatched.len(), 1);
    assert!(t.sweep.is_some());
    // The minute's check (what the run loop does when it fires).
    fake.0.lock().unwrap().cgroups.remove(&own_cgroup());
    t.sweep = None;
    t.watch.unwatched.clear();
    t.launch_all = true;
    t.pass().await;
    assert!(t.attachments.is_empty());
    assert!(t.sweep.is_none(), "nothing left to check");
}

#[tokio::test]
async fn fr_grp_3_a_scope_removed_before_its_watch_is_found_by_the_recheck() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    assert_eq!(t.launch(launch_request(&fake, "web", 500)).await, Outcome::Attached);
    // Another control group at the path now: the recheck after the watch
    // compares identities.
    fake.0.lock().unwrap().cgroups.insert(own_cgroup(), 777);
    t.watch.running = true;
    t.pass().await;
    assert!(t.attachments.is_empty());
}

/// A record entry for a launch of group 1 at `path`.
fn launch_entry(path: &str, id: u64, in_place: bool) -> RecordEntry {
    RecordEntry {
        group: "launcher:web".into(),
        number: 1,
        cgroup: path.into(),
        cgroup_id: id,
        in_place,
        coverage_unknown: false,
        since: "2026-11-13T00:00:00Z".into(),
        origin: None,
    }
}

#[tokio::test]
async fn fr_grp_3_launch_pins_are_adopted_at_start_by_their_record_or_removed() {
    const LIVE: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/polywan-web-1.scope";
    const GONE: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/polywan-web-2.scope";
    const SERVICE: &str = "/system.slice/x.service";
    let fake = Fake::default();
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(LIVE.into(), 41);
        w.cgroups.insert(SERVICE.into(), 43);
        for id in [41, 42, 43] {
            w.pins.insert(pin_path(1, id), Some(facts(id, TAG)));
        }
        w.record = Some(Record {
            attachments: vec![
                launch_entry(LIVE, 41, true),
                launch_entry(GONE, 42, false),
                launch_entry(SERVICE, 43, false),
            ],
        });
    }
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    // No unit group, so no system manager: adoption does not wait for it.
    t.pass().await;
    assert_eq!(t.attachments.len(), 1);
    let a = &t.attachments[&(Number::new(1).unwrap(), 41)];
    assert_eq!(a.cgroup, LIVE);
    assert!(a.in_place && !a.coverage_unknown, "the record's flags kept");
    let w = fake.0.lock().unwrap();
    assert!(w.unlinks.contains(&pin_path(1, 42)), "its scope gone");
    assert!(w.unlinks.contains(&pin_path(1, 43)), "not a launch's shape");
    assert_eq!(w.finds, 0, "recorded pins need no walk");
    assert!(t.waiting.is_empty());
}

#[tokio::test]
async fn fr_grp_3_an_unrecorded_launch_pin_is_found_by_the_walk_or_kept() {
    const LIVE: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/polywan-web-1.scope";
    let fake = Fake::default();
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(LIVE.into(), 41);
        w.pins.insert(pin_path(1, 41), Some(facts(41, TAG)));
        // A link whose control group is released: removed without a walk.
        w.pins.insert(pin_path(1, 44), Some(facts(0, TAG)));
        w.find_error = Some("too many".into());
    }
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    t.pass().await;
    assert!(t.attachments.is_empty());
    assert!(fake.0.lock().unwrap().unlinks.contains(&pin_path(1, 44)));
    let why = t.waiting.get(&pin_path(1, 41)).and_then(|w| w.1.clone());
    assert!(why.is_some_and(|w| w.contains("too many")), "kept, never removed (C6)");
    assert!(t.retry.is_some(), "inspected again");
    // The walk completes: adopted as coverage unknown.
    fake.0.lock().unwrap().find_error = None;
    t.pass().await;
    let a = &t.attachments[&(Number::new(1).unwrap(), 41)];
    assert_eq!(a.cgroup, LIVE);
    assert!(a.coverage_unknown);
    // A launch for the same scope while its pin is waiting is refused.
    assert!(t.waiting.is_empty());
}

#[tokio::test]
async fn fr_grp_3_a_launcher_group_removed_by_reload_is_detached() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    assert_eq!(t.launch(launch_request(&fake, "web", 500)).await, Outcome::Attached);
    t.setup = setup(vec![], Availability::Available);
    t.pass().await;
    assert!(t.attachments.is_empty());
    assert!(fake.0.lock().unwrap().unlinks.contains(&pin_path(1, 500)));
}

/// Codex R1: a request whose control group was replaced at its path never
/// judges, let alone removes, the newer incarnation's attachment.
#[tokio::test]
async fn fr_grp_3_a_stale_request_never_removes_a_newer_incarnations_attachment() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    let stale = launch_request(&fake, "web", 500);
    let newer = launch_request(&fake, "web", 600);
    assert_eq!(t.launch(newer).await, Outcome::Attached);
    assert!(matches!(
        t.launch(stale).await,
        Outcome::Refused(ErrorCode::TargetChanged, _)
    ));
    assert!(t.attachments.contains_key(&(Number::new(1).unwrap(), 600)));
    assert!(fake.0.lock().unwrap().unlinks.is_empty());
}

/// Codex R3: a scope that cannot be read when its parent's event asks is
/// inspected again each minute until it can (the event is not repeated).
#[tokio::test]
async fn fr_grp_3_an_unreadable_scope_is_inspected_again_each_minute() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    t.watch.running = true;
    assert_eq!(t.launch(launch_request(&fake, "web", 500)).await, Outcome::Attached);
    t.pass().await;
    assert!(t.sweep.is_none());
    let (parent, name) = own_cgroup()
        .rsplit_once('/')
        .map(|(p, n)| (p.to_owned(), n.to_owned()))
        .unwrap();
    let wd = fake.0.lock().unwrap().watched[&parent];
    fake.0.lock().unwrap().unreadable.insert(own_cgroup());
    t.on_watch_event(Some(WatchEvent::Deleted { wd, name }));
    t.pass().await;
    assert_eq!(t.attachments.len(), 1, "unknown: kept");
    assert!(t.sweep.is_some(), "and inspected again");
    {
        let mut w = fake.0.lock().unwrap();
        w.unreadable.clear();
        w.cgroups.remove(&own_cgroup());
    }
    t.sweep = None;
    t.watch.unwatched.clear();
    t.launch_all = true;
    t.pass().await;
    assert!(t.attachments.is_empty());
    assert!(t.sweep.is_none());
}

/// Codex R4, Fable R3: an attachment whose removal failed is removed again
/// each minute, whatever its scope's state.
#[tokio::test]
async fn fr_grp_3_a_failed_removal_is_retried() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    let mut r = launch_request(&fake, "web", 500);
    r.target.start += 1;
    fake.0.lock().unwrap().remove_fails = true;
    assert!(matches!(
        t.launch(r).await,
        Outcome::Refused(ErrorCode::TargetChanged, _)
    ));
    assert_eq!(t.attachments.len(), 1, "its pin could not be removed");
    t.pass().await;
    assert_eq!(t.attachments.len(), 1);
    assert!(t.sweep.is_some(), "retried each minute");
    fake.0.lock().unwrap().remove_fails = false;
    t.sweep = None;
    t.pass().await;
    assert!(t.attachments.is_empty(), "removed although its scope lives");
}

/// Codex verdict 1, Fable R4: a launch pin removed by someone else is made
/// again on the same scope.
#[tokio::test]
async fn fr_grp_3_a_launch_pin_removed_by_someone_else_is_made_again() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    t.started = true;
    // The launch's attachment, its pin removed.
    fake.0.lock().unwrap().cgroups.insert(LAUNCH_SCOPE.into(), 500);
    insert_launch_attachment(&mut t, 500);
    let pin = pin_path(1, 500);
    t.launch_all = true;
    t.pass().await;
    {
        let w = fake.0.lock().unwrap();
        assert!(w.pins.contains_key(&pin), "attached and pinned again");
        assert_eq!(w.attaches, 1);
    }
    assert_eq!(t.attachments.len(), 1);
    assert!(
        t.attachments[&(Number::new(1).unwrap(), 500)].in_place,
        "sockets of the gap unmarked: in place"
    );
    // A newer scope at the path: never attached by the repair (Codex R9).
    {
        let mut w = fake.0.lock().unwrap();
        w.pins.remove(&pin);
        w.cgroups.insert(LAUNCH_SCOPE.into(), 600);
    }
    t.launch_all = true;
    t.pass().await;
    assert!(t.attachments.is_empty());
    assert_eq!(fake.0.lock().unwrap().attaches, 1);
}

/// Codex R3, R4: on a 32-bit kernel (the inode is the ID's low half) the
/// directory cannot prove the incarnation once the pin is gone: no repair
/// (nothing attached, not even for a moment), the failure reported once.
#[tokio::test]
async fn fr_grp_3_no_repair_on_a_32_bit_kernel() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    t.started = true;
    let id = (1u64 << 32) | 500;
    fake.0.lock().unwrap().cgroups.insert(LAUNCH_SCOPE.into(), 500);
    insert_launch_attachment(&mut t, id);
    t.launch_all = true;
    t.pass().await;
    {
        let w = fake.0.lock().unwrap();
        assert_eq!(w.attaches, 0, "nothing attached");
        assert!(w.pins.is_empty());
    }
    assert!(t.attachments.is_empty());
    assert_eq!(t.new_failures.len(), 1, "reported");
}

/// Codex R8: a valid request reusing an attachment whose removal is
/// pending cancels that removal.
#[tokio::test]
async fn fr_grp_3_a_valid_request_cancels_a_pending_removal() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    let mut r = launch_request(&fake, "web", 500);
    r.target.start += 1;
    fake.0.lock().unwrap().remove_fails = true;
    assert!(matches!(
        t.launch(r).await,
        Outcome::Refused(ErrorCode::TargetChanged, _)
    ));
    assert_eq!(t.watch.removing.len(), 1);
    assert_eq!(t.launch(launch_request(&fake, "web", 500)).await, Outcome::Attached);
    assert!(t.watch.removing.is_empty());
    fake.0.lock().unwrap().remove_fails = false;
    t.pass().await;
    assert_eq!(t.attachments.len(), 1, "the acknowledged attachment stays");
}

/// A pin found at the start and not judged yet is no precedence (FR-GRP-1):
/// a launch below another group's waiting pin is accepted, a `unit`
/// group's included. Only a waiting pin of the launcher group itself, on
/// the scope or around it, refuses the request until it is judged: never a
/// second attachment of the group.
#[tokio::test]
async fn fr_grp_3_a_launch_waits_only_for_its_own_groups_waiting_start_pin() {
    let fake = Fake::default();
    let r = launch_request(&fake, "web", 500);
    // The scope's parent (inode 400 in `launch_request`) holds a pin of a
    // `unit` group whose unit is not resolved yet.
    fake.0
        .lock()
        .unwrap()
        .pins
        .insert(pin_path(2, 400), Some(facts(400, TAG)));
    let mut t = launch_task(&fake, vec![launcher(1, "web"), group(2, "user-0.slice", false)]);
    assert_eq!(
        t.launch(r).await,
        Outcome::Attached,
        "another group's pin is no obstacle"
    );
    assert_eq!(fake.0.lock().unwrap().attaches, 1);
    assert_eq!(t.waiting.len(), 1, "the unit's pin still waits for its resolution");
    // A pin of the launcher group itself there, whose link cannot be read.
    let fake = Fake::default();
    let r = launch_request(&fake, "web", 500);
    fake.0.lock().unwrap().pins.insert(pin_path(1, 400), None);
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    let Outcome::Refused(code, m) = t.launch(r).await else {
        panic!("refused while the group's own pin waits");
    };
    assert_eq!(code, ErrorCode::AttachmentFailed);
    assert!(m.contains("around it"), "{m}");
    assert_eq!(fake.0.lock().unwrap().attaches, 0);
    // An ancestor that cannot be opened concludes nothing (Codex R2-4).
    let parent = own_cgroup().rsplit_once('/').unwrap().0.to_owned();
    fake.0.lock().unwrap().unreadable.insert(parent);
    let r = launch_request(&fake, "web", 500);
    assert!(matches!(
        t.launch(r).await,
        Outcome::Refused(ErrorCode::AttachmentFailed, _)
    ));
    assert_eq!(fake.0.lock().unwrap().attaches, 0);
}

/// Codex verdict 3: a removed group's reported failures are forgotten.
#[tokio::test]
async fn fr_grp_3_a_removed_groups_reported_failures_are_pruned() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web"), launcher(3, "old")]);
    t.reported
        .insert((Number::new(3).unwrap(), "/x.scope".into(), "kernel_error".into()));
    // The last groups removed too: pruned when the setup applies.
    t.apply_setup(setup(Vec::new(), Availability::Available)).await;
    assert!(t.reported.is_empty());
}

// The tree (FR-GRP-4, design note 16 D1, D2, N1, N5, N8, R2-5).

const MGR: &str = "/user.slice/user-1000.slice/user@1000.service";

fn application(n: u8, id: &str) -> GroupSpec {
    GroupSpec {
        key: GroupKey::Application(id.into()),
        number: Number::new(n).unwrap(),
        terminal: false,
    }
}

/// A user manager's subtree (N1, N4), its inodes from `base`.
fn desktop(fake: &Fake, uid: u32, base: u64) {
    let m = format!("/user.slice/user-{uid}.slice/user@{uid}.service");
    let mut w = fake.0.lock().unwrap();
    w.cgroups.entry("/user.slice".into()).or_insert(10);
    w.cgroups.entry("/system.slice".into()).or_insert(2);
    for (i, p) in [
        format!("/user.slice/user-{uid}.slice"),
        m.clone(),
        format!("{m}/init.scope"),
        format!("{m}/session.slice"),
        format!("{m}/session.slice/dbus.service"),
        format!("{m}/app.slice"),
        format!("{m}/app.slice/app-x-1.scope"),
        format!(r"{m}/app.slice/app-dbus\x2d:1.9\x2dorg.test.App.slice"),
        format!(r"{m}/app.slice/app-dbus\x2d:1.9\x2dorg.test.App.slice/dbus-:1.9-org.test.App@0.service"),
    ]
    .into_iter()
    .enumerate()
    {
        w.cgroups.insert(p, base + i as u64);
    }
}

fn watched(fake: &Fake) -> BTreeSet<String> {
    fake.0.lock().unwrap().watched.keys().cloned().collect()
}

fn wd_of(fake: &Fake, path: &str) -> i32 {
    fake.0.lock().unwrap().watched[path]
}

fn tree_task(fake: &Fake) -> Task<Fake> {
    let mut t = launch_task(fake, vec![application(1, "org.test.App")]);
    t.watch.started();
    t
}

#[tokio::test]
async fn d2_the_tree_is_watched_before_it_is_enumerated() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let mut t = tree_task(&fake);
    t.pass().await;
    let expected: BTreeSet<String> = [
        "/".to_owned(),
        "/user.slice".into(),
        "/user.slice/user-1000.slice".into(),
        MGR.into(),
        format!("{MGR}/app.slice"),
        format!(r"{MGR}/app.slice/app-dbus\x2d:1.9\x2dorg.test.App.slice"),
    ]
    .into();
    assert_eq!(watched(&fake), expected, "no session.slice, no unit, no system slice");
    assert!(
        t.watch.refused.is_empty() && t.watch.walk_at.is_none(),
        "all watched: no walk due"
    );
    assert!(t.snapshot().watch_limits.is_empty());
    // A user logging in after the start: its manager found by the event,
    // the children created before its watch by the enumeration (N1).
    desktop(&fake, 1001, 200);
    let wd = wd_of(&fake, "/user.slice");
    t.on_watch_event(Some(WatchEvent::Created {
        wd,
        name: "user-1001.slice".into(),
    }));
    t.pass().await;
    let w = watched(&fake);
    assert!(
        w.contains("/user.slice/user-1001.slice/user@1001.service/app.slice"),
        "{w:?}"
    );
    // A directory created below an unwatched one is not judged.
    let session = format!("{MGR}/session.slice");
    t.on_watch_event(Some(WatchEvent::Created {
        wd: 999,
        name: "x.slice".into(),
    }));
    assert!(!w.contains(&session));
}

#[tokio::test]
async fn n5_n8_a_restarted_manager_is_dropped_unwatched_and_watched_again() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let mut t = tree_task(&fake);
    t.pass().await;
    let (user, mgr, apps) = (
        wd_of(&fake, "/user.slice/user-1000.slice"),
        wd_of(&fake, MGR),
        wd_of(&fake, &format!("{MGR}/app.slice")),
    );
    // An event for a manager still there changes nothing (a hint).
    t.on_watch_event(Some(WatchEvent::Deleted {
        wd: user,
        name: "user@1000.service".into(),
    }));
    t.pass().await;
    assert!(watched(&fake).contains(MGR));
    // `systemctl restart user@1000.service`: the subtree removed, no
    // `IN_IGNORED` (6.1, 7.0), created again at once.
    fake.0.lock().unwrap().cgroups.retain(|p, _| !p.starts_with(MGR));
    t.on_watch_event(Some(WatchEvent::Deleted {
        wd: user,
        name: "user@1000.service".into(),
    }));
    t.pass().await;
    {
        let w = fake.0.lock().unwrap();
        assert!(
            w.unwatched.contains(&mgr) && w.unwatched.contains(&apps),
            "unwatched explicitly (N8)"
        );
        assert!(!w.watched.keys().any(|p| p.starts_with(MGR)));
    }
    assert!(!t.watch.nodes.contains_key(&mgr) && !t.watch.tree.contains_key(MGR));
    // Their expected `IN_IGNORED` (queued by the removal) are swallowed.
    assert!(t.on_watch_event(Some(WatchEvent::Ignored(mgr))));
    assert!(
        t.watch.pending() == (0, 0, 0, false),
        "nothing to do for a removal PolyWAN made"
    );
    desktop(&fake, 1000, 300);
    t.on_watch_event(Some(WatchEvent::Created {
        wd: user,
        name: "user@1000.service".into(),
    }));
    t.pass().await;
    let new = wd_of(&fake, MGR);
    assert_ne!(new, mgr, "another incarnation, another watch");
    assert_eq!(t.watch.nodes[&new].inode, 301);
    // 7.1: a removed directory's own `IN_IGNORED` drops it with its subtree.
    fake.0.lock().unwrap().cgroups.retain(|p, _| !p.starts_with(MGR));
    let apps = wd_of(&fake, &format!("{MGR}/app.slice"));
    t.on_watch_event(Some(WatchEvent::Ignored(new)));
    t.pass().await;
    assert!(!t.watch.nodes.contains_key(&new) && !t.watch.nodes.contains_key(&apps));
    assert!(fake.0.lock().unwrap().unwatched.contains(&apps));
}

#[tokio::test]
async fn c2_a_managers_watches_are_bounded_and_the_rest_is_walked() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    {
        let mut w = fake.0.lock().unwrap();
        for i in 0..70u64 {
            w.cgroups.insert(format!("{MGR}/app.slice/s{i:02}.slice"), 1000 + i);
        }
    }
    let mut t = tree_task(&fake);
    t.pass().await;
    let mine = watched(&fake).iter().filter(|p| p.starts_with(MGR)).count();
    assert_eq!(mine, PER_MANAGER, "the manager and its slices, bounded");
    assert!(
        watched(&fake).contains(MGR) && watched(&fake).contains(&format!("{MGR}/app.slice")),
        "structural nodes first"
    );
    assert_eq!(
        t.snapshot().watch_limits,
        vec![WatchLimit {
            uid: Some(1000),
            cause: LimitCause::ManagerQuota,
        }]
    );
    assert!(t.watch.walk_at.is_some(), "the rest walked every 30 s");
    // The slices gone: the next walk ends the limit, also for those it
    // could not watch (their removal gave no event).
    fake.0
        .lock()
        .unwrap()
        .cgroups
        .retain(|p, _| !p.contains("/app.slice/s"));
    t.watch.walk = true;
    t.pass().await;
    assert!(t.snapshot().watch_limits.is_empty());
    assert!(!t.watch.tree.keys().any(|p| p.contains("/app.slice/s")));
}

#[tokio::test]
async fn c2_a_kernel_refusal_names_its_limit() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    fake.0.lock().unwrap().watch_fails = true;
    let mut t = tree_task(&fake);
    t.pass().await;
    let limits = t.snapshot().watch_limits;
    assert!(
        limits.iter().all(|l| l.cause == LimitCause::KernelWatches),
        "{limits:?}"
    );
    assert!(t.watch.walk_at.is_some());
    // No watcher at all (EMFILE): both limits named, the tree walked.
    t.watch.error = Some((Some(nix::libc::EMFILE), "too many open files".into()));
    t.watch.lost();
    assert!(t.snapshot().watch_limits.contains(&WatchLimit {
        uid: None,
        cause: LimitCause::Descriptors,
    }));
    assert!(t.watch.retry.is_some(), "the watcher created again later");
}

#[tokio::test]
async fn d1_a_directory_with_both_roles_is_unwatched_once_both_are_released() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let mut t = tree_task(&fake);
    t.pass().await;
    let apps = format!("{MGR}/app.slice");
    let scope = format!("{apps}/app-x-1.scope");
    // An application attachment below app.slice (D4's, made by hand).
    let key = (Number::new(1).unwrap(), 106);
    fake.0
        .lock()
        .unwrap()
        .pins
        .insert(pin_path(1, 106), Some(facts(106, TAG)));
    t.attachments.insert(
        key,
        Attachment {
            group: key.0,
            key: GroupKey::Application("x".into()),
            cgroup: scope.clone(),
            cgroup_id: 106,
            pin: pin_path(1, 106),
            in_place: false,
            coverage_unknown: false,
            since: now(),
            origin: None,
        },
    );
    t.pass().await;
    let wd = wd_of(&fake, &apps);
    assert_eq!(t.watch.of[&key], wd, "the parent's watch shared");
    assert!(t.watch.nodes[&wd].place.is_some() && t.watch.nodes[&wd].dynamic.contains(&key));
    // Logout: the scope, then app.slice, then the manager removed.
    fake.0.lock().unwrap().cgroups.remove(&scope);
    t.on_watch_event(Some(WatchEvent::Deleted {
        wd,
        name: "app-x-1.scope".into(),
    }));
    t.pass().await;
    assert!(!t.attachments.contains_key(&key));
    assert!(
        !fake.0.lock().unwrap().unwatched.contains(&wd),
        "the tree role keeps it"
    );
    fake.0.lock().unwrap().cgroups.retain(|p, _| !p.starts_with(&apps));
    let mgr = wd_of(&fake, MGR);
    t.on_watch_event(Some(WatchEvent::Deleted {
        wd: mgr,
        name: "app.slice".into(),
    }));
    t.pass().await;
    let w = fake.0.lock().unwrap();
    assert_eq!(
        w.unwatched.iter().filter(|d| **d == wd).count(),
        1,
        "unwatched once, no leak (N8)"
    );
    assert!(!t.watch.nodes.contains_key(&wd));
}

#[tokio::test]
async fn d2_the_tree_is_released_when_no_group_needs_it() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let mut t = tree_task(&fake);
    t.pass().await;
    assert!(watched(&fake).len() > 3);
    t.setup = setup(vec![group(2, "a.service", false)], Availability::Available);
    t.pass().await;
    assert!(watched(&fake).is_empty() && t.watch.tree.is_empty() && !t.watch.active);
}

#[tokio::test]
async fn c2_overflows_walk_again_rate_limited() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let mut t = tree_task(&fake);
    t.pass().await;
    // At most once a second after the last walk.
    t.on_watch_event(Some(WatchEvent::Overflow));
    let first = t.watch.walk_at.expect("a walk scheduled");
    assert!(first <= Instant::now() + Duration::from_secs(1));
    t.watch.walk = true;
    t.pass().await;
    // Repeated overflows back off.
    t.on_watch_event(Some(WatchEvent::Overflow));
    assert!(!t.watch.walk);
    assert!(t.watch.walk_at.unwrap() > Instant::now() + Duration::from_millis(1500));
}

#[tokio::test]
async fn c2_a_users_walk_is_bounded_and_resumed() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    {
        let mut w = fake.0.lock().unwrap();
        for i in 0..(WALK_PER_UID as u64 + 10) {
            w.cgroups.insert(format!("{MGR}/app.slice/s{i:05}.slice"), 10_000 + i);
        }
    }
    let mut t = tree_task(&fake);
    t.pass().await;
    assert!(t.watch.walk_at.is_some(), "truncated: resumed soon");
    let c = t.watch.cursors_of(1000).expect("a cursor");
    assert!(c.last().unwrap().starts_with('s'));
    t.watch.walk = true;
    t.pass().await;
    assert!(t.watch.cursors_of(1000).is_none(), "the resumed walk completed");
    // F4: what the first segment refused stands after the resumed walk,
    // remembered within its bound.
    assert!(!t.snapshot().watch_limits.is_empty());
    assert!(t.watch.refused.len() <= super::tree::REFUSED_PER_UID);
    assert!(t.watch.walk_at.is_some(), "still walked every 30 s");
}

#[tokio::test]
async fn c2_units_count_in_a_users_walk() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    {
        let mut w = fake.0.lock().unwrap();
        for i in 0..(WALK_PER_UID as u64 + 10) {
            w.cgroups
                .insert(format!("{MGR}/app.slice/app-y-{i:05}.scope"), 10_000 + i);
        }
    }
    let mut t = tree_task(&fake);
    t.pass().await;
    assert!(
        t.watch.cursors_of(1000).is_some(),
        "one slice's units truncate the walk"
    );
    t.watch.walk = true;
    t.pass().await;
    assert!(t.watch.cursors_of(1000).is_none(), "and the resumed walk completes");
}

// Applications (FR-GRP-4, design note 16 D4).

const APPS: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice";

fn app_keys(t: &Task<Fake>) -> BTreeMap<String, (bool, Number)> {
    t.attachments
        .values()
        .filter(|a| matches!(a.key, GroupKey::Application(_)))
        .map(|a| (a.cgroup.clone(), (a.in_place, a.group)))
        .collect()
}

#[tokio::test]
async fn d4_applications_are_attached_when_found_and_when_created() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(format!("{APPS}/app-org.test.App-ab12.scope"), 150);
        w.cgroups.insert(format!("{APPS}/app-other-1.scope"), 151);
        w.cgroups.insert(format!("{APPS}/app-a-b-c-org.test.App.scope"), 152);
    }
    let mut t = tree_task(&fake);
    t.pass().await;
    let nested = format!(r"{APPS}/app-dbus\x2d:1.9\x2dorg.test.App.slice/dbus-:1.9-org.test.App@0.service");
    let found = app_keys(&t);
    assert_eq!(
        found.keys().cloned().collect::<BTreeSet<_>>(),
        [format!("{APPS}/app-org.test.App-ab12.scope"), nested].into(),
        "the id's scope and D-Bus service, not another id or an unparsed shape"
    );
    assert!(
        found.values().all(|(in_place, _)| *in_place),
        "running before: attached in place"
    );
    // One created now: attached before its process arrives (N2).
    let scope = format!(r"{APPS}/app-Hyprland-org.test.App-77.scope");
    fake.0.lock().unwrap().cgroups.insert(scope.clone(), 160);
    let wd = wd_of(&fake, APPS);
    t.on_watch_event(Some(WatchEvent::Created {
        wd,
        name: "app-Hyprland-org.test.App-77.scope".into(),
    }));
    t.pass().await;
    assert_eq!(app_keys(&t).get(&scope), Some(&(false, Number::new(1).unwrap())));
    assert!(fake.0.lock().unwrap().pins.contains_key(&pin_path(1, 160)));
    assert!(
        t.watch.of.contains_key(&(Number::new(1).unwrap(), 160)),
        "its parent watched for its end"
    );
    // Its end: its parent's event removes the attachment and the want.
    fake.0.lock().unwrap().cgroups.remove(&scope);
    t.on_watch_event(Some(WatchEvent::Deleted {
        wd,
        name: "app-Hyprland-org.test.App-77.scope".into(),
    }));
    t.pass().await;
    assert!(!app_keys(&t).contains_key(&scope));
    assert!(!t.apps.wants.contains_key(&scope));
    assert!(!fake.0.lock().unwrap().pins.contains_key(&pin_path(1, 160)));
}

#[tokio::test]
async fn d4_the_existing_attachment_stays_and_the_application_waits() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let scope = format!("{APPS}/app-chromium-4242.scope");
    fake.0.lock().unwrap().cgroups.insert(scope.clone(), 150);
    let mut t = launch_task(&fake, vec![application(1, "chromium"), launcher(2, "web")]);
    t.watch.started();
    // The launcher's attachment of the same scope (a followed one).
    let key = (Number::new(2).unwrap(), 150);
    fake.0
        .lock()
        .unwrap()
        .pins
        .insert(pin_path(2, 150), Some(facts(150, TAG)));
    t.attachments.insert(
        key,
        Attachment {
            group: key.0,
            key: GroupKey::Launcher("web".into()),
            cgroup: scope.clone(),
            cgroup_id: 150,
            pin: pin_path(2, 150),
            in_place: false,
            coverage_unknown: false,
            since: now(),
            origin: None,
        },
    );
    t.started = true;
    t.pass().await;
    let s = t.snapshot();
    assert!(app_keys(&t).is_empty(), "never nested");
    assert_eq!(s.conflicts.len(), 1);
    assert_eq!(s.conflicts[0].group, GroupKey::Application("chromium".into()));
    assert_eq!(s.conflicts[0].with, GroupKey::Launcher("web".into()));
    assert_eq!(s.failures[0].reason, AttachmentFailure::GroupConflict);
    assert!(t.retry.is_some(), "retried while the scope lives");
    // The launcher's attachment gone: the retry attaches the application.
    t.forget_attachment(key).await;
    fake.0.lock().unwrap().pins.remove(&pin_path(2, 150));
    t.retry = None;
    t.pass().await;
    assert!(app_keys(&t).contains_key(&scope));
    let s = t.snapshot();
    assert!(s.conflicts.is_empty() && s.failures.is_empty());
}

#[tokio::test]
async fn d4_a_reload_adds_and_removes_application_groups() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let scope = format!("{APPS}/app-chromium-4242.scope");
    fake.0.lock().unwrap().cgroups.insert(scope.clone(), 150);
    let mut t = launch_task(&fake, vec![launcher(2, "web")]);
    t.watch.started();
    t.pass().await;
    assert!(app_keys(&t).is_empty());
    // Added: the running scope attached in place.
    t.setup = setup(
        vec![launcher(2, "web"), application(1, "chromium")],
        Availability::Available,
    );
    t.pass().await;
    assert_eq!(app_keys(&t).get(&scope), Some(&(true, Number::new(1).unwrap())));
    // Removed: detached.
    t.setup = setup(vec![launcher(2, "web")], Availability::Available);
    t.pass().await;
    assert!(app_keys(&t).is_empty() && t.apps.wants.is_empty());
    assert!(!fake.0.lock().unwrap().pins.contains_key(&pin_path(1, 150)));
}

#[tokio::test]
async fn c2_a_users_application_attachments_are_bounded() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    {
        let mut w = fake.0.lock().unwrap();
        for i in 0..(PER_UID as u64 + 1) {
            w.cgroups.insert(format!("{APPS}/app-x-{}.scope", i + 1), 5000 + i);
        }
    }
    let mut t = launch_task(&fake, vec![application(1, "x")]);
    t.watch.started();
    t.pass().await;
    assert_eq!(app_keys(&t).len(), PER_UID);
    let s = t.snapshot();
    assert_eq!(s.failures.len(), 1);
    assert_eq!(s.failures[0].reason, AttachmentFailure::Capacity);
    assert!(s.failures[0].detail.contains("user 1000"), "{}", s.failures[0].detail);
}

#[tokio::test]
async fn c7_application_pins_are_adopted_by_their_record_and_name() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let good = format!("{APPS}/app-chromium-4242.scope");
    let other = format!("{APPS}/app-other-1.scope");
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(good.clone(), 150);
        w.cgroups.insert(other.clone(), 151);
        w.pins.insert(pin_path(1, 150), Some(facts(150, TAG)));
        w.pins.insert(pin_path(1, 151), Some(facts(151, TAG)));
    }
    let mut t = launch_task(&fake, vec![application(1, "chromium")]);
    t.watch.started();
    t.pass().await;
    let w = fake.0.lock().unwrap();
    assert_eq!(w.attaches, 0, "adopted, never attached twice");
    assert!(w.pins.contains_key(&pin_path(1, 150)));
    assert!(!w.pins.contains_key(&pin_path(1, 151)), "another id's unit: removed");
    drop(w);
    assert_eq!(app_keys(&t).keys().cloned().collect::<Vec<_>>(), vec![good]);
}

// Launch records (FR-GRP-5, design note 16 D6, C7).

#[tokio::test]
async fn d6_a_launch_is_recorded_with_its_process_before_its_pin() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    t.pass().await;
    assert_eq!(t.launch(launch_request(&fake, "web", 500)).await, Outcome::Attached);
    let me = crate::groups::cgroup::Process::current().unwrap();
    let uid = nix::unistd::getuid().as_raw();
    let at_pin = fake.0.lock().unwrap().record_at_pin[0].clone().unwrap();
    assert_eq!(
        at_pin.attachments[0].origin,
        Some(Origin::Launch {
            uid,
            manager: if uid == 0 {
                "system".into()
            } else {
                crate::groups::launch::user_manager(uid)
            },
            pid: me.pid,
            start_time: me.start,
        })
    );
    // `--pid` is recorded as such, never with a launch's data.
    let mut r = launch_request(&fake, "web", 501);
    r.pid = true;
    t.attachments.clear();
    assert_eq!(t.launch(r).await, Outcome::Attached);
    assert_eq!(t.attachments[&(Number::new(1).unwrap(), 501)].origin, Some(Origin::Pid));
}

#[tokio::test]
async fn d6_an_unrecorded_launch_is_acknowledged_and_shown_until_a_write_succeeds() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    t.pass().await;
    fake.0.lock().unwrap().record_fails = true;
    assert_eq!(
        t.launch(launch_request(&fake, "web", 500)).await,
        Outcome::AttachedUnrecorded,
        "acknowledged, the answer says record_written: false"
    );
    // A user's launch is shown as not followable at once (a root launch
    // never awaits following: made a user's here).
    let key = (Number::new(1).unwrap(), 500);
    t.attachments.get_mut(&key).unwrap().origin = Some(Origin::Launch {
        uid: 1000,
        manager: crate::groups::launch::user_manager(1000),
        pid: 1,
        start_time: 1,
    });
    let nf = t.snapshot().not_followable;
    assert_eq!(nf.len(), 1);
    assert_eq!(nf[0].reason, NotFollowableReason::Unrecorded);
    // A later write ends it.
    fake.0.lock().unwrap().record_fails = false;
    t.retry = None;
    t.pass().await;
    assert!(t.snapshot().not_followable.is_empty());
    // The answer's encoding and its reading by the launcher.
    let body = serde_json::json!({"result": "attached", "record_written": false});
    assert_eq!(
        handshake::read(hyper::StatusCode::OK, &body),
        handshake::Reading::Outcome(Outcome::AttachedUnrecorded)
    );
}

#[tokio::test]
async fn d6_a_restart_keeps_a_launchs_data_only_where_it_fits() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let ok = format!("{APPS}/polywan-web-0a1b2c3d.scope");
    let moved = format!("{APPS}/polywan-web-0a1b2c3e.scope");
    let old = format!("{APPS}/polywan-web-0a1b2c3f.scope");
    let launch = |uid: u32| Origin::Launch {
        uid,
        manager: crate::groups::launch::user_manager(uid),
        pid: 42,
        start_time: 7,
    };
    let entry = |cgroup: &str, id: u64, origin: Option<Origin>| RecordEntry {
        group: "launcher:web".into(),
        number: 1,
        cgroup: cgroup.into(),
        cgroup_id: id,
        in_place: false,
        coverage_unknown: false,
        since: now(),
        origin,
    };
    {
        let mut w = fake.0.lock().unwrap();
        for (p, id) in [(&ok, 150), (&moved, 151), (&old, 152)] {
            w.cgroups.insert(p.clone(), id);
            w.pins.insert(pin_path(1, id), Some(facts(id, TAG)));
        }
        w.record = Some(Record {
            attachments: vec![
                entry(&ok, 150, Some(launch(1000))),
                // Another uid's data on this user's scope: never used.
                entry(&moved, 151, Some(launch(1001))),
                // A record of 15's format: no launch data.
                entry(&old, 152, None),
            ],
        });
    }
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    t.watch.started();
    t.pass().await;
    assert_eq!(fake.0.lock().unwrap().attaches, 0, "all adopted");
    let a = |id: u64| t.attachments[&(Number::new(1).unwrap(), id)].origin.clone();
    assert_eq!(a(150), Some(launch(1000)));
    assert_eq!(a(151), None);
    let nf: BTreeSet<String> = t.snapshot().not_followable.into_iter().map(|n| n.cgroup).collect();
    assert_eq!(nf, [moved, old].into());
}

// The first part's re-review at high effort (design note 16, "Where to
// resume (16a, second part, at high effort)").

#[tokio::test]
async fn c2_structural_nodes_are_watched_whatever_slices_come_first() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    {
        // `app-graphical.slice` sorts before `app.slice`: its nested slices
        // are walked first.
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(format!("{MGR}/app-graphical.slice"), 900);
        for i in 0..70u64 {
            w.cgroups
                .insert(format!("{MGR}/app-graphical.slice/s{i:02}.slice"), 1000 + i);
        }
    }
    let mut t = tree_task(&fake);
    t.pass().await;
    let w = watched(&fake);
    assert!(w.contains(&format!("{MGR}/app.slice")), "app.slice never left out");
    assert!(w.contains(&format!("{MGR}/app-graphical.slice")));
    let nested = w.iter().filter(|p| p.contains("/app-graphical.slice/s")).count();
    assert!(nested < 70, "the nested ones bounded");
    let structural = [
        MGR.to_owned(),
        format!("{MGR}/app.slice"),
        format!("{MGR}/app-graphical.slice"),
    ];
    assert!(t.watch.refused.keys().all(|p| !structural.contains(p)));
}

#[tokio::test]
async fn c2_a_walk_below_created_directories_never_leaves_a_cursor() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let mut t = tree_task(&fake);
    t.pass().await;
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(format!("{APPS}/z.slice"), 9000);
        for i in 0..(WALK_PER_UID as u64 + 10) {
            w.cgroups.insert(format!("{APPS}/z.slice/s{i:05}.slice"), 10_000 + i);
        }
    }
    let wd = wd_of(&fake, APPS);
    t.on_watch_event(Some(WatchEvent::Created {
        wd,
        name: "z.slice".into(),
    }));
    t.pass().await;
    assert!(
        t.watch.cursors_of(1000).is_none(),
        "a full walk never skips what this one did not visit"
    );
    assert!(t.watch.walk_at.is_some(), "a full walk due instead");
}

#[tokio::test]
async fn c2_a_users_wanted_units_are_bounded_and_walked_again_when_places_free() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let n = WANTS_PER_UID as u64 + 3;
    {
        let mut w = fake.0.lock().unwrap();
        for i in 0..n {
            w.cgroups.insert(format!("{APPS}/app-x-{}.scope", i + 1), 5000 + i);
        }
    }
    let mut t = launch_task(&fake, vec![application(1, "x")]);
    t.watch.started();
    t.pass().await;
    assert_eq!(t.apps.wants.len(), WANTS_PER_UID);
    assert_eq!(app_keys(&t).len(), PER_UID);
    assert!(t.apps.overflowed.contains(&1000));
    // Ended dynamic attachments reclaimed once per pass, not per unit
    // refused (R2-3).
    assert!(
        fake.0.lock().unwrap().inspects < 2 * PER_UID as u32,
        "{} inspections",
        fake.0.lock().unwrap().inspects
    );
    // A wanted unit ends: the rest are found again by a walk.
    let gone = t.apps.wants.keys().last().unwrap().clone();
    fake.0.lock().unwrap().cgroups.remove(&gone);
    let name = gone.rsplit('/').next().unwrap().to_owned();
    t.on_watch_event(Some(WatchEvent::Deleted {
        wd: wd_of(&fake, APPS),
        name,
    }));
    t.retry = None;
    t.pass().await;
    assert!(t.watch.walk || t.watch.walk_at.is_some(), "a walk due");
    t.watch.walk = true;
    t.pass().await;
    assert_eq!(t.apps.wants.len(), WANTS_PER_UID, "refilled by the walk");
}

#[tokio::test]
async fn d4_without_application_groups_nothing_is_wanted() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let scope = format!("{APPS}/app-chromium-4242.scope");
    fake.0.lock().unwrap().cgroups.insert(scope.clone(), 150);
    let mut t = launch_task(&fake, vec![application(1, "chromium"), launcher(2, "web")]);
    t.watch.started();
    // A launcher's attachment holds the scope: the application conflicts.
    fake.0
        .lock()
        .unwrap()
        .pins
        .insert(pin_path(2, 150), Some(facts(150, TAG)));
    t.attachments.insert(
        (Number::new(2).unwrap(), 150),
        Attachment {
            group: Number::new(2).unwrap(),
            key: GroupKey::Launcher("web".into()),
            cgroup: scope.clone(),
            cgroup_id: 150,
            pin: pin_path(2, 150),
            in_place: false,
            coverage_unknown: false,
            since: now(),
            origin: None,
        },
    );
    t.started = true;
    t.pass().await;
    assert_eq!(t.snapshot().conflicts.len(), 1);
    // Only a unit group left: no tree, no want, no conflict shown.
    t.setup = setup(vec![group(3, "a.service", false)], Availability::Available);
    t.pass().await;
    assert!(t.apps.wants.is_empty());
    assert!(t.snapshot().conflicts.is_empty());
    assert!(t.retry.is_none() || t.snapshot().failures.is_empty());
}

#[tokio::test]
async fn c7_an_application_pin_never_takes_a_launchs_data() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let scope = format!("{APPS}/app-chromium-4242.scope");
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(scope.clone(), 150);
        w.pins.insert(pin_path(1, 150), Some(facts(150, TAG)));
        w.record = Some(Record {
            attachments: vec![RecordEntry {
                group: "application:chromium".into(),
                number: 1,
                cgroup: scope.clone(),
                cgroup_id: 150,
                in_place: false,
                coverage_unknown: false,
                since: now(),
                origin: Some(Origin::Launch {
                    uid: 1000,
                    manager: MGR.into(),
                    pid: 4242,
                    start_time: 1,
                }),
            }],
        });
    }
    let mut t = launch_task(&fake, vec![application(1, "chromium")]);
    t.watch.started();
    t.pass().await;
    assert_eq!(t.attachments[&(Number::new(1).unwrap(), 150)].origin, None);
}

// Following (FR-GRP-5, design note 16 D5–D7, C5, C6).

/// The launched process and its start time.
const LP: u32 = 4000;
const LS: u64 = 1000;
const SCOPE: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/polywan-web-0a1b2c3d.scope";

fn proc_(fake: &Fake, pid: u32, start: u64, ppid: u32, uid: u32, cgroup: &str) {
    fake.0.lock().unwrap().procs.insert(
        pid,
        cgroup::ProcInfo {
            start,
            ppid,
            uid,
            cgroup: Some(cgroup.to_owned()),
        },
    );
}

fn launch_key() -> (Number, u64) {
    (Number::new(1).unwrap(), 150)
}

/// A desktop with a user's launch of the launcher group `web` (number 1)
/// in its scope, its launched process `LP` there, retained for following.
async fn follow_task(fake: &Fake, groups: Vec<GroupSpec>) -> Task<Fake> {
    desktop(fake, 1000, 100);
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(SCOPE.into(), 150);
        w.pins.insert(pin_path(1, 150), Some(facts(150, TAG)));
    }
    proc_(fake, LP, LS, 1, 1000, SCOPE);
    let mut t = launch_task(fake, groups);
    t.watch.started();
    t.started = true;
    t.attachments.insert(
        launch_key(),
        Attachment {
            group: Number::new(1).unwrap(),
            key: GroupKey::Launcher("web".into()),
            cgroup: SCOPE.into(),
            cgroup_id: 150,
            pin: pin_path(1, 150),
            in_place: false,
            coverage_unknown: false,
            since: now(),
            origin: Some(Origin::Launch {
                uid: 1000,
                manager: MGR.into(),
                pid: LP,
                start_time: LS,
            }),
        },
    );
    t.follow_admit(launch_key()).await;
    t.pass().await;
    t
}

/// A scope created below `app.slice` (its event), then a pass.
async fn created(t: &mut Task<Fake>, fake: &Fake, name: &str, inode: u64) -> String {
    let path = format!("{APPS}/{name}");
    fake.0.lock().unwrap().cgroups.insert(path.clone(), inode);
    t.on_watch_event(Some(WatchEvent::Created {
        wd: wd_of(fake, APPS),
        name: name.into(),
    }));
    t.pass().await;
    path
}

fn followed(t: &Task<Fake>, path: &str) -> Option<Origin> {
    t.attachments
        .values()
        .find(|a| a.cgroup == path && a.key == GroupKey::Launcher("web".into()))
        .map(|a| a.origin.clone().unwrap())
}

#[tokio::test]
async fn d5_the_launched_process_moved_to_its_own_scope_is_followed() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    // Chromium's move (N3): the launched process in `app-chromium-LP.scope`.
    let path = format!("{APPS}/app-chromium-{LP}.scope");
    proc_(&fake, LP, LS, 1, 1000, &path);
    let path = created(&mut t, &fake, &format!("app-chromium-{LP}.scope"), 160).await;
    assert_eq!(followed(&t, &path), Some(Origin::Followed { launch: 150 }));
    let a = t.attachments.values().find(|a| a.cgroup == path).unwrap();
    assert!(a.in_place, "its processes ran before");
    assert!(
        fake.0
            .lock()
            .unwrap()
            .record
            .as_ref()
            .unwrap()
            .attachments
            .iter()
            .any(|e| e.cgroup == path && e.origin == Some(Origin::Followed { launch: 150 })),
        "recorded as followed"
    );
    assert!(!t.follow.candidates.contains_key(&path));
    t.pass().await;
    assert!(
        !fake
            .0
            .lock()
            .unwrap()
            .watched
            .contains_key(&format!("{path}/cgroup.events")),
        "its file watch removed"
    );
    // The launch scope ends (its last process left): the followed scope
    // is an attachment of its own.
    fake.0.lock().unwrap().cgroups.remove(SCOPE);
    t.on_watch_event(Some(WatchEvent::Deleted {
        wd: wd_of(&fake, APPS),
        name: "polywan-web-0a1b2c3d.scope".into(),
    }));
    t.pass().await;
    assert!(!t.attachments.contains_key(&launch_key()));
    assert!(followed(&t, &path).is_some());
}

#[tokio::test]
async fn d5_a_descendant_with_an_ancestor_in_the_launch_scope_is_followed() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    // A wrapper (LP) still in the launch scope; its child moved.
    let path = format!("{APPS}/app-electron-4100.scope");
    proc_(&fake, 4100, LS + 5, LP, 1000, &path);
    created(&mut t, &fake, "app-electron-4100.scope", 160).await;
    assert_eq!(followed(&t, &path), Some(Origin::Followed { launch: 150 }));
    // The wrapper gone, a grandchild moving later: its parent's followed
    // scope is no launch scope (FR-GRP-5).
    proc_(&fake, 900, 10, 1, 1000, &format!("{MGR}/init.scope"));
    proc_(&fake, 4100, LS + 5, 900, 1000, &path);
    let later = format!("{APPS}/app-helper-4200.scope");
    proc_(&fake, 4200, LS + 9, 4100, 1000, &later);
    created(&mut t, &fake, "app-helper-4200.scope", 161).await;
    assert_eq!(followed(&t, &later), None);
}

#[tokio::test]
async fn c5_an_empty_scope_is_judged_when_its_process_arrives() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    let name = format!("app-chromium-{LP}.scope");
    let path = created(&mut t, &fake, &name, 160).await;
    // N2: the directory before its process; watched, rechecked.
    let c = &t.follow.candidates[&path];
    assert!(c.wd.is_some() && c.next.is_some(), "watched and rechecked");
    assert_eq!(followed(&t, &path), None);
    let wd = wd_of(&fake, &format!("{path}/cgroup.events"));
    proc_(&fake, LP, LS, 1, 1000, &path);
    t.on_watch_event(Some(WatchEvent::Modified(wd)));
    assert_eq!(t.follow.pending().0, 1, "its change makes a pass");
    t.pass().await;
    assert!(followed(&t, &path).is_some());
    // Its file watch removed explicitly (N8).
    t.pass().await;
    assert!(fake.0.lock().unwrap().unwatched.contains(&wd));
    // Rechecks run out: a watched candidate waits for its file's change,
    // never dropped while empty.
    let other = created(&mut t, &fake, "app-x-4300.scope", 170).await;
    for _ in 0..RECHECKS_N {
        t.follow.candidates.get_mut(&other).unwrap().next = Some(Instant::now());
        t.follow.fire();
        t.pass().await;
    }
    let c = &t.follow.candidates[&other];
    assert!(c.next.is_none() && c.wd.is_some(), "waits for its file");
    // A deadline that fires while passes return early is cleared by the
    // timer itself: no busy loop. Only this candidate's: another's
    // recheck may fall due meanwhile on a loaded machine.
    t.follow.candidates.get_mut(&other).unwrap().next = Some(Instant::now());
    t.follow.fire();
    let c = &t.follow.candidates[&other];
    assert!(c.next.is_none() && c.due, "cleared, due at the next pass");
}

const RECHECKS_N: usize = follow::RECHECKS.len();

#[tokio::test]
async fn d7_a_wrapper_gone_before_the_move_is_unmatched_never_guessed() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    // The wrapper exited: its child reparented to the user manager.
    proc_(&fake, 900, 10, 1, 1000, &format!("{MGR}/init.scope"));
    let path = format!("{APPS}/app-electron-4100.scope");
    proc_(&fake, 4100, LS + 5, 900, 1000, &path);
    created(&mut t, &fake, "app-electron-4100.scope", 160).await;
    assert_eq!(followed(&t, &path), None);
    let s = t.snapshot();
    assert!(s.not_followed.is_empty(), "no launch blamed");
    assert_eq!(
        s.unmatched,
        vec![UnmatchedScope {
            uid: 1000,
            scope: path.clone(),
            pid: Some(4100),
        }]
    );
    // An unrelated scope whose process is older than the launch: nothing.
    let old = format!("{APPS}/app-old-4400.scope");
    proc_(&fake, 4400, LS - 1, 900, 1000, &old);
    created(&mut t, &fake, "app-old-4400.scope", 161).await;
    assert_eq!(t.snapshot().unmatched.len(), 1);
    // After the window, with the launch scope gone: nothing reported.
    let l = t.follow.launches.get_mut(&launch_key()).unwrap();
    l.since = Instant::now()
        .checked_sub(follow::AWAIT + Duration::from_secs(1))
        .unwrap();
    l.report_until = Some(l.since + follow::REPORTED_WITHIN);
    t.attachments.remove(&launch_key());
    let late = format!("{APPS}/app-late-4500.scope");
    proc_(&fake, 4500, LS + 50, 900, 1000, &late);
    created(&mut t, &fake, "app-late-4500.scope", 162).await;
    assert_eq!(t.snapshot().unmatched.len(), 1);
}

#[tokio::test]
async fn d7_unmatched_only_in_the_minute_after_a_launch() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    proc_(&fake, 900, 10, 1, 1000, &format!("{MGR}/init.scope"));
    let until = t.follow.launches[&launch_key()].report_until.expect("acknowledged");
    assert!(until > Instant::now() + follow::REPORTED_WITHIN - Duration::from_secs(5));
    let window = |t: &mut Task<Fake>, open: bool| {
        let l = t.follow.launches.get_mut(&launch_key()).unwrap();
        l.report_until = Some(if open {
            Instant::now() + Duration::from_secs(30)
        } else {
            Instant::now().checked_sub(Duration::from_secs(1)).unwrap()
        });
    };
    // Owner's decision 46: past the minute, while the launch awaits
    // following by its scope alone (a launched browser left open), an
    // application started from the desktop is no report.
    t.follow.launches.get_mut(&launch_key()).unwrap().since = Instant::now()
        .checked_sub(follow::AWAIT + Duration::from_secs(1))
        .unwrap();
    window(&mut t, false);
    proc_(
        &fake,
        4600,
        LS + 9000,
        900,
        1000,
        &format!("{APPS}/app-gnome-x-4600.scope"),
    );
    created(&mut t, &fake, "app-gnome-x-4600.scope", 160).await;
    assert!(t.snapshot().unmatched.is_empty());
    // In the minute: reported.
    window(&mut t, true);
    let path = format!("{APPS}/app-electron-4100.scope");
    proc_(&fake, 4100, LS + 50, 900, 1000, &path);
    created(&mut t, &fake, "app-electron-4100.scope", 161).await;
    assert_eq!(t.snapshot().unmatched.len(), 1);
    // Expired, the minute long past: gone, and found again (a walk) not
    // reported again.
    window(&mut t, false);
    t.follow.expire_reports();
    t.pass().await;
    assert!(t.snapshot().unmatched.is_empty(), "expired");
    created(&mut t, &fake, "app-electron-4100.scope", 161).await;
    assert!(t.snapshot().unmatched.is_empty(), "not again");
}

#[tokio::test]
async fn d7_c_a_proven_chain_that_cannot_be_followed_names_the_launch() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web"), application(2, "chromium")]).await;
    // The application group attaches the scope at its creation (N2);
    // following then proves it the launch's: not followed, conflict.
    let name = format!("app-chromium-{LP}.scope");
    let path = created(&mut t, &fake, &name, 160).await;
    assert!(app_keys(&t).contains_key(&path), "the application's");
    proc_(&fake, LP, LS, 1, 1000, &path);
    t.on_watch_event(Some(WatchEvent::Modified(wd_of(
        &fake,
        &format!("{path}/cgroup.events"),
    ))));
    t.pass().await;
    let s = t.snapshot();
    assert_eq!(s.not_followed.len(), 1);
    let n = &s.not_followed[0];
    assert_eq!((n.scope.as_str(), n.launch.as_str(), n.pid), (path.as_str(), SCOPE, LP));
    assert_eq!(n.group, GroupKey::Launcher("web".into()));
    assert!(
        matches!(&n.reason, NotFollowedReason::Conflict { with, .. } if *with == GroupKey::Application("chromium".into()))
    );
    assert!(s.unmatched.is_empty());
    // Tried again with FR-REC-5's backoff (FR-GRP-1: following is no
    // request), reported once.
    let c = &t.follow.candidates[&path];
    assert!(c.next.is_some() && !c.backoff.is_zero(), "retried");
    let warned = |t: &Task<Fake>| t.snapshot().not_followed.len();
    t.follow.candidates.get_mut(&path).unwrap().next = Some(Instant::now());
    t.follow.fire();
    t.pass().await;
    assert_eq!(warned(&t), 1);
    assert!(
        t.follow.candidates[&path].backoff > Duration::from_secs(1),
        "backing off"
    );
    // The application group removed (its attachment with it): the retry
    // follows, the report ends.
    t.setup = setup(vec![launcher(1, "web")], Availability::Available);
    t.pass().await;
    t.follow.candidates.get_mut(&path).unwrap().next = Some(Instant::now());
    t.follow.fire();
    t.pass().await;
    assert!(followed(&t, &path).is_some());
    assert!(t.snapshot().not_followed.is_empty());
    assert!(!t.follow.candidates.contains_key(&path));
    // A report also ends with its scope.
    let other = format!("app-chromium-{}.scope", LP + 1);
    let opath = format!("{APPS}/{other}");
    proc_(&fake, 4900, LS, 1, 1000, SCOPE);
    proc_(&fake, LP + 1, LS + 1, 4900, 1000, &opath);
    t.setup = setup(
        vec![launcher(1, "web"), application(2, "chromium")],
        Availability::Available,
    );
    created(&mut t, &fake, &other, 170).await;
    assert_eq!(t.snapshot().not_followed.len(), 1, "the application took it first");
    fake.0.lock().unwrap().cgroups.remove(&opath);
    t.on_watch_event(Some(WatchEvent::Deleted {
        wd: wd_of(&fake, APPS),
        name: other,
    }));
    t.pass().await;
    assert!(t.snapshot().not_followed.is_empty());
    let _ = name;
}

#[tokio::test]
async fn c6_reused_pids_and_other_users_prove_nothing() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    // The launched PID given again to another process (another start).
    let a = format!("{APPS}/app-a-{LP}.scope");
    proc_(&fake, LP, LS + 7, 1, 1000, &a);
    created(&mut t, &fake, &format!("app-a-{LP}.scope"), 160).await;
    assert_eq!(followed(&t, &a), None);
    proc_(&fake, LP, LS, 1, 1000, SCOPE);
    // A parent PID reused by a process younger than its child.
    let b = format!("{APPS}/app-b-4100.scope");
    proc_(&fake, 4101, LS + 20, 1, 1000, SCOPE);
    proc_(&fake, 4100, LS + 10, 4101, 1000, &b);
    created(&mut t, &fake, "app-b-4100.scope", 161).await;
    assert_eq!(followed(&t, &b), None);
    // Another user's process in a scope of this user's tree.
    let c = format!("{APPS}/app-c-4200.scope");
    proc_(&fake, 4200, LS + 10, LP, 1001, &c);
    created(&mut t, &fake, "app-c-4200.scope", 162).await;
    assert_eq!(followed(&t, &c), None);
    // An ancestor in the launch scope's path, the scope recreated since
    // (its pin designates another incarnation).
    fake.0.lock().unwrap().cgroups.insert(SCOPE.into(), 999);
    let d = format!("{APPS}/app-d-4300.scope");
    proc_(&fake, 4300, LS + 10, LP, 1000, &d);
    created(&mut t, &fake, "app-d-4300.scope", 163).await;
    assert_eq!(followed(&t, &d), None);
}

#[tokio::test]
async fn c6_a_chain_too_deep_or_unreadable_is_judged_again() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    // 70 ancestors outside the launch scope, all younger than the launch.
    let path = format!("{APPS}/app-deep-5000.scope");
    for i in 0..70u32 {
        proc_(
            &fake,
            5000 + i,
            LS + 200 - u64::from(i),
            5001 + i,
            1000,
            &format!("{MGR}/init.scope"),
        );
    }
    proc_(&fake, 5000, LS + 200, 5001, 1000, &path);
    created(&mut t, &fake, "app-deep-5000.scope", 160).await;
    let c = &t.follow.candidates[&path];
    assert!(c.next.is_some(), "unresolved: kept, judged again");
    assert!(t.snapshot().unmatched.is_empty(), "not a disproof");
    // An unreadable process (EACCES): the same.
    let u = format!("{APPS}/app-u-6000.scope");
    proc_(&fake, 6000, LS + 5, LP, 1000, &u);
    fake.0.lock().unwrap().proc_unreadable.insert(6000);
    created(&mut t, &fake, "app-u-6000.scope", 161).await;
    assert!(t.follow.candidates.contains_key(&u));
    // Readable again: followed at the reconciliation.
    fake.0.lock().unwrap().proc_unreadable.clear();
    t.follow.candidates.get_mut(&u).unwrap().next = Some(Instant::now());
    t.follow.fire();
    t.pass().await;
    assert!(followed(&t, &u).is_some());
}

#[tokio::test]
async fn d6_a_launch_adopted_at_a_restart_is_followed_on_a_later_move() {
    let fake = Fake::default();
    let t = follow_task(&fake, vec![launcher(1, "web")]).await;
    // The record as the first daemon wrote it; a second daemon starts.
    let record = fake.0.lock().unwrap().record.clone();
    assert!(record.is_some());
    let mut t2 = launch_task(&fake, vec![launcher(1, "web")]);
    t2.watch.started();
    t2.pass().await;
    assert_eq!(fake.0.lock().unwrap().attaches, 0, "adopted");
    assert!(t2.follow.launches.contains_key(&launch_key()), "awaits following again");
    // It reports no unmatched scope (owner's decision 46).
    assert_eq!(t2.follow.launches[&launch_key()].report_until, None);
    let path = format!("{APPS}/app-chromium-{LP}.scope");
    proc_(&fake, LP, LS, 1, 1000, &path);
    created(&mut t2, &fake, &format!("app-chromium-{LP}.scope"), 160).await;
    assert!(followed(&t2, &path).is_some());
    drop(t);
}

#[tokio::test]
async fn d6_retained_launches_are_bounded_and_pruned() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    // Over the bound: shown as not followable.
    for i in 1..=follow::RETAIN_PER_UID as u64 {
        let key = (Number::new(1).unwrap(), 1000 + i);
        let mut a = t.attachments[&launch_key()].clone();
        a.cgroup_id = 1000 + i;
        a.cgroup = format!("{APPS}/polywan-web-{i:08x}.scope");
        t.attachments.insert(key, a);
        t.follow_admit(key).await;
    }
    let last = (Number::new(1).unwrap(), 1000 + follow::RETAIN_PER_UID as u64);
    assert!(t.follow.unadmitted.contains(&last));
    assert!(
        t.snapshot()
            .not_followable
            .iter()
            .any(|n| n.reason == NotFollowableReason::Bound)
    );
    // The window over and the scope gone: kept while the launched process
    // lives, which may move again; then forgotten.
    t.follow.launches.retain(|k, _| *k == launch_key());
    t.attachments.retain(|k, _| *k != launch_key() && k.1 < 1000);
    let l = t.follow.launches.get_mut(&launch_key()).unwrap();
    l.since = Instant::now()
        .checked_sub(follow::AWAIT + Duration::from_secs(1))
        .unwrap();
    l.gone = Some(Instant::now().checked_sub(Duration::from_secs(6)).unwrap());
    t.prune_launches(false).await;
    assert!(t.follow.launches.contains_key(&launch_key()), "its process lives");
    let path = format!("{APPS}/app-chromium-{LP}.scope");
    proc_(&fake, LP, LS, 1, 1000, &path);
    created(&mut t, &fake, &format!("app-chromium-{LP}.scope"), 160).await;
    assert!(followed(&t, &path).is_some(), "followed again on a later move");
    fake.0.lock().unwrap().procs.remove(&LP);
    t.prune_launches(false).await;
    assert!(t.follow.launches.is_empty());
}

#[tokio::test]
async fn c2_candidates_are_bounded_and_rotate() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    let n = follow::CANDIDATES_PER_UID as u64;
    for i in 0..n {
        created(&mut t, &fake, &format!("app-e-{}.scope", 7000 + i), 2000 + i).await;
    }
    assert_eq!(t.follow.candidates.len(), follow::CANDIDATES_PER_UID);
    // One more: the oldest empty one yields; its uid walked again once a
    // place frees.
    let newest = created(&mut t, &fake, &format!("app-e-{}.scope", 7000 + n), 2000 + n).await;
    assert_eq!(t.follow.candidates.len(), follow::CANDIDATES_PER_UID);
    assert!(t.follow.candidates.contains_key(&newest));
    assert!(!t.follow.candidates.contains_key(&format!("{APPS}/app-e-7000.scope")));
}

#[tokio::test]
async fn fr_grp_5_snap_scopes_are_judged_by_their_processes() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    let name = "snap.firefox.firefox-0d2c8a6e-1b3f-4c5d-9e7f-a1b2c3d4e5f6.scope";
    let path = format!("{APPS}/{name}");
    // `snap run` moved the launched process.
    proc_(&fake, LP, LS, 1, 1000, &path);
    proc_(&fake, 4600, LS + 3, LP, 1000, &path);
    created(&mut t, &fake, name, 160).await;
    assert!(followed(&t, &path).is_some());
}

#[tokio::test]
async fn fr_grp_5_flatpak_scopes_are_judged_by_their_processes() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    // Flatpak's number names no process (measured: a random number above
    // the kernel's PID limit, or any other).
    let name = "app-flatpak-io.neovim.nvim-155856213.scope";
    let path = format!("{APPS}/{name}");
    // `flatpak run` became bwrap in its scope, the launched process's PID.
    proc_(&fake, LP, LS, 1, 1000, &path);
    proc_(&fake, 4700, LS + 3, LP, 1000, &path);
    created(&mut t, &fake, name, 161).await;
    assert!(followed(&t, &path).is_some());
}

#[tokio::test]
async fn c6_a_target_changed_after_the_attachment_is_rolled_back() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    let path = format!("{APPS}/app-chromium-{LP}.scope");
    proc_(&fake, LP, LS, 1, 1000, &path);
    created(&mut t, &fake, &format!("app-chromium-{LP}.scope"), 160).await;
    assert!(followed(&t, &path).is_some());
    // The same judgement, the process moved on between the proof and the
    // revalidation: the fresh attachment removed.
    let key = t
        .attachments
        .iter()
        .find(|(_, a)| a.cgroup == path)
        .map(|(k, _)| *k)
        .unwrap();
    t.remove_launch(key).await;
    let mut reclaimed = false;
    proc_(&fake, LP, LS, 1, 1000, &format!("{APPS}/elsewhere.scope"));
    assert_eq!(
        t.follow_scope(&path, launch_key(), LP, LS, &mut reclaimed).await,
        follow::Following::Done
    );
    assert_eq!(followed(&t, &path), None);
    assert!(!fake.0.lock().unwrap().pins.contains_key(&pin_path(1, 160)));
}

#[tokio::test]
async fn c2_reports_are_bounded_per_user() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    proc_(&fake, 900, 10, 1, 1000, &format!("{MGR}/init.scope"));
    for i in 0..(follow::REPORTS_PER_UID as u32 + 8) {
        let pid = 8000 + i;
        let name = format!("app-u-{pid}.scope");
        proc_(&fake, pid, LS + 1, 900, 1000, &format!("{APPS}/{name}"));
        created(&mut t, &fake, &name, 3000 + u64::from(i)).await;
    }
    let u = t.snapshot().unmatched;
    assert_eq!(u.len(), follow::REPORTS_PER_UID, "the oldest dropped");
    assert!(!u.iter().any(|x| x.pid == Some(8000)));
}

#[tokio::test]
async fn r2_5_a_scope_created_again_at_its_path_is_another_candidate() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    let name = format!("app-chromium-{LP}.scope");
    let path = created(&mut t, &fake, &name, 160).await;
    assert_eq!(t.follow.candidates[&path].inode, 160);
    // Removed and created again before its process came: the old
    // incarnation's file gives no event; the new one is judged.
    fake.0.lock().unwrap().cgroups.insert(path.clone(), 161);
    proc_(&fake, LP, LS, 1, 1000, &path);
    t.on_watch_event(Some(WatchEvent::Deleted {
        wd: wd_of(&fake, APPS),
        name: name.clone(),
    }));
    t.on_watch_event(Some(WatchEvent::Created {
        wd: wd_of(&fake, APPS),
        name,
    }));
    t.pass().await;
    assert_eq!(t.follow.candidates.get(&path).map(|c| c.inode), Some(161));
    t.follow.fire();
    t.pass().await;
    let a = t.attachments.values().find(|a| a.cgroup == path).expect("followed");
    assert_eq!(a.cgroup_id, 161);
}

/// A pin found at the start and not judged yet is no precedence
/// (FR-GRP-1): a moved scope below another group's waiting pin is followed.
/// Only a waiting pin of the launch's own group around the scope defers
/// it, until it is judged: never a second attachment of the group.
#[tokio::test]
async fn c4_only_its_own_groups_waiting_start_pin_defers_following() {
    let waiting = |t: &mut Task<Fake>, group: u8| {
        let pin = pin_path(group, 105);
        t.waiting.insert(
            pin.clone(),
            (
                Name::Group {
                    group: Number::new(group).unwrap(),
                    cgroup_id: 105,
                },
                None,
            ),
        );
        pin
    };
    let path = format!("{APPS}/app-chromium-{LP}.scope");
    // A `unit` group's pin found at the start on app.slice (inode 105).
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web"), group(3, "a.slice", false)]).await;
    let pin = waiting(&mut t, 3);
    fake.0.lock().unwrap().pins.insert(pin, Some(facts(105, TAG)));
    proc_(&fake, LP, LS, 1, 1000, &path);
    created(&mut t, &fake, &format!("app-chromium-{LP}.scope"), 160).await;
    assert!(followed(&t, &path).is_some(), "another group's pin is no obstacle");
    // The launcher group's own, its link unreadable.
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    let pin = waiting(&mut t, 1);
    fake.0.lock().unwrap().pins.insert(pin.clone(), None);
    proc_(&fake, LP, LS, 1, 1000, &path);
    created(&mut t, &fake, &format!("app-chromium-{LP}.scope"), 160).await;
    assert_eq!(followed(&t, &path), None, "never a second attachment of the group");
    assert!(t.follow.candidates[&path].next.is_some(), "judged again later");
    assert!(t.snapshot().not_followed.is_empty());
    // Judged: followed at the reconciliation.
    t.waiting.remove(&pin);
    t.follow.candidates.get_mut(&path).unwrap().next = Some(Instant::now());
    t.follow.fire();
    t.pass().await;
    assert!(followed(&t, &path).is_some());
}

#[tokio::test]
async fn d6_following_ends_with_its_launcher_group() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web"), application(2, "x")]).await;
    created(&mut t, &fake, "app-e-7000.scope", 160).await;
    let file = format!("{APPS}/app-e-7000.scope/cgroup.events");
    assert!(watched(&fake).contains(&file));
    // The launcher group removed: its launches are no longer followed.
    t.setup = setup(vec![application(2, "x")], Availability::Available);
    t.pass().await;
    assert!(t.follow.launches.is_empty());
    // No group needing the tree: everything released, file watches too.
    t.setup = setup(vec![group(3, "a.service", false)], Availability::Available);
    t.pass().await;
    assert!(t.follow.empty() && t.follow.candidates.is_empty());
    assert!(!watched(&fake).contains(&file));
}

// The package review (16b, third part): triage
// `.reviews/2026-11-14-impl16-triage.md`.

/// Two nested launches: `term`'s scope holds a shell whose `polywan launch`
/// of `vpn` runs in `vpn`'s scope; group numbers `outer` and `inner`.
async fn nested_task(fake: &Fake, outer: u8, inner: u8) -> Task<Fake> {
    const INNER: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/polywan-vpn-0a1b2c3e.scope";
    desktop(fake, 1000, 100);
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(SCOPE.into(), 150);
        w.cgroups.insert(INNER.into(), 170);
        w.pins.insert(pin_path(outer, 150), Some(facts(150, TAG)));
        w.pins.insert(pin_path(inner, 170), Some(facts(170, TAG)));
    }
    // The terminal (LP) and its shell in `term`'s scope; `vpn`'s launched
    // process 4500 (the browser) started by the shell.
    proc_(fake, LP, LS, 1, 1000, SCOPE);
    proc_(fake, 4400, LS + 5, LP, 1000, SCOPE);
    proc_(fake, 4500, LS + 10, 4400, 1000, INNER);
    let mut t = launch_task(fake, vec![launcher(outer, "term"), launcher(inner, "vpn")]);
    t.watch.started();
    t.started = true;
    for (n, name, cgroup, id, pid, start) in [
        (outer, "term", SCOPE, 150, LP, LS),
        (inner, "vpn", INNER, 170, 4500, LS + 10),
    ] {
        t.attachments.insert(
            (Number::new(n).unwrap(), id),
            Attachment {
                group: Number::new(n).unwrap(),
                key: GroupKey::Launcher(name.into()),
                cgroup: cgroup.into(),
                cgroup_id: id,
                pin: pin_path(n, id),
                in_place: false,
                coverage_unknown: false,
                since: now(),
                origin: Some(Origin::Launch {
                    uid: 1000,
                    manager: MGR.into(),
                    pid,
                    start_time: start,
                }),
            },
        );
        t.follow_admit((Number::new(n).unwrap(), id)).await;
    }
    t.pass().await;
    t
}

fn group_of(t: &Task<Fake>, path: &str) -> Option<GroupKey> {
    t.attachments.values().find(|a| a.cgroup == path).map(|a| a.key.clone())
}

#[tokio::test]
async fn f1_nested_launches_follow_the_nearest_launch_whatever_the_numbers() {
    for (outer, inner) in [(1, 2), (2, 1)] {
        let fake = Fake::default();
        let mut t = nested_task(&fake, outer, inner).await;
        // `vpn`'s launched process moves (its identity proves `vpn`).
        let path = format!("{APPS}/app-chromium-4500.scope");
        proc_(&fake, 4500, LS + 10, 4400, 1000, &path);
        created(&mut t, &fake, "app-chromium-4500.scope", 180).await;
        assert_eq!(
            group_of(&t, &path),
            Some(GroupKey::Launcher("vpn".into())),
            "numbers {outer}/{inner}"
        );
        // A child of `vpn`'s launched process moving: its nearest ancestor
        // in a launch scope is in `vpn`'s.
        proc_(
            &fake,
            4500,
            LS + 10,
            4400,
            1000,
            "/user.slice/user-1000.slice/user@1000.service/app.slice/polywan-vpn-0a1b2c3e.scope",
        );
        let child = format!("{APPS}/app-helper-4600.scope");
        proc_(&fake, 4600, LS + 12, 4500, 1000, &child);
        created(&mut t, &fake, "app-helper-4600.scope", 181).await;
        assert_eq!(
            group_of(&t, &child),
            Some(GroupKey::Launcher("vpn".into())),
            "numbers {outer}/{inner}"
        );
    }
}

#[tokio::test]
async fn c1_a_walk_admits_candidates_within_their_bound() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    {
        let mut w = fake.0.lock().unwrap();
        for i in 0..(follow::CANDIDATES_PER_UID as u64 + 20) {
            w.cgroups.insert(format!("{APPS}/app-e-{}.scope", 7000 + i), 2000 + i);
        }
    }
    t.watch.walk = true;
    t.pass().await;
    assert_eq!(
        t.follow.candidates.len(),
        follow::CANDIDATES_PER_UID,
        "one batch, one bound"
    );
    let files = watched(&fake).iter().filter(|p| p.ends_with("/cgroup.events")).count();
    assert_eq!(files, follow::CANDIDATES_PER_UID, "and as many file watches");
}

#[tokio::test]
async fn c4_an_application_unit_made_again_during_an_overflow_is_attached_again() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let unit = format!("{APPS}/app-org.test.App.service");
    fake.0.lock().unwrap().cgroups.insert(unit.clone(), 150);
    let mut t = tree_task(&fake);
    t.pass().await;
    assert!(app_keys(&t).contains_key(&unit));
    // Restarted while the queue overflowed: same path, another directory.
    fake.0.lock().unwrap().cgroups.insert(unit.clone(), 151);
    t.on_watch_event(Some(WatchEvent::Overflow));
    t.pass().await;
    if std::mem::take(&mut t.again) {
        t.pass().await;
    }
    assert!(
        t.attachments.contains_key(&(Number::new(1).unwrap(), 151)),
        "the new incarnation attached"
    );
    assert!(!t.attachments.contains_key(&(Number::new(1).unwrap(), 150)));
    assert!(t.apps.wants.contains_key(&unit));
}

#[tokio::test]
async fn c6_a_report_ends_when_the_scope_is_attached_by_hand() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web"), application(2, "chromium")]).await;
    let name = format!("app-chromium-{LP}.scope");
    let path = created(&mut t, &fake, &name, 160).await;
    proc_(&fake, LP, LS, 1, 1000, &path);
    t.follow.candidates.get_mut(&path).unwrap().due = true;
    t.pass().await;
    assert_eq!(t.snapshot().not_followed.len(), 1);
    // The user follows the remedy after the policy is gone: `attach --pid`
    // attaches the scope to `web`.
    t.attachments.retain(|_, a| a.cgroup != path);
    t.attachments.insert(
        (Number::new(1).unwrap(), 160),
        Attachment {
            group: Number::new(1).unwrap(),
            key: GroupKey::Launcher("web".into()),
            cgroup: path.clone(),
            cgroup_id: 160,
            pin: pin_path(1, 160),
            in_place: true,
            coverage_unknown: false,
            since: now(),
            origin: Some(Origin::Pid),
        },
    );
    t.follow.candidates.get_mut(&path).unwrap().due = true;
    t.pass().await;
    assert!(t.snapshot().not_followed.is_empty(), "the report ended");
}

#[tokio::test]
async fn c5_an_unmatched_scope_made_again_at_its_path_is_judged_again() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    proc_(&fake, 900, 10, 1, 1000, &format!("{MGR}/init.scope"));
    let name = format!("app-chromium-{LP}.scope");
    let path = format!("{APPS}/{name}");
    // A process with that PID that no launch explains (another process
    // than the launched one: another start time).
    proc_(&fake, LP, LS + 1, 900, 1000, &path);
    proc_(&fake, 4001, LS, 1, 1000, SCOPE);
    t.follow.launches.get_mut(&launch_key()).unwrap().pid = 4001;
    created(&mut t, &fake, &name, 160).await;
    assert_eq!(t.snapshot().unmatched.len(), 1);
    // Made again: the old report ends with its incarnation, and the new
    // scope is judged afresh.
    fake.0.lock().unwrap().cgroups.insert(path.clone(), 161);
    proc_(&fake, 4001, LS, 1, 1000, &path);
    fake.0.lock().unwrap().procs.remove(&LP);
    t.on_watch_event(Some(WatchEvent::Deleted {
        wd: wd_of(&fake, APPS),
        name: name.clone(),
    }));
    t.on_watch_event(Some(WatchEvent::Created {
        wd: wd_of(&fake, APPS),
        name: name.clone(),
    }));
    t.pass().await;
    t.pass().await;
    assert!(t.snapshot().unmatched.is_empty(), "the old report ended");
}

#[tokio::test]
async fn c7_a_named_process_not_in_its_scope_yet_is_awaited() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    let name = format!("app-chromium-{LP}.scope");
    let path = format!("{APPS}/{name}");
    // A helper first, the named process still in the launch scope.
    proc_(&fake, 4800, LS + 2, LP, 1000, &path);
    created(&mut t, &fake, &name, 160).await;
    assert!(t.follow.candidates.contains_key(&path), "awaited, not dropped");
    assert!(t.snapshot().unmatched.is_empty());
    proc_(&fake, LP, LS, 1, 1000, &path);
    t.on_watch_event(Some(WatchEvent::Modified(wd_of(
        &fake,
        &format!("{path}/cgroup.events"),
    ))));
    t.pass().await;
    assert!(followed(&t, &path).is_some());
}

#[tokio::test]
async fn f10_a_crowded_snap_scope_tests_the_launched_process_first() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    proc_(&fake, 900, 10, 1, 1000, &format!("{MGR}/init.scope"));
    let name = "snap.firefox.firefox-0d2c8a6e-1b3f-4c5d-9e7f-a1b2c3d4e5f6.scope";
    let path = format!("{APPS}/{name}");
    // More processes than tested, listed before the launched one.
    for pid in 100..(100 + 2 * follow::STEPS as u32) {
        proc_(&fake, pid, LS + 1, 900, 1000, &path);
    }
    proc_(&fake, LP, LS, 1, 1000, &path);
    created(&mut t, &fake, name, 160).await;
    assert!(followed(&t, &path).is_some());
}

#[tokio::test]
async fn c9_f8_retained_launches_go_only_when_proven_dead() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    // Unreadable process after its window, its scope gone: kept.
    t.attachments.remove(&launch_key());
    let l = t.follow.launches.get_mut(&launch_key()).unwrap();
    l.since = Instant::now()
        .checked_sub(follow::AWAIT + Duration::from_secs(1))
        .unwrap();
    l.gone = Some(Instant::now().checked_sub(Duration::from_secs(60)).unwrap());
    fake.0.lock().unwrap().proc_unreadable.insert(LP);
    t.prune_launches(false).await;
    assert!(t.follow.launches.contains_key(&launch_key()), "unreadable is not dead");
    fake.0.lock().unwrap().proc_unreadable.clear();
    // The bound reached with dead launches whose scopes are gone: a new
    // launch takes their place at once, within their window (F8).
    t.follow.launches.clear();
    for i in 0..follow::RETAIN_PER_UID as u64 {
        let key = (Number::new(1).unwrap(), 3000 + i);
        t.follow.launches.insert(
            key,
            follow::Launch {
                group: GroupKey::Launcher("web".into()),
                uid: 1000,
                pid: 30_000 + i as u32,
                start: LS,
                scope: format!("{APPS}/polywan-web-{i:08x}.scope"),
                since: Instant::now(),
                report_until: None,
                gone: None,
            },
        );
    }
    let mut a = Attachment {
        group: Number::new(1).unwrap(),
        key: GroupKey::Launcher("web".into()),
        cgroup: SCOPE.into(),
        cgroup_id: 150,
        pin: pin_path(1, 150),
        in_place: false,
        coverage_unknown: false,
        since: now(),
        origin: Some(Origin::Launch {
            uid: 1000,
            manager: MGR.into(),
            pid: LP,
            start_time: LS,
        }),
    };
    a.cgroup_id = 150;
    t.attachments.insert(launch_key(), a);
    t.follow_admit(launch_key()).await;
    assert!(t.follow.launches.contains_key(&launch_key()));
    assert!(!t.follow.unadmitted.contains(&launch_key()));
}

#[tokio::test]
async fn m2_a_users_application_failures_are_reported_once() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    {
        let mut w = fake.0.lock().unwrap();
        for i in 0..PER_UID as u64 {
            w.cgroups.insert(format!("{APPS}/app-x-{}.scope", i + 1), 5000 + i);
        }
    }
    let mut t = launch_task(&fake, vec![application(1, "x")]);
    t.watch.started();
    t.pass().await;
    t.new_failures.clear();
    // Failing scopes made and removed in a loop: one report.
    for i in 0..10u64 {
        let name = format!("app-x-{}.scope", 900 + i);
        let path = format!("{APPS}/{name}");
        fake.0.lock().unwrap().cgroups.insert(path.clone(), 9000 + i);
        t.on_watch_event(Some(WatchEvent::Created {
            wd: wd_of(&fake, APPS),
            name: name.clone(),
        }));
        t.pass().await;
        fake.0.lock().unwrap().cgroups.remove(&path);
        t.on_watch_event(Some(WatchEvent::Deleted {
            wd: wd_of(&fake, APPS),
            name,
        }));
        t.pass().await;
    }
    assert_eq!(t.new_failures.len(), 1, "one event per user and cause");
    assert!(t.reported.len() <= 2, "{:?}", t.reported);
}

#[tokio::test]
async fn l2_a_users_launch_scopes_are_bounded() {
    let fake = Fake::default();
    let mut t = launch_task(&fake, vec![launcher(1, "web")]);
    for i in 0..super::apps::LAUNCHES_PER_UID as u64 {
        t.attachments.insert(
            (Number::new(1).unwrap(), 10_000 + i),
            Attachment {
                group: Number::new(1).unwrap(),
                key: GroupKey::Launcher("web".into()),
                cgroup: format!("{APPS}/app-e-{i}.scope"),
                cgroup_id: 10_000 + i,
                pin: pin_path(1, 10_000 + i),
                in_place: true,
                coverage_unknown: false,
                since: now(),
                origin: Some(Origin::Followed { launch: 150 }),
            },
        );
    }
    let d = t.dynamic_capacity(&format!("{APPS}/app-e-x.scope"), false, false).await;
    assert!(d.is_some_and(|d| d.contains("user 1000")));
    let other = "/user.slice/user-1001.slice/user@1001.service/app.slice/app-e-1.scope";
    assert_eq!(
        t.dynamic_capacity(other, false, false).await,
        None,
        "another user's room"
    );
}

#[tokio::test]
async fn r2_1_launches_nested_by_exec_follow_the_latest() {
    let fake = Fake::default();
    // `polywan launch web -- polywan launch vpn -- PROGRAM`: one process,
    // two launches; `web`'s scope emptied, `vpn`'s holds it.
    let mut t = follow_task(&fake, vec![launcher(1, "web"), launcher(2, "vpn")]).await;
    const INNER: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/polywan-vpn-0a1b2c3e.scope";
    {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert(INNER.into(), 170);
        w.pins.insert(pin_path(2, 170), Some(facts(170, TAG)));
    }
    proc_(&fake, LP, LS, 1, 1000, INNER);
    let mut a = t.attachments[&launch_key()].clone();
    a.group = Number::new(2).unwrap();
    a.key = GroupKey::Launcher("vpn".into());
    a.cgroup = INNER.into();
    a.cgroup_id = 170;
    a.pin = pin_path(2, 170);
    t.attachments.insert((Number::new(2).unwrap(), 170), a);
    tokio::time::sleep(Duration::from_millis(5)).await;
    t.follow_admit((Number::new(2).unwrap(), 170)).await;
    let path = format!("{APPS}/app-chromium-{LP}.scope");
    proc_(&fake, LP, LS, 1, 1000, &path);
    created(&mut t, &fake, &format!("app-chromium-{LP}.scope"), 180).await;
    assert_eq!(group_of(&t, &path), Some(GroupKey::Launcher("vpn".into())));
}

#[tokio::test]
async fn r2_4_a_crowded_scope_is_judged_window_by_window() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    proc_(&fake, 900, 10, 1, 1000, &format!("{MGR}/init.scope"));
    let name = "snap.firefox.firefox-0d2c8a6e-1b3f-4c5d-9e7f-a1b2c3d4e5f6.scope";
    let path = format!("{APPS}/{name}");
    // 150 unrelated processes listed first, then a child of the launched
    // process (which stays in the launch scope).
    for pid in 100..250 {
        proc_(&fake, pid, LS + 1, 900, 1000, &path);
    }
    proc_(&fake, 5000, LS + 2, LP, 1000, &path);
    created(&mut t, &fake, name, 160).await;
    for _ in 0..4 {
        if followed(&t, &path).is_some() {
            break;
        }
        t.follow.candidates.get_mut(&path).unwrap().due = true;
        t.pass().await;
    }
    assert!(followed(&t, &path).is_some(), "the third window holds it");
}

#[tokio::test]
async fn r2_5_a_report_ends_when_its_group_holds_the_scope() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web"), application(2, "chromium")]).await;
    let name = format!("app-chromium-{LP}.scope");
    let path = created(&mut t, &fake, &name, 160).await;
    proc_(&fake, LP, LS, 1, 1000, &path);
    t.follow.candidates.get_mut(&path).unwrap().due = true;
    t.pass().await;
    assert_eq!(t.snapshot().not_followed.len(), 1);
    // The proof gone (no candidate any more), the scope attached by hand
    // to the launch's group.
    t.follow.candidates.remove(&path);
    t.attachments.retain(|_, a| a.cgroup != path);
    t.attachments.insert(
        (Number::new(1).unwrap(), 160),
        Attachment {
            group: Number::new(1).unwrap(),
            key: GroupKey::Launcher("web".into()),
            cgroup: path.clone(),
            cgroup_id: 160,
            pin: pin_path(1, 160),
            in_place: true,
            coverage_unknown: false,
            since: now(),
            origin: Some(Origin::Pid),
        },
    );
    t.pass().await;
    assert!(t.snapshot().not_followed.is_empty());
}

#[tokio::test]
async fn r3_1_an_unconcluded_window_is_never_forgotten() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    proc_(&fake, 900, 10, 1, 1000, &format!("{MGR}/init.scope"));
    let name = "snap.firefox.firefox-0d2c8a6e-1b3f-4c5d-9e7f-a1b2c3d4e5f6.scope";
    let path = format!("{APPS}/{name}");
    for pid in 100..200 {
        proc_(&fake, pid, LS + 1, 900, 1000, &path);
    }
    // A process of the first window cannot be read.
    fake.0.lock().unwrap().proc_unreadable.insert(110);
    created(&mut t, &fake, name, 160).await;
    for _ in 0..3 {
        t.follow.candidates.get_mut(&path).unwrap().due = true;
        t.pass().await;
    }
    assert!(t.follow.candidates.contains_key(&path), "still judged");
    assert!(t.snapshot().unmatched.is_empty(), "never concluded unproven");
    // Readable again: a clean round concludes.
    fake.0.lock().unwrap().proc_unreadable.clear();
    for _ in 0..4 {
        if let Some(c) = t.follow.candidates.get_mut(&path) {
            c.due = true;
            t.pass().await;
        }
    }
    assert!(!t.follow.candidates.contains_key(&path), "unproven after a clean round");
}

#[tokio::test]
async fn r4_1_a_chain_cut_by_the_budget_is_tested_again_whole() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    let init = format!("{MGR}/init.scope");
    proc_(&fake, 900, 10, 1, 1000, &init);
    let name = "snap.firefox.firefox-0d2c8a6e-1b3f-4c5d-9e7f-a1b2c3d4e5f6.scope";
    let path = format!("{APPS}/{name}");
    // 23 unrelated processes below a chain of 20 young ancestors: 43 reads
    // each, 989 of the judgement's 1024.
    for (i, pid) in (2000..2020).enumerate() {
        proc_(&fake, pid, LS + 1, if i == 0 { 900 } else { pid - 1 }, 1000, &init);
    }
    for pid in 100..123 {
        proc_(&fake, pid, LS + 2, 2019, 1000, &path);
    }
    // The launch's descendant, its launch-scope ancestor 21 steps up: 43
    // reads, beyond what is left.
    for (i, pid) in (3000..3020).enumerate() {
        proc_(&fake, pid, LS + 1, if i == 0 { LP } else { pid - 1 }, 1000, &init);
    }
    proc_(&fake, 125, LS + 2, 3019, 1000, &path);
    created(&mut t, &fake, name, 160).await;
    for _ in 0..3 {
        if followed(&t, &path).is_some() {
            break;
        }
        t.follow.candidates.get_mut(&path).unwrap().due = true;
        t.pass().await;
    }
    assert!(followed(&t, &path).is_some(), "proven with a fresh budget");
}

// The precedence of `unit` groups (FR-GRP-1, AS-105; review A1).

const CHROMIUM: &str = "org.chromium.Chromium";
/// A scope under the application's id, which any user can keep alive.
const CHR: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.chromium.Chromium-4242.scope";

fn unit_key(unit: &str) -> GroupKey {
    GroupKey::Unit(unit.into())
}

/// What the snapshot lists as covered for the group at `index`.
fn covered(t: &Task<Fake>, index: usize) -> Vec<(String, GroupKey)> {
    t.snapshot().groups[index]
        .covered
        .iter()
        .map(|c| (c.cgroup.clone(), c.by.clone()))
        .collect()
}

/// A desktop with the application's scope (inode 150).
fn chromium_desktop(fake: &Fake) {
    desktop(fake, 1000, 100);
    fake.0.lock().unwrap().cgroups.insert(CHR.into(), 150);
}

/// A launcher group's attachment of `path` as ID `id`, with its pin.
fn attached_launch(
    t: &mut Task<Fake>,
    fake: &Fake,
    group: u8,
    name: &str,
    path: &str,
    id: u64,
    origin: Option<Origin>,
) {
    let mut w = fake.0.lock().unwrap();
    w.cgroups.insert(path.into(), id);
    w.pins.insert(pin_path(group, id), Some(facts(id, TAG)));
    t.attachments.insert(
        (Number::new(group).unwrap(), id),
        Attachment {
            group: Number::new(group).unwrap(),
            key: GroupKey::Launcher(name.into()),
            cgroup: path.into(),
            cgroup_id: id,
            pin: pin_path(group, id),
            in_place: false,
            coverage_unknown: false,
            since: now(),
            origin,
        },
    );
}

/// A launch (`pid`: `attach NAME --pid`) for the control group at `path`,
/// which the fake knows.
fn request_at(fake: &Fake, name: &str, path: &str, pid: bool) -> super::super::request::Request {
    super::super::request::Request {
        name: name.into(),
        pid,
        target: crate::groups::cgroup::Process::current().unwrap(),
        uid: 1000,
        opened: fake.clone().open(path).unwrap(),
        attach_by: Instant::now() + Duration::from_secs(5),
    }
}

/// The fake kernel's call for the removal of the pin of `group` on `id`.
fn removal(group: u8, id: u64) -> String {
    format!("remove {}", pin_path(group, id).file_name().unwrap().to_string_lossy())
}

/// A slice that is attached covers what starts inside it: the
/// application's scope is never attached, and is no failure, no conflict
/// and no retry; it costs no kernel call while it is covered and is
/// forgotten when it ends. A slice elsewhere covers nothing.
#[tokio::test]
async fn as105_an_attached_slice_covers_what_starts_inside_it() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let mut t = launch_task(&fake, vec![group(1, "user.slice", true), application(2, CHROMIUM)]);
    t.watch.started();
    t.units = Some(connected(&[("user.slice", Some("/user.slice"))]));
    t.pass().await;
    assert_eq!(fake.0.lock().unwrap().calls, ["attach 1 /user.slice"]);
    // The scope appears.
    fake.0.lock().unwrap().cgroups.insert(CHR.into(), 150);
    t.on_watch_event(Some(WatchEvent::Created {
        wd: wd_of(&fake, APPS),
        name: "app-org.chromium.Chromium-4242.scope".into(),
    }));
    t.pass().await;
    assert_eq!(fake.0.lock().unwrap().attaches, 1, "the application is never attached");
    assert_eq!(covered(&t, 1), [(CHR.to_owned(), unit_key("user.slice"))]);
    assert!(covered(&t, 0).is_empty(), "a unit group covers, it is not covered");
    let s = t.snapshot();
    assert!(s.failures.is_empty() && s.conflicts.is_empty(), "{s:?}");
    assert!(t.new_failures.is_empty() && t.reported.is_empty());
    assert!(t.retry.is_none(), "no retry on its behalf");
    assert!(s.failures_total.is_empty());
    // Later passes cost the covered unit no kernel call.
    fake.0.lock().unwrap().opened.clear();
    t.pass().await;
    assert!(!fake.0.lock().unwrap().opened.iter().any(|p| p == CHR));
    // It ends: forgotten at its parent's event.
    fake.0.lock().unwrap().cgroups.remove(CHR);
    t.on_watch_event(Some(WatchEvent::Deleted {
        wd: wd_of(&fake, APPS),
        name: "app-org.chromium.Chromium-4242.scope".into(),
    }));
    t.pass().await;
    assert!(t.apps.wants.is_empty());
    assert!(covered(&t, 1).is_empty());
    // An attached slice elsewhere covers nothing.
    for (unit, place) in [
        ("user-1001.slice", "/user.slice/user-1001.slice"),
        ("work.slice", "/work.slice"),
    ] {
        let fake = Fake::default();
        chromium_desktop(&fake);
        fake.0.lock().unwrap().cgroups.insert(place.into(), 900);
        let mut t = launch_task(&fake, vec![group(1, unit, false), application(2, CHROMIUM)]);
        t.watch.started();
        t.units = Some(connected(&[(unit, Some(place))]));
        t.pass().await;
        assert_eq!(t.attachments.len(), 2, "{unit}: both attached");
        assert!(covered(&t, 1).is_empty(), "{unit}");
    }
}

/// Review A1's sequence: the application's scope is attached at the first
/// pass, while the system manager is silent; when the unit resolves it is
/// attached first, then the application's pin removed, and nothing is a
/// conflict. Before the precedence of `unit` groups the unit ended in
/// `group_conflict` for as long as the scope lived.
#[tokio::test]
async fn as105_a_unit_resolved_late_is_attached_first_and_the_application_inside_it_removed() {
    let fake = Fake::default();
    desktop(&fake, 1000, 100);
    let scope = format!("{APPS}/app-org.chromium.Chromium-4242.scope");
    fake.0.lock().unwrap().cgroups.insert(scope.clone(), 150);
    let mut t = launch_task(
        &fake,
        vec![group(1, "desk.service", true), application(2, "org.chromium.Chromium")],
    );
    t.watch.started();
    t.pass().await;
    assert_eq!(
        app_keys(&t).get(&scope),
        Some(&(true, Number::new(2).unwrap())),
        "nothing says yet that the unit covers it"
    );
    t.units = Some(connected(&[("desk.service", Some(MGR))]));
    t.pass().await;
    let s = t.snapshot();
    assert!(s.conflicts.is_empty(), "never a conflict: {:?}", s.conflicts);
    assert!(s.failures.is_empty(), "{:?}", s.failures);
    assert!(t.new_failures.is_empty(), "no group_attachment_failed event");
    assert_eq!(s.groups[0].attached.len(), 1, "the unit is attached");
    assert_eq!(s.groups[0].attached[0].cgroup, MGR);
    assert!(app_keys(&t).is_empty(), "the application's attachment is removed");
    let w = fake.0.lock().unwrap();
    assert!(w.pins.contains_key(&pin_path(1, 101)) && !w.pins.contains_key(&pin_path(2, 150)));
    let pin = pin_path(2, 150);
    assert_eq!(
        w.calls,
        [
            format!("attach 2 {scope}"),
            format!("attach 1 {MGR}"),
            format!("remove {}", pin.file_name().unwrap().to_string_lossy()),
        ],
        "the unit's pin exists before the application's goes"
    );
}

/// A reload that adds the slice's policy removes the attachments inside
/// it after the slice's own, in its first pass, without a failure; one
/// that removes it again attaches the application in place, and makes no
/// launch's attachment again.
#[tokio::test]
async fn as105_a_reload_adds_and_removes_the_slices_policy() {
    let fake = Fake::default();
    chromium_desktop(&fake);
    let dynamic = vec![application(2, CHROMIUM), launcher(3, "direct")];
    let mut t = launch_task(&fake, dynamic.clone());
    t.watch.started();
    t.started = true;
    let launch = Origin::Launch {
        uid: 1000,
        manager: MGR.into(),
        pid: LP,
        start_time: LS,
    };
    proc_(&fake, LP, LS, 1, 1000, SCOPE);
    attached_launch(&mut t, &fake, 3, "direct", SCOPE, 151, Some(launch));
    let pid_scope = format!("{APPS}/run-u7.scope");
    attached_launch(&mut t, &fake, 3, "direct", &pid_scope, 152, Some(Origin::Pid));
    let key = (Number::new(3).unwrap(), 151);
    t.follow_admit(key).await;
    t.pass().await;
    assert_eq!(app_keys(&t).len(), 1);
    assert_eq!(t.attachments.len(), 3);
    assert!(t.follow.launches.contains_key(&key));
    fake.0.lock().unwrap().calls.clear();
    // The reload: the slice's policy, and the manager's answer for it.
    let mut all = vec![group(1, "user.slice", true)];
    all.extend(dynamic.clone());
    t.setup = setup(all, Availability::Available);
    t.units = Some(connected(&[("user.slice", Some("/user.slice"))]));
    t.pass().await;
    {
        let w = fake.0.lock().unwrap();
        let name = |g, id| format!("remove {}", pin_path(g, id).file_name().unwrap().to_string_lossy());
        assert_eq!(
            w.calls,
            [
                "attach 1 /user.slice".to_owned(),
                name(2, 150),
                name(3, 151),
                name(3, 152)
            ],
            "the slice first, then what is inside it"
        );
        let record = w.record.as_ref().unwrap();
        assert_eq!(record.attachments.len(), 1, "{record:?}");
        assert_eq!(record.attachments[0].cgroup, "/user.slice");
    }
    let s = t.snapshot();
    assert!(s.conflicts.is_empty() && s.failures.is_empty(), "{s:?}");
    assert!(t.new_failures.is_empty(), "no group_attachment_failed event");
    assert!(s.not_followable.is_empty() && s.not_followed.is_empty());
    assert_eq!(covered(&t, 1), [(CHR.to_owned(), unit_key("user.slice"))]);
    assert_eq!(
        covered(&t, 2),
        [
            (SCOPE.to_owned(), unit_key("user.slice")),
            (pid_scope.clone(), unit_key("user.slice"))
        ]
    );
    assert!(t.follow.launches.is_empty(), "no launch is left to follow");
    assert!(t.sweep.is_some(), "the covered scopes are looked at each minute");
    // A covered launch scope that ends is no longer shown.
    fake.0.lock().unwrap().cgroups.remove(&pid_scope);
    t.launch_all = true;
    t.pass().await;
    assert_eq!(covered(&t, 2), [(SCOPE.to_owned(), unit_key("user.slice"))]);
    // The policy removed again.
    t.setup = setup(dynamic, Availability::Available);
    t.pass().await;
    assert_eq!(
        app_keys(&t).get(CHR),
        Some(&(true, Number::new(2).unwrap())),
        "attached again, in place"
    );
    assert_eq!(t.attachments.len(), 1, "the launch is not attached again");
    assert!(!fake.0.lock().unwrap().pins.contains_key(&pin_path(1, 10)));
    assert!(t.snapshot().groups.iter().all(|g| g.covered.is_empty()));
    assert!(t.snapshot().failures.is_empty());
}

/// `polywan launch` and `attach NAME --pid` in a control group that an
/// attached unit covers are refused with `covered_by_unit`, the remedy
/// first, before anything is attached. While the unit is not attached (the
/// system manager silent) nothing covers: the request goes on under its
/// launcher group.
#[tokio::test]
async fn as105_a_launch_in_a_covered_control_group_is_refused() {
    for (unit, place) in [
        ("user.slice", "/user.slice"),
        ("user-1000.slice", "/user.slice/user-1000.slice"),
        ("user@1000.service", MGR),
    ] {
        let fake = Fake::default();
        desktop(&fake, 1000, 100);
        fake.0.lock().unwrap().cgroups.insert(SCOPE.into(), 150);
        let mut t = launch_task(&fake, vec![group(1, unit, true), launcher(3, "direct")]);
        // Not attached yet: the request goes on to its attachment (and
        // ends at the requester's check, this process not being in the
        // scope).
        let o = t.launch(request_at(&fake, "direct", SCOPE, false)).await;
        assert!(
            matches!(o, Outcome::Refused(ErrorCode::TargetChanged, _)),
            "{unit}: {o:?}"
        );
        assert_eq!(fake.0.lock().unwrap().attaches, 1, "{unit}: attached for the request");
        assert!(t.attachments.is_empty());
        // Attached: it covers the scope.
        t.units = Some(connected(&[(unit, Some(place))]));
        t.pass().await;
        assert_eq!(t.attachments.len(), 1, "{unit}");
        let Outcome::Refused(code, m) = t.launch(request_at(&fake, "direct", SCOPE, false)).await else {
            panic!("{unit}: a launch inside it is refused");
        };
        assert_eq!(code, ErrorCode::CoveredByUnit, "{m}");
        assert_eq!(
            m,
            format!(
                "run it without polywan launch. Why: the policy for {unit} applies to everything in your session and takes precedence over the launcher group \"direct\"; only the administrator can change that, by removing or narrowing the policy for {unit}"
            )
        );
        let Outcome::Refused(code, m) = t.launch(request_at(&fake, "direct", SCOPE, true)).await else {
            panic!("{unit}: an attachment inside it is refused");
        };
        assert_eq!(code, ErrorCode::CoveredByUnit, "{m}");
        assert!(
            m.starts_with(&format!(
                "leave the process as it is. Why: the policy for {unit} applies to everything in {place} and"
            )),
            "{m}"
        );
        {
            let w = fake.0.lock().unwrap();
            assert_eq!(w.attaches, 2, "{unit}: nothing attached for the refused requests");
            assert_eq!(w.held, None);
        }
        let s = t.snapshot();
        assert!(s.failures.is_empty() && s.conflicts.is_empty() && t.new_failures.is_empty());
        assert!(covered(&t, 1).is_empty(), "a refused launch leaves nothing");
    }
}

/// A unit attachment that fails takes nothing away: the application
/// stays attached until the retry succeeds, and goes only then.
#[tokio::test]
async fn as105_a_failing_unit_attachment_leaves_the_application_attached_until_its_retry() {
    let fake = Fake::default();
    chromium_desktop(&fake);
    let mut t = launch_task(&fake, vec![application(2, CHROMIUM)]);
    t.watch.started();
    t.pass().await;
    assert_eq!(app_keys(&t).len(), 1);
    t.setup = setup(
        vec![group(1, "user.slice", true), application(2, CHROMIUM)],
        Availability::Available,
    );
    t.units = Some(connected(&[("user.slice", Some("/user.slice"))]));
    fake.0.lock().unwrap().attach_errno = Some(12);
    t.pass().await;
    assert_eq!(app_keys(&t).len(), 1, "kept while the slice is not attached");
    assert!(fake.0.lock().unwrap().pins.contains_key(&pin_path(2, 150)));
    let s = t.snapshot();
    assert_eq!(s.failures.len(), 1);
    assert_eq!(
        (&s.failures[0].key, s.failures[0].reason),
        (&unit_key("user.slice"), AttachmentFailure::KernelError)
    );
    assert!(s.conflicts.is_empty());
    assert!(covered(&t, 1).is_empty(), "attached, not covered yet");
    assert!(t.retry.is_some());
    fake.0.lock().unwrap().attach_errno = None;
    t.retry = None;
    t.pass().await;
    assert!(app_keys(&t).is_empty());
    let s = t.snapshot();
    assert!(s.failures.is_empty() && s.conflicts.is_empty());
    assert_eq!(s.groups[0].attached.len(), 1);
    assert_eq!(covered(&t, 1), [(CHR.to_owned(), unit_key("user.slice"))]);
    // A pin that cannot be removed is tried again like a launch's; both
    // links are attached meanwhile, and the scope is shown as attached, not
    // as covered.
    let fake = Fake::default();
    chromium_desktop(&fake);
    let mut t = launch_task(&fake, vec![application(2, CHROMIUM)]);
    t.watch.started();
    t.pass().await;
    t.setup = setup(
        vec![group(1, "user.slice", true), application(2, CHROMIUM)],
        Availability::Available,
    );
    t.units = Some(connected(&[("user.slice", Some("/user.slice"))]));
    fake.0.lock().unwrap().remove_fails = true;
    t.pass().await;
    assert_eq!(t.attachments.len(), 2, "both attached");
    assert!(t.sweep.is_some(), "its removal is tried again each minute");
    let s = t.snapshot();
    assert!(s.failures.is_empty());
    assert_eq!(s.groups[1].attached.len(), 1, "shown as attached, which it is");
    assert!(covered(&t, 1).is_empty(), "covered only once its pin is gone");
    fake.0.lock().unwrap().remove_fails = false;
    t.sweep = None;
    t.pass().await;
    assert!(app_keys(&t).is_empty());
    assert_eq!(covered(&t, 1), [(CHR.to_owned(), unit_key("user.slice"))]);
    assert_eq!(fake.0.lock().unwrap().attaches, 2, "never attached again");
}

/// Both reviewers' finding: at a start, an application's and a launch's
/// pin inside a slice whose unit is not attached are adopted and kept, and
/// a launch there is accepted, for as long as the slice's own attachment
/// does not exist: the system manager silent, or the attachment failing.
/// Only when the slice is attached are they removed, after it.
#[tokio::test]
async fn as105_at_a_start_pins_inside_a_unit_that_is_not_attached_are_kept() {
    let entry = |group: &str, number: u8, path: &str, id: u64| RecordEntry {
        group: group.into(),
        number,
        cgroup: path.into(),
        cgroup_id: id,
        in_place: false,
        coverage_unknown: false,
        since: "2026-11-25T00:00:00Z".into(),
        origin: None,
    };
    let other = format!("{APPS}/polywan-direct-9.scope");
    // `slice_pin`: the slice's own pin of the former run is there too.
    let world = |slice_pin: bool| {
        let fake = Fake::default();
        chromium_desktop(&fake);
        {
            let mut w = fake.0.lock().unwrap();
            w.cgroups.insert(SCOPE.into(), 151);
            w.cgroups.insert(other.clone(), 152);
            let mut pins = vec![(2, 150), (3, 151)];
            if slice_pin {
                pins.push((1, 10));
            }
            for (g, id) in pins {
                w.pins.insert(pin_path(g, id), Some(facts(id, TAG)));
            }
            w.record = Some(Record {
                attachments: vec![
                    entry("unit:user.slice", 1, "/user.slice", 10),
                    entry(&format!("application:{CHROMIUM}"), 2, CHR, 150),
                    entry("launcher:direct", 3, SCOPE, 151),
                ],
            });
        }
        let mut t = launch_task(
            &fake,
            vec![
                group(1, "user.slice", true),
                application(2, CHROMIUM),
                launcher(3, "direct"),
            ],
        );
        t.watch.started();
        (fake, t)
    };
    let dynamic = (Number::new(2).unwrap(), 150);
    let launch = (Number::new(3).unwrap(), 151);
    // Kept, nothing covered, and a launch accepted (it goes on to its
    // attachment, and ends at the requester's check).
    async fn kept(t: &mut Task<Fake>, fake: &Fake, other: &str, when: &str) {
        assert!(
            t.attachments.contains_key(&(Number::new(2).unwrap(), 150))
                && t.attachments.contains_key(&(Number::new(3).unwrap(), 151)),
            "{when}: the pins are adopted"
        );
        assert!(fake.0.lock().unwrap().unlinks.is_empty(), "{when}: no pin is removed");
        assert!(
            t.snapshot().groups.iter().all(|g| g.covered.is_empty()),
            "{when}: nothing is covered"
        );
        let attaches = fake.0.lock().unwrap().attaches;
        let o = t.launch(request_at(fake, "direct", other, false)).await;
        assert!(
            matches!(o, Outcome::Refused(ErrorCode::TargetChanged, _)),
            "{when}: {o:?}"
        );
        assert_eq!(
            fake.0.lock().unwrap().attaches,
            attaches + 1,
            "{when}: the launch was attached"
        );
    }
    // The system manager silent.
    let (fake, mut t) = world(false);
    t.pass().await;
    kept(&mut t, &fake, &other, "the manager silent").await;
    assert!(t.snapshot().failures.is_empty());
    fake.0.lock().unwrap().calls.clear();
    t.units = Some(connected(&[("user.slice", Some("/user.slice"))]));
    t.retry = None;
    t.pass().await;
    assert_eq!(
        fake.0.lock().unwrap().calls,
        ["attach 1 /user.slice".to_owned(), removal(2, 150), removal(3, 151)],
        "the slice first, then the pins inside it"
    );
    assert!(!t.attachments.contains_key(&dynamic) && !t.attachments.contains_key(&launch));
    assert_eq!(covered(&t, 1), [(CHR.to_owned(), unit_key("user.slice"))]);
    assert_eq!(covered(&t, 2), [(SCOPE.to_owned(), unit_key("user.slice"))]);
    let s = t.snapshot();
    assert!(s.conflicts.is_empty() && s.failures.is_empty(), "{s:?}");
    // The slice's attachment failing.
    let (fake, mut t) = world(false);
    fake.0.lock().unwrap().attach_fails_at.insert("/user.slice".into());
    t.units = Some(connected(&[("user.slice", Some("/user.slice"))]));
    t.pass().await;
    kept(&mut t, &fake, &other, "the attachment failing").await;
    let s = t.snapshot();
    assert_eq!(s.failures.len(), 1, "{:?}", s.failures);
    assert_eq!(s.failures[0].key, unit_key("user.slice"));
    assert!(s.conflicts.is_empty());
    // Waiting for its retry: still kept.
    t.pass().await;
    assert!(t.attachments.contains_key(&dynamic) && t.attachments.contains_key(&launch));
    {
        let mut w = fake.0.lock().unwrap();
        w.attach_fails_at.clear();
        w.calls.clear();
    }
    t.retry = None;
    t.pass().await;
    assert_eq!(
        fake.0.lock().unwrap().calls,
        ["attach 1 /user.slice".to_owned(), removal(2, 150), removal(3, 151)]
    );
    assert_eq!(covered(&t, 1), [(CHR.to_owned(), unit_key("user.slice"))]);
    assert!(t.snapshot().failures.is_empty());
    // With the slice's own pin: adopted once the manager answers, never
    // dropped for the pins inside it, which go after its adoption.
    let (fake, mut t) = world(true);
    t.pass().await;
    assert!(t.attachments.contains_key(&dynamic) && t.attachments.contains_key(&launch));
    assert!(fake.0.lock().unwrap().unlinks.is_empty());
    t.units = Some(connected(&[("user.slice", Some("/user.slice"))]));
    t.retry = None;
    t.pass().await;
    {
        let w = fake.0.lock().unwrap();
        assert_eq!(w.attaches, 0, "adopted, not attached again");
        assert_eq!(w.calls, [removal(2, 150), removal(3, 151)], "the slice's pin stays");
    }
    assert_eq!(t.attachments.len(), 1);
    assert_eq!(covered(&t, 2), [(SCOPE.to_owned(), unit_key("user.slice"))]);
}

/// A restart in the settled state: the slice's pin of the former run, the
/// application's scope alive (covered then). The pin is no precedence
/// until it is adopted and verified: while the system manager is silent
/// the scope is attached like any other, without a failure; when the pin
/// is adopted, the scope's attachment is removed after it and the scope
/// covered again.
#[tokio::test]
async fn as105_at_a_restart_the_slices_pin_covers_only_once_it_is_adopted() {
    let fake = Fake::default();
    chromium_desktop(&fake);
    fake.0
        .lock()
        .unwrap()
        .pins
        .insert(pin_path(1, 10), Some(facts(10, TAG)));
    let mut t = launch_task(&fake, vec![group(1, "user.slice", true), application(2, CHROMIUM)]);
    t.watch.started();
    t.pass().await;
    assert_eq!(app_keys(&t).len(), 1, "a pin not judged yet is no precedence");
    let s = t.snapshot();
    assert!(s.failures.is_empty() && s.conflicts.is_empty(), "{s:?}");
    assert!(
        t.new_failures.is_empty() && t.reported.is_empty(),
        "no failure, no event"
    );
    assert!(covered(&t, 1).is_empty());
    t.units = Some(connected(&[("user.slice", Some("/user.slice"))]));
    t.pass().await;
    assert_eq!(
        fake.0.lock().unwrap().calls,
        [format!("attach 2 {CHR}"), removal(2, 150)],
        "the slice's pin is adopted, then the scope's attachment removed"
    );
    assert_eq!(t.attachments.len(), 1);
    assert_eq!(covered(&t, 1), [(CHR.to_owned(), unit_key("user.slice"))]);
    let s = t.snapshot();
    assert!(s.failures.is_empty() && t.new_failures.is_empty(), "{s:?}");
}

/// A pin found at the start and judged late, inside a slice attached
/// meanwhile, is adopted and then removed like any covered attachment: its
/// control group is never shown as covered before the unlink succeeded.
/// When the unlink fails it stays, listed as attached and not as covered,
/// and its removal is retried, for as long as the slice's attachment
/// covers it: when the cover has ended before the retry (the slice's
/// policy removed), the attachment stays.
#[tokio::test]
async fn as105_a_startup_pin_whose_removal_fails_stays_attached_and_is_not_covered() {
    // An application's and a launch's pin adopted inside the attached
    // slice, their unlink failing.
    async fn stuck() -> (Fake, Task<Fake>) {
        let entry = |group: &str, number: u8, path: &str, id: u64| RecordEntry {
            group: group.into(),
            number,
            cgroup: path.into(),
            cgroup_id: id,
            in_place: false,
            coverage_unknown: false,
            since: "2026-11-25T00:00:00Z".into(),
            origin: None,
        };
        let fake = Fake::default();
        chromium_desktop(&fake);
        {
            let mut w = fake.0.lock().unwrap();
            w.cgroups.insert(SCOPE.into(), 151);
            // Their links cannot be read yet: the pins wait past the
            // slice's attachment.
            w.pins.insert(pin_path(2, 150), None);
            w.pins.insert(pin_path(3, 151), None);
            w.record = Some(Record {
                attachments: vec![
                    entry(&format!("application:{CHROMIUM}"), 2, CHR, 150),
                    entry("launcher:direct", 3, SCOPE, 151),
                ],
            });
        }
        let mut t = launch_task(
            &fake,
            vec![
                group(1, "user.slice", true),
                application(2, CHROMIUM),
                launcher(3, "direct"),
            ],
        );
        t.watch.started();
        t.units = Some(connected(&[("user.slice", Some("/user.slice"))]));
        t.pass().await;
        assert_eq!(fake.0.lock().unwrap().calls, ["attach 1 /user.slice"]);
        assert_eq!(t.waiting.len(), 2, "not judged yet");
        assert!(
            t.snapshot().groups.iter().all(|g| g.covered.is_empty()),
            "a link not judged yet may still be attached there"
        );
        // Readable now; their unlink fails.
        {
            let mut w = fake.0.lock().unwrap();
            w.pins.insert(pin_path(2, 150), Some(facts(150, TAG)));
            w.pins.insert(pin_path(3, 151), Some(facts(151, TAG)));
            w.remove_fails = true;
        }
        t.retry = None;
        t.pass().await;
        assert!(t.waiting.is_empty(), "adopted");
        let s = t.snapshot();
        assert_eq!(s.groups[1].attached.len(), 1, "{s:?}");
        assert_eq!(s.groups[1].attached[0].cgroup, CHR);
        assert_eq!(s.groups[2].attached.len(), 1, "{s:?}");
        assert_eq!(s.groups[2].attached[0].cgroup, SCOPE);
        assert!(
            s.groups.iter().all(|g| g.covered.is_empty()),
            "attached, so not covered: {s:?}"
        );
        assert!(s.failures.is_empty() && s.conflicts.is_empty(), "{s:?}");
        assert_eq!(t.watch.removing.len(), 2, "their removal is retried");
        assert!(t.sweep.is_some());
        assert!(fake.0.lock().unwrap().unlinks.is_empty());
        (fake, t)
    }
    // The retry succeeds while the slice covers them: covered from then on.
    let (fake, mut t) = stuck().await;
    fake.0.lock().unwrap().remove_fails = false;
    t.sweep = None;
    t.pass().await;
    assert_eq!(t.attachments.len(), 1);
    assert_eq!(covered(&t, 1), [(CHR.to_owned(), unit_key("user.slice"))]);
    assert_eq!(covered(&t, 2), [(SCOPE.to_owned(), unit_key("user.slice"))]);
    assert_eq!(fake.0.lock().unwrap().attaches, 1, "the slice alone was ever attached");
    // The cover ends before the retry (a reload removes the slice's
    // policy): nothing covers them any more, so they stay attached, their
    // removal is dropped, and the application is never left without its
    // group.
    let (fake, mut t) = stuck().await;
    fake.0.lock().unwrap().remove_fails = false;
    t.setup = setup(
        vec![application(2, CHROMIUM), launcher(3, "direct")],
        Availability::Available,
    );
    t.sweep = None;
    t.pass().await;
    {
        let w = fake.0.lock().unwrap();
        assert_eq!(w.unlinks, [pin_path(1, 10)], "the slice's pin alone is removed");
        assert!(w.pins.contains_key(&pin_path(2, 150)) && w.pins.contains_key(&pin_path(3, 151)));
    }
    assert_eq!(
        app_keys(&t).keys().cloned().collect::<Vec<_>>(),
        [CHR.to_owned()],
        "the application keeps its attachment"
    );
    assert!(
        t.attachments.contains_key(&(Number::new(3).unwrap(), 151)),
        "and the launch its own"
    );
    assert_eq!(t.attachments.len(), 2);
    assert!(t.watch.removing.is_empty(), "no removal is tried again");
    assert!(t.snapshot().groups.iter().all(|g| g.covered.is_empty()));
    t.sweep = None;
    t.launch_all = true;
    t.pass().await;
    assert_eq!(t.attachments.len(), 2, "nor at a later check");
    assert_eq!(fake.0.lock().unwrap().unlinks.len(), 1);
}

/// While PolyWAN's own control group cannot be read no unit group is
/// attached, so none covers: nothing is shown as covered, and a launch is
/// not refused with `covered_by_unit`.
#[tokio::test]
async fn as105_an_unreadable_own_control_group_covers_nothing() {
    let fake = Fake::default();
    chromium_desktop(&fake);
    {
        let mut w = fake.0.lock().unwrap();
        w.own_unknown = true;
        w.cgroups.insert(SCOPE.into(), 151);
    }
    let mut t = launch_task(
        &fake,
        vec![
            group(1, "user.slice", true),
            application(2, CHROMIUM),
            launcher(3, "direct"),
        ],
    );
    t.watch.started();
    t.units = Some(connected(&[("user.slice", Some("/user.slice"))]));
    t.pass().await;
    assert_eq!(fake.0.lock().unwrap().attaches, 0, "nothing is attached");
    assert_eq!(t.covering(CHR), None);
    assert!(t.snapshot().groups.iter().all(|g| g.covered.is_empty()));
    let s = t.snapshot();
    assert!(
        s.failures.iter().any(|f| f.key == unit_key("user.slice"))
            && s.failures
                .iter()
                .any(|f| f.key == GroupKey::Application(CHROMIUM.into())),
        "each says that PolyWAN's own control group cannot be read: {:?}",
        s.failures
    );
    let o = t.launch(request_at(&fake, "direct", SCOPE, false)).await;
    assert!(
        !matches!(o, Outcome::Refused(ErrorCode::CoveredByUnit, _)),
        "the slice's policy does not apply: {o:?}"
    );
    // An attachment that came to hold PolyWAN would cover nothing either.
    let mut t = launch_task(&fake, vec![group(1, "system.slice", false), launcher(3, "direct")]);
    t.own = Some(OWN.into());
    t.attachments.insert(
        (Number::new(1).unwrap(), 2),
        Attachment {
            group: Number::new(1).unwrap(),
            key: unit_key("system.slice"),
            cgroup: "/system.slice".into(),
            cgroup_id: 2,
            pin: pin_path(1, 2),
            in_place: false,
            coverage_unknown: false,
            since: now(),
            origin: None,
        },
    );
    assert_eq!(t.covering(LAUNCH_SCOPE), None);
    t.own = None;
    assert_eq!(
        t.covering(LAUNCH_SCOPE),
        None,
        "an unknown own control group is taken as held"
    );
}

/// A login with `unit = "user-UID.slice"`: whether the scope is found before
/// the slice's resolution or after, the slice ends attached and the scope
/// covered, never in conflict.
#[tokio::test]
async fn as105_a_login_ends_covered_whichever_of_the_scope_and_the_slice_comes_first() {
    let groups = || vec![group(1, "user-1000.slice", true), application(2, CHROMIUM)];
    let slice = "/user.slice/user-1000.slice";
    let before = |fake: &Fake| {
        let mut w = fake.0.lock().unwrap();
        w.cgroups.insert("/user.slice".into(), 10);
        w.cgroups.insert("/system.slice".into(), 2);
    };
    // The scope first: attached like any other, then removed after the
    // slice's attachment.
    let fake = Fake::default();
    before(&fake);
    let mut t = launch_task(&fake, groups());
    t.watch.started();
    // Nobody logged in: the manager answers that the slice has no control
    // group.
    t.units = Some(connected(&[("user-1000.slice", None)]));
    t.pass().await;
    chromium_desktop(&fake);
    t.watch.walk = true;
    t.pass().await;
    assert_eq!(app_keys(&t).len(), 1, "nothing covers it yet");
    t.units = Some(connected(&[("user-1000.slice", Some(slice))]));
    t.pass().await;
    assert_eq!(
        fake.0.lock().unwrap().calls,
        [format!("attach 2 {CHR}"), format!("attach 1 {slice}"), removal(2, 150)]
    );
    assert_eq!(covered(&t, 1), [(CHR.to_owned(), unit_key("user-1000.slice"))]);
    let s = t.snapshot();
    assert!(s.conflicts.is_empty() && s.failures.is_empty(), "{s:?}");
    // The slice first: the scope is never attached.
    let fake = Fake::default();
    before(&fake);
    let mut t = launch_task(&fake, groups());
    t.watch.started();
    t.units = Some(connected(&[("user-1000.slice", None)]));
    t.pass().await;
    desktop(&fake, 1000, 100);
    t.units = Some(connected(&[("user-1000.slice", Some(slice))]));
    t.watch.walk = true;
    t.pass().await;
    fake.0.lock().unwrap().cgroups.insert(CHR.into(), 150);
    t.watch.walk = true;
    t.pass().await;
    assert_eq!(fake.0.lock().unwrap().calls, [format!("attach 1 {slice}")]);
    assert_eq!(covered(&t, 1), [(CHR.to_owned(), unit_key("user-1000.slice"))]);
    let s = t.snapshot();
    assert!(s.conflicts.is_empty() && s.failures.is_empty(), "{s:?}");
}

/// The controls: what the precedence does not change. Two `unit` groups
/// whose control groups nest stay a conflict (the first attachment stays),
/// also with a dynamic attachment inside, which the attached one covers
/// and the other does not; an application against a launcher stays a
/// conflict; so does a dynamic attachment around a unit's control group; a
/// slice that holds PolyWAN itself is never attached, so it covers
/// nothing.
#[tokio::test]
async fn as105_between_two_unit_groups_and_between_two_dynamic_groups_nothing_changes() {
    // Two unit groups, the outer one attached first.
    let fake = Fake::default();
    chromium_desktop(&fake);
    let mut t = launch_task(
        &fake,
        vec![
            group(1, "user.slice", false),
            group(2, "user-1000.slice", true),
            application(3, CHROMIUM),
        ],
    );
    t.watch.started();
    t.units = Some(connected(&[
        ("user.slice", Some("/user.slice")),
        ("user-1000.slice", Some("/user.slice/user-1000.slice")),
    ]));
    t.pass().await;
    let s = t.snapshot();
    assert_eq!(
        fake.0.lock().unwrap().calls,
        [
            format!("attach 3 {CHR}"),
            "attach 1 /user.slice".to_owned(),
            removal(3, 150)
        ],
        "the inner slice is never attached"
    );
    assert_eq!(s.conflicts.len(), 1, "{:?}", s.conflicts);
    assert_eq!(
        (&s.conflicts[0].group, &s.conflicts[0].with),
        (&unit_key("user-1000.slice"), &unit_key("user.slice"))
    );
    assert_eq!(s.failures.len(), 1);
    assert_eq!(s.failures[0].reason, AttachmentFailure::GroupConflict);
    assert_eq!(
        covered(&t, 2),
        [(CHR.to_owned(), unit_key("user.slice"))],
        "covered by the slice that is attached, not by the one in conflict"
    );
    // An application against a launcher: the first attachment stays.
    let fake = Fake::default();
    chromium_desktop(&fake);
    let mut t = launch_task(&fake, vec![application(1, CHROMIUM), launcher(2, "web")]);
    t.watch.started();
    t.started = true;
    attached_launch(&mut t, &fake, 2, "web", CHR, 150, None);
    t.pass().await;
    let s = t.snapshot();
    assert!(app_keys(&t).is_empty());
    assert_eq!(s.conflicts.len(), 1);
    assert_eq!(s.failures[0].reason, AttachmentFailure::GroupConflict);
    assert!(s.groups.iter().all(|g| g.covered.is_empty()));
    assert!(t.retry.is_some(), "retried while the scope lives");
    // A dynamic attachment around a unit's control group does not yield:
    // its program would run last there. The conflict stays, as before.
    let fake = Fake::default();
    let inner = format!("{LAUNCH_SCOPE}/inner.service");
    fake.0.lock().unwrap().cgroups.insert(inner.clone(), 301);
    let mut t = launch_task(&fake, vec![group(1, "inner.service", false), launcher(2, "web")]);
    t.started = true;
    attached_launch(&mut t, &fake, 2, "web", LAUNCH_SCOPE, 300, Some(Origin::Pid));
    t.units = Some(connected(&[("inner.service", Some(inner.as_str()))]));
    t.pass().await;
    let s = t.snapshot();
    assert_eq!(s.conflicts.len(), 1, "{:?}", s.conflicts);
    assert_eq!(s.conflicts[0].with, GroupKey::Launcher("web".into()));
    assert_eq!(fake.0.lock().unwrap().attaches, 0);
    assert_eq!(t.attachments.len(), 1, "the launch's attachment stays");
    // A slice that holds PolyWAN itself: never attached, covers nothing.
    let fake = Fake::default();
    fake.0.lock().unwrap().cgroups.insert("/system.slice".into(), 2);
    let mut t = launch_task(&fake, vec![group(1, "system.slice", false), launcher(2, "web")]);
    t.started = true;
    attached_launch(&mut t, &fake, 2, "web", LAUNCH_SCOPE, 300, Some(Origin::Pid));
    t.units = Some(connected(&[("system.slice", Some("/system.slice"))]));
    t.pass().await;
    assert_eq!(t.snapshot().holds_own.len(), 1);
    assert_eq!(t.attachments.len(), 1, "root's launch stays attached");
    assert_eq!(fake.0.lock().unwrap().attaches, 0);
    assert_eq!(t.covering(LAUNCH_SCOPE), None);
    assert!(covered(&t, 1).is_empty());
}

/// A moved program of a launch is followed like any other while the slice
/// around it is not attached (its attachment failing); once the slice is
/// attached, the launch's and the followed scope's attachments are removed
/// after it, with the launch's following, and nothing is reported as not
/// followed.
#[tokio::test]
async fn as105_a_moved_program_is_followed_until_the_slice_is_attached() {
    let fake = Fake::default();
    let mut t = follow_task(&fake, vec![launcher(1, "web")]).await;
    t.setup = setup(
        vec![launcher(1, "web"), group(4, "user.slice", true)],
        Availability::Available,
    );
    t.units = Some(connected(&[("user.slice", Some("/user.slice"))]));
    fake.0.lock().unwrap().attach_fails_at.insert("/user.slice".into());
    t.pass().await;
    assert!(t.attachments.contains_key(&launch_key()));
    let path = format!("{APPS}/app-chromium-{LP}.scope");
    proc_(&fake, LP, LS, 1, 1000, &path);
    created(&mut t, &fake, &format!("app-chromium-{LP}.scope"), 160).await;
    assert_eq!(
        followed(&t, &path),
        Some(Origin::Followed { launch: 150 }),
        "the slice's policy does not apply yet"
    );
    assert!(covered(&t, 0).is_empty());
    // The slice attached.
    fake.0.lock().unwrap().attach_fails_at.clear();
    t.retry = None;
    t.pass().await;
    assert!(t.attachments.values().all(|a| !a.dynamic()), "{:?}", t.attachments);
    assert!(t.follow.launches.is_empty(), "no launch is left to follow");
    assert_eq!(
        covered(&t, 0),
        [
            (path.clone(), unit_key("user.slice")),
            (SCOPE.to_owned(), unit_key("user.slice"))
        ]
    );
    let s = t.snapshot();
    assert!(
        s.not_followed.is_empty() && s.not_followable.is_empty() && s.unmatched.is_empty(),
        "{s:?}"
    );
}

/// A registered service's handshake is not refused for an application or
/// launcher attachment inside its control group: the service is attached,
/// then that attachment removed.
#[tokio::test]
async fn as105_a_handshake_wins_over_a_dynamic_attachment_inside_the_service() {
    let fake = Fake::default();
    let cg = own_cgroup();
    fake.0.lock().unwrap().cgroups.insert(cg.clone(), 100);
    let mut t = task(
        &fake,
        setup(
            vec![group(1, "a.service", true), launcher(2, "web")],
            Availability::Available,
        ),
    );
    t.started = true;
    let below = format!("{cg}/sub.scope");
    attached_launch(&mut t, &fake, 2, "web", &below, 600, Some(Origin::Pid));
    t.units = Some(connected(&[("a.service", None)]));
    let o = t
        .handshake(request("a.service", running("a.service", Some(&cg)), &cg))
        .await;
    assert_eq!(o, Outcome::Attached);
    let pin = pin_path(2, 600);
    assert_eq!(
        fake.0.lock().unwrap().calls,
        [
            format!("attach 1 {cg}"),
            format!("remove {}", pin.file_name().unwrap().to_string_lossy())
        ]
    );
    assert_eq!(t.attachments.len(), 1);
    assert_eq!(covered(&t, 1), [(below, unit_key("a.service"))]);
}
