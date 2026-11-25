//! Group programs, links and pins against the running kernel (FR-GRP-1,
//! design note 14): the generated program marks the sockets created in its
//! control group and below, a pinned link outlives its creator and is
//! adopted only by the kernel's facts, a recreated control group is
//! another one, abandoned test pins go and others stay, the availability
//! test passes, and TCX egress programs are reported (limit FW11). Root,
//! the unified hierarchy at /sys/fs/cgroup and a BPF file system at
//! /sys/fs/bpf; run under `unshare -n` like the other kernel tests (the
//! TCX case adds a device).

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use polywan::groups::cgroup::{self, Process};
use polywan::groups::pins::{self, Expected, Inspection, Name, Verdict};
use polywan::groups::{avail, program};
use polywan::model::{FieldValue, FwMask, Number};

mod common;
use common::{notice, private_netns, sh};

const HELPER: &str = "POLYWAN_KERNEL_GROUPS_HELPER";

/// Why the eBPF loader cannot create links on this kernel, when it is the
/// known misread (Raspberry Pi OS: it reads the kernel's version as older
/// than 5.7), so that groups are unavailable (FR-GRP-1's `Loader`, checked
/// by the availability test below). Only that misread on ARM: any other
/// failure, and any failure on the x86_64 targets, leaves the tests to run
/// and fail.
fn known_misread() -> Option<String> {
    let e = program::loader_creates_links().err()?;
    let misread = matches!(&e, program::Error::LoaderCannotLink { version: Some(v) } if epoch_as_major(v));
    (misread && cfg!(any(target_arch = "aarch64", target_arch = "arm"))).then(|| e.to_string())
}

/// The misread's signature: Debian's epoch (`1:6.18.50`) read as the
/// major version (`1.6.18`); no kernel PolyWAN supports is below 3.
fn epoch_as_major(version: &str) -> bool {
    version
        .split('.')
        .next()
        .and_then(|m| m.parse::<u32>().ok())
        .is_some_and(|m| m < 3)
}

/// True, with a line saying the test is skipped and why, where
/// [`known_misread`] says so.
fn skip_without_links() -> bool {
    let Some(why) = known_misread() else {
        return false;
    };
    let test = std::thread::current().name().unwrap_or("this test").to_owned();
    notice(&format!(
        "{test}: groups are unavailable on this platform ({why}): skipped"
    ));
    true
}

fn group(n: u8) -> FieldValue {
    FieldValue::group(Number::new(n).unwrap())
}

/// A control group of the test's own, below the hierarchy's root, removed
/// when dropped.
struct Cg {
    rel: String,
}

impl Cg {
    fn new(tag: &str) -> Cg {
        let rel = format!("/polywan-ktest-{}-{tag}", std::process::id());
        let path = Cg::abs(&rel);
        let _ = std::fs::remove_dir(&path);
        std::fs::create_dir(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        Cg { rel }
    }

    fn below(&self, name: &str) -> Cg {
        let rel = format!("{}/{name}", self.rel);
        std::fs::create_dir(Cg::abs(&rel)).unwrap();
        Cg { rel }
    }

    fn abs(rel: &str) -> PathBuf {
        PathBuf::from(format!("{}{rel}", cgroup::ROOT))
    }

    fn open(&self) -> cgroup::Opened {
        cgroup::open(&self.rel).unwrap()
    }

    fn remove(&self) {
        for _ in 0..50 {
            match std::fs::remove_dir(Cg::abs(&self.rel)) {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        panic!("{} cannot be removed", self.rel);
    }
}

impl Drop for Cg {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(Cg::abs(&self.rel));
    }
}

/// A pins directory of the test's own in the BPF file system, emptied and
/// removed when dropped.
struct PinDir(PathBuf);

impl PinDir {
    fn new(tag: &str) -> PinDir {
        let p = PathBuf::from(format!("{}/polywan-ktest-{}-{tag}", pins::BPFFS, std::process::id()));
        let _ = std::fs::create_dir(&p);
        PinDir(p)
    }
}

impl Drop for PinDir {
    fn drop(&mut self) {
        if let Ok(d) = std::fs::read_dir(&self.0) {
            for e in d.flatten() {
                let _ = std::fs::remove_file(e.path());
            }
        }
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// The mark of a socket created by a process in `cg`: this test binary,
/// run again as [`mark_helper`], moved into the control group before it
/// creates the socket.
fn mark_in(cg: &Cg) -> u32 {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "mark_helper", "--ignored", "--nocapture", "--test-threads=1"])
        .env(HELPER, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::fs::write(Cg::abs(&cg.rel).join("cgroup.procs"), child.id().to_string()).unwrap();
    child.stdin.take().unwrap().write_all(b"go\n").unwrap();
    // Read to the end, so that the helper's last lines find the pipe open.
    let lines: Vec<String> = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .collect();
    assert!(child.wait().unwrap().success(), "{lines:?}");
    // libtest writes "test mark_helper ... " before the line.
    let mark = lines.iter().find_map(|l| {
        l.split_once("MARK=0x")
            .map(|(_, m)| u32::from_str_radix(m.trim(), 16).unwrap())
    });
    mark.expect("the helper's mark")
}

/// The body of [`mark_in`]'s child: waits until it is in the control
/// group, then creates a socket and prints its mark.
#[test]
#[ignore = "run by the other tests"]
fn mark_helper() {
    if std::env::var_os(HELPER).is_none() {
        return;
    }
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
    let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
    println!("MARK={:#x}", s.mark().unwrap());
    // [`Held`]: the same socket's mark again, when asked.
    if std::env::var(HELPER).as_deref() == Ok("held") {
        std::io::stdin().read_line(&mut line).unwrap();
        println!("AGAIN={:#x}", s.mark().unwrap());
    }
}

/// A process in a control group that keeps the socket it created there:
/// [`mark_helper`] asked for the socket's mark a second time.
struct Held {
    child: std::process::Child,
    out: BufReader<std::process::ChildStdout>,
}

impl Held {
    /// The process, and its socket's mark at its creation in `cg`.
    fn in_cgroup(cg: &Cg) -> (Held, u32) {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "mark_helper", "--ignored", "--nocapture", "--test-threads=1"])
            .env(HELPER, "held")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        std::fs::write(Cg::abs(&cg.rel).join("cgroup.procs"), child.id().to_string()).unwrap();
        child.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        let mut held = Held { child, out };
        let mark = held.read("MARK=0x");
        (held, mark)
    }

    fn read(&mut self, what: &str) -> u32 {
        let mut line = String::new();
        while self.out.read_line(&mut line).unwrap() > 0 {
            if let Some((_, m)) = line.split_once(what) {
                return u32::from_str_radix(m.trim(), 16).unwrap();
            }
            line.clear();
        }
        panic!("the helper ended without {what}");
    }

    /// The socket's mark now; the process ends.
    fn mark_now(mut self) -> u32 {
        self.child.stdin.take().unwrap().write_all(b"again\n").unwrap();
        let mark = self.read("AGAIN=0x");
        let mut rest = String::new();
        while self.out.read_line(&mut rest).unwrap() > 0 {}
        assert!(self.child.wait().unwrap().success());
        mark
    }
}

/// FR-GRP-1, the precedence of `unit` groups (AS-105): with a link on a
/// control group and one on its ancestor both attached, a socket created
/// in the descendant carries the ancestor's value, whichever was attached
/// first (the descendant's program runs first, the ancestor's last, S7a).
/// This is what lets PolyWAN attach a slice before it removes the
/// attachments inside it, with no socket left unmarked between; after the
/// removal the value is the same, and a socket created before the slice's
/// attachment keeps the mark it has (FR-POL-4).
#[test]
#[ignore = "needs root, cgroup v2 and bpffs"]
fn as105_with_both_links_attached_new_sockets_carry_the_ancestors_value() {
    if skip_without_links() {
        return;
    }
    private_netns();
    let slice = Cg::new("slice");
    let scope = slice.below("scope");
    // The application's scope first, as when the slice resolves late.
    let mut app = program::load_group(FwMask::DEFAULT, group(5)).unwrap();
    let app_link = app.attach(&scope.open().dir).unwrap();
    let (before, mark) = Held::in_cgroup(&scope);
    assert_eq!(mark, 0xa500_0000);
    let mut unit = program::load_group(FwMask::DEFAULT, group(6)).unwrap();
    let unit_link = unit.attach(&slice.open().dir).unwrap();
    assert_eq!(mark_in(&scope), 0xa600_0000, "both attached: the slice's value");
    assert_eq!(mark_in(&slice), 0xa600_0000);
    drop(app_link);
    assert_eq!(mark_in(&scope), 0xa600_0000, "the application's link removed: the same");
    assert_eq!(before.mark_now(), 0xa500_0000, "an older socket keeps its mark");
    // The other order: the slice first, a link below it afterwards.
    let again = app.attach(&scope.open().dir).unwrap();
    assert_eq!(mark_in(&scope), 0xa600_0000, "the order of attachment does not matter");
    drop(again);
    drop(unit_link);
    assert_eq!(mark_in(&scope), 0);
    scope.remove();
}

#[test]
#[ignore = "needs root, cgroup v2 and bpffs"]
fn fr_grp_1_the_program_marks_sockets_created_in_its_control_group() {
    if skip_without_links() {
        return;
    }
    private_netns();
    let cg = Cg::new("mark");
    let sub = cg.below("sub");
    let mut prog = program::load_group(FwMask::DEFAULT, group(5)).unwrap();
    let link = prog.attach(&cg.open().dir).unwrap();
    assert_eq!(mark_in(&cg), 0xa500_0000);
    // Below the control group too.
    assert_eq!(mark_in(&sub), 0xa500_0000);
    // Another mask: the value is encoded in that field.
    let other = Cg::new("mask");
    let mut prog16 = program::load_group(FwMask::new(0x00ff_0000).unwrap(), group(5)).unwrap();
    let link16 = prog16.attach(&other.open().dir).unwrap();
    assert_eq!(mark_in(&other), 0x00a5_0000);
    // An unpinned link detaches when its last descriptor closes.
    drop(link);
    drop(link16);
    assert_eq!(mark_in(&cg), 0);
    sub.remove();
}

#[test]
#[ignore = "needs root, cgroup v2 and bpffs"]
fn fr_grp_1_tags_are_stable_on_one_kernel() {
    private_netns();
    let a = program::load_group(FwMask::DEFAULT, group(5)).unwrap();
    let b = program::load_group(FwMask::DEFAULT, group(5)).unwrap();
    let c = program::load_group(FwMask::DEFAULT, group(6)).unwrap();
    let d = program::load_group(FwMask::new(0xff00).unwrap(), group(5)).unwrap();
    assert_eq!(a.tag(), b.tag());
    assert_ne!(a.tag(), c.tag());
    assert_ne!(a.tag(), d.tag());
    assert_ne!(a.tag(), program::load_inert().unwrap().tag());
    if !skip_without_links() {
        program::loader_creates_links().expect("the loader reads this kernel as 5.7 or later");
    }
}

#[test]
#[ignore = "needs root, cgroup v2 and bpffs"]
fn fr_grp_1_a_pinned_link_survives_and_is_adopted_by_its_facts() {
    if skip_without_links() {
        return;
    }
    private_netns();
    let dir = PinDir::new("adopt");
    let cg = Cg::new("adopt");
    let opened = cg.open();
    let path = {
        let mut prog = program::load_group(FwMask::DEFAULT, group(5)).unwrap();
        let link = prog.attach(&opened.dir).unwrap();
        pins::pin_group_in(&dir.0, link, Number::new(5).unwrap(), opened.inode).unwrap()
        // The program and the link's descriptor close here.
    };
    assert_eq!(mark_in(&cg), 0xa500_0000, "the pin keeps the link");
    let inv = pins::inventory_at(&dir.0).unwrap();
    let (name, at) = inv.pins.iter().next().unwrap();
    assert_eq!(at, &path);
    assert_eq!(
        *name,
        Name::Group {
            group: Number::new(5).unwrap(),
            cgroup_id: opened.inode
        },
        "a 64-bit kernel's inode is the full ID"
    );
    let Inspection::Facts(facts) = pins::inspect(&path) else {
        panic!("the facts of {}", path.display());
    };
    assert_eq!(facts.link_type, "cgroup");
    assert_eq!(facts.attach_type, Some(pins::ATTACH_SOCK_CREATE));
    assert!(cgroup::designates(opened.inode, facts.cgroup_id.unwrap()));
    // Adopted against the program PolyWAN loads now for the same value…
    let now = program::load_group(FwMask::DEFAULT, group(5)).unwrap();
    let expected = Expected {
        inode: opened.inode,
        tag: now.tag(),
    };
    assert_eq!(pins::judge(name, &facts, &expected), Verdict::Adopt);
    // …and removed when the group's value changed.
    let changed = program::load_group(FwMask::DEFAULT, group(6)).unwrap();
    assert_eq!(
        pins::judge(
            name,
            &facts,
            &Expected {
                tag: changed.tag(),
                ..expected
            }
        ),
        Verdict::Remove("another program or value")
    );
    // No link descriptor is kept after an inspection (F6).
    assert!(!holds_a_link(), "a link descriptor left open");
    pins::remove(&path).unwrap();
    assert_eq!(mark_in(&cg), 0, "unlinking the pin detaches the program");
    assert_eq!(pins::inspect(&path), Inspection::Gone);
}

/// Whether this process holds a link descriptor (its fdinfo has a
/// `link_id` line).
fn holds_a_link() -> bool {
    std::fs::read_dir("/proc/self/fdinfo")
        .unwrap()
        .flatten()
        .any(|e| std::fs::read_to_string(e.path()).is_ok_and(|t| t.lines().any(|l| l.starts_with("link_id:"))))
}

#[test]
#[ignore = "needs root, cgroup v2 and bpffs"]
fn fr_grp_1_a_recreated_control_group_is_another_one() {
    if skip_without_links() {
        return;
    }
    private_netns();
    let dir = PinDir::new("recreated");
    let cg = Cg::new("recreated");
    let opened = cg.open();
    let mut prog = program::load_group(FwMask::DEFAULT, group(7)).unwrap();
    let link = prog.attach(&opened.dir).unwrap();
    let path = pins::pin_group_in(&dir.0, link, Number::new(7).unwrap(), opened.inode).unwrap();
    let name = Name::parse(path.file_name().unwrap().to_str().unwrap()).unwrap();
    drop(opened);
    cg.remove();
    // The kernel reports the gone control group as 0 (M1).
    let gone = wait_facts(&path, |f| f.cgroup_id == Some(0));
    let again = Cg::new("recreated");
    let reopened = again.open();
    let expected = Expected {
        inode: reopened.inode,
        tag: prog.tag(),
    };
    assert_eq!(
        pins::judge(&name, &gone, &expected),
        Verdict::Remove("its control group is gone")
    );
    assert_ne!(
        reopened.inode,
        match name {
            Name::Group { cgroup_id, .. } => cgroup_id,
            Name::Test(_) => unreachable!(),
        },
        "the same path, another control group"
    );
    assert_eq!(mark_in(&again), 0);
    pins::remove(&path).unwrap();
}

/// The pin's facts once `ready` holds them (the kernel releases a removed
/// control group asynchronously), within 5 s.
fn wait_facts(path: &Path, ready: impl Fn(&pins::Facts) -> bool) -> pins::Facts {
    for _ in 0..250 {
        if let Inspection::Facts(f) = pins::inspect(path)
            && ready(&f)
        {
            return f;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("{}: {:?}", path.display(), pins::inspect(path));
}

#[test]
#[ignore = "needs root, cgroup v2 and bpffs"]
fn fr_grp_1_abandoned_test_pins_go_and_the_others_stay() {
    if skip_without_links() {
        return;
    }
    private_netns();
    let dir = PinDir::new("tests");
    let cg = Cg::new("tests");
    let opened = cg.open();
    let me = Process::current().unwrap();
    let dead = Process {
        start: me.start + 1,
        ..me
    };
    let mut inert = program::load_inert().unwrap();
    for name in [
        Name::Test(me).to_string(),
        Name::Test(dead).to_string(),
        "admin-pin".to_owned(),
    ] {
        let link = inert.attach(&opened.dir).unwrap();
        link.pin(dir.0.join(&name)).unwrap();
    }
    let inv = pins::inventory_at(&dir.0).unwrap();
    assert_eq!(inv.foreign, vec!["admin-pin".to_owned()]);
    assert_eq!(pins::remove_abandoned_tests(&inv), vec![Name::Test(dead).to_string()]);
    let after = pins::inventory_at(&dir.0).unwrap();
    assert_eq!(after.pins.keys().collect::<Vec<_>>(), vec![&Name::Test(me)]);
    assert_eq!(
        after.foreign,
        vec!["admin-pin".to_owned()],
        "a foreign file is left alone"
    );
}

#[test]
#[ignore = "needs root, cgroup v2 and bpffs"]
fn fr_grp_1_the_availability_test_passes_and_leaves_no_pin() {
    private_netns();
    let report = avail::report(false, Some((0xff00_0000, 0xa1)));
    assert!(report.bpf_allowed);
    // Where the loader cannot create links (Raspberry Pi OS), the test
    // reports groups unavailable with that reason and leaves no pin either.
    match known_misread() {
        None => assert_eq!(report.groups, Some(avail::Groups::Available)),
        Some(_) => assert!(
            matches!(
                report.groups,
                Some(avail::Groups::Unavailable {
                    missing: avail::Missing::Loader,
                    ..
                })
            ),
            "{report:?}"
        ),
    }
    let inv = pins::inventory().unwrap();
    assert!(
        !inv.pins
            .keys()
            .any(|n| matches!(n, Name::Test(p) if p.pid == std::process::id())),
        "the test's own pin is removed: {inv:?}"
    );
    let meta = std::fs::metadata(pins::DIR).unwrap();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o7777,
        0o700
    );
    assert_eq!(avail::report(true, None).groups, None);
}

#[tokio::test]
#[ignore = "needs root in a private network namespace"]
async fn fw11_tcx_egress_programs_are_reported() {
    use polywan::groups::tcx::{Gate, egress};
    private_netns();
    sh("ip link add tcxd0 type dummy");
    // Not from /sys/class/net, which shows the namespace it was mounted in.
    let index = nix::net::if_::if_nametoindex("tcxd0").unwrap();
    assert_eq!(egress(index, Gate::Query).await, None, "no program yet");
    assert_eq!(egress(index, Gate::Untested).await, None);
    assert!(egress(index, Gate::Refused).await.is_some());
    let release = polywan::offload::kernel::Release::running().unwrap();
    let attached = tcx::attach("tcxd0");
    match (release.tcx_possible(), attached) {
        (true, Ok(_link)) => {
            let c = egress(index, Gate::Query).await.expect("the program is reported");
            assert_eq!(c.object, "tcx egress");
            assert!(c.what.contains("polywan_ktcx"), "{}", c.what);
        }
        (false, Err(_)) => assert_eq!(egress(index, Gate::Query).await, None, "no TCX before 6.6"),
        (possible, r) => panic!("TCX possible: {possible}, attachment: {:?}", r.map(|_| ())),
    }
    sh("ip link del tcxd0");
}

/// A TCX egress program (`r0 = -1`, TCX_NEXT: the packet goes on), from a
/// generated object as the group programs are.
mod tcx {
    use aya::programs::links::LinkOrder;
    use aya::programs::tc::{SchedClassifier, TcAttachOptions, TcAttachType};

    pub fn attach(device: &str) -> Result<aya::Ebpf, String> {
        use object::write::{Object, Symbol, SymbolSection};
        use object::{Architecture, BinaryFormat, Endianness, SectionKind, SymbolFlags, SymbolKind, SymbolScope};
        let code = [0xb7, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0x95, 0, 0, 0, 0, 0, 0, 0];
        let mut obj = Object::new(BinaryFormat::Elf, Architecture::Bpf, Endianness::Little);
        let text = obj.add_section(Vec::new(), b"classifier".to_vec(), SectionKind::Text);
        let offset = obj.append_section_data(text, &code, 8);
        obj.add_symbol(Symbol {
            name: b"polywan_ktcx".to_vec(),
            value: offset,
            size: 16,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        let license = obj.add_section(Vec::new(), b"license".to_vec(), SectionKind::Data);
        obj.append_section_data(license, b"GPL\0", 1);
        let mut ebpf = aya::EbpfLoader::new()
            .btf(None)
            .load(&obj.write().unwrap())
            .map_err(|e| e.to_string())?;
        let p: &mut SchedClassifier = ebpf.program_mut("polywan_ktcx").unwrap().try_into().unwrap();
        p.load().map_err(|e| e.to_string())?;
        p.attach_with_options(
            device,
            TcAttachType::Egress,
            TcAttachOptions::TcxOrder(LinkOrder::default()),
        )
        .map_err(|e| e.to_string())?;
        // The link lives as long as the returned object.
        Ok(ebpf)
    }
}
