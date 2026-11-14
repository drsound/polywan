use std::collections::BTreeMap;

use super::*;

/// The files of a test system, below `/etc/ppp` unless absolute; each read
/// at time 1 000 (milliseconds of the wall clock).
fn files(list: &[(&str, &str)]) -> BTreeMap<PathBuf, String> {
    list.iter()
        .map(|(p, t)| (Path::new("/etc/ppp").join(p), (*t).to_owned()))
        .collect()
}

fn env_read(files: &BTreeMap<PathBuf, String>) -> impl Fn(&Path) -> Source + '_ {
    |p| match files.get(p) {
        Some(t) if t == "UNREADABLE" => Source::Unreadable,
        Some(t) => Source::Text(t.as_bytes().to_vec(), vec![1_000]),
        None => Source::Absent,
    }
}

fn ether(name: &str) -> bool {
    ["eth0", "eth1", "eth0.7"].contains(&name)
}

fn tty(word: &str) -> bool {
    ["ttyS0", "/dev/ttyUSB0"].contains(&word)
}

/// The finding of `argv` (after `pppd`) on `files`, with `user` its
/// `~/.ppprc`.
fn finding(list: &[(&str, &str)], argv: &str, user: Option<Source>) -> Option<Finding> {
    let files = files(list);
    let read = env_read(&files);
    let env = Env {
        etc: Path::new("/etc/ppp"),
        read: &read,
        ether: &ether,
        tty: &tty,
    };
    let argv: Vec<String> = std::iter::once("pppd")
        .chain(argv.split_whitespace())
        .map(str::to_owned)
        .collect();
    options(&env, &argv, user).ok().map(|(f, _)| f)
}

fn pppoe(device: &str) -> Option<Finding> {
    Some(Finding::Pppoe { device: device.into() })
}

/// Debian's /etc/ppp/options, abridged: options for every pppd.
const DEBIAN_OPTIONS: &str = "\
# /etc/ppp/options
asyncmap 0
auth
crtscts
lock
hide-password
modem
lcp-echo-interval 30
lcp-echo-failure 4
noipx
";

/// The peers file pppoeconf writes (ifupdown's `provider dsl-provider`).
const DSL_PROVIDER: &str = "\
# Minimalistic default options file for DSL/PPPoE connections

noipdefault
defaultroute
replacedefaultroute
hide-password
#lcp-echo-interval 30
#lcp-echo-failure 4
noauth
persist
#mtu 1492
#persist
#maxfail 0
#holdoff 20
plugin rp-pppoe.so eth0
user \"someone@isp\"
usepeerdns
";

#[test]
fn words_are_read_as_pppd_reads_them() {
    let text = b"a b#c\n \"d e\" 'f\\\"g'\\\n h\\x41\\101\\sz \\\nj # k\n\"\"";
    assert_eq!(lex(text), ["a", "b", "d e", "f\"g", "hAA z", "j"]);
    assert_eq!(lex(b"\"\" x"), ["", "x"], "an empty word before another is kept");
    assert_eq!(lex(b"x\\\ny"), ["xy"], "a backslash-newline joins a word");
    assert_eq!(lex(b"x \"\""), ["x"], "an empty word at the end is dropped");
    assert!(lex(b"  # only a comment\n").is_empty());
}

/// FR-OFL-3: Debian's usual PPPoE (pppoeconf, `pppd call dsl-provider`),
/// the device after `nic-` or alone, the plugin by either name or path.
#[test]
fn a_peers_file_with_the_pppoe_plugin_is_pppoe() {
    let system = [("options", DEBIAN_OPTIONS), ("peers/dsl-provider", DSL_PROVIDER)];
    assert_eq!(
        finding(&system, "call dsl-provider", Some(Source::Unreadable)),
        pppoe("eth0")
    );
    let nm = "nodetach lock nodefaultroute plugin /usr/lib/pppd/2.5.2/pppoe.so nic-eth0.7 \
              rp_pppoe_service isp noauth ipparam /org/freedesktop/NetworkManager/PPP/1 \
              plugin /usr/lib/NetworkManager/nm-pppd-plugin.so";
    assert_eq!(finding(&[], nm, None), pppoe("eth0.7"));
    // The last device option decides; a device-like operand is no device.
    assert_eq!(
        finding(&system, "call dsl-provider nic-eth1 user eth0", None),
        pppoe("eth1")
    );
    // A speed and an address pair select nothing.
    assert_eq!(
        finding(&[], "plugin pppoe.so 115200 10.0.0.1:10.0.0.2 eth0", None),
        pppoe("eth0")
    );
}

/// Other transports: a serial line, a pseudo-terminal running a user-mode
/// client, L2TP, PPP over ATM, pppd's own terminal.
#[test]
fn other_transports_are_not_pppoe() {
    let not = Some(Finding::NotPppoe);
    assert_eq!(finding(&[], "/dev/ttyUSB0 115200 crtscts", None), not);
    assert_eq!(finding(&[], "ttyS0", Some(Source::Unreadable)), not);
    let user_mode = [("peers/u", "pty 'pppoe -I eth0' noauth\n")];
    assert_eq!(finding(&user_mode, "call u", None), not);
    assert_eq!(
        finding(&[], "plugin pppol2tp.so pppol2tp 7 pppol2tp_lns_mode", None),
        not
    );
    assert_eq!(finding(&[], "plugin pppoatm.so 0.35 vc-encaps", None), not);
    assert_eq!(finding(&[], "noauth", None), not, "pppd's terminal");
    // The PPPoE plugin loaded, a later transport decides.
    assert_eq!(finding(&[], "plugin pppoe.so nic-eth0 notty", None), not);
}

/// Codex PK11-D15: what `~/.ppprc` could change is unidentified while it
/// cannot be read; a transport on the command line or in the files it
/// names comes after it.
#[test]
fn an_unreadable_ppprc_leaves_what_it_could_change_unidentified() {
    let system = [("options", "plugin rp-pppoe.so nic-eth0\n")];
    assert_eq!(finding(&system, "noauth", Some(Source::Unreadable)), None);
    assert_eq!(finding(&system, "noauth", Some(Source::Absent)), pppoe("eth0"));
    assert_eq!(finding(&system, "noauth", None), pppoe("eth0"), "no home directory");
    assert_eq!(
        finding(&[], "noauth", Some(Source::Unreadable)),
        None,
        "pppd's terminal"
    );
    // Read, `~/.ppprc` counts like any file, before the command line.
    let user = |t: &str| Some(Source::Text(t.as_bytes().to_vec(), vec![]));
    assert_eq!(
        finding(&system, "noauth", user("plugin pppol2tp.so pppol2tp 3\n")),
        Some(Finding::NotPppoe)
    );
    assert_eq!(finding(&system, "nic-eth1", user("ttyS0\n")), pppoe("eth1"));
}

/// A word, a plugin or a file PolyWAN cannot read leaves the device
/// unidentified.
#[test]
fn what_cannot_be_read_is_unidentified() {
    let system = [
        ("peers/loop", "call loop\n"),
        ("peers/odd", "plugin rp-pppoe.so eth0 frobnicate\n"),
        ("peers/locked", "UNREADABLE"),
        ("peers/short", "plugin rp-pppoe.so eth0 user\n"),
    ];
    for argv in [
        "call loop",
        "call odd",
        "call locked",
        "call short",
        "call missing",
        "call ../peers/odd",
        "call /etc/ppp/peers/odd",
        "file peers/odd",
        "file /etc/ppp/missing",
        "plugin custom.so eth0",
        "plugin pppoe.so nic-eth9",
        "eth0",
    ] {
        assert_eq!(finding(&system, argv, None), None, "{argv}");
    }
    let system = [("options", "UNREADABLE")];
    assert_eq!(finding(&system, "plugin pppoe.so eth0", None), None, "/etc/ppp/options");
    let system = [("/srv/ppp.conf", "plugin pppoe.so eth1\n")];
    assert_eq!(finding(&system, "file /srv/ppp.conf", None), pppoe("eth1"));
}

/// The process that wrote a file and the files it read (Codex PK11-D14,
/// PK11-D15): a pid reused after its file was written, a file changed since
/// the process started, another interface or link named, are unidentified;
/// a clock set since widens the comparison.
#[test]
fn the_process_and_its_files_are_checked() {
    let files = files(&[("peers/isp", "plugin pppoe.so eth0\nifname ppp9\n")]);
    let read = env_read(&files);
    let env = Env {
        etc: Path::new("/etc/ppp"),
        read: &read,
        ether: &ether,
        tty: &tty,
    };
    let argv: Vec<String> = ["pppd", "call", "isp"].map(str::to_owned).into();
    let mut clock = Clock::default();
    let check = |clock: &Clock, start: i64, written: i64, link: Option<&str>, name: &str| {
        identified(
            &env,
            name,
            (start, &argv, &|| None),
            written,
            link.map(str::to_owned),
            clock,
        )
    };
    assert_eq!(
        check(&clock, 0, 10_000, None, "ppp9"),
        Finding::Unknown,
        "no clock offset seen"
    );
    // Wall clock = boot clock + 5 000.
    clock.note(5_000);
    assert_eq!(
        check(&clock, 0, 6_000, None, "ppp9"),
        Finding::Pppoe { device: "eth0".into() }
    );
    assert_eq!(
        check(&clock, 0, 6_000, None, "ppp0"),
        Finding::Unknown,
        "another interface"
    );
    assert_eq!(
        check(&clock, 0, 6_000, Some("dsl"), "ppp9"),
        Finding::Unknown,
        "no link name"
    );
    assert_eq!(
        check(&clock, 3_000, 6_000, None, "ppp9"),
        Finding::Unknown,
        "a reused pid"
    );
    // The options file (time 1 000) changed after a start at -6 000 + 5 000.
    assert_eq!(
        check(&clock, -6_000, 0, None, "ppp9"),
        Finding::Unknown,
        "a file changed since"
    );
    // The clock was set 5 s back since the start: both comparisons allow
    // for either offset.
    clock.note(0);
    assert_eq!(
        check(&clock, -6_000, 0, None, "ppp9"),
        Finding::Unknown,
        "the file is still later than the start"
    );
    assert_eq!(
        check(&clock, 3_000, 4_000, None, "ppp9"),
        Finding::Pppoe { device: "eth0".into() }
    );
    // `unit 3` names ppp3; a link file needs the link name.
    let files = files_unit();
    let read = env_read(&files);
    let env = Env {
        etc: Path::new("/etc/ppp"),
        read: &read,
        ether: &ether,
        tty: &tty,
    };
    let argv: Vec<String> = ["pppd", "call", "isp"].map(str::to_owned).into();
    let f = identified(&env, "ppp3", (0, &argv, &|| None), 6_000, Some("dsl".into()), &clock);
    assert_eq!(f, Finding::Pppoe { device: "eth0".into() });
    let f = identified(&env, "ppp4", (0, &argv, &|| None), 6_000, Some("dsl".into()), &clock);
    assert_eq!(f, Finding::Unknown);
}

fn files_unit() -> BTreeMap<PathBuf, String> {
    files(&[("peers/isp", "plugin pppoe.so eth0\nunit 3\nlinkname dsl\n")])
}

/// The live reader on a test tree: pid files in either runtime directory,
/// and in `/run` with pppd 2.5.0's prefix, link files naming the
/// interface, the process read through its own `/proc` directory.
#[test]
fn processes_are_found_through_pid_and_link_files() {
    let root = std::env::temp_dir().join(format!("polywan-pppd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (proc, run, rund) = (root.join("proc"), root.join("run"), root.join("run/pppd"));
    for d in [&proc, &rund] {
        std::fs::create_dir_all(d).unwrap();
    }
    // The system's directories and prefixes, below the test tree.
    let paths = Paths {
        proc: proc.clone(),
        run: Paths::system()
            .run
            .into_iter()
            .map(|(d, p)| (root.join(d.strip_prefix("/").unwrap()), p))
            .collect(),
        etc: root.join("etc"),
    };
    std::fs::write(run.join("ppp0.pid"), "41\n").unwrap();
    std::fs::write(rund.join("ppp-dsl.pid"), "42\nppp1\n").unwrap();
    std::fs::write(rund.join("ppp-old.pid"), "43\nppp0\n").unwrap();
    std::fs::write(rund.join("ppp-two.pid"), "44\n").unwrap();
    let mut found = candidates(&paths, "ppp0");
    found.sort();
    let pids: Vec<(u32, Option<&str>, bool)> = found.iter().map(|(p, _, l, w)| (*p, l.as_deref(), *w)).collect();
    assert_eq!(pids, [(41, None, false), (43, Some("old"), false)]);
    let pids: Vec<u32> = candidates(&paths, "ppp1").iter().map(|c| c.0).collect();
    assert_eq!(pids, [42], "the link file of a renamed interface");
    // pppd 2.5.0's names, its directory and the file joined without a
    // slash: in `/run` only.
    std::fs::write(run.join("pppdppp2.pid"), "47\n").unwrap();
    std::fs::write(run.join("pppdppp-fibre.pid"), "48\nppp2\n").unwrap();
    std::fs::write(rund.join("pppdppp3.pid"), "49\n").unwrap();
    std::fs::write(rund.join("pppdppp-x.pid"), "50\nppp3\n").unwrap();
    let mut found = candidates(&paths, "ppp2");
    found.sort();
    let pids: Vec<(u32, Option<&str>, bool)> = found.iter().map(|(p, _, l, w)| (*p, l.as_deref(), *w)).collect();
    assert_eq!(pids, [(47, None, true), (48, Some("fibre"), false)]);
    assert!(candidates(&paths, "ppp3").is_empty(), "no prefix in /run/pppd");
    // A weak candidate that is not identified (`/run/pppdppp2.pid` may be
    // an earlier pppd's for an interface named pppdppp2) is left out; any
    // other disagreement leaves the device unidentified (Codex C2).
    let pppoe = Finding::Pppoe { device: "eth0".into() };
    assert_eq!(verdict([(Finding::Unknown, true), (pppoe.clone(), false)]), pppoe);
    assert_eq!(verdict([(pppoe.clone(), true), (pppoe.clone(), false)]), pppoe);
    assert_eq!(
        verdict([(Finding::Unknown, false), (pppoe.clone(), false)]),
        Finding::Unknown
    );
    assert_eq!(
        verdict([(Finding::NotPppoe, true), (pppoe.clone(), false)]),
        Finding::Unknown
    );
    assert_eq!(verdict([(Finding::Unknown, true)]), Finding::Unknown);
    // A pppd process, and another program at a reused pid. A process's
    // `net/dev` is PolyWAN's (the same inode) unless `foreign`.
    std::fs::create_dir_all(proc.join("self/net")).unwrap();
    std::fs::write(proc.join("self/net/dev"), "").unwrap();
    let process_in = |pid: u32, comm: &str, argv: &str, foreign: bool| {
        let dir = proc.join(pid.to_string());
        std::fs::create_dir_all(dir.join("net")).unwrap();
        if foreign {
            std::fs::write(dir.join("net/dev"), "").unwrap();
        } else {
            std::fs::hard_link(proc.join("self/net/dev"), dir.join("net/dev")).unwrap();
        }
        let fields = "S 1 1 1 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 1234 9000 200";
        std::fs::write(dir.join("stat"), format!("{pid} ({comm}) {fields}")).unwrap();
        std::fs::write(dir.join("cmdline"), argv.replace(' ', "\0") + "\0").unwrap();
        std::fs::write(dir.join("status"), "Name:\tpppd\nUid:\t0\t0\t0\t0\n").unwrap();
    };
    let process = |pid, comm, argv| process_in(pid, comm, argv, false);
    process(41, "pppd", "/usr/sbin/pppd call dsl-provider");
    process(42, "sshd", "sshd: root");
    process(43, "pppd) (x", "pppd call x");
    // A pppd of another network namespace, its device named alike (a PPPoE
    // server's, or a session started with `ip netns exec`).
    process_in(46, "pppd", "/usr/sbin/pppd call dsl-provider", true);
    let Process::Pppd(start, argv, uid) = pppd_process(&paths, 41) else {
        panic!("41 is a pppd");
    };
    assert_eq!((start, argv.len(), uid), (12_340, 3, 0));
    assert_eq!(pppd_process(&paths, 42), Process::Other);
    assert_eq!(pppd_process(&paths, 43), Process::Other, "a name with parentheses");
    assert_eq!(pppd_process(&paths, 45), Process::Gone, "no process: a stale file");
    assert_eq!(pppd_process(&paths, 46), Process::Foreign);
    std::fs::remove_dir_all(&root).unwrap();
}

/// The owner's choice (2026-10-30): the offsets seen are kept in the
/// runtime directory for this boot's later runs, not another boot's.
#[test]
fn the_clock_offsets_are_kept_for_the_boot() {
    let dir = std::env::temp_dir().join(format!("polywan-clock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut clock = Clock::load(&dir, "boot-1");
    assert!(clock.min > clock.max, "nothing recorded yet");
    clock.observe();
    clock.note(-5_000);
    clock.save();
    let again = Clock::load(&dir, "boot-1");
    assert_eq!((again.min, again.max), (clock.min, clock.max));
    assert_eq!(again.min, -5_000);
    let other = Clock::load(&dir, "boot-2");
    assert!(other.min > other.max, "another boot's record is ignored");
    std::fs::remove_dir_all(&dir).unwrap();
}
