//! FR-OFL-3's pppd reader (owner O6, design note 11 PK11-D12..D15): the
//! live pppd of a PPP device, found through its pid or link file and
//! confirmed to have started no later than the file was written, and what
//! its options select: the kernel-mode PPPoE plugin on an Ethernet device,
//! another transport (a serial line, a pseudo-terminal running a user-mode
//! client, L2TP, ATM), or nothing PolyWAN can be sure of.
//!
//! The options are read as pppd reads them, in its order:
//! `/etc/ppp/options`, the invoking user's `~/.ppprc`, then the command
//! line with the files its `call` and `file` options name, nested ones
//! included; the last device option decides. A word PolyWAN does not know
//! (its operands are unknown), a plugin it does not know (it may add
//! options or select a transport), a file it cannot read or that changed
//! since the process started leaves the device unidentified (Codex
//! PK11-D15). The packaged unit hides home directories (`ProtectHome=`):
//! an unreadable `~/.ppprc` leaves unidentified only what it could change,
//! a transport chosen in `/etc/ppp/options` or pppd's default terminal.
//!
//! The wall clock of the files' times and the boot clock of the process's
//! start are compared with every offset between the two clocks PolyWAN has
//! seen since it started ([`Clock`]): a clock set after the line came up
//! (a router without a real-time clock, before NTP) widens the comparison
//! rather than failing it.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::ppp::Finding;

/// pppd's options without an operand (pppd 2.4.9 to 2.5.2, every option
/// table of its sources but the plugins'; device names, speeds and address
/// pairs are matched apart, as pppd's wildcard options do).
const NO_OPERAND: &str = "\
    +chap +ipv6 +ipx +mppe +mppe-128 +mppe-40 +mschap +mschap-v2 +pap --help --version -ac -all -am \
    -bsdcomp -ccp -chap -crtscts -d -defaultroute -defaultroute6 -deflate -detach -ecp -h -ip -ipv6 -ipx \
    -mn -mppe -mppe-128 -mppe-40 -mru -mschap -mschap-v2 -p -pap -pc -predictor1 -proxyarp -v -vj \
    -vjccomp auth cdtrcts chapms-strip-domain crtscts debug default-asyncmap default-mru defaultroute \
    defaultroute6 demand dryrun dump enable-session hide-password ipcp-accept-local ipcp-accept-remote \
    ipcp-no-address ipcp-no-addresses ipv6cp-accept-local ipv6cp-accept-remote ipv6cp-noremote \
    ipv6cp-nosend ipv6cp-use-ipaddr ipv6cp-use-persistent ipv6cp-use-remotenumber ipx ipxcp-accept-local \
    ipxcp-accept-network ipxcp-accept-remote ktune lcp-echo-adaptive local lock login master_detach \
    modem mp mppe-stateful mpshortseq ms-lanman multilink need-peer-eap noaccomp noauth nobsdcomp noccp \
    nocdtrcts nocrtscts nodefaultroute nodefaultroute6 nodeflate nodeflatedraft nodetach noecp \
    noendpoint noip noipdefault noipv6 noipx noktune nolock nolog nologfd nomagic nomp nomppe nomppe-128 \
    nomppe-40 nomppe-stateful nompshortseq nomultilink nopcomp nopersist nopredictor1 noproxyarp \
    noremoteip noreplacedefaultroute noresolvconf nosendip notty novj novjccomp papcrypt passive persist \
    predictor1 proxyarp receive-all refuse-chap refuse-eap refuse-mschap refuse-mschap-v2 refuse-pap \
    replacedefaultroute require-chap require-eap require-mppe require-mppe-128 require-mppe-40 \
    require-mschap require-mschap-v2 require-pap show-options show-password silent srp-use-pseudonym \
    sync tls-verify-key-usage up_sdnotify updetach usehostname usepeerdns usepeerwins xonxoff";

/// pppd's options with one operand, from the same tables.
const ONE_OPERAND: &str = "\
    +ua -as active-filter allow-ip allow-number asyncmap bsdcomp bundle ca call callback capath cert \
    chap-interval chap-max-challenge chap-restart chap-secrets chap-timeout child-timeout connect \
    connect-delay crl crl-dir datarate defaultroute-metric deflate disconnect domain eap-interval \
    eap-max-rreq eap-max-sreq eap-restart eap-timeout endpoint escape file holdoff idle ifname init \
    ip-down-script ip-pre-up-script ip-up-script ipcp-max-configure ipcp-max-failure ipcp-max-terminate \
    ipcp-restart ipparam ipv6 ipv6-down-script ipv6-up-script ipv6cp-max-configure ipv6cp-max-failure \
    ipv6cp-max-terminate ipv6cp-restart ipx-network ipx-node ipx-router-name ipx-routing \
    ipxcp-max-configure ipxcp-max-failure ipxcp-max-terminate ipxcp-restart kdebug key lcp-echo-failure \
    lcp-echo-interval lcp-max-configure lcp-max-failure lcp-max-terminate lcp-restart lcp-rtt-file \
    linkname logfd logfile max-tls-version maxconnect maxfail maxoctets mo mo-direction mo-timeout mrru \
    mru ms-dns ms-wins mschap-challenge mschap2-peer-challenge mtu name net-down-script net-init-script \
    net-pre-up-script netmask pap-max-authreq pap-restart pap-secrets pap-timeout pass-filter password \
    pkcs12 plugin privgroup pty record remotename remotenumber set socket srp-interval srp-pn-secret \
    stop-bits tls-verify-method unit unset user vj-max-slots welcome";

/// The kernel-mode PPPoE plugin's options (all with one operand).
const PPPOE_OPTIONS: &[(&str, usize)] = &[
    ("host-uniq", 1),
    ("pppoe-ac", 1),
    ("pppoe-host-uniq", 1),
    ("pppoe-mac", 1),
    ("pppoe-padi-attempts", 1),
    ("pppoe-padi-timeout", 1),
    ("pppoe-service", 1),
    ("pppoe-sess", 1),
    ("pppoe-verbose", 1),
    ("rp_pppoe_ac", 1),
    ("rp_pppoe_service", 1),
    ("rp_pppoe_sess", 1),
    ("rp_pppoe_verbose", 1),
];

/// The L2TP plugin's options; `pppol2tp` selects its transport.
const L2TP_OPTIONS: &[(&str, usize)] = &[
    ("pppol2tp", 1),
    ("pppol2tp_debug_mask", 1),
    ("pppol2tp_ifname", 1),
    ("pppol2tp_lns_mode", 0),
    ("pppol2tp_recv_seq", 0),
    ("pppol2tp_reorderto", 1),
    ("pppol2tp_send_seq", 0),
    ("pppol2tp_session_id", 1),
    ("pppol2tp_tunnel_id", 1),
];

/// The ATM plugin's options.
const ATM_OPTIONS: &[(&str, usize)] = &[("llc-encaps", 0), ("qos", 1), ("vc-encaps", 0)];

/// The plugins PolyWAN knows, by file name, with the options they add.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plugin {
    /// The kernel-mode PPPoE plugin: an Ethernet device's name, alone or
    /// after `nic-`, selects its transport.
    Pppoe,
    /// PPP over ATM: a `[interface.]vpi.vci` word selects its transport.
    Atm,
    /// Plugins that select no transport by a device word.
    Options(&'static [(&'static str, usize)]),
}

fn plugin(path: &str) -> Option<Plugin> {
    Some(match path.rsplit('/').next().unwrap_or(path) {
        "pppoe.so" | "rp-pppoe.so" => Plugin::Pppoe,
        "pppoatm.so" => Plugin::Atm,
        "pppol2tp.so" => Plugin::Options(L2TP_OPTIONS),
        "nm-pppd-plugin.so" | "openl2tp.so" | "radattr.so" => Plugin::Options(&[]),
        "passwordfd.so" => Plugin::Options(&[("passwordfd", 1)]),
        "passprompt.so" => Plugin::Options(&[("promptprog", 1)]),
        "minconn.so" => Plugin::Options(&[("minconnect", 1)]),
        "winbind.so" => Plugin::Options(&[("ntlm_auth-helper", 1)]),
        "radius.so" => Plugin::Options(&[
            ("avpair", 1),
            ("map-to-ifname", 0),
            ("map-to-ttyname", 0),
            ("radius-config-file", 1),
        ]),
        "radrealms.so" => Plugin::Options(&[("realms-config-file", 1)]),
        _ => return None,
    })
}

/// The transport a device option selects.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Transport {
    /// The kernel-mode PPPoE plugin on this device.
    Pppoe(String),
    /// A serial line, a pseudo-terminal, a socket, L2TP or ATM.
    Other,
}

/// PolyWAN cannot tell what the options select.
#[derive(Debug, PartialEq, Eq)]
struct Unknown;

/// pppd's words in an options file (its `getword`): whitespace separates
/// them, `#` starts a comment to the end of the line, quotes group, a
/// backslash escapes (with C's letters, octal and hexadecimal forms), a
/// backslash before a newline joins the lines.
pub(crate) fn lex(text: &[u8]) -> Vec<String> {
    let mut words = Vec::new();
    let mut i = 0;
    let next = |i: &mut usize| {
        let c = text.get(*i).copied();
        *i += 1;
        c
    };
    loop {
        // Whitespace and comments before a word; an escaped character
        // starts one.
        let (mut escaped, mut comment) = (false, false);
        let mut c = next(&mut i);
        while let Some(b) = c {
            match b {
                b'\n' if escaped => escaped = false,
                b'\n' => comment = false,
                _ if comment => {}
                _ if escaped => break,
                b'\\' => escaped = true,
                b'#' => comment = true,
                _ if !b.is_ascii_whitespace() => break,
                _ => {}
            }
            c = next(&mut i);
        }
        let mut word = Vec::new();
        let mut quoted = None;
        while let Some(b) = c {
            if escaped {
                escaped = false;
                let value = match b {
                    b'\n' => {
                        c = next(&mut i);
                        continue;
                    }
                    b'a' => 0x07,
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b's' => b' ',
                    b't' => b'\t',
                    b'0'..=b'7' => {
                        let mut v = 0u32;
                        for _ in 0..3 {
                            match c {
                                Some(o @ b'0'..=b'7') => v = (v << 3) + u32::from(o - b'0'),
                                _ => break,
                            }
                            c = next(&mut i);
                        }
                        word.push(v as u8);
                        continue;
                    }
                    b'x' => {
                        let mut v = 0u32;
                        c = next(&mut i);
                        for _ in 0..2 {
                            match c.and_then(|h| char::from(h).to_digit(16)) {
                                Some(h) => v = (v << 4) + h,
                                None => break,
                            }
                            c = next(&mut i);
                        }
                        word.push(v as u8);
                        continue;
                    }
                    other => other,
                };
                word.push(value);
            } else if b == b'\\' {
                escaped = true;
            } else if let Some(q) = quoted {
                if b == q {
                    quoted = None;
                } else {
                    word.push(b);
                }
            } else if b == b'"' || b == b'\'' {
                quoted = Some(b);
            } else if b.is_ascii_whitespace() || b == b'#' {
                // Read again by the next word's skip.
                i -= 1;
                break;
            } else {
                word.push(b);
            }
            c = next(&mut i);
        }
        // pppd drops an empty word at the end of the file.
        if c.is_none() && word.is_empty() {
            return words;
        }
        words.push(String::from_utf8_lossy(&word).into_owned());
    }
}

/// The most nested options files, files, words and bytes of one file read
/// for one process: pppd has no limit, a configuration beyond them is
/// unidentified.
const DEPTH_MAX: usize = 8;
const FILES_MAX: usize = 32;
const WORDS_MAX: usize = 4096;
const FILE_BYTES_MAX: u64 = 64 * 1024;

/// What reading an options file gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// Its text and its modification times (the file's, and the link's
    /// when the path is a symbolic link), milliseconds of the wall clock.
    Text(Vec<u8>, Vec<i64>),
    Absent,
    Unreadable,
}

/// What the parser asks of the system.
pub struct Env<'a> {
    /// pppd's configuration directory (`/etc/ppp`).
    pub etc: &'a Path,
    pub read: &'a dyn Fn(&Path) -> Source,
    /// Whether a device of that name has an Ethernet address (the PPPoE
    /// plugin's test).
    pub ether: &'a dyn Fn(&str) -> bool,
    /// Whether a word names a terminal device (`/dev/WORD` or the path).
    pub tty: &'a dyn Fn(&str) -> bool,
}

/// What a pppd's options say.
#[derive(Debug, Default, PartialEq, Eq)]
struct Parsed {
    /// The transport the last device option selected, and whether it came
    /// from `/etc/ppp/options` (before `~/.ppprc`).
    transport: Option<(Transport, bool)>,
    /// The modification times of every file read.
    times: Vec<i64>,
    ifname: Option<String>,
    unit: Option<String>,
    linkname: Option<String>,
}

struct Parser<'a> {
    env: &'a Env<'a>,
    plugins: Vec<Plugin>,
    parsed: Parsed,
    files: usize,
    words: usize,
}

impl Parser<'_> {
    /// The options of `path`, which must exist when `required`.
    fn file(&mut self, path: &Path, system: bool, depth: usize, required: bool) -> Result<(), Unknown> {
        self.files += 1;
        if depth > DEPTH_MAX || self.files > FILES_MAX {
            return Err(Unknown);
        }
        match (self.env.read)(path) {
            Source::Text(text, times) => {
                self.parsed.times.extend(times);
                self.words(lex(&text), system, depth)
            }
            Source::Absent if !required => Ok(()),
            Source::Absent | Source::Unreadable => Err(Unknown),
        }
    }

    /// The operand count of a known option, the loaded plugins' first
    /// (pppd looks them up before its protocols' options).
    fn operands(&self, word: &str) -> Option<usize> {
        let plugins = self.plugins.iter().rev().map(|p| match p {
            Plugin::Pppoe => PPPOE_OPTIONS,
            Plugin::Atm => ATM_OPTIONS,
            Plugin::Options(o) => *o,
        });
        for table in plugins {
            if let Some((_, n)) = table.iter().find(|(name, _)| *name == word) {
                return Some(*n);
            }
        }
        if NO_OPERAND.split_whitespace().any(|o| o == word) {
            Some(0)
        } else if ONE_OPERAND.split_whitespace().any(|o| o == word) {
            Some(1)
        } else {
            None
        }
    }

    /// A word that is no option: what pppd's wildcard options take it for,
    /// in pppd's order (the plugins', the terminal's device and speed, an
    /// address pair); `None` when it selects no transport.
    fn wildcard(&self, word: &str) -> Result<Option<Transport>, Unknown> {
        if self.plugins.contains(&Plugin::Pppoe) {
            let device = word.strip_prefix("nic-").filter(|d| !d.is_empty()).unwrap_or(word);
            if (self.env.ether)(device) {
                return Ok(Some(Transport::Pppoe(device.to_owned())));
            }
        }
        let vc = word.split('.').count() <= 3
            && word.contains('.')
            && word
                .split('.')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        if (self.plugins.contains(&Plugin::Atm) && vc) || (self.env.tty)(word) {
            return Ok(Some(Transport::Other));
        }
        let speed = word.bytes().next().is_some_and(|b| b.is_ascii_digit()) && number(word).is_some_and(|n| n != 0);
        if speed || word.contains(':') {
            return Ok(None);
        }
        Err(Unknown)
    }

    fn words(&mut self, words: Vec<String>, system: bool, depth: usize) -> Result<(), Unknown> {
        let mut words = words.into_iter();
        while let Some(word) = words.next() {
            self.words += 1;
            if self.words > WORDS_MAX {
                return Err(Unknown);
            }
            let mut operand = || words.next().ok_or(Unknown);
            let select = |p: &mut Parsed, t| p.transport = Some((t, system));
            match word.as_str() {
                "plugin" => self.plugins.push(plugin(&operand()?).ok_or(Unknown)?),
                // pppd refuses a name that starts with `/` or has a `..`
                // component.
                "call" => {
                    let name = operand()?;
                    if name.is_empty() || name.starts_with('/') || name.split('/').any(|c| c == "..") {
                        return Err(Unknown);
                    }
                    let path = self.env.etc.join("peers").join(name);
                    self.file(&path, system, depth + 1, true)?;
                }
                // A relative path is pppd's working directory's, unknown.
                "file" => {
                    let path = PathBuf::from(operand()?);
                    if !path.is_absolute() {
                        return Err(Unknown);
                    }
                    self.file(&path, system, depth + 1, true)?;
                }
                "pty" | "socket" => {
                    operand()?;
                    select(&mut self.parsed, Transport::Other);
                }
                "notty" => select(&mut self.parsed, Transport::Other),
                "ifname" => self.parsed.ifname = Some(operand()?),
                "unit" => self.parsed.unit = Some(operand()?),
                "linkname" => self.parsed.linkname = Some(operand()?),
                _ => match self.operands(&word) {
                    Some(n) => {
                        for _ in 0..n {
                            operand()?;
                        }
                        if word == "pppol2tp" {
                            select(&mut self.parsed, Transport::Other);
                        }
                    }
                    None => {
                        if let Some(t) = self.wildcard(&word)? {
                            select(&mut self.parsed, t);
                        }
                    }
                },
            }
        }
        Ok(())
    }
}

/// A number as C's `strtol` with base 0 reads it (decimal, `0x`
/// hexadecimal, `0` octal), the whole word.
fn number(word: &str) -> Option<u64> {
    if let Some(h) = word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else if word.len() > 1
        && let Some(o) = word.strip_prefix('0')
    {
        u64::from_str_radix(o, 8).ok()
    } else {
        word.parse().ok()
    }
}

/// The finding of a pppd with command line `argv` (its first word the
/// program) and `user` its `~/.ppprc` (`None` when pppd reads none: no
/// home directory), with the modification times of every file read.
fn options(env: &Env, argv: &[String], user: Option<Source>) -> Result<(Finding, Parsed), Unknown> {
    let mut p = Parser {
        env,
        plugins: Vec::new(),
        parsed: Parsed::default(),
        files: 0,
        words: 0,
    };
    p.file(&env.etc.join("options"), true, 0, false)?;
    let user_unknown = match user {
        Some(Source::Text(text, times)) => {
            p.parsed.times.extend(times);
            p.words(lex(&text), false, 0)?;
            false
        }
        Some(Source::Unreadable) => true,
        Some(Source::Absent) | None => false,
    };
    p.words(argv.iter().skip(1).cloned().collect(), false, 0)?;
    let finding = match &p.parsed.transport {
        // `~/.ppprc` comes after `/etc/ppp/options`: unread, it could have
        // changed the transport.
        Some((_, true)) | None if user_unknown => return Err(Unknown),
        Some((Transport::Pppoe(device), _)) => Finding::Pppoe { device: device.clone() },
        // No device option: pppd's own terminal, a serial line.
        Some((Transport::Other, _)) | None => Finding::NotPppoe,
    };
    Ok((finding, p.parsed))
}

/// The offsets between the wall clock and the boot clock (milliseconds)
/// PolyWAN has seen: the smallest and the largest, none before the first;
/// with the runtime directory's clock record where they are kept for this
/// boot's later runs (owner's choice, 2026-10-30: a restart after the clock
/// was set must not lose a line identified before).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clock {
    min: i64,
    max: i64,
    record: Option<(PathBuf, String)>,
}

impl Default for Clock {
    fn default() -> Clock {
        Clock {
            min: i64::MAX,
            max: i64::MIN,
            record: None,
        }
    }
}

/// The clock record's name in the runtime directory.
pub const CLOCK_RECORD: &str = "clock";

impl Clock {
    /// The offsets this boot's earlier runs recorded in `runtime_dir`
    /// (`boot_id` the boot's identifier; a record of another boot, or one
    /// that cannot be read, is ignored), kept there from now on.
    pub fn load(runtime_dir: &Path, boot_id: &str) -> Clock {
        Clock::read(runtime_dir, boot_id, false)
    }

    /// [`Clock::load`] for the daemon's start, which reports a record of
    /// another format as discarded with one log line naming it (IMPL-5);
    /// the other readers (the first pass's, `check-config`'s) stay quiet.
    pub fn load_at_start(runtime_dir: &Path, boot_id: &str) -> Clock {
        Clock::read(runtime_dir, boot_id, true)
    }

    fn read(runtime_dir: &Path, boot_id: &str, report: bool) -> Clock {
        let path = runtime_dir.join(CLOCK_RECORD);
        let mut clock = Clock {
            record: Some((path.clone(), boot_id.to_owned())),
            ..Clock::default()
        };
        match crate::state::file::read_current::<crate::state::ClockRecord>(&path, crate::state::Kind::Clock) {
            Ok(Some(r)) if r.boot_id == boot_id && r.min <= r.max => {
                clock.min = r.min;
                clock.max = r.max;
            }
            Ok(_) => {}
            Err(e)
                if report
                    && matches!(
                        e.problem,
                        crate::state::Problem::Format(_) | crate::state::Problem::Foreign(_)
                    ) =>
            {
                tracing::info!("clock record discarded: {e}")
            }
            Err(e) => tracing::debug!("{e}"),
        }
        clock
    }

    /// Notes the offset now, unless a clock cannot be read; a wider range
    /// is recorded.
    pub fn observe(&mut self) {
        let Some(offset) = clock_offset() else {
            return;
        };
        if self.note(offset) {
            self.save();
        }
    }

    /// Records the range, when a record is kept.
    fn save(&self) {
        if let Some((path, boot_id)) = &self.record {
            let r = crate::state::ClockRecord {
                boot_id: boot_id.clone(),
                min: self.min,
                max: self.max,
            };
            if let Err(e) = crate::state::file::write(path, crate::state::Kind::Clock, &r) {
                tracing::debug!("{e}");
            }
        }
    }

    /// The same offsets, never recorded (online `check-config`, which
    /// writes no state).
    pub fn unrecorded(mut self) -> Clock {
        self.record = None;
        self
    }

    /// Notes `offset`: whether the range widened.
    fn note(&mut self, offset: i64) -> bool {
        let (min, max) = (self.min.min(offset), self.max.max(offset));
        let wider = (min, max) != (self.min, self.max);
        (self.min, self.max) = (min, max);
        wider
    }
}

/// Milliseconds of the wall clock.
fn wall_ms(t: SystemTime) -> i64 {
    match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX),
    }
}

/// The wall clock minus the boot clock now (milliseconds); the boot clock
/// (CLOCK_BOOTTIME) is the one of the processes' start times.
pub fn clock_offset() -> Option<i64> {
    let uptime = crate::state::uptime_ms().ok()?;
    Some(wall_ms(SystemTime::now()) - i64::try_from(uptime).ok()?)
}

/// What a comparison of the two clocks allows for: their reading's
/// resolution (the process start in hundredths of a second).
const ALLOWANCE_MS: i64 = 1000;

/// Where pppd writes its pid files, each runtime directory with the
/// prefixes of their names, and what the reader reads. pppd writes them in
/// `/run` up to 2.4.9 and in its own directory below it from 2.5; 2.5.0
/// joins that directory (`/run/pppd`) and the name without a slash, so its
/// files are `/run/pppdIF.pid` and `/run/pppdppp-LINKNAME.pid`
/// (`pppd/main.c` at ppp-2.5.0, as RHEL 10 builds it; 2.5.1 adds the
/// slash).
pub struct Paths {
    pub proc: PathBuf,
    pub run: Vec<(PathBuf, &'static [&'static str])>,
    pub etc: PathBuf,
}

impl Paths {
    pub fn system() -> Paths {
        Paths {
            proc: "/proc".into(),
            run: vec![("/run".into(), &["", "pppd"]), ("/run/pppd".into(), &[""])],
            etc: "/etc/ppp".into(),
        }
    }
}

/// The most link files looked at in one directory, and the most entries
/// of it looked through.
const LINK_FILES_MAX: usize = 256;
const ENTRIES_MAX: usize = 16_384;

/// A small file's text and its modification time (milliseconds of the
/// wall clock); nothing when it is missing, unreadable, untrusted (not a
/// regular file of the daemon's user, writable by others, a symbolic link)
/// or larger than `bound`.
fn small(path: &Path, bound: u64) -> Option<(String, i64)> {
    let (text, metadata) = crate::state::file::read_bounded_with(path, bound).ok()??;
    Some((String::from_utf8(text).ok()?, wall_ms(metadata.modified().ok()?)))
}

/// The processes `name`'s pid and link files name: `(pid, the file's
/// modification time, the link name, weak)`. A pid file `PREFIXIF.pid`
/// holds the pid; a link file `PREFIXppp-LINKNAME.pid` the pid then the
/// interface (pppd's `create_pidfile`, `create_linkpidfile`), PREFIX one of
/// its directory's ([`Paths`]). A pid file with a prefix is weak: it may be
/// an earlier pppd's file of the interface named PREFIXIF (`/run/pppdppp0.pid`
/// is pppd 2.4.9's for `pppdppp0`), so it counts only when its process is
/// identified ([`read`]); a link file names its interface.
fn candidates(paths: &Paths, name: &str) -> Vec<(u32, i64, Option<String>, bool)> {
    let mut found = Vec::new();
    for (dir, prefixes) in &paths.run {
        for prefix in *prefixes {
            if let Some((text, time)) = small(&dir.join(format!("{prefix}{name}.pid")), 64)
                && let Some(pid) = text.lines().next().and_then(|l| l.trim().parse().ok())
            {
                found.push((pid, time, None, !prefix.is_empty()));
            }
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let links = entries.flatten().take(ENTRIES_MAX).filter_map(|e| {
            let file = e.file_name();
            let file = file.to_str()?;
            let link = prefixes.iter().find_map(|p| {
                file.strip_prefix(p)
                    .and_then(|f| f.strip_prefix("ppp-"))
                    .and_then(|f| f.strip_suffix(".pid"))
            })?;
            Some((e.path(), link.to_owned()))
        });
        for (path, link) in links.take(LINK_FILES_MAX) {
            let Some((text, time)) = small(&path, 64) else {
                continue;
            };
            let mut lines = text.lines();
            if let (Some(pid), Some(ifname)) = (lines.next().and_then(|l| l.trim().parse().ok()), lines.next())
                && ifname.trim() == name
            {
                found.push((pid, time, Some(link), false));
            }
        }
    }
    found
}

/// A file below a process's `/proc` directory, read through the directory
/// opened once: a process that ended since its directory was opened gives
/// nothing, so every read describes the same process.
fn proc_file(dir: &File, name: &str, bound: u64) -> Option<Vec<u8>> {
    use std::io::Read as _;
    use std::os::fd::AsFd as _;
    let fd = nix::fcntl::openat(
        dir.as_fd(),
        name,
        nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )
    .ok()?;
    let mut text = Vec::new();
    File::from(fd).take(bound + 1).read_to_end(&mut text).ok()?;
    (text.len() as u64 <= bound).then_some(text)
}

/// The hundredths of a second (`USER_HZ`, fixed by Linux's ABI) per second
/// of `/proc/PID/stat`'s start time.
const USER_HZ: i64 = 100;

/// What a candidate process is.
#[derive(Debug, PartialEq, Eq)]
enum Process {
    /// A pppd of PolyWAN's network namespace: its start (milliseconds of
    /// the boot clock), command line and real user.
    Pppd(i64, Vec<String>, u32),
    /// A process of another network namespace, whose PPP device of the
    /// same name is another device: no candidate (Codex PK11B-T96).
    Foreign,
    /// No such process: a file left by a pppd that ended without removing
    /// it (killed), no candidate, since a PPP device ends with the pppd
    /// that created it (package 17b: two such files naming ppp0 left every
    /// later ppp0 unidentified).
    Gone,
    /// Another program, or a process that cannot be read.
    Other,
}

/// What the process `pid` is ([`Process`]).
fn pppd_process(paths: &Paths, pid: u32) -> Process {
    let dir = match File::open(paths.proc.join(pid.to_string())) {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Process::Gone,
        Err(_) => return Process::Other,
    };
    // Each network namespace has its own `/proc/…/net` entries, so the
    // inode of `net/dev` tells the namespace apart; `ns/net` would need
    // ptrace access, which the service's capabilities do not give for a
    // root pppd (measured on 7.1).
    let own = crate::checks::netns_identity(&paths.proc.join("self"));
    let theirs = {
        use std::os::fd::AsFd as _;
        nix::sys::stat::fstatat(dir.as_fd(), "net/dev", nix::fcntl::AtFlags::empty()).map(|s| s.st_ino)
    };
    match (own, theirs) {
        (Some(a), Ok(b)) if a == b => {}
        (Some(_), Ok(_)) => return Process::Foreign,
        _ => return Process::Other,
    }
    pppd_of(&dir).map_or(Process::Other, |(start, argv, uid)| Process::Pppd(start, argv, uid))
}

/// [`pppd_process`]'s checks of the process whose `/proc` directory is
/// `dir`: a pppd's start, command line and real user.
fn pppd_of(dir: &File) -> Option<(i64, Vec<String>, u32)> {
    let stat = proc_file(dir, "stat", 4096)?;
    // `PID (COMM) STATE …`: the name may hold spaces and parentheses.
    let head = &stat[..stat.iter().rposition(|b| *b == b')')?];
    if head.get(head.iter().position(|b| *b == b'(')? + 1..)? != b"pppd" {
        return None;
    }
    let start = i64::try_from(crate::sockets::stat_start_time(&stat)?).ok()?;
    let status = String::from_utf8(proc_file(dir, "status", 16 * 1024)?).ok()?;
    let uid = crate::checks::real_uid(&status)?;
    // pppd runs as root (set-uid or started by root): another account's
    // process named so is not one (security review 11a 3c, L1). Checked
    // before the command line, whose reading another account's process can
    // hold (its argument area faulting slowly, Mythos L10).
    let effective: u32 = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    if effective != 0 {
        return None;
    }
    let cmdline = proc_file(dir, "cmdline", FILE_BYTES_MAX)?;
    let argv: Vec<String> = cmdline
        .split(|b| *b == 0)
        .filter(|w| !w.is_empty())
        .map(|w| String::from_utf8_lossy(w).into_owned())
        .collect();
    if argv.first()?.rsplit('/').next() != Some("pppd") {
        return None;
    }
    Some((start * 1000 / USER_HZ, argv, uid))
}

/// What the parser reads on the system: options files read as trusted
/// files (owned by the daemon's user, not writable by group or others,
/// through symbolic links), with the link's time too.
fn read_options_file(path: &Path) -> Source {
    let link = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Source::Absent,
        Err(_) => return Source::Unreadable,
    };
    let mut times = Vec::new();
    let target = if link.file_type().is_symlink() {
        times.extend(link.modified().ok().map(wall_ms));
        match std::fs::canonicalize(path) {
            Ok(t) => t,
            Err(_) => return Source::Unreadable,
        }
    } else {
        path.to_owned()
    };
    match crate::state::file::read_bounded_with(&target, FILE_BYTES_MAX) {
        Ok(Some((text, m))) => {
            times.extend(m.modified().ok().map(wall_ms));
            Source::Text(text, times)
        }
        Ok(None) => Source::Absent,
        Err(_) => Source::Unreadable,
    }
}

/// `~/.ppprc` of user `uid` as pppd finds it (its passwd entry's home);
/// unreadable when the home directory cannot be listed, as under the
/// packaged unit's `ProtectHome=`: its absence there proves nothing.
fn user_options(uid: u32) -> Option<Source> {
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok()??;
    if user.dir.as_os_str().is_empty() {
        return None;
    }
    let source = read_options_file(&user.dir.join(".ppprc"));
    if source == Source::Absent && std::fs::read_dir(&user.dir).is_err() {
        return Some(Source::Unreadable);
    }
    Some(source)
}

/// The finding of PPP device `name`'s pppd (FR-OFL-3): the process its pid
/// and link files name, alive, a pppd, started no later than the file was
/// written; its options as pppd read them, no file changed since it
/// started, naming this device (its `ifname`, `unit` or `linkname` when
/// set). Every candidate process of PolyWAN's network namespace must
/// agree; one of another namespace, or one that no longer exists, is not a
/// candidate.
pub fn read(paths: &Paths, name: &str, ether: &dyn Fn(&str) -> bool, clock: &Clock) -> Finding {
    let tty = |w: &str| {
        use std::os::unix::fs::FileTypeExt as _;
        let path = if w.starts_with('/') {
            PathBuf::from(w)
        } else {
            Path::new("/dev").join(w)
        };
        std::fs::metadata(path).is_ok_and(|m| m.file_type().is_char_device())
    };
    let env = Env {
        etc: &paths.etc,
        read: &read_options_file,
        ether,
        tty: &tty,
    };
    let found = candidates(paths, name)
        .into_iter()
        .filter_map(|(pid, written, link, weak)| {
            let f = match pppd_process(paths, pid) {
                Process::Pppd(start, argv, uid) => {
                    identified(&env, name, (start, &argv, &|| user_options(uid)), written, link, clock)
                }
                Process::Foreign | Process::Gone => return None,
                Process::Other => Finding::Unknown,
            };
            Some((f, weak))
        });
    verdict(found)
}

/// The candidates' findings, each with whether its file is weak
/// ([`candidates`]), combined: they must agree; a weak one that is not
/// identified is left out (it may be another interface's).
fn verdict(found: impl IntoIterator<Item = (Finding, bool)>) -> Finding {
    let mut verdict = None;
    for (f, weak) in found {
        if weak && f == Finding::Unknown {
            continue;
        }
        match &verdict {
            None => verdict = Some(f),
            Some(v) if *v == f => {}
            Some(_) => return Finding::Unknown,
        }
    }
    verdict.unwrap_or(Finding::Unknown)
}

/// [`read`]'s checks of one candidate process: `start` on the boot clock,
/// its pid file `written` on the wall clock, the `link` name of its link
/// file.
fn identified(
    env: &Env,
    name: &str,
    (start, argv, user): (i64, &[String], &dyn Fn() -> Option<Source>),
    written: i64,
    link: Option<String>,
    clock: &Clock,
) -> Finding {
    // No offset seen yet, or a reused pid: the process started after its
    // file was written.
    if clock.min > clock.max || clock.min + start > written + ALLOWANCE_MS {
        return Finding::Unknown;
    }
    // The user's file only now: nothing of an account's is opened for a
    // process that fails the checks (security review 11a 3c, M1).
    let Ok((finding, parsed)) = options(env, argv, user()) else {
        return Finding::Unknown;
    };
    if parsed.times.iter().any(|t| *t > clock.max + start + ALLOWANCE_MS) {
        return Finding::Unknown;
    }
    let named = match (&parsed.ifname, &parsed.unit) {
        (Some(i), _) => i == name,
        (None, Some(u)) => format!("ppp{u}") == name,
        (None, None) => true,
    };
    if !named || (link.is_some() && parsed.linkname != link) {
        return Finding::Unknown;
    }
    finding
}

#[cfg(test)]
mod tests;
