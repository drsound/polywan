//! `polywan bug-report` (FR-API-9): a diagnostic report to share when
//! asking for help, redacted, never sent anywhere. It needs neither root
//! nor the daemon: a section that cannot be produced says why in one line.
//!
//! Everything is collected first (raw, bounded: [`collect`]); the
//! redaction context is then built from every source of secrets and names
//! ([`redact`]); the sections are rendered last, each part through the
//! context: JSON as values, the configuration by [`conf`], all other text
//! as text, so that nothing reaches the file unredacted.

pub mod collect;
pub mod conf;
pub mod redact;
pub mod render;

use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::config::{Capture, Config, Diagnostic};
use collect::{Journal, Keep};
use redact::Redactor;

/// The report's format version.
pub const FORMAT: u32 = 1;
/// The configuration is read up to this size.
pub const CONFIG_BYTES: usize = 1 << 20;
/// Each section's bound after redaction; the status and the events have
/// twice as much (12 MiB in all).
pub const SECTION: usize = 1 << 20;
pub const LARGE_SECTION: usize = 2 << 20;
/// A cause or heading line, cut after its redaction.
const LINE: usize = 2000;

/// The command's options (§9).
#[derive(Clone, Debug)]
pub struct Options {
    /// `None`: the default file in the current directory; `-`: standard
    /// output.
    pub output: Option<PathBuf>,
    pub keep_addresses: bool,
    pub config: PathBuf,
    pub socket: PathBuf,
    /// The instance lock, for online `check-config`.
    pub lock: PathBuf,
    /// Whether the options were given (the report lists the given ones).
    pub given: Vec<String>,
}

/// The default file name, the time in UTC.
pub fn default_name(now: SystemTime) -> String {
    let t = crate::events::rfc3339(now);
    let d: String = t[..10].chars().filter(char::is_ascii_digit).collect();
    let h: String = t[11..19].chars().filter(char::is_ascii_digit).collect();
    format!("polywan-report-{d}-{h}.txt")
}

/// Creates the report's file exclusively with mode 0600: never an existing
/// path (a symbolic link included), never followed.
pub fn create(path: &Path) -> Result<std::fs::File> {
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => anyhow::anyhow!(
                "{} already exists: give another path with --output (the report never replaces a file)",
                path.display()
            ),
            _ => anyhow::anyhow!("cannot create {}: {e}", path.display()),
        })?;
    // The mode exactly, whatever the umask.
    f.set_permissions(std::fs::Permissions::from_mode(0o600))
        .with_context(|| path.display().to_string())?;
    Ok(f)
}

/// The configuration file as read once (FR-API-9 (6)).
enum ConfigFile {
    Read {
        capture: Capture,
        size: u64,
        modified: Option<SystemTime>,
    },
    TooLarge(u64),
    Unreadable(std::io::Error),
}

fn read_config(path: &Path) -> ConfigFile {
    use std::io::Read;
    let open = || -> std::io::Result<(Vec<u8>, std::fs::Metadata)> {
        let f = std::fs::File::open(path)?;
        let meta = f.metadata()?;
        let mut bytes = Vec::new();
        f.take(CONFIG_BYTES as u64 + 1).read_to_end(&mut bytes)?;
        Ok((bytes, meta))
    };
    match open() {
        Err(e) => ConfigFile::Unreadable(e),
        Ok((bytes, meta)) if bytes.len() > CONFIG_BYTES => ConfigFile::TooLarge(meta.len().max(bytes.len() as u64)),
        Ok((bytes, meta)) => ConfigFile::Read {
            capture: Capture {
                digest: crate::config::digest(&bytes),
                bytes,
            },
            size: meta.len(),
            modified: meta.modified().ok(),
        },
    }
}

/// Why a file could not be read, in words.
fn io_cause(e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        "permission denied: run it with sudo".to_owned()
    } else {
        e.to_string()
    }
}

/// Everything collected, raw.
struct Collected {
    now: SystemTime,
    root: bool,
    config: ConfigFile,
    /// The parsed tree's secrets, or why the contents are omitted.
    secrets: Result<conf::Secrets, conf::Omitted>,
    check: Option<(bool, Vec<Diagnostic>)>,
    status: Result<Value, String>,
    events: Result<collect::Events, String>,
    versions: Vec<(String, String)>,
    /// The listing and where its dumps stopped early.
    interfaces: (crate::interfaces::Listing, Vec<String>),
    rules: collect::Dump,
    routes: collect::Dump,
    nft: Result<String, String>,
    journal: Journal,
    hosts: Vec<String>,
    servers: Vec<String>,
}

/// The command (§9, FR-API-9).
pub async fn run(o: Options) -> Result<()> {
    let now = SystemTime::now();
    let to_stdout = o.output.as_deref() == Some(Path::new("-"));
    let path = match &o.output {
        Some(p) if !to_stdout => p.clone(),
        _ => PathBuf::from(default_name(now)),
    };
    // Created first, so that an existing path is refused at once.
    let file = if to_stdout { None } else { Some(create(&path)?) };
    let c = collect_all(&o, now).await;
    let mut r = context(&c, o.keep_addresses);
    let (text, sudo) = render_all(&o, &c, &mut r);
    match file {
        Some(mut f) => {
            if let Err(e) = f.write_all(text.as_bytes()).and_then(|()| f.sync_all()) {
                drop(f);
                let _ = std::fs::remove_file(&path);
                bail!("cannot write {}: {e}", path.display());
            }
            crate::say!("{}", closing(Some(&path), sudo));
        }
        None => {
            crate::cli::write_stdout(format_args!("{text}"), false);
            eprintln!("{}", closing(None, sudo));
        }
    }
    Ok(())
}

/// The redaction context, from every source of secrets and names, built
/// before anything is rendered.
fn context(c: &Collected, keep_addresses: bool) -> Redactor {
    let mut r = Redactor::new(keep_addresses);
    if let Ok(s) = &c.secrets {
        for a in &s.arguments {
            r.argument(a);
        }
        for e in &s.emails {
            r.email(e);
        }
    }
    for h in &c.hosts {
        r.host(h);
    }
    for s in &c.servers {
        r.server(s);
    }
    // The serial numbers in the interfaces' fixed-name advice.
    for f in c.interfaces.0.interfaces.iter().filter_map(|i| i.fixed_name.as_ref()) {
        if let Some(s) = f
            .contents
            .lines()
            .find_map(|l| l.strip_prefix("Property=ID_SERIAL_SHORT="))
        {
            r.serial(s);
        }
    }
    r
}

/// The closing note (FR-API-9).
fn closing(path: Option<&Path>, sudo: bool) -> String {
    let mut s = match path {
        Some(p) => format!("The report is in {}.\n", p.display()),
        None => "The report was written to standard output.\n".to_owned(),
    };
    s.push_str(
        "Read it before sharing: addresses, names and messages that PolyWAN could not recognise as personal are left as they are. Not attempted: domain names other than the servers PolyWAN reports, user names, mail addresses without a dotted domain that the configuration does not name, and secrets that other software writes without a label.\n",
    );
    if sudo {
        s.push_str("Some sections could not be read for lack of permission: running it with sudo may give more.\n");
    }
    s.push_str("PolyWAN never sends this report anywhere.");
    s
}

async fn collect_all(o: &Options, now: SystemTime) -> Collected {
    let root = nix::unistd::geteuid().is_root();
    let config = read_config(&o.config);
    let (secrets, valid) = match &config {
        ConfigFile::Read { capture, .. } => {
            let parsed = conf::text(&capture.bytes).and_then(conf::parse);
            let secrets = parsed.map(|t| conf::secrets(t.get_ref()));
            (secrets, crate::config::check(capture).ok().map(|c| c.config))
        }
        _ => (Err(conf::Omitted::Unchecked("not read")), None),
    };
    let check = match &config {
        ConfigFile::Read { capture, .. } => crate::cli::check_captured(&o.config, capture, !root, &o.lock)
            .await
            .ok()
            .map(|(_, d)| (!root, d)),
        _ => None,
    };
    // As root, what the file names (its nft_path) is used only when the
    // file passes the startup's trust checks (FR-CFG-5, 19h A4); otherwise
    // the default nft runs, and the check section says why.
    let trusted = valid
        .as_ref()
        .filter(|c| !root || crate::checks::trusted(&o.config, c).errors().is_empty());
    let status = collect::status(&o.socket).await;
    let events = collect::events(&o.socket).await;
    let versions = versions(trusted).await;
    let interfaces = {
        let state = match (&config, &valid) {
            (_, Some(_)) => crate::interfaces::ConfigRead::Read,
            (ConfigFile::Unreadable(e), _) => crate::interfaces::ConfigRead::NotRead(io_cause(e)),
            (ConfigFile::TooLarge(n), _) => {
                crate::interfaces::ConfigRead::NotRead(format!("the file is larger than 1 MiB ({n} bytes)"))
            }
            (ConfigFile::Read { .. }, None) => {
                crate::interfaces::ConfigRead::NotRead("it is not valid: see the configuration check".to_owned())
            }
        };
        crate::interfaces::listing_bounded(valid.as_ref(), state, collect::DEADLINE, collect::ROUTES).await
    };
    let (rules, routes) = collect::rules_and_routes().await;
    let nft = nft_table(trusted).await;
    let journal = collect::journal().await;
    let hosts = collect::host_names(Path::new("/"));
    // Server names: the overlays' files, tailscaled's preferences and
    // PolyWAN's own texts in everything read (FR-API-9 (d)).
    let mut servers = Vec::new();
    if let Ok(s) = &secrets {
        let read = crate::endpoints::read(
            &s.overlays,
            Path::new(crate::endpoints::WG_QUICK_DIR),
            Path::new(crate::endpoints::NM_PROFILES_DIR),
        );
        servers.extend(read.named.into_iter().map(|n| n.host));
    }
    let tailscaled = Path::new(crate::tailscale::SOCKET);
    if tailscaled.exists()
        && let Ok(Ok(state)) = tokio::time::timeout(collect::DEADLINE, crate::tailscale::read(tailscaled)).await
        && let Some((host, _)) = state.control
    {
        servers.push(host);
    }
    if let Ok(s) = &status {
        collect::names_in_texts(&s.to_string(), &mut servers);
    }
    if let Ok(e) = &events {
        servers.extend(e.names.iter().cloned());
    }
    if let Journal::Read { lines, .. } = &journal {
        for l in lines {
            collect::names_in_texts(l, &mut servers);
        }
    }
    Collected {
        now,
        root,
        config,
        secrets,
        check,
        status,
        events,
        versions,
        interfaces,
        rules,
        routes,
        nft,
        journal,
        hosts,
        servers,
    }
}

/// FR-CFG-5's checks of the nft binary, then `nft --terse list table inet
/// polywan`.
async fn nft_table(valid: Option<&Config>) -> Result<String, String> {
    let path = nft_path(valid);
    if let Some(e) = crate::checks::executable(&path, "firewall.nft_path").errors().first() {
        return Err(format!("nft was not run: {e}"));
    }
    let r = collect::run(&path, &["--terse", "list", "table", "inet", "polywan"])
        .await
        .map_err(|e| format!("nft could not run ({e})"))?;
    let err = collect::first_line(&r.stderr);
    match r.status {
        Some(0) => {
            let mut out = String::from_utf8_lossy(&r.stdout).into_owned();
            if r.cut {
                let _ = writeln!(out, "(more lines omitted, count unknown: the output exceeded 2 MiB)");
            }
            Ok(out)
        }
        _ if r.timed_out => Err(format!("nft did not finish within {} s", collect::DEADLINE.as_secs())),
        _ if err.contains("Operation not permitted") => Err("permission denied: run it with sudo".to_owned()),
        _ if err.contains("No such file or directory") => {
            Err("there is no table inet polywan (PolyWAN is not running, or it was removed)".to_owned())
        }
        s => Err(format!(
            "nft failed ({}): {err}",
            s.map_or("killed".to_owned(), |s| format!("exit status {s}"))
        )),
    }
}

fn nft_path(valid: Option<&Config>) -> PathBuf {
    valid.map_or_else(
        || PathBuf::from(crate::config::DEFAULT_NFT),
        |c| c.firewall.nft_path.clone(),
    )
}

/// FR-API-9 (2).
async fn versions(valid: Option<&Config>) -> Vec<(String, String)> {
    let mut v = Vec::new();
    let env = if cfg!(target_env = "musl") {
        "-musl"
    } else if cfg!(target_env = "gnu") {
        "-gnu"
    } else {
        ""
    };
    v.push((
        "PolyWAN".to_owned(),
        format!(
            "{} (build target {}-{}{env})",
            crate::args::version(),
            std::env::consts::ARCH,
            std::env::consts::OS
        ),
    ));
    let read = |p: &str| std::fs::read_to_string(p).map(|s| s.trim().to_owned());
    let machine = match collect::program("uname") {
        Some(u) => collect::run(&u, &["-m"])
            .await
            .ok()
            .filter(|r| r.status == Some(0))
            .map(|r| String::from_utf8_lossy(&r.stdout).trim().to_owned()),
        None => None,
    };
    v.push((
        "kernel".to_owned(),
        match (read("/proc/sys/kernel/osrelease"), read("/proc/sys/kernel/version")) {
            (Ok(rel), Ok(ver)) => format!("{rel} {ver} ({})", machine.as_deref().unwrap_or("machine unknown")),
            (Err(e), _) | (_, Err(e)) => format!("not readable ({e})"),
        },
    ));
    v.push((
        "distribution".to_owned(),
        match std::fs::read_to_string("/etc/os-release").or_else(|_| std::fs::read_to_string("/usr/lib/os-release")) {
            Ok(t) => {
                let field = |k: &str| {
                    t.lines()
                        .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
                        .map(|s| s.trim().trim_matches('"').to_owned())
                        .unwrap_or_else(|| "?".to_owned())
                };
                format!(
                    "{} (ID {}, VERSION_ID {})",
                    field("PRETTY_NAME"),
                    field("ID"),
                    field("VERSION_ID")
                )
            }
            Err(e) => format!("os-release not readable ({e})"),
        },
    ));
    let nft = nft_path(valid);
    v.push((
        "nftables".to_owned(),
        match crate::checks::executable(&nft, "firewall.nft_path").errors().first() {
            Some(e) => format!("not run: {e}"),
            None => match collect::run(&nft, &["--version"]).await {
                Ok(r) if r.status == Some(0) => {
                    format!("{} ({})", collect::first_line(&r.stdout), nft.display())
                }
                Ok(r) => format!("{} failed: {}", nft.display(), collect::first_line(&r.stderr)),
                Err(e) => format!("{} could not run ({e})", nft.display()),
            },
        },
    ));
    let running = Path::new("/run/systemd/system").is_dir();
    v.push((
        "systemd".to_owned(),
        match collect::program("systemctl") {
            Some(s) => match collect::run(&s, &["--version"]).await {
                Ok(r) if r.status == Some(0) => format!(
                    "{}, {}",
                    collect::first_line(&r.stdout),
                    if running { "running" } else { "not running" }
                ),
                _ => format!(
                    "systemctl --version failed; systemd is {}",
                    if running { "running" } else { "not running" }
                ),
            },
            None => format!(
                "systemctl is not installed; systemd is {}",
                if running { "running" } else { "not running" }
            ),
        },
    ));
    v
}

/// One section's text under its bound.
struct Section<'a> {
    r: &'a mut Redactor,
    out: String,
    bound: usize,
}

impl Section<'_> {
    fn room(&self) -> usize {
        self.bound.saturating_sub(self.out.len())
    }

    /// A line of text, redacted, then cut to [`LINE`] (a cause or a
    /// heading line, never a record: the cut comes after the redaction);
    /// one that does not fit is left out.
    fn line(&mut self, text: &str) -> bool {
        let mut line = shown(&self.r.text(text));
        if line.len() > LINE {
            line.truncate(crate::doc::text::boundary(&line, LINE));
            line.push_str(" (cut)");
        }
        if line.len() + 1 > self.room() {
            return false;
        }
        self.out.push_str(&line);
        self.out.push('\n');
        true
    }

    /// A fixed line of the report's own (a notice, a fence), through the
    /// context like every text, outside the bound (the room for it is kept).
    fn fixed(&mut self, text: &str) {
        let line = shown(&self.r.text(text));
        self.out.push_str(&line);
        self.out.push('\n');
    }

    /// Lines that are records (rules, routes, journal entries), redacted
    /// one by one, the first (`Keep::Head`) or the last (`Keep::Tail`)
    /// that fit kept; the count left out said.
    fn records(&mut self, lines: &[String], keep: Keep, what: &str, already: usize) {
        let red: Vec<String> = lines.iter().map(|l| shown(&self.r.text(l))).collect();
        let note_room = 128;
        let mut room = self.room().saturating_sub(note_room);
        let mut take = 0;
        let order: Box<dyn Iterator<Item = &String>> = match keep {
            Keep::Head => Box::new(red.iter()),
            Keep::Tail => Box::new(red.iter().rev()),
        };
        for l in order {
            if l.len() + 1 > room {
                break;
            }
            room -= l.len() + 1;
            take += 1;
        }
        let left = red.len() - take + already;
        let kept: &[String] = match keep {
            Keep::Head => &red[..take],
            Keep::Tail => &red[red.len() - take..],
        };
        let kept = kept.to_vec();
        if keep == Keep::Tail && left > 0 {
            self.fixed(&format!("({left} older {what} left out)"));
        }
        for l in &kept {
            self.out.push_str(l);
            self.out.push('\n');
        }
        if keep == Keep::Head && left > 0 {
            self.fixed(&format!("({left} more {what} left out)"));
        }
    }

    /// A text of several lines (a command's human form), redacted whole
    /// then cut by lines.
    fn block(&mut self, text: &str) {
        let red = self.r.text(text);
        let lines: Vec<String> = red.lines().map(shown).collect();
        let mut room = self.room().saturating_sub(128);
        let mut n = 0;
        for l in &lines {
            if l.len() + 1 > room {
                break;
            }
            room -= l.len() + 1;
            self.out.push_str(l);
            self.out.push('\n');
            n += 1;
        }
        if n < lines.len() {
            self.fixed(&format!("({} more lines left out)", lines.len() - n));
        }
    }

    /// A JSON document, redacted as values, fenced; left out with its size
    /// when it does not fit.
    fn json(&mut self, v: &Value) {
        let red = self.r.json(v);
        let text = serde_json::to_string_pretty(&red).unwrap_or_default();
        if text.len() + 16 > self.room() {
            self.fixed(&format!(
                "(the document is left out: {} bytes, more than the section's bound)",
                text.len()
            ));
            return;
        }
        self.fixed("```json");
        self.out.push_str(&text);
        self.out.push('\n');
        self.fixed("```");
    }
}

/// Control and invisible characters written out, so that every record
/// stays one line and nothing in it can rewrite or hide text.
fn shown(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push('\t'),
            c if c.is_control() || crate::doc::invisible(c) => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// A key of §11.2, or a table that holds such keys; indices are written
/// `[]` there.
fn schema_key(key: &str) -> bool {
    let mut k = String::with_capacity(key.len());
    let mut in_index = false;
    for c in key.chars() {
        match c {
            '[' => {
                in_index = true;
                k.push('[');
            }
            ']' => {
                in_index = false;
                k.push(']');
            }
            _ if in_index => {}
            c => k.push(c),
        }
    }
    crate::doc::registry::CONFIG_KEYS
        .iter()
        .any(|s| *s == k || (s.starts_with(k.as_str()) && s[k.len()..].starts_with(['.', '['])))
}

/// A configuration diagnostic as the report shows it (FR-API-9 (5)): code,
/// severity, line and key, never its texts.
fn diagnostic_line(d: &Diagnostic) -> String {
    let mut s = String::new();
    if let Some(l) = d.line {
        let _ = write!(s, "line {l}");
    }
    if !d.key.is_empty() {
        let key = if schema_key(&d.key) {
            d.key.as_str()
        } else {
            "<unknown key>"
        };
        let _ = write!(s, "{}key {key}", if s.is_empty() { "" } else { ", " });
    }
    if s.is_empty() {
        s.push_str("(no line or key)");
    }
    s
}

/// Renders every section; returns the report and whether a section was
/// missing for lack of permission.
fn render_all(o: &Options, c: &Collected, r: &mut Redactor) -> (String, bool) {
    let mut out = String::new();
    let mut sudo = !c.root;
    fn section(out: &mut String, name: &str, bound: usize, r: &mut Redactor, fill: impl FnOnce(&mut Section<'_>)) {
        let mut s = Section {
            r,
            out: String::new(),
            bound,
        };
        let heading = shown(&s.r.text(&format!("== {name} ==")));
        fill(&mut s);
        let _ = writeln!(out, "{heading}\n{}", s.out);
    }

    section(&mut out, "Report", SECTION, r, |s| {
        s.line(&format!("format: {FORMAT}"));
        s.line(&format!("time: {}", crate::events::rfc3339(c.now)));
        s.line(&format!(
            "options: {}",
            if o.given.is_empty() {
                "none".to_owned()
            } else {
                o.given.join(" ")
            }
        ));
        s.line(&format!(
            "run as: {}",
            if c.root {
                "root".to_owned()
            } else {
                format!("uid {}", nix::unistd::geteuid())
            }
        ));
        s.line(&format!(
            "redaction: {}hardware addresses become <mac-N>, mail addresses <email-N>, the servers PolyWAN reports <name-N>, the host's names <hostname> (also where an interface or object name matches), hook arguments <argument removed>, credentials and keys <credential removed> and <private key removed>; private and link-local addresses, interface names and the configured names are kept.",
            if s.r.keeps_addresses() {
                "public IP addresses are kept (--keep-addresses); "
            } else {
                "public IP addresses become <ipv4-N> and <ipv6-N> (the same address, the same placeholder, in every section); "
            }
        ));
        s.line("Every JSON block is a redacted copy of a document: valid JSON, not necessarily valid against the API schema.");
    });

    section(&mut out, "Versions", SECTION, r, |s| {
        for (k, v) in &c.versions {
            s.line(&format!("{k}: {v}"));
        }
    });

    section(&mut out, "Status", LARGE_SECTION, r, |s| match &c.status {
        Ok(v) => {
            s.block(&crate::status_text::render(v, true, c.now));
            s.line("");
            s.json(v);
        }
        Err(why) => {
            s.line(why);
        }
    });

    section(&mut out, "Recent events", LARGE_SECTION, r, |s| match &c.events {
        Ok(e) => {
            let first = e.events.first().and_then(|v| v["time"].as_str()).unwrap_or("-");
            let last = e.events.last().and_then(|v| v["time"].as_str()).unwrap_or("-");
            s.line(&format!(
                "instance {}: {} events from {first} to {last}; {} older events read and left out",
                e.instance,
                e.events.len(),
                e.left_out
            ));
            if e.truncated {
                s.line("the daemon no longer held part of its history (truncated): older events are missing");
            }
            if e.incomplete {
                s.line("the reading stopped early: the newest events may be missing");
            }
            let lines: Vec<String> = e
                .events
                .iter()
                .map(|v| serde_json::to_string(&s.r.json(v)).unwrap_or_default())
                .collect();
            s.fixed("```json");
            // Already redacted as values: only cut, never redacted again.
            let mut room = s.room().saturating_sub(160);
            let take = lines.iter().rev().take_while(|l| {
                let fits = l.len() < room;
                room = room.saturating_sub(l.len() + 1);
                fits
            });
            let kept: Vec<&String> = take.collect();
            let left = lines.len() - kept.len();
            for l in kept.iter().rev() {
                s.out.push_str(l);
                s.out.push('\n');
            }
            s.fixed("```");
            if left > 0 {
                s.fixed(&format!("({left} more older events left out by the section's bound)"));
            }
        }
        Err(why) => {
            s.line(why);
        }
    });

    section(&mut out, "Configuration check", SECTION, r, |s| {
        match (&c.config, &c.check) {
            (_, Some((offline, diagnostics))) => {
                s.line(if *offline {
                    "check-config --offline: this user is not root, so the system prerequisites were not checked"
                } else {
                    "check-config, with the system prerequisites (as root)"
                });
                let mut codes: Vec<_> = diagnostics.iter().map(|d| (d.severity, d.code)).collect();
                codes.sort();
                codes.dedup();
                for (severity, code) in codes {
                    let one_line = crate::cli::one_line(code);
                    if !one_line {
                        s.line(&format!("{} {}:", severity.as_str(), code.as_str()));
                    }
                    for d in diagnostics.iter().filter(|d| d.code == code && d.severity == severity) {
                        if one_line {
                            s.line(&format!("{} {}: {}", severity.as_str(), code.as_str(), d.summary()));
                        } else if code.meta().configuration {
                            s.line(&format!("  {}", diagnostic_line(d)));
                        } else {
                            s.line(&format!("  {}", crate::cli::summary_line(d)));
                            s.line(&format!("    {}", d.detail()));
                        }
                    }
                }
                let rejected = diagnostics.iter().any(Diagnostic::is_error);
                s.line(&format!("result: {}", if rejected { "invalid" } else { "valid" }));
                s.line("The configuration's diagnostics are shown without their texts, which can repeat what the file holds: run polywan check-config on this machine for the full texts.");
            }
            (ConfigFile::Unreadable(e), _) => {
                s.line(&format!("{}: {}", o.config.display(), io_cause(e)));
            }
            (ConfigFile::TooLarge(n), _) => {
                s.line(&format!(
                    "{}: the file is larger than 1 MiB ({n} bytes): it was not checked",
                    o.config.display()
                ));
            }
            (ConfigFile::Read { .. }, None) => {
                s.line("the check could not run");
            }
        }
    });

    section(&mut out, "Configuration", SECTION, r, |s| match &c.config {
        ConfigFile::Read {
            capture,
            size,
            modified,
        } => {
            s.line(&format!("path: {}", o.config.display()));
            s.line(&format!(
                "size: {size} bytes, {} lines",
                conf::line_count(&capture.bytes)
            ));
            if let Some(m) = modified {
                s.line(&format!("modified: {}", crate::events::rfc3339(*m)));
            }
            s.line(&format!("digest: {}", capture.digest));
            match c
                .status
                .as_ref()
                .ok()
                .and_then(|v| v["daemon"]["config_digest"].as_str())
            {
                Some(d) if d == capture.digest => s.line("the daemon runs this configuration"),
                Some(d) => s.line(&format!("the daemon runs a different configuration (digest {d})")),
                None => s.line("which configuration the daemon runs is unknown (its status could not be read)"),
            };
            let view = conf::text(&capture.bytes).and_then(|t| {
                let tree = conf::parse(t)?;
                conf::redacted(t, tree.get_ref(), s.r)
            });
            match view {
                Ok(text) => {
                    let lines: Vec<&str> = text.split('\n').collect();
                    let mut room = s.room().saturating_sub(160);
                    s.fixed("```toml");
                    let mut n = 0;
                    for l in &lines {
                        // Already redacted: control characters only.
                        let l = shown_config(l);
                        if l.len() + 1 > room {
                            break;
                        }
                        room -= l.len() + 1;
                        s.out.push_str(&l);
                        s.out.push('\n');
                        n += 1;
                    }
                    s.fixed("```");
                    if n < lines.len() {
                        s.fixed(&format!("({} more lines left out)", lines.len() - n));
                    }
                }
                Err(conf::Omitted::NotText { line, column }) => {
                    s.line(&format!(
                        "the contents are left out: the file is not UTF-8 text (line {line}, column {column})"
                    ));
                }
                Err(conf::Omitted::Syntax { at }) => {
                    s.line(&match at {
                        Some((l, col)) => {
                            format!("the contents are left out: the file is not valid TOML (line {l}, column {col})")
                        }
                        None => "the contents are left out: the file is not valid TOML".to_owned(),
                    });
                }
                Err(conf::Omitted::Unchecked(why)) => {
                    s.line(&format!(
                        "the contents are left out: their redaction could not be checked ({why})"
                    ));
                }
            }
        }
        ConfigFile::TooLarge(n) => {
            s.line(&format!(
                "{}: the file is larger than 1 MiB ({n} bytes): its contents are left out",
                o.config.display()
            ));
        }
        ConfigFile::Unreadable(e) => {
            s.line(&format!("{}: {}", o.config.display(), io_cause(e)));
        }
    });

    section(&mut out, "Interfaces", SECTION, r, |s| {
        let (listing, notes) = &c.interfaces;
        s.block(&crate::interfaces::text(listing));
        for n in notes {
            s.line(&format!("({n})"));
        }
    });

    section(&mut out, "Rules and routes", SECTION, r, |s| {
        s.line("policy rules:");
        s.records(&c.rules.lines, Keep::Head, "rules", 0);
        if let Some(w) = &c.rules.stopped {
            s.line(&format!("({w})"));
        }
        s.line("routes (every table but local):");
        s.records(&c.routes.lines, Keep::Head, "routes", 0);
        if let Some(w) = &c.routes.stopped {
            s.line(&format!("({w})"));
        }
    });

    section(&mut out, "nftables", SECTION, r, |s| match &c.nft {
        Ok(t) => s.block(t),
        Err(why) => {
            s.line(why);
        }
    });

    section(&mut out, "Journal", SECTION, r, |s| match &c.journal {
        Journal::Read {
            lines,
            left_out,
            warnings,
        } => {
            if !warnings.is_empty() {
                s.line(&format!(
                    "the journal could be read only in part ({} warnings; the first: {})",
                    warnings.len(),
                    warnings[0]
                ));
            }
            s.records(lines, Keep::Tail, "lines", *left_out);
        }
        Journal::Unavailable(why) => {
            s.line(why);
        }
    });

    // A section missing for lack of permission asks for sudo.
    let denied = |why: &str| why.contains("permission denied");
    sudo |= matches!(&c.config, ConfigFile::Unreadable(e) if e.kind() == std::io::ErrorKind::PermissionDenied)
        || matches!(&c.journal, Journal::Unavailable(w) if denied(w))
        || matches!(&c.journal, Journal::Read { warnings, .. } if !warnings.is_empty())
        || c.nft.as_ref().err().is_some_and(|w| denied(w))
        || c.status.as_ref().err().is_some_and(|w| denied(w));
    (out, sudo)
}

/// The configuration's lines, already redacted: control characters other
/// than tabs written out.
fn shown_config(l: &str) -> String {
    shown(l.trim_end_matches('\r'))
}

#[cfg(test)]
mod tests;
