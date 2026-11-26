//! The systemd generator (FR-GRP-2, DIST-1, design note 14 D11): PolyWAN's
//! binary run as `polywan-generator`. It reads the configuration at the
//! default path (FR-CFG-7), with the file's own trust (FR-CFG-5; no
//! netlink, state directory, configured program or IPC), and writes into the normal output
//! directory systemd gives it, for each registered service, a drop-in
//! `NAME.d/polywan-attach.conf` with `After=polywan.service` and the
//! start-up handshake `ExecStartPre=+BINARY attach --unit NAME`, NAME as
//! the configuration writes it (a `\` doubled, so that systemd passes it
//! unchanged), BINARY the executable it runs from as the kernel reports it,
//! with `--socket PATH` when `api.socket` is not the default and
//! `--fail-closed` when a policy of the service's group is terminal.
//!
//! It writes nothing without `/etc/polywan` or the file, nothing when the
//! file is untrusted or is not TOML (then it says why in the kernel log:
//! the journal may not run yet); from a file that is TOML but not a valid
//! configuration it writes the handshakes it can read (19h A2, logged the
//! same way); and nothing for the services of the known
//! ordering conflicts with `polywan.service`, whose handshake would wait
//! for PolyWAN's own start. It never adds `Wants=`, `Requires=` or
//! `PartOf=`: PolyWAN never starts or restarts a unit.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use std::collections::BTreeMap;

use super::effective::{self, DROP_IN};
use crate::config::DEFAULT_PATH;

/// The file name `main` dispatches on.
pub const NAME: &str = "polywan-generator";

/// The services ordered before `polywan.service`, directly or as usually
/// ordered before `network.target`, and the message bus's own units, which
/// the daemon needs to answer: no handshake for them (FR-GRP-2).
pub const KNOWN_CONFLICTS: &[&str] = &[
    "nftables.service",
    "systemd-networkd.service",
    "NetworkManager.service",
    "systemd-resolved.service",
    "dbus.service",
    "dbus-broker.service",
];

/// Whether `name` is one of [`KNOWN_CONFLICTS`] (the message bus's socket
/// unit is not a service and cannot be registered).
pub fn known_conflict(name: &str) -> bool {
    KNOWN_CONFLICTS.contains(&name)
}

/// One word of a command line as systemd reads it from a unit file: `\`,
/// quotes, `%` (specifiers) and `$` (variables) escaped, control
/// characters as `\xNN` (a line break would end the setting), quoted when
/// it holds white space. A unit name holds no character but `\` that needs
/// it.
pub fn exec_word(s: &str) -> String {
    let mut w = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => w.push_str("\\\\"),
            '"' => w.push_str("\\\""),
            '\'' => w.push_str("\\'"),
            '%' => w.push_str("%%"),
            '$' => w.push_str("$$"),
            c if c.is_ascii_control() => {
                let _ = write!(w, "\\x{:02x}", u32::from(c));
            }
            c => w.push(c),
        }
    }
    if s.chars().any(char::is_whitespace) || s.is_empty() {
        format!("\"{w}\"")
    } else {
        w
    }
}

/// What the generator reads from the configuration (FR-GRP-2): the
/// handshakes, the registered services skipped as known conflicts and,
/// for a file that is TOML but not valid, its first error and what the
/// reading could not establish.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reading {
    pub expected: BTreeMap<String, effective::Expected>,
    pub skipped: Vec<String>,
    /// The first error of a file PolyWAN refuses, read anyway.
    pub invalid: Option<String>,
    pub unreadable: Vec<String>,
    pub socket_unreadable: bool,
}

/// The generator's reading of the file at `path`, which the daemon shares
/// to answer a handshake for a service registered on disk: only the file's
/// own trust (FR-CFG-5's ownership of the file and its directories), since
/// the generator uses neither the state directory nor a configured program
/// (19h A2); a valid configuration as validated, one that is TOML but not
/// valid by [`effective::salvaged`]; an error otherwise.
pub fn read(path: &Path) -> Result<Reading, String> {
    let trust = crate::checks::ownership(path, "configuration");
    if let Some(e) = trust.errors().first() {
        return Err(e.to_string());
    }
    let capture = capture(path)?;
    let diagnostics = match crate::config::check(&capture) {
        Ok(c) => {
            let (expected, skipped) = effective::expected(&c.config);
            return Ok(Reading {
                expected,
                skipped,
                ..Reading::default()
            });
        }
        Err(d) => d,
    };
    let first = diagnostics.first().map(ToString::to_string).unwrap_or_default();
    let tree = std::str::from_utf8(&capture.bytes)
        .ok()
        .and_then(|t| t.parse::<toml::Table>().ok())
        .ok_or_else(|| format!("{} cannot be read ({first})", path.display()))?;
    let s = effective::salvaged(&tree);
    Ok(Reading {
        expected: s.expected,
        skipped: s.skipped,
        invalid: Some(first),
        unreadable: s.unreadable,
        socket_unreadable: s.socket_unreadable,
    })
}

/// The largest configuration the generator reads: it runs at every boot
/// and `systemctl daemon-reload`, so it never waits on a special file nor
/// reads without bound (Codex 19h-I5).
pub const MAX_CONFIG: u64 = 1 << 20;

/// The file's bytes, read once: a regular file of at most [`MAX_CONFIG`]
/// bytes, opened without blocking.
fn capture(path: &Path) -> Result<crate::config::Capture, String> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let unreadable = |e: &dyn std::fmt::Display| format!("{} cannot be read: {e}", path.display());
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOCTTY)
        .open(path)
        .map_err(|e| unreadable(&e))?;
    let m = f.metadata().map_err(|e| unreadable(&e))?;
    if !m.is_file() {
        return Err(unreadable(&"it is not a regular file"));
    }
    if m.len() > MAX_CONFIG {
        return Err(unreadable(&format!("it is larger than {MAX_CONFIG} bytes")));
    }
    let mut bytes = Vec::new();
    f.take(MAX_CONFIG + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| unreadable(&e))?;
    if bytes.len() as u64 > MAX_CONFIG {
        return Err(unreadable(&format!("it is larger than {MAX_CONFIG} bytes")));
    }
    let digest = crate::config::digest(&bytes);
    Ok(crate::config::Capture { bytes, digest })
}

/// The drop-ins of the handshakes `expected`: (service, contents).
pub fn drop_ins(
    expected: &BTreeMap<String, effective::Expected>,
    binary: &str,
    invalid: bool,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, expected) in expected {
        let mut line = format!("ExecStartPre=+{}", exec_word(binary));
        for a in effective::arguments(expected) {
            let _ = write!(line, " {}", exec_word(&a));
        }
        let note = if invalid {
            "# Read from a file PolyWAN refuses (polywan check-config says why).\n"
        } else {
            ""
        };
        let text = format!(
            "# Generated by {NAME} from {DEFAULT_PATH}: PolyWAN's start-up handshake for a\n# service a local policy selects with unit =. Do not edit: the next\n# systemctl daemon-reload writes it again from the configuration (see\n# \"Services and slices\" in PolyWAN's documentation).\n{note}[Unit]\nAfter=polywan.service\n\n[Service]\n{line}\n"
        );
        out.push((name.clone(), text));
    }
    out
}

/// At most eight names, then their count.
fn few(names: &[String]) -> String {
    match names.len() {
        n if n <= 8 => names.join(", "),
        n => format!("{} and {} more", names[..8].join(", "), n - 8),
    }
}

/// A line in the kernel log at warning level (`/dev/kmsg`), cut to fit
/// one record: the kernel refuses a longer write whole (Mythos I5).
fn kmsg(message: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open("/dev/kmsg") {
        let _ = f.write_all(kmsg_line(message).as_bytes());
    }
}

/// The record [`kmsg`] writes: at most [`KMSG_BYTES`], cut at a character.
fn kmsg_line(message: &str) -> String {
    let mut line = format!("<4>{NAME}: {message}");
    if line.len() > KMSG_BYTES {
        let mut end = KMSG_BYTES - "…".len();
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line.truncate(end);
        line.push('…');
    }
    line.push('\n');
    line
}

/// The longest kernel log record written, below the kernel's limit of
/// about 1 KiB per write (`LOG_LINE_MAX`).
const KMSG_BYTES: usize = 900;

/// The configuration the generator reads: the default path (a test hook
/// names another).
pub fn config_path() -> PathBuf {
    crate::test_hooks::generator_config().unwrap_or_else(|| PathBuf::from(DEFAULT_PATH))
}

/// The generator's run: `args` are systemd's three output directories;
/// the drop-ins go into the first. Never fails the manager's reload: every
/// problem is logged and the generator exits with 0.
pub fn run(args: &[String]) {
    if let Err(e) = generate(args, &config_path()) {
        kmsg(&e);
    }
}

fn generate(args: &[String], path: &Path) -> Result<(), String> {
    let Some(dir) = args.first().map(PathBuf::from) else {
        return Err("no output directory given (systemd runs it with three)".into());
    };
    // No /etc/polywan, or no file: nothing, silently.
    if !path.parent().is_some_and(Path::exists) || std::fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    let r = read(path).map_err(|e| {
        format!(
            "{e}: no handshake written, so registered services start without one, also those a terminal policy should keep from starting without PolyWAN. Run polywan check-config."
        )
    })?;
    let binary = effective::own_binary().ok_or("the path of its own executable cannot be read")?;
    if let Some(error) = &r.invalid {
        let names: Vec<String> = r
            .expected
            .values()
            .map(|e| {
                if e.fail_closed {
                    format!("{} (start blocked without PolyWAN)", e.name)
                } else {
                    e.name.clone()
                }
            })
            .collect();
        let mut m = format!(
            "{} is not a valid configuration ({error}), so PolyWAN will not start or reload with it. Handshakes written for the services it names: {}.",
            path.display(),
            if names.is_empty() {
                "none".to_owned()
            } else {
                few(&names)
            }
        );
        if !r.unreadable.is_empty() {
            let _ = write!(
                m,
                " The policy of {} cannot be read, so its start is blocked without PolyWAN.",
                few(&r.unreadable)
            );
        }
        if r.socket_unreadable {
            m.push_str(" api.socket cannot be read: the handshakes use the default socket.");
        }
        m.push_str(" Run polywan check-config.");
        kmsg(&m);
    }
    let files = drop_ins(&r.expected, &binary, r.invalid.is_some());
    for name in r.skipped {
        kmsg(&format!(
            "no handshake for {name}: polywan.service starts after it, so its handshake would wait for PolyWAN's own start (check-config explains the alternative)"
        ));
    }
    let mut failed = Vec::new();
    for (name, text) in files {
        let d = dir.join(format!("{name}.d"));
        if let Err(e) = std::fs::create_dir_all(&d).and_then(|()| std::fs::write(d.join(DROP_IN), text)) {
            failed.push(format!("{}: {e}", d.display()));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("writing the drop-ins: {}", failed.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    /// Mythos I5: a long diagnostic still fits one kernel log record.
    #[test]
    fn kernel_log_lines_fit_one_record() {
        let line = super::kmsg_line(&"é".repeat(2000));
        assert!(line.len() <= super::KMSG_BYTES + 1, "{}", line.len());
        assert!(line.ends_with("…\n") && line.starts_with("<4>"));
        assert_eq!(super::kmsg_line("short"), format!("<4>{}: short\n", super::NAME));
    }

    use super::*;

    #[test]
    fn exec_words_reach_systemd_unchanged() {
        assert_eq!(exec_word("a.service"), "a.service");
        assert_eq!(exec_word(r"foo\x2dbar.service"), r"foo\\x2dbar.service");
        assert_eq!(exec_word("/run/my sock"), "\"/run/my sock\"");
        assert_eq!(exec_word("a%b$c"), "a%%b$$c");
        assert_eq!(exec_word("/run/a\nb"), "\"/run/a\\x0ab\"");
    }

    const VALID: &str = r#"
[[downlink]]
interface = "lan"
[[uplink]]
name = "a"
interface = "wana"
[uplink.ipv4]
[[uplink]]
name = "b"
interface = "wanb"
[uplink.ipv4]
[[strategy]]
name = "s"
tiers = [["a"], ["b"]]
last_resort = "block"
[[strategy]]
name = "t"
tiers = [["a", "b"]]
[[policy]]
name = "web"
scope = "local"
unit = "nginx.service"
uplink = "a"
[[policy]]
name = "backup"
scope = "local"
unit = "backup.service"
strategy = "s"
[[policy]]
name = "db"
scope = "local"
unit = "db.service"
uplink = "b"
fallback = "block"
[[policy]]
name = "mail"
scope = "local"
unit = "mail.service"
strategy = "t"
[[policy]]
name = "resolver"
scope = "local"
unit = "systemd-resolved.service"
uplink = "a"
[[policy]]
name = "slice"
scope = "local"
unit = "batch.slice"
uplink = "a"
fallback = "block"
"#;

    fn salvage(text: &str) -> effective::Salvaged {
        effective::salvaged(&text.parse::<toml::Table>().unwrap())
    }

    #[test]
    fn fr_grp_2_a_valid_file_reads_the_same_either_way() {
        for text in [
            VALID.to_owned(),
            format!("[api]\nsocket = \"/run/other.sock\"\n{VALID}"),
        ] {
            let cfg = crate::config::parse(&text).unwrap();
            let (expected, skipped) = effective::expected(&cfg);
            let s = salvage(&text);
            assert_eq!((&s.expected, &s.skipped), (&expected, &skipped), "{text}");
            assert!(s.unreadable.is_empty() && !s.socket_unreadable);
        }
        let s = salvage(VALID);
        let closed: Vec<_> = s
            .expected
            .values()
            .filter(|e| e.fail_closed)
            .map(|e| e.name.as_str())
            .collect();
        assert_eq!(
            closed,
            ["backup.service", "db.service"],
            "terminal by fallback and by last_resort"
        );
        assert_eq!(s.skipped, ["systemd-resolved.service"]);
    }

    #[test]
    fn fr_grp_2_a_file_polywan_refuses_still_gives_its_handshakes() {
        // An unknown key, a wrong value: PolyWAN refuses the file.
        let text = VALID.replace("[[policy]]\nname = \"web\"", "[[policy]]\nname = \"web\"\nuplnk = 3");
        assert!(crate::config::parse(&text).is_err());
        let valid = salvage(VALID);
        assert_eq!(salvage(&text).expected, valid.expected, "as the valid file");
        let text = VALID.replace("fallback = \"block\"", "fallback = \"blok\"");
        let s = salvage(&text);
        assert!(
            s.expected["db.service"].fail_closed,
            "a class that cannot be read blocks"
        );
        assert_eq!(s.unreadable, ["db.service"]);
        let text = VALID.replace("strategy = \"t\"", "strategy = \"missing\"");
        assert!(salvage(&text).expected["mail.service"].fail_closed);
        let s = salvage(&format!("[api]\nsocket = \"relative.sock\"\n{VALID}"));
        assert!(s.socket_unreadable);
        assert!(s.expected.values().all(|e| e.socket.is_none()), "the default socket");
        let s = salvage(&format!("api = \"/run/other.sock\"\n{VALID}"));
        assert!(
            s.socket_unreadable && s.expected.values().all(|e| e.socket.is_none()),
            "an api that is not a table"
        );
        // A unit that is not a service, or not a unit name, registers nothing.
        let s = salvage("[[policy]]\nunit = \"a/b.service\"\n[[policy]]\nunit = \"x.slice\"\n[[policy]]\nunit = 3\n");
        assert!(s.expected.is_empty());
    }

    #[test]
    fn known_conflicts_have_no_handshake() {
        for n in [
            "systemd-resolved.service",
            "dbus.service",
            "dbus-broker.service",
            "nftables.service",
        ] {
            assert!(known_conflict(n));
        }
        assert!(!known_conflict("nginx.service"));
    }
}
