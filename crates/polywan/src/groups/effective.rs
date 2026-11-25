//! Effective handshakes (FR-GRP-2, FR-CFG-7, design note 14 D10): whether
//! each registered service's `ExecStartPre=` list, as the system manager
//! loaded it (`ExecStartPreEx`, with the command flags as words), runs
//! PolyWAN's own binary with `attach --unit NAME` and the arguments the
//! running configuration expects, with the `+` flag (`privileged`) and
//! without the `-` flag (`ignore-failure`).
//!
//! A handshake that is missing (no drop-in, or one resetting
//! `ExecStartPre=`), shadowed (an administrator's `polywan-attach.conf` in
//! a directory before the generator's), ignored (`-`) or with wrong
//! arguments (another binary, name, `--socket` or `--fail-closed`, or
//! without `+`) is a mismatch: status `degraded` with `handshake_mismatch`,
//! a failed step of the reload that left it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::config::{Config, DEFAULT_API_SOCKET};
use crate::model::GroupKey;

/// The drop-in the generator writes for each registered service.
pub const DROP_IN: &str = "polywan-attach.conf";

/// The generator's normal output directory (systemd passes it as the first
/// argument), where its drop-ins are found.
pub const GENERATOR_DIR: &str = "/run/systemd/generator";

/// One `ExecStartPreEx` entry: the path, the argument vector (its first
/// element the program as written) and the flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exec {
    pub path: String,
    pub argv: Vec<String>,
    pub flags: Vec<String>,
}

/// What a registered service's handshake must be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expected {
    /// The name as the configuration writes it.
    pub name: String,
    /// `--socket PATH` when `api.socket` is not the default.
    pub socket: Option<PathBuf>,
    /// `--fail-closed` when a policy of its group is terminal.
    pub fail_closed: bool,
}

/// The handshake column of the status (FR-API-6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Effective,
    Missing,
    Shadowed,
    Ignored,
    WrongArguments,
}

impl State {
    pub fn word(self) -> &'static str {
        match self {
            State::Effective => "effective",
            State::Missing => "missing",
            State::Shadowed => "shadowed",
            State::Ignored => "ignored",
            State::WrongArguments => "wrong_arguments",
        }
    }

    /// What the handshake is, after "UNIT's start-up handshake".
    pub fn phrase(self) -> &'static str {
        match self {
            State::Effective => "is effective",
            State::Missing => "is missing",
            State::Shadowed => "is hidden by another drop-in",
            State::Ignored => "ignores failures (the '-' flag)",
            State::WrongArguments => "has wrong arguments",
        }
    }

    /// The finding's explanation, remedy first.
    pub fn explanation(self, unit: &str) -> String {
        match self {
            State::Effective => String::new(),
            State::Missing => format!(
                "Run systemctl daemon-reload, then restart {unit}; if that does not help, run polywan check-config (the generator writes no handshake from a configuration file it cannot parse), look for a drop-in that resets ExecStartPre= (systemctl cat {unit}), and check that PolyWAN's generator is installed (/usr/lib/systemd/system-generators/polywan-generator, from the package). Without its handshake, {unit}'s next starts are not attached before its main process, so its first connections can leave outside its group."
            ),
            State::Shadowed => format!(
                "Remove or rename /etc/systemd/system/{unit}.d/{DROP_IN} (or the drop-in of that name elsewhere), then run systemctl daemon-reload: a drop-in of the same name hides the one PolyWAN generates, so {unit} starts without PolyWAN's handshake."
            ),
            State::Ignored => format!(
                "Remove the '-' in front of PolyWAN's ExecStartPre= line of {unit} (systemctl cat {unit}), then run systemctl daemon-reload: with it, a refused handshake no longer stops the service, so a terminal policy does not hold."
            ),
            State::WrongArguments => format!(
                "Run systemctl daemon-reload, then restart {unit}; if the mismatch stays, a drop-in rewrites PolyWAN's ExecStartPre= line (systemctl cat {unit}) with another binary, name, socket or --fail-closed, or without its '+'. The handshake that systemd runs does not match the running configuration."
            ),
        }
    }
}

/// A failed step of a reload's handshakes (FR-CFG-7, FR-CFG-8): a
/// mismatch is `handshake_mismatch`; a failed `Manager.Reload()`, and a
/// failed reading of the handshakes, `apply_failed` of kind `systemd`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failed {
    Mismatch { unit: String, state: State },
    ManagerReload(String),
    Read(String),
}

/// The path of PolyWAN's own binary as the kernel reports it, without the
/// ` (deleted)` an upgrade's replaced file shows (C7: paths, never inodes).
pub fn own_binary() -> Option<String> {
    let p = std::fs::read_link("/proc/self/exe").ok()?;
    let s = p.to_str()?;
    Some(s.strip_suffix(" (deleted)").unwrap_or(s).to_owned())
}

/// The handshake each registered service of `cfg` must have (FR-GRP-2),
/// by name, and the registered services skipped as the generator's known
/// conflicts: the one derivation that the generator writes and that the
/// daemon and check-config compare with what the manager loaded.
pub fn expected(cfg: &Config) -> (BTreeMap<String, Expected>, Vec<String>) {
    let socket = (cfg.api.socket != Path::new(DEFAULT_API_SOCKET)).then(|| cfg.api.socket.clone());
    let mut out = BTreeMap::new();
    let mut skipped = Vec::new();
    for key in cfg.groups() {
        let GroupKey::Unit(name) = &key else { continue };
        if !name.ends_with(".service") {
            continue;
        }
        if super::generator::known_conflict(name) {
            skipped.push(name.clone());
            continue;
        }
        let fail_closed = cfg
            .policies
            .iter()
            .any(|p| p.group().as_ref() == Some(&key) && cfg.terminal(p));
        out.insert(
            name.clone(),
            Expected {
                name: name.clone(),
                socket: socket.clone(),
                fail_closed,
            },
        );
    }
    (out, skipped)
}

/// The handshakes read from a file that is TOML but not a valid
/// configuration (FR-GRP-2, 19h A2), so that a rejected edit followed by a
/// manager reload or a boot keeps a terminal service's start block. Every
/// `[[policy]]` table whose `unit` names a service registers it,
/// whatever else the file holds; `--fail-closed` when one of its tables is
/// terminal by its own keys and validation's defaults, as
/// [`Config::terminal`] decides, or when that cannot be read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Salvaged {
    pub expected: BTreeMap<String, Expected>,
    /// The registered services skipped as the generator's known conflicts.
    pub skipped: Vec<String>,
    /// The services whose policy's class could not be read.
    pub unreadable: Vec<String>,
    /// `api.socket` is set but cannot be read (the default is used).
    pub socket_unreadable: bool,
}

pub fn salvaged(root: &toml::Table) -> Salvaged {
    use toml::Value;
    let mut out = Salvaged::default();
    let socket = match root.get("api") {
        None => None,
        Some(Value::Table(a)) => match a.get("socket") {
            None => None,
            Some(Value::String(s)) if crate::config::check_socket_path(Path::new(s)).is_ok() => {
                (Path::new(s) != Path::new(DEFAULT_API_SOCKET)).then(|| PathBuf::from(s))
            }
            Some(_) => {
                out.socket_unreadable = true;
                None
            }
        },
        // An `api` that is not a table: its socket cannot be read.
        Some(_) => {
            out.socket_unreadable = true;
            None
        }
    };
    let tables = |key: &str| -> Vec<&toml::Table> {
        root.get(key)
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_table).collect())
            .unwrap_or_default()
    };
    let strategies = tables("strategy");
    for p in tables("policy") {
        let Some(Value::String(name)) = p.get("unit") else {
            continue;
        };
        if !name.ends_with(".service") || crate::config::check_unit(name).is_err() {
            continue;
        }
        if super::generator::known_conflict(name) {
            if !out.skipped.contains(name) {
                out.skipped.push(name.clone());
            }
            continue;
        }
        let class = terminal_by_keys(p, &strategies);
        let e = out.expected.entry(name.clone()).or_insert_with(|| Expected {
            name: name.clone(),
            socket: socket.clone(),
            fail_closed: false,
        });
        e.fail_closed |= class.unwrap_or(true);
        if class.is_none() && !out.unreadable.contains(name) {
            out.unreadable.push(name.clone());
        }
    }
    out
}

/// Whether a policy table is terminal (§2, FR-CFG-14) by its own keys,
/// with validation's defaults (`fallback = "balance"`, `last_resort =
/// "default"`); `None` when that cannot be read: both or neither of
/// `uplink` and `strategy`, a word that is not one, a strategy missing or
/// defined more than once.
fn terminal_by_keys(p: &toml::Table, strategies: &[&toml::Table]) -> Option<bool> {
    use toml::Value;
    let word = |v: Option<&Value>, falls: &str, terminal: &[&str]| match v {
        None => Some(false),
        Some(Value::String(w)) if w == falls => Some(false),
        Some(Value::String(w)) if terminal.contains(&w.as_str()) => Some(true),
        Some(_) => None,
    };
    match (p.get("uplink"), p.get("strategy")) {
        (Some(Value::String(_)), None) => word(p.get("fallback"), "balance", &["block"]),
        (None, Some(Value::String(name))) => {
            let named: Vec<_> = strategies
                .iter()
                .filter(|s| s.get("name").and_then(Value::as_str) == Some(name))
                .collect();
            let [s] = named.as_slice() else { return None };
            word(s.get("last_resort"), "default", &["block", "ready"])
        }
        _ => None,
    }
}

/// The argument vector the generator writes after the binary (FR-GRP-2).
pub fn arguments(e: &Expected) -> Vec<String> {
    let mut v = vec!["attach".to_owned(), "--unit".to_owned(), e.name.clone()];
    if let Some(s) = &e.socket {
        v.push("--socket".to_owned());
        v.push(s.display().to_string());
    }
    if e.fail_closed {
        v.push("--fail-closed".to_owned());
    }
    v
}

/// Whether an entry is PolyWAN's handshake at all (any binary, any name).
fn is_handshake(x: &Exec) -> bool {
    x.argv.get(1).is_some_and(|a| a == "attach") && x.argv.iter().any(|a| a == "--unit")
}

/// Classifies a registered service's handshake from its `ExecStartPreEx`
/// entries and its `DropInPaths`, `binary` being PolyWAN's own.
pub fn classify(entries: &[Exec], drop_ins: &[String], binary: &str, e: &Expected) -> State {
    let want = arguments(e);
    let mut best: Option<State> = None;
    for x in entries.iter().filter(|x| is_handshake(x)) {
        let state = if x.path != binary || x.argv[1..] != want[..] {
            State::WrongArguments
        } else if x.flags.iter().any(|f| f == "ignore-failure") {
            State::Ignored
        } else if !x.flags.iter().any(|f| f == "privileged") {
            State::WrongArguments
        } else {
            State::Effective
        };
        best = Some(best.map_or(state, |b| b.min(state)));
    }
    best.unwrap_or_else(|| {
        let shadowing = drop_ins.iter().any(|d| {
            Path::new(d).file_name().is_some_and(|n| n == DROP_IN) && !Path::new(d).starts_with(GENERATOR_DIR)
        });
        if shadowing { State::Shadowed } else { State::Missing }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BIN: &str = "/usr/bin/polywan";

    fn exec(path: &str, args: &[&str], flags: &[&str]) -> Exec {
        let mut argv = vec![path.to_owned()];
        argv.extend(args.iter().map(|s| (*s).to_owned()));
        Exec {
            path: path.into(),
            argv,
            flags: flags.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn expected(fail_closed: bool, socket: Option<&str>) -> Expected {
        Expected {
            name: "a.service".into(),
            socket: socket.map(PathBuf::from),
            fail_closed,
        }
    }

    #[test]
    fn fr_grp_2_effective_handshakes_and_their_mismatches() {
        let e = expected(true, None);
        let good = exec(
            BIN,
            &["attach", "--unit", "a.service", "--fail-closed"],
            &["privileged"],
        );
        let generated = [format!("{GENERATOR_DIR}/a.service.d/{DROP_IN}")];
        assert_eq!(
            classify(std::slice::from_ref(&good), &generated, BIN, &e),
            State::Effective
        );
        // Another command before it changes nothing.
        let other = exec("/bin/true", &[], &[]);
        assert_eq!(
            classify(&[other.clone(), good.clone()], &generated, BIN, &e),
            State::Effective
        );
        // `-` added, `+` dropped.
        let minus = exec(
            BIN,
            &["attach", "--unit", "a.service", "--fail-closed"],
            &["privileged", "ignore-failure"],
        );
        assert_eq!(classify(&[minus], &generated, BIN, &e), State::Ignored);
        let plain = exec(BIN, &["attach", "--unit", "a.service", "--fail-closed"], &[]);
        assert_eq!(classify(&[plain], &generated, BIN, &e), State::WrongArguments);
        // The generated --fail-closed disagreeing with the configuration,
        // both ways; another socket; another binary; another name.
        assert_eq!(
            classify(std::slice::from_ref(&good), &generated, BIN, &expected(false, None)),
            State::WrongArguments
        );
        let open = exec(BIN, &["attach", "--unit", "a.service"], &["privileged"]);
        assert_eq!(
            classify(std::slice::from_ref(&open), &generated, BIN, &e),
            State::WrongArguments
        );
        assert_eq!(
            classify(
                std::slice::from_ref(&open),
                &generated,
                BIN,
                &expected(false, Some("/run/x.sock"))
            ),
            State::WrongArguments
        );
        let socket = exec(
            BIN,
            &["attach", "--unit", "a.service", "--socket", "/run/x.sock"],
            &["privileged"],
        );
        assert_eq!(
            classify(&[socket], &generated, BIN, &expected(false, Some("/run/x.sock"))),
            State::Effective
        );
        assert_eq!(
            classify(std::slice::from_ref(&good), &generated, "/opt/polywan", &e),
            State::WrongArguments
        );
        let alias = exec(
            BIN,
            &["attach", "--unit", "b.service", "--fail-closed"],
            &["privileged"],
        );
        assert_eq!(classify(&[alias], &generated, BIN, &e), State::WrongArguments);
        // None: shadowed by an administrator's drop-in of the same name,
        // otherwise missing (also with only another command).
        let shadow = ["/etc/systemd/system/a.service.d/polywan-attach.conf".to_owned()];
        assert_eq!(
            classify(std::slice::from_ref(&other), &shadow, BIN, &e),
            State::Shadowed
        );
        assert_eq!(classify(&[other], &generated, BIN, &e), State::Missing);
        assert_eq!(classify(&[], &[], BIN, &e), State::Missing);
    }

    #[test]
    fn the_generated_arguments() {
        assert_eq!(
            arguments(&expected(true, Some("/run/p.sock"))),
            [
                "attach",
                "--unit",
                "a.service",
                "--socket",
                "/run/p.sock",
                "--fail-closed"
            ]
        );
    }
}
