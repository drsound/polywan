//! Build-time tools: the man page and the shell completions of the
//! packages (DIST-1), generated from the command line definitions so that
//! they cannot drift from the CLI, and the third-party notices. Never part
//! of a release binary.

#![forbid(unsafe_code)]

mod licenses;
mod schema;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::{Arg, ArgAction, CommandFactory, Parser};
use clap_complete::Shell;
use polywan::args::Cli;
use roff::{Roff, bold, italic, roman};

#[derive(Parser)]
enum Task {
    /// Write polywan.8 into DIR.
    Man { dir: PathBuf },
    /// Write the bash, zsh and fish completions into DIR.
    Completions { dir: PathBuf },
    /// Write the third-party notices of the release binaries into DIR.
    Licenses { dir: PathBuf },
    /// Generate the JSON Schema of the API into docs/api/schema.json and
    /// check it (§14.4); with --check, also fail if the committed one
    /// differs.
    Schema {
        #[arg(long)]
        check: bool,
    },
}

fn main() -> anyhow::Result<()> {
    match Task::parse() {
        Task::Man { dir } => write(&dir, "polywan.8", man_page().as_bytes()),
        Task::Completions { dir } => {
            for (shell, name) in [
                (Shell::Bash, "polywan"),
                (Shell::Zsh, "_polywan"),
                (Shell::Fish, "polywan.fish"),
            ] {
                let mut out = Vec::new();
                clap_complete::generate(shell, &mut Cli::command(), "polywan", &mut out);
                write(&dir, name, &out)?;
            }
            Ok(())
        }
        Task::Licenses { dir } => licenses::write(&dir),
        Task::Schema { check } => schema::run(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."), check),
    }
}

fn write(dir: &Path, name: &str, content: &[u8]) -> anyhow::Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("{}", dir.display()))?;
    let path = dir.join(name);
    fs::write(&path, content).with_context(|| format!("{}", path.display()))
}

/// polywan(8): one page with every command (SPEC.md §9).
fn man_page() -> String {
    let mut cmd = Cli::command();
    cmd.build();
    let version = cmd.get_version().unwrap_or_default().to_owned();
    let commands: Vec<_> = cmd
        .get_subcommands()
        .filter(|c| !c.is_hide_set() && c.get_name() != "help")
        .collect();
    let mut r = Roff::new();
    r.control(
        "TH",
        [
            "POLYWAN",
            "8",
            &date(),
            &format!("polywan {version}"),
            "System Administration",
        ],
    );

    r.control("SH", ["NAME"]);
    r.text([roman(format!("polywan - {}", cmd.get_about().unwrap_or_default()))]);

    r.control("SH", ["SYNOPSIS"]);
    for (i, c) in commands.iter().enumerate() {
        if i > 0 {
            r.control("br", []);
        }
        r.text(synopsis(c));
    }

    r.control("SH", ["DESCRIPTION"]);
    for p in DESCRIPTION {
        paragraph(&mut r, p);
    }

    r.control("SH", ["COMMANDS"]);
    for c in &commands {
        r.control("SS", [c.get_name()]);
        r.text(synopsis(c));
        let about = c.get_long_about().or_else(|| c.get_about());
        if let Some(about) = about {
            r.control("PP", []);
            r.text([roman(sentence(&about.to_string()))]);
        }
        for a in visible(c) {
            r.control("TP", []);
            r.text(argument(a));
            let help = a.get_long_help().or_else(|| a.get_help());
            let mut help = sentence(&help.map(|h| h.to_string()).unwrap_or_default());
            let defaults: Vec<_> = a.get_default_values().iter().map(|v| v.to_string_lossy()).collect();
            if !defaults.is_empty() && takes_value(a) {
                help += &format!(" Default: {}.", defaults.join(", "));
            }
            r.text([roman(help)]);
        }
    }

    for (section, items) in SECTIONS {
        r.control("SH", [*section]);
        for (term, text) in *items {
            r.control("TP", []);
            r.text([bold(*term)]);
            r.text([roman(*text)]);
        }
    }

    r.control("SH", ["SEE ALSO"]);
    r.text([roman(SEE_ALSO)]);
    r.render()
}

/// clap drops the final period of a doc comment.
fn sentence(text: &str) -> String {
    match text.chars().last() {
        Some(c) if c.is_alphanumeric() || c == ')' => format!("{text}."),
        _ => text.to_owned(),
    }
}

/// The page's date: SOURCE_DATE_EPOCH for reproducible package builds,
/// the current time otherwise.
fn date() -> String {
    let t = match std::env::var("SOURCE_DATE_EPOCH").ok().and_then(|s| s.parse().ok()) {
        Some(secs) => std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs),
        None => std::time::SystemTime::now(),
    };
    polywan::events::rfc3339(t)[..10].to_owned()
}

fn paragraph(r: &mut Roff, text: &str) {
    r.control("PP", []);
    r.text([roman(text)]);
}

fn visible(c: &clap::Command) -> impl Iterator<Item = &Arg> {
    c.get_arguments().filter(|a| !a.is_hide_set() && a.get_id() != "help")
}

fn takes_value(a: &Arg) -> bool {
    matches!(a.get_action(), ArgAction::Set | ArgAction::Append)
}

/// `--config PATH` or `NAME`.
fn argument(a: &Arg) -> Vec<roff::Inline> {
    let value = a
        .get_value_names()
        .map(|v| v.join(" "))
        .unwrap_or_else(|| a.get_id().as_str().to_uppercase());
    match a.get_long() {
        Some(long) if takes_value(a) => vec![bold(format!("--{long}")), roman(" "), italic(value)],
        Some(long) => vec![bold(format!("--{long}"))],
        None => vec![italic(value)],
    }
}

/// `polywan run [--config PATH] [--dry-run] [--reset-state]`.
fn synopsis(c: &clap::Command) -> Vec<roff::Inline> {
    let mut line = vec![bold(format!("polywan {}", c.get_name()))];
    for a in visible(c) {
        line.push(roman(" "));
        if a.is_required_set() {
            line.extend(argument(a));
        } else {
            line.push(roman("["));
            line.extend(argument(a));
            line.push(roman("]"));
        }
    }
    line
}

const DESCRIPTION: &[&str] = &[
    "PolyWAN routes a Linux machine's connections over several internet uplinks: a router's, with internal networks (downlinks), or a single machine's, such as a laptop (host mode). It balances new outgoing connections across the healthy uplinks of the best tier with the kernel's hash-based multipath routing, pins tracked connections to their selected path with connection marks and policy routing, and answers inbound connections through the uplink they arrived on. UDP recovery can end eligible flows on a failed line so their next packet is routed again. It probes the internet through every uplink, for IPv4 and IPv6 independently. Policies route selected traffic, forwarded or the machine's own (by user, service, program or application), through chosen uplinks; declared WireGuard and Tailscale overlays can carry it, and the optional kill switch keeps it from leaving outside them. Uplinks may use static, DHCP, SLAAC or PPP addressing; PolyWAN discovers their addresses and gateways and coexists with the default routes of the operating system.",
    "The daemon (polywan run) manages routing rules and routes in its own ranges, the sysctls it needs, and, in the managed firewall mode, its own nftables table. It normally runs as the systemd service polywan.service, which waits for its readiness and reloads it with systemctl reload polywan. The configuration is /etc/polywan/config.toml; the packages install a commented example, which polywan generate-config also prints.",
    "The other commands talk to the running daemon through its control and status sockets, or work without it. status and events use the status socket, readable by every local user unless api.status_group restricts it; drain, undrain, portal-login, reload, notify-test, forget, reset-udp-flows, launch and attach --pid use the control socket, which root and the members of the polywan group (api.group) can use: membership of that group grants full control. attach --unit is the start-up handshake that systemd runs, as root, for each registered service. The commands never read the configuration to find a socket; --socket selects another path.",
];

const SECTIONS: &[(&str, &[(&str, &str)])] = &[
    (
        "FILES",
        &[
            (
                "/etc/polywan/config.toml",
                "The configuration, owned by root and writable by no one else.",
            ),
            (
                "/usr/share/doc/polywan/examples/config.toml",
                "The commented example configuration, the text of polywan generate-config.",
            ),
            (
                "/var/lib/polywan",
                "The state directory (state_dir): the manifest of the installed artifacts and of the numbers given to uplinks, overlays, selections and groups, the drain state, the health checkpoint, and the records the daemon keeps across restarts (the DNS bootstrap window, the overlays, the attached groups) and the email state; mode 0700.",
            ),
            (
                "/run/polywan/api.sock",
                "The control socket (api.socket), owned by root and the polywan group, mode 0660.",
            ),
            (
                "/run/polywan/status.sock",
                "The status socket (api.status_socket), mode 0666, or 0660 with api.status_group.",
            ),
            (
                "/run/polywan/sockets.json",
                "The record of the sockets PolyWAN published, which tells it which socket files are its own.",
            ),
            (
                "/run/polywan/lock",
                "The instance lock, held by polywan run and by cleanup, notify-test --offline, forget without a running daemon, and remove-offload.",
            ),
        ],
    ),
    (
        "ENVIRONMENT",
        &[
            (
                "POLYWAN_LOG",
                "The log level: error, warn, info (the default), debug or trace. Logs go to standard error.",
            ),
            (
                "NOTIFY_SOCKET",
                "Set by systemd: the daemon reports READY=1 once its control and status sockets are open and its first reconciliation attempt has completed or reported a failure, STATUS= with a one-line summary, and STOPPING=1 at shutdown; never with --dry-run.",
            ),
            (
                "WATCHDOG_USEC",
                "Set by systemd with WatchdogSec= (30 s in the packaged unit): the daemon sends WATCHDOG=1 through NOTIFY_SOCKET while it works normally, and systemd restarts it when the keep-alives stop; see the installation guide.",
            ),
        ],
    ),
    (
        "SIGNALS",
        &[
            ("SIGHUP", "Reload the configuration, like polywan reload."),
            (
                "SIGTERM, SIGINT",
                "Stop the daemon. With routing.on_shutdown = \"keep\" (the default) the routing stays in place; with \"cleanup\" every artifact is removed first.",
            ),
        ],
    ),
    (
        "EXIT STATUS",
        &[
            (
                "0",
                "Success; for status, the status was retrieved, also while the daemon is degraded.",
            ),
            ("1", "Failure."),
            ("2", "A usage error."),
            (
                "78",
                "polywan run only: the configuration refused startup. It cannot be read, parsed or validated; a configured path fails the ownership and permission checks; a configured account is absent or prohibited; it conflicts with the structural settings recorded in the manifest; it has local policies that need groups while groups are unavailable; the state directory holds a manifest this release does not recognise, or PolyWAN's objects exist without a manifest; or a socket path is occupied by something PolyWAN cannot identify as its own. The service does not restart after this status.",
            ),
            (
                "126, 127",
                "polywan launch only: PolyWAN accepted the launch, but PROGRAM cannot be run (126) or is not found (127).",
            ),
        ],
    ),
];

const SEE_ALSO: &str = "nft(8), ip-rule(8), ip-route(8), systemctl(1), systemd.service(5), msmtp(1). The documentation: https://github.com/drsound/polywan/tree/main/docs";
