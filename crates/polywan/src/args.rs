//! The command line of SPEC.md §9, also read by the man page and shell
//! completion generator (`xtask`).

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::{config, state};

/// `polywan --version`; a build with the test hooks says so, which the
/// release workflow checks (they are never released).
#[cfg(not(feature = "test-hooks"))]
const VERSION: &str = env!("CARGO_PKG_VERSION");
#[cfg(feature = "test-hooks")]
const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (test hooks)");

/// The version `--version` prints (the diagnostic report shows it too).
pub fn version() -> &'static str {
    VERSION
}

#[derive(Parser)]
#[command(
    name = "polywan",
    version = VERSION,
    about = "Multi-uplink policy routing daemon for Linux routers"
)]
pub struct Cli {
    /// Instance lock (tests run several daemons on one host).
    #[arg(long, global = true, hide = true, default_value = state::LOCK_PATH)]
    pub lock: PathBuf,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Run the daemon in the foreground.
    Run {
        /// The configuration file.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_PATH)]
        config: PathBuf,
        /// Compute and log every artifact change without applying it, then exit.
        #[arg(long)]
        dry_run: bool,
        /// Discard the drain state and health checkpoints, and a corrupt or
        /// unknown-version manifest (never a valid one).
        #[arg(long)]
        reset_state: bool,
    },
    /// Validate the configuration and, without --offline, the system prerequisites.
    CheckConfig {
        /// The configuration file.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_PATH)]
        config: PathBuf,
        /// Only validate the file: syntax and values, without ownership
        /// checks, the state directory or the system.
        #[arg(long)]
        offline: bool,
        /// Print the result as one JSON object.
        #[arg(long)]
        json: bool,
    },
    /// Print the commented example configuration that the packages install.
    GenerateConfig,
    /// List the machine's network interfaces, with the line that
    /// identifies each in the configuration (read-only, no daemon needed).
    Interfaces {
        /// Print the listing as one JSON object.
        #[arg(long)]
        json: bool,
        /// The configuration read for the roles.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_PATH, hide = true)]
        config: PathBuf,
    },
    /// List the applications running in the users' sessions, with the id
    /// to write as `application` (read-only, no daemon needed).
    Applications {
        /// Print the listing as one JSON object.
        #[arg(long)]
        json: bool,
        /// The status socket asked for the groups attached.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_STATUS_SOCKET, hide = true)]
        socket: PathBuf,
    },
    /// Print the nftables ruleset that the managed firewall mode installs.
    ExportNft {
        /// The configuration file.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Remove every PolyWAN artifact listed in the manifest and the
    /// configuration (refused while the daemon runs).
    Cleanup {
        /// The configuration file.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Remove PolyWAN's offload objects with the transaction the daemon
    /// prepared at startup (the unit runs it after any exit of the daemon).
    RemoveOffload,
    /// Show the daemon's status (through the status socket by default).
    Status {
        /// Print the status document of GET /v1/status as it is.
        #[arg(long)]
        json: bool,
        /// Add each finding's detail and the other sections (bindings,
        /// offload, UDP recovery, incidents).
        #[arg(long, conflicts_with = "json")]
        details: bool,
        /// The API socket to use: the status socket by default, the control
        /// socket when the status socket is disabled.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_STATUS_SOCKET)]
        socket: PathBuf,
    },
    /// Show recent events (through the status socket by default).
    Events {
        /// Keep waiting for new events, also while the daemon stops or
        /// restarts.
        #[arg(long)]
        follow: bool,
        /// One JSON object per line.
        #[arg(long)]
        json: bool,
        /// The API socket to use: the status socket by default, the control
        /// socket when the status socket is disabled.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_STATUS_SOCKET)]
        socket: PathBuf,
    },
    /// Write a diagnostic report to share when asking for help: versions,
    /// status, recent events, the configuration and its check, interfaces,
    /// rules and routes, the nftables table and the journal, redacted
    /// (addresses, names, mail addresses, hook arguments and credentials).
    /// PolyWAN never sends it anywhere: read it before sharing it.
    BugReport {
        /// Where to write it: a new file (an existing path is refused), or
        /// `-` for standard output; by default
        /// polywan-report-YYYYMMDD-HHMMSS.txt (UTC) in the current directory.
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
        /// Keep public IP addresses; everything else is still redacted.
        #[arg(long)]
        keep_addresses: bool,
        /// The configuration file [default: /etc/polywan/config.toml].
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
        /// The API socket [default: the status socket,
        /// /run/polywan/status.sock].
        #[arg(long, value_name = "PATH")]
        socket: Option<PathBuf>,
    },
    /// Drain an uplink: no new connections through it (through the
    /// control socket).
    Drain {
        /// The uplink's name.
        #[arg(value_name = "NAME", value_parser = uplink_name)]
        name: String,
        /// Drain even the last candidate of a family.
        #[arg(long)]
        force: bool,
        /// Print the answer as one JSON object.
        #[arg(long)]
        json: bool,
        /// The control socket.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_API_SOCKET)]
        socket: PathBuf,
    },
    /// Open, extend or end the portal-login window on an uplink, so that a
    /// browser reaches a captive portal's login page through it (through
    /// the control socket).
    PortalLogin {
        /// The uplink's name.
        #[arg(value_name = "UPLINK", value_parser = uplink_name)]
        uplink: String,
        /// How long the window lasts, from 10s to 30m (default 5m); a
        /// window already open on the uplink is extended, never shortened.
        #[arg(long = "for", value_name = "DURATION", conflicts_with = "end")]
        length: Option<String>,
        /// End the window.
        #[arg(long)]
        end: bool,
        /// Print the answer as one JSON object.
        #[arg(long)]
        json: bool,
        /// The control socket.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_API_SOCKET)]
        socket: PathBuf,
    },
    /// Undrain an uplink.
    Undrain {
        /// The uplink's name.
        #[arg(value_name = "NAME", value_parser = uplink_name)]
        name: String,
        /// Print the answer as one JSON object.
        #[arg(long)]
        json: bool,
        /// The control socket.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_API_SOCKET)]
        socket: PathBuf,
    },
    /// Reload the configuration (through the control socket).
    Reload {
        /// The control socket.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_API_SOCKET)]
        socket: PathBuf,
        /// Reload only if the file's SHA-256 digest is still HEX (the
        /// digest that check-config printed for the file this program wrote).
        #[arg(long, value_name = "HEX", value_parser = digest)]
        if_digest: Option<String>,
        /// Print the result as one JSON object.
        #[arg(long)]
        json: bool,
    },
    /// Test every configured notification channel through the daemon;
    /// --offline tests them here, as root, outside the service's sandbox.
    NotifyTest {
        /// The control socket.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_API_SOCKET, conflicts_with = "offline")]
        socket: PathBuf,
        /// Test locally while the daemon is stopped (holds the instance lock).
        #[arg(long)]
        offline: bool,
        /// Print the answer as one JSON object.
        #[arg(long, conflicts_with = "offline")]
        json: bool,
        /// The configuration file (with --offline).
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_PATH, requires = "offline")]
        config: PathBuf,
    },
    /// End, once, the forwarded UDP flows that UDP recovery cannot judge
    /// (entries without PolyWAN's labels), so that their next packet is
    /// routed as a new connection.
    ResetUdpFlows {
        /// Only this uplink's flows; without it, every uplink's, and those
        /// of removed uplinks not forgotten yet.
        #[arg(value_name = "UPLINK", value_parser = uplink_name)]
        uplink: Option<String>,
        /// List the flows that would be reset, change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Print the answer as one JSON object.
        #[arg(long)]
        json: bool,
        /// The control socket.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_API_SOCKET)]
        socket: PathBuf,
    },
    /// Release the persisted number of a removed uplink, overlay, selection
    /// or group: through the control socket while the daemon runs, offline
    /// otherwise.
    Forget {
        /// What is forgotten: uplink, overlay, selection or group.
        #[arg(value_name = "KIND", value_parser = binding_kind())]
        kind: config::BindingKind,
        /// Its name as the status shows it (an overlay's interface, a
        /// selection's strategy or `uplink:NAME`, a group's `unit:NAME`,
        /// `application:ID` or `launcher:NAME`).
        #[arg(value_name = "NAME")]
        name: String,
        /// Print the answer as one JSON object.
        #[arg(long)]
        json: bool,
        /// The control socket.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_API_SOCKET)]
        socket: PathBuf,
        /// The configuration file (offline).
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// The start-up handshake of a registered service, run by its
    /// generated ExecStartPre= (--unit); or attach a running process's
    /// control group to the launcher group NAME (--pid).
    Attach {
        /// The launcher group (with --pid).
        #[arg(value_name = "NAME", conflicts_with = "unit", requires = "pid")]
        name: Option<String>,
        /// The registered service, by the name the configuration writes.
        #[arg(long, value_name = "UNIT", required_unless_present = "name")]
        unit: Option<String>,
        /// The running process whose control group joins NAME.
        #[arg(long, value_name = "PID", requires = "name")]
        pid: Option<u32>,
        /// Let the service start only when it is attached.
        #[arg(long, requires = "unit")]
        fail_closed: bool,
        /// Print the answer as one JSON object.
        #[arg(long)]
        json: bool,
        /// The control socket.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_API_SOCKET)]
        socket: PathBuf,
    },
    /// Run PROGRAM in the launcher group NAME: a scope of its own, attached
    /// before PROGRAM starts (FR-GRP-3).
    Launch {
        /// The launcher group (policy[].launcher).
        #[arg(value_name = "NAME")]
        name: String,
        /// The control socket.
        #[arg(long, value_name = "PATH", default_value = config::DEFAULT_API_SOCKET)]
        socket: PathBuf,
        /// The program and its arguments, after `--`.
        #[arg(value_name = "PROGRAM", last = true, required = true)]
        program: Vec<std::ffi::OsString>,
    },
    /// PolyWAN's own child processes, never run by hand.
    #[command(hide = true)]
    Internal {
        #[command(subcommand)]
        command: Internal,
    },
}

/// The subcommands the daemon runs as its own children.
#[derive(Subcommand)]
pub enum Internal {
    /// The availability test of groups (FR-GRP-1, design note 14 D6): one
    /// JSON line on standard output.
    GroupTest {
        /// Only whether the `bpf` system call is allowed here (offload
        /// without groups, F1).
        #[arg(long)]
        bpf_only: bool,
        /// The `fwmark_mask` of the program verified (with --value).
        #[arg(long, value_parser = crate::groups::avail::parse_u32, requires = "value")]
        mask: Option<u32>,
        /// The PolyWAN field value of the program verified (with --mask).
        #[arg(long, value_parser = crate::groups::avail::parse_u32, requires = "mask")]
        value: Option<u32>,
    },
}

/// `forget`'s KIND, from the words of [`config::BindingKind`].
fn binding_kind() -> impl clap::builder::TypedValueParser<Value = config::BindingKind> {
    use clap::builder::TypedValueParser;
    clap::builder::PossibleValuesParser::new(config::BindingKind::ALL.map(config::BindingKind::word))
        .map(|w| config::BindingKind::from_word(&w).expect("one of the listed words"))
}

/// An uplink's name, checked before any request: a usage error (exit 2).
fn uplink_name(s: &str) -> Result<String, String> {
    if config::valid_uplink_name(s) {
        Ok(s.to_owned())
    } else {
        Err("not an uplink name (1 to 32 lowercase letters, digits, '_' or '-')".to_owned())
    }
}

/// `--if-digest`: a SHA-256 digest, 64 hexadecimal digits (FR-CFG-9).
fn digest(s: &str) -> Result<String, String> {
    if s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()) {
        Ok(s.to_ascii_lowercase())
    } else {
        Err("not a SHA-256 digest (64 hexadecimal digits)".to_owned())
    }
}
