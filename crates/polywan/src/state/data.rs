//! The data files of the state and runtime directories (SPEC.md IMPL-5):
//! never converted, one of another format being discarded with one log
//! line. Their readers and writers belong to the packages of their
//! features; this module holds their representations.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::file::{self, Kind, Problem, StateError};
use super::manifest::RecordedStructure;

/// A data file as read.
#[derive(Debug)]
pub enum Data<T> {
    Missing,
    Found(T),
    /// Of another format than this release's, or without this release's
    /// header (IMPL-5): to be discarded, with one log line naming it. The
    /// body is what follows a PolyWAN header, the whole file without one.
    Discarded {
        error: StateError,
        body: Vec<u8>,
    },
}

/// Reads a data file of `kind`. Errors: it cannot be read, is not
/// trusted (a symbolic link, another owner, a permissive mode, too long),
/// or its body does not decode (corrupt).
pub fn read<T: DeserializeOwned>(path: &Path, kind: Kind) -> Result<Data<T>, StateError> {
    let Some(text) = file::read_trusted(path, kind)? else {
        return Ok(Data::Missing);
    };
    decode(path, kind, text)
}

/// Checks the header of a data file of `kind` read as `text` and decodes
/// its body: of another format, or without this release's header, it is
/// discarded (never [`Data::Missing`]). Errors: the body does not decode
/// (corrupt).
pub fn decode<T: DeserializeOwned>(path: &Path, kind: Kind, text: Vec<u8>) -> Result<Data<T>, StateError> {
    match file::frame(path, kind, text) {
        Ok(f) if f.format != kind.format() => Ok(Data::Discarded {
            error: StateError::new(path, Problem::Format(f.format)),
            body: f.body,
        }),
        Ok(f) => f.decode(path).map(Data::Found),
        Err((error, body)) => Ok(Data::Discarded { error, body }),
    }
}

/// Persisted drain intent (FR-SEL-3), by uplink name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrainState {
    pub drained: Vec<String>,
}

impl DrainState {
    pub fn of(drained: impl IntoIterator<Item = String>) -> DrainState {
        DrainState {
            drained: drained.into_iter().collect(),
        }
    }

    /// The names a discarded drain file's body still shows, when it does:
    /// JSON with a `drained` list of strings, whatever its format (IMPL-5:
    /// the warning names those that were drained "when the file can still
    /// be read").
    pub fn names_in(body: &[u8]) -> Vec<String> {
        serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|v| {
                v["drained"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|n| n.as_str().map(str::to_owned)).collect())
            })
            .unwrap_or_default()
    }
}

/// The health checkpoint (IMPL-5). Its two validity decisions (health
/// restoration, gateway retention) are FR-HEALTH-1's and FR-DISC-3's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub boot_id: String,
    /// `CLOCK_BOOTTIME` in milliseconds when written.
    pub boottime_ms: u64,
    pub config_digest: String,
    pub structure: RecordedStructure,
    pub paths: Vec<PathCheckpoint>,
    pub active_v4: Vec<u8>,
    pub active_v6: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathCheckpoint {
    pub uplink: u8,
    pub family: String,
    pub ifindex: Option<u32>,
    pub source: Option<IpAddr>,
    pub gateway: Option<IpAddr>,
    pub up: bool,
    pub since_ms: u64,
    pub passes: u8,
    pub failures: u8,
    /// The path's last gateway (FR-DISC-3), carried across a restart
    /// within the same boot.
    pub last_gateway: Option<LastGateway>,
}

/// A path's last discovered gateway with what retention checks
/// (FR-DISC-3): its reachability basis, the source address and prefix it
/// was learnt with, and a Router Advertisement gateway's expiry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastGateway {
    pub address: IpAddr,
    /// The `onlink` flag of the route it was learnt from (PK12-D4).
    pub onlink: bool,
    pub basis: Reachability,
    /// The path's source address with its prefix length.
    pub source: Prefix,
    /// Learnt from a Router Advertisement.
    pub advertised: bool,
    /// For a gateway learnt from a Router Advertisement: the absolute end
    /// of its validity on `CLOCK_BOOTTIME`, in milliseconds, absent while
    /// unknown.
    pub ra_expiry_boottime_ms: Option<u64>,
    /// When its route was last seen, on `CLOCK_BOOTTIME` in milliseconds:
    /// an unknown validity ends at most RFC 8319's largest Router Lifetime
    /// after it (Codex PK12A-C21, Fable PK12A-F24).
    pub seen_boottime_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Reachability {
    /// A connected route covering the gateway.
    Connected { prefix: Prefix },
    /// The link-local scope of an IPv6 gateway.
    LinkLocal,
}

/// An address with a prefix length (`ipnet`'s serialisation is not
/// enabled).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prefix {
    pub address: IpAddr,
    pub len: u8,
}

/// Maximum age of a usable checkpoint (FR-HEALTH-1).
pub const CHECKPOINT_MAX_AGE_MS: u64 = 10 * 60 * 1000;

impl Checkpoint {
    /// Valid for the paths' last gateways (FR-DISC-3, PK12-D5): same boot
    /// and structural settings, whatever its age (each gateway's own expiry
    /// is checked).
    pub fn valid_for_gateways(&self, boot_id: &str, now_ms: u64, structure: &RecordedStructure) -> bool {
        self.boot_id == boot_id && now_ms >= self.boottime_ms && self.structure == *structure
    }

    /// Valid: same boot, younger than 10 minutes, same structural settings.
    pub fn valid(&self, boot_id: &str, now_ms: u64, structure: &RecordedStructure) -> bool {
        self.boot_id == boot_id
            && now_ms >= self.boottime_ms
            && now_ms - self.boottime_ms < CHECKPOINT_MAX_AGE_MS
            && self.structure == *structure
    }
}

/// The window record (FR-KS-10): the last opening of each overlay's
/// bootstrap window, by interface, with the boot it happened in. Created
/// empty before the first manifest; read and written by the bootstrap
/// window's code.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowRecord {
    pub boot_id: String,
    /// `CLOCK_BOOTTIME` milliseconds of the last opening, by overlay
    /// interface.
    pub opened: BTreeMap<String, u64>,
}

/// The overlay record (FR-KS-12, IMPL-5): per declared overlay, the
/// prefixes its routes covered when it was last present, which stand for
/// them in the local networks' cut while it is absent, and whether it was
/// last derived as Tailscale.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayRecord {
    pub overlays: BTreeMap<String, RememberedOverlay>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RememberedOverlay {
    /// In CIDR notation; what does not parse is ignored.
    pub prefixes: Vec<String>,
    pub tailscale: bool,
}

/// The run record (IMPL-5, IMPL-12), written by the daemon and completed
/// by `remove-offload`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRecord {
    pub state: RunState,
    pub boot_id: String,
    /// RFC 3339, UTC.
    pub started: String,
    /// The service manager's `INVOCATION_ID`, absent outside systemd.
    pub invocation_id: Option<String>,
    /// The service manager's result, added by `remove-offload` after the
    /// daemon's exit, with the invocation it describes (Codex PK13-D6).
    pub result: Option<ServiceResult>,
}

/// `SERVICE_RESULT`, `EXIT_CODE` and `EXIT_STATUS` of one invocation, as
/// `ExecStopPost=` receives them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceResult {
    pub invocation_id: Option<String>,
    pub service_result: Option<String>,
    pub exit_code: Option<String>,
    pub exit_status: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunState {
    Running,
    Stopped,
    /// Written by `remove-offload` for an invocation that ended before it
    /// recorded `running` (a start that failed early), so that the next
    /// start never reports an earlier run's clean stop (Codex PK13-D16).
    Ended,
}

/// The runtime record of the state directory a run uses (IMPL-5), in the
/// runtime directory: online `check-config` compares a candidate's
/// `state_dir` with it while the daemon runs (FR-CFG-4, FR-CFG-8), and
/// `remove-offload` finds the run record through it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateDirRecord {
    pub state_dir: std::path::PathBuf,
    /// The daemon's process, which holds the instance lock: a record whose
    /// process does not hold it is not the running daemon's.
    pub pid: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("polywan-data-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn other_formats_are_discarded_and_bad_bodies_corrupt() {
        let d = dir("classes");
        let p = d.join("drain.json");
        let write = |text: &str| {
            std::fs::write(&p, text).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        assert!(matches!(read::<DrainState>(&p, Kind::Drain), Ok(Data::Missing)));
        file::write(&p, Kind::Drain, &DrainState::of(["a".to_owned()])).unwrap();
        assert!(matches!(read::<DrainState>(&p, Kind::Drain), Ok(Data::Found(d)) if d.drained == ["a"]));
        for discarded in [
            "{\"version\": 1, \"drained\": [\"a\", \"b\"]}\n",
            "polywan drain 2 9\n{\"drained\": [\"a\", \"b\"]}",
            "polywan health 2 1\n{}",
            "polywan drain 3 1\n{}",
        ] {
            write(discarded);
            assert!(
                matches!(read::<DrainState>(&p, Kind::Drain), Ok(Data::Discarded { .. })),
                "{discarded:?}"
            );
        }
        let names = || match read::<DrainState>(&p, Kind::Drain) {
            Ok(Data::Discarded { body, .. }) => DrainState::names_in(&body),
            other => panic!("{other:?}"),
        };
        write("polywan drain 2 9\n{\"drained\": [\"a\", \"b\"]}");
        assert_eq!(names(), ["a", "b"], "named when still readable");
        write("{\"version\": 1, \"drained\": [\"c\"]}\n");
        assert_eq!(names(), ["c"]);
        write("polywan drain 2 1\n{");
        assert!(matches!(
            read::<DrainState>(&p, Kind::Drain),
            Err(StateError {
                problem: Problem::Corrupt(_),
                ..
            })
        ));
        assert!(DrainState::names_in(b"{").is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn checkpoint_validity() {
        let s = RecordedStructure {
            fwmark_mask: 0xff00_0000,
            table_base: 1000,
            rule_priority_base: 1000,
            route_protocol: 249,
            firewall_mode: super::super::Mode::Managed,
        };
        let c = Checkpoint {
            boot_id: "b1".into(),
            boottime_ms: 1_000_000,
            config_digest: String::new(),
            structure: s,
            paths: Vec::new(),
            active_v4: vec![1],
            active_v6: Vec::new(),
        };
        assert!(c.valid("b1", 1_000_000 + 599_999, &s));
        assert!(!c.valid("b1", 1_000_000 + 600_000, &s), "10 minutes old");
        assert!(!c.valid("b2", 1_000_001, &s), "another boot");
        let mut other = s;
        other.table_base = 2000;
        assert!(!c.valid("b1", 1_000_001, &other));
    }

    #[test]
    fn the_new_checkpoint_fields_round_trip() {
        let p = PathCheckpoint {
            uplink: 1,
            family: "ipv6".into(),
            ifindex: Some(3),
            source: Some("2001:db8::2".parse().unwrap()),
            gateway: Some("fe80::1".parse().unwrap()),
            up: true,
            since_ms: 5,
            passes: 1,
            failures: 0,
            last_gateway: Some(LastGateway {
                address: "fe80::1".parse().unwrap(),
                onlink: false,
                basis: Reachability::LinkLocal,
                source: Prefix {
                    address: "2001:db8::2".parse().unwrap(),
                    len: 64,
                },
                advertised: true,
                ra_expiry_boottime_ms: Some(1_800_000),
                seen_boottime_ms: 5,
            }),
        };
        let v = serde_json::to_value(&p).unwrap();
        assert_eq!(v["last_gateway"]["basis"], "link_local");
        assert_eq!(serde_json::from_value::<PathCheckpoint>(v).unwrap(), p);
        let connected = Reachability::Connected {
            prefix: Prefix {
                address: "192.0.2.0".parse().unwrap(),
                len: 24,
            },
        };
        let v = serde_json::to_value(connected).unwrap();
        assert_eq!(v["connected"]["prefix"]["len"], 24);
    }
}

/// The runtime directory's clock record (FR-OFL-3, owner's choice of
/// 2026-10-30): the smallest and largest offsets between the wall clock and
/// the boot clock (milliseconds) PolyWAN's runs of this boot have seen, so
/// that a restart after the clock was set still compares a PPP line's pid
/// file with its pppd's start under the offset in force when it was
/// written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClockRecord {
    pub boot_id: String,
    pub min: i64,
    pub max: i64,
}

/// The runtime directory's portal record (FR-KS-4): the path ids of the
/// uplinks whose portal-login window may have authorised connections (W)
/// that are not yet swept, written before the table step that opens a
/// window's gate; an id leaves it once its sweep completed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortalRecord {
    pub boot_id: String,
    pub ids: std::collections::BTreeSet<u8>,
}

/// The runtime directory's holders record (FR-DISC-2): each local address
/// with the uplink that holds it, by name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldersRecord {
    pub boot_id: String,
    pub holders: Vec<Holder>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Holder {
    pub address: std::net::IpAddr,
    pub uplink: String,
}
