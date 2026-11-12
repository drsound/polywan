//! The availability test of groups (FR-GRP-1, design note 14 D6, F1, F8,
//! C1): a short-lived child of PolyWAN's own binary (`polywan internal
//! group-test`), run under the daemon's sandbox, so that a system-call
//! filter that refuses `bpf` kills the child, not the daemon. The daemon
//! makes no `bpf()` call before a child survived one in its current
//! sandbox.
//!
//! The child first makes one harmless `bpf()` call and, when it returns,
//! counts the system call as allowed; then, unless asked only that, it
//! loads the generated program for verification without attaching it,
//! attaches the inert program (`r0 = 1; exit`) to its own control group,
//! pins the link as `test-PID-START`, reads the link's information back,
//! and removes both. It prints one JSON line ([`Report`]).

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::cgroup::{self, OpenError, Process};
use super::pins::{self, DirError, Name};
use super::program::{self, Error as ProgError};
use crate::model::{FieldValue, FwMask};
use crate::subprocess;

/// The test's deadline (D6).
pub const DEADLINE: Duration = Duration::from_secs(10);

/// What is missing when groups are unavailable, for the message and its
/// remedy (FR-GRP-1, F8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Missing {
    /// The unit's system-call filter refuses `bpf` (the child was killed).
    BpfFiltered,
    /// `CAP_BPF` is not in the process's effective set.
    CapBpf,
    /// `CAP_NET_ADMIN` is not in the process's effective set.
    CapNetAdmin,
    /// Both capabilities are there, yet the kernel refused: a security
    /// module (or a system-call filter answering with an error).
    SecurityModule,
    /// No unified control group hierarchy at `/sys/fs/cgroup`.
    CgroupV2,
    /// No BPF file system at `/sys/fs/bpf`.
    Bpffs,
    /// The loader would attach without a link (C1; Raspberry Pi OS's
    /// kernel version misread by the loader).
    Loader,
    /// The kernel lacks something else groups need (the program refused,
    /// no cgroup links, the link's information unreadable).
    Kernel,
}

impl Missing {
    /// The message's remedy part.
    pub fn remedy(self) -> &'static str {
        match self {
            Missing::BpfFiltered => {
                "the service's SystemCallFilter= refuses the bpf system call: restore the packaged unit's SystemCallFilter= (it allows bpf)"
            }
            Missing::CapBpf => {
                "the service lacks CAP_BPF: restore the packaged unit's CapabilityBoundingSet= (it includes CAP_BPF)"
            }
            Missing::CapNetAdmin => {
                "the service lacks CAP_NET_ADMIN: restore the packaged unit's CapabilityBoundingSet="
            }
            Missing::SecurityModule => {
                "the kernel refused the eBPF program although the service has CAP_BPF and CAP_NET_ADMIN: a security module (SELinux, AppArmor, Lockdown) or a system-call filter returning an error refuses it; allow bpf for polywan.service"
            }
            Missing::CgroupV2 => {
                "groups need the unified control group hierarchy (cgroup v2) mounted at /sys/fs/cgroup; they are not supported on this system"
            }
            Missing::Bpffs => "groups need the BPF file system mounted at /sys/fs/bpf",
            Missing::Loader => {
                "the eBPF loader of this release cannot create pinnable links on this kernel (on Raspberry Pi OS it misreads the kernel's version); groups are not supported on this platform with this release"
            }
            Missing::Kernel => "the kernel does not support what groups need; groups are not supported on this system",
        }
    }
}

/// The groups part of the child's report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "groups", rename_all = "snake_case")]
pub enum Groups {
    Available,
    Unavailable {
        missing: Missing,
        reason: String,
    },
    /// Memory exhaustion, a busy resource, the deadline: retried.
    Transient {
        reason: String,
    },
}

/// The child's one JSON line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// The harmless `bpf()` call returned.
    pub bpf_allowed: bool,
    /// Absent with `--bpf-only`.
    #[serde(flatten)]
    pub groups: Option<Groups>,
}

/// Parses `0x…` or decimal (the hidden subcommand's arguments).
pub fn parse_u32(s: &str) -> Result<u32, String> {
    match s.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16),
        None => s.parse(),
    }
    .map_err(|e| e.to_string())
}

/// `polywan internal group-test`: runs the test and prints its report.
pub fn child(bpf_only: bool, program: Option<(u32, u32)>) {
    let report = report(bpf_only, program);
    println!("{}", serde_json::to_string(&report).expect("a serialisable report"));
}

/// The test, in this process (the child's body; the kernel tests call it
/// directly).
pub fn report(bpf_only: bool, program: Option<(u32, u32)>) -> Report {
    // The harmless call: listing program IDs needs CAP_SYS_ADMIN and is
    // refused with EPERM without it, which still proves the system call
    // allowed; a filter that refuses it kills this process here.
    let _ = aya::programs::loaded_programs().next();
    Report {
        bpf_allowed: true,
        groups: (!bpf_only).then(|| test(program)),
    }
}

fn test(program: Option<(u32, u32)>) -> Groups {
    let caps = Caps::own();
    if let Err(e) = cgroup::unified() {
        return match e {
            OpenError::NotUnified => unavailable(Missing::CgroupV2, e.to_string()),
            e => transient(&e.to_string()),
        };
    }
    match pins::ensure_dir() {
        Ok(()) => {}
        Err(DirError::NoBpffs) => return unavailable(Missing::Bpffs, DirError::NoBpffs.to_string()),
        Err(e) => return Groups::Transient { reason: e.to_string() },
    }
    if let Ok(inv) = pins::inventory() {
        pins::remove_abandoned_tests(&inv);
    }
    // Verified without attaching: the generated program for the first
    // group's value under the configured mask.
    if let Some((mask, value)) = program {
        let (Some(mask), Ok(value)) = (FwMask::new(mask), u8::try_from(value)) else {
            return Groups::Transient {
                reason: "invalid mask or value".into(),
            };
        };
        if let Err(e) = program::load_group(mask, FieldValue::raw(value)) {
            return classify(&e, caps);
        }
    }
    let mut inert = match program::load_inert() {
        Ok(p) => p,
        Err(e) => return classify(&e, caps),
    };
    let Some(me) = Process::current() else {
        return Groups::Transient {
            reason: "this process's identity cannot be read".into(),
        };
    };
    let Some(own) = me.cgroup() else {
        return unavailable(Missing::CgroupV2, "this process's control group cannot be read".into());
    };
    let dir = match cgroup::open(&own) {
        Ok(d) => d,
        Err(OpenError::BadPath) => {
            // PolyWAN in the hierarchy's root (a container without its own
            // control group): never attached to.
            return unavailable(Missing::Kernel, format!("PolyWAN runs in the control group {own:?}"));
        }
        Err(e) => return Groups::Transient { reason: e.to_string() },
    };
    let link = match inert.attach(&dir.dir) {
        Ok(l) => l,
        Err(e) => return classify(&e, caps),
    };
    let facts = match pins::link_facts(&link) {
        Ok(f) => f,
        Err(e) => return unavailable(Missing::Kernel, e),
    };
    if !cgroup::designates(dir.inode, facts.cgroup_id.unwrap_or(0)) {
        return unavailable(
            Missing::Kernel,
            "the link does not report the control group it was attached to".into(),
        );
    }
    let path = pins::dir().join(Name::Test(me).to_string());
    let pinned = match link.pin(&path) {
        Ok(p) => p,
        Err(e) => return transient(&e.to_string()),
    };
    // Unpinned, then detached as the last descriptor closes.
    match pinned.unpin() {
        Ok(link) => drop(link),
        Err(e) => {
            return Groups::Transient {
                reason: format!("{}: {e}", path.display()),
            };
        }
    }
    Groups::Available
}

fn unavailable(missing: Missing, reason: String) -> Groups {
    Groups::Unavailable { missing, reason }
}

const ENOMEM: i32 = nix::errno::Errno::ENOMEM as i32;
const EBUSY: i32 = nix::errno::Errno::EBUSY as i32;
const EAGAIN: i32 = nix::errno::Errno::EAGAIN as i32;
const EPERM: i32 = nix::errno::Errno::EPERM as i32;
const EACCES: i32 = nix::errno::Errno::EACCES as i32;

fn transient(reason: &str) -> Groups {
    Groups::Transient {
        reason: reason.to_owned(),
    }
}

/// Classifies a loader error by its system call and errno (F7, F8).
fn classify(e: &ProgError, caps: Caps) -> Groups {
    let reason = e.to_string();
    if let ProgError::LoaderCannotLink { .. } = e {
        return unavailable(Missing::Loader, reason);
    }
    match e.errno() {
        Some(ENOMEM | EBUSY | EAGAIN) => Groups::Transient { reason },
        Some(EPERM | EACCES) => {
            let missing = if !caps.bpf && !caps.sys_admin {
                Missing::CapBpf
            } else if !caps.net_admin && !caps.sys_admin {
                Missing::CapNetAdmin
            } else {
                Missing::SecurityModule
            };
            unavailable(missing, reason)
        }
        // EINVAL and the rest: the kernel lacks what the program or the
        // link needs.
        _ => unavailable(Missing::Kernel, reason),
    }
}

/// The capabilities in this process's effective set that the test needs
/// (from `/proc/self/status`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Caps {
    bpf: bool,
    net_admin: bool,
    sys_admin: bool,
}

impl Caps {
    const NET_ADMIN: u32 = 12;
    const SYS_ADMIN: u32 = 21;
    const BPF: u32 = 39;

    fn own() -> Caps {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| Caps::parse(&s))
            .unwrap_or_default()
    }

    fn parse(status: &str) -> Option<Caps> {
        let hex = status.lines().find_map(|l| l.strip_prefix("CapEff:"))?.trim();
        let eff = u64::from_str_radix(hex, 16).ok()?;
        let has = |bit: u32| eff & (1 << bit) != 0;
        Some(Caps {
            bpf: has(Caps::BPF),
            net_admin: has(Caps::NET_ADMIN),
            sys_admin: has(Caps::SYS_ADMIN),
        })
    }
}

/// The parent's view of a test: the child's report, or what its end says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// `Some(false)` when the child was killed by the system-call filter;
    /// `None` when the test ended before saying (a deadline, a crash).
    pub bpf_allowed: Option<bool>,
    pub groups: Option<Groups>,
}

/// The child's environment: none, but with the test hooks the pin
/// directory's (the child pins its inert link there).
fn child_env() -> Vec<(String, String)> {
    #[cfg(feature = "test-hooks")]
    if let Some(d) = std::env::var_os("POLYWAN_TEST_PIN_DIR") {
        return vec![("POLYWAN_TEST_PIN_DIR".into(), d.to_string_lossy().into_owned())];
    }
    Vec::new()
}

/// Runs the child under this process's sandbox and reads its report;
/// `program` is the generated program to verify (`None`: only whether
/// `bpf` is allowed). Abandoned test pins, this child's included when it
/// failed, are removed afterwards (D6).
pub async fn run(program: Option<(FwMask, FieldValue)>) -> Outcome {
    let mut args = vec!["internal".to_owned(), "group-test".to_owned()];
    match program {
        Some((mask, value)) => args.extend([
            "--mask".to_owned(),
            format!("{:#x}", mask.mask()),
            "--value".to_owned(),
            format!("{:#x}", value.get()),
        ]),
        None => args.push("--bpf-only".to_owned()),
    }
    let spec = subprocess::Spec {
        // The running binary, also after an upgrade replaced the file.
        program: "/proc/self/exe".into(),
        args,
        env: child_env(),
        uid: 0,
        gid: 0,
        input: Vec::new(),
        capture_stdout: true,
        supervise_descendants: false,
        input_may_go_unread: true,
        timeout: DEADLINE,
    };
    let outcome = subprocess::run(&spec).await;
    let result = interpret(&outcome, program.is_none());
    if program.is_some() && result.groups != Some(Groups::Available) {
        let _ = tokio::task::spawn_blocking(|| {
            if let Ok(inv) = pins::inventory() {
                pins::remove_abandoned_tests(&inv);
            }
        })
        .await;
    }
    result
}

const SIGSYS: i32 = nix::sys::signal::Signal::SIGSYS as i32;

fn interpret(outcome: &subprocess::Outcome, bpf_only: bool) -> Outcome {
    let transient = |reason: String| Outcome {
        bpf_allowed: None,
        groups: (!bpf_only).then_some(Groups::Transient { reason }),
    };
    match &outcome.end {
        subprocess::End::Exited(0) => {
            let line = String::from_utf8_lossy(&outcome.stdout.data);
            match serde_json::from_str::<Report>(line.trim()) {
                Ok(r) => Outcome {
                    bpf_allowed: Some(r.bpf_allowed),
                    groups: r.groups,
                },
                Err(e) => transient(format!("the test's report cannot be read: {e}")),
            }
        }
        subprocess::End::Signaled(SIGSYS) => Outcome {
            bpf_allowed: Some(false),
            groups: (!bpf_only).then(|| {
                unavailable(
                    Missing::BpfFiltered,
                    "the test was killed by the system-call filter (SIGSYS)".into(),
                )
            }),
        },
        subprocess::End::TimedOut => transient(format!("the test did not end within {} s", DEADLINE.as_secs())),
        end => transient(format!("the test failed: {end}: {}", outcome.stderr.escaped())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr_grp_1_report_lines() {
        let r = Report {
            bpf_allowed: true,
            groups: Some(Groups::Unavailable {
                missing: Missing::CapBpf,
                reason: "x".into(),
            }),
        };
        let line = serde_json::to_string(&r).unwrap();
        assert_eq!(
            line,
            r#"{"bpf_allowed":true,"groups":"unavailable","missing":"cap_bpf","reason":"x"}"#
        );
        assert_eq!(serde_json::from_str::<Report>(&line).unwrap(), r);
        let only = Report {
            bpf_allowed: true,
            groups: None,
        };
        let line = serde_json::to_string(&only).unwrap();
        assert_eq!(line, r#"{"bpf_allowed":true}"#);
        assert_eq!(serde_json::from_str::<Report>(&line).unwrap(), only);
    }

    fn ended(end: subprocess::End, stdout: &str) -> subprocess::Outcome {
        subprocess::Outcome {
            end,
            stdout: subprocess::Captured {
                data: stdout.as_bytes().to_vec(),
                truncated: false,
            },
            stderr: subprocess::Captured::default(),
        }
    }

    /// F1: a child killed by the filter means `bpf` is refused, and groups
    /// unavailable; a deadline is transient.
    #[test]
    fn fr_grp_1_parent_reads_the_end() {
        let killed = interpret(&ended(subprocess::End::Signaled(SIGSYS), ""), false);
        assert_eq!(killed.bpf_allowed, Some(false));
        assert!(matches!(
            killed.groups,
            Some(Groups::Unavailable {
                missing: Missing::BpfFiltered,
                ..
            })
        ));
        let only = interpret(&ended(subprocess::End::Signaled(SIGSYS), ""), true);
        assert_eq!(only.groups, None);
        let late = interpret(&ended(subprocess::End::TimedOut, ""), false);
        assert_eq!(late.bpf_allowed, None);
        assert!(matches!(late.groups, Some(Groups::Transient { .. })));
        let fine = interpret(
            &ended(
                subprocess::End::Exited(0),
                "{\"bpf_allowed\":true,\"groups\":\"available\"}\n",
            ),
            false,
        );
        assert_eq!(fine.groups, Some(Groups::Available));
    }

    /// F8: the missing capability is named from the effective set.
    #[test]
    fn fr_grp_1_capability_classification() {
        let eperm = ProgError::Syscall {
            call: "bpf_prog_load",
            error: std::io::Error::from_raw_os_error(EPERM),
        };
        let caps = |s: &str| Caps::parse(&format!("Name:\tpolywan\nCapEff:\t{s}\n")).unwrap();
        let all = caps("000001ffffffffff");
        assert!(all.bpf && all.net_admin && all.sys_admin);
        let unit = caps(&format!("{:016x}", (1u64 << 39) | (1 << 12)));
        let no_bpf = caps(&format!("{:016x}", 1u64 << 12));
        let no_net = caps(&format!("{:016x}", 1u64 << 39));
        let missing = |c| match classify(&eperm, c) {
            Groups::Unavailable { missing, .. } => missing,
            g => panic!("{g:?}"),
        };
        assert_eq!(missing(no_bpf), Missing::CapBpf);
        assert_eq!(missing(no_net), Missing::CapNetAdmin);
        assert_eq!(missing(unit), Missing::SecurityModule);
        let busy = ProgError::Syscall {
            call: "bpf_link_create",
            error: std::io::Error::from_raw_os_error(EBUSY),
        };
        assert!(matches!(classify(&busy, unit), Groups::Transient { .. }));
        let pi = ProgError::LoaderCannotLink {
            version: Some("1.6.18".into()),
        };
        assert!(matches!(
            classify(&pi, unit),
            Groups::Unavailable {
                missing: Missing::Loader,
                ..
            }
        ));
    }
}
