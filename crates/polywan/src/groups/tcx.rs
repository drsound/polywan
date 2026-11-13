//! TCX programs on the way out of a flowtable device (limit FW11, design
//! note 14 D12, C8): BPF programs attached with `BPF_TCX_EGRESS` (Linux
//! 6.6+) are not traffic-control objects, so the traffic-control reading
//! cannot see them, and one may classify by the packet mark that
//! accelerated packets do not receive. Each reading asks the kernel
//! (`BPF_PROG_QUERY`) and reports any program as "inspection incomplete":
//! PolyWAN cannot tell what it does.
//!
//! Measured (2026-11-12, aya 0.14): on 7.1 an empty device answers no
//! program, under the unit's sandbox as well as root; with a program
//! attached the query succeeds but opening the program by ID to read its
//! name needs `CAP_SYS_ADMIN`, so the sandboxed daemon gets EPERM from
//! `bpf_prog_get_fd_by_id`, which means "a program is attached". On 6.1
//! the query fails with EINVAL (no TCX before 6.6). A missing device gives
//! ENODEV.

use std::io;

use aya::programs::ProgramError;
use aya::programs::tc::{SchedClassifier, TcAttachType, TcError};

use crate::netlink::tc::{Classifier, Verdict};
use crate::offload::kernel::Release;

/// Whether the reading may call `bpf()` (F1: never before an availability
/// child survived one in the daemon's current sandbox).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// Query each device.
    Query,
    /// Not tested yet in this sandbox: no query, and nothing reported
    /// (limit FW11 as documented).
    Untested,
    /// The system-call filter refuses `bpf`: no query, each device
    /// reported as inspection incomplete.
    Refused,
}

impl Gate {
    /// The gate from the availability child's `bpf_allowed`.
    pub fn of(bpf_allowed: Option<bool>) -> Gate {
        match bpf_allowed {
            Some(true) => Gate::Query,
            Some(false) => Gate::Refused,
            None => Gate::Untested,
        }
    }
}

/// What a query found, before classification.
#[derive(Debug)]
pub enum Answer {
    /// The programs' names (readable with `CAP_SYS_ADMIN`).
    Programs(Vec<String>),
    /// A failed system call.
    Failed {
        call: &'static str,
        error: io::Error,
    },
    /// The device is gone.
    NoDevice,
    Other(String),
}

/// Queries `name`'s TCX egress programs (a blocking system call).
pub fn query(name: &str) -> Answer {
    match SchedClassifier::query_tcx(name, TcAttachType::Egress) {
        Ok((_, progs)) => Answer::Programs(
            progs
                .iter()
                .map(|p| p.name_as_str().unwrap_or("?").to_owned())
                .collect(),
        ),
        Err(ProgramError::SyscallError(e)) => Answer::Failed {
            call: e.call,
            error: e.io_error,
        },
        Err(ProgramError::TcError(TcError::IoError(e)))
            if e.raw_os_error() == Some(nix::errno::Errno::ENODEV as i32) =>
        {
            Answer::NoDevice
        }
        Err(e) => Answer::Other(e.to_string()),
    }
}

const PLACE: &str = "tcx egress";

fn incomplete(what: String) -> Option<Classifier> {
    Some(Classifier {
        object: PLACE.to_owned(),
        what,
        verdict: Verdict::Unknown,
    })
}

/// The classifier a query's answer adds to a device's reading (`None`:
/// nothing to report). `kernel` is the running release, by PolyWAN's own
/// parsing: EINVAL means "no TCX possible" only before 6.6 (C8).
pub fn classify(answer: &Answer, kernel: Option<&Release>) -> Option<Classifier> {
    const EPERM: i32 = nix::errno::Errno::EPERM as i32;
    const EINVAL: i32 = nix::errno::Errno::EINVAL as i32;
    match answer {
        Answer::Programs(names) if names.is_empty() => None,
        Answer::Programs(names) => incomplete(format!(
            "BPF program{} {} on the way out, which PolyWAN cannot read",
            if names.len() == 1 { "" } else { "s" },
            names.join(", ")
        )),
        Answer::Failed {
            call: "bpf_prog_get_fd_by_id",
            error,
        } if error.raw_os_error() == Some(EPERM) => incomplete(
            "a BPF program on the way out (TCX), whose name and behaviour PolyWAN cannot read without CAP_SYS_ADMIN"
                .to_owned(),
        ),
        Answer::Failed {
            call: "bpf_prog_query",
            error,
        } if error.raw_os_error() == Some(EINVAL) && kernel.is_some_and(|k| !k.tcx_possible()) => None,
        Answer::NoDevice => None,
        Answer::Failed { call, error } => incomplete(format!("cannot list its TCX programs ({call}: {error})")),
        Answer::Other(e) => incomplete(format!("cannot list its TCX programs ({e})")),
    }
}

/// The classifier for device `ifindex` under `gate`: queried on a
/// blocking thread by the device's current name, a program that vanished
/// between the listing and the opening asked again once.
pub async fn egress(ifindex: u32, gate: Gate) -> Option<Classifier> {
    match gate {
        Gate::Untested => None,
        Gate::Refused => incomplete(
            "its TCX programs cannot be listed: the service's system-call filter refuses the bpf system call"
                .to_owned(),
        ),
        Gate::Query => tokio::task::spawn_blocking(move || {
            // The running kernel does not change: read once.
            static KERNEL: std::sync::OnceLock<Option<Release>> = std::sync::OnceLock::new();
            let kernel = KERNEL.get_or_init(Release::running);
            let mut last = None;
            for _ in 0..2 {
                let Ok(name) = nix::net::if_::if_indextoname(ifindex) else {
                    return None;
                };
                let answer = query(&name.to_string_lossy());
                let vanished = matches!(
                    &answer,
                    Answer::Failed { call: "bpf_prog_get_fd_by_id", error }
                        if error.raw_os_error() == Some(nix::errno::Errno::ENOENT as i32)
                );
                last = classify(&answer, kernel.as_ref());
                if !vanished {
                    break;
                }
            }
            last
        })
        .await
        .unwrap_or_else(|e| incomplete(format!("cannot list its TCX programs ({e})"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(call: &'static str, errno: nix::errno::Errno) -> Answer {
        Answer::Failed {
            call,
            error: io::Error::from_raw_os_error(errno as i32),
        }
    }

    /// C8's measured answers, classified.
    #[test]
    fn fw11_tcx_answers() {
        let k71 = Release::from_sources(None, "#1 SMP PREEMPT_DYNAMIC Debian 7.1.13-1", "7.1.13+deb13-amd64").unwrap();
        let k61 = Release::from_sources(None, "#1 SMP PREEMPT_DYNAMIC Debian 6.1.190-1", "6.1.0-54-amd64").unwrap();
        assert_eq!(classify(&Answer::Programs(vec![]), Some(&k71)), None);
        let sandboxed = classify(&failed("bpf_prog_get_fd_by_id", nix::errno::Errno::EPERM), Some(&k71)).unwrap();
        assert_eq!(sandboxed.verdict, Verdict::Unknown);
        assert_eq!(sandboxed.object, "tcx egress");
        let named = classify(&Answer::Programs(vec!["cil_to_netdev".into()]), Some(&k71)).unwrap();
        assert!(named.what.contains("cil_to_netdev"), "{}", named.what);
        // No TCX before 6.6; on a later kernel the same error is unknown.
        assert_eq!(
            classify(&failed("bpf_prog_query", nix::errno::Errno::EINVAL), Some(&k61)),
            None
        );
        assert!(classify(&failed("bpf_prog_query", nix::errno::Errno::EINVAL), Some(&k71)).is_some());
        assert!(classify(&failed("bpf_prog_query", nix::errno::Errno::EINVAL), None).is_some());
        assert_eq!(classify(&Answer::NoDevice, Some(&k71)), None);
        assert!(classify(&failed("bpf_prog_query", nix::errno::Errno::ENOMEM), Some(&k71)).is_some());
    }
}
