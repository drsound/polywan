//! The run record (SPEC.md IMPL-5, IMPL-12; design note 13 D7 with Codex
//! PK13-D5, D6, D16, D17): how the previous run ended, for
//! `daemon_started`.
//!
//! The daemon reads the previous record, then records its own run as
//! `running` as soon as its state directory is validated, before anything
//! that can fail later (the manifest's checks, the initial dump), and as
//! `stopped` at the end of a clean stop. `polywan remove-offload`, run by
//! the unit's `ExecStopPost=` after any exit, adds the service manager's
//! result to the record of its own invocation; when the record is of
//! another invocation (the run ended before recording `running`), it
//! writes a record of its own invocation's end (`ended`), so that the next
//! start never reports an earlier run's clean stop.

use tracing::{info, warn};

use crate::doc::PreviousRun;
use crate::state::{Data, RunRecord, RunState, ServiceResult, StateDir};

/// The service manager's identifier of this invocation (`INVOCATION_ID`).
pub fn invocation() -> Option<String> {
    std::env::var("INVOCATION_ID").ok().filter(|v| !v.is_empty())
}

/// The previous run's end, with its detail (the signal's name or the exit
/// status), from the record found at startup (IMPL-12).
pub fn previous_end(found: &Result<Data<RunRecord>, String>) -> (PreviousRun, Option<String>) {
    let Ok(Data::Found(r)) = found else {
        return (PreviousRun::Unknown, None);
    };
    // A result describes the run of the same invocation only.
    match &r.result {
        Some(x) if x.invocation_id == r.invocation_id => from_result(r.state, x),
        Some(_) => (PreviousRun::Unknown, None),
        None => match r.state {
            RunState::Stopped => (PreviousRun::Clean, None),
            RunState::Running => (PreviousRun::Unclean, None),
            RunState::Ended => (PreviousRun::Unknown, None),
        },
    }
}

/// The service manager's result, which takes precedence (IMPL-12): the
/// watchdog; a signal; an exit status; `clean` only for a recorded clean
/// stop whose process exited 0 with `SERVICE_RESULT=success`.
fn from_result(state: RunState, x: &ServiceResult) -> (PreviousRun, Option<String>) {
    let result = x.service_result.as_deref();
    let status = x.exit_status.clone();
    if result == Some("watchdog") {
        return (PreviousRun::Watchdog, status);
    }
    match x.exit_code.as_deref() {
        Some("killed" | "dumped") => (PreviousRun::Signal, status),
        Some("exited") => match status.as_deref() {
            Some("0") if result == Some("success") && state == RunState::Stopped => (PreviousRun::Clean, None),
            Some(_) => (PreviousRun::Exit, status),
            None => (PreviousRun::Unknown, None),
        },
        _ => (PreviousRun::Unknown, None),
    }
}

/// This invocation's record in `state`, without a result.
fn own(state: RunState, boot_id: &str, started: &str) -> RunRecord {
    RunRecord {
        state,
        boot_id: boot_id.to_owned(),
        started: started.to_owned(),
        invocation_id: invocation(),
        result: None,
    }
}

/// Startup: reads the previous record, then records this run as
/// `running`. A record that cannot be written is removed, so that the next
/// start does not take it for this run's; either failure is logged and
/// never stops the start. Returns the previous run's end.
pub fn start(dir: &StateDir, boot_id: &str, started: &str) -> (PreviousRun, Option<String>) {
    let found = dir.run_record().map_err(|e| e.to_string());
    match &found {
        Ok(Data::Discarded { error, .. }) => info!("run record discarded: {error}"),
        Err(e) => warn!("run record unreadable: {e}"),
        _ => {}
    }
    let end = previous_end(&found);
    if let Err(e) = dir.write_run_record(&own(RunState::Running, boot_id, started)) {
        warn!("recording this run: {e}; the next start may not know how it ended");
        if let Err(e) = dir.remove_run_record() {
            warn!("removing the previous run record: {e}");
        }
    }
    end
}

/// The end of a clean stop: the record says `stopped`.
pub fn stopped(dir: &StateDir, boot_id: &str, started: &str) {
    if let Err(e) = dir.write_run_record(&own(RunState::Stopped, boot_id, started)) {
        warn!("recording the clean stop: {e}");
    }
}

/// The service manager's result as `ExecStopPost=` receives it.
pub fn result_from_env() -> ServiceResult {
    let var = |k| std::env::var(k).ok().filter(|v: &String| !v.is_empty());
    ServiceResult {
        invocation_id: invocation(),
        service_result: var("SERVICE_RESULT"),
        exit_code: var("EXIT_CODE"),
        exit_status: var("EXIT_STATUS"),
    }
}

/// What `remove-offload` writes: the record of the same invocation with
/// its result (outside systemd, a record and a result both without an
/// identifier match), or, for a record of another invocation, missing or
/// unreadable, a record of this invocation's end.
pub fn completed(found: Option<RunRecord>, result: ServiceResult, boot_id: &str) -> RunRecord {
    match found {
        Some(mut r) if r.invocation_id == result.invocation_id => {
            r.result = Some(result);
            r
        }
        _ => RunRecord {
            state: RunState::Ended,
            boot_id: boot_id.to_owned(),
            started: String::new(),
            invocation_id: result.invocation_id.clone(),
            result: Some(result),
        },
    }
}

/// `remove-offload`'s completion, holding the instance lock (IMPL-5): the
/// state directory recorded in the runtime directory; any failure is
/// logged and never prevents the offload's removal.
pub fn complete(runtime_dir: &std::path::Path) {
    let dir = match crate::state::state_dir_record(runtime_dir) {
        Ok(Some(r)) => StateDir { path: r.state_dir },
        Ok(None) => {
            info!("no state directory recorded: the run record is not completed");
            return;
        }
        Err(e) => {
            warn!("the state directory's record: {e}; the run record is not completed");
            return;
        }
    };
    let found = match dir.run_record() {
        Ok(Data::Found(r)) => Some(r),
        Ok(_) => None,
        Err(e) => {
            warn!("run record: {e}; this run's end is recorded anew");
            None
        }
    };
    let record = completed(found, result_from_env(), &crate::state::boot_id().unwrap_or_default());
    match dir.write_run_record(&record) {
        Ok(()) => info!(state = ?record.state, "run record completed"),
        Err(e) => warn!("completing the run record: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(
        state: RunState,
        invocation: Option<&str>,
        result: Option<(&str, &str, &str, Option<&str>)>,
    ) -> RunRecord {
        RunRecord {
            state,
            boot_id: "b".into(),
            started: "t".into(),
            invocation_id: invocation.map(Into::into),
            result: result.map(|(r, c, s, i)| ServiceResult {
                invocation_id: i.map(Into::into),
                service_result: Some(r.into()),
                exit_code: Some(c.into()),
                exit_status: Some(s.into()),
            }),
        }
    }

    fn end(r: RunRecord) -> (PreviousRun, Option<String>) {
        previous_end(&Ok(Data::Found(r)))
    }

    /// IMPL-12's mapping, the service manager's result first.
    #[test]
    fn the_previous_end_follows_the_record_and_the_result() {
        use PreviousRun::*;
        let i = Some("x");
        assert_eq!(end(record(RunState::Stopped, i, None)), (Clean, None));
        assert_eq!(end(record(RunState::Running, i, None)), (Unclean, None));
        assert_eq!(end(record(RunState::Ended, i, None)), (Unknown, None));
        let with = |state, r, c, s| end(record(state, i, Some((r, c, s, i))));
        assert_eq!(with(RunState::Stopped, "success", "exited", "0"), (Clean, None));
        assert_eq!(
            with(RunState::Running, "watchdog", "dumped", "ABRT"),
            (Watchdog, Some("ABRT".into()))
        );
        assert_eq!(
            with(RunState::Running, "signal", "killed", "KILL"),
            (Signal, Some("KILL".into()))
        );
        assert_eq!(
            with(RunState::Running, "core-dump", "dumped", "SEGV"),
            (Signal, Some("SEGV".into()))
        );
        assert_eq!(
            with(RunState::Running, "exit-code", "exited", "1"),
            (Exit, Some("1".into()))
        );
        assert_eq!(
            with(RunState::Ended, "exit-code", "exited", "78"),
            (Exit, Some("78".into()))
        );
        // Never clean without a recorded clean stop, nor with an abnormal
        // result.
        assert_eq!(
            with(RunState::Running, "success", "exited", "0"),
            (Exit, Some("0".into()))
        );
        assert_eq!(
            with(RunState::Stopped, "timeout", "exited", "0"),
            (Exit, Some("0".into()))
        );
        assert_eq!(
            with(RunState::Stopped, "oom-kill", "killed", "KILL"),
            (Signal, Some("KILL".into()))
        );
        // A result of another invocation, a missing or unreadable record.
        assert_eq!(
            end(record(
                RunState::Stopped,
                i,
                Some(("success", "exited", "0", Some("y")))
            )),
            (Unknown, None)
        );
        assert_eq!(previous_end(&Ok(Data::Missing)), (Unknown, None));
        assert_eq!(previous_end(&Err("x".into())), (Unknown, None));
    }

    /// `remove-offload` completes its own invocation's record, and records
    /// the end of an invocation that never recorded its run.
    #[test]
    fn completion_never_touches_another_invocations_record() {
        let result = |i: Option<&str>| ServiceResult {
            invocation_id: i.map(Into::into),
            service_result: Some("exit-code".into()),
            exit_code: Some("exited".into()),
            exit_status: Some("1".into()),
        };
        let own = completed(Some(record(RunState::Running, Some("y"), None)), result(Some("y")), "b");
        assert_eq!((own.state, own.started.as_str()), (RunState::Running, "t"));
        assert_eq!(own.result, Some(result(Some("y"))));
        let other = completed(Some(record(RunState::Stopped, Some("x"), None)), result(Some("y")), "b");
        assert_eq!(other.state, RunState::Ended);
        assert_eq!(other.invocation_id.as_deref(), Some("y"));
        assert_eq!(end(other), (PreviousRun::Exit, Some("1".into())));
        // Outside systemd: both without an identifier match.
        let plain = completed(Some(record(RunState::Running, None, None)), result(None), "b");
        assert_eq!(plain.state, RunState::Running);
        let missing = completed(None, result(Some("y")), "b");
        assert_eq!(missing.state, RunState::Ended);
    }
}
