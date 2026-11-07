use super::*;

const MIN: u64 = 60_000;

fn at(ms: u64) -> When {
    When {
        boot: ms,
        wall: 1_800_000_000_000 + ms,
    }
}

fn id(n: &'static str) -> impl FnOnce(&mut State) -> String {
    move |s: &mut State| {
        s.next_id += 1;
        format!("<{}.{n}@example.com>", s.next_id)
    }
}

/// A batch of `n` changes named `tag`, admitted at `t`.
fn admit(s: &mut State, t: u64, tag: &str, n: usize) {
    for i in 0..n {
        s.add(at(t), 1000, format!("{tag}{i}\n"), false);
    }
    let b = s.take_batch(true).unwrap();
    s.admit(at(t), b, id("x"));
}

fn lines(c: &Contents) -> Vec<String> {
    c.changes.iter().map(|c| c.line.trim_end().to_owned()).collect()
}

fn stamp(boot_id: &str, ms: u64, synced: Option<bool>) -> Stamp {
    Stamp {
        wall: 1_800_000_000_000 + ms,
        boot: ms,
        boot_id: boot_id.into(),
        synced,
    }
}

#[test]
fn batches_retain_200_changes_and_64_kib() {
    let mut s = State::new("b");
    for i in 0..250 {
        s.add(at(0), 30_000, format!("change {i}\n"), false);
    }
    let b = s.batch.as_ref().unwrap();
    assert_eq!((b.changes.len(), b.omitted), (200, 50));
    assert_eq!(b.deadline, at(30_000));
    let mut s = State::new("b");
    for _ in 0..3 {
        s.add(at(0), 30_000, format!("{}\n", "x".repeat(30_000)), false);
    }
    let b = s.batch.as_ref().unwrap();
    assert_eq!((b.changes.len(), b.omitted), (2, 1));
}

#[test]
fn a_failure_delays_every_waiting_message_into_one_backlog_retried_until_accepted() {
    let mut s = State::new("b");
    admit(&mut s, 0, "a", 2);
    admit(&mut s, 10, "b", 1);
    let out = s.start(at(20), id("x")).unwrap();
    assert_eq!((out.shape, out.id.as_str()), (Shape::Notification, "<1.x@example.com>"));
    // Nothing else starts while it runs.
    assert!(s.start(at(20), id("x")).is_none());
    s.finished(at(1000), Outcome::Failed, MIN);
    assert!(s.waiting.is_empty());
    let bl = s.backlog.as_ref().unwrap();
    assert_eq!(lines(&bl.contents), ["a0", "a1", "b0"]);
    assert_eq!((bl.contents.messages, bl.shape), (2, Shape::Delayed));
    assert_eq!(s.delayed(), 2);
    // 1, 5 and 15 min after the first failure, then every 15 min, never
    // dropped.
    let mut now = 1000;
    let mut ids = Vec::new();
    for minutes in [1, 5, 15, 30, 45, 60] {
        let due = s.backlog.as_ref().unwrap().due.boot;
        assert_eq!(due, 1000 + minutes * MIN, "after {minutes} min");
        assert!(s.start(at(due - 1), id("x")).is_none());
        now = due;
        let out = s.start(at(now), id("x")).unwrap();
        assert_eq!(out.shape, Shape::Delayed);
        assert_eq!(out.first_failure, Some(at(1000)));
        ids.push(out.id);
        s.finished(at(now + 10), Outcome::Failed, MIN);
    }
    // Two messages combined: a new Message-ID, then the same while the
    // contents do not change.
    assert_ne!(ids[0], "<1.x@example.com>");
    assert!(ids.iter().all(|i| *i == ids[0]), "{ids:?}");
    let out = s.start(at(now + 15 * MIN), id("x")).unwrap();
    s.finished(at(now + 15 * MIN), Outcome::Accepted, MIN);
    assert!(s.backlog.is_none(), "{out:?}");
    assert_eq!(s.delayed(), 0);
}

#[test]
fn a_backlog_of_the_failed_message_alone_keeps_its_message_id() {
    let mut s = State::new("b");
    admit(&mut s, 0, "a", 1);
    let first = s.start(at(0), id("x")).unwrap().id;
    s.finished(at(0), Outcome::Failed, MIN);
    let retry = s.start(at(MIN), id("x")).unwrap();
    assert_eq!(retry.id, first);
    assert_eq!(retry.shape, Shape::Delayed);
    // A message admitted later joins it: new contents, a new Message-ID.
    s.finished(at(MIN), Outcome::Failed, MIN);
    admit(&mut s, 2 * MIN, "b", 1);
    assert!(s.waiting.is_empty(), "joined the backlog at once");
    let next = s.start(at(5 * MIN), id("x")).unwrap();
    assert_ne!(next.id, first);
    assert_eq!(lines(&next.contents), ["a0", "b0"]);
}

#[test]
fn acceptance_removes_only_what_the_snapshot_held() {
    let mut s = State::new("b");
    admit(&mut s, 0, "a", 2);
    s.start(at(0), id("x")).unwrap();
    s.finished(at(0), Outcome::Failed, MIN);
    let snap = s.start(at(MIN), id("x")).unwrap();
    assert_eq!(lines(&snap.contents), ["a0", "a1"]);
    // Admitted while it runs, with omissions and a suppressed count.
    for i in 0..202 {
        s.add(at(MIN + 1), 1000, format!("c{i}\n"), false);
    }
    let b = s.take_batch(true).unwrap();
    for _ in 0..3 {
        s.suppress();
    }
    s.admit(at(MIN + 1), b, id("x"));
    s.finished(at(MIN + 2), Outcome::Accepted, MIN);
    let bl = s.backlog.as_ref().unwrap();
    assert_eq!(bl.contents.changes.len(), 200);
    assert_eq!(bl.contents.changes.front().unwrap().line, "c0\n");
    assert_eq!(
        (bl.contents.omitted, bl.contents.suppressed, bl.contents.messages),
        (2, 3, 1)
    );
    // Due at once: the mail system accepts again.
    assert_eq!(bl.due, at(MIN + 2));
    let next = s.start(at(MIN + 2), id("x")).unwrap();
    assert_ne!(next.id, snap.id);
    s.finished(at(MIN + 3), Outcome::Accepted, MIN);
    assert!(s.backlog.is_none());
}

#[test]
fn the_backlog_keeps_the_most_recent_changes_and_its_snapshot_in_progress() {
    let mut s = State::new("b");
    admit(&mut s, 0, "a", 1);
    s.start(at(0), id("x")).unwrap();
    s.finished(at(0), Outcome::Failed, MIN);
    let budget = BODY_BYTES - crate::mail::body::RESERVE;
    let line = "y".repeat(1000);
    let batch = |s: &mut State, t: u64| {
        for _ in 0..50 {
            s.add(at(t), 1000, format!("{line}\n"), false);
        }
        let b = s.take_batch(true).unwrap();
        s.admit(at(t), b, id("x"));
    };
    batch(&mut s, 1);
    // The snapshot in flight holds a0 and the first batch.
    let snap = s.start(at(MIN), id("x")).unwrap();
    assert_eq!(snap.contents.changes.len(), 51);
    // More than the budget while it runs: the snapshot stays whole in the
    // state (Codex PK13B-C2), the oldest arrivals go, counted.
    for _ in 0..3 {
        batch(&mut s, MIN + 1);
    }
    let bl = s.backlog.as_ref().unwrap();
    assert!(bl.contents.bytes() <= budget);
    let max = s.in_flight.as_ref().unwrap().max_seq;
    assert_eq!(bl.contents.changes.iter().filter(|c| c.seq <= max).count(), 51);
    let kept_after = bl.contents.changes.len() as u64 - 51;
    assert_eq!(bl.contents.omitted, 150 - kept_after);
    // A failure: the bounds now apply to the oldest too (here everything
    // left fits), each drop counted once.
    s.finished(at(MIN + 2), Outcome::Failed, MIN);
    let bl = s.backlog.as_ref().unwrap();
    assert!(bl.contents.bytes() <= budget);
    assert_eq!(bl.contents.omitted, 201 - bl.contents.changes.len() as u64);
    assert_eq!(bl.contents.messages_omitted, 2, "two arrivals' batches dropped whole");
    assert_eq!(bl.contents.changes.front().unwrap().line, "a0\n");
}

#[test]
fn accelerated_retries_keep_the_schedule_and_come_at_most_once_a_minute() {
    let mut s = State::new("b");
    admit(&mut s, 0, "a", 1);
    s.start(at(0), id("x")).unwrap();
    s.finished(at(0), Outcome::Failed, MIN);
    s.start(at(MIN), id("x")).unwrap();
    s.finished(at(MIN), Outcome::Failed, MIN);
    assert_eq!(s.backlog.as_ref().unwrap().due, at(5 * MIN));
    assert!(s.accelerate(at(2 * MIN), MIN, false));
    assert!(s.start(at(2 * MIN), id("x")).is_some());
    s.finished(at(2 * MIN + 10), Outcome::Failed, MIN);
    // The schedule goes on from the first failure.
    assert_eq!(s.backlog.as_ref().unwrap().due, at(5 * MIN));
    // Within a minute of the last accelerated retry: none.
    assert!(!s.accelerate(at(2 * MIN + 30_000), MIN, false));
    assert!(s.accelerate(at(3 * MIN + 1), MIN, false));
    // The first passed round of a run is not limited.
    s.start(at(3 * MIN + 1), id("x")).unwrap();
    s.finished(at(3 * MIN + 2), Outcome::Failed, MIN);
    assert!(s.accelerate(at(3 * MIN + 3), MIN, true));
}

#[test]
fn suppression_notices_and_counts_join_the_backlog() {
    let mut s = State::new("b");
    s.notice(at(0), id("x"));
    assert_eq!(s.waiting[0].shape, Shape::Suppressed);
    s.start(at(0), id("x")).unwrap();
    s.finished(at(0), Outcome::Failed, MIN);
    s.notice(at(1), id("x"));
    let bl = s.backlog.as_ref().unwrap();
    assert!(bl.contents.notice);
    assert_eq!(bl.contents.messages, 2);
}

#[test]
fn waiting_messages_are_bounded_and_discarded_with_email() {
    let mut s = State::new("b");
    for i in 0..10 {
        admit(&mut s, i, "m", 1);
    }
    assert_eq!(
        s.evicted,
        ["<1.x@example.com>", "<2.x@example.com>"],
        "evicted at once, kept for the log"
    );
    assert_eq!(s.waiting.len(), WAITING);
    assert_eq!(s.waiting.front().unwrap().id, "<3.x@example.com>", "the oldest evicted");
    s.add(at(20), 1000, "x\n".into(), false);
    s.outage_started(0, stamp("b", 0, Some(true)));
    assert_eq!(s.discard(), WAITING + 1);
    assert!(s.waiting.is_empty() && s.batch.is_none());
    assert_eq!(s.outages.len(), 1, "the outage records are kept");
}

/// An outage with messages delayed meanwhile: one summary, the held batch
/// and the backlog combined, the latest outage first.
#[test]
fn an_outage_end_composes_one_summary_from_the_backlog_and_the_held_batch() {
    let mut s = State::new("b");
    s.outage_started(0, stamp("b", 0, Some(true)));
    admit(&mut s, 1000, "lost", 1);
    s.start(at(1000), id("x")).unwrap();
    s.finished(at(2000), Outcome::Failed, MIN);
    // The end, and the batch that carries outage_ended.
    let started = s.outage_ended(
        0,
        stamp("b", 0, Some(true)),
        stamp("b", 30 * MIN, Some(true)),
        at(30 * MIN),
        30_000,
        true,
    );
    assert!(started);
    s.add(at(30 * MIN), 30_000, "outage_ended\n".into(), true);
    s.paths_back(
        0,
        &[Back {
            path: "a ipv4".into(),
            wall: 1,
        }],
    );
    // Frozen until the window closes: no retry, no acceleration.
    assert!(!s.accelerate(at(30 * MIN + 1), MIN, false));
    assert!(!s.submission_due(at(30 * MIN + 1)));
    assert_eq!(s.next_wake(false), Some(30 * MIN + 30_000));
    let b = s.take_batch(true);
    assert!(b.is_none() && s.held.is_some(), "held for the recovery");
    // Two outages within one window: the second's end extends it.
    s.outage_started(1, stamp("b", 30 * MIN + 5000, Some(true)));
    s.outage_ended(
        1,
        stamp("b", 30 * MIN + 5000, Some(true)),
        stamp("b", 30 * MIN + 9000, Some(true)),
        at(30 * MIN + 9000),
        30_000,
        true,
    );
    assert_eq!(s.recovery.as_ref().unwrap().closes, at(30 * MIN + 39_000));
    let fresh = s.compose(at(30 * MIN + 39_000), vec!["b ipv4".into()], id("x"));
    assert!(!fresh, "combined with the backlog");
    let bl = s.backlog.as_ref().unwrap();
    assert_eq!(bl.shape, Shape::Summary);
    assert_eq!(bl.contents.outages, [1, 0]);
    assert_eq!(lines(&bl.contents), ["lost0", "outage_ended"]);
    assert_eq!(bl.due, at(30 * MIN + 39_000), "submitted at once");
    let out = s.start(at(30 * MIN + 39_000), id("x")).unwrap();
    assert_eq!(out.shape, Shape::Summary);
    // A failed summary keeps its layout at every retry.
    s.finished(at(30 * MIN + 40_000), Outcome::Failed, MIN);
    // The schedule from the first failure (2 s): 45 min.
    let due = s.backlog.as_ref().unwrap().due;
    assert_eq!(due, at(45 * MIN + 2000));
    let out = s.start(due, id("x")).unwrap();
    assert_eq!(out.shape, Shape::Summary);
    s.finished(due, Outcome::Accepted, MIN);
    assert!(s.backlog.is_none());
    assert!(s.outages.is_empty(), "retired once nothing refers to them");
}

#[test]
fn an_outage_without_failures_still_gives_one_summary() {
    let mut s = State::new("b");
    s.outage_started(0, stamp("b", 0, Some(true)));
    // Accepted during the outage (a local mail system).
    admit(&mut s, 1000, "during", 1);
    s.start(at(1000), id("x")).unwrap();
    s.finished(at(1001), Outcome::Accepted, MIN);
    s.outage_ended(
        0,
        stamp("b", 0, Some(true)),
        stamp("b", 5000, Some(true)),
        at(5000),
        1000,
        true,
    );
    s.add(at(5000), 1000, "outage_ended\n".into(), true);
    assert!(s.take_batch(true).is_none());
    assert!(s.compose(at(6000), Vec::new(), id("x")), "a new message, counted once");
    assert_eq!(s.waiting.len(), 1);
    assert_eq!(s.waiting[0].shape, Shape::Summary);
    assert_eq!(s.waiting[0].contents.outages, [0]);
}

#[test]
fn a_summary_waiting_when_the_next_outage_ends_reports_both() {
    let mut s = State::new("b");
    s.outage_started(0, stamp("b", 0, Some(true)));
    s.outage_ended(
        0,
        stamp("b", 0, Some(true)),
        stamp("b", 1000, Some(true)),
        at(1000),
        1000,
        true,
    );
    s.compose(at(2000), Vec::new(), id("x"));
    s.start(at(2000), id("x")).unwrap();
    s.finished(at(2001), Outcome::Failed, MIN);
    assert_eq!(s.backlog.as_ref().unwrap().shape, Shape::Summary);
    s.outage_started(1, stamp("b", 3000, Some(true)));
    s.outage_ended(
        1,
        stamp("b", 3000, Some(true)),
        stamp("b", 4000, Some(true)),
        at(4000),
        1000,
        true,
    );
    s.compose(at(5000), Vec::new(), id("x"));
    assert_eq!(s.backlog.as_ref().unwrap().contents.outages, [1, 0]);
}

#[test]
fn without_outage_ended_no_summary_is_composed() {
    let mut s = State::new("b");
    s.outage_started(0, stamp("b", 0, Some(true)));
    admit(&mut s, 10, "a", 1);
    s.start(at(10), id("x")).unwrap();
    s.finished(at(10), Outcome::Failed, MIN);
    assert!(!s.outage_ended(
        0,
        stamp("b", 0, Some(true)),
        stamp("b", 1000, Some(true)),
        at(1000),
        1000,
        false
    ));
    assert!(s.recovery.is_none());
    assert!(s.outages.is_empty());
    assert!(s.accelerate(at(1000), MIN, false), "the line back accelerates as usual");
    assert_eq!(s.start(at(1000), id("x")).unwrap().shape, Shape::Delayed);
}

#[test]
fn lost_outage_records_are_counted() {
    let mut s = State::new("b");
    s.outage_started(0, stamp("b", 0, None));
    // Ids 1 and 2 never received.
    s.outage_ended(3, stamp("b", 10, None), stamp("b", 20, None), at(20), 1000, true);
    assert_eq!(s.outages_omitted, 2);
    s.compose(at(1020), Vec::new(), id("x"));
    assert_eq!(s.waiting[0].contents.outages_omitted, 2);
    assert_eq!(s.outages_omitted, 0);
}

#[test]
fn a_restart_queues_the_submission_in_progress_again_with_its_message_id() {
    let mut s = State::new("b");
    admit(&mut s, 0, "a", 1);
    admit(&mut s, 0, "b", 1);
    let out = s.start(at(0), id("x")).unwrap();
    let saved: State = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
    let mut s = saved;
    s.resume("b", at(100), MIN);
    assert!(s.in_flight.is_none());
    let again = s.start(at(100), id("x")).unwrap();
    assert_eq!(again.id, out.id);
    // A backlog's snapshot likewise.
    s.finished(at(100), Outcome::Failed, MIN);
    let snap = s.start(at(MIN + 100), id("x")).unwrap();
    let mut s: State = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
    s.resume("b", at(MIN + 200), MIN);
    let again = s.start(at(MIN + 200), id("x")).unwrap();
    assert_eq!(again.id, snap.id);
}

#[test]
fn across_a_reboot_due_times_follow_the_system_clock_within_15_minutes() {
    let mut s = State::new("b1");
    admit(&mut s, 0, "a", 1);
    s.start(at(0), id("x")).unwrap();
    s.finished(at(0), Outcome::Failed, MIN);
    s.start(at(MIN), id("x")).unwrap();
    s.finished(at(MIN), Outcome::Failed, MIN);
    // Due at 5 min by the wall clock (1_800_000_300_000).
    let mut a = s.clone();
    // Rebooted 2 min later: boottime restarts at 10 s.
    a.resume(
        "b2",
        When {
            boot: 10_000,
            wall: 1_800_000_000_000 + 3 * MIN,
        },
        MIN,
    );
    assert_eq!(a.backlog.as_ref().unwrap().due.boot, 10_000 + 2 * MIN);
    // The schedule goes on from the first failure, by the system clock.
    assert_eq!(a.backlog.as_ref().unwrap().first_failure.boot, 0);
    let mut b = s.clone();
    b.resume(
        "b2",
        When {
            boot: 10_000,
            wall: 1_800_000_000_000 + 60 * MIN,
        },
        MIN,
    );
    assert_eq!(b.backlog.as_ref().unwrap().due.boot, 10_000, "already due: at once");
    // A clock set back by an hour: at most 15 min.
    let mut c = s;
    c.resume(
        "b2",
        When {
            boot: 10_000,
            wall: 1_800_000_000_000 - 60 * MIN,
        },
        MIN,
    );
    assert_eq!(c.backlog.as_ref().unwrap().due.boot, 10_000 + 15 * MIN);
}

#[test]
fn durations_across_a_reboot_are_uncertain_without_synchronisation() {
    use crate::mail::body::outage_duration;
    let floor = 1_793_491_200_000;
    let a = stamp("b1", 1000, Some(true));
    // Within one boot: CLOCK_BOOTTIME, exact.
    assert_eq!(outage_duration(&a, &stamp("b1", 61_000, None), floor), (60_000, None));
    // Across a reboot: by the system clock.
    let b = stamp("b2", 61_000, Some(true));
    assert_eq!(outage_duration(&a, &b, floor), (60_000, None));
    assert!(outage_duration(&a, &stamp("b2", 61_000, None), floor).1.is_some());
    assert!(
        outage_duration(&a, &stamp("b2", 61_000, Some(false)), floor)
            .1
            .is_some()
    );
    let back = Stamp {
        wall: 1_000,
        ..stamp("b2", 0, Some(true))
    };
    assert!(outage_duration(&a, &back, floor).1.is_some(), "the clock went back");
    let early = Stamp {
        wall: floor - 1,
        ..stamp("b0", 0, Some(true))
    };
    let later = Stamp {
        wall: floor + 1000,
        ..stamp("b2", 0, Some(true))
    };
    assert!(outage_duration(&early, &later, floor).1.is_some(), "before the build");
}

#[test]
fn the_summary_comes_first_and_is_never_cut() {
    use crate::mail::body::{Context, render};
    let mut s = State::new("b");
    s.outage_started(0, stamp("b", 0, Some(true)));
    s.outage_ended(
        0,
        stamp("b", 0, Some(true)),
        stamp("b", 3_723_000, Some(true)),
        at(3_723_000),
        1000,
        true,
    );
    s.paths_back(
        0,
        &[Back {
            path: "a ipv4".into(),
            wall: 1_800_000_000_000 + 3_723_000,
        }],
    );
    for i in 0..200 {
        s.add(
            at(3_723_000),
            1000,
            format!("2026-11-07T00:00:00.000Z path_state_changed a ipv4: change {i}\n"),
            true,
        );
    }
    s.take_batch(true);
    s.compose(at(3_724_000), vec!["b ipv6".into()], id("x"));
    let m = &s.waiting[0];
    let body = render(
        m.shape,
        &m.contents,
        &Context {
            host: Some("gw"),
            max_per_hour: 20,
            outages: &s.outages,
            first_failure: None,
        },
    );
    assert!(body.starts_with("PolyWAN on gw: outage summary\n\nConnectivity was lost at 2027-01-15T08:00:00.000Z and returned at 2027-01-15T09:02:03.000Z, after 1 h 2 min 3 s.\n"), "{body}");
    assert!(
        body.contains("Lines back, in order:\n  a ipv4 at 2027-01-15T09:02:03.000Z\n"),
        "{body}"
    );
    assert!(
        body.contains("Still down when this summary was composed: b ipv6."),
        "{body}"
    );
    assert!(body.contains("change 199"), "{body}");
    assert!(body.len() <= BODY_BYTES);
}

/// The batch opened by `outage_ended` closes a little after the window
/// (the window counts from the State's end, the batch from the event's
/// arrival): the summary takes it, nothing is sent separately.
#[test]
fn the_summary_takes_the_open_batch_that_carries_outage_ended() {
    let mut s = State::new("b");
    s.outage_started(0, stamp("b", 0, Some(true)));
    s.outage_ended(
        0,
        stamp("b", 0, Some(true)),
        stamp("b", 5000, Some(true)),
        at(5000),
        1000,
        true,
    );
    s.add(at(5010), 1000, "outage_ended\n".into(), true);
    s.compose(at(6000), Vec::new(), id("x"));
    assert!(s.batch.is_none() && s.held.is_none());
    assert_eq!(lines(&s.waiting[0].contents), ["outage_ended"]);
}

/// A backlog older than the boot keeps its schedule's phase (Codex
/// PK13B-C10): failing for an hour, rebooted, the next retry after a
/// failure is at 75 min, not at 1 min.
#[test]
fn a_reboot_keeps_the_schedule_phase_of_an_old_backlog() {
    let mut s = State::new("b1");
    admit(&mut s, 0, "a", 1);
    s.start(at(0), id("x")).unwrap();
    s.finished(at(0), Outcome::Failed, MIN);
    s.resume(
        "b2",
        When {
            boot: 10_000,
            wall: 1_800_000_000_000 + 61 * MIN,
        },
        MIN,
    );
    let now = When {
        boot: 10_000,
        wall: 1_800_000_000_000 + 61 * MIN,
    };
    s.start(now, id("x")).unwrap();
    s.finished(now, Outcome::Failed, MIN);
    assert_eq!(s.backlog.as_ref().unwrap().due.boot, 10_000 + 14 * MIN);
}

/// The State's records merged in identifier order (Codex PK13B-C3): an
/// ended outage never seen, beside a newer open one, starts its recovery.
#[test]
fn an_unseen_ended_outage_beside_a_newer_open_one_is_not_lost() {
    let mut s = State::new("b");
    s.outage_ended(0, stamp("b", 0, None), stamp("b", 10, None), at(10), 1000, true);
    s.outage_started(1, stamp("b", 20, None));
    assert_eq!(s.outages_omitted, 0);
    assert_eq!(s.recovery.as_ref().map(|r| r.outage), Some(0));
    assert_eq!(s.outages.len(), 2);
}

/// `outage_ended` read before the State's decision (two channels, Codex
/// PK13B-C21), with a coalescing window of 0: held, then composed into
/// the summary once the decision arrives; after a restart without the
/// decision, an ordinary batch again.
#[test]
fn an_outage_ended_batch_read_before_the_decision_waits_for_it() {
    let mut s = State::new("b");
    s.outage_started(0, stamp("b", 0, Some(true)));
    s.add(at(5000), 0, "outage_ended\n".into(), true);
    assert!(s.take_batch(true).is_none() && s.held.is_some());
    let mut restarted = s.clone();
    // A newer batch was open at the stop: kept with the released one.
    restarted.add(at(5500), 1000, "later\n".into(), false);
    s.outage_ended(
        0,
        stamp("b", 0, Some(true)),
        stamp("b", 5000, Some(true)),
        at(5000),
        0,
        true,
    );
    s.compose(at(5000), Vec::new(), id("x"));
    assert_eq!(lines(&s.waiting[0].contents), ["outage_ended"]);
    restarted.resume("b", at(6000), MIN);
    assert!(restarted.held.is_none());
    let b = restarted.take_batch(true).unwrap();
    let kept: Vec<&str> = b.changes.iter().map(|c| c.line.trim_end()).collect();
    assert_eq!(kept, ["outage_ended", "later"]);
}
