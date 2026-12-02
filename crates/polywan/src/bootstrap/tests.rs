//! The bootstrap windows' lifecycle (design note 9 D13, AS-70's unit
//! part): triggers, the 10-minute allowance across restarts, the record
//! written first, the revalidation, closings, an unreadable record.

use super::*;

fn cfg(bootstrap: bool, kill_switch: bool) -> Resolved {
    crate::config::resolved(&format!(
        "[routing]\noverlay_kill_switch = {kill_switch}\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n\
         [[overlay]]\ninterface = \"wg0\"\nbootstrap_dns = {bootstrap}\n"
    ))
}

fn seen(need: Need) -> BTreeMap<String, Observed> {
    [(
        "wg0".to_owned(),
        Observed {
            ifindex: (need != Need::Absent).then_some(9),
            need,
            can_send: need == Need::Ready,
        },
    )]
    .into()
}

fn ready() -> BTreeSet<UplinkId> {
    [UplinkId::new(1).unwrap()].into()
}

const MIN: u64 = 60_000;

/// Opens wg0's window at `now` through the record's write.
fn open(w: &mut Windows, c: &Resolved, now: u64) -> Vec<NewEvent> {
    let (_, write) = w.evaluate(c, &seen(Need::Bootstrap), &ready(), now, || 7);
    let write = write.expect("an opening to write");
    assert_eq!(write.record.opened["wg0"], now);
    w.written(write.seq, Ok(()), c, &seen(Need::Bootstrap), &ready(), now + 5)
}

#[test]
fn a_window_opens_at_startup_and_closes_when_the_peers_have_endpoints() {
    let c = cfg(true, true);
    let mut w = Windows::new(&c, "boot", Ok(Some(WindowRecord::default())), true, 10 * MIN);
    // Not known yet: it waits, it does not give up.
    let (_, write) = w.evaluate(&c, &seen(Need::Unknown), &ready(), 10 * MIN, || 1);
    assert!(write.is_none());
    let events = open(&mut w, &c, 10 * MIN);
    assert_eq!(events.len(), 1);
    assert_eq!(w.windows()[0].deadline_ms, 10 * MIN + LENGTH_MS);
    assert_eq!(w.polled(), BTreeSet::from(["wg0".to_owned()]));
    assert_eq!(w.status(&c, 10 * MIN)[0].state, "open");
    let (events, _) = w.evaluate(&c, &seen(Need::Ready), &ready(), 10 * MIN + 3000, || 2);
    assert!(matches!(
        events[0].body,
        EventBody::BootstrapWindowChanged {
            reason: Some(BootstrapWindowReason::Complete),
            ..
        }
    ));
    assert!(w.windows().is_empty());
    let st = &w.status(&c, 10 * MIN + 3000)[0];
    assert_eq!(st.state, "closed");
    assert!(st.next_allowed.is_some(), "the allowance is spent");
}

#[test]
fn at_most_one_window_in_ten_minutes_restarts_included() {
    let c = cfg(true, true);
    let mut w = Windows::new(&c, "boot", Ok(Some(WindowRecord::default())), true, 0);
    open(&mut w, &c, MIN);
    let (events, _) = w.evaluate(&c, &seen(Need::Bootstrap), &ready(), MIN + LENGTH_MS, || 2);
    assert!(matches!(
        events[0].body,
        EventBody::BootstrapWindowChanged {
            reason: Some(BootstrapWindowReason::Expired),
            ..
        }
    ));
    // A restart in the same boot reads the record: no window before 11 min.
    let record = WindowRecord {
        boot_id: "boot".into(),
        opened: [("wg0".to_owned(), MIN)].into(),
    };
    let mut again = Windows::new(&c, "boot", Ok(Some(record.clone())), true, 5 * MIN);
    assert!(
        again
            .evaluate(&c, &seen(Need::Bootstrap), &ready(), 5 * MIN, || 3)
            .1
            .is_none()
    );
    // Readiness lost and regained is a trigger, still within the limit.
    again.evaluate(&c, &seen(Need::Bootstrap), &BTreeSet::new(), 6 * MIN, || 4);
    assert!(
        again
            .evaluate(&c, &seen(Need::Bootstrap), &ready(), 7 * MIN, || 5)
            .1
            .is_none()
    );
    // After it, an opening attempt (the interface appears again) opens one.
    again.evaluate(&c, &seen(Need::Absent), &ready(), 11 * MIN, || 6);
    assert!(
        again
            .evaluate(&c, &seen(Need::Bootstrap), &ready(), 11 * MIN + 1, || 7)
            .1
            .is_some()
    );
    // Another boot's record allows one at once.
    let mut other = Windows::new(&c, "boot2", Ok(Some(record)), true, MIN + 1);
    assert!(
        other
            .evaluate(&c, &seen(Need::Bootstrap), &ready(), MIN + 1, || 8)
            .1
            .is_some()
    );
}

#[test]
fn no_trigger_no_window() {
    let c = cfg(true, true);
    let mut w = Windows::new(&c, "boot", Ok(Some(WindowRecord::default())), true, 0);
    // Startup found it able to start: decided, nothing due afterwards.
    w.evaluate(&c, &seen(Need::Ready), &ready(), 0, || 1);
    assert!(w.evaluate(&c, &seen(Need::Bootstrap), &ready(), 1000, || 2).1.is_none());
    // An unchanged reload is no trigger; enabling the option is.
    assert!(w.reload(&c, &c).is_empty());
    assert!(w.evaluate(&c, &seen(Need::Bootstrap), &ready(), 2000, || 3).1.is_none());
    let off = cfg(false, true);
    w.reload(&c, &off);
    w.reload(&off, &c);
    assert!(w.evaluate(&c, &seen(Need::Bootstrap), &ready(), 3000, || 4).1.is_some());
}

#[test]
fn the_record_comes_first_and_the_opening_is_checked_again() {
    let c = cfg(true, true);
    let mut w = Windows::new(&c, "boot", Ok(Some(WindowRecord::default())), true, 0);
    let (_, write) = w.evaluate(&c, &seen(Need::Bootstrap), &ready(), 0, || 1);
    let write = write.unwrap();
    assert!(w.windows().is_empty(), "nothing before the record is written");
    // A failed write opens nothing and leaves the allowance.
    assert!(
        w.written(write.seq, Err("EIO".into()), &c, &seen(Need::Bootstrap), &ready(), 10)
            .is_empty()
    );
    assert!(w.windows().is_empty());
    assert!(w.status(&c, 10)[0].next_allowed.is_none());
    // Written, but the peers got their endpoints meanwhile: no window, the
    // allowance spent.
    w.reload(&cfg(false, true), &c);
    let (_, write) = w.evaluate(&c, &seen(Need::Bootstrap), &ready(), 20, || 2);
    let write = write.unwrap();
    assert!(
        w.written(write.seq, Ok(()), &c, &seen(Need::Ready), &ready(), 30)
            .is_empty()
    );
    assert!(w.windows().is_empty());
    assert!(w.status(&c, 30)[0].next_allowed.is_some());
}

#[test]
fn the_kill_switch_off_closes_and_an_unreadable_record_blocks() {
    let c = cfg(true, true);
    let mut w = Windows::new(&c, "boot", Ok(Some(WindowRecord::default())), true, 0);
    open(&mut w, &c, 0);
    let events = w.reload(&c, &cfg(true, false));
    assert!(matches!(
        events[0].body,
        EventBody::BootstrapWindowChanged {
            reason: Some(BootstrapWindowReason::Config),
            ..
        }
    ));
    let mut missing = Windows::new(&c, "boot", Ok(None), true, 0);
    assert!(missing.record_missing(0).is_some());
    assert!(
        missing
            .evaluate(&c, &seen(Need::Bootstrap), &ready(), 1000, || 1)
            .1
            .is_none()
    );
    assert!(missing.record_missing(RECORD_MISSING_MS).is_none());
    // A first start, with no manifest yet: nothing missing.
    assert!(Windows::new(&c, "boot", Ok(None), false, 0).record_missing(0).is_none());
    assert!(
        Windows::new(&c, "boot", Err("corrupt".into()), false, 0)
            .record_missing(0)
            .is_some()
    );
    let mut stopped = Windows::new(&c, "boot", Ok(Some(WindowRecord::default())), true, 0);
    open(&mut stopped, &c, 0);
    assert_eq!(stopped.stop().len(), 1);
}

#[test]
fn an_expiry_lasts_until_the_overlay_can_start_or_a_window_opens() {
    // FR-ROUTE-7's warning under the kill switch: the window closed at its
    // bound while the overlay still waited, with the next opening's time.
    let c = cfg(true, true);
    let mut w = Windows::new(&c, "boot", Ok(Some(WindowRecord::default())), true, 0);
    open(&mut w, &c, MIN);
    assert!(w.expired().is_empty(), "open, not expired");
    w.evaluate(&c, &seen(Need::Bootstrap), &ready(), MIN + LENGTH_MS, || 2);
    let next = *w.expired().get("wg0").expect("expired while waiting");
    let in_eight = SystemTime::now() + Duration::from_millis(ALLOWANCE_MS - LENGTH_MS);
    let off = next.duration_since(in_eight).unwrap_or_else(|e| e.duration());
    assert!(
        off < Duration::from_secs(1),
        "the next opening, 8 minutes after the expiry"
    );
    // Fixed at the expiry: a later pass keeps the same time (the clocks in
    // step: the test's boottime does not move with the wall clock).
    w.evaluate(&c, &seen(Need::Unknown), &ready(), MIN + LENGTH_MS, || 3);
    assert_eq!(w.expired().get("wg0"), Some(&next));
    // A window opening again ends it.
    w.evaluate(&c, &seen(Need::Absent), &ready(), 11 * MIN, || 4);
    open(&mut w, &c, 11 * MIN + 1);
    assert!(w.expired().is_empty());
    // An overlay that can start ends it, as does the kill switch turned off.
    w.evaluate(&c, &seen(Need::Bootstrap), &ready(), 11 * MIN + 1 + LENGTH_MS, || 5);
    assert!(!w.expired().is_empty());
    w.evaluate(&c, &seen(Need::Ready), &ready(), 15 * MIN, || 6);
    assert!(w.expired().is_empty());
    let mut v = Windows::new(&c, "boot", Ok(Some(WindowRecord::default())), true, 0);
    open(&mut v, &c, MIN);
    v.evaluate(&c, &seen(Need::Bootstrap), &ready(), MIN + LENGTH_MS, || 2);
    v.reload(&c, &cfg(true, false));
    assert!(v.expired().is_empty());
    // A window that completed is no expiry.
    let mut u = Windows::new(&c, "boot", Ok(Some(WindowRecord::default())), true, 0);
    open(&mut u, &c, MIN);
    u.evaluate(&c, &seen(Need::Ready), &ready(), MIN + 1000, || 2);
    u.evaluate(&c, &seen(Need::Bootstrap), &ready(), MIN + LENGTH_MS, || 3);
    assert!(u.expired().is_empty());
}

#[test]
fn an_opening_refused_by_the_limit_warns_as_an_expiry() {
    // A restart 4 minutes after the last opening finds wg0 waiting: no
    // window before 11 minutes, so the warning names that time.
    let c = cfg(true, true);
    let record = WindowRecord {
        boot_id: "boot".into(),
        opened: [("wg0".to_owned(), MIN)].into(),
    };
    let mut w = Windows::new(&c, "boot", Ok(Some(record.clone())), true, 5 * MIN);
    let (_, write) = w.evaluate(&c, &seen(Need::Bootstrap), &ready(), 5 * MIN, || 1);
    assert!(write.is_none());
    let next = *w.expired().get("wg0").expect("refused while waiting");
    let in_six = SystemTime::now() + Duration::from_millis(6 * MIN);
    let off = next.duration_since(in_six).unwrap_or_else(|e| e.duration());
    assert!(off < Duration::from_secs(1), "{off:?}");
    // One that finds it able to start, or not knowing yet, is none.
    let mut ok = Windows::new(&c, "boot", Ok(Some(record.clone())), true, 5 * MIN);
    ok.evaluate(&c, &seen(Need::Unknown), &ready(), 5 * MIN, || 1);
    assert!(ok.expired().is_empty());
    ok.evaluate(&c, &seen(Need::Ready), &ready(), 5 * MIN, || 2);
    assert!(ok.expired().is_empty());
    // After the limit, the interface appearing again opens a window, which
    // ends it.
    w.evaluate(&c, &seen(Need::Absent), &ready(), 11 * MIN, || 2);
    open(&mut w, &c, 11 * MIN + 1);
    assert!(w.expired().is_empty());
}

#[test]
fn the_time_named_follows_a_wall_clock_step() {
    let c = cfg(true, true);
    let mut w = Windows::new(&c, "boot", Ok(Some(WindowRecord::default())), true, 0);
    open(&mut w, &c, MIN);
    w.evaluate(&c, &seen(Need::Bootstrap), &ready(), MIN + LENGTH_MS, || 2);
    let named = w.expired()["wg0"];
    // Within a second: kept, so that the warning's text stays the same.
    w.expired.get_mut("wg0").unwrap().wall = named - Duration::from_millis(500);
    // (The test's boottime stays put: the wall clock is what moves.)
    w.evaluate(&c, &seen(Need::Bootstrap), &ready(), MIN + LENGTH_MS, || 3);
    assert_eq!(w.expired()["wg0"], named - Duration::from_millis(500));
    // The clock stepped by ten minutes since the expiry: the boottime
    // deadline decides, the time named follows it.
    w.expired.get_mut("wg0").unwrap().wall = named - Duration::from_secs(600);
    w.evaluate(&c, &seen(Need::Bootstrap), &ready(), MIN + LENGTH_MS, || 4);
    let now = w.expired()["wg0"];
    let off = now.duration_since(named).unwrap_or_else(|e| e.duration());
    assert!(off < Duration::from_secs(1), "{off:?}");
    let status = &w.status(&c, MIN + LENGTH_MS)[0];
    assert_eq!(status.next_allowed.as_deref(), Some(rfc3339(now).as_str()));
}

#[test]
fn another_open_window_suspends_the_expiry() {
    // The exception is host-wide: while wg1's window is open, wg0's lookups
    // pass too, so wg0's expiry is not reported.
    let c = crate::config::resolved(
        "[routing]\noverlay_kill_switch = true\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n\
         [[overlay]]\ninterface = \"wg0\"\nbootstrap_dns = true\n[[overlay]]\ninterface = \"wg1\"\nbootstrap_dns = true\n",
    );
    let both = |a: Need, b: Need| -> BTreeMap<String, Observed> {
        [("wg0", a, 9), ("wg1", b, 10)]
            .into_iter()
            .map(|(i, need, x)| {
                (
                    i.to_owned(),
                    Observed {
                        ifindex: (need != Need::Absent).then_some(x),
                        need,
                        can_send: need == Need::Ready,
                    },
                )
            })
            .collect()
    };
    let mut w = Windows::new(&c, "boot", Ok(Some(WindowRecord::default())), true, 0);
    let (_, write) = w.evaluate(&c, &both(Need::Bootstrap, Need::Absent), &ready(), MIN, || 1);
    let write = write.expect("wg0's opening");
    w.written(
        write.seq,
        Ok(()),
        &c,
        &both(Need::Bootstrap, Need::Absent),
        &ready(),
        MIN + 5,
    );
    // wg1 appears and opens its window shortly before wg0's expires.
    let (_, write) = w.evaluate(
        &c,
        &both(Need::Bootstrap, Need::Bootstrap),
        &ready(),
        MIN + LENGTH_MS - 1000,
        || 2,
    );
    let write = write.expect("wg1's opening");
    let at = MIN + LENGTH_MS - 1000;
    w.written(
        write.seq,
        Ok(()),
        &c,
        &both(Need::Bootstrap, Need::Bootstrap),
        &ready(),
        at + 5,
    );
    w.evaluate(
        &c,
        &both(Need::Bootstrap, Need::Bootstrap),
        &ready(),
        MIN + LENGTH_MS,
        || 3,
    );
    assert!(w.expired().is_empty(), "wg1's window open");
    assert!(w.status(&c, MIN + LENGTH_MS)[0].next_allowed.is_some());
    // wg1's window ends (it starts): wg0's expiry is reported.
    w.evaluate(
        &c,
        &both(Need::Bootstrap, Need::Ready),
        &ready(),
        MIN + LENGTH_MS + 2000,
        || 4,
    );
    assert_eq!(w.expired().keys().collect::<Vec<_>>(), ["wg0"]);
}

#[test]
fn a_write_that_opens_nothing_moves_the_expirys_deadline() {
    // The record is written (the allowance consumed) but the line was lost
    // meanwhile: no window, and the expiry names the new deadline.
    let c = cfg(true, true);
    let mut w = Windows::new(&c, "boot", Ok(Some(WindowRecord::default())), true, 0);
    open(&mut w, &c, MIN);
    w.evaluate(&c, &seen(Need::Bootstrap), &ready(), MIN + LENGTH_MS, || 2);
    let before = w.expired()["wg0"];
    w.evaluate(&c, &seen(Need::Absent), &ready(), 11 * MIN, || 3);
    let (_, write) = w.evaluate(&c, &seen(Need::Bootstrap), &ready(), 11 * MIN, || 4);
    let write = write.expect("an opening to write");
    let events = w.written(
        write.seq,
        Ok(()),
        &c,
        &seen(Need::Bootstrap),
        &BTreeSet::new(),
        11 * MIN,
    );
    assert!(events.is_empty(), "no window without a ready line");
    // Ten minutes from the new write (written at the test's `now_ms`).
    let after = w.expired()["wg0"];
    assert_ne!(after, before);
    let want = SystemTime::now() + Duration::from_millis(ALLOWANCE_MS);
    let off = want.duration_since(after).unwrap_or_else(|e| e.duration());
    assert!(off < Duration::from_secs(1), "{off:?} from the new deadline");
    assert_eq!(
        w.status(&c, 11 * MIN)[0].next_allowed.as_deref(),
        Some(rfc3339(after).as_str())
    );
}

#[test]
fn the_status_names_no_next_window_once_the_allowance_is_over() {
    let c = cfg(true, true);
    let mut w = Windows::new(&c, "boot", Ok(Some(WindowRecord::default())), true, 0);
    open(&mut w, &c, MIN);
    w.evaluate(&c, &seen(Need::Bootstrap), &ready(), MIN + LENGTH_MS, || 2);
    let next = MIN + ALLOWANCE_MS;
    assert!(w.status(&c, next - 1)[0].next_allowed.is_some());
    assert_eq!(w.status(&c, next)[0].next_allowed, None, "a window may open at once");
    assert!(
        !w.expired().is_empty(),
        "the warning still names when it became possible"
    );
}

/// B1 (19j): a two-peer overlay whose window expired while neither peer had
/// an endpoint: one peer getting one ends the warning (the overlay can
/// send), and losing it again brings no warning back without a new expiry
/// or refusal.
#[test]
fn one_peer_able_to_send_ends_the_warning() {
    let c = cfg(true, true);
    let mut w = Windows::new(&c, "boot", Ok(Some(WindowRecord::default())), true, 0);
    open(&mut w, &c, MIN);
    w.evaluate(&c, &seen(Need::Bootstrap), &ready(), MIN + LENGTH_MS, || 2);
    assert!(w.expired().contains_key("wg0"), "expired while waiting");
    let partial: BTreeMap<String, Observed> = [(
        "wg0".to_owned(),
        Observed {
            ifindex: Some(9),
            need: Need::Bootstrap,
            can_send: true,
        },
    )]
    .into();
    w.evaluate(&c, &partial, &ready(), MIN + LENGTH_MS + 1000, || 3);
    assert!(w.expired().is_empty(), "one peer can send");
    w.evaluate(&c, &seen(Need::Bootstrap), &ready(), MIN + LENGTH_MS + 31_000, || 4);
    assert!(w.expired().is_empty(), "no new expiry nor refusal");
}

/// B2 (19j): a restart 4 minutes after an opening, the overlay waiting and
/// every line unready: the warning is there at once, naming 11 minutes;
/// no window opens before a line is ready and the limit is over.
#[test]
fn a_restart_with_every_line_unready_warns_at_once() {
    let c = cfg(true, true);
    let record = WindowRecord {
        boot_id: "boot".into(),
        opened: [("wg0".to_owned(), MIN)].into(),
    };
    let mut w = Windows::new(&c, "boot", Ok(Some(record)), true, 5 * MIN);
    let (_, write) = w.evaluate(&c, &seen(Need::Bootstrap), &BTreeSet::new(), 5 * MIN, || 1);
    assert!(write.is_none());
    let next = *w.expired().get("wg0").expect("refused while waiting, no line ready");
    let in_six = SystemTime::now() + Duration::from_millis(6 * MIN);
    let off = next.duration_since(in_six).unwrap_or_else(|e| e.duration());
    assert!(off < Duration::from_secs(1), "{off:?}");
    // A line ready after the limit: a window.
    let (_, write) = w.evaluate(&c, &seen(Need::Bootstrap), &ready(), 11 * MIN + 1, || 2);
    assert!(write.is_some());
}

/// B3 (19j): a reload between the opening's decision and its record's
/// write: no window, the allowance spent, and the next pass's refusal
/// names the new time.
#[test]
fn a_reload_during_the_records_write_warns_at_the_next_pass() {
    let c = cfg(true, true);
    let reloaded = crate::config::resolved(
        "[routing]\noverlay_kill_switch = true\nreconcile_interval = \"30s\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n\
         [[overlay]]\ninterface = \"wg0\"\nbootstrap_dns = true\n",
    );
    assert_ne!(c.digest, reloaded.digest);
    let mut w = Windows::new(&c, "boot", Ok(Some(WindowRecord::default())), true, 0);
    let (_, write) = w.evaluate(&c, &seen(Need::Bootstrap), &ready(), MIN, || 1);
    let write = write.unwrap();
    assert!(w.reload(&c, &reloaded).is_empty());
    assert!(
        w.written(write.seq, Ok(()), &reloaded, &seen(Need::Bootstrap), &ready(), MIN + 10)
            .is_empty()
    );
    assert!(w.windows().is_empty() && w.expired().is_empty());
    let (_, write) = w.evaluate(&reloaded, &seen(Need::Bootstrap), &ready(), MIN + 20, || 2);
    assert!(write.is_none());
    let next = *w.expired().get("wg0").expect("refused at the next pass");
    let in_ten = SystemTime::now() + Duration::from_millis(10 * MIN - 20);
    let off = next.duration_since(in_ten).unwrap_or_else(|e| e.duration());
    assert!(off < Duration::from_secs(1), "{off:?}");
}
