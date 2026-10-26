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
