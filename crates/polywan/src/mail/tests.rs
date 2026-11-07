use super::*;

fn email() -> Email {
    Email {
        from: "router@example.com".into(),
        to: vec!["admin@example.com".into(), "noc@example.org".into()],
        sendmail: "/usr/sbin/sendmail".into(),
        max_per_hour: 2,
        events: vec!["path_state_changed".into()],
    }
}

fn event(message: &str) -> Event {
    Event {
        seq: 1,
        instance: "i".into(),
        time: "2026-10-05T01:02:03.456Z".into(),
        body: crate::events::EventBody::PathStateChanged {
            old: crate::doc::HealthState::Up,
            new: crate::doc::HealthState::Down,
            reason: crate::doc::TransitionReason::ProbeFailed,
        },
        object: crate::doc::Object::path("a", crate::model::Family::V4),
        message: message.into(),
        code: None,
        related: Vec::new(),
        findings: Vec::new(),
    }
}

#[test]
fn base64_follows_rfc4648_in_lines_of_76() {
    let enc = |s: &str| base64_lines(s.as_bytes());
    assert_eq!(enc(""), "");
    assert_eq!(enc("f"), "Zg==\n");
    assert_eq!(enc("fo"), "Zm8=\n");
    assert_eq!(enc("foo"), "Zm9v\n");
    assert_eq!(enc("foobar"), "Zm9vYmFy\n");
    let long = base64_lines(&[0xff; 100]);
    let lines: Vec<&str> = long.lines().collect();
    assert_eq!(lines.iter().map(|l| l.len()).collect::<Vec<_>>(), [76, 60]);
    assert_eq!(long.replace('\n', ""), "////".repeat(33) + "/w==");
}

#[test]
fn host_names_qualify_for_the_subject() {
    assert_eq!(host_suffix("router\n"), Some("router"));
    assert_eq!(host_suffix("gw-1.example.net"), Some("gw-1.example.net"));
    for bad in [
        "",
        "-router",
        "router-",
        "a..b",
        "a.",
        "r\u{e9}",
        "a b",
        "a_b",
        "x(y)",
        &"a".repeat(64),
    ] {
        assert_eq!(host_suffix(bad), None, "{bad:?}");
    }
    assert!(host_suffix(&"a".repeat(63)).is_some());
}

#[test]
fn dates_follow_rfc5322() {
    let at = |s: u64| rfc5322_date(UNIX_EPOCH + Duration::from_secs(s));
    assert_eq!(at(0), "Thu, 01 Jan 1970 00:00:00 +0000");
    assert_eq!(at(1_791_158_400 + 3723), "Mon, 05 Oct 2026 01:02:03 +0000");
    assert_eq!(at(951_782_400), "Tue, 29 Feb 2000 00:00:00 +0000");
}

#[test]
fn messages_carry_the_headers_and_no_event_text_in_them() {
    let m = Message {
        kind: Kind::Notification,
        id: message_id("abc", 7, "router@example.com"),
        date: UNIX_EPOCH,
        body: "Subject: injected\nüñí\n.\nend\n".into(),
    };
    assert_eq!(m.id, "<7.abc@example.com>");
    let text = String::from_utf8(render(&m, &email(), Some("gw")).unwrap()).unwrap();
    let (head, body) = text.split_once("\n\n").unwrap();
    assert_eq!(
        head,
        "Date: Thu, 01 Jan 1970 00:00:00 +0000\nMessage-ID: <7.abc@example.com>\nFrom: router@example.com\nTo: admin@example.com,\n noc@example.org\nSubject: PolyWAN notification (gw)\nMIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: base64\nAuto-Submitted: auto-generated"
    );
    assert_eq!(body, base64_lines(m.body.as_bytes()));
    assert!(body.lines().all(|l| l.len() <= 76));
    let mut test = m.clone();
    test.kind = Kind::Test;
    let text = String::from_utf8(render(&test, &email(), None).unwrap()).unwrap();
    assert!(text.contains("\nSubject: PolyWAN notification test\n"), "{text}");
}

#[test]
fn bodies_and_messages_keep_their_bounds() {
    let mut m = Message {
        kind: Kind::Notification,
        id: "<1.a@example.com>".into(),
        date: UNIX_EPOCH,
        // A multi-byte character across the cut.
        body: "ü".repeat(BODY_BYTES),
    };
    let text = String::from_utf8(render(&m, &email(), None).unwrap()).unwrap();
    // The 13 octets of the marker leave an odd room: the cut drops the
    // half of a two-octet character.
    let body = "ü".repeat((BODY_BYTES - 13) / 2) + "\n[truncated]\n";
    assert!(body.len() <= BODY_BYTES);
    assert_eq!(text.split_once("\n\n").unwrap().1, base64_lines(body.as_bytes()));
    // Recipients are never truncated: a message that cannot hold them
    // fails.
    let mut many = email();
    many.to = (0..30_000).map(|i| format!("user{i}@example.com")).collect();
    m.body = "short".into();
    assert!(render(&m, &many, None).unwrap_err().contains("more than"));
}

#[test]
fn admission_holds_a_rolling_hour_with_one_notice() {
    let hour = 3_600_000;
    let at = |s: u64| 5_000 + s * 1000;
    let mut a = Admission::default();
    assert_eq!(a.admit(at(0), 2, hour), Admit::Yes { suppressed: 0 });
    assert_eq!(a.admit(at(10), 2, hour), Admit::Yes { suppressed: 0 });
    assert_eq!(a.admit(at(20), 2, hour), Admit::No { notice: true });
    assert_eq!(a.admit(at(30), 2, hour), Admit::No { notice: false });
    // The first admission leaves the window: one slot, and the count of
    // what was suppressed.
    assert_eq!(a.admit(at(3600), 2, hour), Admit::Yes { suppressed: 2 });
    assert_eq!(a.admit(at(3605), 2, hour), Admit::No { notice: false });
    assert_eq!(a.admit(at(3610), 2, hour), Admit::Yes { suppressed: 1 });
    assert_eq!(a.admit(at(3611), 2, hour), Admit::No { notice: false });
    // An hour after the notice, another one.
    assert_eq!(a.admit(at(3625), 2, hour), Admit::No { notice: true });
    // A larger limit after a reload applies at once.
    assert_eq!(a.admit(at(3630), 3, hour), Admit::Yes { suppressed: 2 });
}

#[test]
fn sendmail_runs_as_root_with_explicit_recipients() {
    let s = spec(&email(), b"m".to_vec(), Duration::from_secs(60));
    assert_eq!(s.program, std::path::PathBuf::from("/usr/sbin/sendmail"));
    assert_eq!(
        s.args,
        ["-i", "-f", "router@example.com", "admin@example.com", "noc@example.org"]
    );
    assert_eq!((s.uid, s.gid, s.capture_stdout, s.env.len()), (0, 0, false, 0));
}

/// Email configured with a sendmail that does not exist: an attempt fails
/// before any process runs, and is counted.
fn notify_with_email() -> Notify {
    Notify {
        coalesce: Duration::from_secs(30),
        email: Some(Email {
            sendmail: "/nonexistent/polywan-sendmail".into(),
            ..email()
        }),
        hooks: Vec::new(),
        hook_user: "nobody".into(),
    }
}

fn mail_with(failures: &Arc<Failures>, sendmail: Sendmail) -> Mail {
    let mut mail = Mail::new("abc".into(), Times::default(), Arc::clone(failures), sendmail);
    mail.state = queue::State::new("b");
    mail
}

/// A message waiting, due now.
fn waiting(mail: &mut Mail) {
    let t = now();
    mail.state.add(t, 0, "x\n".into(), false);
    let b = mail.state.take_batch(true).unwrap();
    let email = notify_with_email().email.unwrap();
    mail.admit(t, &email, b);
}

#[tokio::test]
async fn a_reload_applies_before_a_submission_ready_at_the_same_time() {
    let notify = notify_with_email();
    let failures = Arc::new(Failures::default());
    let sendmail = Sendmail::default();
    // The turn is held here (a notification test): the due message waits.
    let held = Arc::clone(&sendmail.turn).try_acquire_owned().unwrap();
    let mut mail = mail_with(&failures, sendmail);
    waiting(&mut mail);
    let mut bus = crate::events::Bus::new("abc".into());
    let events = bus.add_notifier("email", QUEUE, QUEUE_BYTES);
    let (config, config_rx) = watch::channel(Arc::new(notify));
    let (_lines, lines_rx) = watch::channel(Lines::default());
    let (stop, stop_rx) = oneshot::channel();
    let task = tokio::spawn(notifier(events, config_rx, lines_rx, stop_rx, mail));
    // Long enough for the notifier to wait for the turn.
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Email removed and the turn free when the notifier runs again.
    config.send_replace(Arc::new(Notify {
        email: None,
        ..notify_with_email()
    }));
    drop(held);
    tokio::task::yield_now().await;
    let (done, answered) = oneshot::channel();
    stop.send(done).unwrap();
    answered.await.unwrap();
    task.await.unwrap();
    assert_eq!(failures.email.load(Ordering::Relaxed), 0, "discarded, not submitted");
}

#[tokio::test]
async fn a_running_submission_finishes_at_shutdown_after_email_was_removed() {
    let notify = Notify {
        email: None,
        ..notify_with_email()
    };
    let mut mail = mail_with(&Arc::default(), Sendmail::default());
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let running: Running = Box::pin({
        let done = Arc::clone(&done);
        async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            done.store(true, Ordering::Relaxed);
            ("<1.abc@example.com>".to_owned(), Submitted::Accepted)
        }
    });
    flush(&mut mail, &notify, Some(running), None).await;
    assert!(done.load(Ordering::Relaxed), "the running submission was not cancelled");
}

/// FR-MAIL-3: the shutdown flush submits the backlog once, whether or not
/// its retry is due; a failure keeps it, with its schedule, in the state.
#[tokio::test]
async fn the_shutdown_flush_tries_the_backlog_once_and_keeps_it() {
    let notify = notify_with_email();
    let failures = Arc::new(Failures::default());
    let mut mail = mail_with(&failures, Sendmail::default());
    waiting(&mut mail);
    waiting(&mut mail);
    let t = now();
    mail.state
        .start(t, |s: &mut queue::State| s.new_id("abc", "router@example.com"))
        .unwrap();
    mail.state.finished(t, Outcome::Failed, 60_000);
    let due = mail.state.backlog.as_ref().unwrap().due;
    assert!(due.boot > t.boot);
    flush(&mut mail, &notify, None, None).await;
    assert_eq!(failures.email.load(Ordering::Relaxed), 1, "one snapshot, once");
    let bl = mail.state.backlog.as_ref().unwrap();
    assert_eq!((bl.attempts, bl.contents.messages), (2, 2));
    assert_eq!(bl.first_failure, t);
}

/// FR-MAIL-3: at the flush, the waiting messages are tried until one
/// fails; it and the others are then delayed, with no further attempt.
#[tokio::test]
async fn the_shutdown_flush_stops_at_the_first_failure() {
    let notify = notify_with_email();
    let failures = Arc::new(Failures::default());
    let mut mail = mail_with(&failures, Sendmail::default());
    for _ in 0..3 {
        waiting(&mut mail);
    }
    flush(&mut mail, &notify, None, None).await;
    assert_eq!(failures.email.load(Ordering::Relaxed), 1);
    assert!(mail.state.waiting.is_empty());
    assert_eq!(mail.state.backlog.as_ref().unwrap().contents.messages, 3);
}

#[test]
fn change_lines_name_the_object_and_escape_control_characters() {
    assert_eq!(
        change_line(&event("a\nb")),
        "2026-10-05T01:02:03.456Z path_state_changed a ipv4: a\\u{a}b\n"
    );
}
