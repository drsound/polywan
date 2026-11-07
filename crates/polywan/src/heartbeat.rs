//! The watchdog's heartbeat (SPEC.md IMPL-12, design note 13 D2 to D4).
//!
//! Every `WATCHDOG_USEC / 3` an epoch begins, unless the previous one is
//! unfinished: a [`Token`] goes through the ordinary inbox of each task that
//! routing decisions depend on (the Observer, the Reconciler, the State and
//! every Prober present when the epoch begins), behind the work already
//! queued there, and each task acknowledges it from its own loop between
//! two operations. Once every token of the epoch is answered, `WATCHDOG=1`
//! goes to systemd, only between `READY=1` and `STOPPING=1`
//! ([`crate::sdnotify::Notifications::keepalive`]).
//!
//! A token dropped without its acknowledgement answers so; the epoch counts
//! that answer only for a Prober whose registration is already gone (the
//! Prober was removed, its queue dropped with its task: it left the epoch).
//! From any other member it never completes the epoch: the end of the
//! Observer, the Reconciler or the State ends the daemon (FR-REC-7), and a
//! token lost otherwise is a defect the watchdog reports. One answer per
//! token, each carrying its epoch: an acknowledgement never counts for a
//! later epoch, and a task never has two tokens outstanding (Codex PK13-D1).
//!
//! The coordinator runs on the routing runtime, apart from the notifiers,
//! hooks and API listeners, whose stalls never stop the keep-alives
//! (INV-8); a blocked routing runtime stops them, as it should.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// A token's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub epoch: u64,
    /// The member's place in its epoch.
    pub member: usize,
    /// `false`: dropped without its acknowledgement.
    pub acked: bool,
}

/// A token of one epoch, for one member.
#[derive(Debug)]
pub struct Token {
    epoch: u64,
    member: usize,
    answer: Option<mpsc::UnboundedSender<Answer>>,
}

impl Token {
    pub fn new(epoch: u64, member: usize, answer: mpsc::UnboundedSender<Answer>) -> Token {
        Token {
            epoch,
            member,
            answer: Some(answer),
        }
    }

    /// Acknowledges the token: the work queued before it was processed.
    pub fn ack(mut self) {
        self.answer(true);
    }

    fn answer(&mut self, acked: bool) {
        if let Some(a) = self.answer.take() {
            let _ = a.send(Answer {
                epoch: self.epoch,
                member: self.member,
                acked,
            });
        }
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        self.answer(false);
    }
}

/// The watchdog's settings from the service manager: the epoch interval,
/// `WATCHDOG_USEC / 3`, when `WATCHDOG_USEC` is set and `WATCHDOG_PID`, if
/// set, is this process.
pub fn interval(usec: Option<&str>, pid: Option<&str>, own: u32) -> Option<Duration> {
    let usec = usec?;
    let Some(us) = usec.parse::<u64>().ok().filter(|u| *u > 0) else {
        warn!("WATCHDOG_USEC={usec:?} is not a positive number of microseconds: no watchdog keep-alives");
        return None;
    };
    if let Some(pid) = pid
        && pid.parse::<u32>().ok() != Some(own)
    {
        debug!("WATCHDOG_PID={pid} is another process: no watchdog keep-alives");
        return None;
    }
    Some(Duration::from_micros(us) / 3)
}

/// [`interval`] from the environment.
pub fn interval_from_env() -> Option<Duration> {
    let var = |k| std::env::var(k).ok();
    interval(
        var("WATCHDOG_USEC").as_deref(),
        var("WATCHDOG_PID").as_deref(),
        std::process::id(),
    )
}

/// A task taking part in the epochs: its ordinary inbox.
#[derive(Clone, Debug)]
pub enum Member {
    Observer(mpsc::Sender<crate::observer::task::Request>),
    Reconciler(mpsc::Sender<crate::reconcile::Request>),
    State(mpsc::Sender<crate::inbox::Item>),
    /// Its registration's id, and its command queue.
    Prober(u64, mpsc::Sender<crate::probe::Command>),
}

impl Member {
    /// Queues the token behind the work already queued; a closed inbox
    /// drops it, which answers that the task left.
    async fn deliver(self, t: Token) {
        // A failed send drops the token: its answer says so.
        match self {
            Member::Observer(s) => drop(s.send(crate::observer::task::Request::Token(t)).await),
            Member::Reconciler(s) => drop(s.send(crate::reconcile::Request::Token(t)).await),
            Member::State(s) => drop(s.send(crate::inbox::Item::Token(t)).await),
            Member::Prober(_, s) => drop(s.send(crate::probe::Command::Token(t)).await),
        }
    }

    /// A Prober's registration id.
    fn prober(&self) -> Option<u64> {
        match self {
            Member::Prober(id, _) => Some(*id),
            _ => None,
        }
    }
}

/// The Probers present: each registers its command queue for as long as it
/// lives ([`Registration`]).
#[derive(Clone, Debug, Default)]
pub struct Probers(Arc<Shared>);

#[derive(Debug, Default)]
struct Shared {
    registry: Mutex<Registry>,
    /// Woken at each removal: an epoch holding a Prober's unacknowledged
    /// answer looks again (Codex PK13A-C1: a Prober whose task ended before
    /// the State removed it).
    removed: tokio::sync::Notify,
}

#[derive(Debug, Default)]
struct Registry {
    next: u64,
    queues: BTreeMap<u64, mpsc::Sender<crate::probe::Command>>,
}

impl Probers {
    pub fn register(&self, queue: mpsc::Sender<crate::probe::Command>) -> Registration {
        let mut r = self.0.registry.lock().unwrap_or_else(|e| e.into_inner());
        r.next += 1;
        let id = r.next;
        r.queues.insert(id, queue);
        Registration {
            id,
            probers: self.clone(),
        }
    }

    fn snapshot(&self) -> Vec<Member> {
        let r = self.0.registry.lock().unwrap_or_else(|e| e.into_inner());
        r.queues.iter().map(|(id, q)| Member::Prober(*id, q.clone())).collect()
    }

    fn registered(&self, id: u64) -> bool {
        let r = self.0.registry.lock().unwrap_or_else(|e| e.into_inner());
        r.queues.contains_key(&id)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.registry.lock().unwrap().queues.len()
    }
}

/// A Prober's place in the epochs, given up when it is dropped.
#[derive(Debug)]
pub struct Registration {
    id: u64,
    probers: Probers,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut r = self.probers.0.registry.lock().unwrap_or_else(|e| e.into_inner());
        r.queues.remove(&self.id);
        drop(r);
        self.probers.0.removed.notify_waiters();
    }
}

/// One epoch: a token to every member, all at once (a full inbox holds back
/// only its own token), done once every member acknowledged or, for a
/// Prober, left (its registration gone). A member that never answers holds
/// the epoch, and so the keep-alives.
pub async fn epoch(n: u64, members: Vec<Member>, probers: &Probers) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    // Per member: still pending, with its Prober id if it is one, and
    // whether its token was dropped unacknowledged.
    let mut pending: Vec<Option<(Option<u64>, bool)>> = members.iter().map(|m| Some((m.prober(), false))).collect();
    let mut sends: FuturesUnordered<_> = members
        .into_iter()
        .enumerate()
        .map(|(i, m)| m.deliver(Token::new(n, i, tx.clone())))
        .collect();
    drop(tx);
    loop {
        // Armed before looking, so that a removal meanwhile is not missed.
        let removed = probers.0.removed.notified();
        tokio::pin!(removed);
        removed.as_mut().enable();
        // A Prober whose token was dropped has left once unregistered.
        for slot in &mut pending {
            if matches!(slot, Some((Some(id), true)) if !probers.registered(*id)) {
                *slot = None;
            }
        }
        if pending.iter().all(Option::is_none) {
            return;
        }
        tokio::select! {
            Some(()) = sends.next(), if !sends.is_empty() => {}
            () = &mut removed => {}
            Some(a) = rx.recv() => {
                if let Some(slot) = pending.get_mut(a.member).filter(|_| a.epoch == n) {
                    match slot {
                        Some(_) if a.acked => *slot = None,
                        Some((_, dropped)) => *dropped = true,
                        None => {}
                    }
                }
            }
        }
    }
}

/// The coordinator: epochs every `every`, a keep-alive after each one
/// completes. `fixed` are the Observer, the Reconciler and the State.
pub async fn run(
    every: Duration,
    fixed: Vec<Member>,
    probers: Probers,
    notifications: Arc<Mutex<crate::sdnotify::Notifications>>,
) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    for n in 1.. {
        tick.tick().await;
        let mut members = fixed.clone();
        members.extend(probers.snapshot());
        epoch(n, members, &probers).await;
        let mut notifications = notifications.lock().unwrap_or_else(|e| e.into_inner());
        if notifications.stopped() {
            return;
        }
        notifications.keepalive();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interval_follows_the_service_manager() {
        assert_eq!(interval(Some("30000000"), None, 7), Some(Duration::from_secs(10)));
        assert_eq!(interval(Some("30000000"), Some("7"), 7), Some(Duration::from_secs(10)));
        assert_eq!(interval(Some("30000000"), Some("8"), 7), None, "another process");
        assert_eq!(interval(None, Some("7"), 7), None);
        assert_eq!(interval(Some("0"), None, 7), None);
        assert_eq!(interval(Some("x"), None, 7), None);
    }

    /// Acknowledged, dropped (left) and stale answers.
    #[tokio::test]
    async fn tokens_answer_once_with_their_epoch() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        Token::new(3, 0, tx.clone()).ack();
        drop(Token::new(4, 1, tx.clone()));
        let answer = |epoch, member, acked| Some(Answer { epoch, member, acked });
        assert_eq!(rx.recv().await, answer(3, 0, true));
        assert_eq!(rx.recv().await, answer(4, 1, false));
        drop(tx);
        assert_eq!(rx.recv().await, None, "one answer each");
    }

    /// An epoch waits for every member, in any order; a member that holds
    /// its token holds the epoch; a removed Prober has left it, while a
    /// token a registered Prober or the State drops never counts.
    #[tokio::test]
    async fn an_epoch_waits_for_every_member() {
        let (state, mut state_rx) = mpsc::channel(1);
        let (prober, prober_rx) = mpsc::channel(1);
        let probers = Probers::default();
        let registration = probers.register(prober);
        let mut members = vec![Member::State(state.clone())];
        members.extend(probers.snapshot());
        // The prober is removed: its registration first, then its queue.
        drop(registration);
        drop(prober_rx);
        assert_eq!(probers.len(), 0);
        let p = probers.clone();
        let e = tokio::spawn(async move { epoch(1, members, &p).await });
        let held = match state_rx.recv().await {
            Some(crate::inbox::Item::Token(t)) => t,
            _ => panic!("the state's token"),
        };
        tokio::task::yield_now().await;
        assert!(!e.is_finished(), "held by the state");
        held.ack();
        tokio::time::timeout(Duration::from_secs(1), e).await.unwrap().unwrap();

        // A registered prober's dropped token, or the State's, never counts.
        let (prober, mut prober_rx) = mpsc::channel(1);
        let _registration = probers.register(prober);
        let mut members = vec![Member::State(state)];
        members.extend(probers.snapshot());
        let p = probers.clone();
        let e = tokio::spawn(async move { epoch(2, members, &p).await });
        let Some(crate::probe::Command::Token(t)) = prober_rx.recv().await else {
            panic!("the prober's token")
        };
        drop(t);
        let Some(crate::inbox::Item::Token(t)) = state_rx.recv().await else {
            panic!("the state's token")
        };
        drop(t);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!e.is_finished(), "dropped tokens of live members hold the epoch");
        e.abort();
    }

    /// Codex PK13A-C1: a Prober's task ends (its token dropped) before the
    /// State removes it; its removal then completes the epoch.
    #[tokio::test]
    async fn a_prober_removed_after_its_task_ended_leaves_the_epoch() {
        let (state, mut state_rx) = mpsc::channel(1);
        let (prober, mut prober_rx) = mpsc::channel(1);
        let probers = Probers::default();
        let registration = probers.register(prober);
        let mut members = vec![Member::State(state)];
        members.extend(probers.snapshot());
        let p = probers.clone();
        let e = tokio::spawn(async move { epoch(1, members, &p).await });
        let Some(crate::probe::Command::Token(t)) = prober_rx.recv().await else {
            panic!("the prober's token")
        };
        drop(t);
        drop(prober_rx);
        let Some(crate::inbox::Item::Token(t)) = state_rx.recv().await else {
            panic!("the state's token")
        };
        t.ack();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!e.is_finished(), "still registered");
        drop(registration);
        tokio::time::timeout(Duration::from_secs(1), e).await.unwrap().unwrap();
    }
}
