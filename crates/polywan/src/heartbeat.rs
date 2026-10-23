//! The heartbeat's tokens (SPEC.md IMPL-12): each task that routing
//! decisions depend on (the Observer, the Probers, the State, the
//! Reconciler) receives a token through its ordinary inbox, behind the work
//! queued before it, and acknowledges it from its own loop between two
//! operations. Package 13 begins the epochs and sends `WATCHDOG=1` once
//! every task of an epoch has acknowledged; the loops already acknowledge.

use tokio::sync::mpsc;

/// A token of one epoch.
#[derive(Debug)]
pub struct Token {
    epoch: u64,
    ack: mpsc::UnboundedSender<u64>,
}

impl Token {
    pub fn new(epoch: u64, ack: mpsc::UnboundedSender<u64>) -> Token {
        Token { epoch, ack }
    }

    /// Acknowledges the token: the work queued before it was processed.
    pub fn ack(self) {
        let _ = self.ack.send(self.epoch);
    }
}
