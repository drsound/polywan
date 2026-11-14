//! The State task's inbox (design note 7, D2): what the Observer forwards
//! (notifications, dump results and the Reconciler's completions behind
//! the notifications of their mutations), the lanes' completions and the
//! Probers' reports, in one ordered queue.

use crate::heartbeat::Token;
use crate::observer::Observed;
use crate::probe::Report;
use crate::worker::Done;

pub enum Item {
    Observed(Observed),
    Done(Done),
    Probe(Report),
    Token(Token),
    /// The managers' reader (design note 9 D14): what NetworkManager shows.
    Managers(crate::managers::View),
    /// The neighbour and forwarding-database subscription of offload's
    /// trigger (design note 11 D6), on its own socket, with the generation
    /// of the subscription that sent it.
    Neighbours(u64, crate::netlink::neigh::Neighbours),
    /// A reading of the traffic-control subscription (FR-OFL-7, owner O7),
    /// with its generation.
    Tc(u64, crate::netlink::tc::Reading),
    /// The IPsec subscription (FR-OFL-5), with its generation.
    Xfrm(u64, crate::netlink::xfrm::Xfrm),
    /// The groups task's snapshot (FR-GRP-1, design note 14 D2).
    Groups(crate::groups::runtime::Published),
    /// The Router Advertisement listener: working (`None`), or why it
    /// cannot observe (FR-DISC-5).
    Advertisements(Option<String>),
}

impl From<Observed> for Item {
    fn from(o: Observed) -> Item {
        Item::Observed(o)
    }
}

impl From<Done> for Item {
    fn from(d: Done) -> Item {
        Item::Done(d)
    }
}

impl From<Report> for Item {
    fn from(r: Report) -> Item {
        Item::Probe(r)
    }
}

/// The State's inbox: bounded, so that a State that falls behind slows the
/// Observer, whose socket then overflows into a resynchronisation (§12.2).
pub const CAPACITY: usize = 1024;
