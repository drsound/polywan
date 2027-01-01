//! FR-OFL-12: the neighbours of accelerated connections asked for again.
//! From Linux 6.19 the flowtable copies the next hop's link-layer address
//! from its neighbour entry without resolving it or marking it used
//! ([`Release::flowtable_skips_resolution`]): an accelerated connection no
//! longer keeps the entry from the kernel's garbage collection, and once
//! the entry is gone, or failed, the packets leave for an all-zero address
//! until something else resolves it. PolyWAN asks the kernel to resolve
//! such an address again (`NTF_USE`, what the normal path does at each
//! packet), only where an accelerated connection needs it: asking for every
//! collected neighbour would keep the whole network in the kernel's table
//! for ever.
//!
//! [`Release::flowtable_skips_resolution`]: super::kernel::Release::flowtable_skips_resolution

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use netlink_packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use tokio::sync::Notify;
use tokio::time::Instant;
use tracing::debug;

use crate::netlink::conntrack::{self, Filter};
use crate::netlink::{Client, ENOBUFS, Mutation, neigh};

/// A neighbour: its device and address.
pub type Address = (u32, IpAddr);

/// The least time between two readings of the accelerated connections, and
/// how many times a reading's own duration passes before the next, so that
/// a large conntrack table costs at most a tenth of a processor.
const SPACING: Duration = Duration::from_millis(100);
const SHARE: u32 = 10;

/// The pause after the kernel refused a request because its neighbour table
/// is full.
const REFUSED: Duration = Duration::from_secs(1);

/// The addresses to ask for, each with whether it is a route's gateway.
type Wanted = BTreeMap<Address, bool>;

/// The task that asks, ended when dropped.
pub struct Resolver {
    shared: Arc<Shared>,
    _task: crate::probe::AbortOnDrop,
}

#[derive(Default)]
struct Shared {
    wanted: Mutex<Wanted>,
    more: Notify,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver").finish_non_exhaustive()
    }
}

impl Resolver {
    pub fn spawn(runtime: &tokio::runtime::Handle) -> Resolver {
        let shared = Arc::new(Shared::default());
        Resolver {
            shared: Arc::clone(&shared),
            _task: crate::probe::AbortOnDrop(runtime.spawn(run(shared))),
        }
    }

    /// Asks for the addresses `wanted`, each with whether it is a route's
    /// gateway, that accelerated connections need.
    pub fn ask(&self, wanted: impl IntoIterator<Item = (Address, bool)>) {
        self.shared.ask(wanted);
    }
}

impl Shared {
    fn ask(&self, wanted: impl IntoIterator<Item = (Address, bool)>) {
        self.wanted.lock().expect("not poisoned").extend(wanted);
        self.more.notify_one();
    }
}

async fn run(shared: Arc<Shared>) {
    loop {
        shared.more.notified().await;
        let wanted = std::mem::take(&mut *shared.wanted.lock().expect("not poisoned"));
        if wanted.is_empty() {
            continue;
        }
        let began = Instant::now();
        let mut needed = match needed(&wanted).await {
            Ok(n) => n,
            // Connectivity before economy.
            Err(e) => {
                debug!("reading the accelerated connections failed: {e}");
                wanted.keys().copied().collect()
            }
        };
        // Resolved meanwhile, or set by an administrator: asking would make
        // a permanent entry dynamic.
        if !needed.is_empty() {
            match neigh::resolved(&needed).await {
                Ok(resolved) => needed.retain(|a| !resolved.contains(a)),
                Err(e) => debug!("reading the neighbours failed: {e}"),
            }
        }
        let took = began.elapsed();
        let mut pause = SPACING.max(took * SHARE);
        if !needed.is_empty() {
            debug!(?needed, ?took, "neighbours of accelerated connections asked for again");
            let refused = resolve(needed).await;
            if !refused.is_empty() {
                // No notification will follow: nothing began.
                shared.ask(refused.iter().map(|a| (*a, wanted[a])));
                pause = pause.max(REFUSED);
            }
        }
        tokio::time::sleep(pause).await;
    }
}

/// The addresses of `wanted` that accelerated connections need: an end of
/// one, or a gateway while there is any.
async fn needed(wanted: &Wanted) -> Result<BTreeSet<Address>, conntrack::Error> {
    let mut dump = conntrack::Dump::start(Filter::Offloaded)?;
    let mut search = Search::new(wanted);
    while let Some(entries) = dump.next().await? {
        for e in entries.iter().filter(|e| e.offloaded()) {
            search.connection(e);
        }
        if search.ends.is_empty() && search.gateways.is_empty() {
            break;
        }
    }
    Ok(search.needed)
}

/// The addresses still looked for while the connections are read, and
/// those found.
struct Search {
    gateways: BTreeSet<Address>,
    /// The others' devices, by address.
    ends: HashMap<IpAddr, Vec<u32>>,
    needed: BTreeSet<Address>,
}

impl Search {
    fn new(wanted: &Wanted) -> Search {
        let mut s = Search {
            gateways: BTreeSet::new(),
            ends: HashMap::new(),
            needed: BTreeSet::new(),
        };
        for (a, gateway) in wanted {
            if *gateway {
                s.gateways.insert(*a);
            } else {
                s.ends.entry(a.1).or_default().push(a.0);
            }
        }
        s
    }

    fn connection(&mut self, e: &conntrack::Entry) {
        self.needed.append(&mut self.gateways);
        for t in [Some(e.original), e.reply].into_iter().flatten() {
            for a in [t.src, t.dst] {
                let devices = self.ends.remove(&a).unwrap_or_default();
                self.needed.extend(devices.into_iter().map(|d| (d, a)));
            }
        }
    }
}

/// Asks for `addresses`; returns those refused because the kernel's table
/// is full.
async fn resolve(addresses: BTreeSet<Address>) -> Vec<Address> {
    let mut refused = Vec::new();
    let client = match Client::new() {
        Ok(c) => c,
        Err(e) => {
            debug!("asking for neighbours failed: {e}");
            return refused;
        }
    };
    for a in addresses {
        // The device may be gone.
        if let Err(e) = client.mutate(request(a), Mutation::Replace).await {
            debug!(address = ?a, "asking for a neighbour failed: {e}");
            if e.errno == ENOBUFS {
                refused.push(a);
            }
        }
    }
    refused
}

/// `ip neigh replace ADDRESS dev DEVICE nud none use`.
fn request((ifindex, address): Address) -> RouteNetlinkMessage {
    let mut m = NeighbourMessage::default();
    let (family, destination) = match address {
        IpAddr::V4(a) => (AddressFamily::Inet, NeighbourAddress::Inet(a)),
        IpAddr::V6(a) => (AddressFamily::Inet6, NeighbourAddress::Inet6(a)),
    };
    m.header.family = family;
    m.header.ifindex = ifindex;
    m.header.state = NeighbourState::None;
    m.header.flags = NeighbourFlags::Use;
    m.attributes.push(NeighbourAttribute::Destination(destination));
    RouteNetlinkMessage::NewNeighbour(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::conntrack::{Entry, IPPROTO_TCP, Ports, Tuple};

    fn tuple(src: &str, dst: &str) -> Tuple {
        Tuple {
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            protocol: IPPROTO_TCP,
            ports: Ports::Ports { src: 1, dst: 2 },
        }
    }

    /// Both ends of a connection, translated or not, and any gateway are
    /// needed; an idle neighbour is not.
    #[test]
    fn only_what_an_accelerated_connection_needs_is_asked_for() {
        let a = |s: &str| (3, s.parse::<IpAddr>().unwrap());
        let wanted: Wanted = [
            (a("192.168.1.10"), false),
            (a("192.168.1.11"), false),
            (a("192.168.1.20"), false),
            (a("203.0.113.1"), true),
        ]
        .into();
        let mut e = Entry::for_tests(tuple("192.168.1.10", "203.0.113.5"), 1, 0, None);
        e.reply = Some(tuple("192.168.1.20", "203.0.113.5"));
        let mut search = Search::new(&wanted);
        search.connection(&e);
        assert_eq!(
            search.needed,
            [a("192.168.1.10"), a("192.168.1.20"), a("203.0.113.1")].into()
        );
    }
}
