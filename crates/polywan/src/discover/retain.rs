//! Gateway retention and the settling period (SPEC.md FR-DISC-3; design
//! note 12 D4 with PK12-D4 to D6). Discovery stays a pure function of the
//! view; each path's [`Memory`] is retention's state across evaluations,
//! applied to discovery's result by [`Memory::apply`]:
//!
//! - a discovered gateway with a reachability basis is the path's **last
//!   gateway** ([`Learnt`]);
//! - while discovery finds no default route through the interface and the
//!   main table holds a VPN-default candidate of the family, the last
//!   gateway is used (**retained**) as long as the incarnation, the source
//!   with its prefix and the basis are those it was learnt with, and a
//!   Router Advertisement gateway's validity has not ended;
//! - when the loss of the discovered default, or during retention the loss
//!   of the VPN-default candidate, would remove the path's gateway, the
//!   current gateway is kept for [`SETTLING`], once per loss episode, and
//!   the state at its end decides (discovery first, then retention); a
//!   change of the source, the gateway's expiry or its revocation ends it
//!   at once, and a readiness loss for another reason is discovery's own.
//!
//! The State resets a path's memory when its device changes incarnation
//! (FR-DISC-1), and carries the last gateway in the health checkpoint.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use super::Discovered;
use crate::health::Reason;
use crate::model::Family;
use crate::netlink::msg::TABLE_MAIN;
use crate::plan::ReadyPath;
use crate::state::{LastGateway, Prefix, Reachability};
use crate::system::System;

/// The settling period (FR-DISC-3).
pub const SETTLING: Duration = Duration::from_millis(500);

/// The longest validity an advertised gateway can have without PolyWAN
/// having heard its lifetime: RFC 8319 §4's largest Router Lifetime
/// (65535 s), counted from the last moment its route was in the view,
/// which proves its validity then (Codex PK12A-C21, Fable PK12A-F23).
pub const UNKNOWN_VALIDITY_MS: u64 = 65_535_000;

/// A path's last gateway (FR-DISC-3): the gateway with its `onlink` flag,
/// the incarnation's interface, the source and prefix it was learnt with,
/// its reachability basis and, for one learnt from a Router
/// Advertisement, the end of its validity on `CLOCK_BOOTTIME`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Learnt {
    pub ifindex: u32,
    pub gateway: IpAddr,
    pub onlink: bool,
    pub source: Prefix,
    pub basis: Reachability,
    /// Learnt from a Router Advertisement: its validity follows the
    /// router's advertisements.
    pub advertised: bool,
    /// The end of its validity, `None` while unknown (an advertised route
    /// installed without an expiry: ended only by a zero lifetime, Fable
    /// PK12A-F14) but bounded by [`UNKNOWN_VALIDITY_MS`] after
    /// `seen_ms`.
    pub ra_expiry_ms: Option<u64>,
    /// When its route was last in the view (`CLOCK_BOOTTIME`), refreshed
    /// at every ready pass.
    pub seen_ms: u64,
}

impl Learnt {
    /// The checkpoint's record (IMPL-5).
    pub fn record(&self) -> LastGateway {
        LastGateway {
            address: self.gateway,
            onlink: self.onlink,
            basis: self.basis.clone(),
            source: self.source,
            advertised: self.advertised,
            ra_expiry_boottime_ms: self.ra_expiry_ms,
            seen_boottime_ms: self.seen_ms,
        }
    }

    /// A checkpoint's record for the device `ifindex`, unless its validity
    /// has ended at `boottime_ms`: an expired gateway is never revived.
    pub fn restored(ifindex: u32, r: &LastGateway, boottime_ms: u64) -> Option<Learnt> {
        let l = Learnt {
            ifindex,
            gateway: r.address,
            onlink: r.onlink,
            source: r.source,
            basis: r.basis.clone(),
            advertised: r.advertised,
            ra_expiry_ms: r.ra_expiry_boottime_ms,
            seen_ms: r.seen_boottime_ms,
        };
        (!l.expired(boottime_ms)).then_some(l)
    }

    fn expired(&self, boottime_ms: u64) -> bool {
        self.end_ms().is_some_and(|e| boottime_ms >= e)
    }

    /// The end of its validity: the known one, or for an advertised
    /// gateway whose lifetime PolyWAN never heard, the bound after its
    /// route was last seen.
    fn end_ms(&self) -> Option<u64> {
        self.ra_expiry_ms.or_else(|| {
            self.advertised
                .then(|| self.seen_ms.saturating_add(UNKNOWN_VALIDITY_MS))
        })
    }

    fn hop(&self) -> ReadyPath {
        ReadyPath {
            ifindex: self.ifindex,
            gateway: Some(self.gateway),
            onlink: self.onlink,
            source: self.source.address,
        }
    }

    /// A change of the incarnation, the source with its prefix or the basis
    /// since it was learnt: invalid for good, never revived when the old
    /// values return (PK12-D5).
    fn invalidated(&self, d: &Discovered, system: &System) -> bool {
        Some(self.ifindex) != d.ifindex || d.source != Some(self.source) || !self.basis_holds(system)
    }

    /// The basis it was learnt with still holds: the link-local scope
    /// always; a connected route of the interface in the main table with
    /// the same prefix.
    fn basis_holds(&self, system: &System) -> bool {
        match &self.basis {
            Reachability::LinkLocal => true,
            Reachability::Connected { prefix } => system
                .routes_to(Family::of(self.gateway), TABLE_MAIN, (prefix.address, prefix.len))
                .any(|r| {
                    r.nexthops
                        .iter()
                        .any(|h| h.ifindex == self.ifindex && h.gateway.is_none())
                }),
        }
    }
}

/// What retention reads at an evaluation, besides discovery's result.
pub struct Context<'a> {
    pub system: &'a System,
    pub now: Instant,
    pub boottime_ms: u64,
    /// The VPN-type interface of a VPN-default candidate of the path's
    /// family in the main table (FR-ROUTE-9's shapes, used or not).
    pub vpn: Option<&'a str>,
}

/// A start or an end of retention, which `path_gateway_changed` records
/// with reason `gateway_retained` (FR-DISC-3, FR-EV-1), also when the
/// address stays the same.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Edge {
    Started {
        old: Option<IpAddr>,
        new: IpAddr,
        vpn: String,
    },
    Ended {
        old: IpAddr,
        new: Option<IpAddr>,
    },
}

/// One path's retention state.
#[derive(Clone, Debug, Default)]
pub struct Memory {
    /// The last gateway, on the current incarnation.
    pub last: Option<Learnt>,
    /// The path's hop at the last evaluation.
    current: Option<ReadyPath>,
    /// The settling period's end, the hop it keeps and the source with its
    /// prefix it started with.
    settling: Option<(Instant, ReadyPath, Option<Prefix>)>,
    /// While retained: the VPN-type interface and the retained gateway.
    retained: Option<(String, IpAddr)>,
    /// The last gateway whose validity ended (FR-DISC-3: expiry and
    /// revocation take effect at once).
    ended: Option<IpAddr>,
    /// A zero lifetime from the last gateway's router (interface, router,
    /// receipt time), kept across ready passes until the router advertises
    /// a lifetime again: the kernel's deletion of the route may be seen
    /// after it (Fable PK12A-F17).
    revoked: Option<(u32, IpAddr, u64)>,
    /// The latest non-zero lifetime heard from each router (interface,
    /// router: end), for a last gateway learnt after it: user-space clients
    /// such as NetworkManager install the route after the advertisement
    /// that carries its lifetime, and without a kernel expiry (Fable
    /// PK12A-F21). Per router, so that another router's advertisement does
    /// not replace it; at most [`HEARD`] routers: when full, the passed
    /// ones are dropped, and a new router is not kept if none has passed
    /// (its gateway then has an unknown validity, bounded).
    heard: BTreeMap<(u32, IpAddr), u64>,
}

/// The routers whose lifetime one path's memory keeps: a link has one or
/// two; a flood of forged sources cannot grow it.
const HEARD: usize = 16;

impl Memory {
    /// Applies retention to discovery's result `d` for the path, `learnt`
    /// being the last gateway `d` gives ([`super::last_gateway`]).
    pub fn apply(&mut self, d: &mut Discovered, learnt: Option<Learnt>, cx: &Context) -> Option<Edge> {
        if !d.automatic {
            // The device gone, or the path no longer automatic: a retention
            // ends with it (Codex PK12A-C17).
            let was = self.retained.take();
            *self = Memory::default();
            return was.map(|(_, old)| Edge::Ended { old, new: None });
        }
        let was = self.retained.take();
        let old = self.current.and_then(|c| c.gateway);
        match d.ready {
            Ok(_) => {
                let mut learnt = learnt;
                if let Some(n) = learnt.as_mut() {
                    // The listener's validity of the same gateway, when the
                    // route gives none (Fable PK12A-F14), and a revocation.
                    if n.ra_expiry_ms.is_none()
                        && let Some(o) = &self.last
                        && (o.ifindex, o.gateway) == (n.ifindex, n.gateway)
                    {
                        n.ra_expiry_ms = o.ra_expiry_ms;
                    }
                    // A lifetime heard before the route existed, also one
                    // already passed: a known expiry stays authoritative
                    // (Codex PK12A-C22).
                    if n.ra_expiry_ms.is_none()
                        && n.advertised
                        && let Some(end) = self.heard.get(&(n.ifindex, n.gateway))
                    {
                        n.ra_expiry_ms = Some(*end);
                    }
                    if let Some((i, g, at)) = self.revoked
                        && (i, g) == (n.ifindex, n.gateway)
                    {
                        n.ra_expiry_ms = Some(at);
                    }
                }
                self.last = learnt;
                self.ended = None;
                self.settling = None;
            }
            Err(Reason::GatewayLost) => self.lost(d, cx, was.as_ref()),
            Err(Reason::CarrierLost) => {
                // A carrier loss alone withdraws readiness without ending
                // retention; the other conditions are checked meanwhile, so
                // that one ended during the loss is never revived (Codex
                // PK12A-C14).
                self.settling = None;
                self.drop_expired(cx.boottime_ms);
                // The source as discovery chooses it, a static one on
                // another interface included (Codex PK12A-C18).
                if self.last.as_ref().is_some_and(|l| l.invalidated(d, cx.system)) {
                    self.last = None;
                }
                if self.last.is_some() && cx.vpn.is_some() {
                    self.retained = was.clone();
                }
                // A retained gateway whose conditions hold is the path's
                // value without the carrier (FR-HEALTH-3), only while the
                // carrier is all that is missing (Codex PK12B-C15).
                if self.retained.is_some() && d.carrier_only.is_none() && d.carrier_alone {
                    d.carrier_only = self.last.as_ref().map(Learnt::hop);
                }
            }
            Err(reason) => {
                self.settling = None;
                // The source is gone: the memory is invalid for good.
                if reason == Reason::AddressLost {
                    self.last = None;
                }
            }
        }
        self.current = d.ready.as_ref().ok().copied();
        d.retained = self.retained.as_ref().map(|(v, _)| v.clone());
        match (was, &self.retained) {
            (None, Some((vpn, gw))) => Some(Edge::Started {
                old,
                new: *gw,
                vpn: vpn.clone(),
            }),
            (Some((_, gw)), None) => Some(Edge::Ended {
                old: gw,
                new: d.ready.as_ref().ok().and_then(|r| r.gateway),
            }),
            _ => None,
        }
    }

    /// Discovery found no default route through the usable interface.
    fn lost(&mut self, d: &mut Discovered, cx: &Context, was: Option<&(String, IpAddr)>) {
        self.drop_expired(cx.boottime_ms);
        let invalidated = self.last.as_ref().is_some_and(|l| l.invalidated(d, cx.system));
        if invalidated {
            self.last = None;
        }
        let settled = self.settling.take();
        // Neither expired nor invalidated: its conditions other than the
        // VPN-default candidate hold.
        let retainable = self.last.as_ref().map(Learnt::hop);
        // Retention as soon as its conditions hold: the hop is the one the
        // settling period would keep.
        if let (Some(vpn), Some(hop)) = (cx.vpn, retainable) {
            self.retained = Some((vpn.to_owned(), hop.gateway.expect("a last gateway")));
            d.ready = Ok(hop);
            return;
        }
        // The settling period keeps the current hop until its end, unless
        // the source or its prefix changed, the last gateway's basis no
        // longer holds (Codex PK12A-C13) or its validity ended.
        let keeps = |hop: &ReadyPath, source: Option<Prefix>| {
            !invalidated
                && Some(hop.ifindex) == d.ifindex
                && source == d.source
                && Some(hop.source) == d.source.map(|s| s.address)
                && hop.gateway != self.ended
        };
        if let Some((until, hop, source)) = settled
            && cx.now < until
            && keeps(&hop, source)
        {
            self.settling = Some((until, hop, source));
            self.retained = was.cloned();
            d.ready = Ok(hop);
            return;
        }
        // A period starts at the loss of the discovered default, or during
        // retention at the loss of the VPN-default candidate alone (another
        // condition ending takes effect at once); once per loss episode.
        if settled.is_none()
            && let Some(hop) = self.current
            && hop.gateway.is_some()
            && keeps(&hop, d.source)
            && (was.is_none() || retainable.is_some())
        {
            self.settling = Some((cx.now + SETTLING, hop, d.source));
            self.retained = was.cloned();
            d.ready = Ok(hop);
        }
    }

    /// An expired or revoked last gateway is forgotten: it is never
    /// revived, and a settling period keeping it ends.
    fn drop_expired(&mut self, boottime_ms: u64) {
        if let Some(l) = &self.last
            && l.expired(boottime_ms)
        {
            self.ended = Some(l.gateway);
            self.last = None;
        }
    }

    /// An advertisement from `router` received on `ifindex` at
    /// `received_ms` (`CLOCK_BOOTTIME`) with its router lifetime, `revoked`
    /// when that lifetime is zero (the observer also sends a revocation at
    /// once, before its window's report): it
    /// refreshes or shortens the validity of a last gateway learnt from
    /// that router's advertisements, and a zero lifetime ends it. Returns
    /// whether the memory changed.
    pub fn advertisement(
        &mut self,
        ifindex: u32,
        router: Ipv6Addr,
        lifetime_s: u16,
        received_ms: u64,
        revoked: bool,
    ) -> bool {
        let zero = revoked || lifetime_s == 0;
        let gateway = IpAddr::V6(router);
        let end = if zero {
            received_ms
        } else {
            received_ms + u64::from(lifetime_s) * 1000
        };
        // A lifetime advertised again lifts the router's revocation, also
        // while no last gateway is kept (Codex PK12A-C20).
        if !zero && self.revoked.is_some_and(|(i, g, _)| (i, g) == (ifindex, gateway)) {
            self.revoked = None;
        }
        if zero {
            self.heard.remove(&(ifindex, gateway));
        } else {
            if self.heard.len() >= HEARD && !self.heard.contains_key(&(ifindex, gateway)) {
                self.heard.retain(|_, e| *e > received_ms);
            }
            if self.heard.len() < HEARD || self.heard.contains_key(&(ifindex, gateway)) {
                self.heard.insert((ifindex, gateway), end);
            }
        }
        let Some(l) = self.last.as_mut() else { return false };
        if l.ifindex != ifindex || l.gateway != gateway || !l.advertised {
            return false;
        }
        if zero {
            self.revoked = Some((ifindex, l.gateway, received_ms));
        }
        // Expired before this advertisement: never revived (Codex
        // PK12A-C15).
        if l.expired(received_ms) {
            self.drop_expired(received_ms);
            return true;
        }
        let changed = l.ra_expiry_ms != Some(end);
        l.ra_expiry_ms = Some(end);
        changed
    }

    /// When the State must evaluate the path again without a notification:
    /// the settling period's end, a retained gateway's expiry.
    pub fn next_wake(&self, now: Instant, boottime_ms: u64) -> Option<Instant> {
        let expiry = self
            .last
            .as_ref()
            .filter(|_| self.retained.is_some() || self.settling.is_some())
            .and_then(Learnt::end_ms)
            // Absolute, a passed expiry in the past, so that the event
            // loop's filter by the last pass holds (Fable PK12A-F13).
            .and_then(|e| {
                if e >= boottime_ms {
                    Some(now + Duration::from_millis(e - boottime_ms))
                } else {
                    // Before the monotonic clock's start (a suspend longer
                    // than its age): no wake, the next pass ends it (Fable
                    // PK12A-F19).
                    now.checked_sub(Duration::from_millis(boottime_ms - e))
                }
            });
        self.settling.map(|(until, ..)| until).into_iter().chain(expiry).min()
    }

    /// Advertisements on `ifindex` were dropped by a full window, a zero
    /// lifetime among them (`ra::Advertisement::overflow`): a last gateway
    /// learnt from advertisements on that interface ends, as its revocation
    /// may have been one of them (Codex PK12A-C16). Returns whether the
    /// memory changed.
    pub fn overflow(&mut self, ifindex: u32, received_ms: u64) -> bool {
        match self.last.as_mut() {
            Some(l) if l.ifindex == ifindex && l.advertised => {
                l.ra_expiry_ms = Some(received_ms);
                // Kept across ready passes, as an explicit zero lifetime
                // (Codex PK12A-C19).
                self.revoked = Some((ifindex, l.gateway, received_ms));
                self.drop_expired(received_ms);
                true
            }
            _ => false,
        }
    }

    /// A new incarnation of the path's device (FR-DISC-1): nothing of the
    /// old one is kept, but a retention still ends with its event at the
    /// next evaluation (Codex PK12A-C17).
    pub fn new_incarnation(&mut self) {
        *self = Memory {
            retained: self.retained.take(),
            ..Memory::default()
        };
    }

    /// Whether the memory concerns the device `ifindex`.
    pub fn last_on(&self, ifindex: u32) -> bool {
        self.last.as_ref().is_some_and(|l| l.ifindex == ifindex) || self.current.is_some_and(|c| c.ifindex == ifindex)
    }

    /// Whether the gateway is retained.
    pub fn is_retained(&self) -> bool {
        self.retained.is_some()
    }
}
