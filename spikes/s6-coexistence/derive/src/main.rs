#![forbid(unsafe_code)]
//! Spike S6a round 3 (S-4): derive what PolyWAN needs to route an overlay
//! from the overlay's interface name alone, with safe Rust and the netlink
//! crates PolyWAN already uses (plus generic netlink for WireGuard).
//!
//! `s6a-derive IFNAME [--field-mask MASK]` prints one JSON object:
//! interface, ifindex, kind, transport mark and mask (the bits outside
//! PolyWAN's field that the overlay's own transport carries), the routing
//! table holding the overlay's routes, notes, and an error when PolyWAN
//! should refuse the overlay. Exit status 0 when derived, 2 when refused,
//! 1 on a netlink failure.
//!
//! - WireGuard (link kind `wireguard`): the device's fwmark through generic
//!   netlink (`WG_CMD_GET_DEVICE`, `WGDEVICE_A_FWMARK`); refused when it is
//!   zero, when it overlaps PolyWAN's field, or when wg-quick's automatic
//!   mode rules are present (`not fwmark M lookup M`).
//! - Tailscale (link kind `tun` with Tailscale's rules): the mark and mask of
//!   the rule that sends marked traffic to `main` (Tailscale's bypass rule),
//!   followed by an `unreachable` rule with the same mark and, as the next
//!   rule, the lookup of the overlay's table, in every family with the bypass.
//! - The table: the only table other than `main` and `local` holding unicast
//!   routes through the interface, and nothing else; none, several, or a
//!   table also routing through other interfaces is a refusal.

use std::{collections::BTreeSet, fmt::Debug, process::exit};

use netlink_packet_core::{
    NLM_F_DUMP, NLM_F_REQUEST, NetlinkDeserializable, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    NetlinkSerializable,
};
use netlink_packet_generic::{
    GenlMessage,
    ctrl::{GenlCtrl, GenlCtrlCmd, nlas::GenlCtrlAttrs},
};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    link::{InfoKind, LinkAttribute, LinkInfo, LinkMessage},
    route::{RouteAttribute, RouteMessage, RouteType},
    rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage},
};
use netlink_packet_wireguard::{WireguardAttribute, WireguardCmd, WireguardMessage};
use netlink_sys::{
    Socket, SocketAddr,
    protocols::{NETLINK_GENERIC, NETLINK_ROUTE},
};

const MAIN: u32 = 254;
const LOCAL: u32 = 255;

/// One request, all replies (a dump until NLMSG_DONE, else the first batch).
fn transact<T>(protocol: isize, payload: T, dump: bool) -> Result<Vec<T>, String>
where
    T: NetlinkSerializable + NetlinkDeserializable + Debug,
{
    let mut socket = Socket::new(protocol).map_err(|e| format!("netlink socket: {e}"))?;
    socket.bind_auto().map_err(|e| format!("netlink bind: {e}"))?;
    socket.connect(&SocketAddr::new(0, 0)).map_err(|e| format!("netlink connect: {e}"))?;
    let mut msg = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::InnerMessage(payload));
    msg.header.flags = NLM_F_REQUEST | if dump { NLM_F_DUMP } else { 0 };
    msg.header.sequence_number = 1;
    msg.finalize();
    let mut buf = vec![0u8; msg.buffer_len()];
    msg.serialize(&mut buf);
    socket.send(&buf, 0).map_err(|e| format!("netlink send: {e}"))?;
    let mut out = Vec::new();
    loop {
        let (rx, _) = socket.recv_from_full().map_err(|e| format!("netlink recv: {e}"))?;
        let mut offset = 0;
        while offset < rx.len() {
            let reply = NetlinkMessage::<T>::deserialize(&rx[offset..]).map_err(|e| format!("netlink parse: {e}"))?;
            let len = reply.header.length as usize;
            match reply.payload {
                NetlinkPayload::Done(_) => return Ok(out),
                NetlinkPayload::Error(e) if e.code.is_some() => return Err(format!("netlink error: {e}")),
                NetlinkPayload::InnerMessage(m) => out.push(m),
                _ => {}
            }
            if len == 0 {
                break;
            }
            offset += len;
        }
        if !dump {
            return Ok(out);
        }
    }
}

fn route_dump(msg: RouteNetlinkMessage) -> Result<Vec<RouteNetlinkMessage>, String> {
    transact(NETLINK_ROUTE, msg, true)
}

struct Link {
    index: u32,
    kind: Option<InfoKind>,
}

fn find_link(name: &str) -> Result<Option<Link>, String> {
    for m in route_dump(RouteNetlinkMessage::GetLink(LinkMessage::default()))? {
        let RouteNetlinkMessage::NewLink(l) = m else { continue };
        if !l.attributes.iter().any(|a| matches!(a, LinkAttribute::IfName(n) if n == name)) {
            continue;
        }
        let kind = l.attributes.iter().find_map(|a| match a {
            LinkAttribute::LinkInfo(infos) => infos.iter().find_map(|i| match i {
                LinkInfo::Kind(k) => Some(k.clone()),
                _ => None,
            }),
            _ => None,
        });
        return Ok(Some(Link { index: l.header.index, kind }));
    }
    Ok(None)
}

struct Rule {
    family: &'static str,
    priority: u32,
    invert: bool,
    action: RuleAction,
    table: u32,
    fwmark: Option<u32>,
    fwmask: Option<u32>,
}

fn rules() -> Result<Vec<Rule>, String> {
    let mut out = Vec::new();
    for (family, name) in [(AddressFamily::Inet, "ipv4"), (AddressFamily::Inet6, "ipv6")] {
        let mut req = RuleMessage::default();
        req.header.family = family;
        for m in route_dump(RouteNetlinkMessage::GetRule(req))? {
            let RouteNetlinkMessage::NewRule(r) = m else { continue };
            let attr_table = r.attributes.iter().find_map(|a| match a {
                RuleAttribute::Table(t) => Some(*t),
                _ => None,
            });
            out.push(Rule {
                family: name,
                priority: r.attributes.iter().find_map(|a| match a {
                    RuleAttribute::Priority(p) => Some(*p),
                    _ => None,
                }).unwrap_or(0),
                invert: r.header.flags.contains(RuleFlags::Invert),
                action: r.header.action,
                table: attr_table.unwrap_or(r.header.table as u32),
                fwmark: r.attributes.iter().find_map(|a| match a {
                    RuleAttribute::FwMark(v) => Some(*v),
                    _ => None,
                }),
                fwmask: r.attributes.iter().find_map(|a| match a {
                    RuleAttribute::FwMask(v) => Some(*v),
                    _ => None,
                }),
            });
        }
    }
    Ok(out)
}

/// A unicast route outside main and local: table, family, output interfaces.
type TableRoute = (u32, &'static str, Vec<u32>);

fn table_routes() -> Result<Vec<TableRoute>, String> {
    let mut out = Vec::new();
    for (family, name) in [(AddressFamily::Inet, "ipv4"), (AddressFamily::Inet6, "ipv6")] {
        let mut req = RouteMessage::default();
        req.header.address_family = family;
        for m in route_dump(RouteNetlinkMessage::GetRoute(req))? {
            let RouteNetlinkMessage::NewRoute(r) = m else { continue };
            if r.header.kind != RouteType::Unicast {
                continue;
            }
            let table = r.attributes.iter().find_map(|a| match a {
                RouteAttribute::Table(t) => Some(*t),
                _ => None,
            }).unwrap_or(r.header.table as u32);
            if table == MAIN || table == LOCAL {
                continue;
            }
            let mut oifs = Vec::new();
            for a in &r.attributes {
                match a {
                    RouteAttribute::Oif(i) => oifs.push(*i),
                    RouteAttribute::MultiPath(hops) => oifs.extend(hops.iter().map(|h| h.interface_index)),
                    _ => {}
                }
            }
            out.push((table, name, oifs));
        }
    }
    Ok(out)
}

fn wireguard_fwmark(ifindex: u32) -> Result<u32, String> {
    let ctrl = GenlMessage::from_payload(GenlCtrl {
        cmd: GenlCtrlCmd::GetFamily,
        nlas: vec![GenlCtrlAttrs::FamilyName("wireguard".to_owned())],
    });
    let family = transact(NETLINK_GENERIC, ctrl, false)?
        .into_iter()
        .find_map(|m| m.payload.nlas.into_iter().find_map(|a| match a {
            GenlCtrlAttrs::FamilyId(id) => Some(id),
            _ => None,
        }))
        .ok_or("generic netlink family 'wireguard' not found")?;
    let mut get = GenlMessage::from_payload(WireguardMessage {
        cmd: WireguardCmd::GetDevice,
        attributes: vec![WireguardAttribute::IfIndex(ifindex)],
    });
    get.set_resolved_family_id(family);
    let replies = transact(NETLINK_GENERIC, get, true)?;
    replies
        .iter()
        .find_map(|m| m.payload.attributes.iter().find_map(|a| match a {
            WireguardAttribute::Fwmark(v) => Some(*v),
            _ => None,
        }))
        .ok_or_else(|| "WireGuard device reply without WGDEVICE_A_FWMARK".to_owned())
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

struct Out {
    interface: String,
    ifindex: Option<u32>,
    kind: String,
    mark: Option<u32>,
    mask: Option<u32>,
    table: Option<u32>,
    notes: Vec<String>,
    error: Option<String>,
}

impl Out {
    fn print(&self) {
        let opt = |v: Option<u32>, hex: bool| match v {
            Some(v) if hex => format!("\"{v:#x}\""),
            Some(v) => v.to_string(),
            None => "null".to_owned(),
        };
        println!(
            "{{\"interface\": \"{}\", \"ifindex\": {}, \"kind\": \"{}\", \"transport_mark\": {}, \"transport_mask\": {}, \"table\": {}, \"notes\": [{}], \"error\": {}}}",
            esc(&self.interface),
            opt(self.ifindex, false),
            esc(&self.kind),
            opt(self.mark, true),
            opt(self.mask, true),
            opt(self.table, false),
            self.notes.iter().map(|n| format!("\"{}\"", esc(n))).collect::<Vec<_>>().join(", "),
            self.error.as_ref().map_or("null".to_owned(), |e| format!("\"{}\"", esc(e))),
        );
    }
}

fn derive(out: &mut Out, field_mask: u32) -> Result<(), String> {
    let Some(link) = find_link(&out.interface)? else {
        out.error = Some("no such interface".to_owned());
        return Ok(());
    };
    out.ifindex = Some(link.index);
    let rules = rules()?;
    let routes = table_routes()?;
    let tables: BTreeSet<(u32, &str)> =
        routes.iter().filter(|(_, _, o)| o.contains(&link.index)).map(|(t, f, _)| (*t, *f)).collect();
    let distinct: BTreeSet<u32> = tables.iter().map(|(t, _)| *t).collect();
    out.notes.push(format!("tables with routes through the interface: {tables:?}"));

    match link.kind {
        Some(InfoKind::Wireguard) => {
            out.kind = "wireguard".to_owned();
            let fwmark = wireguard_fwmark(link.index)?;
            // Automatic mode of wg-quick: "not fwmark M lookup M" with an exact mark (no mask, or all
            // ones). PolyWAN's own overlay rules match the same mark under a partial mask
            // (0x00ffffff), and must not be taken for it.
            let auto: Vec<String> = rules
                .iter()
                .filter(|r| {
                    r.invert && r.fwmark == Some(fwmark) && fwmark != 0 && r.table == fwmark
                        && r.fwmask.is_none_or(|m| m == u32::MAX)
                })
                .map(|r| format!("{} {}: not fwmark {fwmark:#x} lookup {}", r.family, r.priority, r.table))
                .collect();
            if fwmark == 0 {
                out.error = Some("WireGuard device has no fwmark: set FwMark (wg-quick) or fwmark (wg set), so that its transport can be told apart".to_owned());
                return Ok(());
            }
            out.mark = Some(fwmark);
            out.mask = Some(!field_mask);
            if fwmark & field_mask != 0 {
                out.error = Some(format!("fwmark {fwmark:#x} overlaps PolyWAN's field {field_mask:#x}"));
                return Ok(());
            }
            if !auto.is_empty() {
                out.error = Some(format!("wg-quick automatic mode rules present ({}): set Table = <number> and FwMark in the wg-quick file", auto.join("; ")));
                return Ok(());
            }
        }
        Some(InfoKind::Tun) => {
            out.kind = "tun".to_owned();
            // Tailscale's sequence, per family: "fwmark M/K lookup main", then "fwmark M/K unreachable",
            // then, as the very next rule, "lookup T" where T is the table holding the interface's
            // routes. The sequence must hold in every family that has the bypass rule.
            let next_after = |family: &str, prio: u32| {
                rules.iter().filter(|r| r.family == family && r.priority > prio).min_by_key(|r| r.priority)
            };
            let holds = |b: &&Rule| {
                rules.iter().any(|u| {
                    u.family == b.family && u.priority > b.priority && u.action == RuleAction::Unreachable
                        && (u.fwmark, u.fwmask) == (b.fwmark, b.fwmask)
                        && next_after(u.family, u.priority).is_some_and(|l| {
                            l.action == RuleAction::ToTable && !l.invert && l.fwmark.is_none() && distinct.contains(&l.table)
                        })
                })
            };
            let bypasses: Vec<&Rule> = rules
                .iter()
                .filter(|b| {
                    !b.invert && b.table == MAIN && b.action == RuleAction::ToTable
                        && b.fwmark.is_some_and(|m| m != 0) && b.fwmask.is_some()
                })
                .collect();
            let signature = bypasses.iter().find(|b| holds(b)).filter(|b| {
                bypasses.iter().filter(|o| (o.fwmark, o.fwmask) == (b.fwmark, b.fwmask)).all(holds)
            });
            match signature {
                Some(b) => {
                    out.kind = "tailscale".to_owned();
                    let (mark, mask) = (b.fwmark.unwrap_or(0), b.fwmask.unwrap_or(0));
                    out.notes.push(format!("bypass rule {} {}: fwmark {mark:#x}/{mask:#x} lookup main", b.family, b.priority));
                    out.mark = Some(mark);
                    out.mask = Some(mask);
                    if mask & field_mask != 0 {
                        out.error = Some(format!("the overlay's mark mask {mask:#x} overlaps PolyWAN's field {field_mask:#x}: move fwmark_mask"));
                        return Ok(());
                    }
                }
                None => {
                    out.error = Some("tun device without a recognised overlay signature (Tailscale's bypass and table rules): its transport cannot be told apart".to_owned());
                    return Ok(());
                }
            }
        }
        other => {
            out.kind = format!("{other:?}").to_lowercase();
            out.error = Some("not a supported overlay (WireGuard or Tailscale)".to_owned());
            return Ok(());
        }
    }
    if distinct.len() == 1 {
        // The table must hold nothing but the overlay's routes: PolyWAN would look it up wholesale.
        let t = *distinct.first().unwrap_or(&0);
        let foreign: BTreeSet<u32> = routes
            .iter()
            .filter(|(tt, _, _)| *tt == t)
            .flat_map(|(_, _, o)| o.iter().copied())
            .filter(|i| *i != link.index)
            .collect();
        if !foreign.is_empty() {
            out.error = Some(format!("table {t} also holds routes through other interfaces (ifindex {foreign:?})"));
            return Ok(());
        }
        // A unicast route whose egress is not given inline (for example a next-hop object, RTA_NH_ID,
        // dumped without compatible attributes) cannot be shown to stay within the overlay.
        if routes.iter().any(|(tt, _, o)| *tt == t && o.is_empty()) {
            out.error = Some(format!("table {t} holds a route whose output interface cannot be established (next-hop object?)"));
            return Ok(());
        }
    }
    match distinct.len() {
        1 => out.table = distinct.first().copied(),
        0 => out.error = Some("no table other than main holds routes through the interface: nothing for an overlay rule to look up (routes in main already work through the main bypass)".to_owned()),
        _ => out.error = Some(format!("several tables hold routes through the interface: {distinct:?}")),
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(interface) = args.get(1).cloned() else {
        eprintln!("usage: s6a-derive IFNAME [--field-mask MASK]");
        exit(64);
    };
    let field_mask = match args.iter().position(|a| a == "--field-mask") {
        Some(i) => {
            let v = args.get(i + 1).map(|s| s.trim_start_matches("0x")).unwrap_or("");
            u32::from_str_radix(v, 16).unwrap_or_else(|_| {
                eprintln!("bad --field-mask");
                exit(64)
            })
        }
        None => 0xff00_0000,
    };
    let mut out = Out {
        interface,
        ifindex: None,
        kind: "unknown".to_owned(),
        mark: None,
        mask: None,
        table: None,
        notes: Vec::new(),
        error: None,
    };
    if let Err(e) = derive(&mut out, field_mask) {
        out.error = Some(e);
        out.print();
        exit(1);
    }
    out.print();
    exit(if out.error.is_some() { 2 } else { 0 });
}
