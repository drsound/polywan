//! The options of iptables-nft's `xt` expressions read from the kernel
//! (owner, 2026-11-03): when `ip{,6}tables-nft-save` cannot list a table,
//! for example beside Tailscale's native rules in the same table, the
//! scanner reads the table's rules over nftables netlink
//! ([`crate::netlink::nftables::read_table_xt`]) and renders each known
//! structure as the options `iptables-save` prints for it (iptables 1.8.9
//! and 1.8.11 read alike), so that [`super::save`] gives them the meaning
//! of a saved line's.
//!
//! The structures are kernel UAPI (`include/uapi/linux/netfilter`, the same
//! from 6.1 to 7.1): a new layout comes as a new revision, which is left
//! unread. The kernel dumps a structure in its own layout, padded to
//! `XT_ALIGN`, without translation for a 32-bit process on a 64-bit kernel.
//! The lengths and offsets below are those of x86_64, aarch64 and armv7
//! alike (`XT_ALIGN` of 8 bytes on all three; measured with clang for each,
//! i686 differs), and all three are little-endian like their kernels. A
//! structure is read only when its length is the one expected for its
//! (name, revision) on these architectures; anything else stays unread,
//! never guessed.

use super::save::Opt;
use crate::netlink::nftables::Xt;

/// Whether this build's architecture has the layouts below.
const KNOWN_LAYOUT: bool = cfg!(all(
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "arm")
));

/// The length of the structure the kernel dumps for a known (name,
/// revision): `XT_ALIGN(sizeof)` of `xt_conntrack_mtinfo1..3`,
/// `xt_state_info`, `xt_mark_mtinfo1`, `xt_tcp`, `ip6t_rt`,
/// `xt_mark_tginfo2`, `xt_connmark_tginfo1..2`, `xt_ct_target_info` and
/// `xt_ct_target_info_v1` (CT's revisions 1 and 2 share it).
fn expected(target: bool, name: &str, revision: u32) -> Option<usize> {
    Some(match (target, name, revision) {
        (false, "conntrack", 1) => 152,
        (false, "conntrack", 2) => 160,
        (false, "conntrack", 3) => 168,
        (false, "state", 0) => 8,
        (false, "mark", 1) => 16,
        (false, "tcp", 0) => 16,
        (false, "rt", 0) => 280,
        (true, "MARK", 2) => 8,
        (true, "CONNMARK", 1 | 2) => 16,
        (true, "CT", 0) => 40,
        (true, "CT", 1 | 2) => 72,
        _ => return None,
    })
}

/// The options `iptables-save` prints for `x`, or `None` when its (name,
/// revision) or length is not known here.
pub(super) fn options(x: &Xt) -> Option<Vec<Opt>> {
    if !KNOWN_LAYOUT || expected(x.target, &x.name, x.revision) != Some(x.info.len()) {
        return None;
    }
    let b = Blob(&x.info);
    Some(match (x.target, x.name.as_str()) {
        (false, "conntrack") => conntrack(&b, x.revision),
        (false, "state") => vec![opt(false, "--state", states(b.u32(0)))],
        (false, "mark") => vec![opt(b.u8(8) != 0, "--mark", vec![mark_mask(b.u32(0), b.u32(4))])],
        (false, "tcp") => tcp(&b),
        (false, "rt") => rt(&b),
        (true, "MARK") => vec![opt(
            false,
            "--set-xmark",
            vec![format!("0x{:x}/0x{:x}", b.u32(0), b.u32(4))],
        )],
        (true, "CONNMARK") => connmark(&b, x.revision),
        (true, "CT") => ct(&b, x.revision),
        _ => return None,
    })
}

/// A structure's bytes, read in the native byte order.
struct Blob<'a>(&'a [u8]);

impl Blob<'_> {
    fn u8(&self, at: usize) -> u8 {
        self.0[at]
    }
    fn u16(&self, at: usize) -> u16 {
        u16::from_ne_bytes([self.0[at], self.0[at + 1]])
    }
    fn u32(&self, at: usize) -> u32 {
        u32::from_ne_bytes([self.0[at], self.0[at + 1], self.0[at + 2], self.0[at + 3]])
    }
}

fn opt(neg: bool, name: &str, values: Vec<String>) -> Opt {
    Opt {
        neg,
        name: name.to_owned(),
        values,
    }
}

/// `xtables_print_mark_mask`.
fn mark_mask(mark: u32, mask: u32) -> String {
    if mask == u32::MAX {
        format!("0x{mark:x}")
    } else {
        format!("0x{mark:x}/0x{mask:x}")
    }
}

/// libxt_conntrack's `print_state`, one value (none for an empty mask).
fn states(mask: u32) -> Vec<String> {
    let names: Vec<&str> = [
        (1, "INVALID"),
        (1 << 3, "NEW"),
        (1 << 2, "RELATED"),
        (1 << 1, "ESTABLISHED"),
        (1 << 8, "UNTRACKED"),
        (1 << 6, "SNAT"),
        (1 << 7, "DNAT"),
    ]
    .into_iter()
    .filter(|(bit, _)| mask & bit != 0)
    .map(|(_, n)| n)
    .collect();
    if names.is_empty() {
        Vec::new()
    } else {
        vec![names.join(",")]
    }
}

/// `xt_conntrack_mtinfo1..3`: `match_flags` at 146, `invert_flags` at 148,
/// `state_mask` at 150 (one byte in revision 1); libxt_conntrack's
/// `conntrack_dump` order. Addresses, ports, protocol and status only
/// select, so their values are not rendered.
fn conntrack(b: &Blob, revision: u32) -> Vec<Opt> {
    const STATE: u16 = 1 << 0;
    const DIRECTION: u16 = 1 << 12;
    const STATE_ALIAS: u16 = 1 << 13;
    let (flags, inv) = (b.u16(146), b.u16(148));
    let mask = if revision == 1 {
        u32::from(b.u8(150))
    } else {
        u32::from(b.u16(150))
    };
    let mut out = Vec::new();
    if flags & STATE != 0 {
        let name = if flags & STATE_ALIAS != 0 {
            "--state"
        } else {
            "--ctstate"
        };
        out.push(opt(inv & STATE != 0, name, states(mask)));
    }
    for (bit, name) in [
        (1 << 1, "--ctproto"),
        (1 << 2, "--ctorigsrc"),
        (1 << 3, "--ctorigdst"),
        (1 << 4, "--ctreplsrc"),
        (1 << 5, "--ctrepldst"),
        (1 << 8, "--ctorigsrcport"),
        (1 << 9, "--ctorigdstport"),
        (1 << 10, "--ctreplsrcport"),
        (1 << 11, "--ctrepldstport"),
        (1 << 6, "--ctstatus"),
        (1 << 7, "--ctexpire"),
    ] {
        if flags & bit != 0 {
            out.push(opt(inv & bit != 0, name, Vec::new()));
        }
    }
    if flags & DIRECTION != 0 {
        let dir = if inv & DIRECTION != 0 { "REPLY" } else { "ORIGINAL" };
        out.push(opt(false, "--ctdir", vec![dir.to_owned()]));
    }
    out
}

/// libxt_tcp's `print_tcpf`.
fn tcp_flags(flags: u8) -> String {
    let names: Vec<&str> = [
        (0x01, "FIN"),
        (0x02, "SYN"),
        (0x04, "RST"),
        (0x08, "PSH"),
        (0x10, "ACK"),
        (0x20, "URG"),
    ]
    .into_iter()
    .filter(|(bit, _)| flags & bit != 0)
    .map(|(_, n)| n)
    .collect();
    if names.is_empty() {
        "NONE".to_owned()
    } else {
        names.join(",")
    }
}

fn range<T: PartialEq + std::fmt::Display>(lo: T, hi: T) -> String {
    if lo == hi {
        format!("{lo}")
    } else {
        format!("{lo}:{hi}")
    }
}

/// `xt_tcp`: ports at 0 and 4, `option` 8, `flg_mask` 9, `flg_cmp` 10,
/// `invflags` 11; libxt_tcp's `tcp_save`.
fn tcp(b: &Blob) -> Vec<Opt> {
    const SRCPT: u8 = 0x01;
    const DSTPT: u8 = 0x02;
    const FLAGS: u8 = 0x04;
    const OPTION: u8 = 0x08;
    let inv = b.u8(11);
    let mut out = Vec::new();
    for (at, bit, name) in [(0, SRCPT, "--sport"), (4, DSTPT, "--dport")] {
        let (lo, hi) = (b.u16(at), b.u16(at + 2));
        if !(lo == 0 && hi == u16::MAX && inv & bit == 0) {
            out.push(opt(inv & bit != 0, name, vec![range(lo, hi)]));
        }
    }
    if b.u8(8) != 0 || inv & OPTION != 0 {
        out.push(opt(inv & OPTION != 0, "--tcp-option", vec![b.u8(8).to_string()]));
    }
    if b.u8(9) != 0 || inv & FLAGS != 0 {
        out.push(opt(
            inv & FLAGS != 0,
            "--tcp-flags",
            vec![tcp_flags(b.u8(9)), tcp_flags(b.u8(10))],
        ));
    }
    out
}

/// `ip6t_rt`: `rt_type` 0, `segsleft` 4, `hdrlen` 12, `flags` 16,
/// `invflags` 17, `addrnr` 276; libip6t_rt's `rt_save` (the addresses
/// shown as one option however they print).
fn rt(b: &Blob) -> Vec<Opt> {
    const TYP: u8 = 0x01;
    const LEN: u8 = 0x04;
    const RES: u8 = 0x08;
    const FST: u8 = 0x10;
    const NSTRICT: u8 = 0x20;
    const INV_TYP: u8 = 0x01;
    const INV_SGS: u8 = 0x02;
    const INV_LEN: u8 = 0x04;
    let (flags, inv) = (b.u8(16), b.u8(17));
    let mut out = Vec::new();
    if flags & TYP != 0 {
        out.push(opt(inv & INV_TYP != 0, "--rt-type", vec![b.u32(0).to_string()]));
    }
    let (lo, hi) = (b.u32(4), b.u32(8));
    if !(lo == 0 && hi == u32::MAX && inv & INV_SGS == 0) {
        out.push(opt(inv & INV_SGS != 0, "--rt-segsleft", vec![range(lo, hi)]));
    }
    if flags & LEN != 0 {
        out.push(opt(inv & INV_LEN != 0, "--rt-len", vec![b.u32(12).to_string()]));
    }
    if flags & RES != 0 {
        out.push(opt(false, "--rt-0-res", Vec::new()));
    }
    if flags & FST != 0 || b.u8(276) != 0 {
        out.push(opt(false, "--rt-0-addrs", Vec::new()));
    }
    if flags & NSTRICT != 0 {
        out.push(opt(false, "--rt-0-not-strict", Vec::new()));
    }
    out
}

/// `xt_connmark_tginfo1..2`: `ctmark` 0, `ctmask` 4, `nfmask` 8, then
/// `mode` 12 (revision 1) or `shift_dir`, `shift_bits`, `mode` 12..14;
/// libxt_CONNMARK's `connmark_tg_save` and `_v2`.
fn connmark(b: &Blob, revision: u32) -> Vec<Opt> {
    let (ctmark, ctmask, nfmask) = (b.u32(0), b.u32(4), b.u32(8));
    let (mode, shift_dir, shift_bits) = if revision == 1 {
        (b.u8(12), 0, 0)
    } else {
        (b.u8(14), b.u8(12), b.u8(13))
    };
    let masks = || {
        vec![
            opt(false, "--nfmask", vec![format!("0x{nfmask:x}")]),
            opt(false, "--ctmask", vec![format!("0x{ctmask:x}")]),
        ]
    };
    let mut out = match mode {
        0 => vec![opt(false, "--set-xmark", vec![format!("0x{ctmark:x}/0x{ctmask:x}")])],
        1 => [vec![opt(false, "--save-mark", Vec::new())], masks()].concat(),
        2 => [vec![opt(false, "--restore-mark", Vec::new())], masks()].concat(),
        // " ERROR: UNKNOWN CONNMARK MODE".
        _ => vec![opt(false, "ERROR:", Vec::new())],
    };
    if mode <= 2 && shift_bits != 0 {
        let name = if shift_dir == 0 {
            "--left-shift-mark"
        } else {
            "--right-shift-mark"
        };
        out.push(opt(false, name, vec![shift_bits.to_string()]));
    }
    out
}

/// `xt_ct_target_info` and `_v1`: `flags` 0, `zone` 2, `ct_events` 4,
/// `exp_events` 8, `helper` 12, `timeout` 28 (revisions 1 and 2; on 6.1
/// the kernel dumps only its first 4 bytes, enough to tell one is set);
/// libxt_CT's `ct_save` and `ct_save_v1`.
fn ct(b: &Blob, revision: u32) -> Vec<Opt> {
    const NOTRACK: u16 = 1 << 0;
    const NOTRACK_ALIAS: u16 = 1 << 1;
    const ZONE_DIR_ORIG: u16 = 1 << 2;
    const ZONE_DIR_REPL: u16 = 1 << 3;
    const ZONE_MARK: u16 = 1 << 4;
    let (flags, zone) = (b.u16(0), b.u16(2));
    let mut out = Vec::new();
    if flags & NOTRACK_ALIAS != 0 {
        return out;
    }
    if flags & NOTRACK != 0 {
        out.push(opt(false, "--notrack", Vec::new()));
    }
    if b.u8(12) != 0 {
        out.push(opt(false, "--helper", vec!["?".to_owned()]));
    }
    if revision >= 1 && b.u8(28) != 0 {
        out.push(opt(false, "--timeout", vec!["?".to_owned()]));
    }
    if b.u32(4) != 0 {
        out.push(opt(false, "--ctevents", vec!["?".to_owned()]));
    }
    if b.u32(8) != 0 {
        out.push(opt(false, "--expevents", vec!["?".to_owned()]));
    }
    if flags & ZONE_MARK != 0 || zone != 0 {
        let name = match flags & (ZONE_DIR_ORIG | ZONE_DIR_REPL) {
            ZONE_DIR_ORIG => "--zone-orig",
            ZONE_DIR_REPL => "--zone-reply",
            _ => "--zone",
        };
        let value = if flags & ZONE_MARK != 0 {
            "mark".to_owned()
        } else {
            zone.to_string()
        };
        out.push(opt(false, name, vec![value]));
    }
    out
}
