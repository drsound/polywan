//! Basic identifiers shared by every component: address families, uplink
//! ids, paths and the PolyWAN field of the mark (SPEC.md §2, §4.2).

use std::fmt;
use std::net::IpAddr;

/// Address family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Family {
    #[serde(rename = "ipv4")]
    V4,
    #[serde(rename = "ipv6")]
    V6,
}

impl Family {
    pub const ALL: [Family; 2] = [Family::V4, Family::V6];

    pub fn of(addr: IpAddr) -> Family {
        match addr {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        }
    }

    /// The configuration key of the family (`ipv4`, `ipv6`).
    pub fn key(self) -> &'static str {
        match self {
            Family::V4 => "ipv4",
            Family::V6 => "ipv6",
        }
    }

    /// The family's name in texts for users (`IPv4`, `IPv6`).
    pub fn title(self) -> &'static str {
        match self {
            Family::V4 => "IPv4",
            Family::V6 => "IPv6",
        }
    }

    /// The longest prefix that never bypasses PolyWAN (INV-1): `/1` for
    /// IPv4, `/7` for IPv6. The main table's longer routes bypass it.
    pub const fn short_len(self) -> u8 {
        match self {
            Family::V4 => 1,
            Family::V6 => 7,
        }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}

/// Stable path id of an uplink or overlay as marks carry it, 1 to 63
/// (FR-MARK-2): every value is restored and guarded, but only 1 to
/// [`UplinkId::ALLOCATED`] are ever allocated, since the label bit 64 + 63
/// is W, the portal-login window's (FR-KS-4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UplinkId(u8);

impl UplinkId {
    pub const MIN: u8 = 1;
    pub const MAX: u8 = 63;
    /// The highest id PolyWAN allocates (FR-CFG-17).
    pub const ALLOCATED: u8 = 62;

    pub fn new(id: u8) -> Option<UplinkId> {
        (Self::MIN..=Self::MAX).contains(&id).then_some(UplinkId(id))
    }

    pub fn get(self) -> u8 {
        self.0
    }

    /// Every possible id, configured or not (restoration rules, FR-MARK-3).
    pub fn all() -> impl Iterator<Item = UplinkId> {
        (Self::MIN..=Self::MAX).map(UplinkId)
    }
}

impl fmt::Display for UplinkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A selection's key (FR-MARK-4): a strategy, written as its name, or the
/// single-tier selection of a policy's `uplink = "NAME"`, written
/// `uplink:NAME`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SelectionKey {
    Strategy(String),
    Uplink(String),
}

impl fmt::Display for SelectionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SelectionKey::Strategy(name) => f.write_str(name),
            SelectionKey::Uplink(name) => write!(f, "uplink:{name}"),
        }
    }
}

/// A group's key (FR-CFG-15, FR-MARK-4): `unit:NAME`, `application:ID` or
/// `launcher:NAME`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GroupKey {
    Unit(String),
    Application(String),
    Launcher(String),
}

impl GroupKey {
    /// A launcher or `application` group: its attachments are scopes of
    /// user managers (FR-GRP-3, FR-GRP-4).
    pub fn dynamic(&self) -> bool {
        matches!(self, GroupKey::Launcher(_) | GroupKey::Application(_))
    }

    /// The launcher group's name (FR-GRP-3).
    pub fn launcher(&self) -> Option<&str> {
        match self {
            GroupKey::Launcher(n) => Some(n),
            _ => None,
        }
    }
}

impl fmt::Display for GroupKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GroupKey::Unit(n) => write!(f, "unit:{n}"),
            GroupKey::Application(n) => write!(f, "application:{n}"),
            GroupKey::Launcher(n) => write!(f, "launcher:{n}"),
        }
    }
}

/// The kinds of numbers PolyWAN allocates (FR-MARK-4, FR-CFG-17): path ids
/// shared by uplinks and overlays, selection numbers, group numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NumberKind {
    Path,
    Selection,
    Group,
}

impl NumberKind {
    /// The highest number of the kind (FR-MARK-2): 62 path ids, 31
    /// selections, 31 groups; numbering starts at 1.
    pub fn max(self) -> u8 {
        match self {
            NumberKind::Path => UplinkId::ALLOCATED,
            NumberKind::Selection | NumberKind::Group => 31,
        }
    }
}

/// A (uplink, family) pair (SPEC.md §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PathKey {
    pub uplink: UplinkId,
    pub family: Family,
}

/// Value of the PolyWAN field (FR-MARK-2): a class and a number; 0 means
/// "no PolyWAN assignment". Path `id` (1–63), probe `0x40 + id`, falling
/// selection `0x80 + s`, group `0xa0 + g`, terminal selection `0xc0 + s`
/// (s, g = 1–31); `0xe0`–`0xff` and the zero members are never written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FieldValue(u8);

impl FieldValue {
    pub const NONE: FieldValue = FieldValue(0);
    /// Zero member of the probe class (the probe guard's selector value).
    pub const PROBE_CLASS: FieldValue = FieldValue(0x40);

    pub fn path(id: UplinkId) -> FieldValue {
        FieldValue(id.get())
    }

    pub fn probe(id: UplinkId) -> FieldValue {
        FieldValue(0x40 | id.get())
    }

    /// The value of selection `s` written by a forwarded policy, by class.
    pub fn selection(s: Number, terminal: bool) -> FieldValue {
        FieldValue(if terminal { 0xc0 } else { 0x80 } | s.get())
    }

    /// The value of group `g` (FR-POL-4).
    pub fn group(g: Number) -> FieldValue {
        FieldValue(0xa0 | g.get())
    }

    pub const fn raw(value: u8) -> FieldValue {
        FieldValue(value)
    }

    pub fn get(self) -> u8 {
        self.0
    }
}

/// A selection or group number, 1 to 31 (FR-MARK-2, FR-CFG-17).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Number(u8);

impl Number {
    pub const MAX: u8 = 31;

    pub fn new(n: u8) -> Option<Number> {
        (1..=Self::MAX).contains(&n).then_some(Number(n))
    }

    pub fn get(self) -> u8 {
        self.0
    }
}

impl fmt::Display for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The 8 contiguous bits of the mark reserved to PolyWAN (`fwmark_mask`, FR-MARK-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FwMask {
    shift: u32,
}

impl FwMask {
    /// `0xff000000` (§11.2, FR-MARK-1).
    pub const DEFAULT: FwMask = FwMask { shift: 24 };

    /// Accepts a mask of exactly 8 contiguous bits.
    pub fn new(mask: u32) -> Option<FwMask> {
        let shift = mask.trailing_zeros();
        (mask != 0 && mask >> shift == 0xff).then_some(FwMask { shift })
    }

    pub fn mask(self) -> u32 {
        0xff << self.shift
    }

    pub fn shift(self) -> u32 {
        self.shift
    }

    /// `encode(v) = v << trailing_zeros(fwmark_mask)` (FR-MARK-3).
    pub fn encode(self, value: FieldValue) -> u32 {
        u32::from(value.get()) << self.shift
    }

    /// `encode(bits)`, for the partial masks of FR-ROUTE-3's selectors.
    pub fn bits(self, bits: u8) -> u32 {
        u32::from(bits) << self.shift
    }

    /// The PolyWAN field of a mark.
    pub fn field(self, mark: u32) -> FieldValue {
        FieldValue((mark >> self.shift) as u8)
    }
}

impl Default for FwMask {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_needs_eight_contiguous_bits() {
        assert_eq!(FwMask::new(0xff00_0000), Some(FwMask::DEFAULT));
        assert_eq!(FwMask::new(0x00ff_0000).map(FwMask::shift), Some(16));
        assert_eq!(FwMask::new(0xff).map(FwMask::shift), Some(0));
        assert_eq!(FwMask::new(0xff00_0000).map(FwMask::shift), Some(24));
        for bad in [0, 0x7f, 0x1ff, 0x00ff_0100, 0xf0f0, 0xffff] {
            assert_eq!(FwMask::new(bad), None, "{bad:#x}");
        }
    }

    #[test]
    fn encoding_follows_the_spec_examples() {
        let m = FwMask::new(0x00ff_0000).unwrap();
        let one = UplinkId::new(1).unwrap();
        // FR-MARK-3: the probe value of uplink 1 is 0x00410000/0x00ff0000.
        assert_eq!(m.encode(FieldValue::probe(one)), 0x0041_0000);
        assert_eq!(m.mask(), 0x00ff_0000);
        assert_eq!(m.bits(0xc0), 0x00c0_0000);
        assert_eq!(m.field(0x1241_0034), FieldValue::probe(one));
        let top = FwMask::new(0xff00_0000).unwrap();
        assert_eq!(
            top.encode(FieldValue::selection(Number::new(31).unwrap(), true)),
            0xdf00_0000
        );
        assert_eq!(top.encode(FieldValue::group(Number::new(1).unwrap())), 0xa100_0000);
        assert!(Number::new(0).is_none() && Number::new(32).is_none());
    }

    #[test]
    fn uplink_ids_are_one_to_sixty_three() {
        assert!(UplinkId::new(0).is_none());
        assert!(UplinkId::new(64).is_none());
        assert_eq!(UplinkId::all().count(), 63);
    }
}
