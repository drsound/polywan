//! PLAT-6's kernel floor for offload: 6.1.56 or later within
//! 6.1.y, 6.5.6 or later within 6.5.y, any release from 6.6 (the release of
//! map-element references in the preparation phase, which the retirement
//! needs, and the repairs of the sets' garbage collection for
//! CVE-2023-4244); no 6.2.y to 6.4.y release has them all. The upstream
//! release is read from `/proc/version_signature` when present (Ubuntu),
//! else from the `Debian [epoch:]x.y.z` token of the kernel's version
//! string, else from the release name (Debian's `6.1.0-54-amd64` is
//! 6.1.190).

use std::fmt;

use crate::checks;

/// The first release of each series before 6.6 that has offload's fixes.
const SERIES_FLOORS: [(u32, u32, u32); 2] = [(6, 1, 56), (6, 5, 6)];

/// The running kernel's upstream release and its release name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub version: (u32, u32, u32),
    /// `uname -r`.
    pub name: String,
}

impl Release {
    /// The upstream release from the three sources, in PLAT-6's order:
    /// `/proc/version_signature` (`signature`), the version string
    /// (`uname -v`, `version`), the release name (`uname -r`, `name`).
    /// `None` when none gives a version.
    pub fn from_sources(signature: Option<&str>, version: &str, name: &str) -> Option<Release> {
        let upstream = signature
            .and_then(|s| s.split_whitespace().last())
            .and_then(checks::version)
            .or_else(|| debian(version))
            .or_else(|| checks::version(name))?;
        Some(Release {
            version: upstream,
            name: name.trim().to_owned(),
        })
    }

    /// The running kernel's ([`Release::from_sources`] of `/proc`).
    pub fn running() -> Option<Release> {
        let read = |p: &str| std::fs::read_to_string(p).ok();
        Release::from_sources(
            read("/proc/version_signature").as_deref(),
            &read("/proc/sys/kernel/version").unwrap_or_default(),
            &read("/proc/sys/kernel/osrelease").unwrap_or_default(),
        )
    }

    /// Whether offload's fixes are in this release (PLAT-6).
    pub fn offload_supported(&self) -> bool {
        match self.floor() {
            Some(floor) => self.version >= floor,
            None => self.version >= (6, 6, 0),
        }
    }

    /// Whether the kernel can have TCX programs (`BPF_TCX_EGRESS`, Linux
    /// 6.6).
    pub fn tcx_possible(&self) -> bool {
        self.version >= (6, 6, 0)
    }

    /// Whether the release of a netfilter socket waits for the deferred
    /// destruction of the tables' objects only when some is queued, not
    /// while it already runs (FR-OFL-5): `nft_rcv_nl_event` flushes the destroy work under
    /// `if (!list_empty(&nf_tables_destroy_list))` until upstream
    /// 9f6958ba2e90, in stable 6.1.98 and 6.6.39, mainline 6.10. There the
    /// two-phase retirement needs its barrier transaction between the
    /// phases. Ubuntu's 6.8 has the change backported, which its upstream
    /// version cannot show: it gets the barrier too, harmless where the
    /// flush already waits.
    pub fn conditional_flush(&self) -> bool {
        let (major, minor, patch) = self.version;
        match (major, minor) {
            (6, 1) => patch < 98,
            (6, 6) => patch < 39,
            _ => (major, minor) < (6, 10),
        }
    }

    /// Whether the flowtable sends a PPPoE line's accelerated packets with
    /// an empty destination hardware address (PLAT-6, FR-OFL-3): from
    /// upstream 18d27bed0880 (6.19) the flowtable pushes the PPPoE header
    /// itself but keeps neighbour transmission for a PPPoE path, whose
    /// destination is the PPP device's neighbour entry, which has no
    /// hardware address; 69c54f80f4a7 (7.1) transmits directly to the
    /// session's peer. Never backported: every 6.19.y and 7.0.y release
    /// has it (stable ended at 6.19.14 and 7.0.14; Ubuntu 26.04's 7.0
    /// kernels checked up to 7.0.0-43). Measured on Ubuntu's 7.0.0-38.
    pub fn pppoe_transmission_broken(&self) -> bool {
        let (major, minor, _) = self.version;
        (6, 19) <= (major, minor) && (major, minor) < (7, 1)
    }

    /// Whether the flowtable sends a bridge port's accelerated packets
    /// without the VLAN tag the bridge adds there (FR-OFL-3, PLAT-6):
    /// before 6.19, which added `nf_flow_encap_push` (the tags pushed at
    /// transmission); measured on 6.1.190 and 6.12.113, untagged frames on
    /// the tagged port after admission, tagged on 7.0 and 7.1.
    pub fn bridge_vlan_tag_dropped(&self) -> bool {
        let (major, minor, _) = self.version;
        (major, minor) < (6, 19)
    }

    /// Whether the flowtable sends to its next hop without resolving the
    /// neighbour or marking it used ([`super::resolve`]): since 6.19 it
    /// copies the entry's address instead of calling `neigh_xmit`.
    /// Measured: 6.12.111 resolves, 7.1.13 and 7.2.6 do not.
    pub fn flowtable_skips_resolution(&self) -> bool {
        let (major, minor, _) = self.version;
        (major, minor) >= (6, 19)
    }

    /// The release to reach within this series' stable releases: `None`
    /// when no release of the series qualifies (6.2 to 6.4) or the series
    /// is 6.6 or later.
    pub fn floor(&self) -> Option<(u32, u32, u32)> {
        let (major, minor, _) = self.version;
        SERIES_FLOORS.into_iter().find(|f| (f.0, f.1) == (major, minor))
    }
}

impl fmt::Display for Release {
    /// `6.1.190 (6.1.0-54-amd64)`: the upstream release, then the release
    /// name when it differs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (a, b, c) = self.version;
        let upstream = format!("{a}.{b}.{c}");
        if self.name.is_empty() || self.name.starts_with(&upstream) {
            f.write_str(&upstream)
        } else {
            write!(f, "{upstream} ({})", self.name)
        }
    }
}

/// The `Debian [epoch:]x.y.z-…` token of a version string (Debian,
/// Raspberry Pi OS).
fn debian(version: &str) -> Option<(u32, u32, u32)> {
    let mut words = version.split_whitespace();
    while let Some(w) = words.next() {
        if w == "Debian" {
            let token = words.next()?;
            let token = token.split_once(':').map_or(token, |(_, v)| v);
            return checks::version(token);
        }
    }
    None
}
