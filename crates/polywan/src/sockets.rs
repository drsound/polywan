//! FR-ROUTE-10's sockets carrying mark bits outside PolyWAN's field
//! (design note 9 D9 as amended in round 1, PK9-D10, PK9-D18): the kernel's
//! socket tables (`netlink::sockdiag`), their owners found by the inode in
//! `/proc/PID/fd` within a global budget, rotating over the processes
//! across scans, and the `foreign_mark_socket` findings. A program is named
//! only by a descriptor that holds the socket, revalidated by the
//! process's start time; never by a port. Its name is its sanitised `comm`
//! and its systemd unit, never its command line.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::config::Resolved;
use crate::detect::Detection;
use crate::doc::{Code, Object, ObjectKind};
use crate::netlink::sockdiag::Socket;

/// The readlinks of one scan, its duration, and the descriptors read per
/// process.
const READLINKS: usize = 50_000;
const TIME: Duration = Duration::from_millis(300);
const PER_PROCESS: usize = 4096;
/// At most this many sockets are reported.
pub const REPORTED: usize = 16;

/// A process holding a socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    pub pid: u32,
    /// Its `comm`, sanitised.
    pub name: String,
    /// Its systemd unit, from its control group.
    pub unit: Option<String>,
}

/// Where the next scan starts in the list of processes.
static NEXT: AtomicUsize = AtomicUsize::new(0);

/// Printable ASCII only, at most `max` characters.
fn sanitise(s: &str, max: usize) -> String {
    s.trim()
        .chars()
        .take(max)
        .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' })
        .collect()
}

/// A process's start time (field 22 of `/proc/PID/stat`), which tells a
/// process from a later one with the same identifier.
fn start_time(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The name in parentheses may hold spaces: the fields after it.
    let rest = &stat[stat.rfind(')')? + 2..];
    rest.split(' ').nth(19)?.parse().ok()
}

/// The systemd unit of a process, from its unified control group.
fn unit(pid: u32) -> Option<String> {
    let text = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let path = text.lines().find_map(|l| l.strip_prefix("0::"))?;
    let last = path
        .rsplit('/')
        .find(|c| c.ends_with(".service") || c.ends_with(".scope"))?;
    Some(sanitise(last, 128))
}

/// The holders of `inodes` among the processes, scanned from where the
/// last scan stopped, within the budget.
pub fn owners(inodes: &BTreeSet<u32>) -> BTreeMap<u32, Vec<Owner>> {
    let mut out: BTreeMap<u32, Vec<Owner>> = BTreeMap::new();
    if inodes.is_empty() {
        return out;
    }
    let Ok(dir) = fs::read_dir("/proc") else {
        return out;
    };
    let mut pids: Vec<u32> = dir
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    pids.sort_unstable();
    if pids.is_empty() {
        return out;
    }
    let start = NEXT.load(Ordering::Relaxed) % pids.len();
    let deadline = Instant::now() + TIME;
    let mut readlinks = 0usize;
    let mut scanned = 0usize;
    for &pid in pids[start..].iter().chain(&pids[..start]) {
        if readlinks >= READLINKS || Instant::now() >= deadline {
            break;
        }
        scanned += 1;
        let Some(born) = start_time(pid) else { continue };
        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        let mut found: Vec<(u32, std::path::PathBuf)> = Vec::new();
        for e in fds.flatten().take(PER_PROCESS) {
            readlinks += 1;
            let Ok(target) = fs::read_link(e.path()) else { continue };
            let Some(inode) = target
                .to_str()
                .and_then(|t| t.strip_prefix("socket:["))
                .and_then(|t| t.strip_suffix(']'))
                .and_then(|t| t.parse().ok())
            else {
                continue;
            };
            if inodes.contains(&inode) {
                found.push((inode, e.path()));
            }
        }
        if found.is_empty() {
            continue;
        }
        let name =
            fs::read_to_string(format!("/proc/{pid}/comm")).map_or_else(|_| "?".to_owned(), |c| sanitise(&c, 16));
        let unit = unit(pid);
        // The same process still holds the descriptor (PK9-D18).
        if start_time(pid) != Some(born) {
            continue;
        }
        for (inode, fd) in found {
            let still = fs::read_link(&fd).is_ok_and(|t| t.to_str() == Some(&format!("socket:[{inode}]")));
            let holders = out.entry(inode).or_default();
            if still && !holders.iter().any(|o| o.pid == pid) {
                holders.push(Owner {
                    pid,
                    name: name.clone(),
                    unit: unit.clone(),
                });
            }
        }
    }
    NEXT.store(start + scanned, Ordering::Relaxed);
    out
}

/// The `foreign_mark_socket` findings: the sockets whose mark has bits
/// outside the field, other than a declared transport's
/// (`transports`, value and mask), each with its holders.
pub fn detections(
    cfg: &Resolved,
    transports: &BTreeSet<(u32, u32)>,
    sockets: &[Socket],
    owners: &BTreeMap<u32, Vec<Owner>>,
) -> Vec<Detection> {
    let field = cfg.routing.fwmark_mask.mask();
    let mut v: Vec<&Socket> = sockets
        .iter()
        .filter(|s| s.mark & !field != 0 && !transports.iter().any(|(value, mask)| s.mark & mask == *value))
        .collect();
    v.sort_by_key(|s| (s.protocol, s.local, s.remote, s.inode));
    v.dedup_by_key(|s| s.inode);
    v.into_iter()
        .take(REPORTED)
        .map(|s| {
            let who = match owners.get(&s.inode).filter(|o| !o.is_empty()) {
                Some(o) => o
                    .iter()
                    .map(|o| match &o.unit {
                        Some(u) => format!("{} ({u}, pid {})", o.name, o.pid),
                        None => format!("{} (pid {})", o.name, o.pid),
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
                None => format!("owner unknown (uid {})", s.uid),
            };
            let (socket, mark) = (s.describe(), s.mark);
            Detection {
                code: Code::ForeignMarkSocket,
                object: Object::new(ObjectKind::Socket, &socket),
                summary: format!("socket {socket} of {who} carries mark {mark:#x} outside PolyWAN's field"),
                detail: format!(
                    "Nothing to do if its traffic is meant to bypass PolyWAN's VPN stages; otherwise make {who} stop marking it. Why: this socket, {socket}, carries mark {mark:#x} outside PolyWAN's field: new local traffic with this mark skips PolyWAN's overlay stages, the declared overlays and the VPN default."
                ),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::sockdiag::Protocol;

    fn socket(inode: u32, mark: u32) -> Socket {
        Socket {
            protocol: Protocol::Udp,
            local: format!("0.0.0.0:{}", 1000 + inode).parse().unwrap(),
            remote: None,
            uid: 998,
            inode,
            mark,
        }
    }

    #[test]
    fn transports_and_the_field_are_not_reported() {
        let cfg = crate::config::resolved(
            "[[downlink]]\ninterface = \"lan\"\n[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n",
        );
        // Tailscale's transport, a mark inside the field only, a foreign one.
        let transports = BTreeSet::from([(0x80000, 0x00ff_0000)]);
        let sockets = [socket(1, 0x80000), socket(2, 0x0100_0000), socket(3, 0x1)];
        let owners = BTreeMap::from([(
            3,
            vec![Owner {
                pid: 77,
                name: "openvpn".into(),
                unit: Some("openvpn-client@x.service".into()),
            }],
        )]);
        let d = detections(&cfg, &transports, &sockets, &owners);
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].object.name.as_str(), "udp 0.0.0.0:1003");
        assert!(
            d[0].summary
                .contains("of openvpn (openvpn-client@x.service, pid 77) carries mark 0x1"),
            "{}",
            d[0].summary
        );
        let unknown = detections(&cfg, &BTreeSet::new(), &[socket(4, 0x2)], &BTreeMap::new());
        assert!(unknown[0].summary.contains("owner unknown (uid 998)"));
    }

    #[test]
    fn names_are_sanitised() {
        assert_eq!(sanitise("evil\u{1b}[31m\n", 16), "evil?[31m");
        assert_eq!(sanitise(&"x".repeat(40), 16).len(), 16);
    }

    #[test]
    fn this_process_holds_its_own_socket() {
        use std::os::unix::fs::MetadataExt;
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&s);
        let inode = fs::metadata(format!("/proc/self/fd/{fd}")).unwrap().ino();
        let found = owners(&BTreeSet::from([u32::try_from(inode).unwrap()]));
        // The scan rotates and is bounded: within a few scans it finds it.
        let mut found = found;
        for _ in 0..8 {
            if !found.is_empty() {
                break;
            }
            found = owners(&BTreeSet::from([u32::try_from(inode).unwrap()]));
        }
        let o = &found[&u32::try_from(inode).unwrap()];
        assert!(o.iter().any(|o| o.pid == std::process::id()), "{o:?}");
    }
}
