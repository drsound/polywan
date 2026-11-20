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
    stat_start_time(&fs::read(format!("/proc/{pid}/stat")).ok()?)
}

/// The fields after the name in the text of `/proc/PID/stat`, from the
/// state (field 3) on.
pub(crate) fn stat_fields(stat: &[u8]) -> Option<std::str::Split<'_, char>> {
    // The name in parentheses may hold spaces and bytes of any kind: the
    // fields after it, ASCII.
    let rest = stat.get(stat.iter().rposition(|b| *b == b')')? + 2..)?;
    Some(std::str::from_utf8(rest).ok()?.split(' '))
}

/// The start time in the text of `/proc/PID/stat` (`USER_HZ` ticks since
/// boot).
pub(crate) fn stat_start_time(stat: &[u8]) -> Option<u64> {
    stat_fields(stat)?.nth(19)?.parse().ok()
}

/// The systemd unit of a process, from its unified control group.
fn unit(pid: u32) -> Option<String> {
    unit_of(&fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?)
}

/// The systemd unit in a `/proc/PID/cgroup` text.
pub(crate) fn unit_of(text: &str) -> Option<String> {
    let path = text.lines().find_map(|l| l.strip_prefix("0::"))?;
    let last = path
        .rsplit('/')
        .find(|c| c.ends_with(".service") || c.ends_with(".scope"))?;
    // A user's own unit is named with its manager's, which its user cannot
    // choose: `user@1000.service/sshd.service`.
    let unit = match path
        .split('/')
        .find(|c| c.starts_with("user@") && c.ends_with(".service"))
    {
        Some(manager) if manager != last => format!("{manager}/{last}"),
        _ => last.to_owned(),
    };
    Some(sanitise(&unit, 128))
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
            if !fs::read_link(&fd).is_ok_and(|t| t.to_str() == Some(&format!("socket:[{inode}]"))) {
                continue;
            }
            let holders = out.entry(inode).or_default();
            if !holders.iter().any(|o| o.pid == pid) {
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

/// A read of the kernel's socket tables and of the sockets' owners.
pub struct SocketsRead {
    pub sockets: Vec<Socket>,
    pub owners: BTreeMap<u32, Vec<Owner>>,
    /// Whether the kernel could not list UDP sockets (no `udp_diag`): a
    /// marked UDP program then cannot be named.
    pub udp_unreadable: bool,
}

/// The sockets reported, in order: a mark with bits outside `field`, not a
/// declared transport's (`transports`, value and mask), at most
/// [`REPORTED`].
fn reported<'a>(field: u32, transports: &BTreeSet<(u32, u32)>, sockets: &'a [Socket]) -> Vec<&'a Socket> {
    let mut v: Vec<&Socket> = sockets
        .iter()
        .filter(|s| s.mark & !field != 0 && !transports.iter().any(|(value, mask)| s.mark & mask == *value))
        .collect();
    // Listening and unconnected sockets first: connections accepted on a
    // marked listener inherit its mark, and must not crowd out the others.
    v.sort_by_key(|s| (s.remote.is_some(), s.protocol, s.local, s.remote, s.inode));
    v.truncate(REPORTED);
    v
}

/// Reads the sockets whose mark has bits outside `field` and the owners of
/// those [`detections`] would report.
pub async fn read(field: u32, transports: BTreeSet<(u32, u32)>) -> Result<SocketsRead, String> {
    let read = crate::netlink::sockdiag::marked(!field)
        .await
        .map_err(|e| e.to_string())?;
    let udp_unreadable = read.unreadable.contains(&crate::netlink::sockdiag::Protocol::Udp);
    let sockets = read.sockets;
    let inodes: BTreeSet<u32> = reported(field, &transports, &sockets).iter().map(|s| s.inode).collect();
    let owners = tokio::task::spawn_blocking(move || owners(&inodes))
        .await
        .map_err(|e| e.to_string())?;
    Ok(SocketsRead {
        sockets,
        owners,
        udp_unreadable,
    })
}

/// The `foreign_mark_socket` findings of the sockets [`reported`], each
/// with its holders.
pub fn detections(
    cfg: &Resolved,
    transports: &BTreeSet<(u32, u32)>,
    sockets: &[Socket],
    owners: &BTreeMap<u32, Vec<Owner>>,
) -> Vec<Detection> {
    reported(cfg.routing.fwmark_mask.mask(), transports, sockets)
        .into_iter()
        .map(|s| {
            let who = owners
                .get(&s.inode)
                .map_or_else(|| format!("owner unknown (uid {})", s.uid), |o| holders(o));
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

/// A socket's holders as the texts name them.
fn holders(owners: &[Owner]) -> String {
    owners
        .iter()
        .map(|o| match &o.unit {
            Some(u) => format!("{} ({u}, pid {})", o.name, o.pid),
            None => format!("{} (pid {})", o.name, o.pid),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The connected sockets with bits outside `field` whose holders the read
/// found: the evidence that names the program behind a rejected
/// destination of the same tuple and mark (FR-KS-9, PK9-D18).
pub fn marked(field: u32, sockets: &[Socket], owners: &BTreeMap<u32, Vec<Owner>>) -> Vec<crate::record::Marked> {
    sockets
        .iter()
        .filter(|s| s.mark & !field != 0)
        .filter_map(|s| {
            Some(crate::record::Marked {
                protocol: s.protocol.as_str(),
                remote: s.remote?,
                mark: s.mark & !field,
                program: holders(owners.get(&s.inode)?),
            })
        })
        .collect()
}

/// Whether the kernel's socket tables show a socket whose PolyWAN field
/// holds `value` (a forgotten group's, FR-MARK-4); `None`, logged, when
/// they cannot be read, and when none was found while a protocol's table
/// could not be listed (UDP on Raspberry Pi OS): unknown, not "none".
pub async fn carrying(mask: crate::model::FwMask, value: crate::model::FieldValue) -> Option<bool> {
    let field = mask.mask();
    match crate::netlink::sockdiag::marked(field).await {
        Ok(read) if read.sockets.iter().any(|s| mask.field(s.mark) == value) => Some(true),
        Ok(read) => read.unreadable.is_empty().then_some(false),
        Err(e) => {
            tracing::warn!("reading the socket tables for a forgotten group's value: {e}");
            None
        }
    }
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
    fn units_of_users_are_named_with_their_manager() {
        assert_eq!(
            unit_of("0::/system.slice/openvpn-client@x.service\n").as_deref(),
            Some("openvpn-client@x.service")
        );
        assert_eq!(
            unit_of("0::/user.slice/user-1000.slice/user@1000.service/app.slice/sshd.service\n").as_deref(),
            Some("user@1000.service/sshd.service")
        );
        assert_eq!(unit_of("0::/\n"), None);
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
        let inode = u32::try_from(fs::metadata(format!("/proc/self/fd/{fd}")).unwrap().ino()).unwrap();
        // The scan rotates and is bounded: within a few scans it finds it.
        let found = (0..8)
            .map(|_| owners(&BTreeSet::from([inode])))
            .find(|f| !f.is_empty())
            .expect("found");
        let o = &found[&inode];
        assert!(o.iter().any(|o| o.pid == std::process::id()), "{o:?}");
    }
}
