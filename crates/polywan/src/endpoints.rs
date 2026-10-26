//! FR-KS-9's `wireguard_endpoint_name` (design note 9 D11, as amended in
//! round 1: PK9-F16): a declared WireGuard overlay whose server is given
//! by name cannot resolve it under the kill switch before its tunnel is up.
//! The endpoints are read from `/etc/wireguard/<interface>.conf` (the
//! `Endpoint` lines of its `[Peer]` sections) and from NetworkManager's
//! keyfiles in `/etc/NetworkManager/system-connections` whose
//! `interface-name` is the overlay's (the `endpoint` keys of their
//! `[wireguard-peer.*]` sections), with the state files' trusted reads
//! (owned by the daemon's user, not writable by group or others, no
//! symbolic link, at most 64 KiB; at most 256 profiles). Nothing else of
//! the files is kept or printed: section names carry public keys, other
//! lines private ones. The interface name is validated (no `/`), so it
//! names a file inside the directory.
//!
//! The same reads give each declared overlay's `AllowedIPs` (the wg-quick
//! file's, the profiles' `allowed-ips`), which stand for its routes in
//! FR-KS-12's cut while it is absent.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::config::Resolved;

pub const WG_QUICK_DIR: &str = "/etc/wireguard";
pub const NM_PROFILES_DIR: &str = "/etc/NetworkManager/system-connections";

const BOUND: u64 = 64 * 1024;
const PROFILES: usize = 256;

/// A hostname's bound (RFC 1035).
const HOST_BYTES: usize = 253;

/// A declared overlay's server given by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Named {
    pub overlay: String,
    /// The name, as written (printable ASCII, bounded).
    pub host: String,
    /// The file that gives it.
    pub file: PathBuf,
}

/// The host of `HOST:PORT` (or `[HOST]:PORT`) when it is a name, not an IP
/// literal.
fn name_of(endpoint: &str) -> Option<String> {
    let e = endpoint.trim();
    let host = if let Some(rest) = e.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        e.rsplit_once(':').map_or(e, |(h, _)| h)
    };
    let host = host.split('%').next()?;
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let ok = host.len() <= HOST_BYTES && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b));
    Some(if ok { host.to_owned() } else { "(a name)".to_owned() })
}

/// The `KEY = VALUE` of an INI line, the key lowercased, comments and
/// blank lines left out.
fn key_value(line: &str) -> Option<(String, &str)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
        return None;
    }
    let (k, v) = line.split_once('=')?;
    Some((k.trim().to_ascii_lowercase(), v.trim()))
}

/// The names among a wg-quick file's `[Peer]` endpoints.
pub fn wg_quick(text: &str) -> Vec<String> {
    let mut peer = false;
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            peer = t.eq_ignore_ascii_case("[peer]");
            continue;
        }
        if let Some((k, v)) = key_value(t)
            && peer
            && k == "endpoint"
        {
            out.extend(name_of(v));
        }
    }
    out
}

/// The prefixes of an `AllowedIPs` value (`,` or `;` separated); what
/// does not parse is left out.
fn prefixes(v: &str) -> impl Iterator<Item = ipnet::IpNet> + '_ {
    v.split([',', ';'])
        .filter_map(|p| p.trim().parse::<ipnet::IpNet>().ok())
        .map(|n| n.trunc())
}

/// A wg-quick file's `[Peer]` `AllowedIPs`.
pub fn wg_quick_allowed(text: &str) -> Vec<ipnet::IpNet> {
    let mut peer = false;
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            peer = t.eq_ignore_ascii_case("[peer]");
            continue;
        }
        if let Some((k, v)) = key_value(t)
            && peer
            && k == "allowedips"
        {
            out.extend(prefixes(v));
        }
    }
    out
}

/// A NetworkManager keyfile's WireGuard peers' `allowed-ips`, when its
/// `interface-name` is `interface`.
pub fn nm_keyfile_allowed(text: &str, interface: &str) -> Option<Vec<ipnet::IpNet>> {
    let mut section = String::new();
    let mut ours = false;
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(s) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.to_owned();
            continue;
        }
        let Some((k, v)) = key_value(t) else { continue };
        if section == "connection" && k == "interface-name" {
            ours = v == interface;
        } else if section.starts_with("wireguard-peer.") && k == "allowed-ips" {
            out.extend(prefixes(v));
        }
    }
    ours.then_some(out)
}

/// The names among a NetworkManager keyfile's WireGuard peer endpoints,
/// when its `interface-name` is `interface`.
pub fn nm_keyfile(text: &str, interface: &str) -> Option<Vec<String>> {
    let mut section = String::new();
    let mut ours = false;
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(s) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.to_owned();
            continue;
        }
        let Some((k, v)) = key_value(t) else { continue };
        if section == "connection" && k == "interface-name" {
            ours = v == interface;
        } else if section.starts_with("wireguard-peer.") && k == "endpoint" {
            out.extend(name_of(v));
        }
    }
    ours.then_some(out)
}

/// A read's outcome: the names found, and the files that could not be read
/// (path and why, for the log).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Read {
    pub named: Vec<Named>,
    /// Each overlay's `AllowedIPs`, from both kinds of files.
    pub allowed: std::collections::BTreeMap<String, Vec<ipnet::IpNet>>,
    pub unreadable: Vec<(PathBuf, String)>,
}

fn read_file(path: &Path, out: &mut Read) -> Option<String> {
    match crate::state::file::read_bounded(path, BOUND) {
        Ok(Some(b)) => Some(String::from_utf8_lossy(&b).into_owned()),
        Ok(None) => None,
        Err(e) => {
            out.unreadable.push((path.to_owned(), e.to_string()));
            None
        }
    }
}

/// Reads the endpoints of the overlays `interfaces` from `wg_dir` and
/// `nm_dir` (blocking: file I/O).
pub fn read(interfaces: &[String], wg_dir: &Path, nm_dir: &Path) -> Read {
    let mut out = Read::default();
    for i in interfaces {
        let path = wg_dir.join(format!("{i}.conf"));
        if let Some(text) = read_file(&path, &mut out) {
            out.named.extend(wg_quick(&text).into_iter().map(|host| Named {
                overlay: i.clone(),
                host,
                file: path.clone(),
            }));
            out.allowed
                .entry(i.clone())
                .or_default()
                .extend(wg_quick_allowed(&text));
        }
    }
    let Ok(entries) = std::fs::read_dir(nm_dir) else {
        return out;
    };
    for e in entries.flatten().take(PROFILES) {
        let path = e.path();
        if !e.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let Some(text) = read_file(&path, &mut out) else {
            continue;
        };
        for i in interfaces {
            if let Some(hosts) = nm_keyfile(&text, i) {
                out.named.extend(hosts.into_iter().map(|host| Named {
                    overlay: i.clone(),
                    host,
                    file: path.clone(),
                }));
            }
            if let Some(allowed) = nm_keyfile_allowed(&text, i) {
                out.allowed.entry(i.clone()).or_default().extend(allowed);
            }
        }
    }
    out.named
        .sort_by(|a, b| (&a.overlay, &a.host).cmp(&(&b.overlay, &b.host)));
    out.named.dedup_by(|a, b| a.overlay == b.overlay && a.host == b.host);
    for a in out.allowed.values_mut() {
        a.sort_unstable();
        a.dedup();
    }
    out
}

/// The overlays whose files are read: with the kill switch on, every
/// declared one (their `AllowedIPs`, FR-KS-12); the names are reported
/// for those of [`concerned`] only.
pub fn read_for(cfg: &Resolved) -> Vec<String> {
    if !cfg.routing.overlay_kill_switch {
        return Vec::new();
    }
    cfg.overlays.iter().map(|o| o.interface.clone()).collect()
}

/// The overlays whose endpoints matter: with the kill switch on, those
/// without `bootstrap_dns`.
pub fn concerned(cfg: &Resolved) -> Vec<String> {
    if !cfg.routing.overlay_kill_switch {
        return Vec::new();
    }
    cfg.overlays
        .iter()
        .filter(|o| !o.bootstrap_dns)
        .map(|o| o.interface.clone())
        .collect()
}

/// The finding's summary and detail for `n`.
pub fn texts(n: &Named) -> (String, String) {
    let (o, h) = (&n.overlay, &n.host);
    // A keyfile's name is a connection's id, which a user may choose:
    // escaped unless printable ASCII.
    let file = match n.file.to_str() {
        Some(f) if f.chars().all(|c| c.is_ascii_graphic() || c == ' ') => f.to_owned(),
        _ => format!("{:?}", n.file),
    };
    (
        format!("{o}'s server {h} is given by name, which the kill switch keeps from resolving"),
        format!(
            "Give {o}'s server as an IP address in Endpoint ({file}), or set bootstrap_dns = true in {o}'s [[overlay]] block, which lets the router resolve names for up to 2 minutes while {o} starts. Why: with the kill switch on, nothing leaves the lines before the VPN is up, so the name {h} cannot be resolved and {o} cannot connect."
        ),
    )
}

/// The runtime hint without a name (the configuration does not show one,
/// but the kill switch rejects the router's DNS while `o` waits).
pub fn dns_texts(o: &str) -> (String, String) {
    (
        format!("{o} may be waiting for its server's name, which the kill switch keeps from resolving"),
        format!(
            "If {o}'s server is given by name, give it as an IP address, or set bootstrap_dns = true in {o}'s [[overlay]] block, which lets the router resolve names for up to 2 minutes while {o} starts. Why: the kill switch rejected the router's DNS queries while {o} waited for its tunnel."
        ),
    )
}

/// Startup's and `check-config`'s warnings (FR-KS-9), from the files as
/// they are now; unreadable files only in the log's notes.
pub fn checks(cfg: &Resolved) -> crate::checks::Findings {
    let mut f = crate::checks::Findings::default();
    let interfaces = concerned(cfg);
    if interfaces.is_empty() {
        return f;
    }
    let r = read(&interfaces, Path::new(WG_QUICK_DIR), Path::new(NM_PROFILES_DIR));
    for n in &r.named {
        f.warning(
            crate::doc::Code::WireguardEndpointName,
            crate::doc::Object::new(crate::doc::ObjectKind::Overlay, &n.overlay),
            texts(n).1,
        );
    }
    for (p, e) in &r.unreadable {
        f.notes
            .push(format!("{}: not read for WireGuard endpoints: {e}", p.display()));
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wg_quick_peers_only_and_never_literals() {
        let text = "[Interface]\nPrivateKey = aaaa\nEndpoint = ignored.example:1\n# Endpoint = commented.example:1\n\
                    [Peer]\nPublicKey = bbbb\nendpoint=vpn.example.org:51820\n[Peer]\nEndpoint = 192.0.2.1:51820\n\
                    [Peer]\nEndpoint = [2001:db8::1]:51820\n[peer]\nEndpoint = [vpn6.example]:5\n";
        assert_eq!(wg_quick(text), vec!["vpn.example.org", "vpn6.example"]);
        assert_eq!(
            name_of("fe80::1%wan:5"),
            None,
            "an unbracketed IPv6 literal with a zone"
        );
        assert_eq!(name_of("bad$name:5").as_deref(), Some("(a name)"));
    }

    #[test]
    fn nm_keyfiles_by_interface_name() {
        let text = "[connection]\nid=office\ntype=wireguard\ninterface-name=wg0\n\n[wireguard]\nprivate-key=cccc\n\n\
                    [wireguard-peer.dGVzdA==]\nendpoint=office.example.net:51820\nallowed-ips=0.0.0.0/0;\n\
                    [wireguard-peer.b3RoZXI=]\nendpoint=198.51.100.1:51820\n";
        assert_eq!(nm_keyfile(text, "wg0"), Some(vec!["office.example.net".to_owned()]));
        assert_eq!(nm_keyfile(text, "wg1"), None);
        assert_eq!(
            nm_keyfile_allowed(text, "wg0"),
            Some(vec!["0.0.0.0/0".parse().unwrap()])
        );
        assert_eq!(
            wg_quick_allowed(
                "[Interface]\nAddress = 10.8.0.2/24\n[Peer]\nAllowedIPs = 10.20.0.0/16, fd20::1/48 ,bad\n"
            ),
            vec!["10.20.0.0/16".parse().unwrap(), "fd20::/48".parse().unwrap()]
        );
        // A keyfile named after a connection id with an escape sequence.
        let n = Named {
            overlay: "wg0".into(),
            host: "office.example.net".into(),
            file: "/etc/NetworkManager/system-connections/x\u{1b}[7my.nmconnection".into(),
        };
        let (_, detail) = texts(&n);
        assert!(!detail.contains('\u{1b}') && detail.contains("\\u{1b}"), "{detail}");
    }

    #[test]
    fn files_are_read_trusted_and_bounded() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("polywan-endpoints-{}", std::process::id()));
        let (wg, nm) = (dir.join("wg"), dir.join("nm"));
        std::fs::create_dir_all(&wg).unwrap();
        std::fs::create_dir_all(&nm).unwrap();
        let write = |p: &Path, text: &str, mode: u32| {
            std::fs::write(p, text).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        write(&wg.join("wg0.conf"), "[Peer]\nEndpoint = a.example:1\n", 0o600);
        write(&wg.join("wg1.conf"), "[Peer]\nEndpoint = b.example:1\n", 0o666);
        write(
            &nm.join("office.nmconnection"),
            "[connection]\ninterface-name=wg0\n[wireguard-peer.x]\nendpoint=c.example:1\n",
            0o600,
        );
        let r = read(&["wg0".into(), "wg1".into()], &wg, &nm);
        let hosts: Vec<&str> = r.named.iter().map(|n| n.host.as_str()).collect();
        assert_eq!(hosts, vec!["a.example", "c.example"]);
        assert_eq!(r.unreadable.len(), 1, "a file writable by others: {r:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
