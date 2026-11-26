//! The entry points of the fuzz targets (`fuzz/`, R3 of the release
//! plan): one function per target, taking the fuzzer's bytes and calling
//! the production parsers of an input from outside the process the way
//! their callers do, without I/O. A panic is a finding; so is a broken
//! property where one is checked. Where a target covers several parsers,
//! its first byte selects one.
//!
//! Not an API (hidden from the documentation); the binary never calls it,
//! so the linker leaves it out of the release build (`tests/gate.sh
//! release` checks). The unit tests replay every committed input
//! (`tests/fuzz/TARGET/`: the seeds and every crash kept) through these
//! functions on every test run.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// A target's entry point.
pub type Target = fn(&[u8]);

/// The targets by name, as `fuzz/fuzz_targets/NAME.rs` and
/// `tests/fuzz/NAME/` name them.
pub const TARGETS: &[(&str, Target)] = &[
    ("answers", answers),
    ("api", api),
    ("config", config),
    ("dbus", dbus),
    ("local", local),
    ("netlink", netlink),
    ("network", network),
    ("rules", rules),
    ("state", state),
    ("tailscale", tailscale),
];

/// Probe replies (ICMP and ICMPv6 echo replies from any host on the
/// internet, FR-PROBE-1) and Router Advertisements (link-local, FR-DISC-5).
pub fn network(data: &[u8]) {
    let Some((&s, packet)) = data.split_first() else { return };
    match s % 3 {
        0 => {
            let _ = crate::probe::parse_echo_reply(false, packet, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        }
        1 => {
            let _ = crate::probe::parse_echo_reply(
                true,
                packet,
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            );
        }
        _ => {
            let from = nix::sys::socket::SockaddrIn6::from(std::net::SocketAddrV6::new(
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                0,
                0,
                2,
            ));
            let _ = crate::ra::advertisement(packet, &from, Some(255), 0);
        }
    }
}

/// An API request after hyper's framing: the path, the query and the body
/// separated by NUL bytes, through the route, the events query and the
/// write endpoints' bodies (FR-API-3, FR-MET-1).
pub fn api(data: &[u8]) {
    let mut parts = data.splitn(3, |b| *b == 0);
    let (Some(path), query, body) = (parts.next(), parts.next(), parts.next()) else {
        return;
    };
    let (Ok(path), Ok(query)) = (
        std::str::from_utf8(path),
        std::str::from_utf8(query.unwrap_or_default()),
    ) else {
        return;
    };
    crate::api::fuzz_request(path, query, body.unwrap_or_default());
}

/// The configuration file as the daemon and `check-config --offline` read
/// it (FR-CFG-1), resolved and turned into the ruleset when valid; and the
/// diagnostic report's reading and redaction of the same text (FR-API-9).
pub fn config(data: &[u8]) {
    let capture = crate::config::Capture {
        bytes: data.to_vec(),
        digest: String::new(),
    };
    if let Ok(checked) = crate::config::check(&capture)
        && let Ok(resolved) = crate::config::resolve(Arc::new(checked.config), &[])
    {
        let table = crate::nft::generate(&resolved, &crate::nft::Snapshot::from_config(&resolved));
        let _ = table.render(0);
    }
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(tree) = crate::report::conf::parse(text)
    {
        let mut r = crate::report::redact::Redactor::new(false);
        let _ = crate::report::conf::redacted(text, tree.get_ref(), &mut r);
    }
}

/// The state files (IMPL-5, §12.5): the header of a file of the selected
/// kind, then its decoder.
///
/// Properties: a header that parses is the file's first line exactly (the
/// parsed format's header plus the untouched body give the input back); a
/// body that decodes encodes to a body that decodes to the same encoding;
/// a manifest that decodes passes the decoding, validation included, again.
pub fn state(data: &[u8]) {
    use crate::state::data::{
        Checkpoint, ClockRecord, DrainState, HoldersRecord, OverlayRecord, PortalRecord, RunRecord, StateDirRecord,
        WindowRecord,
    };
    use crate::state::file::{Framed, Kind};
    use crate::state::manifest::Manifest;
    fn round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(framed: &Framed) {
        let path = std::path::Path::new("/fuzz");
        let Ok(value) = framed.decode::<T>(path) else { return };
        let body = serde_json::to_vec(&value).expect("a decoded record encodes");
        let again: T = Framed {
            format: framed.format,
            body: body.clone(),
        }
        .decode(path)
        .expect("an encoded record decodes");
        assert_eq!(serde_json::to_vec(&again).expect("a decoded record encodes"), body);
    }
    let Some((&s, text)) = data.split_first() else { return };
    let kind = Kind::ALL[usize::from(s) % Kind::ALL.len()];
    let path = std::path::Path::new("/fuzz");
    let framed = match crate::state::file::frame(path, kind, text.to_vec()) {
        Ok(framed) => framed,
        Err((_, body)) => {
            // No header of the kind: a drain file's body still names its
            // uplinks in the discard's log line.
            if kind == Kind::Drain {
                let _ = DrainState::names_in(&body);
            }
            return;
        }
    };
    let mut again = kind.header(framed.format).into_bytes();
    again.extend_from_slice(&framed.body);
    assert_eq!(again, text, "the header parsed is not the file's first line");
    match kind {
        // The manifest's reader handles its formats itself (IMPL-6).
        Kind::Manifest => {
            if let Ok(m) = Manifest::decode(path, &framed) {
                let body = serde_json::to_vec(&m).expect("a manifest encodes");
                let back = Manifest::decode(
                    path,
                    &Framed {
                        format: framed.format,
                        body,
                    },
                )
                .expect("an encoded manifest decodes");
                assert_eq!(back, m);
            }
        }
        Kind::Drain if framed.format != kind.format() => {
            let _ = DrainState::names_in(&framed.body);
        }
        _ if framed.format != kind.format() => {}
        Kind::Window => round_trip::<WindowRecord>(&framed),
        Kind::Overlays => round_trip::<OverlayRecord>(&framed),
        Kind::Drain => round_trip::<DrainState>(&framed),
        Kind::Email => round_trip::<crate::mail::queue::State>(&framed),
        Kind::Run => round_trip::<RunRecord>(&framed),
        Kind::Health => round_trip::<Checkpoint>(&framed),
        Kind::StateDir => round_trip::<StateDirRecord>(&framed),
        Kind::Attachment => round_trip::<crate::groups::runtime::Record>(&framed),
        Kind::Clock => round_trip::<ClockRecord>(&framed),
        Kind::Portal => round_trip::<PortalRecord>(&framed),
        Kind::Holders => round_trip::<HoldersRecord>(&framed),
    }
}

/// D-Bus property values of NetworkManager, systemd-resolved and the
/// system manager, as D-Bus wire bytes of the type each is read as
/// (FR-COEX-2, FR-COEX-5, FR-GRP-2).
pub fn dbus(data: &[u8]) {
    let Some((&s, bytes)) = data.split_first() else { return };
    match s % 6 {
        5 => crate::groups::manager::fuzz_exec(bytes),
        k => crate::managers::fuzz_property(k, bytes),
    }
}

/// tailscaled's local API answers (FR-KS-13): the status document, then
/// optionally the preferences after a NUL byte.
pub fn tailscale(data: &[u8]) {
    let mut parts = data.splitn(2, |b| *b == 0);
    let Some(Ok(status)) = parts.next().map(serde_json::from_slice::<serde_json::Value>) else {
        return;
    };
    let prefs = parts
        .next()
        .and_then(|p| serde_json::from_slice::<serde_json::Value>(p).ok());
    let _ = crate::tailscale::parse(&status, prefs.as_ref());
}

/// Files and names that local users or other software write: `/proc`
/// entries with a self-chosen command name, unit and control group names,
/// PPPoE sessions, pppd options, BPF link information, resolv.conf-format
/// records, WireGuard and NetworkManager files, event times.
pub fn local(data: &[u8]) {
    use crate::groups::{apps, cgroup, launch, pins};
    let Some((&s, bytes)) = data.split_first() else { return };
    match (s % 16, std::str::from_utf8(bytes).ok()) {
        (0, _) => {
            let _ = cgroup::stat_ppid_start(bytes);
        }
        (1, _) => {
            let _ = crate::sockets::stat_fields(bytes).map(Iterator::count);
            let _ = crate::sockets::stat_start_time(bytes);
        }
        (2, _) => {
            let _ = crate::offload::pppd::lex(bytes);
        }
        (15, _) => {
            let _ = crate::offload::remove::parse(bytes);
        }
        (_, None) => {}
        (3, Some(text)) => {
            let _ = cgroup::parse_proc_cgroup(text);
        }
        (4, Some(text)) => {
            let _ = cgroup::parse_status_uid(text);
        }
        (5, Some(text)) => {
            let _ = cgroup::components(text);
            let _ = cgroup::uid_in(text, "user-", ".slice");
        }
        (6, Some(text)) => {
            let _ = apps::parse(text);
            let _ = apps::unescape(text);
        }
        (7, Some(text)) => {
            let _ = launch::place(text);
        }
        (8, Some(text)) => {
            let _ = crate::offload::ppp::session_devices(text);
        }
        (9, Some(text)) => {
            let _ = pins::parse_fdinfo(text);
        }
        (10, Some(text)) => {
            let _ = crate::managers::nameservers(text);
        }
        (11, Some(text)) => {
            let _ = crate::endpoints::wg_quick(text);
        }
        (12, Some(text)) => {
            let _ = crate::endpoints::nm_keyfile(text);
        }
        (13, Some(text)) => {
            let _ = crate::events::parse_rfc3339(text);
        }
        (_, Some(text)) => {
            let _ = crate::sockets::unit_of(text);
        }
    }
}

/// PolyWAN's own netlink parsers (the kernel is trusted, but a parser that
/// panics on an unexpected attribute restarts the daemon): route
/// notifications as the Observer decodes them, nexthop, bridge VLAN and
/// traffic-control messages among them, then the conversions it applies
/// (traffic control's classification included);
/// WireGuard dumps, conntrack dumps, socket diagnostics, nf_tables
/// notifications and rule dumps, extended acknowledgements.
pub fn netlink(data: &[u8]) {
    let Some((&s, datagram)) = data.split_first() else {
        return;
    };
    match s % 6 {
        0 => crate::netlink::fuzz_decode(datagram),
        1 => crate::netlink::wireguard::fuzz_dump(datagram),
        2 => {
            let _ = crate::netlink::conntrack::parse_dump(datagram, 1, &mut Vec::new());
        }
        3 => {
            let protocol = if s & 0x80 == 0 {
                crate::netlink::sockdiag::Protocol::Tcp
            } else {
                crate::netlink::sockdiag::Protocol::Udp
            };
            let _ = crate::netlink::sockdiag::parse(datagram, 1, protocol, &mut Vec::new());
        }
        4 => crate::netlink::nftables::fuzz_datagram(datagram),
        _ => {
            let _ = crate::netlink::parse_extack(datagram);
        }
    }
}

/// Other software's rules as PolyWAN reads them for its checks
/// (FR-FW-7, FR-OFL-5): `nft -j list ruleset` listings and the
/// `iptables-save`, legacy and ebtables texts.
pub fn rules(data: &[u8]) {
    let Some((&s, bytes)) = data.split_first() else { return };
    let Ok(text) = std::str::from_utf8(bytes) else { return };
    match s % 4 {
        0 => {
            let Ok(listing) = serde_json::from_str::<serde_json::Value>(text) else {
                return;
            };
            let _ = crate::nftscan::notrack_chains(&listing);
            let _ = crate::nftscan::label_writers(&listing);
            let _ = crate::nftscan::sip_helpers(&listing, &["lan0".to_owned()]);
            let _ = crate::nftscan::bit_writers(&listing, 7);
            let _ = crate::nftscan::mark_writers(&listing, 0x00ff_0000);
            let _ = crate::nftscan::source_nat(&listing, &["wan0"], &["192.168.1.0/24".parse().expect("a prefix")]);
            let _ = crate::nftscan::forward_chains(&listing);
            let _ = crate::nftctl::flowtable_devices(&listing);
            let _ = crate::nftctl::lists_flowtable(&listing);
            let _ = crate::nftctl::assigns(&listing, "ip", "wan0", 1);
            let _ = crate::record::samples(&listing);
            let _ = crate::nftctl::split(crate::nftctl::normalize(listing));
        }
        1 => {
            let _ = crate::offload::scan::save::parse(text);
        }
        2 => {
            let _ = crate::offload::scan::save::legacy_chains("ip", "filter", text);
        }
        _ => {
            let _ = crate::offload::scan::save::ebtables_chains("filter", text);
        }
    }
}

/// The API's answers as the command line and a registered service's
/// handshake read them (FR-API-6, FR-GRP-2).
pub fn answers(data: &[u8]) {
    let Some((&s, bytes)) = data.split_first() else { return };
    let Ok(body) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return;
    };
    match s % 3 {
        0 => {
            let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
            let _ = crate::status_text::render(&body, s & 0x80 != 0, now);
        }
        1 => {
            // The statuses the handshake tells apart, and another.
            const STATUSES: [u16; 4] = [200, 409, 503, 500];
            let status = hyper::StatusCode::from_u16(STATUSES[usize::from(s >> 2) % 4]).expect("a status");
            let _ = crate::groups::handshake::read(status, &body);
        }
        _ => {
            let mut listing = crate::groups::applications::Listing::default();
            crate::groups::applications::correlate(&mut listing, &body);
        }
    }
}

/// Writes a seed of `target` to `tests/fuzz/TARGET/seed-NAME` (the
/// selector byte, when the target takes one, then `bytes`), after running
/// it through the target. Called by the ignored `fuzz_seeds` tests, which
/// rewrite the seeds from the unit tests' fixtures:
/// `cargo test -p polywan --lib fuzz_seeds -- --ignored`.
#[cfg(test)]
pub(crate) fn seed(target: &str, name: &str, selector: Option<u8>, bytes: &[u8]) {
    let (_, run) = TARGETS.iter().find(|(n, _)| *n == target).expect("a fuzz target");
    let mut data: Vec<u8> = selector.into_iter().collect();
    data.extend_from_slice(bytes);
    run(&data);
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fuzz")
        .join(target);
    std::fs::create_dir_all(&dir).expect("the seeds' directory");
    std::fs::write(dir.join(format!("seed-{name}")), data).expect("a seed");
}

/// A netlink message: its header (length, `kind`, `flags`, `seq`, `port`)
/// and `payload`, padded to 4 bytes.
#[cfg(test)]
pub(crate) fn nlmsg(kind: u16, flags: u16, seq: u32, port: u32, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&(16 + payload.len() as u32).to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&port.to_ne_bytes());
    m.extend_from_slice(payload);
    while m.len() % 4 != 0 {
        m.push(0);
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// Every committed input (`tests/fuzz/TARGET/`: the seeds and every
    /// crash kept after its fix) through its target, so that a fixed crash
    /// stays fixed without the nightly toolchain that fuzzing needs.
    #[test]
    fn every_committed_input_runs_through_its_target() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz");
        let directories: std::collections::BTreeSet<String> = std::fs::read_dir(&root)
            .expect("tests/fuzz")
            .map(|e| e.expect("an entry").file_name().into_string().expect("a UTF-8 name"))
            .collect();
        let targets: std::collections::BTreeSet<String> = TARGETS.iter().map(|(n, _)| (*n).to_owned()).collect();
        assert_eq!(directories, targets, "one directory of inputs per fuzz target");
        for (name, run) in TARGETS {
            let mut inputs = 0;
            for entry in std::fs::read_dir(root.join(name)).expect("the target's directory") {
                let path = entry.expect("an entry").path();
                let data = std::fs::read(&path).expect("an input");
                // Named in the output of a failure.
                eprintln!("{}", path.display());
                run(&data);
                inputs += 1;
            }
            assert!(inputs > 0, "no input for the fuzz target {name}");
        }
    }

    fn files(dir: &str, extension: &str) -> Vec<(String, Vec<u8>)> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
        let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
            .expect("a fixture directory")
            .map(|e| e.expect("an entry").path())
            .filter(|p| p.extension().is_some_and(|e| e == extension))
            .map(|p| {
                let name = p.file_name().expect("a name").to_string_lossy().into_owned();
                (name, std::fs::read(&p).expect("a fixture"))
            })
            .collect();
        v.sort();
        v
    }

    /// The seeds of the targets whose fixtures are files or texts.
    #[test]
    #[ignore = "rewrites the fuzz seeds: cargo test -p polywan --lib fuzz_seeds -- --ignored"]
    fn fuzz_seeds() {
        // The configuration: the example and the golden configurations.
        seed("config", "example.toml", None, crate::config::EXAMPLE.as_bytes());
        for (name, text) in files("tests/golden", "toml") {
            seed("config", &name, None, &text);
        }
        // Other software's rules: the scan fixtures.
        for (name, text) in files("tests/scan", "json") {
            seed("rules", &name, Some(0), &text);
        }
        for (name, text) in files("tests/scan", "save") {
            seed("rules", &name, Some(1), &text);
        }
        // The API's requests, as the unit tests of api/mod.rs write them.
        for (i, request) in [
            "/v1/status",
            "/metrics",
            "/v1/events\0instance=a1b2&after=3&limit=10&wait=5",
            "/v1/reload\0\0{\"if_digest\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}",
            "/v1/notify-test\0\0",
            "/v1/forget\0\0{\"kind\":\"uplink\",\"name\":\"b\"}",
            "/v1/udp-flows/reset\0\0{\"uplink\":\"a\",\"dry_run\":true}",
            "/v1/uplinks/a/drain\0\0{\"force\":true}",
            "/v1/uplinks/a/undrain\0\0",
            "/v1/uplinks/a/portal-login\0\0{\"for\":\"10m\"}",
            "/v1/uplinks/a/portal-login/end\0\0",
            "/v1/attach\0\0{\"unit\":\"app.service\",\"fail_closed\":true}",
            "/v1/attach\0\0{\"launcher\":\"web\",\"pid\":4242}",
            "/v1/launch\0\0{\"launcher\":\"web\"}",
        ]
        .iter()
        .enumerate()
        {
            seed("api", &format!("request-{i}"), None, request.as_bytes());
        }
        // tailscaled's answers, as tailscale.rs's unit tests write them.
        seed(
            "tailscale",
            "needs-login",
            None,
            br#"{"BackendState": "NeedsLogin", "Health": ["not connected to the control server"], "Self": {"PublicKey": "k"}}
{"ControlURL": "http://hs.example.org:8080/", "Persist": {"PrivateNodeKey": "secret"}}"#
                .map(|b| if b == b'\n' { 0 } else { b })
                .as_slice(),
        );
        seed(
            "tailscale",
            "running",
            None,
            br#"{"BackendState": "Running", "Health": [], "Self": {"PublicKey": "k", "TailscaleIPs": ["100.64.0.1", "fd7a:115c:a1e0::1"]}}"#,
        );
        // The API's answers: the documentation's JSON examples.
        let api = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api.md"))
            .expect("docs/api.md");
        for (i, block) in api.split("```json").skip(1).enumerate() {
            let (_, block) = block.split_once('\n').expect("a block");
            let block = block.split("```").next().expect("a block");
            for s in 0..3 {
                seed("answers", &format!("api-md-{i}-{s}"), Some(s), block.as_bytes());
            }
        }
        // Local files and names, as the parsers' unit tests write them.
        let local: &[(&str, u8, &[u8])] = &[
            ("stat", 0, b"4242 (sh) S 1 4242 4242 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 12345 0 0"),
            ("stat-comm", 1, b"4242 (a) b) c) S 1 4242 4242 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 12345 0 0"),
            ("ppprc", 2, b"plugin pppoe.so\nnic-eth1 \"user name\" # comment\nname 'x\\y'\n"),
            ("proc-cgroup", 3, b"0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-1234.scope\n"),
            ("status", 4, b"Name:\tsh\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n"),
            ("components", 5, b"/user.slice/user-1000.slice/user@1000.service/app.slice"),
            ("app-scope", 6, b"app-gnome-org.gnome.Terminal-4242.scope"),
            ("app-service", 6, b"app-flatpak-org.mozilla.firefox@1234.service"),
            ("place", 7, b"/user.slice/user-1000.slice/user@1000.service/app.slice/polywan-launch-web-1.scope"),
            ("pppoe", 8, b"Id       Address              Device\n00000001 00:11:22:33:44:55 eth1\n"),
            ("fdinfo", 9, b"pos:\t0\nflags:\t02000000\nmnt_id:\t15\nino:\t2069\nlink_type:\tcgroup\nlink_id:\t7\nprog_tag:\t0123456789abcdef\nprog_id:\t42\nattach_type:\t2\ncgroup_id:\t1234\n"),
            ("resolv", 10, b"# generated\nnameserver 192.0.2.53\nnameserver 2001:db8::53%eth0\nsearch example.org\n"),
            ("wg-quick", 11, b"[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\nEndpoint = vpn.example.org:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"),
            ("keyfile", 12, b"[connection]\nid=vpn\ntype=wireguard\ninterface-name=wg0\n[wireguard-peer.abc=]\nendpoint=198.51.100.1:51820\nallowed-ips=0.0.0.0/0;\n"),
            ("rfc3339", 13, b"2026-11-17T01:02:03.456Z"),
            ("unit", 14, b"0::/system.slice/nginx.service\n"),
        ];
        for (name, s, text) in local {
            seed("local", name, Some(*s), text);
        }
        seed(
            "local",
            "offload-removal",
            Some(15),
            crate::nft::offload_removal().as_bytes(),
        );
        // State files: each kind's header and a record as the daemon
        // writes it; a file of another format and one without a header.
        {
            use crate::state::data::*;
            let resolved = crate::config::resolve(
                Arc::new(crate::config::parse(crate::config::EXAMPLE).expect("the example")),
                &[],
            )
            .expect("the example resolves");
            use crate::state::file::Kind;
            for (k, kind) in Kind::ALL.into_iter().enumerate() {
                let body = match kind {
                    Kind::Manifest => serde_json::to_vec(&crate::state::manifest::Manifest::new(&resolved)),
                    Kind::Window => serde_json::to_vec(&WindowRecord::default()),
                    Kind::Overlays => serde_json::to_vec(&OverlayRecord::default()),
                    Kind::Drain => Ok(br#"{"drained":["a","b"]}"#.to_vec()),
                    Kind::Email => serde_json::to_vec(&crate::mail::queue::State::default()),
                    Kind::Attachment => serde_json::to_vec(&crate::groups::runtime::Record::default()),
                    Kind::Run | Kind::Health | Kind::StateDir | Kind::Clock | Kind::Portal | Kind::Holders => {
                        Ok(b"{}".to_vec())
                    }
                }
                .expect("json");
                let mut text = kind.header(kind.format()).into_bytes();
                text.extend_from_slice(&body);
                seed("state", kind.word(), Some(k as u8), &text);
            }
            seed(
                "state",
                "drain-format-9",
                Some(3),
                b"polywan drain 2 9\n{\"drained\":[\"a\"]}",
            );
            seed("state", "foreign", Some(3), b"{\"drained\":[\"a\"]}");
        }
        // Route notifications as the kernel sends them.
        {
            use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
            use netlink_packet_route::RouteNetlinkMessage as R;
            for (name, m) in [
                ("route", R::NewRoute(Default::default())),
                ("rule", R::NewRule(Default::default())),
                ("link", R::NewLink(Default::default())),
                ("address", R::NewAddress(Default::default())),
                ("neighbour", R::NewNeighbour(Default::default())),
            ] {
                let mut msg = NetlinkMessage::new(
                    Default::default(),
                    NetlinkPayload::InnerMessage(crate::netlink::Message::Route(m)),
                );
                msg.header.port_number = 0;
                msg.finalize();
                let mut buf = vec![0; msg.buffer_len()];
                msg.serialize(&mut buf);
                seed("netlink", name, Some(0), &buf);
            }
        }
        // D-Bus values, encoded as the services send them.
        {
            use zbus::wire::serialized::Context;
            let ctx = Context::new(zbus::wire::LE, 0);
            let ip6: Vec<Vec<u8>> = vec![[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53].to_vec()];
            seed(
                "dbus",
                "ip6-nameservers",
                Some(0),
                &zbus::wire::to_bytes(ctx, &ip6).expect("bytes"),
            );
            let mut m = std::collections::HashMap::new();
            m.insert("address".to_owned(), zbus::wire::Variant::from("192.0.2.53"));
            seed(
                "dbus",
                "nameserver-data",
                Some(1),
                &zbus::wire::to_bytes(ctx, &vec![m]).expect("bytes"),
            );
            seed(
                "dbus",
                "ip4-nameservers",
                Some(2),
                &zbus::wire::to_bytes(ctx, &vec![0x3502_00c0u32]).expect("bytes"),
            );
            let dns: Vec<(i32, i32, Vec<u8>, u16, String)> = vec![(2, 2, vec![192, 0, 2, 53], 53, String::new())];
            seed(
                "dbus",
                "resolved-dnsex",
                Some(3),
                &zbus::wire::to_bytes(ctx, &dns).expect("bytes"),
            );
            let mut pppoe = std::collections::HashMap::new();
            pppoe.insert("parent".to_owned(), zbus::wire::Variant::from("eth1"));
            let mut settings = std::collections::HashMap::new();
            settings.insert("pppoe".to_owned(), pppoe);
            seed(
                "dbus",
                "applied-pppoe",
                Some(4),
                &zbus::wire::to_bytes(ctx, &(settings, 1u64)).expect("bytes"),
            );
            let exec: Vec<crate::groups::manager::ExecEntry> = vec![(
                "/usr/bin/polywan".to_owned(),
                vec![
                    "/usr/bin/polywan".to_owned(),
                    "attach".to_owned(),
                    "app.service".to_owned(),
                ],
                vec![],
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            )];
            let drop_ins = vec!["/run/systemd/generator/app.service.d/polywan-attach.conf".to_owned()];
            seed(
                "dbus",
                "exec-start-pre",
                Some(5),
                &zbus::wire::to_bytes(ctx, &(exec, drop_ins)).expect("bytes"),
            );
        }
    }
}
