use std::time::Duration;

use super::*;

/// The router of SPEC.md §11.4: three lines, one LAN, two strategies' worth of policies.
const ROUTER: &str = r#"# PolyWAN on a router with three internet lines and one LAN.
#
# Each [[uplink]] block is one internet line. The [uplink.ipv4] and
# [uplink.ipv6] tables that follow it belong to that line and enable
# the family on it: a line without [uplink.ipv6] carries no IPv6.
# Settings shown commented out are the defaults; uncomment one only to
# change it. The settings not commented out are this router's choices.

[routing]
# When every line fails its health checks, keep using the lines that
# are still connected (link up, with an address and a gateway), the
# preferred ones first.
# all_down_policy = "ready"
# Accelerate established connections in the kernel where it is safe.
# flow_offload = "auto"
# Move UDP flows from the LAN (VPNs, calls) off a line that failed.
# udp_recovery = true
# New connections between the same two addresses use the same line
# (as long as the lines in use and their weights do not change).
# multipath_hash = "addresses"

[[downlink]]
interface = "br-lan"                  # the LAN bridge (bridges have no permanent MAC)
# offload = false                     # opt out if this interface must not be accelerated

[[uplink]]
name = "fiber"
description = "Fiber 1 Gbps (provider A)"
permanent_mac = "3c:ec:ef:10:20:30"   # the network card, whatever its name
priority = 1                          # lowest number = preferred group
weight = 10                           # share of new connections inside the group

[uplink.ipv4]
# nat = "masquerade"                  # the default for IPv4 on a router

[uplink.ipv6]
nat = "masquerade"                    # IPv6 has no default: write "masquerade", "snat" or "none"

[[uplink]]
name = "fwa5g"
description = "5G FWA (provider B, CGNAT)"
permanent_mac = "3c:ec:ef:10:20:31"
priority = 1
weight = 3

[uplink.ipv4]

[uplink.ipv6]
nat = "masquerade"

[[uplink]]
name = "lte"
description = "Metered LTE, last resort"
interface = "ppp0"                    # PPP interfaces have no MAC: identified by name
priority = 2                          # used only when no priority-1 line is healthy

[uplink.ipv4]

[uplink.health]                       # health settings for this line only
standby_interval = "5m"               # metered: check it rarely while it is not needed

[health]
# interval = "5s"                     # lines in use are checked every 5 s
# standby_interval = "60s"            # lines not needed at the moment, every 60 s

# A strategy ranks lines for the traffic of a policy: tiers are tried
# in order, the lines inside a tier share the traffic by weight.
[[strategy]]
name = "voice"
tiers = [["fiber"], ["fwa5g"]]        # the fiber, then the 5G; never the metered LTE
last_resort = "block"                 # when both fail, refuse rather than use the LTE

# Policies are checked in order; the first that matches decides.
[[policy]]
name = "phones"
source = "192.168.10.0/24"            # the VoIP phones' network (an IPv4 prefix: IPv4 only)
strategy = "voice"

[[policy]]
name = "smtp-via-fiber"
source = "192.168.1.25/32"            # the mail server (an IPv4 address: IPv4 only)
protocol = "tcp"
destination_port = 25
uplink = "fiber"
fallback = "block"                    # the mail server's PTR record is on the fiber address

# A policy for the router's own traffic: its DNS resolver prefers the fiber.
[[policy]]
name = "resolver"
scope = "local"
unit = "unbound.service"              # PolyWAN hooks into the service's start, so that every
                                      # connection it opens is covered
uplink = "fiber"                      # when the fiber is down, the resolver uses the other lines

[notify.email]
from = "router@example.com"
to = ["admin@example.com"]
# The mail system (for example msmtp) is configured separately; test it
# through the running daemon with `polywan notify-test`.
# sendmail = "/usr/sbin/sendmail"
"#;

/// The laptop in host mode of SPEC.md §11.4.
const LAPTOP: &str = r#"# PolyWAN on a laptop. There is no [[downlink]]: PolyWAN routes only
# this machine's own connections ("host mode"); it neither enables nor
# disables IP forwarding. Every policy here is a local one.
#
# An empty [uplink.ipv4] or [uplink.ipv6] table enables that family on
# the line with automatic settings (address and gateway as the network
# gives them).

[[uplink]]
name = "ethernet"
description = "USB-C Ethernet adapter (desk)"
permanent_mac = "00:e0:4c:68:01:02"   # follows the adapter to any USB port
priority = 1

[uplink.ipv4]
# gateway = "auto"

[uplink.ipv6]
# gateway = "auto"

[[uplink]]
name = "wifi"
permanent_mac = "a4:c3:f0:11:22:33"
priority = 2                          # default traffic uses it when the Ethernet is not healthy

[uplink.ipv4]

[uplink.ipv6]

[[uplink]]
name = "phone"
description = "Phone, USB tethering (metered)"
permanent_mac = "5e:08:ed:7d:41:fc"   # some phones change this address at every connection:
                                      # for those, write interface = "usb0" instead
# no priority: used only by the strategies and policies that name it

[uplink.ipv4]

[uplink.health]
standby_interval = "5m"               # check the phone rarely while nothing needs it

[[strategy]]
name = "calls"
tiers = [["ethernet", "wifi"], ["phone"]]   # Ethernet and Wi-Fi together, the phone only when both fail

[[strategy]]
name = "home-lines"
tiers = [["ethernet"], ["wifi"]]
last_resort = "block"                 # a backup can wait: never over the phone

[[policy]]
name = "video-calls"
scope = "local"                       # the machine's own traffic
application = "org.chromium.Chromium" # the connections this application opens once PolyWAN has
                                      # found it, a moment after it starts (the companion lists
                                      # the ids of the applications it sees)
strategy = "calls"

[[policy]]
name = "backups"
scope = "local"
user = "restic"                       # every connection made by this user
strategy = "home-lines"

[[policy]]
name = "work"
scope = "local"
launcher = "work"                     # programs started with `polywan launch work -- PROGRAM`
uplink = "ethernet"
fallback = "block"                    # only over the Ethernet, never another line
"#;

/// The laptop with a WireGuard VPN and the kill switch of SPEC.md §11.4.
const LAPTOP_VPN: &str = r#"# PolyWAN on a laptop whose traffic goes through a WireGuard VPN.

[routing]
# Kill switch: this laptop's traffic reaches the internet only through
# the VPN. If the VPN is down, the traffic is blocked: it never goes out
# directly through the Wi-Fi or the phone, not even to devices on the
# local network (a printer, a NAS), unless allowed below.
# Only these go out directly:
# - the VPN's own encrypted traffic to its server;
# - PolyWAN's health checks of the lines;
# - replies to connections that reached this laptop through a line;
# - what the local network needs to work (DHCP, IPv6 neighbour discovery);
# - the traffic that a policy below explicitly sends through a line.
overlay_kill_switch = true
# Uncomment to reach the printer, the NAS and the other devices of the
# network you are on. It applies on every network, public Wi-Fi
# included; only private addresses pass, so internet traffic still
# stays in the VPN. DNS queries are not let out.
# overlay_kill_switch_allow_local_network = true

[[overlay]]
interface = "wg0"                     # wg0.conf needs its own Table and FwMark lines; if they are
                                      # missing or wrong, PolyWAN says exactly what to write
# bootstrap_dns = true                # only if the VPN server (Endpoint in wg0.conf) is a name, not
                                      # an IP address: while wg0 starts, DNS queries may go out
                                      # directly, outside the VPN, for at most 2 minutes

[[uplink]]
name = "wifi"
permanent_mac = "a4:c3:f0:11:22:33"
priority = 1

[uplink.ipv4]

[uplink.ipv6]                         # keep both IPv4 and IPv6: if one is left out and the network
                                      # offers it, the kill switch blocks all of that traffic
                                      # (check-config warns about it)

[[uplink]]
name = "phone"
permanent_mac = "5e:08:ed:7d:41:fc"
priority = 2

[uplink.ipv4]

[uplink.ipv6]

# A program allowed to bypass the VPN: the video-call app, started with
# `polywan launch direct -- PROGRAM`, goes directly over the Wi-Fi.
# Its DNS lookups still go through the VPN, because the system resolver
# makes them: while the VPN is down, it cannot look up names.
[[policy]]
name = "calls-direct"
scope = "local"
launcher = "direct"
uplink = "wifi"
fallback = "block"                    # when the Wi-Fi is down, its connections are refused
"#;

const MINIMAL: &str = r#"[[downlink]]
interface = "lan"
[[uplink]]
name = "a"
interface = "wana"
priority = 1
[uplink.ipv4]
"#;

/// Host mode: no downlink.
const HOST: &str = r#"[[uplink]]
name = "a"
interface = "wana"
priority = 1
[uplink.ipv4]
"#;

/// A downlink and one uplink with both families.
const DUAL: &str = r#"[[downlink]]
interface = "lan"
[[uplink]]
name = "a"
interface = "wana"
priority = 1
[uplink.ipv4]
[uplink.ipv6]
nat = "masquerade"
"#;

const CONFIG_FILE: &str = "/etc/polywan/config.toml";

fn errors(text: &str) -> Vec<Diagnostic> {
    parse(text).expect_err("configuration should be rejected")
}

fn has(diags: &[Diagnostic], key: &str, needle: &str) -> bool {
    diags.iter().any(|d| d.key == key && d.detail.contains(needle))
}

/// The `check-config` findings of diagnostics, as the JSON document carries them.
fn findings(diags: &[Diagnostic]) -> serde_json::Value {
    let items = diags
        .iter()
        .filter_map(|d| d.finding(crate::doc::Channel::CheckConfig, std::path::Path::new(CONFIG_FILE)))
        .map(|f| serde_json::to_value(f).unwrap())
        .collect();
    serde_json::Value::Array(items)
}

fn check_text(text: &str) -> Result<Checked, Vec<Diagnostic>> {
    check(&Capture {
        bytes: text.as_bytes().to_vec(),
        digest: digest(text.as_bytes()),
    })
}

/// The warnings of a configuration that must be accepted.
#[track_caller]
fn warnings(text: &str) -> Vec<Diagnostic> {
    check_text(text)
        .unwrap_or_else(|d| panic!("configuration should be accepted: {d:?}"))
        .warnings
}

fn codes(diags: &[Diagnostic]) -> Vec<Code> {
    diags.iter().map(|d| d.code).collect()
}

/// A refusal `config_invalid` naming `key` and `needle`, with its line (FR-CFG-1).
#[track_caller]
fn refused(text: &str, key: &str, needle: &str) -> Diagnostic {
    let d = refused_without_line(text, key, needle, Code::ConfigInvalid);
    assert!(d.line.is_some(), "no line in {d:?}");
    d
}

/// A refusal of a rule across blocks, which no single line holds.
#[track_caller]
fn refused_without_line(text: &str, key: &str, needle: &str, code: Code) -> Diagnostic {
    let d = errors(text);
    let found = d
        .iter()
        .find(|x| x.key == key && (x.summary.contains(needle) || x.detail.contains(needle)) && x.code == code)
        .unwrap_or_else(|| panic!("no {code:?} for `{key}` containing {needle:?} in {d:?}"));
    assert_eq!(found.severity, CheckSeverity::Error);
    crate::doc::testing::expect_code(&findings(&d), code);
    found.clone()
}

/// MINIMAL followed by one policy block.
fn with_policy(body: &str) -> String {
    format!("{MINIMAL}[[policy]]\nname = \"p\"\n{body}\n")
}

/// DUAL followed by one policy block.
fn dual_policy(body: &str) -> String {
    format!("{DUAL}[[policy]]\nname = \"p\"\n{body}\n")
}

/// A local policy over uplink `a`.
fn local_policy(base: &str, body: &str) -> String {
    format!("{base}[[policy]]\nname = \"p\"\nscope = \"local\"\nuplink = \"a\"\n{body}\n")
}

fn uplink_block(n: usize) -> String {
    format!("[[uplink]]\nname = \"u{n}\"\ninterface = \"w{n}\"\n[uplink.ipv4]\n")
}

fn overlay_block(n: usize) -> String {
    format!("[[overlay]]\ninterface = \"wg{n}\"\n")
}

#[test]
fn router_example_is_accepted() {
    let checked = check_text(ROUTER).unwrap();
    // The strategy `voice` is named by a policy, every line has a priority.
    assert_eq!(checked.warnings, []);
    let c = checked.config;
    assert!(!c.host_mode());
    assert_eq!(c.downlinks[0].identity, Identity::Interface("br-lan".into()));
    assert_eq!(c.uplinks.len(), 3);
    let fiber = &c.uplinks[0];
    assert_eq!(
        fiber.identity,
        Identity::PermanentMac(MacAddr([0x3c, 0xec, 0xef, 0x10, 0x20, 0x30]))
    );
    assert_eq!((fiber.weight, fiber.priority), (10, Some(1)));
    assert_eq!(fiber.ipv4.as_ref().unwrap().nat, Some(Nat::Masquerade));
    assert_eq!(fiber.ipv6.as_ref().unwrap().nat, Some(Nat::Masquerade));
    let lte = &c.uplinks[2];
    assert_eq!(lte.identity, Identity::Interface("ppp0".into()));
    assert!(lte.ipv6.is_none());
    assert_eq!(lte.health.standby_interval, Duration::from_secs(300));
    assert_eq!(fiber.health.standby_interval, Duration::from_secs(60));
    assert_eq!(c.strategies[0].name, "voice");
    assert_eq!(c.strategies[0].last_resort, LastResort::Block);
    let [phones, smtp, resolver] = &c.policies[..] else {
        panic!("three policies")
    };
    assert_eq!(phones.family, Some(Family::V4));
    assert!(c.terminal(phones));
    assert_eq!(smtp.destination_port, Some((25, 25)));
    assert_eq!(smtp.source.unwrap().to_string(), "192.168.1.25/32");
    assert!(c.terminal(smtp));
    assert_eq!(resolver.scope, Scope::Local);
    assert_eq!(resolver.who, Some(Who::Unit("unbound.service".into())));
    assert!(!c.terminal(resolver));
    assert_eq!(c.notify.email.as_ref().unwrap().to, ["admin@example.com"]);
    assert!(c.manages(Family::V6));
}

#[test]
fn laptop_example_is_accepted_in_host_mode() {
    let checked = check_text(LAPTOP).unwrap();
    assert_eq!(checked.warnings, []);
    let c = checked.config;
    assert!(c.host_mode());
    assert_eq!(c.uplinks.len(), 3);
    assert_eq!(c.uplinks[2].priority, None);
    assert_eq!(c.uplinks[2].health.standby_interval, Duration::from_secs(300));
    // Host mode translates nothing.
    assert!(c.uplinks[0].ipv4.as_ref().unwrap().nat.is_none());
    assert!(c.uplinks[0].ipv6.as_ref().unwrap().nat.is_none());
    assert!(c.policies.iter().all(|p| p.scope == Scope::Local));
    assert_eq!(c.strategies.len(), 2);
    assert_eq!(c.groups().len(), 2);
    assert_eq!(c.policies[1].who, Some(Who::User(User::Name("restic".into()))));
    assert!(c.terminal(&c.policies[2]));
    assert!(c.terminal(&c.policies[1]));
    assert!(!c.terminal(&c.policies[0]));
}

#[test]
fn laptop_vpn_example_is_accepted_with_the_kill_switch() {
    let checked = check_text(LAPTOP_VPN).unwrap();
    assert_eq!(checked.warnings, []);
    let c = checked.config;
    assert!(c.host_mode());
    assert!(c.routing.overlay_kill_switch);
    assert!(!c.routing.overlay_kill_switch_allow_local_network);
    assert_eq!(c.overlays.len(), 1);
    assert_eq!(c.overlays[0].interface, "wg0");
    assert!(!c.overlays[0].bootstrap_dns);
    assert_eq!(c.policies[0].who, Some(Who::Launcher("direct".into())));
    assert!(c.terminal(&c.policies[0]));
}

#[test]
fn digest_is_the_sha256_of_the_text() {
    assert_eq!(
        digest(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(parse(MINIMAL).unwrap().digest, digest(MINIMAL.as_bytes()));
}

#[test]
fn generated_example_is_valid() {
    let c = parse(EXAMPLE).unwrap();
    assert_eq!(c.uplinks.len(), 2);
    assert!(c.manages(Family::V6));
    assert_eq!(c.metrics_listen.unwrap().port(), 9750);
}

/// The shipped example links to the documentation of its own release
/// (`generate-config` prints it, the packages install it), its version
/// without a pre-release or development suffix (DOC2-R17).
#[test]
fn the_example_links_to_its_release() {
    let version = env!("CARGO_PKG_VERSION").split('-').next().unwrap();
    let link = format!("{}/blob/v{version}/docs/configuration.md", env!("CARGO_PKG_REPOSITORY"));
    assert!(EXAMPLE.contains(&link), "the example's link: {link}");
}

#[test]
fn defaults_follow_the_schema() {
    let c = parse(MINIMAL).unwrap();
    let r = &c.routing;
    assert_eq!(
        (r.table_base, r.rule_priority_base, r.route_protocol),
        (1000, 1000, 249)
    );
    assert_eq!(r.fwmark_mask, FwMask::DEFAULT);
    assert_eq!(r.fwmark_mask.shift(), 24);
    assert_eq!(r.all_down_policy, AllDownPolicy::Ready);
    assert_eq!(r.discovery_tables, [254]);
    assert!(r.manage_sysctls);
    assert_eq!(r.arp_interfaces, ArpInterfaces::Uplinks);
    assert_eq!(r.multipath_hash, MultipathHash::Addresses);
    assert_eq!(r.flow_offload, FlowOffload::Auto);
    assert!(r.udp_recovery);
    assert!(!r.overlay_kill_switch);
    assert!(!r.overlay_kill_switch_allow_local_network);
    assert_eq!(r.reconcile_interval, Duration::from_secs(60));
    assert_eq!(r.on_shutdown, OnShutdown::Keep);
    assert_eq!(c.firewall.mode, FirewallMode::Managed);
    assert_eq!(c.firewall.nat_priority, 100);
    assert_eq!(c.firewall.nft_path, PathBuf::from("/usr/sbin/nft"));
    let u = &c.uplinks[0];
    assert_eq!(u.description, "a");
    assert_eq!(u.identity, Identity::Interface("wana".into()));
    let p = u.ipv4.as_ref().unwrap();
    assert_eq!(
        (p.source, p.gateway, p.gateway_onlink, p.nat),
        (AutoOr::Auto, AutoOr::Auto, false, Some(Nat::Masquerade))
    );
    let h = &u.health;
    assert_eq!(
        (h.interval, h.standby_interval, h.timeout),
        (Duration::from_secs(5), Duration::from_secs(60), Duration::from_secs(1))
    );
    assert_eq!((h.attempts, h.required_reachable, h.fall, h.rise), (2, 2, 2, 3));
    assert_eq!(h.targets_v4.len(), 4);
    assert_eq!(h.targets_v6.len(), 3);
    assert_eq!((h.quality_window, h.quality_min_samples), (6, 10));
    assert_eq!(c.state_dir, PathBuf::from("/var/lib/polywan"));
    assert_eq!(c.api.socket, PathBuf::from("/run/polywan/api.sock"));
    assert_eq!(c.api.group, "polywan");
    assert_eq!(c.api.status_socket, Some(PathBuf::from("/run/polywan/status.sock")));
    assert_eq!(c.api.status_group, None);
    assert_eq!(c.notify.hook_user, "nobody");
}

#[test]
fn state_dir_is_absolute_without_parent_components() {
    for (dir, message) in [
        ("var/lib/polywan", "must be an absolute path"),
        ("/var/lib/polywan/new/../../../../dev/shm/pw", "must not contain `..`"),
    ] {
        let d = errors(&format!("state_dir = \"{dir}\"\n{MINIMAL}"));
        assert!(d[0].detail.contains(message), "{dir}: {d:?}");
    }
    assert!(parse(&format!("state_dir = \"/srv/polywan/./state\"\n{MINIMAL}")).is_ok());
}

#[test]
fn there_is_no_version_key() {
    // FR-CFG-1: an unknown key like any other.
    let d = errors(&format!("version = 2\n{MINIMAL}"));
    assert!(d[0].detail.contains("unknown key `version`"), "{d:?}");
    assert_eq!((d[0].key.as_str(), d[0].line), ("version", Some(1)));
}

#[test]
fn unknown_keys_are_reported_with_their_line() {
    let text = MINIMAL.replace("priority = 1", "priority = 1\nwieght = 3");
    let d = errors(&text);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].line, Some(7));
    assert_eq!(d[0].key, "wieght");
    assert!(d[0].detail.contains("unknown key `wieght`"), "{}", d[0].detail);
    crate::doc::testing::expect_code(&findings(&d), Code::ConfigInvalid);
}

#[test]
fn the_uplink_id_key_is_unknown() {
    // 2.1 allocates the numbers: `id` is refused like any unknown key.
    let text = MINIMAL.replace("name = \"a\"", "id = 1\nname = \"a\"");
    let d = errors(&text);
    assert_eq!(d.len(), 1);
    assert!(d[0].detail.contains("unknown key `id`"), "{d:?}");
    assert_eq!((d[0].key.as_str(), d[0].line), ("id", Some(4)));
    crate::doc::testing::expect_code(&findings(&d), Code::ConfigInvalid);
}

#[test]
fn errors_are_formatted_with_file_line_and_key() {
    let e = ConfigError {
        file: "/etc/x.toml".into(),
        digest: None,
        diagnostics: vec![Diagnostic::invalid(Some(4), "uplink[0].weight", "bad")],
    };
    assert_eq!(e.to_string(), "/etc/x.toml:4: uplink[0].weight: bad");
}

#[test]
fn structural_ranges_are_checked() {
    let with = |s: &str| errors(&format!("[routing]\n{s}\n{}", MINIMAL));
    assert!(has(
        &with("table_base = 100"),
        "routing.table_base",
        "reserved tables 253–255"
    ));
    assert!(has(&with("table_base = 0"), "routing.table_base", "out of range"));
    assert!(has(
        &with("rule_priority_base = 32067"),
        "routing.rule_priority_base",
        "out of range"
    ));
    assert!(has(
        &with("route_protocol = 4"),
        "routing.route_protocol",
        "out of range"
    ));
    assert!(has(
        &with("fwmark_mask = 0x0f0f"),
        "routing.fwmark_mask",
        "8 contiguous"
    ));
    assert!(has(&with("fwmark_mask = 0x1ff"), "routing.fwmark_mask", "8 contiguous"));
    assert!(has(
        &with("discovery_tables = [\"main\", 1010]"),
        "routing.discovery_tables",
        "PolyWAN's own range"
    ));
    assert!(has(
        &with("reconcile_interval = \"5s\""),
        "routing.reconcile_interval",
        "out of range"
    ));
    assert!(has(
        &with("all_down_policy = \"never\""),
        "all_down_policy",
        "unknown variant"
    ));
    let c = parse(&format!(
        "[routing]\nfwmark_mask = 0xff000000\ntable_base = 256\nrule_priority_base = 31066\n{}",
        MINIMAL
    ))
    .unwrap();
    assert_eq!(c.routing.fwmark_mask.shift(), 24);
}

#[test]
fn uplink_identity_is_checked() {
    let two = format!(
        "{MINIMAL}[[uplink]]\nname = \"a\"\ninterface = \"lan\"\n[uplink.ipv4]\n[[uplink]]\nname = \"Bad\"\ninterface = \"wanc\"\n"
    );
    let d = errors(&two);
    assert!(has(&d, "uplink[1].name", "used by another uplink"));
    assert!(has(&d, "uplink[1].interface", "already named by downlink[0]"));
    assert!(has(&d, "uplink[2].name", "must match"));
    assert!(has(&d, "uplink[2]", "add [uplink.ipv4] or [uplink.ipv6]"));
    assert!(d.iter().all(|x| x.line.is_some()), "{d:?}");
}

#[test]
fn path_settings_are_checked() {
    let path = |body: &str| errors(&MINIMAL.replace("[uplink.ipv4]\n", &format!("[uplink.ipv4]\n{body}\n")));
    assert!(has(
        &path("source = \"2001:db8::1\""),
        "uplink[0].ipv4.source",
        "not an ipv4 address"
    ));
    assert!(has(&path("gateway = \"bogus\""), "uplink[0].ipv4.gateway", "neither"));
    assert!(has(
        &path("gateway_onlink = true"),
        "uplink[0].ipv4.gateway_onlink",
        "static gateway"
    ));
    assert!(has(&path("nat = \"snat\""), "uplink[0].ipv4.source", "static source"));
    let v6 = errors(&MINIMAL.replace("[uplink.ipv4]\n", "[uplink.ipv6]\n"));
    assert!(has(&v6, "uplink[0].ipv6.nat", "explicitly"));
    // Private and shared addresses are normal uplink sources.
    let ok = MINIMAL.replace(
        "[uplink.ipv4]\n",
        "[uplink.ipv4]\nsource = \"100.64.0.5\"\nnat = \"snat\"\n",
    );
    assert!(parse(&ok).is_ok());
}

#[test]
fn health_constraints_are_checked() {
    let health = |body: &str| errors(&format!("{MINIMAL}[health]\n{body}\n"));
    assert!(has(
        &health("timeout = \"3s\""),
        "health.timeout",
        "shorter than interval"
    ));
    assert!(has(&health("interval = \"500ms\""), "health.interval", "out of range"));
    assert!(has(
        &health("required_reachable = 5"),
        "health.required_reachable",
        "exceeds the 4 distinct"
    ));
    assert!(has(
        &health(
            "[health.ipv4]\ntargets = [\"icmp:10.0.0.1\", \"tcp:1.1.1.1:0\", \"icmp:1.1.1.1\", \"icmp:1.1.1.1\", \"icmp:::1\", \"ping:1.1.1.1\"]"
        ),
        "health.ipv4.targets",
        "not global unicast"
    ));
    let d = health(
        "[health.ipv4]\ntargets = [\"tcp:1.1.1.1:0\", \"icmp:1.1.1.1\", \"icmp:1.1.1.1\", \"icmp:2620:fe::fe\", \"ping:1.1.1.1\"]",
    );
    assert!(has(&d, "health.ipv4.targets", "port 0"));
    assert!(has(&d, "health.ipv4.targets", "more than once"));
    assert!(has(&d, "health.ipv4.targets", "not an ipv4 target"));
    assert!(has(&d, "health.ipv4.targets", "is not a target"));
    // TCP and ICMP targets on the same address count once for
    // required_reachable.
    assert!(has(
        &health("[health.ipv4]\ntargets = [\"icmp:1.1.1.1\", \"tcp:1.1.1.1:443\"]"),
        "health.required_reachable",
        "exceeds the 1 distinct"
    ));
}

#[test]
fn per_uplink_health_overrides_the_global_settings() {
    let text = format!(
        "{}[uplink.health]\ninterval = \"10s\"\n[uplink.health.ipv4]\ntargets = [\"tcp:[2620:fe::fe]:53\"]\n[health]\ninterval = \"7s\"\nfall = 4\n",
        MINIMAL
    );
    assert!(has(
        &errors(&text),
        "uplink[0].health.ipv4.targets",
        "not an ipv4 target"
    ));
    let text = text.replace("tcp:[2620:fe::fe]:53", "tcp:9.9.9.9:53\", \"icmp:1.1.1.1");
    let c = parse(&text).unwrap();
    let h = &c.uplinks[0].health;
    assert_eq!((h.interval, h.fall), (Duration::from_secs(10), 4));
    assert_eq!(
        h.targets_v4.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["tcp:9.9.9.9:53", "icmp:1.1.1.1"]
    );
}

#[test]
fn quality_window_capacity_is_checked() {
    let text =
        format!("{MINIMAL}[health]\nquality_window = 2\nquality_min_samples = 9\n[health.quality]\nmax_loss = 0.2\n");
    assert!(has(
        &errors(&text),
        "health.quality_min_samples",
        "targets × quality_window (8)"
    ));
    let text = text.replace("max_loss = 0.2", "max_loss = 1.5");
    assert!(has(&errors(&text), "health.quality.max_loss", "out of range"));
}

#[test]
fn policies_are_checked() {
    let pol = |body: &str| errors(&with_policy(body));
    assert!(has(
        &pol("family = \"ipv6\"\nuplink = \"a\""),
        "policy[0].family",
        "enables ipv6"
    ));
    assert!(has(&pol("uplink = \"zz\""), "policy[0].uplink", "no uplink is named"));
    assert!(has(
        &pol("uplink = \"a\"\ninput_interface = \"wana\""),
        "policy[0].input_interface",
        "not a downlink"
    ));
    assert!(has(
        &pol("family = \"ipv4\"\nuplink = \"a\"\nprotocol = \"icmpv6\""),
        "policy[0]",
        "agree on one family"
    ));
    assert!(has(
        &pol("uplink = \"a\"\ndestination_port = 25"),
        "policy[0].destination_port",
        "add protocol"
    ));
    assert!(has(
        &pol("uplink = \"a\"\nprotocol = \"udp\"\ndestination_port = \"9-3\""),
        "policy[0].destination_port",
        "A ≤ B"
    ));
    assert!(has(
        &pol("family = \"ipv4\"\nuplink = \"a\"\ndestination = \"2001:db8::/32\""),
        "policy[0]",
        "agree on one family"
    ));
    let ok = with_policy(
        "family = \"ipv4\"\nuplink = \"a\"\nprotocol = \"udp\"\ndestination_port = \"5000-5100\"\ndestination = \"192.0.2.77/24\"",
    );
    let c = parse(&ok).unwrap();
    assert_eq!(c.policies[0].destination_port, Some((5000, 5100)));
    assert_eq!(c.policies[0].destination.unwrap().to_string(), "192.0.2.0/24");
    assert_eq!(
        c.policies[0].selection,
        SelectionRef::Uplink {
            name: "a".into(),
            fallback: Fallback::Balance
        }
    );
    // `family` is optional: a prefix implies it.
    let c = parse(&with_policy("uplink = \"a\"\ndestination = \"192.0.2.0/24\"")).unwrap();
    assert_eq!(c.policies[0].family, Some(Family::V4));
    // A policy names `uplink` or `strategy`.
    assert!(has(&pol("protocol = \"tcp\""), "policy[0]", "add uplink"));
}

#[test]
fn interfaces_and_downlinks_are_checked() {
    let d = errors("[[uplink]]\nname = \"a\"\ninterface = \"wan a\"\n[uplink.ipv4]\n");
    assert!(has(&d, "uplink[0].interface", "not a valid interface name"));
    // Without a downlink the configuration is in host mode, and valid.
    assert!(parse(HOST).unwrap().host_mode());
    let d = errors(&MINIMAL.replace("interface = \"lan\"", "interface = \"a-very-long-interface\""));
    assert!(has(&d, "downlink[0].interface", "not a valid interface name"));
}

#[test]
fn hooks_are_checked() {
    let d = errors(&format!(
        "{MINIMAL}[[notify.hook]]\ncommand = [\"ntfy\"]\nevents = [\"path_up\"]\n"
    ));
    assert!(has(&d, "notify.hook[0].command", "absolute"));
    assert!(has(&d, "notify.hook[0].events", "unknown event type"));
    let d = errors(&format!(
        "{MINIMAL}[[notify.hook]]\ncommand = [\"/bin/true\"]\nevents = []\n"
    ));
    assert!(has(&d, "notify.hook[0].events", "must not be empty"));
}

#[test]
fn hook_settings_are_checked() {
    let d = errors(&format!(
        "{MINIMAL}[notify]\nhook_user = \"-x\"\n[[notify.hook]]\ncommand = [\"/bin/true\"]\ntimeout = \"0s\"\n"
    ));
    assert!(has(&d, "notify.hook[0].timeout", "greater than zero"));
    assert!(has(&d, "notify.hook_user", "not a valid user"));
}

const EMAIL: &str = "[notify.email]\nfrom = \"router@example.com\"\nto = [\"admin@example.com\"]\n";

#[test]
fn email_settings_follow_the_sendmail_interface() {
    let c = parse(&format!("{MINIMAL}{EMAIL}")).unwrap();
    let e = c.notify.email.unwrap();
    assert_eq!((e.from.as_str(), e.to.len()), ("router@example.com", 1));
    assert_eq!(e.sendmail, PathBuf::from("/usr/sbin/sendmail"));
    assert_eq!(e.events.len(), 12);
    assert!(e.events.iter().any(|e| e == "outage_ended"));
    assert!(!e.events.iter().any(|e| e == "path_address_changed"));
    let c = parse(&format!(
        "{MINIMAL}{EMAIL}events = [\"path_state_changed\", \"apply_failed\", \"path_state_changed\"]\n"
    ))
    .unwrap();
    assert_eq!(
        c.notify.email.unwrap().events,
        ["path_state_changed", crate::doc::Code::ApplyFailed.as_str()]
    );
    let d = errors(&format!("{MINIMAL}{EMAIL}events = []\n"));
    assert!(has(&d, "notify.email.events", "must not be empty"));
    let d = errors(&format!("{MINIMAL}{EMAIL}events = [\"notify_test\"]\n"));
    assert!(has(&d, "notify.email.events", "unknown event type"));
    // The SMTP keys of earlier drafts are unknown keys (AS-20).
    for key in [
        "host = \"smtp.example.com\"",
        "port = 587",
        "security = \"starttls\"",
        "username = \"u\"",
        "password_file = \"/etc/p\"",
    ] {
        let d = errors(&format!("{MINIMAL}{EMAIL}{key}\n"));
        assert!(d[0].detail.contains("unknown key"), "{key}: {d:?}");
    }
    let d = errors(&format!("{MINIMAL}{EMAIL}sendmail = \"sendmail -t\"\n"));
    assert!(has(&d, "notify.email.sendmail", "absolute path"));
    let d = errors(&format!(
        "{MINIMAL}[notify.email]\nfrom = \"Router <r@example.com>\"\nto = []\n"
    ));
    assert!(has(&d, "notify.email.from", "not a single address"));
    assert!(has(&d, "notify.email.to", "at least one"));
}

#[test]
fn mailboxes_are_single_ascii_addresses() {
    for ok in [
        "admin@example.com",
        "root@localhost",
        "first.last+tag@mail.example.org",
        "x_y-z@a-b.example",
        "o'brien@example.ie",
    ] {
        assert!(validate::check_mailbox(ok).is_ok(), "{ok}");
    }
    for bad in [
        "",
        "admin",
        "Admin <admin@example.com>",
        "\"quoted\"@example.com",
        "a@example.com, b@example.com",
        "a@example.com\r\nBcc: x@example.com",
        "a@example.com\n",
        "a b@example.com",
        "-oQ/tmp@example.com",
        "/var/mail/x@example.com",
        "|/bin/sh@example.com",
        "a..b@example.com",
        ".a@example.com",
        "a.@example.com",
        "a@-example.com",
        "a@example-.com",
        "a@example..com",
        "a@example.com.",
        "a@[192.0.2.1]",
        "a(comment)@example.com",
        "ü@example.com",
        "a@exämple.com",
        "a@b@example.com",
    ] {
        assert!(validate::check_mailbox(bad).is_err(), "{bad:?}");
    }
    let long = format!("{}@example.com", "a".repeat(65));
    assert!(validate::check_mailbox(&long).is_err());
}

#[test]
fn api_sockets_are_checked() {
    let api = |body: &str| parse(&format!("{MINIMAL}[api]\n{body}\n"));
    let c = api("status_socket = \"\"\nstatus_group = \"monitoring\"").unwrap();
    assert_eq!(c.api.status_socket, None);
    let c = api("socket = \"/run/x/c.sock\"\nstatus_socket = \"/run/x/s.sock\"\ngroup = \"adm\"").unwrap();
    assert_eq!(
        (
            c.api.socket.to_str(),
            c.api.status_socket.unwrap().to_str(),
            c.api.group.as_str()
        ),
        (Some("/run/x/c.sock"), Some("/run/x/s.sock"), "adm")
    );
    let d = api("socket = \"/run/x/a.sock\"\nstatus_socket = \"/run//x/a.sock\"").unwrap_err();
    assert!(has(&d, "api.status_socket", "distinct"));
    let d = api("socket = \"run/a.sock\"\nstatus_socket = \"/run/x/../s.sock\"").unwrap_err();
    assert!(has(&d, "api.socket", "absolute"));
    assert!(has(&d, "api.status_socket", "components"));
    let d = api("socket = \"/run/x/\"").unwrap_err();
    assert!(has(&d, "api.socket", "must name a file"));
    let d = api("socket = \"/run/x/a\\nb.sock\"").unwrap_err();
    assert!(has(&d, "api.socket", "control characters"));
    let long = format!("/run/{}/a.sock", "d".repeat(80));
    let d = api(&format!("socket = \"{long}\"")).unwrap_err();
    assert!(has(&d, "api.socket", "too long"));
    let d = api("group = \"a:b\"\nstatus_group = \"\"").unwrap_err();
    assert!(has(&d, "api.group", "not a valid"));
    assert!(has(&d, "api.status_group", "not a valid"));
    let d = api("sockets = \"/run/a\"").unwrap_err();
    assert!(d[0].detail.contains("unknown key"));
}

// ---- AS-52: host mode (FR-CFG-11) ----

/// AS-52: a configuration without downlinks and with local policies is accepted, and translates nothing.
#[test]
fn as52_host_mode_accepts_local_policies() {
    let c = parse(&local_policy(HOST, "user = \"nobody\"")).unwrap();
    assert!(c.host_mode());
    assert!(c.downlinks.is_empty());
    assert_eq!(c.policies[0].scope, Scope::Local);
    assert_eq!(c.uplinks[0].ipv4.as_ref().unwrap().nat, None);
}

/// AS-52: a forwarded policy is refused in host mode, and the message names `scope = "local"`.
#[test]
fn as52_forwarded_policy_is_refused_in_host_mode() {
    let d = refused(
        &format!("{HOST}[[policy]]\nname = \"p\"\nuplink = \"a\"\n"),
        "policy[0].scope",
        "scope = \"local\"",
    );
    assert!(d.detail.contains("host mode"));
}

/// AS-52: `nat` is refused in host mode, `"none"` included, for both families.
#[test]
fn as52_nat_is_refused_in_host_mode() {
    for nat in ["masquerade", "snat", "none"] {
        for family in ["ipv4", "ipv6"] {
            let text = if family == "ipv4" {
                format!("{HOST}nat = \"{nat}\"\n")
            } else {
                format!("{HOST}[uplink.ipv6]\nnat = \"{nat}\"\n")
            };
            let d = refused(&text, &format!("uplink[0].{family}.nat"), "remove nat");
            assert!(d.detail.contains("host mode"), "{nat} {family}: {d:?}");
        }
    }
}

/// AS-52: IPv6 without `nat` is accepted in host mode.
#[test]
fn as52_ipv6_without_nat_is_accepted_in_host_mode() {
    let c = parse(&format!("{HOST}[uplink.ipv6]\n")).unwrap();
    assert!(c.manages(Family::V6));
    assert_eq!(c.uplinks[0].ipv6.as_ref().unwrap().nat, None);
}

/// AS-52: `flow_offload = "on"` in host mode is accepted with `flow_offload_ignored`.
#[test]
fn as52_flow_offload_on_is_ignored_in_host_mode() {
    let w = warnings(&format!("[routing]\nflow_offload = \"on\"\n{HOST}"));
    assert_eq!(codes(&w), [Code::FlowOffloadIgnored]);
    assert_eq!(w[0].key, "routing.flow_offload");
    crate::doc::testing::expect_code(&findings(&w), Code::FlowOffloadIgnored);
    // With a downlink the setting has an effect: no warning.
    assert!(warnings(&format!("[routing]\nflow_offload = \"on\"\n{MINIMAL}")).is_empty());
}

/// AS-52: a reload that adds a bridge downlink with `nat` is accepted; one that removes the downlink while
/// `nat` remains is refused (each is validated as the configuration it produces).
#[test]
fn as52_reload_adding_and_removing_the_last_downlink() {
    let nat = "nat = \"masquerade\"\n";
    let uplinks = format!(
        "[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n{nat}[uplink.ipv6]\n{nat}"
    );
    assert!(
        parse("[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npriority = 1\n[uplink.ipv4]\n[uplink.ipv6]\n")
            .unwrap()
            .host_mode()
    );
    let after_add = format!("[[downlink]]\ninterface = \"br0\"\n{uplinks}");
    assert!(!parse(&after_add).unwrap().host_mode());
    assert!(warnings(&after_add).is_empty());
    let d = errors(&uplinks);
    assert!(has(&d, "uplink[0].ipv4.nat", "host mode"));
    assert!(has(&d, "uplink[0].ipv6.nat", "host mode"));
    crate::doc::testing::expect_code(&findings(&d), Code::ConfigInvalid);
}

// ---- AS-53: interface identity (FR-CFG-12) ----

/// AS-53: `interface` and `permanent_mac` together, and neither.
#[test]
fn as53_exactly_one_of_interface_and_permanent_mac() {
    let both = "[[uplink]]\nname = \"a\"\ninterface = \"wana\"\npermanent_mac = \"3c:ec:ef:10:20:30\"\n[uplink.ipv4]\n";
    refused(both, "uplink[0]", "not both");
    let neither = "[[uplink]]\nname = \"a\"\n[uplink.ipv4]\n";
    refused(neither, "uplink[0]", "add interface");
    let both = "[[downlink]]\ninterface = \"lan\"\npermanent_mac = \"3c:ec:ef:10:20:30\"\n";
    refused(&format!("{both}{HOST}"), "downlink[0]", "not both");
}

/// AS-53: an all-zero, a malformed and an upper-case address.
#[test]
fn as53_permanent_mac_syntax() {
    let uplink = |mac: &str| format!("[[uplink]]\nname = \"a\"\npermanent_mac = \"{mac}\"\n[uplink.ipv4]\n");
    refused(&uplink("00:00:00:00:00:00"), "uplink[0].permanent_mac", "all zero");
    for bad in [
        "3c:ec:ef:10:20",
        "3c:ec:ef:10:20:30:40",
        "3c-ec-ef-10-20-30",
        "3c:ec:ef:10:20:zz",
        "3c:ec:ef:10:20:3",
    ] {
        refused(&uplink(bad), "uplink[0].permanent_mac", "not a hardware address");
    }
    let upper = parse(&uplink("3C:EC:EF:10:20:AB")).unwrap();
    let lower = parse(&uplink("3c:ec:ef:10:20:ab")).unwrap();
    assert_eq!(upper.uplinks[0].identity, lower.uplinks[0].identity);
    assert_eq!(
        upper.uplinks[0].identity,
        Identity::PermanentMac(MacAddr([0x3c, 0xec, 0xef, 0x10, 0x20, 0xab]))
    );
    assert_eq!(upper.uplinks[0].identity.to_string(), "3c:ec:ef:10:20:ab");
}

/// AS-53: the same name or address in two blocks, an overlay on an uplink's interface.
#[test]
fn as53_identities_are_unique_across_blocks() {
    let u = |n: &str, id: &str| format!("[[uplink]]\nname = \"{n}\"\n{id}\n[uplink.ipv4]\n");
    // An uplink on a downlink's interface.
    refused(
        &format!("[[downlink]]\ninterface = \"eth0\"\n{}", u("a", "interface = \"eth0\"")),
        "uplink[0].interface",
        "already named by downlink[0]",
    );
    // Two uplinks on one interface, and on one address written in two cases.
    refused(
        &format!("{}{}", u("a", "interface = \"eth0\""), u("b", "interface = \"eth0\"")),
        "uplink[1].interface",
        "already named by uplink[0]",
    );
    refused(
        &format!(
            "{}{}",
            u("a", "permanent_mac = \"3c:ec:ef:10:20:30\""),
            u("b", "permanent_mac = \"3C:EC:EF:10:20:30\"")
        ),
        "uplink[1].permanent_mac",
        "already named by uplink[0]",
    );
    // A downlink on a downlink's address.
    refused(
        &format!(
            "[[downlink]]\npermanent_mac = \"3c:ec:ef:10:20:30\"\n[[downlink]]\npermanent_mac = \"3c:ec:ef:10:20:30\"\n{HOST}"
        ),
        "downlink[1].permanent_mac",
        "already named by downlink[0]",
    );
    // An overlay on an uplink's interface.
    refused(
        &format!("{}[[overlay]]\ninterface = \"eth0\"\n", u("a", "interface = \"eth0\"")),
        "overlay[0].interface",
        "never an uplink's or a downlink's",
    );
}

/// AS-53: a policy's `input_interface` names a downlink given by `permanent_mac` and resolves to its identity.
#[test]
fn as53_input_interface_resolves_to_the_downlink() {
    let text = |input: &str| {
        format!(
            "[[downlink]]\npermanent_mac = \"3c:ec:ef:10:20:30\"\n{HOST}[[policy]]\nname = \"p\"\ninput_interface = \"{input}\"\nuplink = \"a\"\n"
        )
    };
    let want = Identity::PermanentMac(MacAddr([0x3c, 0xec, 0xef, 0x10, 0x20, 0x30]));
    for written in ["3c:ec:ef:10:20:30", "3C:EC:EF:10:20:30"] {
        let c = parse(&text(written)).unwrap();
        assert_eq!(c.policies[0].input_interface, Some(want.clone()));
        assert_eq!(c.policies[0].input_interface, Some(c.downlinks[0].identity.clone()));
    }
    refused(
        &text("3c:ec:ef:10:20:31"),
        "policy[0].input_interface",
        "not a downlink",
    );
}

// ---- AS-54: families of a policy (FR-CFG-13) ----

/// AS-54: an IPv4 prefix with `family = "ipv6"`; an IPv4 source with an IPv6 destination; `protocol = "icmp"`
/// with an IPv6 prefix.
#[test]
fn as54_contradicting_families_are_refused() {
    for body in [
        "family = \"ipv6\"\nsource = \"192.168.1.0/24\"\nuplink = \"a\"",
        "source = \"192.168.1.0/24\"\ndestination = \"2001:db8::/32\"\nuplink = \"a\"",
        "protocol = \"icmp\"\ndestination = \"2001:db8::/32\"\nuplink = \"a\"",
        "protocol = \"icmp\"\nfamily = \"ipv6\"\nuplink = \"a\"",
    ] {
        refused(&dual_policy(body), "policy[0]", "agree on one family");
    }
}

/// AS-54: an explicit family that no member of the selection enables is refused; one that a member enables
/// is accepted.
#[test]
fn as54_explicit_family_needs_a_member_that_enables_it() {
    refused(
        &with_policy("family = \"ipv6\"\nuplink = \"a\""),
        "policy[0].family",
        "enables ipv6",
    );
    let two = format!(
        "{MINIMAL}[[uplink]]\nname = \"b\"\ninterface = \"wanb\"\npriority = 2\n[uplink.ipv6]\nnat = \"masquerade\"\n"
    );
    let strategy = |tiers: &str| {
        format!(
            "{two}[[strategy]]\nname = \"s\"\ntiers = {tiers}\n[[policy]]\nname = \"p\"\nfamily = \"ipv6\"\nstrategy = \"s\"\n"
        )
    };
    refused(&strategy("[[\"a\"]]"), "policy[0].family", "enables ipv6");
    let c = parse(&strategy("[[\"a\"], [\"b\"]]")).unwrap();
    assert_eq!(c.policies[0].family, Some(Family::V6));
}

/// AS-54: a terminal and a falling-through policy without `family` over an IPv4-only uplink, while another
/// uplink enables IPv6, are accepted and apply to both families.
#[test]
fn as54_policies_without_family_over_ipv4_only_members() {
    let text = format!(
        "{MINIMAL}[[uplink]]\nname = \"b\"\ninterface = \"wanb\"\npriority = 2\n[uplink.ipv6]\nnat = \"masquerade\"\n\
         [[policy]]\nname = \"closed\"\nuplink = \"a\"\nfallback = \"block\"\n\
         [[policy]]\nname = \"open\"\nuplink = \"a\"\n"
    );
    let checked = check_text(&text).unwrap();
    let c = checked.config;
    assert!(c.manages(Family::V6));
    assert_eq!(c.policies[0].family, None);
    assert_eq!(c.policies[1].family, None);
    assert!(c.terminal(&c.policies[0]));
    assert!(!c.terminal(&c.policies[1]));
    assert!(c.policies[0].applies_to(Family::V6));
    assert!(c.members(&c.policies[0]).iter().all(|u| u.ipv6.is_none()));
}

// ---- AS-55: selections and capacity (FR-CFG-14, FR-CFG-17) ----

fn strategy_policy(n: usize) -> String {
    format!("[[strategy]]\nname = \"s{n}\"\ntiers = [[\"a\"]]\n[[policy]]\nname = \"p{n}\"\nstrategy = \"s{n}\"\n")
}

/// AS-55: an unknown uplink, an uplink twice, an empty tier, an overlay's interface in `tiers`.
#[test]
fn as55_strategy_tiers_are_checked() {
    let strategy = |tiers: &str| {
        format!("{MINIMAL}[[overlay]]\ninterface = \"wg0\"\n[[strategy]]\nname = \"s\"\ntiers = {tiers}\n")
    };
    refused(&strategy("[[\"zz\"]]"), "strategy[0].tiers", "no uplink is named");
    refused(&strategy("[[\"a\"], [\"a\"]]"), "strategy[0].tiers", "more than once");
    refused(&strategy("[[\"a\"], []]"), "strategy[0].tiers", "is empty");
    refused(&strategy("[]"), "strategy[0].tiers", "at least one tier");
    let d = refused(&strategy("[[\"wg0\"]]"), "strategy[0].tiers", "a VPN cannot be a tier");
    assert!(d.detail.contains("overlay"));
}

/// AS-55: `fallback` with `strategy`, both `uplink` and `strategy`.
#[test]
fn as55_policy_selection_is_checked() {
    let s = format!("{MINIMAL}[[strategy]]\nname = \"s\"\ntiers = [[\"a\"]]\n[[policy]]\nname = \"p\"\n");
    refused(
        &format!("{s}strategy = \"s\"\nfallback = \"block\"\n"),
        "policy[0].fallback",
        "remove fallback",
    );
    refused(
        &format!("{s}strategy = \"s\"\nuplink = \"a\"\n"),
        "policy[0]",
        "keep one of uplink and strategy",
    );
    refused(
        &format!("{s}strategy = \"zz\"\n"),
        "policy[0].strategy",
        "no strategy is named",
    );
}

/// AS-55: a strategy no policy names is accepted with `strategy_unused`; one that a policy names is not reported.
#[test]
fn as55_unused_strategy_is_a_warning() {
    let s = format!("{MINIMAL}[[strategy]]\nname = \"s\"\ntiers = [[\"a\"]]\n");
    let w = warnings(&s);
    assert_eq!(codes(&w), [Code::StrategyUnused]);
    assert_eq!(w[0].severity, CheckSeverity::Warning);
    crate::doc::testing::expect_code(&findings(&w), Code::StrategyUnused);
    assert!(warnings(&format!("{s}[[policy]]\nname = \"p\"\nstrategy = \"s\"\n")).is_empty());
}

/// AS-55: one uplink named by forwarded and local policies, with both `fallback` values, is one selection.
#[test]
fn as55_a_shared_uplink_is_one_selection() {
    let text = format!(
        "{MINIMAL}\
         [[policy]]\nname = \"p1\"\nuplink = \"a\"\n\
         [[policy]]\nname = \"p2\"\nuplink = \"a\"\nfallback = \"block\"\n\
         [[policy]]\nname = \"p3\"\nscope = \"local\"\nuser = \"u\"\nuplink = \"a\"\n\
         [[policy]]\nname = \"p4\"\nscope = \"local\"\nuser = \"v\"\nuplink = \"a\"\nfallback = \"block\"\n"
    );
    let c = parse(&text).unwrap();
    assert_eq!(c.selections().len(), 1);
}

/// AS-55: `destination_port` with `protocol = "icmp"` and without `protocol`, a range with A > B.
#[test]
fn as55_destination_port_is_checked() {
    refused(
        &dual_policy("uplink = \"a\"\nprotocol = \"icmp\"\ndestination_port = 25"),
        "policy[0].destination_port",
        "add protocol",
    );
    refused(
        &dual_policy("uplink = \"a\"\ndestination_port = 25"),
        "policy[0].destination_port",
        "add protocol",
    );
    refused(
        &dual_policy("uplink = \"a\"\nprotocol = \"tcp\"\ndestination_port = \"9-3\""),
        "policy[0].destination_port",
        "A ≤ B",
    );
    refused(
        &dual_policy("uplink = \"a\"\nprotocol = \"tcp\"\ndestination_port = 70000"),
        "policy[0].destination_port",
        "1–65535",
    );
}

/// AS-55: exactly 31 selections are accepted, 32 are refused with `config_capacity`.
#[test]
fn as55_selection_capacity() {
    let build = |n: usize| (1..=n).fold(MINIMAL.to_owned(), |t, i| t + &strategy_policy(i));
    let c = parse(&build(31)).unwrap();
    assert_eq!(c.selections().len(), 31);
    let d = refused_without_line(&build(32), "policy", "32 selections", Code::ConfigCapacity);
    crate::doc::testing::expect_code(&findings(std::slice::from_ref(&d)), Code::ConfigCapacity);
    assert_eq!(d.severity, CheckSeverity::Error);
}

/// AS-55: exactly 31 groups are accepted, 32 are refused with `config_capacity`.
#[test]
fn as55_group_capacity() {
    let build = |n: usize| {
        (1..=n).fold(MINIMAL.to_owned(), |t, i| {
            t + &format!("[[policy]]\nname = \"p{i}\"\nscope = \"local\"\nlauncher = \"l{i}\"\nuplink = \"a\"\n")
        })
    };
    assert_eq!(parse(&build(31)).unwrap().groups().len(), 31);
    refused_without_line(&build(32), "policy", "32 groups", Code::ConfigCapacity);
}

/// AS-55: exactly 39 local policies are accepted, 40 are refused with `config_capacity` (key `policy`).
#[test]
fn as55_local_policy_capacity() {
    let build = |n: usize| {
        (1..=n).fold(MINIMAL.to_owned(), |t, i| {
            t + &format!("[[policy]]\nname = \"p{i}\"\nscope = \"local\"\nuser = \"u{i}\"\nuplink = \"a\"\n")
        })
    };
    let c = parse(&build(39)).unwrap();
    assert_eq!(c.policies.iter().filter(|p| p.scope == Scope::Local).count(), 39);
    refused_without_line(&build(40), "policy", "at most 39", Code::ConfigCapacity);
}

/// AS-55: exactly 62 uplinks and overlays are accepted, 63 are refused with `config_capacity`; a 17th overlay too.
#[test]
fn as55_path_and_overlay_capacity() {
    let uplinks = |n: usize| (1..=n).map(uplink_block).collect::<String>();
    let overlays = |n: usize| (1..=n).map(overlay_block).collect::<String>();
    assert_eq!(parse(&uplinks(62)).unwrap().uplinks.len(), 62);
    refused_without_line(&uplinks(63), "uplink", "63 uplinks and overlays", Code::ConfigCapacity);
    let c = parse(&(uplinks(46) + &overlays(16))).unwrap();
    assert_eq!((c.uplinks.len(), c.overlays.len()), (46, 16));
    refused_without_line(
        &(uplinks(47) + &overlays(16)),
        "uplink",
        "63 uplinks and overlays",
        Code::ConfigCapacity,
    );
    let d = refused_without_line(
        &(uplinks(1) + &overlays(17)),
        "overlay",
        "at most 16",
        Code::ConfigCapacity,
    );
    assert!(d.line.is_some());
}

/// FR-CFG-14: no uplink with a `priority` is accepted with `no_default_lines`.
/// FR-CFG-12: an uplink named enx and a locally administered address (a
/// phone's tethering named after the address it chose) gets the
/// information; a manufacturer's address, another name or a downlink
/// none.
#[test]
fn an_interface_named_after_a_chosen_address_is_an_information() {
    let named = |name: &str| MINIMAL.replacen("interface = \"wana\"", &format!("interface = \"{name}\""), 1);
    let w = warnings(&named("enx1ecdaf847d3f"));
    assert_eq!(codes(&w), [Code::InterfaceNameFollowsAddress]);
    assert_eq!(w[0].severity, CheckSeverity::Info);
    assert!(
        w[0].detail.starts_with("Give the device a fixed name"),
        "{}",
        w[0].detail
    );
    crate::doc::testing::expect_code(&findings(&w), Code::InterfaceNameFollowsAddress);
    for other in ["enxd037450a1b2c", "enx1ecdaf847d3", "phone0", "enx1ecdaf847d3g"] {
        assert!(warnings(&named(other)).is_empty(), "{other}");
    }
}

#[test]
fn no_default_lines_is_a_warning() {
    let w = warnings(&MINIMAL.replace("priority = 1\n", ""));
    assert_eq!(codes(&w), [Code::NoDefaultLines]);
    assert_eq!(w[0].severity, CheckSeverity::Warning);
    crate::doc::testing::expect_code(&findings(&w), Code::NoDefaultLines);
    assert!(warnings(MINIMAL).is_empty());
}

// ---- AS-56: local policies (FR-CFG-15) ----

/// AS-56: two who selectors and none.
#[test]
fn as56_exactly_one_who_selector() {
    let local = |body: &str| format!("{MINIMAL}[[policy]]\nname = \"p\"\nscope = \"local\"\nuplink = \"a\"\n{body}\n");
    refused(
        &local("user = \"x\"\nunit = \"a.service\""),
        "policy[0]",
        "keep one of user, unit",
    );
    refused(
        &local("launcher = \"x\"\napplication = \"org.x.X\""),
        "policy[0]",
        "keep one of",
    );
    refused(
        &local(""),
        "policy[0]",
        "add one of user, unit, application or launcher",
    );
}

/// AS-56: a who selector without `scope = "local"`; `source` and `input_interface` with `scope = "local"`.
#[test]
fn as56_who_and_forwarded_selectors_do_not_mix() {
    for (key, line) in [
        ("user", "user = \"x\""),
        ("unit", "unit = \"a.service\""),
        ("application", "application = \"org.x.X\""),
        ("launcher", "launcher = \"x\""),
    ] {
        refused(
            &with_policy(&format!("uplink = \"a\"\n{line}")),
            &format!("policy[0].{key}"),
            "scope = \"local\"",
        );
    }
    refused(
        &local_policy(MINIMAL, "user = \"x\"\nsource = \"10.0.0.0/8\""),
        "policy[0].source",
        "remove source",
    );
    refused(
        &local_policy(MINIMAL, "user = \"x\"\ninput_interface = \"lan\""),
        "policy[0].input_interface",
        "remove input_interface",
    );
}

/// AS-56: a template, a glob, a socket unit, PolyWAN's own unit and `-.slice` as `unit`.
#[test]
fn as56_unit_names_are_checked() {
    for (unit, needle) in [
        ("getty@.service", "template"),
        ("ssh*.service", "pattern"),
        ("sshd.socket", "neither a service nor a slice"),
        ("polywan.service", "own unit"),
        ("-.slice", "root slice"),
    ] {
        refused(
            &local_policy(MINIMAL, &format!("unit = \"{unit}\"")),
            "policy[0].unit",
            needle,
        );
    }
    let c = parse(&local_policy(MINIMAL, "unit = \"getty@tty1.service\"")).unwrap();
    assert_eq!(c.policies[0].who, Some(Who::Unit("getty@tty1.service".into())));
}

/// AS-56: a numeric uid is accepted, one out of range is refused.
#[test]
fn as56_numeric_uid() {
    let c = parse(&local_policy(MINIMAL, "user = 1000")).unwrap();
    assert_eq!(c.policies[0].who, Some(Who::User(User::Uid(1000))));
    assert_eq!(
        parse(&local_policy(MINIMAL, "user = 4294967294"))
            .unwrap()
            .groups()
            .len(),
        0
    );
    refused(
        &local_policy(MINIMAL, "user = 4294967295"),
        "policy[0].user",
        "out of range",
    );
    refused(&local_policy(MINIMAL, "user = -1"), "policy[0].user", "out of range");
}

/// AS-56: nested slices (`a.slice` and `a-b.slice`) are refused.
#[test]
fn as56_nested_slices_are_refused() {
    let text = format!(
        "{MINIMAL}[[policy]]\nname = \"p1\"\nscope = \"local\"\nunit = \"a.slice\"\nuplink = \"a\"\n\
         [[policy]]\nname = \"p2\"\nscope = \"local\"\nunit = \"a-b.slice\"\nuplink = \"a\"\n"
    );
    refused_without_line(&text, "policy", "a-b.slice is inside a.slice", Code::ConfigInvalid);
    // Siblings are fine.
    let ok = text.replace("a-b.slice", "ab.slice");
    assert_eq!(parse(&ok).unwrap().groups().len(), 2);
}

/// AS-105, FR-GRP-1: `user.slice` beside an `application` or `launcher`
/// policy is accepted, and each of those policies is warned about offline
/// (`group_covered_by_unit`): a `unit` group takes precedence inside its
/// control group, and `user.slice` holds every user's session. A narrower
/// slice, or `user.slice` beside `user` policies, is not warned about.
#[test]
fn as105_user_slice_beside_an_application_or_launcher_policy_is_warned_about() {
    let policy =
        |name: &str, who: &str| format!("[[policy]]\nname = \"{name}\"\nscope = \"local\"\n{who}\nuplink = \"a\"\n");
    let text = |unit: &str| {
        format!(
            "{MINIMAL}{}{}{}",
            policy("browser-via-a", "application = \"org.chromium.Chromium\""),
            policy("direct", "launcher = \"direct\""),
            policy("everyone-via-a", &format!("unit = \"{unit}\""))
        )
    };
    let w: Vec<Diagnostic> = warnings(&text("user.slice"))
        .into_iter()
        .filter(|d| d.code == Code::GroupCoveredByUnit)
        .collect();
    crate::doc::testing::expect_code(&findings(&w), Code::GroupCoveredByUnit);
    assert_eq!(w.len(), 2, "{w:?}");
    assert!(w.iter().all(|d| d.severity == CheckSeverity::Warning));
    assert_eq!(
        w[0].summary,
        "browser-via-a can never apply: user.slice, selected by everyone-via-a, contains every user's applications and launches"
    );
    assert_eq!(w[0].object, Object::group("application:org.chromium.Chromium"));
    assert!(
        w[0].detail.starts_with("Narrow or remove \"everyone-via-a\": "),
        "{}",
        w[0].detail
    );
    assert!(
        w[1].summary
            .starts_with("direct can never apply in a user's session: user.slice, selected by"),
        "{}",
        w[1].summary
    );
    assert_eq!(w[1].object, Object::group("launcher:direct"));
    let none = |text: &str| !codes(&warnings(text)).contains(&Code::GroupCoveredByUnit);
    for unit in ["user-1000.slice", "user@1000.service", "work.slice", "a.service"] {
        assert!(none(&text(unit)), "{unit}");
    }
    assert!(none(&format!(
        "{MINIMAL}{}{}",
        policy("everyone-via-a", "unit = \"user.slice\""),
        policy("alice", "user = \"alice\"")
    )));
}

/// AS-56: the same `unit` in two policies shares one group.
#[test]
fn as56_one_unit_in_two_policies_is_one_group() {
    let text = format!(
        "{MINIMAL}[[policy]]\nname = \"p1\"\nscope = \"local\"\nunit = \"x.service\"\nprotocol = \"tcp\"\ndestination_port = 25\nuplink = \"a\"\n\
         [[policy]]\nname = \"p2\"\nscope = \"local\"\nunit = \"x.service\"\nuplink = \"a\"\n"
    );
    let c = parse(&text).unwrap();
    assert_eq!(c.groups(), [crate::model::GroupKey::Unit("x.service".into())]);
    assert_eq!(c.groups().len(), 1);
}

// ---- AS-57: overlays and the kill switch (FR-CFG-16) ----

/// AS-57: the kill switch without an overlay is refused; a declared overlay interface is accepted.
#[test]
fn as57_kill_switch_needs_an_overlay() {
    refused(
        &format!("[routing]\noverlay_kill_switch = true\n{HOST}"),
        "routing.overlay_kill_switch",
        "[[overlay]]",
    );
    let c = parse(&format!(
        "[routing]\noverlay_kill_switch = true\n{HOST}[[overlay]]\ninterface = \"wg0\"\n"
    ))
    .unwrap();
    assert_eq!(c.overlays[0].interface, "wg0");
    assert!(c.routing.overlay_kill_switch);
}

/// AS-57: `bootstrap_dns` and `overlay_kill_switch_allow_local_network` without the kill switch are accepted
/// with `kill_switch_setting_inactive`, one each; with the kill switch on, without it.
#[test]
fn as57_inactive_kill_switch_settings_are_reported() {
    let overlay = "[[overlay]]\ninterface = \"wg0\"\n";
    let bootstrap = format!("{HOST}{overlay}bootstrap_dns = true\n");
    let local = format!("[routing]\noverlay_kill_switch_allow_local_network = true\n{HOST}{overlay}");
    for (text, key) in [
        (bootstrap.clone(), "overlay[0].bootstrap_dns"),
        (local.clone(), "routing.overlay_kill_switch_allow_local_network"),
    ] {
        let w = warnings(&text);
        assert_eq!(codes(&w), [Code::KillSwitchSettingInactive], "{key}");
        assert_eq!(w[0].key, key);
        crate::doc::testing::expect_code(&findings(&w), Code::KillSwitchSettingInactive);
    }
    // Both together: one finding each.
    let both = local.replace(overlay, &format!("{overlay}bootstrap_dns = true\n"));
    assert_eq!(codes(&warnings(&both)), [Code::KillSwitchSettingInactive; 2]);
    // The kill switch on: no finding.
    let on = |text: &str| text.replacen("[routing]\n", "[routing]\noverlay_kill_switch = true\n", 1);
    assert!(warnings(&on(&local)).is_empty());
    assert!(warnings(&format!("[routing]\noverlay_kill_switch = true\n{bootstrap}")).is_empty());
}

/// AS-57: both settings are refused with `firewall.mode = "external"`; `flow_offload = "on"` too.
#[test]
fn as57_external_firewall_refuses_what_needs_the_managed_one() {
    let overlay = "[[overlay]]\ninterface = \"wg0\"\n";
    refused(
        &format!("[firewall]\nmode = \"external\"\n{HOST}{overlay}bootstrap_dns = true\n"),
        "overlay[0].bootstrap_dns",
        "firewall.mode = \"managed\"",
    );
    refused(
        &format!(
            "[routing]\noverlay_kill_switch_allow_local_network = true\n[firewall]\nmode = \"external\"\n{HOST}{overlay}"
        ),
        "routing.overlay_kill_switch_allow_local_network",
        "firewall.mode = \"managed\"",
    );
    refused(
        &format!("[routing]\nflow_offload = \"on\"\n[firewall]\nmode = \"external\"\n{MINIMAL}"),
        "routing.flow_offload",
        "managed",
    );
    // "auto" is fine with the external mode.
    assert!(parse(&format!("[firewall]\nmode = \"external\"\n{MINIMAL}")).is_ok());
}

// ---- AS-58: the capture (FR-CFG-7) ----

/// AS-58: the digest of a capture is the SHA-256 of its bytes, and `check` records it.
#[test]
fn as58_digest_is_the_sha256_of_the_bytes() {
    assert_eq!(
        digest(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let capture = Capture {
        bytes: MINIMAL.as_bytes().to_vec(),
        digest: digest(MINIMAL.as_bytes()),
    };
    assert_eq!(check(&capture).unwrap().config.digest, capture.digest);
    // A different byte, a different digest.
    let other = format!("{MINIMAL}# edited\n");
    assert_ne!(parse(&other).unwrap().digest, capture.digest);
}

/// AS-58: bytes that are not UTF-8 are refused with `config_invalid`, at their line.
#[test]
fn as58_non_utf8_bytes_are_refused() {
    let mut bytes = b"[routing]\n# ".to_vec();
    bytes.push(0xff);
    bytes.extend_from_slice(b"\n");
    let capture = Capture {
        digest: digest(&bytes),
        bytes,
    };
    let d = check(&capture).unwrap_err();
    assert_eq!(d.len(), 1);
    assert_eq!((d[0].code, d[0].line), (Code::ConfigInvalid, Some(2)));
    assert!(d[0].detail.contains("not UTF-8"), "{d:?}");
    crate::doc::testing::expect_code(&findings(&d), Code::ConfigInvalid);
}

// ---- AS-59: intervals and enumerations ----

/// AS-59: `health.standby_interval` below `interval` and above 1 h is refused, equal to `interval` accepted.
#[test]
fn as59_standby_interval_bounds() {
    let health = |body: &str| format!("{MINIMAL}[health]\n{body}\n");
    let d = refused(
        &health("interval = \"10s\"\nstandby_interval = \"5s\""),
        "health.standby_interval",
        "shorter than interval",
    );
    assert!(d.line.is_some());
    refused(
        &health("standby_interval = \"2h\""),
        "health.standby_interval",
        "longer than 1h",
    );
    let c = parse(&health("interval = \"10s\"\nstandby_interval = \"10s\"")).unwrap();
    assert_eq!(c.uplinks[0].health.standby_interval, Duration::from_secs(10));
    let c = parse(&health("standby_interval = \"1h\"")).unwrap();
    assert_eq!(c.uplinks[0].health.standby_interval, Duration::from_secs(3600));
}

/// AS-59: a per-uplink `interval` above the global `standby_interval`, with no per-uplink override, is refused.
#[test]
fn as59_effective_standby_interval_is_checked_per_uplink() {
    let text = format!("{MINIMAL}[uplink.health]\ninterval = \"45s\"\n[health]\nstandby_interval = \"30s\"\n");
    refused(&text, "uplink[0].health.standby_interval", "shorter than interval");
    // A per-uplink override of the standby interval makes it valid.
    let ok = text.replace("interval = \"45s\"", "interval = \"45s\"\nstandby_interval = \"2m\"");
    assert_eq!(
        parse(&ok).unwrap().uplinks[0].health.standby_interval,
        Duration::from_secs(120)
    );
}

/// AS-59: unknown values of every enumerated key are refused, with their line.
#[test]
fn as59_unknown_enumeration_values_are_refused() {
    let mut texts: Vec<(String, String)> = Vec::new();
    for key in [
        "all_down_policy",
        "arp_interfaces",
        "multipath_hash",
        "flow_offload",
        "on_shutdown",
    ] {
        texts.push((
            format!("routing.{key}"),
            format!("[routing]\n{key} = \"bogus\"\n{MINIMAL}"),
        ));
    }
    texts.push((
        "firewall.mode".into(),
        format!("[firewall]\nmode = \"bogus\"\n{MINIMAL}"),
    ));
    texts.push((
        "uplink.ipv4.nat".into(),
        MINIMAL.replace("[uplink.ipv4]\n", "[uplink.ipv4]\nnat = \"bogus\"\n"),
    ));
    texts.push((
        "strategy.last_resort".into(),
        format!("{MINIMAL}[[strategy]]\nname = \"s\"\ntiers = [[\"a\"]]\nlast_resort = \"bogus\"\n"),
    ));
    for key in ["scope", "family", "protocol", "fallback"] {
        texts.push((
            format!("policy.{key}"),
            with_policy(&format!("uplink = \"a\"\n{key} = \"bogus\"")),
        ));
    }
    assert_eq!(texts.len(), 12);
    for (what, text) in texts {
        let d = errors(&text);
        assert_eq!(d.len(), 1, "{what}: {d:?}");
        assert!(d[0].detail.contains("unknown variant"), "{what}: {d:?}");
        assert!(d[0].line.is_some(), "{what}: {d:?}");
        assert_eq!(Some(d[0].key.as_str()), what.rsplit('.').next(), "{what}: {d:?}");
        assert_eq!(d[0].code, Code::ConfigInvalid);
        crate::doc::testing::expect_code(&findings(&d), Code::ConfigInvalid);
    }
}

/// AS-59: `routing.arp_interfaces = "all"` with `manage_sysctls = false` is accepted.
#[test]
fn as59_arp_interfaces_all_without_sysctl_management() {
    let c = parse(&format!(
        "[routing]\narp_interfaces = \"all\"\nmanage_sysctls = false\n{MINIMAL}"
    ))
    .unwrap();
    assert_eq!(c.routing.arp_interfaces, ArpInterfaces::All);
    assert!(!c.routing.manage_sysctls);
}

/// Codex PK2-R4: a timeout whose product with `attempts` overflows is
/// refused, not a panic.
#[test]
fn an_overflowing_timeout_is_refused() {
    let d = errors(&format!("{MINIMAL}[health]\ntimeout = \"18446744073709551615s\"\n"));
    assert!(d.iter().any(|x| x.key == "health.timeout"), "{d:?}");
}

/// FR-PROBE-5 (amended for the owner's night decision 6): without a loss
/// gate `quality_min_samples` is never used, so one target with the
/// defaults is valid.
#[test]
fn the_sample_capacity_binds_only_a_loss_gate() {
    let text = format!("{MINIMAL}[health]\nrequired_reachable = 1\n[health.ipv4]\ntargets = [\"icmp:192.0.2.1\"]\n");
    parse(&text).expect("no loss gate");
    parse(&format!("{text}[health.quality]\nmax_rtt = \"200ms\"\n")).expect("an RTT gate only");
    let d = errors(&format!("{text}[health.quality]\nmax_loss = 0.2\n"));
    assert!(d.iter().any(|x| x.key == "health.quality_min_samples"), "{d:?}");
}
