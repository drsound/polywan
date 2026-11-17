# Fuzz targets

cargo-fuzz targets for PolyWAN's parsers of inputs from outside the process. Each target in `fuzz_targets/` calls one entry point of `polywan::fuzzing` (`crates/polywan/src/fuzzing.rs`), which hands the fuzzer's bytes to the production parsers the way their callers do, without I/O; a panic, or a broken property where one is checked, is a finding.

| Target | Inputs |
| --- | --- |
| `network` | ICMP and ICMPv6 echo replies (probes), Router Advertisements |
| `api` | API requests after HTTP framing: route, events query, write bodies |
| `config` | the configuration file (validation, resolution, the ruleset), the diagnostic report's redaction of it |
| `state` | the state files: header, each kind's decoder, round trips |
| `dbus` | NetworkManager, systemd-resolved and system manager property values as D-Bus wire bytes |
| `tailscale` | tailscaled's local API answers |
| `local` | `/proc` entries, unit and control group names, PPPoE sessions, pppd options, BPF link information, resolv.conf records, WireGuard and NetworkManager files |
| `netlink` | route notifications (nexthop, bridge VLAN, traffic control), WireGuard, conntrack, socket diagnostics, nf_tables, extended acknowledgements |
| `rules` | `nft -j` listings, `iptables-save`, legacy and ebtables texts of other software's rules |
| `answers` | API answers as the command line and a registered service's handshake read them |

Not fuzzed here: hyper's HTTP framing (a dependency, bounded by the server's limits), environment variables set by the service manager, and the D-Bus message bodies the system manager's signals carry (decoded by zbus into the typed values the code matches on).

## Running

The targets need the nightly toolchain pinned in `rust-toolchain.toml` and cargo-fuzz 0.13.2; `tests/gate.sh fuzz-short [SECONDS]` installs both when missing and runs every target for 30 s by default (the CI job `fuzz`). One target for longer:

```sh
cargo +nightly-2026-11-12 fuzz run config "$(mktemp -d)" crates/polywan/tests/fuzz/config -- -max_total_time=3600
```

The first corpus directory receives the new inputs; the committed one, `crates/polywan/tests/fuzz/TARGET/`, is read only.

## Inputs and crashes

`crates/polywan/tests/fuzz/TARGET/` holds the seeds, written from the unit tests' fixtures by `cargo test -p polywan --lib fuzz_seeds -- --ignored`, and every crash input kept. A unit test of `crates/polywan/src/fuzzing.rs` replays all of them through their targets on every `cargo test`, with the stable toolchain. A crash found by a run (left in `fuzz/artifacts/TARGET/`) is fixed with its input copied to the target's directory, under libFuzzer's `crash-…` name, and a unit test in the parser's module asserting that input's outcome.
