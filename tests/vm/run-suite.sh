#!/bin/sh
# Builds the namespace test suite as static musl binaries and runs it, either
# on this host (current kernel and nftables) or inside a virtme-ng virtual
# machine booted with the kernel of a root filesystem made by build-rootfs.sh.
#
# Usage:
#   tests/vm/run-suite.sh [--host | --vm ROOTFS | --build-only [--target TRIPLE]] [--bindir DIR] [--unit [--installed]] [-- TEST-ARGS...]
#
# The build runs as the invoking user; running the suite needs root, so the
# script uses sudo when it is not already root. Extra arguments after "--"
# go to the test binary (for example a test name filter). --build-only
# leaves the binaries in the suite directory, with --target built for
# another architecture (aarch64-unknown-linux-musl for a Raspberry Pi, built
# on a faster machine); --bindir runs binaries built earlier (copied to a
# machine without a Rust toolchain, for example) and skips the build.
# --unit runs the namespace acceptance scenarios, then those that need the unit
# (tests/unit.rs), on this host with the daemon started as the shipped
# packaging/polywan.service (AS-34; copied next to the binaries), once,
# with one fwmark_mask (0x00ff0000) unless POLYWAN_TEST_MASKS says otherwise.
# --installed starts the daemon and the unit that the polywan package
# installed instead of the suite's (AS-34 against the package,
# tests/package/lifecycle.sh).
#
# The timing phase: the scenarios of $timing below, whose tight bounds
# (SPEC.md §14.3) a loaded machine exceeds, are left out of the scenarios'
# run and run after it, one at a time, the masks one after another, with
# nothing else running; their bounds are the same. With TEST-ARGS (a
# filter, for example) there is no timing phase: the scenarios run as the
# arguments say.
#
# scenario: AS-43 (the namespace scenarios once per fwmark_mask, below; the
# vm level runs with the default mask only)
set -eu

mode=host
rootfs=
prebuilt=
unit=
installed=
cross=
while [ $# -gt 0 ]; do
  case $1 in
    --host) mode=host; shift ;;
    --vm) mode=vm; rootfs=${2:?--vm needs a root filesystem}; shift 2 ;;
    --build-only) mode=build; shift ;;
    --target) cross=${2:?--target needs a target triple}; shift 2 ;;
    --bindir) prebuilt=${2:?--bindir needs a directory}; shift 2 ;;
    --unit) unit=1; shift ;;
    --installed) installed=1; shift ;;
    --) shift; break ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

repo=$(cd "$(dirname "$0")/../.." && pwd)
# The machine's own architecture: x86_64, or aarch64 (a Raspberry Pi).
case $(uname -m) in
  aarch64) target=aarch64-unknown-linux-musl ;;
  *) target=x86_64-unknown-linux-musl ;;
esac
cross_config=
if [ -n "$cross" ]; then
  [ "$mode" = build ] && [ -z "$prebuilt" ] || { echo "--target needs --build-only and no --bindir" >&2; exit 2; }
  target=$cross
  # As run-vm.sh's armv7 build: clang for the C of ring (the testbed's
  # TLS), rust-lld to link.
  t=$(echo "$target" | tr - _)
  export "CC_$t=clang" "CFLAGS_$t=--target=$target" "AR_$t=llvm-ar"
  cross_config="--config target.$target.linker=\"rust-lld\""
fi
target_dir=${CARGO_TARGET_DIR:-$repo/target}
bindir=$target_dir/netns-suite
# The daemon's kernel tests (crates/polywan/tests/kernel_*.rs).
kernel_tests="kernel_netlink kernel_probe kernel_handoff kernel_ruleset kernel_conntrack kernel_groups"
cd "$repo"

if [ -n "$prebuilt" ]; then
  bindir=$(cd "$prebuilt" && pwd)
else
  # Line tables only: panics keep their files and lines, while full debug
  # information made every executable about 440 MB, twenty of them twice
  # (the build and this copy), more than a CI runner's disk holds.
  export CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-line-tables-only}
  # The daemon under test has the hooks of the acceptance scenarios
  # (crates/polywan/src/test_hooks.rs).
  cargo build --target $target $cross_config -p testbed --bin polywan-testbed -p polywan --bin polywan \
    --features polywan/test-hooks
  # Test executables by target name, one cargo call per package.
  test_exes() { # PACKAGE TEST...
    pkg=$1
    shift
    tests=
    for t in "$@"; do tests="$tests --test $t"; done
    cargo test --target $target $cross_config -p "$pkg" $tests --no-run --message-format=json \
      | jq -r 'select(.reason == "compiler-artifact" and .profile.test == true) | "\(.target.name) \(.executable)"'
  }
  rm -rf "$bindir"
  mkdir -p "$bindir"
  # Copied before the test builds: the daemon's integration tests rebuild
  # its executable without the hooks.
  cp "$target_dir/$target/debug/polywan-testbed" "$target_dir/$target/debug/polywan" "$bindir/"
  cp packaging/polywan.service "$bindir/"
  # netns: the harness's own checks; m1 to m12: the acceptance scenarios;
  # unit: those that need the packaged unit (run with --unit only); pkg:
  # the package's upgrade cases, run by tests/package/lifecycle.sh --suite
  # only, never here.
  { test_exes testbed netns m1 m2 m3 m4 m5 m6 m7 m8 m9 m10 m11 m12 unit pkg; test_exes polywan $kernel_tests; } \
    | while read -r name exe; do cp "$exe" "$bindir/$name"; done
  for t in netns m1 m2 m3 m4 m5 m6 m7 m8 m9 m10 m11 m12 unit pkg $kernel_tests; do
    [ -x "$bindir/$t" ] || { echo "test executable $t was not built" >&2; exit 1; }
  done
fi
scenarios="m1 m2 m3 m4 m5 m6 m7 m8 m9 m10 m11 m12"
# m11 starts transient services on the host's systemd, which the virtme-ng
# guest lacks (its init is not systemd): it runs on hosts only, the
# minimum platform's on a booted Debian 12.
[ "$mode" != vm ] || scenarios="m1 m2 m3 m4 m5 m6 m7 m8 m9 m10 m12"
# The timing phase's scenarios: BINARY TEST, where TEST matches the test's
# name as libtest's filters do (a substring: both families of a scenario).
# Only scenarios whose failures under load were their bounds: one that
# failed otherwise stays under load until that failure is explained.
timing="
m1 as10_lease_change_updates_artifacts_within_a_second
m1 as11_ppp_reconnection_with_a_new_ifindex
m1 as17_tables_trials_and_settings_are_repaired
m1 as27_an_added_uplink_gets_its_settings_during_another_backoff
m1 as27_disabling_sysctl_management_drops_the_backoffs
m2 fr_disc_5_advertisement_flood
m3 as25_sendmail_failures_are_bounded_and_retried
m3 as39_quality_gates_with_unequal_target_rtts
m3 as78_local_policy_rewrites_route_as_before_or_after
m5 a_large_foreign_table_under_churn
m5 as64_a_wireguard_overlay_takes_the_default_stage
m5 as64_an_overlay_waiting_for_its_endpoint_takes_no_default_traffic
m5 as64_the_wait_for_an_endpoint_follows_the_peers
m5 as65_the_main_tables_choice_decides_the_copy
m5 as69_the_kill_switch_lifecycle_under_traffic
m5 as97_on_link_shapes_and_their_changes
m5 as97_the_local_network_is_derived_and_its_rejections_explained
m7 as74_a_retirement_storm_suspends_until_a_quiet_minute
m8 as80_standby_cadence_suspicion_and_failover
m8 as83_router_advertisements_refresh_shorten_revoke_and_expire
m8 as83_route_steps_within_and_beyond_the_settling_period
m10 as85_a_line_back_retries_at_once
m10 as85_failures_are_retried_until_accepted_as_one_backlog
m11 as88_31_group_numbers
"
# Left out in the virtme-ng guest only, BINARY TEST as above; they run on
# hosts (the runner's job, the minimum platform's booted Debian 12): AS-72's
# two races of a connection accelerated before its flag never came in the
# guest in 200 rounds, on 4 vCPUs (they need the host's timing, not a
# PolyWAN feature).
vm_skips="
m7 as72_a_path_withdrawal_catches_connections_accelerated_without_their_flag
m7 as72_the_kill_switch_catches_connections_accelerated_without_their_flag
"
# timing_args BINARY [OPTION]: BINARY's timing tests, each after OPTION.
timing_args() {
  printf '%s\n' "$timing" | while read -r b n; do
    if [ "$b" = "$1" ]; then printf ' %s %s' "${2:-}" "$n"; fi
  done
}
# vm_skip_args BINARY: BINARY's tests left out in the guest, as --skip.
vm_skip_args() {
  printf '%s\n' "$vm_skips" | while read -r b n; do
    if [ "$b" = "$1" ]; then printf ' --skip %s' "$n"; fi
  done
}
# Every timing test exists: a renamed one would leave the phase silently
# (checked where the binaries run: not after a build for another
# architecture).
[ -n "$cross" ] || printf '%s\n' "$timing" | while read -r b n; do
  [ -z "$b" ] || "$bindir/$b" --list --ignored "$n" | grep -q ': test$' \
    || { echo "timing phase: $b has no test $n" >&2; exit 1; }
done
if [ "$mode" = build ]; then
  echo "$bindir"
  exit 0
fi
# bulk: the scenarios' run, without the timing phase's (none with TEST-ARGS).
if [ $# -eq 0 ]; then bulk=bulk; else bulk=all; fi
sudo=
[ "$(id -u)" -eq 0 ] || sudo=sudo
daemon=$bindir/polywan
unit_file=
# m1 MASK PHASE TEST-ARGS...: every scenario binary, whatever fails;
# PHASE all runs every scenario, bulk all but the timing phase's, timing
# only those, one at a time.
m1() {
  m1_mask=$1 m1_phase=$2
  shift 2
  m1_status=0
  for s in $scenarios; do
    case $m1_phase in
      all) sel= ;;
      bulk) sel=$(timing_args "$s" --skip) ;;
      timing)
        sel=$(timing_args "$s")
        [ -n "$sel" ] || continue
        sel="$sel --test-threads=1"
        ;;
    esac
    # shellcheck disable=SC2086 # $sel: test names and options, split
    $sudo env POLYWAN_TESTBED_BIN="$bindir/polywan-testbed" POLYWAN_DAEMON_BIN="$daemon" \
      ${unit_file:+"POLYWAN_TEST_UNIT=$unit_file"} POLYWAN_TEST_FWMARK_MASK="$m1_mask" \
      "$bindir/$s" --ignored $sel "$@" || m1_status=1
  done
  return $m1_status
}
# timing_phase: the timing phase over $masks, whatever fails.
timing_phase() {
  [ $bulk = bulk ] || return 0
  tp_status=0
  for mask in $masks; do
    echo "== timing phase with fwmark_mask $mask"
    m1 "$mask" timing || tp_status=1
  done
  return $tp_status
}
if [ -n "$unit" ]; then
  # systemd as PID 1 is needed: not in the virtme-ng guest.
  [ "$mode" = host ] || { echo "--unit runs on the host only" >&2; exit 2; }
  [ -z "$installed" ] || [ -x /usr/bin/polywan ] || { echo "--installed: the polywan package is not installed" >&2; exit 2; }
  [ -x "$bindir/unit" ] || { echo "--unit: no unit test executable in $bindir" >&2; exit 2; }
  scenarios="$scenarios unit"
  cd /tmp
  unit_file=$bindir/polywan.service
  if [ -n "$installed" ]; then
    daemon=/usr/bin/polywan unit_file=/usr/lib/systemd/system/polywan.service
  fi
  status=0
  masks=${POLYWAN_TEST_MASKS:-0x00ff0000}
  for mask in $masks; do
    echo "== namespace acceptance and unit scenarios under the unit with fwmark_mask $mask"
    m1 "$mask" $bulk "$@" || status=1
  done
  timing_phase || status=1
  exit $status
fi
# The namespace acceptance scenarios run once per fwmark_mask (AS-43: offsets 16, 0
# and 24); POLYWAN_TEST_MASKS narrows the list; on the host,
# POLYWAN_PARALLEL_MASKS=1 runs them at the same time.
masks=${POLYWAN_TEST_MASKS:-"0x00ff0000 0x000000ff 0xff000000"}
m1_in_vm=
vm_env() { echo "POLYWAN_TESTBED_BIN=/mnt/polywan-testbed POLYWAN_DAEMON_BIN=/mnt/polywan POLYWAN_TEST_FWMARK_MASK=$1"; }
for mask in $masks; do
  m1_in_vm="$m1_in_vm; echo '== namespace acceptance scenarios with fwmark_mask $mask'"
  for s in $scenarios; do
    skips=
    [ $bulk = all ] || skips=$(timing_args "$s" --skip)
    skips="$skips$(vm_skip_args "$s")"
    m1_in_vm="$m1_in_vm; $(vm_env "$mask") /mnt/$s --ignored --test-threads=${VM_TEST_THREADS:-2}$skips $* || s=1"
  done
done
if [ $bulk = bulk ]; then
  for mask in $masks; do
    m1_in_vm="$m1_in_vm; echo '== timing phase with fwmark_mask $mask'"
    for s in $scenarios; do
      tests=$(timing_args "$s")
      [ -z "$tests" ] || m1_in_vm="$m1_in_vm; $(vm_env "$mask") /mnt/$s --ignored --test-threads=1$tests || s=1"
    done
  done
fi
# They change rules and routes, so each runs in a private network namespace.
kernel_in_vm=
for t in $kernel_tests; do
  kernel_in_vm="$kernel_in_vm unshare -n /mnt/$t --ignored --test-threads=1 || s=1;"
done

case $mode in
  host)
    cd /tmp
    # As in the guest: a failing binary does not stop the others.
    failed=0
    for t in $kernel_tests; do
      $sudo unshare -n "$bindir/$t" --ignored --test-threads=1 || failed=1
    done
    $sudo env POLYWAN_TESTBED_BIN="$bindir/polywan-testbed" "$bindir/netns" --ignored "$@" || failed=1
    if [ "${POLYWAN_PARALLEL_MASKS:-0}" = 1 ]; then
      # The scenarios wait more than they compute: with enough cores, the
      # masks can run at the same time, each in its own process.
      out=$(mktemp -d)
      for mask in $masks; do
        m1 "$mask" $bulk "$@" > "$out/$mask" 2>&1 &
        echo $! > "$out/$mask.pid"
      done
      for mask in $masks; do
        wait "$(cat "$out/$mask.pid")" || failed=1
        echo "== namespace acceptance scenarios with fwmark_mask $mask"
        cat "$out/$mask"
      done
      rm -rf "$out"
    else
      for mask in $masks; do
        echo "== namespace acceptance scenarios with fwmark_mask $mask"
        m1 "$mask" $bulk "$@" || failed=1
      done
    fi
    timing_phase || failed=1
    [ $failed = 0 ]
    ;;
  vm)
    rootfs=$(cd "$rootfs" && pwd)
    kernel=$(ls "$rootfs"/boot/vmlinuz-* | sort -V | tail -n 1)
    vng=$(command -v vng)
    # The binaries are shared read-only at /mnt (a directory that exists in
    # the root filesystem); the guest's exit status is the suite's. Some
    # virtme-ng versions mount the guest's /run world-writable, which the
    # daemon refuses as a parent of its configuration (FR-CFG-5); the tests
    # keep their configurations there, so the guest's /run is made 0755. PATH is
    # passed through sudo because vng runs its helpers (virtme-run) from it,
    # and a pipx installation lives in ~/.local/bin.
    # virtme-ng passes the --exec command on the kernel command line
    # (base64, within its 2048 bytes): the suite's commands go to a script
    # in the shared directory. The guest's shell holds descriptors without
    # close-on-exec (the daemon found 4 to 7 under virtme-ng 1.35), which
    # the daemon refuses with hooks or email configured (FR-HOOK-3): they
    # are listed, then closed (dash keeps the script itself above 9). The
    # guest's init neither loads tun (its device appears in devtmpfs once
    # loaded) nor mounts the BPF file system, which a booted host has, and
    # leaves its shell in the root control group, where the daemon refuses
    # its groups (FR-GRP-1): the suite moves to a leaf group of its own, as
    # a login session's scope on a host.
    printf '%s\n' "ls -l /proc/\$\$/fd; exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-; uname -r && nft --version && chmod 0755 /run && modprobe tun && { grep -q ' /sys/fs/bpf ' /proc/mounts || mount -t bpf bpf /sys/fs/bpf; } && mkdir -p /sys/fs/cgroup/polywan-suite && echo \$\$ > /sys/fs/cgroup/polywan-suite/cgroup.procs && cd /tmp || exit 1; s=0;$kernel_in_vm POLYWAN_TESTBED_BIN=/mnt/polywan-testbed /mnt/netns --ignored --test-threads=${VM_TEST_THREADS:-2} $* || s=1$m1_in_vm; exit \$s" \
      > "$bindir/vm-suite.sh"
    exec $sudo env PATH="$PATH" "$vng" --run "$kernel" --root "$rootfs" --user root \
      --memory "${VM_MEMORY:-2G}" --cpus "${VM_CPUS:-2}" \
      --rodir "/mnt=$bindir" \
      --exec "sh /mnt/vm-suite.sh"
    ;;
esac
