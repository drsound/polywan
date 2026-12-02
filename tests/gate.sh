#!/bin/sh
# The quality gates of SPEC.md §14.4, one job per CI job: the workflows
# (ci.yml, build.yml) prepare the runner and call this script, and a local
# run calls the same jobs on test machines, so that both execute the same
# commands.
#
# Usage:
#   tests/gate.sh checks
#   tests/gate.sh deny
#   tests/gate.sh golden-nft [--root DIR]
#   tests/gate.sh netns-current [RUN-SUITE-ARGS...] [-- TEST-ARGS...]
#   tests/gate.sh netns-minimum (--vm ROOTFS | --host) [RUN-SUITE-ARGS...] [-- TEST-ARGS...]
#   tests/gate.sh release TARGET [OUTDIR]
#   tests/gate.sh aur DEBDIR [OUTDIR]
#   tests/gate.sh fuzz-short [SECONDS]
#   tests/gate.sh vm-level [RUN-VM-ARGS...] [-- TEST-ARGS...]
#
# checks: formatting, clippy without and with every feature, the unit and
# golden tests (the fuzz targets' committed inputs replayed among them),
# the specification checks (`cargo spec`: the registries equal to SPEC.md's
# tables, the dependency policy of IMPL-2, the coverage
# reports; `cargo xtask schema --check`: the JSON Schema of FR-API-5), the
# unit file's verification and the crate as crates.io would receive it. The unit file's verification installs
# the debug binary as /usr/bin/polywan: run it on a disposable machine.
# deny: licenses and security advisories.
# golden-nft: `nft --check` of every golden ruleset with this machine's nft,
# or with the nft of the root filesystem DIR (chroot), for example the
# Debian 12 image of the minimum environment (nftables 1.0.6).
# netns-current: the namespace suite on this host, then the scenarios under
# the packaged unit (AS-34) with the same binaries, also when the first
# part failed; each part ends with its timing phase (run-suite.sh). netns-minimum: the suite in a virtme-ng machine booted with
# the kernel of ROOTFS (CI), or on this host when it is the minimum
# environment itself (Linux 6.1, nftables 1.0.6). Arguments other than
# --vm and --host go to tests/vm/run-suite.sh (--bindir DIR runs binaries
# built elsewhere).
# release: the static release build of TARGET (PLAT-3) split into the
# shipped binary and its debug file (IMPL-12), their checks, the Debian
# package with lintian, the .rpm with rpmlint where Fedora and RHEL 10
# support the architecture (x86_64, aarch64), and on amd64 the package's
# lifecycle, its upgrade cases under traffic included (the namespace suite
# built for them); the binary, the debug file and the packages are left in
# OUTDIR (default target/dist).
# aur: the AUR package polywan-bin (DIST-1) from the Debian packages of the
# three targets in DEBDIR: its .SRCINFO, makepkg's checks of the sources
# and a build of the package, packed as OUTDIR/polywan-bin-VERSION.aur.tar.gz
# (default target/dist), the bundle the release publishes in the AUR.
# fuzz-short: every fuzz target of fuzz/ for SECONDS each (default 30), a
# smoke run (R3), with the pinned nightly toolchain and cargo-fuzz.
# vm-level: the vm test level (§14.1 item 3) on the machines of
# POLYWAN_VM_CONFIG, its build included (tests/vm/run-vm.sh): before every
# release, part of no other job.
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
sudo=
[ "$(id -u)" = 0 ] || sudo=sudo
export RUSTFLAGS="${RUSTFLAGS:--D warnings}"

job=${1:?usage: tests/gate.sh JOB [ARGS...]}
shift

step() { echo "== gate $job: $*"; }

case $job in
  checks)
    step "fmt"
    cargo fmt --all --check
    step "clippy"
    cargo clippy --workspace --all-targets -- -D warnings
    step "clippy, all features"
    cargo clippy --workspace --all-targets --all-features -- -D warnings
    step "tests"
    cargo test --workspace
    step "registries"
    cargo spec registries --check
    step "dependency policy"
    cargo spec deps
    step "JSON Schema of the API"
    cargo xtask schema --check
    step "coverage of scenarios, codes and metrics"
    cargo spec coverage --enforce
    step "one-time validations' components (a notice, never a failure)"
    tests/ci/record-notice.sh
    step "unit file"
    # systemd-analyze checks that ExecStart= names an executable.
    $sudo install -m 0755 "${CARGO_TARGET_DIR:-target}/debug/polywan" /usr/bin/polywan
    systemd-analyze verify --man=no packaging/polywan.service
    step "unit file's sandbox (systemd-analyze security)"
    # Every setting the baseline lists still in place, and the exposure no
    # higher than its threshold: a change that weakens the sandbox fails
    # here until the baseline and docs/security.md change with it.
    baseline=packaging/polywan.service.security
    set_fields=$(systemd-analyze security --offline=yes --json=short packaging/polywan.service \
      | jq -r '.[] | select(.set == true) | .json_field')
    for field in $(grep -v -e '^#' -e '^threshold ' "$baseline"); do
      printf '%s\n' "$set_fields" | grep -qxF "$field" \
        || { echo "polywan.service: $field no longer passes ($baseline)" >&2; exit 1; }
    done
    threshold=$(sed -n 's/^threshold //p' "$baseline")
    systemd-analyze security --offline=yes --threshold="$threshold" packaging/polywan.service >/dev/null \
      || { systemd-analyze security --offline=yes packaging/polywan.service | tail -1 >&2
           echo "polywan.service: exposure above the threshold $threshold of $baseline" >&2; exit 1; }
    step "crate as crates.io would receive it"
    cargo publish -p polywan --locked --dry-run
    # The fuzz targets' inputs travel with the crate, so that its replay
    # test (polywan::fuzzing's) runs from the published crate too.
    listed=$(cargo package --list --allow-dirty -p polywan | grep '^tests/fuzz/' | LC_ALL=C sort)
    present=$(cd crates/polywan && find tests/fuzz -type f | LC_ALL=C sort)
    [ "$listed" = "$present" ] || { echo "the crate does not hold exactly the files of tests/fuzz" >&2; exit 1; }
    ;;

  deny)
    step "licenses and advisories"
    cargo deny check
    ;;

  golden-nft)
    root=
    if [ "${1:-}" = --root ]; then root=${2:?--root needs a directory}; shift 2; fi
    for f in crates/polywan/tests/golden/*.nft; do
      step "nft --check $(basename "$f")"
      # A flowtable's devices must exist on Linux 6.1: dummy devices of
      # their names in the private namespace.
      devices=$(sed -n 's/^[[:space:]]*devices = { \(.*\) }$/\1/p' "$f" | tr -d '",')
      make="for d in $devices; do ip link add \"\$d\" type dummy; done"
      if [ -n "$root" ]; then
        $sudo cp "$f" "$root/tmp/golden.nft"
        $sudo unshare -n sh -c "$make && chroot '$root' nft --check -f /tmp/golden.nft"
        $sudo rm -f "$root/tmp/golden.nft"
      else
        $sudo unshare -n sh -c "$make && nft --check -f '$f'"
      fi
    done
    ;;

  netns-current)
    step "namespace suite"
    failed=0
    tests/vm/run-suite.sh --host "$@" || failed=1
    # The binaries of the run above (or those --bindir named), also when
    # it failed.
    bindir=${CARGO_TARGET_DIR:-target}/netns-suite
    prev=
    for a in "$@"; do
      [ "$prev" = --bindir ] && bindir=$a
      prev=$a
    done
    step "scenarios under the packaged unit (AS-34)"
    tests/vm/run-suite.sh --host --bindir "$bindir" --unit "$@" || failed=1
    [ $failed = 0 ]
    ;;

  netns-minimum)
    step "namespace suite, minimum environment"
    case ${1:-} in
      --vm) tests/vm/run-suite.sh "$@" ;;
      --host)
        case $(uname -r) in
          6.1.*) ;;
          *) echo "netns-minimum --host needs Linux 6.1, not $(uname -r)" >&2; exit 1 ;;
        esac
        tests/vm/run-suite.sh "$@"
        ;;
      *) echo "netns-minimum needs --vm ROOTFS or --host" >&2; exit 2 ;;
    esac
    ;;

  release)
    target=${1:?release needs a target}
    out=${2:-target/dist}
    case $target in
      x86_64-unknown-linux-musl) arch=amd64 rpmarch=x86_64 run= ;;
      aarch64-unknown-linux-musl) arch=arm64 rpmarch=aarch64 run=qemu-aarch64 ;;
      # Fedora and RHEL 10 have no armv7: no .rpm (DIST-1).
      armv7-unknown-linux-musleabihf) arch=armhf rpmarch='' run=qemu-arm ;;
      *) echo "not a PLAT-3 target: $target" >&2; exit 2 ;;
    esac
    # The arm binaries run under qemu-user: enough for the command line,
    # not for seccomp or capabilities.
    bin=$out/polywan-$target
    step "build"
    # The shipped binary and its debug file (IMPL-12).
    packaging/release-build.sh "$target" "$out"
    file "$bin"
    file "$bin" | grep -Eq 'statically linked|static-pie linked'
    step "binary"
    # Without the test hooks: --version marks a build with them, and their
    # environment variables are only named by their code (AS-86).
    version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
    test "$($run "$bin" --version)" = "polywan $version"
    if grep -aq POLYWAN_TEST_ "$bin"; then
      echo "$bin contains the test hooks" >&2
      exit 1
    fi
    # The schema's crates are build-time tools (IMPL-2): not in the
    # release build's dependency graph (the tree must be listed, and must
    # not name them).
    graph=$(cargo tree --locked -p polywan --target "$target" -e normal,build --prefix none --format '{p}')
    test -n "$graph"
    if printf '%s\n' "$graph" | grep -Eq '^(schemars|schemars_derive|jsonschema) '; then
      echo "a build-time crate is in the release build's dependency graph:" >&2
      printf '%s\n' "$graph" | grep -E '^(schemars|schemars_derive|jsonschema) ' >&2
      exit 1
    fi
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    step "debug file"
    # The pair belongs together (build ID, debug link) and the debug file
    # resolves a function of PolyWAN to its source file and line.
    build_id() { llvm-readelf -n "$1" 2>/dev/null | sed -n 's/^ *Build ID: //p'; }
    id=$(build_id "$bin")
    test -n "$id"
    test "$(build_id "$bin.debug")" = "$id"
    llvm-readelf --string-dump=.gnu_debuglink "$bin" | grep -qF "polywan-$target.debug"
    llvm-nm --demangle "$bin.debug" >"$tmp/symbols"
    address=$(awk '$3 == "polywan::main" { print $1; exit }' "$tmp/symbols")
    symbol=$(llvm-symbolizer --obj="$bin.debug" "0x$address")
    echo "$symbol"
    printf '%s\n' "$symbol" | grep -q 'crates/polywan/src/main.rs:[1-9]'
    # The fuzz targets' entry points are not in the binary.
    if grep -E 'polywan::fuzzing::|polywan::.*::fuzz_' "$tmp/symbols"; then
      echo "$bin contains the fuzz targets' entry points" >&2
      exit 1
    fi
    ls -l "$bin" "$bin.debug"
    $run "$bin" generate-config >"$tmp/example.toml"
    $run "$bin" check-config --offline --config "$tmp/example.toml"
    step "Debian package"
    rm -rf "$out/deb-$arch"
    packaging/deb/build.sh "$arch" "$bin" "$out/deb-$arch"
    lintian --fail-on error,warning "$out/deb-$arch"/*.deb
    # The example the package installs must be the text that its binary's
    # generate-config prints.
    dpkg-deb -x "$out/deb-$arch"/*.deb "$tmp/root"
    $run "$tmp/root/usr/bin/polywan" generate-config | cmp - "$tmp/root/usr/share/doc/polywan/examples/config.toml"
    if [ -n "$rpmarch" ]; then
      step "RPM package"
      rm -rf "$out/rpm-$rpmarch"
      packaging/rpm/build.sh "$rpmarch" "$bin" "$out/rpm-$rpmarch"
      rpmlint --strict -c packaging/rpm/rpmlint.toml "$out/rpm-$rpmarch"/*.rpm
      # The release's binary as the Debian package holds it, and the three
      # scriptlets (packaging/rpm/scriptlets.sh).
      mkdir "$tmp/rpm"
      rpm2cpio "$out/rpm-$rpmarch"/*.rpm | (cd "$tmp/rpm" && cpio -idm --quiet)
      # shellcheck disable=SC2034 # FORMAT chooses pm_payload's list
      for f in $(FORMAT=rpm; . tests/package/pm.sh; pm_payload); do
        [ -f "$tmp/rpm$f" ] || { echo "the .rpm lacks $f" >&2; exit 1; }
      done
      test "$(readlink "$tmp/rpm/usr/lib/systemd/system-generators/polywan-generator")" = ../../../bin/polywan
      # The files both packages install at the same path, the same; the
      # zsh completion at each distribution's path.
      for f in usr/bin/polywan usr/lib/systemd/system/polywan.service usr/lib/sysusers.d/polywan.conf \
        usr/share/doc/polywan/examples/config.toml usr/share/man/man8/polywan.8.gz \
        usr/share/bash-completion/completions/polywan usr/share/fish/vendor_completions.d/polywan.fish; do
        cmp "$tmp/rpm/$f" "$tmp/root/$f"
      done
      cmp "$tmp/rpm/usr/share/zsh/site-functions/_polywan" "$tmp/root/usr/share/zsh/vendor-completions/_polywan"
      test "$(rpm -qp --scripts "$out/rpm-$rpmarch"/*.rpm | grep -cE '^(postinstall|preuninstall|postuninstall) scriptlet')" = 3
    fi
    if [ "$arch" = amd64 ]; then
      # Install, upgrade, removal and purge (DIST-1); the daemon runs in a
      # network namespace of its own.
      # The earlier release of the upgrade cases: the same build packaged
      # with a lower version, never published (outside OUTDIR). The
      # namespace suite's build gives the upgrade cases under traffic
      # (pkg.rs) and the daemon with the test hooks (a cleanup failing
      # midway).
      step "package lifecycle"
      POLYWAN_PACKAGE_VERSION=0.0.1 packaging/deb/build.sh "$arch" "$bin" "$tmp/earlier"
      suite=$(tests/vm/run-suite.sh --build-only | tail -n 1)
      $sudo tests/package/lifecycle.sh --hooks "$suite/polywan" --suite "$suite" \
        "$out/deb-$arch"/*.deb "$tmp/earlier"/*.deb
    fi
    ;;

  aur)
    debdir=${1:?aur needs the directory of the Debian packages}
    out=${2:-target/dist}
    step "AUR package"
    makepkg --version | sed -n 1p
    # makepkg refuses to run as root: a test machine's root runs it as
    # nobody, in a directory nobody can enter.
    as=
    [ "$(id -u)" = 0 ] && as="runuser -u nobody --"
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    chmod 0755 "$work"
    packaging/aur/build.sh "$work/aur" "$debdir"/polywan_*_amd64.deb "$debdir"/polywan_*_arm64.deb \
      "$debdir"/polywan_*_armhf.deb
    [ -z "$as" ] || chown -R nobody "$work/aur"
    (
      cd "$work/aur"
      $as makepkg --printsrcinfo >.SRCINFO
      # The checksums of the release's files, found locally under the
      # names the release publishes (no download), then the package
      # itself for this machine's architecture.
      $as makepkg --verifysource
      HOME=$work $as makepkg --nodeps --noconfirm
    )
    # The release's functional files (DIST-1), the binary as the Debian
    # package holds it.
    pkg=$(ls "$work"/aur/polywan-bin-*-x86_64.pkg.tar.*)
    bsdtar -tf "$pkg" >"$work/list"
    # shellcheck disable=SC2034 # FORMAT chooses pm_payload's list
    for f in $(FORMAT=aur; . tests/package/pm.sh; pm_payload) /usr/lib/systemd/system-generators/polywan-generator; do
      grep -qxF "${f#/}" "$work/list" || { echo "the AUR package lacks $f" >&2; exit 1; }
    done
    mkdir "$work/deb"
    dpkg-deb -x "$debdir"/polywan_*_amd64.deb "$work/deb"
    bsdtar -xOf "$pkg" usr/bin/polywan | cmp - "$work/deb/usr/bin/polywan"
    # The bundle the release publishes in the AUR: exactly these files.
    mkdir -p "$out"
    bundle=$out/polywan-bin-$(sed -n 's/^_version=//p' "$work/aur/PKGBUILD").aur.tar.gz
    : "${SOURCE_DATE_EPOCH:=$(git log -1 --format=%ct 2>/dev/null || date +%s)}"
    tar -C "$work/aur" --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
      -cf - PKGBUILD polywan-bin.install .SRCINFO | gzip -9n >"$bundle"
    tar -tzf "$bundle"
    cat "$work/aur/.SRCINFO"
    ;;

  fuzz-short)
    seconds=${1:-30}
    # The only nightly of the project, pinned (IMPL-1), with the pinned
    # cargo-fuzz; fuzz/Cargo.lock as committed (cargo-fuzz has no --locked).
    toolchain=$(sed -n 's/^channel = "\(.*\)"$/\1/p' fuzz/rust-toolchain.toml)
    cargo_fuzz=0.13.2
    step "toolchain $toolchain, cargo-fuzz $cargo_fuzz"
    rustup toolchain list | grep -q "^$toolchain" || rustup toolchain install "$toolchain" --profile minimal
    case $(cargo fuzz --version 2>/dev/null) in
      "cargo-fuzz $cargo_fuzz") ;;
      *) cargo install cargo-fuzz --version "$cargo_fuzz" --locked ;;
    esac
    lock=$(sha256sum fuzz/Cargo.lock)
    cargo +"$toolchain" metadata --locked --format-version 1 --manifest-path fuzz/Cargo.toml >/dev/null
    step "build"
    # cargo-fuzz's defaults: address sanitizer, debug assertions and
    # overflow checks (an overflow is a finding although release builds
    # wrap).
    cargo +"$toolchain" fuzz build
    [ "$(sha256sum fuzz/Cargo.lock)" = "$lock" ] || { echo "the build changed fuzz/Cargo.lock" >&2; exit 1; }
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    # The targets run side by side, as many at once as this machine has
    # processors, each for SECONDS. New inputs go to a temporary
    # directory: the committed inputs (crates/polywan/tests/fuzz/TARGET,
    # seeds and kept crashes) are read, never rewritten. A crash is left
    # in fuzz/artifacts/TARGET.
    step "fuzz every target, $seconds s each"
    # The targets, each with its committed inputs (the replay's directories).
    targets=$(cargo +"$toolchain" fuzz list)
    [ -n "$targets" ]
    [ "$targets" = "$(ls crates/polywan/tests/fuzz)" ] \
      || { echo "the fuzz targets differ from crates/polywan/tests/fuzz's directories" >&2; exit 1; }
    printf '%s\n' "$targets" | TOOLCHAIN=$toolchain SECONDS_EACH=$seconds WORK=$work \
      xargs -P "$(nproc)" -I '{}' sh -c '
        mkdir "$WORK/{}"
        cargo +"$TOOLCHAIN" fuzz run "{}" "$WORK/{}" "crates/polywan/tests/fuzz/{}" -- \
          -max_total_time="$SECONDS_EACH" -timeout=10 -max_len=65536 -print_final_stats=1 \
          >"$WORK/{}.log" 2>&1
        echo $? >"$WORK/{}.status"'
    failed=
    for target in $targets; do
      status=$(cat "$work/$target.status")
      echo "$target: $(grep -a -E '^Done [0-9]+ runs' "$work/$target.log" || echo "exit status $status")"
      if [ "$status" != 0 ]; then
        failed="$failed $target"
        tail -n 40 "$work/$target.log"
      fi
    done
    [ -z "$failed" ] || { echo "fuzz targets failed:$failed" >&2; exit 1; }
    ;;

  vm-level)
    step "vm level"
    tests/vm/run-vm.sh "$@"
    ;;

  *)
    echo "unknown job: $job" >&2
    exit 2
    ;;
esac
echo "== gate $job: passed"
