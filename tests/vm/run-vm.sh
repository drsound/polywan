#!/bin/sh
# Builds the vm test level (SPEC.md §14.1 item 3) from this revision and
# runs its cases, one machine at a time, on the targets of the level's
# configuration (POLYWAN_VM_CONFIG, tests/vm/machines.example.toml).
#
# Usage:
#   tests/vm/run-vm.sh [--build-only] [--bindir DIR | --release FILES] [-- TEST-ARGS...]
#
# The build, as the invoking user: the static polywan binary as the
# release builds it (no test hooks) and its packages, the .deb
# (packaging/deb/build.sh), the .rpm (packaging/rpm/build.sh) and the AUR
# package's directory (packaging/aur/build.sh, built by makepkg in the
# guest), and for the package lifecycle's case their earlier release (a
# lower version), the daemon with the test hooks,
# tests/package/lifecycle.sh and its upgrade cases under traffic (the
# testbed's pkg test executable, in DIR/packages/suite with the testbed
# binary), in DIR/packages; the static testbed binary,
# which also goes into the guests, and the cases' test executable
# (crates/testbed/tests/vm.rs).
# For the emulated armv7 machine, the same from the release's armv7 target
# in DIR/armv7 (polywan, polywan-testbed) and the armhf .deb in
# DIR/packages; the testbed's TLS crate compiles its C parts with clang
# (clang and llvm-ar on the building host).
# --release FILES takes the shipped files from a release candidate instead
# of building them (FILES: the release's assets, or the build workflow's
# artifacts merged in one directory): the x86_64 and armv7 binaries, the
# amd64 and armhf .deb, the x86_64 .rpm and the AUR bundle, checked
# against FILES/SHA256SUMS when present; their hashes and this revision are
# recorded in DIR/packages/CANDIDATE and printed before the cases run.
# DIR is the target directory's vm-level/ unless --bindir names one built
# earlier, which skips the build. Running needs root (sudo otherwise).
# Arguments after "--" go to the test executable (a case's name, --exact,
# --nocapture); POLYWAN_VM_TARGETS chooses the targets.
set -eu

build=1
run=1
prebuilt=
release=
while [ $# -gt 0 ]; do
  case $1 in
    --build-only) run=; shift ;;
    --bindir) prebuilt=${2:?--bindir needs a directory}; build=; shift 2 ;;
    --release) release=$(cd "${2:?--release needs a directory}" && pwd); shift 2 ;;
    --) shift; break ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -n "$prebuilt" ] && [ -n "$release" ]; then
  echo "--bindir and --release exclude each other" >&2
  exit 2
fi
repo=$(cd "$(dirname "$0")/../.." && pwd)
target=x86_64-unknown-linux-musl
target_dir=${CARGO_TARGET_DIR:-$repo/target}
bindir=${prebuilt:-$target_dir/vm-level}
cd "$repo"

if [ -n "$build" ]; then
  rm -rf "$bindir"
  mkdir -p "$bindir/packages" "$bindir/armv7"
  arm=armv7-unknown-linux-musleabihf
  # Debug builds with line tables only, as tests/vm/run-suite.sh builds
  # them: panics keep their files and lines, and the executables pushed to
  # the targets stay small.
  export CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-line-tables-only}
  if [ -n "$release" ]; then
    # The release candidate's files, as they will be published.
    if [ -e "$release/SHA256SUMS" ]; then
      (cd "$release" && sha256sum --check --ignore-missing --strict --quiet SHA256SUMS)
    fi
    cp "$release/polywan-$target" "$bindir/polywan"
    cp "$release/polywan-$arm" "$bindir/armv7/polywan"
    cp "$release"/polywan_*_amd64.deb "$release"/polywan_*_armhf.deb "$release"/polywan-*.x86_64.rpm "$bindir/packages/"
    mkdir "$bindir/packages/aur"
    tar -xzf "$release"/polywan-bin-*.aur.tar.gz -C "$bindir/packages/aur"
    # The Debian package under the name the PKGBUILD downloads.
    debver=$(sed -n 's/^_debver=//p' "$bindir/packages/aur/PKGBUILD")
    cp "$release"/polywan_*_amd64.deb "$bindir/packages/aur/polywan_${debver}_amd64.deb"
    {
      echo "release candidate: $release"
      # The commit the files were built from, as their provenance says (the
      # release's PROVENANCE.txt, or the build's provenance file), apart from
      # the commit of this harness.
      # The binary measured must be the one that provenance lists for the
      # target, else no revision is recorded.
      prov=$(ls "$release/PROVENANCE.txt" "$release/provenance-$target.txt" 2>/dev/null | head -n 1)
      section() { [ -n "$prov" ] && sed -n "/^target: $target$/,/^$/p" "$prov"; }
      commit=$(section | sed -n 's/^commit: \([0-9a-f]\{40\}\)\( .*\)\{0,1\}$/\1/p')
      digest=$(sha256sum "$bindir/polywan" | cut -d ' ' -f 1)
      # One section for the target, one commit, listing the binary copied.
      { [ "$(section | grep -c "^target: ")" = 1 ] && [ "$(echo "$commit" | grep -c .)" = 1 ] &&
        section | grep -qx "$digest  polywan-$target"; } || commit=
      echo "assets revision: $commit"
      echo "harness revision: $(git rev-parse HEAD 2>/dev/null || echo unknown)"
      (cd "$release" && sha256sum -- "polywan-$target" "polywan-$arm" polywan_*_amd64.deb polywan_*_armhf.deb \
        polywan-*.x86_64.rpm polywan-bin-*.aur.tar.gz)
    } >"$bindir/packages/CANDIDATE"
  else
    # The release build (packaging/release-build.sh, as tests/gate.sh
    # release makes it).
    packaging/release-build.sh $target "$bindir/build"
    cp "$bindir/build/polywan-$target" "$bindir/polywan"
    packaging/deb/build.sh amd64 "$bindir/polywan" "$bindir/packages"
    packaging/rpm/build.sh x86_64 "$bindir/polywan" "$bindir/packages"
    packaging/aur/build.sh "$bindir/packages/aur" "$bindir"/packages/polywan_*_amd64.deb
    packaging/release-build.sh $arm "$bindir/build"
    cp "$bindir/build/polywan-$arm" "$bindir/armv7/polywan"
    packaging/deb/build.sh armhf "$bindir/armv7/polywan" "$bindir/packages"
  fi
  # The package lifecycle's case (tests/package/lifecycle.sh): the same
  # build packaged with a lower version as the earlier release, the daemon
  # with the test hooks, the script itself.
  mkdir -p "$bindir/packages/earlier" "$bindir/packages/lifecycle"
  POLYWAN_PACKAGE_VERSION=0.0.1 packaging/deb/build.sh amd64 "$bindir/polywan" "$bindir/packages/earlier"
  POLYWAN_PACKAGE_VERSION=0.0.1 packaging/rpm/build.sh x86_64 "$bindir/polywan" "$bindir/packages/earlier"
  POLYWAN_PACKAGE_VERSION=0.0.1 packaging/aur/build.sh "$bindir/packages/earlier/aur" "$bindir"/packages/earlier/polywan_*_amd64.deb
  cargo build --target $target -p polywan --bin polywan --features polywan/test-hooks
  cp "$target_dir/$target/debug/polywan" "$bindir/packages/polywan-hooks"
  cp tests/package/lifecycle.sh tests/package/pm.sh "$bindir/packages/lifecycle/"
  cargo build --target $target -p testbed --bin polywan-testbed
  cp "$target_dir/$target/debug/polywan-testbed" "$bindir/"
  mkdir -p "$bindir/packages/suite"
  cp "$target_dir/$target/debug/polywan-testbed" "$bindir/packages/suite/"
  cargo test --target $target -p testbed --test pkg --no-run --message-format=json \
    | jq -r 'select(.reason == "compiler-artifact" and .profile.test == true) | .executable' \
    | while read -r exe; do cp "$exe" "$bindir/packages/suite/pkg"; done
  [ -x "$bindir/packages/suite/pkg" ] || { echo "the pkg test executable was not built" >&2; exit 1; }
  CC_armv7_unknown_linux_musleabihf=clang CFLAGS_armv7_unknown_linux_musleabihf=--target=$arm \
    AR_armv7_unknown_linux_musleabihf=llvm-ar \
    cargo build --target $arm -p testbed --bin polywan-testbed --config "target.$arm.linker=\"rust-lld\""
  cp "$target_dir/$arm/debug/polywan-testbed" "$bindir/armv7/"
  cargo test --target $target -p testbed --test vm --no-run --message-format=json \
    | jq -r 'select(.reason == "compiler-artifact" and .profile.test == true) | .executable' \
    | while read -r exe; do cp "$exe" "$bindir/vm"; done
  [ -x "$bindir/vm" ] || { echo "the vm test executable was not built" >&2; exit 1; }
fi

[ -n "$run" ] || exit 0
# What the cases run when it is a release candidate's.
[ ! -e "$bindir/packages/CANDIDATE" ] || cat "$bindir/packages/CANDIDATE"
: "${POLYWAN_VM_CONFIG:?POLYWAN_VM_CONFIG must name the configuration of the vm level}"
sudo=
[ "$(id -u)" -eq 0 ] || sudo=sudo
exec $sudo env POLYWAN_VM_CONFIG="$POLYWAN_VM_CONFIG" ${POLYWAN_VM_TARGETS:+POLYWAN_VM_TARGETS="$POLYWAN_VM_TARGETS"} \
  ${POLYWAN_PERF_RECORD:+POLYWAN_PERF_RECORD="$POLYWAN_PERF_RECORD"} \
  ${POLYWAN_VM_REVISION:+POLYWAN_VM_REVISION="$POLYWAN_VM_REVISION"} ${POLYWAN_VM_KEEP:+POLYWAN_VM_KEEP="$POLYWAN_VM_KEEP"} \
  POLYWAN_TESTBED_BIN="$bindir/polywan-testbed" POLYWAN_DAEMON_BIN="$bindir/polywan" \
  POLYWAN_TESTBED_BIN_ARMV7="$bindir/armv7/polywan-testbed" POLYWAN_DAEMON_BIN_ARMV7="$bindir/armv7/polywan" \
  POLYWAN_VM_PACKAGES="$bindir/packages" \
  "$bindir/vm" --ignored --test-threads=1 "$@"
