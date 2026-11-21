#!/bin/sh
# The kernel canary: the tests of the kernel behaviours PolyWAN relies on
# (tests/vm/kernel-canary.cases) on a kernel it has not met yet, a new
# stable release of a supported series or a mainline release candidate,
# so that a kernel change is caught before users meet it. A vm-level job
# (the case vm_kernel_canary of crates/testbed/tests/vm.rs): the kernel's
# packages are installed on a target machine, booted once, the cases run
# there from the namespace suite's build, and the lease's restoration
# takes the kernel away.
#
# Usage:
#   tests/vm/kernel-canary.sh [--bindir DIR] PACKAGE...
#
# PACKAGE: a kernel .deb (image, modules, as the kernel's build splits
# them), a local file or an https URL; Ubuntu's mainline builds
# (kernel.ubuntu.com/mainline) are generic kernels of every stable release
# and release candidate. The target is POLYWAN_VM_TARGETS (debian13-server
# by default) of the level's configuration POLYWAN_VM_CONFIG. The build
# (the namespace suite's executables and the vm cases' one) goes into DIR,
# the target directory's kernel-canary/ by default; --bindir with a DIR
# built earlier skips it. Running needs root (sudo otherwise).
set -eu

prebuilt=
while [ $# -gt 0 ]; do
  case $1 in
    --bindir) prebuilt=${2:?--bindir needs a directory}; shift 2 ;;
    --) shift; break ;;
    -*) echo "unknown argument: $1" >&2; exit 2 ;;
    *) break ;;
  esac
done
[ $# -gt 0 ] || { echo "usage: $0 [--bindir DIR] PACKAGE..." >&2; exit 2; }
: "${POLYWAN_VM_CONFIG:?POLYWAN_VM_CONFIG must name the configuration of the vm level}"
repo=$(cd "$(dirname "$0")/../.." && pwd)
target=x86_64-unknown-linux-musl
target_dir=${CARGO_TARGET_DIR:-$repo/target}
bindir=${prebuilt:-$target_dir/kernel-canary}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
debs=
for p in "$@"; do
  case $p in
    https://*)
      f="$work/$(basename "$p")"
      curl -fsSL --proto '=https' --http1.1 --retry 3 -o "$f" "$p"
      ;;
    *) f=$(cd "$(dirname "$p")" && pwd)/$(basename "$p") ;;
  esac
  case $f in *.deb) ;; *) echo "not a .deb: $p" >&2; exit 2 ;; esac
  debs="$debs $f"
done

if [ -z "$prebuilt" ]; then
  cd "$repo"
  CARGO_TARGET_DIR=$target_dir tests/vm/run-suite.sh --build-only
  rm -rf "$bindir"
  cp -a "$target_dir/netns-suite" "$bindir"
  export CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-line-tables-only}
  cargo test --target $target -p testbed --test vm --no-run --message-format=json \
    | jq -r 'select(.reason == "compiler-artifact" and .profile.test == true) | .executable' \
    | while read -r exe; do cp "$exe" "$bindir/vm"; done
  [ -x "$bindir/vm" ] || { echo "the vm test executable was not built" >&2; exit 1; }
fi

# An executable built before the case existed would match nothing and pass.
"$bindir/vm" --list --ignored 2>/dev/null | grep -qx 'vm_kernel_canary: test' \
  || { echo "$bindir/vm has no vm_kernel_canary case" >&2; exit 1; }

sudo=
[ "$(id -u)" -eq 0 ] || sudo=sudo
# Not exec: the downloads are removed afterwards.
$sudo env POLYWAN_VM_CONFIG="$POLYWAN_VM_CONFIG" POLYWAN_VM_TARGETS="${POLYWAN_VM_TARGETS:-debian13-server}" \
  ${POLYWAN_VM_KEEP:+POLYWAN_VM_KEEP="$POLYWAN_VM_KEEP"} \
  POLYWAN_TESTBED_BIN="$bindir/polywan-testbed" POLYWAN_CANARY_SUITE="$bindir" POLYWAN_CANARY_KERNEL="${debs# }" \
  "$bindir/vm" --ignored --test-threads=1 --exact vm_kernel_canary --nocapture
