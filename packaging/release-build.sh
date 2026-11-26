#!/bin/sh
# release-build.sh TARGET OUTDIR: the release build of polywan for TARGET
# (PLAT-3), as tests/gate.sh release and the vm level (tests/vm/run-vm.sh)
# make it: OUTDIR/polywan-TARGET, the shipped binary, and
# OUTDIR/polywan-TARGET.debug, its debugging symbols (IMPL-12). One build
# with line tables and a build ID, split by llvm-objcopy: debug
# information changes code generation, so a debug file matches only the
# binary split from its own build. Fat link-time optimisation with one
# code generation unit: the binary 23 % smaller (x86_64, measured
# 2026-11-26), at about 4 GB of memory and four times the build time.
# The profile stays as it is for `cargo install` (`strip = true`, no
# link-time optimisation), which small machines must still be able to
# link. Needs llvm-objcopy; rust-lld links the static binary.
set -eu

if [ $# -ne 2 ]; then
	echo "usage: $0 TARGET OUTDIR" >&2
	exit 2
fi
target=$1 out=$2
root=$(cd "$(dirname "$0")/.." && pwd)
build=${CARGO_TARGET_DIR:-$root/target}/$target/release/polywan
cd "$root"
CARGO_PROFILE_RELEASE_DEBUG=line-tables-only CARGO_PROFILE_RELEASE_STRIP=false \
	CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
	RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=--build-id" \
	cargo build --release --locked --target "$target" -p polywan \
	--config "target.$target.linker=\"rust-lld\""
mkdir -p "$out"
llvm-objcopy --only-keep-debug --compress-debug-sections=zlib "$build" "$out/polywan-$target.debug"
llvm-objcopy --strip-all --add-gnu-debuglink="$out/polywan-$target.debug" "$build" "$out/polywan-$target"
