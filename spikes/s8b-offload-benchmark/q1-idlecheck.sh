#!/bin/bash
# Q1 diagnostic (not a timed result): does CPU 2's cycle count include
# idle time? The udpprof profile put 41% of A2's cycle samples in
# default_idle_call. Each arm, 64-byte UDP and 1-stream TCP upload at 80%
# of A1's saturation (20 s window): (1) plain cycles as in the pilot;
# (2) a user-space spinner at SCHED_IDLE on CPU 2 (the CPU never enters
# WFI; softirq work preempts it) with kernel-mode cycles only (cycles:k).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8blib.sh"
revision
trap 's8_down; kill $SPIN 2>/dev/null' EXIT
# /run is noexec: the spinner lives in bin/
mkdir -p "$S8B_DIR/bin"
echo 'int main(void) { for (;;) __asm__ volatile("yield"); }' > "$RUN/spin.c"
cc -O2 -o "$S8B_DIR/bin/spin" "$RUN/spin.c" || exit 1
bench_up
for w in "udp 4 64 57062605" "tcp 4 1 1066532650"; do
  # shellcheck disable=SC2086
  set -- $w; wk=$1; wf=$2; shift 2   # not k/f: s8lib's loops use globals
  for a in A1 A2 A3 A0; do
    arm "$a" || exit 1
    measure "idle-$wk-$a-plain" "$wk" "$wf" 5 20 "$@"
    taskset -c "$CPU_ROUTER" chrt --idle 0 "$S8B_DIR/bin/spin" & SPIN=$!
    sleep 1
    CYC_EVENT=cycles:k INS_EVENT=instructions:k measure "idle-$wk-$a-spin-k" "$wk" "$wf" 5 20 "$@"
    perf stat -C "$CPU_ROUTER" -e cycles:u -x, -- sleep 2 2>&1 >/dev/null | sed "s/^/# spinner user cycles in 2 s ($a): /"
    kill "$SPIN"; wait "$SPIN" 2>/dev/null
  done
done
