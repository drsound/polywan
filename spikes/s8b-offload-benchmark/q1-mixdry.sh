#!/bin/bash
# Q1 dry run of the mix (d) and the short connections (c) (run budget item
# 6, not covered by q1-dry.sh): one run per arm with the aligned window,
# for the exchange accounting, the long-flow byte check and the per-run
# time. The literal mix: long flows carrying 80% of the payload bytes
# beside s8bconn at 100 connections/s (4 exchanges of 2 KB each way:
# 13.1 Mbit/s, so 52.4 Mbit/s of long flows), upload and download.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8blib.sh"
revision
trap 's8_down' EXIT
bench_up
tune_report
log "== CPU 2 with no traffic (10 s)"
perf stat -C "$CPU_ROUTER" -e cycles,instructions -x, -- sleep 10 2>&1 >/dev/null | sed 's/^/# /'
for a in A0 A1 A2 A3; do
  arm "$a" || exit 1
  log "== $a ruleset: $(ruleset_check)"
  t=$SECONDS; measure "mixdry-conn" conn 4 5 20 100 2048; log "run time $((SECONDS - t)) s"
  measure "mixdry-mix-up" mix 4 5 20 4 52428800 100 2048
  measure "mixdry-mix-R" mix 4 5 20 4 52428800 100 2048 R
  measure "mixdry-mix-R6" mix 6 5 20 4 52428800 100 2048 R
done
