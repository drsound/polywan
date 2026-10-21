#!/bin/bash
# Q1 saturation check after the harness fixes (pilot review, finding
# 1): arm A1, the plateau step selected by q1-sat.py and the next step, for
# v4 TCP 1 stream upload and reverse and UDP 64 bytes, measured exactly as
# in q1-sweep.sh (5 s warm-up, 10 s window). Compared with the sweep's rows
# by q1-sat.py on this output (forwarded pps at the plateau).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8blib.sh"
revision
trap 's8_down' EXIT
bench_up
tune_report
arm A1 || exit 1
log "== A1 ruleset: $(ruleset_check)"
M=1000000
for r in 1700 2200; do measure "sweep-tcp-1-up-v4-${r}M" tcp 4 5 10 1 $((r * M)); done
for r in 1700 2200; do measure "sweep-tcp-1-R-v4-${r}M" tcp 4 5 10 1 $((r * M)) R; done
for k in 170 220; do measure "sweep-udp-64-v4-${k}k" udp 4 5 10 64 $((k * 1000 * 64 * 8)); done
