#!/bin/bash
# Q1 chain after the long-TCP/UDP pilot (2026-10-16 night): waits for the
# running pilot, then the runner's functional test (twice: the second must
# skip both blocks), the saturation check, the 16-reverse-stream duration
# check and the churn pilot. Stops at the first failure. Outputs in OUTD.
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/../s8-flow-offload" || exit 1
OUTD=/root/spikes/s8/out
B=../s8b-offload-benchmark
while systemctl is-active -q s8r-q1-blocks; do sleep 30; done
echo "$(date +%T) pilot done"
step() { echo "$(date +%T) start $1"; shift; "$@" || { echo "$(date +%T) FAILED rc=$?"; exit 1; }; }
rm -rf "$OUTD"/q1-smoke.txt*
step smoke env OUT=$OUTD/q1-smoke.txt CELLS=$B/cells/smoke.txt bash $B/q1-blocks.sh > $OUTD/q1-smoke.log 2>&1
step smoke-resume env OUT=$OUTD/q1-smoke.txt CELLS=$B/cells/smoke.txt bash $B/q1-blocks.sh > $OUTD/q1-smoke-resume.log 2>&1
grep -q "block .* done" $OUTD/q1-smoke-resume.log && { echo "RESUME-REPEATED-A-BLOCK"; exit 1; }
[ "$(grep -c '^label=' $OUTD/q1-smoke.txt)" = 8 ] || { echo "SMOKE-LINES-WRONG"; exit 1; }
step confirm bash $B/q1-confirm.sh > $OUTD/q1-confirm.txt 2>&1
step pilot-16r env PILOT=1 OUT=$OUTD/q1-pilot16r.txt CELLS=$B/cells/pilot-16r.txt bash $B/q1-blocks.sh > $OUTD/q1-pilot16r.log 2>&1
step pilot-d env PILOT=1 OUT=$OUTD/q1-pilotd.txt CELLS=$B/cells/pilot-d.txt bash $B/q1-blocks.sh > $OUTD/q1-pilotd.log 2>&1
echo "$(date +%T) all done"
