#!/bin/bash
# Runs the S9 scripts in sequence, one output file each:
#   run.sh OUTDIR [TEST...]   (default: t1 to t8; t8 measures scale only with
#   SCALE=1, t9 only when named)
set -u
out=$1; shift
mkdir -p "$out"
cd "$(dirname "${BASH_SOURCE[0]}")"
tests=("$@"); [ ${#tests[@]} -gt 0 ] || tests=(t1-labels t2-stuck t3-recovery t4-transport t5-provenance t6-controls t7-reset t8-races)
for t in "${tests[@]}"; do
  bash "$t.sh" >"$out/$t.txt" 2>&1
  echo "$t: $(grep -E '^t[0-9]-[a-z0-9]*\.sh:' "$out/$t.txt" | tail -1)"
done
