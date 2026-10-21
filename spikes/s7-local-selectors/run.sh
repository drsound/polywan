#!/bin/bash
# Runs the given S7 scripts in sequence, one output file each:
#   run.sh OUTDIR t3-binding t4-fallthrough ...
set -u
out=$1; shift
mkdir -p "$out"
cd "$(dirname "${BASH_SOURCE[0]}")"
for t in "$@"; do bash "$t.sh" >"$out/$t.txt" 2>&1; echo "$t: $(tail -1 "$out/$t.txt")"; done
