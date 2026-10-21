#!/bin/bash
# S11 final run on one host: run-final.sh OUTDIR SCRIPT... (each "NAME=COMMAND"): runs each
# command in this directory, keeps its output, its exit status and its count of cells
# ("=== " headers), next to the revision and the scripts' hashes.
set -u
out=$1; shift
mkdir -p "$out"; cd "$(dirname "$0")"
{ echo "revision: $(cat REVISION)"; sha256sum *.sh *.py s11-* ../s6-coexistence/s6tool.py ../s6-coexistence/r4lib.sh ../s6-coexistence/s6lib.sh ../s6-coexistence/r3lib.sh ../lib/netns.sh ../lib/peer.py; } > "$out/MANIFEST"
for spec in "$@"; do
  name=${spec%%=*} cmd=${spec#*=}
  OUT=$out/$name bash -c "$cmd" > "$out/$name.txt" 2>&1
  rc=$?
  echo "$name: exit $rc, cells $(grep -c '^=== \|^[0-9:]* == ' "$out/$name.txt"), $(grep -E '^RESULT' "$out/$name.txt" | tail -1)" | tee -a "$out/MANIFEST"
done
