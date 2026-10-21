#!/bin/bash
# Gate G0 on the benchmark machine's kernel, every part, one output file
# each (expectations in g0-expected.md):
#   g0-run.sh OUTDIR
# Part 1: S8a's suite (run.sh). Part 2: t3-t6 (t4 and t6 also with
# continuous traffic) with FT_RETIRE=replace (ft_replace instead of the
# table re-creation). Part 3: g0-concurrent.sh. Part 4: t2 and t5 with
# FT_DIAG=ext (production s8ft without the diagnostic set; the slow path
# counted in a separate table). Part 5: t1 with the vlan-pppoe variant.
set -u
out=$1; mkdir -p "$out"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
cd "$here/../s8-flow-offload"
r() { # r NAME ENV... SCRIPT
  local n=$1; shift
  env "$@" >"$out/$n.txt" 2>&1
  echo "$n: $(grep -E '^[a-z0-9-]*\.sh:' "$out/$n.txt" | tail -1)"
}
bash run.sh "$out/part1"
r t3-inv1-replace FT_RETIRE=replace bash t3-inv1.sh
r t4-retire-replace FT_RETIRE=replace bash t4-retire.sh
r t4-retire-cont-replace FT_RETIRE=replace CONT=1 bash t4-retire.sh
r t5-firewall-replace FT_RETIRE=replace bash t5-firewall.sh
r t6-transitions-replace FT_RETIRE=replace bash t6-transitions.sh
r t6-transitions-cont-replace FT_RETIRE=replace CONT=1 bash t6-transitions.sh
r g0-concurrent bash "$here/g0-concurrent.sh"
r t2-admission-nodiag FT_DIAG=ext bash t2-admission.sh
r t5-firewall-nodiag FT_DIAG=ext bash t5-firewall.sh
r t1-modes-vlan-pppoe VARIANTS=vlan-pppoe bash t1-modes.sh
