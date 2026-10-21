#!/bin/bash
# Runs the S8a scripts in sequence, one output file each:
#   run.sh OUTDIR [TEST...]   (default: every test; t1 twice, PPPoE apart;
#   t4 and t6 twice, the second time with continuous traffic)
set -u
out=$1; shift
mkdir -p "$out"
cd "$(dirname "${BASH_SOURCE[0]}")"
tests=("$@"); [ ${#tests[@]} -gt 0 ] || tests=(t1-modes t1-modes-pppoe t2-admission t3-inv1 t4-retire t4-retire-cont t5-firewall t6-transitions t6-transitions-cont t7-as30)
for t in "${tests[@]}"; do
  case $t in
    t1-modes) VARIANTS="veth bridge vlan" bash t1-modes.sh >"$out/$t.txt" 2>&1 ;;
    t1-modes-pppoe) VARIANTS="pppoe bridge-pppoe" bash t1-modes.sh >"$out/$t.txt" 2>&1 ;;
    *-cont) CONT=1 bash "${t%-cont}.sh" >"$out/$t.txt" 2>&1 ;;
    *) bash "$t.sh" >"$out/$t.txt" 2>&1 ;;
  esac
  echo "$t: $(grep -E '^t1-modes.sh:|^t[0-9]-[a-z0-9]*\.sh:' "$out/$t.txt" | tail -1)"
done
