#!/bin/bash
# S8b Q2: the inbound reverse check's load confirmation and admission smoke
# (production review, round 5), before its blocks.
#   q2-inconfirm.sh CELLFILE   (or CELLS=CELLFILE in the environment)
# Per cell: three A1 runs at the cell's load (the A1 -R reverse sweep's,
# reused as a fixed comparison load: they must pass delivery, router loss
# and endpoint headroom, q2valid.py's production checks), then one A2 run
# that must pass the same checks with every data stream admitted (the
# setup reply of each stream supplying its reply evidence). Each run once,
# no retry: a failure is the answer. Lines in OUT, reasons in OUT.invalid;
# exit status 1 when any run fails.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/q2lib.sh"
OUT=${OUT:-/root/spikes/s8/out/q2/q2-inconfirm.txt}
RAW=$OUT.raw
BASE=10
q2_driver_init "$OUT"
mapfile -t CELLS < <(grep -v '^#' "${1:-$CELLS}" | grep .)
[ "${#CELLS[@]}" -gt 0 ] || { echo "NO-CELLS in ${1:-$CELLS}"; exit 1; }
bad=0
for c in "${CELLS[@]}"; do
  read -r name _ dur warm kind fam args <<<"$c"
  for run in A1-1 A1-2 A1-3 A2-1; do
    label=conf-$name-$run
    q2_arm "${run%-*}" || exit 1
    [ "$(ruleset_check)" = clean ] || { echo "RULESET-NOT-CLEAN $label"; exit 1; }
    # shellcheck disable=SC2086
    q2_run "$RUN/q2line" "$label" "$kind" "$fam" "$warm" "$dur" $args; mrc=$?
    line=$(cat "$RUN/q2line")
    why=$(printf '%s\n' "$line" | python3 "$S8B_DIR/q2valid.py" --dur "$dur" --base "$BASE"); vrc=$?
    [ "$vrc" = 0 ] || why="validator-rc=$vrc $why"
    [ "$mrc" = 0 ] || why="measure-rc=$mrc $why"
    printf '%s\n' "$line" | grep '^label=' >>"$OUT"
    if [ -n "$why" ]; then
      echo "$(date +%FT%T) $why :: $line" >>"$OUT.invalid"; bad=1
      log "$label FAILED ($why)"
    else
      log "$label ok: fwd $(printf '%s\n' "$line" | grep -o ' fwd_pps=[0-9]*' | cut -d= -f2) pps, offl $(printf '%s\n' "$line" | grep -o ' offl_post=[0-9/]*' | cut -d= -f2)"
    fi
  done
done
log "confirmation done (failures: $bad)"
exit "$bad"
