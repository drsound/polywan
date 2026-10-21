#!/bin/bash
# Q1 ABBA blocks (S8b plan, Q1 statistics; run budget items 1-2).
#   q1-blocks.sh CELLFILE   (or CELLS=CELLFILE in the environment)
# CELLFILE: one cell per line, "NAME BLOCKS DUR WARM KIND FAM ARGS..."
# (KIND and ARGS as measure/gen_start). Each block runs A1 A2 A2 A1, every
# run from the same reset (arm re-applied, conntrack flushed, A2's sets
# replaced). Lines whose NAME starts with "ab:" run A0 A3 A3 A0 instead
# (attribution groups). PILOT=1 interleaves the lines pairwise block by
# block (line 1 block 1, line 2 block 1, line 1 block 2, ...; the order
# within a pair alternating), for the 20/60 s duration pilot. AB_AFTER
# (e.g. "3 6 9"): after those blocks of every A1/A2 cell, one A0/A3 group
# of the same cell (labels blk-NAME-ab-bK), adjacent, never inside a block.
#
# Validity (pilot review): every run is checked by s8bvalid.py; an
# invalid run goes to OUT.invalid with its reasons and is repeated (three
# attempts, then the execution stops). A block counts only when its four
# runs are valid: its lines are then appended to OUT and its label to
# OUT.done, with the revision. Resumable: complete blocks are skipped, an
# interrupted block restarts from its first run; a resume at another
# revision is refused. Raw files of every run in OUT.raw/LABEL. Cells of
# kind conn and mix also get an idle line per block: CPU 2's cycles over
# 5 s without traffic after A1 is applied (the background, not subtracted).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/s8blib.sh"
OUT=${OUT:-/root/spikes/s8/out/q1-blocks.txt}
RAW=$OUT.raw
REV=$(head -1 "$S8_DIR/REVISION" 2>/dev/null | sed 's/, synced.*//; s/ /_/g')
revision
trap 's8_down' EXIT
if [ -f "$OUT.done" ] && grep -qv "^$REV " "$OUT.done"; then
  echo "REVISION-MISMATCH: $OUT.done was written at another revision (now $REV)"; exit 1
fi
bench_up
tune_report
mapfile -t CELLS < <(grep -v '^#' "${1:-$CELLS}" | grep .)
[ "${#CELLS[@]}" -gt 0 ] || { echo "NO-CELLS in ${1:-$CELLS}"; exit 1; }
done_label() { [ -f "$OUT.done" ] && grep -qxF "$REV $1" "$OUT.done"; }
block() { # block CELLLINE K
  local name blocks dur warm kind fam args a pos=0 order tries why line mrc vrc
  read -r name blocks dur warm kind fam args <<<"$1"
  case $name in ab:*) order="A0 A3 A3 A0" ;; *) order="A1 A2 A2 A1" ;; esac
  local base="blk-${name#ab:}-$( [ "${name#ab:}" = "$name" ] || echo ab-)b$2"
  done_label "$base" && return
  local part=$OUT.part; : >"$part"
  for a in $order; do
    pos=$((pos + 1))
    local label=$base-$pos
    tries=0
    while :; do
      arm "$a" || exit 1
      [ "$(ruleset_check)" = clean ] || { echo "RULESET-NOT-CLEAN $label"; exit 1; }
      if [ "$pos" = 1 ] && [ "$tries" = 0 ] && { [ "$kind" = conn ] || [ "$kind" = mix ]; }; then
        sleep 5
        echo "idle label=$base arm=$a cycles5=$(perf stat -C "$CPU_ROUTER" -e cycles -x, -- sleep 5 2>&1 >/dev/null | cut -d, -f1)" >>"$part"
      fi
      # shellcheck disable=SC2086
      line=$(measure "$label" "$kind" "$fam" "$warm" "$dur" $args); mrc=$?
      why=$(printf '%s\n' "$line" | python3 "$S8B_DIR/s8bvalid.py" --dur "$dur"); vrc=$?
      [ "$mrc" = 0 ] || why="measure-rc=$mrc $why"
      [ "$vrc" = 0 ] || why="validator-rc=$vrc $why"
      [ -z "$why" ] && break
      echo "$(date +%FT%T) $why :: $line" >>"$OUT.invalid"
      mv "$RAW/$label" "$RAW/$label.invalid-$tries" 2>/dev/null
      tries=$((tries + 1))
      [ "$tries" -lt 3 ] || { echo "GIVING-UP $label: $why"; exit 1; }
    done
    printf '%s\n' "$line" | grep '^label=' >>"$part"
  done
  cat "$part" >>"$OUT"; rm -f "$part"
  echo "$REV $base" >>"$OUT.done"
  log "block $base done"
}
if [ "${PILOT:-0}" = 1 ]; then
  for ((i = 0; i < ${#CELLS[@]}; i += 2)); do
    read -r _ blocks _ <<<"${CELLS[$i]}"
    for k in $(seq 1 "$blocks"); do
      if [ $((k % 2)) = 1 ]; then block "${CELLS[$i]}" "$k"; block "${CELLS[$((i + 1))]}" "$k"
      else block "${CELLS[$((i + 1))]}" "$k"; block "${CELLS[$i]}" "$k"; fi
    done
  done
else
  for c in "${CELLS[@]}"; do
    read -r _ blocks _ <<<"$c"
    for k in $(seq 1 "$blocks"); do
      block "$c" "$k"
      case " ${AB_AFTER:-} " in *" $k "*) [ "${c#ab:}" = "$c" ] && block "ab:$c" "$k" ;; esac
    done
  done
fi
