#!/bin/bash
# S8b Q2 ABBA blocks on the real NICs (Q2 operating plan, Q2-B).
#   q2-blocks.sh CELLFILE   (or CELLS=CELLFILE in the environment)
# CELLFILE: one cell per line, "NAME BLOCKS DUR WARM KIND FAM ARGS..."
# (KIND and ARGS as q2_measure/q2_gen). Each block runs A1 A2 A2 A1, every
# run from the same reset (arm re-applied, conntrack flushed, A2's offload
# objects replaced) with its own idle baseline (10 s, same arm, no traffic,
# right before the generator starts: Q2 plan review, finding 4).
#
# Validity: every run is checked by q2valid.py (integrity, load and
# headroom); an invalid run goes to OUT.invalid with its reasons and is
# repeated (three attempts, then the execution stops). A block counts only
# when its four runs are valid: its lines are then appended to OUT and its
# label to OUT.done, with the revision and the configuration hash of the
# three hosts. Resumable: complete blocks are skipped, an interrupted block
# restarts from its first run; a resume at another revision or with another
# configuration on any host is refused (review finding 10). Raw files of
# every run in OUT.raw/LABEL. The configuration is compared again before
# every block: a change on any host stops the execution.
# After the driver review: a completed block is bound to its cell's
# full definition too (a hash of the cell line: rate, direction, duration,
# warm-up), and counts only when the two arms forwarded the same work:
# the A2 runs' forwarded frame rate within 1% of the A1 runs' (TCP: the
# data direction's frame rate within 1% and the delivered bytes within
# 0.1%, see comparable), else the block is repeated (three attempts, then
# the execution stops).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/q2lib.sh"
OUT=${OUT:-/root/spikes/s8/out/q2/q2-blocks.txt}
RAW=$OUT.raw
BASE=10
REV=$(head -1 "$S8_DIR/REVISION" 2>/dev/null | sed 's/, synced.*//; s/ /_/g')
q2_driver_init "$OUT"
if [ -f "$OUT.done" ] && grep -qv "^$REV $Q2_CONF [0-9a-f]* blk-" "$OUT.done"; then
  echo "RESUME-MISMATCH: $OUT.done was written at another revision or configuration (now $REV $Q2_CONF)"; exit 1
fi
mapfile -t CELLS < <(grep -v '^#' "${1:-$CELLS}" | grep .)
[ "${#CELLS[@]}" -gt 0 ] || { echo "NO-CELLS in ${1:-$CELLS}"; exit 1; }
cellhash() { printf '%s' "$1" | tr -s ' ' | sha256sum | cut -c1-12; }
# a cell whose definition changed under the same name is refused before
# anything runs (driver review 2, finding 8)
for c in "${CELLS[@]}"; do
  read -r n _ <<<"$c"
  if [ -f "$OUT.done" ] && awk -v n="blk-$n-b" -v h="$(cellhash "$c")" 'index($4, n) == 1 && $3 != h { bad = 1 } END { exit !bad }' "$OUT.done"; then
    echo "CELL-CHANGED: $n has completed blocks with another definition"; exit 1
  fi
done
done_label() { [ -f "$OUT.done" ] && grep -qxF "$REV $Q2_CONF $1" "$OUT.done"; }   # $1: CELLHASH LABEL
# comparable PARTFILE KIND: the A2 runs' work against the A1 runs' (q2work.py)
comparable() { python3 "$S8B_DIR/q2work.py" "$1" "$2"; }
block() { # block CELLLINE K
  local name blocks dur warm kind fam args a pos tries why line vrc mrc btry=0 cell
  read -r name blocks dur warm kind fam args <<<"$1"
  cell=$(cellhash "$1")
  local base="blk-$name-b$2"
  done_label "$cell $base" && return
  # a configuration changed during the execution (on any host) stops it
  q2_conf_all >"$OUT.conf.now"
  [ "$(sha256sum "$OUT.conf.now" | cut -c1-12)" = "$Q2_CONF" ] || { echo "CONFIG-CHANGED before $base: diff $OUT.conf $OUT.conf.now"; exit 1; }
  local part=$OUT.part
  while :; do
  : >"$part"; pos=0
  for a in A1 A2 A2 A1; do
    pos=$((pos + 1))
    local label=$base-$pos
    tries=0
    while :; do
      q2_arm "$a" || exit 1
      [ "$(ruleset_check)" = clean ] || { echo "RULESET-NOT-CLEAN $label"; exit 1; }
      # shellcheck disable=SC2086
      q2_run "$RUN/q2line" "$label" "$kind" "$fam" "$warm" "$dur" $args; mrc=$?
      line=$(cat "$RUN/q2line")
      why=$(printf '%s\n' "$line" | python3 "$S8B_DIR/q2valid.py" --dur "$dur" --base "$BASE"); vrc=$?
      [ "$vrc" = 0 ] || why="validator-rc=$vrc $why"
      [ "$mrc" = 0 ] || why="measure-rc=$mrc $why"
      [ -z "$why" ] && break
      echo "$(date +%FT%T) $why :: $line" >>"$OUT.invalid"
      mv "$RAW/$label" "$RAW/$label.invalid-$tries" 2>/dev/null
      tries=$((tries + 1))
      log "$label invalid ($why), attempt $tries"
      [ "$tries" -lt 3 ] || { echo "GIVING-UP $label: $why"; exit 1; }
    done
    printf '%s\n' "$line" | grep '^label=' >>"$part"
  done
  why=$(comparable "$part" "$kind") || why="comparison-failed $why"
  [ -z "$why" ] && break
  { echo "$(date +%FT%T) block $base not comparable ($why):"; cat "$part"; } >>"$OUT.invalid"
  btry=$((btry + 1)); log "$base not comparable ($why), attempt $btry"
  [ "$btry" -lt 3 ] || { echo "GIVING-UP $base: $why"; exit 1; }
  done
  cat "$part" >>"$OUT"; rm -f "$part"
  echo "$REV $Q2_CONF $cell $base" >>"$OUT.done"
  log "block $base done"
}
# BLOCKS: only these block numbers of every cell (default all); for completing a cell
# whose other blocks come from an earlier output. Distinct integers within every
# cell's count, checked before anything runs.
if [ -n "${BLOCKS:-}" ]; then
  [ "$(printf '%s\n' $BLOCKS | sort | uniq -d)" = "" ] || { echo "BLOCKS-DUPLICATE: $BLOCKS"; exit 1; }
  for c in "${CELLS[@]}"; do
    read -r n blocks _ <<<"$c"
    for k in $BLOCKS; do
      [[ $k =~ ^[1-9][0-9]*$ ]] && [ "$k" -le "$blocks" ] || { echo "BLOCKS-OUT-OF-RANGE: $k for $n ($blocks blocks)"; exit 1; }
    done
  done
fi
for c in "${CELLS[@]}"; do
  read -r _ blocks _ <<<"$c"
  for k in ${BLOCKS:-$(seq 1 "$blocks")}; do block "$c" "$k"; done
done
log "all cells done"
