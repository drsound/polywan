#!/bin/bash
# S8b Q2 saturation sweep (Q2 operating plan; the owner added A2's sweep
# on 2026-10-18 for documentation). Per arm (ARMS, default "A1 A2"),
# family and series: stepped target rates, one run per step (5 s warm-up,
# 10 s window, no idle baseline), until the forwarded rate stayed below
# 1.02 x the best before it on two further steps, or the steps end. Every
# observable of the Q2 classifier is in each line; analysed by q2sat.py.
# A step failing an integrity check (q2valid.py --sweep) is repeated once.
# The reverse UDP check's load (download, v4, both sizes) needs A1's
# reverse saturation: the reverse direction costs more per frame on this
# hardware (built-in NIC receive, USB adapter transmit), so the upload's
# load cannot be reused; series udp-64-R and udp-512-R, A1 and v4 only.
#   SERIES: subset of udp-64-up udp-512-up tcp-1-up udp-64-R udp-512-R
#   (default all)
set -u
. "$(dirname "${BASH_SOURCE[0]}")/q2lib.sh"
OUT=${OUT:-/root/spikes/s8/out/q2/q2-sweep.txt}
RAW=$OUT.raw
q2_driver_init "$OUT"
M=1000000
declare -A STEPS=([udp-64-up]="20 40 60 80 100 115 130 150 170 190 210"
                  [udp-512-up]="20 40 60 80 100 115 130 150 170 190 210 230"
                  [tcp-1-up]="100 200 300 400 500 600 700 800 900 1000"
                  [udp-64-R]="20 40 60 80 100 115 130 150 170 190 210" [udp-512-R]="20 40 60 80 100 115 130 150 170 190 210 230")
for arm in ${ARMS:-A1 A2}; do
  q2_arm "$arm"
  [ "$(ruleset_check)" = clean ] || { echo "RULESET-NOT-CLEAN $arm"; exit 1; }
  for f in 4 6; do
    for s in udp-64-up udp-512-up tcp-1-up udp-64-R udp-512-R; do
      [ -z "${SERIES:-}" ] || case " $SERIES " in *" $s "*) ;; *) continue ;; esac
      case $s in *-R) [ "$arm $f" = "A1 4" ] || continue ;; esac
      best=0 flat=0
      for k in ${STEPS[$s]}; do
        for try in 1 2; do
          case $s in
            udp-*) p=${s#udp-}; p=${p%-*}; label="sweep-$arm-$s-v$f-${k}k"
                   BASE=0 q2_run "$RUN/q2line" "$label" udp "$f" 5 10 "$p" $((k * 1000 * p * 8)) 4 $( [ "${s##*-}" = R ] && echo R ) ;;
            tcp-*) label="sweep-$arm-$s-v$f-${k}M"
                   BASE=0 q2_run "$RUN/q2line" "$label" tcp "$f" 5 10 1 $((k * M)) ;;
          esac
          line=$(cat "$RUN/q2line")
          why=$(printf '%s\n' "$line" | python3 "$S8B_DIR/q2valid.py" --dur 10 --sweep)
          [ -z "$why" ] && break
          echo "$(date +%FT%T) $why :: $line" >>"$OUT.invalid"
        done
        printf '%s\n' "$line" | grep '^label=' >>"$OUT"
        fwd=$(printf '%s\n' "$line" | grep -o ' fwd_pps=[0-9]*' | cut -d= -f2)
        log "$label: fwd ${fwd:-?} pps${why:+ INVALID $why}"
        if [ "${fwd:-0}" -lt $(( best * 102 / 100 )) ]; then flat=$((flat + 1)); else flat=0; fi
        [ "${fwd:-0}" -le "$best" ] || best=$fwd
        [ "$flat" -lt 2 ] || break
      done
    done
  done
done
log "sweep done"
