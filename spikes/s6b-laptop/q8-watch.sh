#!/bin/bash
# S6b q8, watch part: NetworkManager's signals as the desktop user would get
# them (gdbus monitor uses match rules, no privilege), timestamped with the
# monotonic clock like the recorder, into $OUTD/current/q8-watch.txt.
#   q8-watch.sh start USER | stop
# The user cannot write under /root: the watch writes to /run/s6b and stop
# moves the file into the run's directory.
. "$(dirname "$0")/s6blib.sh"
case $1 in
start)
  systemctl stop s6b-q8watch 2>/dev/null
  mkdir -p /run/s6b; rm -f /run/s6b/q8-watch.txt; install -o "$2" -m 644 /dev/null /run/s6b/q8-watch.txt
  systemd-run --unit s6b-q8watch --collect --quiet --uid "$2" sh -c \
    "gdbus monitor --system --dest org.freedesktop.NetworkManager | python3 -u -c 'import sys,time
for l in sys.stdin: print(\"%.6f %s\" % (time.clock_gettime(time.CLOCK_MONOTONIC), l.rstrip()), flush=True)' >> /run/s6b/q8-watch.txt" ;;
stop) systemctl stop s6b-q8watch 2>/dev/null; cat /run/s6b/q8-watch.txt >>"$OUTD/current/q8-watch.txt" 2>/dev/null; rm -f /run/s6b/q8-watch.txt; true ;;
esac
