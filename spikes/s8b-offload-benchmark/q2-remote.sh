#!/bin/bash
# S8b Q2: run one q2lib.sh function on this host.
#   q2-remote.sh ROLE FUNCTION [ARGS...]   (ROLE router|uplink|client)
# On the generator hosts the shell may use every CPU (s8blib.sh restricts
# it to the Pi's 0, 1 and 3); the generators are pinned by their own calls.
set -u
ROLE=$1; shift
. "$(dirname "${BASH_SOURCE[0]}")/q2lib.sh"
[ "$ROLE" = router ] || taskset -pc "0-$(( $(nproc --all) - 1 ))" $$ >/dev/null
"$@"
