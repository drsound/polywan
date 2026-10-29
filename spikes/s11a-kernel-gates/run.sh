#!/bin/bash
# run.sh HOST NAME [CASE ...]: copy kg.py to HOST (root by SSH key), run it
# there as a transient systemd unit (it survives a dropped SSH session) and
# copy the results back to results/NAME. Environment passed through:
# KG_ITERS (case 1 transactions, default 400), KG_CONTROLS (default 3),
# KG_RATE_TCP and KG_RATE_UDP (short connections per second, default 300 each).
set -eu
host=$1 name=$2; shift 2
here=$(cd "$(dirname "$0")" && pwd)
dir=/root/spikes/s11a-kgates
ssh "root@$host" "mkdir -p $dir/results"
scp -q "$here/kg.py" "root@$host:$dir/kg.py"
env=""
for v in KG_ITERS KG_CONTROLS KG_RATE_TCP KG_RATE_UDP; do
  [ -z "${!v:-}" ] || env="$env -E $v=${!v}"
done
ssh "root@$host" "rm -rf $dir/results/$name; systemd-run --wait --collect --quiet --unit kg-$name $env \
  -p StandardOutput=file:$dir/results/$name.out -p StandardError=file:$dir/results/$name.out \
  python3 $dir/kg.py run $dir/results/$name $*" || true
mkdir -p "$here/results"
scp -qr "root@$host:$dir/results/$name" "$here/results/"
ssh "root@$host" "sha256sum $dir/kg.py" | awk '{print "kg.py sha256 " $1}' > "$here/results/$name/REVISION"
tail -n 30 "$here/results/$name/log.txt"
