#!/bin/bash
# q5 with the real NetworkManager machine (on the fixture's host, both of its NICs on
# provider A's segment): the three modes of n2-acd.sh, then a genuine duplicate: provider
# A's namespace takes the address eth1 leased, and NetworkManager must detect it.
set -u
KEY=/root/spikes/s11/nmkey
vmx() { ip netns exec s11n-a ssh -i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@10.211.1.10 "$@"; }
cd "$(dirname "$0")"
vmx 'cat > /root/s11/acd.sh' < n2-acd.sh
echo "== modes default, per-uplink, default-reconnect-same"
vmx 'bash /root/s11/acd.sh'
addr=$(vmx "ip -4 -br addr show eth1 | awk '{print \$3}' | cut -d/ -f1")
echo "== genuine duplicate: provider A takes $addr"
ip -n s11n-a addr add "$addr/32" dev cust
vmx 'nmcli connection down up-b >/dev/null 2>&1; true'
vmx 'MODES=dup bash /root/s11/acd.sh'
ip -n s11n-a addr del "$addr/32" dev cust
vmx 'nmcli connection up up-b >/dev/null 2>&1; ip -4 -br addr show eth1'
