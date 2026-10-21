#!/bin/bash
# S11 q1/q2 with a real NetworkManager: the NM VM (Debian 13, NetworkManager,
# its OpenVPN and openconnect plugins, WireGuard) behind the fixture of
# s11nm-fixture.sh, which must be up. Runs on the fixture's host: the VM is
# driven over SSH through provider A, the observation points are the
# fixture's namespaces (a, b, v; t = after the WireGuard peer's wg0).
#   CELLS="..."  default: every cell below
# Cells: nm-ovpn-{none,20,H}-{pwfirst,vpnfirst}: NM OpenVPN full tunnel;
# nm-ovpn-nd-*: never-default; nm-oc-*: NM openconnect full tunnel;
# nm-ovpn-B: the (B) control on one NM OpenVPN cell; nm-ovpn-ks: H with the
# kill switch (the foreign default refused, the VPN blocked, reported);
# nm-wg-auto-{none,20}: NM WireGuard in its default (automatic) mode;
# nm-wg-explicit-{H,ks}: the profile the printed nmcli command produces,
# declared as an overlay.
set -u
P=s11n RUN=/run/s11n
. "$(dirname "$0")/s11lib.sh"
OBS_POINTS="a b v w"
SNAPDIR=${SNAPDIR:-$OUT/snapshots}
VM=10.211.1.10
KEY=/root/spikes/s11/nmkey
VMDIR=/root/s11/spikes/s11-vpn-coexistence
export S11_ARRIVAL="10.211.1.10=a,10.211.2.10=b,2001:db8:211:1:be24:11ff:fe51:1201=a,2001:db8:211:2:be24:11ff:fe51:1202=b"
V6A=2001:db8:211:1:be24:11ff:fe51:1201 V6B=2001:db8:211:2:be24:11ff:fe51:1202
vmx() { ip netns exec "$P-a" ssh -i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 root@$VM "$@"; }
vml() { vmx "cd $VMDIR && . ./s11nmlib.sh && $*"; }   # a command with the VM's helpers
header() {
  echo "######## $(basename "$0") (S11, NetworkManager VM) $(date -u +%FT%TZ)"
  echo "# VM: $(vmx 'uname -r; NetworkManager --version; dpkg-query -W -f="\${Package} \${Version}\n" network-manager-openvpn network-manager-openconnect openvpn openconnect wireguard-tools systemd' | tr '\n' ' ')"
  echo "# fixture host: kernel $(uname -r); revision: $(cat "$S11_DIR/REVISION" 2>/dev/null)"
}

vm_setup() { # tree, PKI and profiles on the VM (idempotent)
  tar cf - -C "$S11_DIR/.." lib s6-coexistence s11-vpn-coexistence | vmx 'mkdir -p /root/s11/spikes && tar xf - -C /root/s11/spikes'
  tar cf - -C "$RUN/pki" ca.crt client.crt client.key tc.key server.crt | vmx 'mkdir -p /root/s11/pki && tar xf - -C /root/s11/pki && chmod 600 /root/s11/pki/*.key'
  vmx 'cat > /root/s11/s11.ovpn' <<'EOF'
client
dev tun
proto udp
remote 198.18.7.2 1194
nobind
ca /root/s11/pki/ca.crt
cert /root/s11/pki/client.crt
key /root/s11/pki/client.key
tls-crypt /root/s11/pki/tc.key
remote-cert-tls server
verb 3
EOF
  vmx 'pkill -f "[p]eer.py serve"' || true    # two commands: one command line holding both would match itself
  vmx 'setsid python3 /root/s11/spikes/lib/peer.py serve </dev/null >/dev/null 2>&1 &'
  vmx 'sleep 0.5; ss -ltn | grep -q ":7 "' || echo "  peer server on the VM: not listening"
  vmx 'for c in s11ovpn s11ovpn-nd s11oc s11wg; do nmcli connection delete $c >/dev/null 2>&1; done
    nmcli connection import type openvpn file /root/s11/s11.ovpn >/dev/null && nmcli connection modify s11 connection.id s11ovpn connection.autoconnect no
    nmcli connection import type openvpn file /root/s11/s11.ovpn >/dev/null && nmcli connection modify s11 connection.id s11ovpn-nd connection.autoconnect no ipv4.never-default yes ipv6.never-default yes
    nmcli -t -f NAME,TYPE connection show | grep -E "^s11"'
  # openconnect: the profile; the cookie is fetched per activation (oc_up).
  local pin
  pin=$(openssl x509 -in "$RUN/pki/server.crt" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)
  vmx "nmcli connection add type vpn vpn-type openconnect con-name s11oc connection.autoconnect no vpn.data 'gateway=198.18.7.2,protocol=anyconnect,cookie-flags=2' >/dev/null && echo s11oc added; echo 'pin-sha256:$pin' > /root/s11/oc.pin"
}

# ------------------------------------------------------------------ VPNs
vpn_up() { # vpn_up CFG
  case $1 in
    nm-ovpn) vmx 'nmcli -w 30 connection up s11ovpn' ;;
    nm-ovpn-nd) vmx 'nmcli -w 30 connection up s11ovpn-nd' ;;
    nm-oc) # a fresh cookie per activation, stored in the profile (agent-less activation)
      vmx 'pin=$(cat /root/s11/oc.pin); eval "$(echo s11pass | openconnect --authenticate --user=s11 --passwd-on-stdin --servercert "$pin" https://198.18.7.2/ 2>/dev/null)"
             nmcli connection modify s11oc vpn.data "gateway=198.18.7.2,protocol=anyconnect,cookie-flags=0,gateway-flags=0,gwcert-flags=0"
             nmcli connection modify s11oc vpn.secrets "cookie=$COOKIE,gateway=$HOST,gwcert=$FINGERPRINT"
             nmcli -w 30 connection up s11oc' ;;
    nm-wg-auto|nm-wg-explicit) vmx 'nmcli -w 30 connection up s11wg' ;;
  esac
}
vpn_down() {
  case $1 in
    nm-ovpn) vmx 'nmcli connection down s11ovpn' ;;
    nm-ovpn-nd) vmx 'nmcli connection down s11ovpn-nd' ;;
    nm-oc) vmx 'nmcli connection down s11oc' ;;
    nm-wg-*) vmx 'nmcli connection down s11wg' ;;
  esac >/dev/null 2>&1
  sleep 2
}
vpn_dev() { vmx "ip -o link | awk -F': ' '/: (tun|vpn|wg)[0-9a-z]*[:@]/{print \$2}' | sed 's/@.*//' | head -1"; }

# WireGuard: wgsrv's interface and the NM profile (imported from a wg-quick file: automatic mode).
wg_server_up() {
  [ -f "$RUN/wg/s.key" ] && return 0
  mkdir -p "$RUN/wg" && chmod 700 "$RUN/wg"
  (umask 077; wg genkey > "$RUN/wg/r.key"; wg pubkey < "$RUN/wg/r.key" > "$RUN/wg/r.pub"; wg genkey > "$RUN/wg/s.key"; wg pubkey < "$RUN/wg/s.key" > "$RUN/wg/s.pub")
  ip -n "$P-w" link add wg0 type wireguard
  nsp w wg set wg0 listen-port 51820 private-key "$RUN/wg/s.key" peer "$(cat "$RUN/wg/r.pub")" allowed-ips 10.200.0.2/32,fd00:200::2/128
  ip -n "$P-w" addr add 10.200.0.1/24 dev wg0; ip -n "$P-w" addr add fd00:200::1/64 dev wg0
  ip -n "$P-w" link set wg0 up
  obs_nft 'iifname != "wg0" return' | nsp w nft -f -
}
wg_profile() { # wg_profile auto|explicit: (re)creates the NM profile s11wg
  vmx "nmcli connection delete s11wg >/dev/null 2>&1; cat > /root/s11/wg0.conf <<EOF
[Interface]
PrivateKey = $(cat "$RUN/wg/r.key")
Address = 10.200.0.2/24, fd00:200::2/64
ListenPort = 51821

[Peer]
PublicKey = $(cat "$RUN/wg/s.pub")
Endpoint = 198.18.4.2:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 1
EOF
chmod 600 /root/s11/wg0.conf; nmcli connection import type wireguard file /root/s11/wg0.conf >/dev/null && nmcli connection modify wg0 connection.id s11wg connection.autoconnect no"
  if [ "$1" = explicit ]; then
    # The command PolyWAN would print for a NetworkManager WireGuard profile in automatic mode:
    REMEDY="nmcli connection modify s11wg wireguard.fwmark 0xca6c wireguard.ip4-auto-default-route no wireguard.ip6-auto-default-route no ipv4.route-table 51820 ipv6.route-table 51820"
    echo "  remedy printed: $REMEDY"
    vmx "$REMEDY"
  fi
  vmx "nmcli -t -f wireguard.fwmark,wireguard.ip4-auto-default-route,wireguard.ip6-auto-default-route,ipv4.route-table,ipv6.route-table,wireguard.peer-routes connection show s11wg" | tr '\n' ' '; echo
}

# --------------------------------------------------------------- checks
keepcheck() { # keepcheck LABEL EXPECTATION FILE: flows and observation sets of one check, kept
  python3 -c 'import json,sys,os
d={"label": sys.argv[1], "expectation": sys.argv[2], "flows": json.load(open(sys.argv[3])),
   "observations": {p: json.load(open(os.path.join(sys.argv[4], p + ".json"))) for p in "abvtx" if os.path.exists(os.path.join(sys.argv[4], p + ".json"))}}
json.dump(d, open(sys.argv[5], "w"))' "$1" "$2" "$RUN/flows.json" "$RUN/obs" "$3" 2>/dev/null
}
nm_expect() { # nm_expect LABEL EXPECTATION [s6tool flows arguments]: flows from the VM
  local l=$1 e=$2; shift 2
  obs_flush
  vmx "python3 /root/s11/spikes/s6-coexistence/s6tool.py flows $* --state /root/s11/ports --tag ${l// /_}" > "$RUN/flows.json"
  sleep 0.3
  obs_dump "$RUN/obs"; echo '{"out": [], "in": [], "any": []}' > "$RUN/obs/x.json"   # no leak sink here
  CHECKNO=$((${CHECKNO:-0} + 1))
  local keep="$SNAPDIR/$CASE/checks"; mkdir -p "$keep"
  keepcheck "$l" "$e" "$keep/$(printf %03d $CHECKNO).json"
  if python3 "$S11_DIR/s11check.py" "$l" "$e" "$RUN/flows.json" "$RUN/obs" | sed 's/^/  /'; [ "${PIPESTATUS[0]}" -eq 0 ]; then
    case $e in obs*) OBSERVED=$((OBSERVED + 1)) ;; *) PASSES=$((PASSES + 1)) ;; esac
  else FAILS=$((FAILS + 1)); fi
}
inbound() { # inbound LABEL: connections from inet to both VM addresses, both families, answered where they arrived
  obs_flush
  nsi $S6TOOL flows 10.211.1.10 10.211.2.10 $V6A $V6B --pool in --port 7 --state "$RUN/ports-in" --tag "$1" > "$RUN/flows.json"
  sleep 0.3; obs_dump "$RUN/obs"; echo '{"out": [], "in": [], "any": []}' > "$RUN/obs/x.json"
  CHECKNO=$((${CHECKNO:-0} + 1)); mkdir -p "$SNAPDIR/$CASE/checks"; keepcheck "$1" "ok via=arrival" "$SNAPDIR/$CASE/checks/$(printf %03d $CHECKNO).json"
  if python3 "$S11_DIR/s11check.py" "$1" "ok via=arrival" "$RUN/flows.json" "$RUN/obs" | sed 's/^/  /'; [ "${PIPESTATUS[0]}" -eq 0 ]; then
    PASSES=$((PASSES + 1)); else FAILS=$((FAILS + 1)); fi
}
vm_main() { vmx "ip -4 route show default | sed 's/proto [a-z]* //' | tr '\n' ';'; echo -n ' | '; ip -6 route show default | sed 's/proto [a-z]* //; s/pref medium//' | tr '\n' ';'"; }
vm_rules() { vmx "ip -4 rule | grep -vE '^(0|3276[67]):' | grep -v 'proto 249' | tr '\n' ';'"; }
dns_where() { # dns_where LABEL: resolved's query for a name, and where the query went
  obs_reset
  local r; r=$(vmx 'resolvectl flush-caches; resolvectl query s11.test 2>&1 | head -1')
  echo "  OBS [$1 DNS] resolvectl: $r; queries seen at: $(dns_seen) (v = through the tunnel); per-link: $(vmx "resolvectl dns | tr '\n' ';'")"
  OBSERVED=$((OBSERVED + 1))
}

cell() { # cell CFG ARM ORDER [KS]
  local cfg=$1 arm=$2 order=$3 ks=${4:-}
  CASE="$cfg/$arm-$order${ks:+-$ks}"
  echo
  echo "=== $CASE"
  vml "vm_fd_stop; vm_pw_stop; vm_h_remove; vm_ks_remove; ip rule del pref 1101 2>/dev/null; true" >/dev/null 2>&1
  vml "vm_snap /root/s11/snap/$CASE/before" >/dev/null
  echo "  main before: $(vm_main)"
  start_pw() {
    case $arm in
      20) vml vm_pw_start | sed 's/^/  /' ;;
      H|B) if [ "$ks" = nooif ]; then vml "NOMAINOIF=1 vm_h_install"; else vml vm_h_install; fi
           [ "$cfg" = nm-wg-explicit ] && vml "FD_OVERLAYS=wg0; h_overlay" && vmx "nft -f - <<EOF
table inet s11path {
  chain post {
    type filter hook postrouting priority -140; policy accept;
    meta mark & $CLASS == $(enc 0x40) return
    meta mark & 0x00ffffff == 0xca6c return
    oifname \"wg0\" ct direction original ct mark & $MASK == 0 ct mark set ct mark & $NOTMASK | $(enc 3) meta mark set meta mark & $NOTMASK | $(enc 3)
  }
}
EOF"
           [ "$ks" = ks ] && vml vm_ks_install
           vml "FD_OVERLAYS=$([ "$cfg" = nm-wg-explicit ] && echo wg0) vm_fd_start $([ "$arm" = B ] && echo B || echo A) $([ "$ks" = ks ] && echo --killswitch)" ;;
    esac
  }
  [ "$arm" != none ] && [ "$order" = pwfirst ] && start_pw
  local up; up=$(vpn_up "$cfg" 2>&1 | tail -1)
  echo "  vpn up: $up"
  if ! echo "$up" | grep -q 'successfully activated'; then
    if [ "$ks" = ks ]; then note "$CASE VPN under the kill switch" "not activated: $up; rejected $(vml vm_ks_rejected)"
    else inconclusive "$CASE VPN up" "$up"; fi
  fi
  [ "$arm" != none ] && [ "$order" = vpnfirst ] && start_pw
  sleep 3
  local dev; dev=$(vpn_dev)
  echo "  main up: $(vm_main)"
  echo "  foreign rules (not PolyWAN's): $(vm_rules)"
  note "$CASE device" "${dev:--} $(vmx "ip -d link show ${dev:-none} 2>/dev/null | sed -n 3p | awk '{print \$1, \$2}'")"
  [ "$arm" = 20 ] && note "$CASE polywan" "$(vml vm_pw_status | grep -iE 'ipv4|ipv6' | tr -s ' ' | tr '\n' ';' | cut -c1-500)"
  [ "$arm" != none ] && [ "$arm" != 20 ] && note "$CASE route manager" "$(vmx "tr '\n' ';' < /run/s11vm/fd.log" | cut -c1-500)"
  vml "vm_snap /root/s11/snap/$CASE/up" >/dev/null
  obs_reset
  # Expectation of an unmatched new flow per family.
  local w4 w6
  case $cfg/$arm in
    nm-ovpn/none|nm-oc/none|nm-ovpn/H|nm-oc/H) w4="ok via=v" w6="ok via=v" ;;
    nm-ovpn/B) w4="ok via=v" w6="ok via=v" ;;
    nm-ovpn/20|nm-oc/20) w4="obs via=a|b" w6="obs via=a|b" ;;     # PH-1's prediction
    nm-ovpn-nd/*) w4="ok via=uplink" w6="ok via=uplink" ;;
    nm-wg-auto/none) w4="ok via=t" w6="ok via=t" ;;
    nm-wg-auto/20) w4="obs via=a|b|t" w6="obs via=a|b|t" ;;        # PH-2's prediction: a|b
    nm-wg-explicit/*) w4="ok via=t" w6="ok via=t" ;;
  esac
  if [ "$ks" = ks ] && [ "$cfg" != nm-wg-explicit ]; then w4="fail via=-" w6="fail via=-"; fi
  # N1 negative: without B + 577 NetworkManager omits the host route and the transport enters its own tunnel.
  if [ "$ks" = nooif ]; then w4="obs" w6="obs"; fi
  nm_expect "$CASE v4" "$w4" 198.18.100.10
  nm_expect "$CASE v6" "$w6" 2001:db8:100::10
  local k=ovpn; case $cfg in nm-oc) k=oc ;; nm-wg-*) k=wg ;; esac
  local tw="a=$(cnt a $k) b=$(cnt b $k) v=$(cnt v $k)"
  note "$CASE transport ($k, during the flows)" "$tw"
  if [ "$ks" = nooif ]; then
    note "$CASE N1 negative: transport without B + 577" "$tw; host route to the server: $(vmx "ip -4 route show 198.18.7.2/32 | head -1")"
  elif [ -z "$ks" ] || [ "$cfg" = nm-wg-explicit ]; then
    if [[ "$w4 $w6" == *via=v* || "$w4 $w6" == *via=t* ]]; then
      assert_re "$CASE transport on an uplink, never in a tunnel" "$tw" "(a=[1-9][0-9]* b=[0-9]+|a=[0-9]+ b=[1-9][0-9]*) v=0"
    else
      assert_re "$CASE transport never in a tunnel (nothing routed into it)" "$tw" " v=0$"
    fi
  fi
  dns_where "$CASE"
  if [ "$arm" != none ]; then
    inbound "$CASE inbound to both uplink addresses"
    # Under the kill switch, traffic bound to an uplink address is not authorised (no policy label).
    local wb="ok via=a" wb6="ok via=b"; [ "$ks" = ks ] && wb="fail via=-" wb6="fail via=-"
    nm_expect "$CASE bound to a" "$wb" 198.18.100.10 --src 10.211.1.10
    nm_expect "$CASE bound to b6" "$wb6" 2001:db8:100::10 --src $V6B
  fi
  [ "$ks" = ks ] && note "$CASE kill switch" "rejected $(vml vm_ks_rejected)"
  vpn_down "$cfg"
  echo "  main down: $(vm_main)"
  [ "$arm" = H ] || [ "$arm" = B ] && assert_eq "$CASE foreign table empty after the VPN stopped" "$(vmx "ip -4 route show table 1200 | wc -l; ip -6 route show table 1200 | wc -l" | tr '\n' ' ')" "0 0 "
  vml "vm_snap /root/s11/snap/$CASE/down; vm_fd_stop; vm_pw_stop; vm_h_remove; vm_ks_remove; nft delete table inet s11path 2>/dev/null; true" >/dev/null 2>&1
  echo "  fixture egress: $(bash "$S11_DIR/s11nm-fixture.sh" check 2>/dev/null)"
}

# nm-wg-convert: the automatic profile active first, then the printed command applied to it and
# the profile reactivated: its rules must go, the derivation must accept the result, traffic
# must use the overlay, also under the kill switch.
convert_cell() {
  CASE="nm-wg-convert/H"; echo; echo "=== $CASE"
  vml "vm_fd_stop; vm_pw_stop; vm_h_remove; vm_ks_remove; true" >/dev/null 2>&1
  wg_profile auto >/dev/null
  vpn_up nm-wg-auto | tail -1 | sed 's/^/  automatic profile: /'
  local before; before=$(vmx "ip -4 rule | grep -vE '^(0|3276[67]):' | grep -v 'proto 249' | tr '\n' ';'")
  echo "  rules of the automatic profile: $before"
  REMEDY="nmcli connection modify s11wg wireguard.fwmark 0xca6c wireguard.ip4-auto-default-route no wireguard.ip6-auto-default-route no ipv4.route-table 51820 ipv6.route-table 51820"
  echo "  remedy printed and applied: $REMEDY"
  vmx "$REMEDY && nmcli -w 30 connection up s11wg" | tail -1 | sed 's/^/  reactivation: /'
  sleep 2
  assert_eq "$CASE the automatic profile's rules are gone" "$(vmx "ip -4 rule | grep -vE '^(0|3276[67]):' | grep -v 'proto 249' | wc -l")" 0
  assert_eq "$CASE the overlay's shape: fwmark 0xca6c, default in table 51820" "$(vmx "wg show wg0 fwmark; ip -4 route show table 51820 default | awk '{print \$1, \$3}'" | tr '\n' ' ')" "0xca6c default wg0 "
  vml "vm_h_install; FD_OVERLAYS=wg0; h_overlay" >/dev/null
  vmx "nft -f - <<EOF
table inet s11path {
  chain post {
    type filter hook postrouting priority -140; policy accept;
    meta mark & $CLASS == $(enc 0x40) return
    meta mark & 0x00ffffff == 0xca6c return
    oifname \"wg0\" ct direction original ct mark & $MASK == 0 ct mark set ct mark & $NOTMASK | $(enc 3) meta mark set meta mark & $NOTMASK | $(enc 3)
  }
}
EOF"
  vml "FD_OVERLAYS=wg0 vm_fd_start A"
  obs_reset
  nm_expect "$CASE v4 through the converted overlay" "ok via=t" 198.18.100.10
  nm_expect "$CASE v6 through the converted overlay" "ok via=t" 2001:db8:100::10
  assert_re "$CASE WireGuard's transport on an uplink" "a=$(cnt a wg) b=$(cnt b wg)" "(a=[1-9]|b=[1-9])"
  vml vm_ks_install
  nm_expect "$CASE under the kill switch: v4 through the overlay" "ok via=t" 198.18.100.10
  note "$CASE kill switch" "rejected $(vml vm_ks_rejected)"
  vpn_down nm-wg-explicit
  vml "vm_fd_stop; vm_h_remove; vm_ks_remove; nft delete table inet s11path 2>/dev/null; true" >/dev/null 2>&1
}
header
vmx 'systemctl is-active qemu-guest-agent' | sed 's/^/# guest agent: /'
vm_setup
wg_server_up
CELLS=${CELLS:-"nm-ovpn:none:- nm-ovpn:20:pwfirst nm-ovpn:20:vpnfirst nm-ovpn:H:pwfirst nm-ovpn:H:vpnfirst nm-ovpn:B:pwfirst nm-ovpn:H:pwfirst:ks nm-ovpn:H:pwfirst:nooif
  nm-ovpn-nd:none:- nm-ovpn-nd:20:pwfirst nm-ovpn-nd:H:pwfirst
  nm-oc:none:- nm-oc:20:pwfirst nm-oc:20:vpnfirst nm-oc:H:pwfirst nm-oc:H:vpnfirst
  nm-wg-auto:none:- nm-wg-auto:20:pwfirst nm-wg-auto:20:vpnfirst
  nm-wg-explicit:H:pwfirst nm-wg-explicit:H:vpnfirst nm-wg-explicit:H:pwfirst:ks"}
CONVERT=${CONVERT:-1}
for c in $CELLS; do
  IFS=: read -r cfg arm order ks <<< "$c"
  case $cfg in nm-wg-auto) wg_profile auto ;; nm-wg-explicit) wg_profile explicit ;; esac
  cell "$cfg" "$arm" "$order" "$ks"
done
[ "$CONVERT" = 1 ] && convert_cell
# The VM's snapshots, kept with the results.
mkdir -p "$SNAPDIR/vm"; vmx 'tar cf - -C /root/s11 snap 2>/dev/null' | tar xf - -C "$SNAPDIR/vm" 2>/dev/null
vmx 'journalctl -u NetworkManager --since -3h --no-pager' > "$SNAPDIR/vm/NetworkManager.log" 2>/dev/null
summary
