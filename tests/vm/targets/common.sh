# Shared provisioning steps of the vm test level's targets (SPEC.md §14.1
# item 3), sourced by each target's provision.sh, which runs once as root
# inside a machine just installed from its distribution's official ISO,
# with temporary internet access; the machine is then stopped and its
# disk-only snapshot taken (pkg8-design.md, O7).
#
# Every machine has the same management NIC (MAC MGMT_MAC, 10.98.0.2/24,
# no gateway, no DNS: no case ever reaches a network outside the machine)
# and four NIC pairs, one per uplink A, B, C and the downlink, each pair on
# its own VLAN of the host's internal bridge (the topology moves the peer
# side into a provider or client namespace).

MGMT_MAC=bc:24:11:f8:0a:02
MGMT_ADDR=10.98.0.2/24
COLLECTOR=10.98.0.1
# The peer side of each pair (provider A, B, C, the LAN client): moved into
# its namespace by the fixture, never managed by the machine's own network
# manager. The router side of each pair (…:01) is a line the machine's
# manager configures, as its users would (pkg8-design.md, D5 change).
PEER_MACS="bc:24:11:f8:0b:02 bc:24:11:f8:0c:02 bc:24:11:f8:0d:02 bc:24:11:f8:0e:02"

# cloud-init's first boot may still be installing or upgrading packages:
# wait for it, and let the package managers wait for each other's lock.
first_boot_done() {
  cloud-init status --wait >/dev/null 2>&1 || true
  # A refresh of a provisioned machine (no DNS on management): a resolver
  # for the provisioning only; the target's own configuration replaces it.
  if [ ! -L /etc/resolv.conf ] && ! grep -qs '^nameserver' /etc/resolv.conf; then
    echo 'nameserver 8.8.8.8' > /etc/resolv.conf
  fi
  # Likewise a default route through the driving host, gone at the reboot
  # that ends provisioning.
  ip route show default | grep -q . || ip route add default via "$COLLECTOR"
  [ -d /etc/apt/apt.conf.d ] && printf 'DPkg::Lock::Timeout "600";\n' > /etc/apt/apt.conf.d/50-polywan-vmlevel
  return 0
}

# The driver logs in as root with the key cloud-init gave the first user.
root_login() {
  install -d -m 0700 /root/.ssh
  cat /home/*/.ssh/authorized_keys | sort -u > /root/.ssh/authorized_keys
  chmod 0600 /root/.ssh/authorized_keys
  printf 'PermitRootLogin prohibit-password\n' > /etc/ssh/sshd_config.d/50-polywan-vmlevel.conf
}

# Two test users with lingering user managers (launcher and application
# cases need a user manager; two users for the per-user listings).
test_users() {
  for u in alice bob; do
    id "$u" >/dev/null 2>&1 || useradd -m -s /bin/bash "$u"
    loginctl enable-linger "$u"
  done
}

# Journals of every boot kept on disk (collected before every rollback).
persistent_journal() {
  install -d -m 2755 -g systemd-journal /var/log/journal
  install -d /etc/systemd/journald.conf.d
  printf '[Journal]\nStorage=persistent\n' > /etc/systemd/journald.conf.d/50-polywan-vmlevel.conf
}

# Kernel messages over UDP to the collector on the driving host, best
# effort (pre-SSH diagnostics): Linux 6.1's netconsole selects its device
# by name only, so a unit resolves the management NIC's MAC first.
netconsole_loader() {
  cat > /usr/local/sbin/polywan-netconsole <<EON
#!/bin/sh
# Loads netconsole on the management NIC (by MAC, whatever its name).
for i in \$(seq 30); do
  dev=\$(ip -o link | awk -F': ' 'tolower(\$0) ~ /$MGMT_MAC/ {print \$2; exit}')
  [ -n "\$dev" ] && break
  sleep 1
done
[ -n "\$dev" ] || { echo "management NIC $MGMT_MAC not found" >&2; exit 1; }
modprobe netconsole "netconsole=@${MGMT_ADDR%/*}/\$dev,6666@$COLLECTOR/"
EON
  chmod 0755 /usr/local/sbin/polywan-netconsole
  cat > /etc/systemd/system/polywan-netconsole.service <<EON
[Unit]
Description=PolyWAN vm test level: kernel messages to the driving host
After=systemd-udev-settle.service network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/polywan-netconsole

[Install]
WantedBy=multi-user.target
EON
  systemctl enable polywan-netconsole.service
}

# The management NIC through the machine's own network manager (static,
# never a default route, no DNS), replacing what cloud-init generated;
# cloud-init is disabled so that no later boot reconfigures the machine.
#   nm        NetworkManager (keyfile), the peer NICs unmanaged
#   ifupdown  /etc/network/interfaces.d (Debian's installer default)
#   netplan   a netplan file (Ubuntu), rendered by systemd-networkd
management_network() {
  dev=$(ip -o link | awk -F': ' -v m="$MGMT_MAC" 'tolower($0) ~ m {print $2; exit}')
  rm -f /etc/netplan/50-cloud-init.yaml /etc/netplan/00-installer-config.yaml /etc/network/interfaces.d/50-cloud-init \
    /etc/systemd/network/10-cloud-init-*.network /etc/systemd/network/10-cloud-init-*.link \
    /etc/NetworkManager/system-connections/cloud-init-*.nmconnection
  case $1 in
    nm)
      install -d /etc/NetworkManager/conf.d /etc/NetworkManager/system-connections
      unmanaged=$(for m in $PEER_MACS; do printf 'mac:%s;' "$m"; done)
      printf '# PolyWAN vm test level: the peer side of each NIC pair belongs to a\n# provider or client namespace; devices the fixture creates in the root\n# namespace are named tbx*.\n[keyfile]\nunmanaged-devices=%sinterface-name:tbx*\n' "$unmanaged" \
        > /etc/NetworkManager/conf.d/90-polywan-vmlevel.conf
      cat > /etc/NetworkManager/system-connections/polywan-mgmt.nmconnection <<EON
# PolyWAN vm test level: management only, no gateway, no DNS.
[connection]
id=polywan-mgmt
type=ethernet
autoconnect=true
autoconnect-priority=100
[ethernet]
mac-address=$MGMT_MAC
[ipv4]
method=manual
address1=$MGMT_ADDR
ignore-auto-dns=true
never-default=true
[ipv6]
method=disabled
EON
      chmod 0600 /etc/NetworkManager/system-connections/polywan-mgmt.nmconnection
      # Any other connection on the management NIC (an installer's DHCP
      # profile) stops autoconnecting: the next boot brings up this one. Not
      # deleted now: the provisioning session may be running over it. On a
      # refresh the active one is polywan-mgmt itself, which keeps its own.
      if systemctl -q is-active NetworkManager.service; then
        nmcli -t -f UUID,NAME,DEVICE connection show | awk -F: -v d="$dev" '$3 == d && $2 != "polywan-mgmt" {print $1}' |
          while read -r c; do nmcli connection modify "$c" connection.autoconnect no; done
      fi
      systemctl enable NetworkManager.service
      ;;
    ifupdown)
      # ifupdown alone, as Debian's installer sets up (the cloud image also
      # enabled systemd-networkd).
      systemctl disable systemd-networkd.service systemd-networkd.socket 2>/dev/null || true
      install -d /etc/network/interfaces.d
      # The installer's own stanza for this NIC (DHCP) goes.
      awk -v d="$dev" '
        $1 ~ /^(auto|allow-hotplug)$/ && $2 == d {next}
        $1 == "iface" && $2 == d {skip=1; next}
        skip && /^[ \t]/ {next}
        {skip=0; print}' /etc/network/interfaces > /etc/network/interfaces.new &&
        mv /etc/network/interfaces.new /etc/network/interfaces
      # The name the device has at every boot: its current one, unless an
      # earlier stage renamed it to a kernel name (ethN), then udev's own
      # choice (onboard, then slot, then path).
      case $dev in
        eth[0-9]*)
          ids=$(udevadm test-builtin net_id "/sys/class/net/$dev" 2>/dev/null)
          dev=$(for k in ONBOARD SLOT PATH; do echo "$ids" | sed -n "s/^ID_NET_NAME_$k=//p"; done | head -1)
          [ -n "$dev" ] || { echo "management_network: no predictable name for $MGMT_MAC" >&2; return 1; } ;;
      esac
      cat > /etc/network/interfaces.d/10-polywan-mgmt <<EON
# PolyWAN vm test level: management only, no gateway, no DNS.
auto $dev
iface $dev inet static
	address $MGMT_ADDR
	pre-up sysctl -qw net.ipv6.conf.$dev.disable_ipv6=1
EON
      # The DNS the installer's DHCP left behind (no resolver manages it).
      [ -L /etc/resolv.conf ] || : > /etc/resolv.conf
      ;;
    netplan)
      install -d -m 0755 /etc/netplan
      cat > /etc/netplan/10-polywan-mgmt.yaml <<EON
# PolyWAN vm test level: management only, no gateway, no DNS.
network:
  version: 2
  ethernets:
    polywan-mgmt:
      match:
        macaddress: "$MGMT_MAC"
      dhcp4: false
      dhcp6: false
      accept-ra: false
      link-local: []
      # Not what "online" means: the machine's lines are (netplan resolves
      # a MAC match to the name the device has before udev renames it).
      optional: true
      addresses: ["$MGMT_ADDR"]
EON
      chmod 0600 /etc/netplan/10-polywan-mgmt.yaml
      ;;
    *) echo "management_network: unknown manager $1" >&2; return 1 ;;
  esac
  [ ! -d /etc/cloud ] || touch /etc/cloud/cloud-init.disabled
}

# After the reboot onto the management connection (NetworkManager targets):
# the installer's own profiles for the management NIC go, NetworkManager
# rewrites resolv.conf without them. Profiles for the other NICs (RHEL's
# installer writes one per NIC, autoconnect off) are the distribution's.
management_cleanup() {
  systemctl -q is-active NetworkManager.service || return 0
  dev=$(ip -o link | awk -F': ' -v m="$MGMT_MAC" 'tolower($0) ~ m {print $2; exit}')
  nmcli -t -f UUID,NAME connection show | while IFS=: read -r uuid name; do
    [ "$name" = polywan-mgmt ] && continue
    ifn=$(nmcli -g connection.interface-name connection show "$uuid")
    mac=$(nmcli -g 802-3-ethernet.mac-address connection show "$uuid" 2>/dev/null | tr 'A-F' 'a-f' | tr -d '\\')
    if [ "$ifn" = "$dev" ] || [ "$mac" = "$MGMT_MAC" ]; then nmcli connection delete "$uuid" >/dev/null; fi
  done
  # A resolv.conf left by the installer's DHCP (NetworkManager leaves a
  # regular file it did not write alone): emptied, NetworkManager rewrites
  # it from its connections.
  [ -L /etc/resolv.conf ] || printf '# Generated by NetworkManager\n' > /etc/resolv.conf
  systemctl restart NetworkManager.service
  sleep 3
}

# The harness's servers run only inside the provider namespaces: the
# packages' own units (enabled at installation on Debian and Ubuntu) stay
# off on the machine.
harness_services_off() {
  for u in kea-dhcp6-server kea-dhcp4-server kea-ctrl-agent dnsmasq ocserv openvpn; do
    systemctl disable --now "$u.service" 2>/dev/null || true
  done
}

# No automatic updates or timers changing the machine during a case.
no_background_updates() {
  for t in apt-daily.timer apt-daily-upgrade.timer dnf-makecache.timer; do
    systemctl disable --now "$t" 2>/dev/null || true
  done
  systemctl disable --now unattended-upgrades.service 2>/dev/null || true
}

# The environment of the snapshot (results carry it, §14.1 item 5).
environment_record() {
  {
    printf '{"target":"%s","kernel":"%s","os":"%s",' "$1" "$(uname -r)" "$(. /etc/os-release; echo "$PRETTY_NAME")"
    printf '"nft":"%s","provisioned":"%s"}\n' "$(nft --version 2>/dev/null)" "$(date -u +%FT%TZ)"
  } > /etc/polywan-vmlevel-environment.json
}
