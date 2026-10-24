#!/bin/sh
# Target alma10: AlmaLinux 10 (a RHEL 10 derivative) from its boot ISO with
# the Server environment, SELinux enforcing under the default policy,
# firewalld, NetworkManager configuring the lines, as shipped; the
# harness's tools (EPEL for those RHEL lacks); the `.rpm`. RHEL 10 and
# EPEL 10 have no rp-pppoe: no PPPoE provider on this target (its
# capability manifest says so).
set -eu
. "$(dirname "$0")/../common.sh"
first_boot_done
dnf -y -q install epel-release
dnf -y -q install iproute nftables dnsmasq ppp busybox iputils conntrack-tools tcpdump kea dhcpcd msmtp wireguard-tools openvpn jq ethtool util-linux socat
ln -sf "$(command -v busybox)" /usr/local/sbin/udhcpc
[ "$(getenforce)" = Enforcing ] || { echo "SELinux is not enforcing" >&2; exit 1; }
harness_services_off
root_login
test_users
persistent_journal
netconsole_loader
no_background_updates
management_network nm
dnf -q clean all
