#!/bin/sh
# Target armv7: the vm test level's 32-bit machine (SPEC.md §14.1 item 3,
# "a 32-bit kernel in an emulated armv7 machine"): Debian 13 armhf run by
# QEMU with TCG on the driving host (`-M virt`, a Cortex-A15), since no x86
# hypervisor runs armv7 natively. It is the level's one emulated machine, a
# substitute stated as such wherever its results are used.
#
# Built once, as root on the driving host (qemu-system-arm, mmdebstrap and
# qemu-user-binfmt for the armhf maintainer scripts):
#
#   tests/vm/targets/armv7/build-image.sh DIR PUBKEY
#
# DIR (created, must not exist) receives:
#   rootfs.img      the pristine disk: raw ext4, made read-only at the end;
#                   every acquisition boots a fresh overlay of it, the QEMU
#                   analogue of a snapshot rollback
#   vmlinuz, initrd.img
#                   Debian's generic armv7 LPAE kernel (armmp-lpae) and its
#                   initramfs, taken from the finished image: QEMU loads
#                   them in place of a boot loader
#   known_hosts     the image's SSH host key, for the address QEMU forwards
#                   (copy it to the configuration's known_hosts.armv7)
#   environment.json, SHA256SUMS
# PUBKEY is the driver's public key file, root's only authorized key.
#
# The root file system is Debian's own packages bootstrapped by mmdebstrap:
# the standard system utilities and an SSH server (what the installer's
# tasks select), the kernel, ifupdown with Debian's DHCP client, AppArmor
# (the kernel recommends it; the installer installs recommendations).
# Then the machine boots once, with internet access through QEMU's user
# network, runs provision.sh inside as every target does, reboots onto its
# management-only configuration, records its environment and powers off.
# DEBIAN_MIRROR and DEBIAN_SECURITY_MIRROR override the archives.
set -eu

dir=${1:?usage: build-image.sh DIR PUBKEY}
pubkey=${2:?usage: build-image.sh DIR PUBKEY}
mirror=${DEBIAN_MIRROR:-http://deb.debian.org/debian}
security=${DEBIAN_SECURITY_MIRROR:-http://security.debian.org/debian-security}
here=$(cd "$(dirname "$0")" && pwd)
port=10022
[ ! -e "$dir" ] || { echo "$dir exists" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "build-image.sh needs root" >&2; exit 1; }
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
root=$(mktemp -d)
mnt=$(mktemp -d)
pid=$dir/qemu.pid
cleanup() {
  [ -s "$pid" ] && kill "$(cat "$pid")" 2>/dev/null
  mountpoint -q "$mnt" && umount "$mnt"
  rm -rf "$root"
  rmdir "$mnt"
}
trap cleanup EXIT

# In a mount namespace of its own: mmdebstrap makes every mount private in
# root mode (`mount --make-rprivate /`), which would stop the driving
# host's mounts from propagating, network namespaces' included
# (tests/package/lifecycle.sh refuses a host whose / is not shared).
unshare --mount mmdebstrap --mode=root --arch=armhf --variant=standard \
  --include=linux-image-armmp-lpae,openssh-server,ifupdown,dhcpcd-base,apparmor,ca-certificates \
  --dpkgopt='path-exclude=/usr/share/doc/*' --dpkgopt='path-exclude=/usr/share/man/*' \
  --dpkgopt='path-include=/usr/share/doc/*/copyright' \
  trixie "$root" \
  "deb $mirror trixie main" \
  "deb $mirror trixie-updates main" \
  "deb $security trixie-security main"

# What the installer would have written: host name, file systems, root's
# key (the installer's user and sudo are left out: the driver logs in as
# root, as provisioning arranges on the other targets).
echo armv7 > "$root/etc/hostname"
printf '127.0.1.1\tarmv7\n' >> "$root/etc/hosts"
printf '/dev/vda\t/\text4\terrors=remount-ro\t0\t1\n' > "$root/etc/fstab"
install -d -m 0700 "$root/root/.ssh"
install -m 0600 "$pubkey" "$root/root/.ssh/authorized_keys"
printf 'PermitRootLogin prohibit-password\n' > "$root/etc/ssh/sshd_config.d/50-polywan-vmlevel.conf"
# The provisioning boot's management, with its gateway to the internet
# (QEMU's user network): removed by provision.sh. virtio-net at PCI slot 2
# of the virt machine's root bus is enp0s2.
cat > "$root/etc/network/interfaces.d/00-polywan-provision" <<'EOF'
auto enp0s2
iface enp0s2 inet static
	address 10.98.0.2/24
	gateway 10.98.0.1
EOF
printf 'nameserver 10.98.0.3\n' > "$root/etc/resolv.conf"
echo "[127.0.0.1]:$port $(cut -d' ' -f1,2 "$root/etc/ssh/ssh_host_ed25519_key.pub")" > "$dir/known_hosts"

truncate -s 8G "$dir/rootfs.img"
mkfs.ext4 -q -L root -d "$root" "$dir/rootfs.img"
rm -rf "$root"

extract() {
  mount -o loop,ro "$dir/rootfs.img" "$mnt"
  cp "$(ls "$mnt"/boot/vmlinuz-*-armmp-lpae | sort -V | tail -n 1)" "$dir/vmlinuz"
  cp "$(ls "$mnt"/boot/initrd.img-*-armmp-lpae | sort -V | tail -n 1)" "$dir/initrd.img"
  umount "$mnt"
}
extract

# The backend's machine (qemu.rs), writing the image itself, with the
# internet open and only the management NIC.
qemu-system-arm -M virt -cpu cortex-a15 -smp 4 -m 2048 -accel tcg,thread=multi \
  -kernel "$dir/vmlinuz" -initrd "$dir/initrd.img" -append "root=/dev/vda ro console=ttyAMA0" \
  -drive "file=$dir/rootfs.img,if=none,id=disk,format=raw" -device virtio-blk-pci,drive=disk,addr=0x1 \
  -netdev "user,id=mgmt,net=10.98.0.0/24,host=10.98.0.1,hostfwd=tcp:127.0.0.1:$port-10.98.0.2:22" \
  -device virtio-net-pci,netdev=mgmt,id=net0,mac=BC:24:11:F8:0A:02,addr=0x2 \
  -device virtio-rng-pci,addr=0xb \
  -display none -monitor none -serial "file:$dir/serial-build.log" -daemonize -pidfile "$pid"

ssh_() {
  ssh -p $port -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$dir/known_hosts" \
    -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=5 -o ServerAliveInterval=15 -i "${pubkey%.pub}" root@127.0.0.1 "$@"
}
wait_ssh() {
  for _ in $(seq 120); do
    ssh_ true 2>/dev/null && return 0
    sleep 5
  done
  echo "no SSH from the armv7 machine (see $dir/serial-build.log)" >&2
  return 1
}
wait_ssh
ssh_ 'mkdir -p /tmp/targets/armv7'
scp -P $port -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$dir/known_hosts" \
  -o GlobalKnownHostsFile=/dev/null -i "${pubkey%.pub}" \
  "$here/../common.sh" root@127.0.0.1:/tmp/targets/
scp -P $port -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$dir/known_hosts" \
  -o GlobalKnownHostsFile=/dev/null -i "${pubkey%.pub}" \
  "$here/provision.sh" root@127.0.0.1:/tmp/targets/armv7/
ssh_ 'sh /tmp/targets/armv7/provision.sh'
ssh_ 'systemctl reboot' || true
sleep 10
wait_ssh
# Management only: its address, no default route, no DNS.
ssh_ '[ "$(ip -4 -o addr show scope global | awk "{print \$4}")" = 10.98.0.2/24 ] && ! ip route show default | grep -q . &&
  ! ip -6 route show default | grep -q . && ! grep -qs ^nameserver /etc/resolv.conf' ||
  { echo "management is not only 10.98.0.2/24 without default route or DNS" >&2; exit 1; }
ssh_ 'mkdir -p /tmp/targets'
scp -P $port -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$dir/known_hosts" \
  -o GlobalKnownHostsFile=/dev/null -i "${pubkey%.pub}" \
  "$here/../common.sh" root@127.0.0.1:/tmp/targets/
ssh_ '. /tmp/targets/common.sh; environment_record armv7; cat /etc/polywan-vmlevel-environment.json' > "$dir/environment.json"
ssh_ 'rm -rf /tmp/targets /root/.bash_history; journalctl --rotate; journalctl --vacuum-time=1s; sync; systemctl poweroff' || true
for _ in $(seq 120); do
  [ -s "$pid" ] && kill -0 "$(cat "$pid")" 2>/dev/null || break
  sleep 2
done
! { [ -s "$pid" ] && kill -0 "$(cat "$pid")" 2>/dev/null; } || { echo "the armv7 machine did not power off" >&2; exit 1; }
rm -f "$pid"

# The kernel and initramfs as provisioning left them; the image pristine
# from now on.
extract
chmod 0444 "$dir/rootfs.img"
(cd "$dir" && sha256sum rootfs.img vmlinuz initrd.img > SHA256SUMS)
cat "$dir/environment.json"
