# Installation

## Requirements

- Linux 6.1 or later; the daemon refuses to start on older kernels.
- nftables 1.0.6 or later, for the default managed firewall mode.
- The protocol names database `/etc/protocols`, which nftables reads: distributions install it, except some minimal Debian-based systems, where the package `netbase` provides it (the Debian package depends on it).
- x86_64, aarch64 or armv7 (for example a Raspberry Pi with a 64-bit or a 32-bit system).
- Root: PolyWAN runs as root, confined by the sandbox of its systemd unit (see [security](security.md)). It does not run as another user.
- systemd is the supported service manager, but not required: without it, PolyWAN runs in the foreground and logs to standard error.
- For local policies on services and slices (`unit`): cgroup v2, the kernel's BPF support and the system message bus (D-Bus); for the launcher and applications, also the user's systemd instance and the user's message bus. See [groups](limits.md#groups).
- The router's interfaces, addresses, DHCP, PPP and Router Advertisement clients configured by the operating system (systemd-networkd, NetworkManager, ifupdown, pppd): PolyWAN observes them, it does not configure them. The [recipes](recipes/) show how for common setups.

PolyWAN 2.1 is tested on Debian 12 (Linux 6.1, nftables 1.0.6, systemd 252), Debian 13 and Ubuntu 26.04; on the last two the acceptance suite also runs under the packaged unit. Its packages run in virtual machines of Debian 12 and 13, Ubuntu 24.04 and 26.04, Fedora 44 and AlmaLinux 10 (both with SELinux enforcing) and Arch Linux, where the installation, upgrade and removal of each package format are tested too, and on a Raspberry Pi 4 with Raspberry Pi OS (based on Debian 13). [How PolyWAN is tested](testing.md) lists the machines and what runs on each.

## Release files

Every release on the [releases page](https://github.com/drsound/polywan/releases) has:

| File | What |
|---|---|
| `polywan_2.1.0-1_amd64.deb`, `_arm64.deb`, `_armhf.deb` | packages for Debian, Ubuntu and Raspberry Pi OS |
| `polywan-2.1.0-1.x86_64.rpm`, `polywan-2.1.0-1.aarch64.rpm` | packages for Fedora, and for RHEL 10 and its derivatives (AlmaLinux, Rocky Linux) |
| `polywan-bin-2.1.0.aur.tar.gz` | the files of the AUR package `polywan-bin` for Arch Linux (its `PKGBUILD`, its install script and its `.SRCINFO`), to [build the package from](#from-the-aur-package) |
| `polywan-x86_64-unknown-linux-musl`, `polywan-aarch64-unknown-linux-musl`, `polywan-armv7-unknown-linux-musleabihf` | static binaries, for any distribution; the packages contain these same files |
| `polywan-x86_64-unknown-linux-musl.debug` and the same for each binary | its debugging symbols, for reading a core dump (see [debugging a crash or a hang](#debugging-a-crash-or-a-hang)) |
| `polywan.service`, `polywan.sysusers.conf` | the systemd unit and the `sysusers.d` file that creates the `polywan` group, for an installation from the static binary; the packages contain these same files |
| `SHA256SUMS` | the checksums of every file |
| `THIRD-PARTY-LICENSES`, `rust-std-copyright.html` | the licenses of the code linked into the binaries |
| `PROVENANCE.txt` | the source commit and the toolchain of the build |

A release candidate (`2.1.0-rc.1`) writes its version with a dot in file names (`polywan_2.1.0.rc.1-1_amd64.deb`); it is for testing, not for production, and is not published to the AUR or crates.io.

## Verifying a download

Every file is signed with a GitHub artifact attestation, which proves that it was built by this repository's release workflow from the release's tag. Check the attestation of `SHA256SUMS` once with the [GitHub CLI](https://cli.github.com/), then the files you downloaded against it, in the directory where they are:

```sh
# SHA256SUMS was built by the release workflow, from the tag v2.1.0.
gh attestation verify SHA256SUMS --repo drsound/polywan \
  --signer-workflow drsound/polywan/.github/workflows/release.yml \
  --source-ref refs/tags/v2.1.0
# Every downloaded file must be listed with "OK". --ignore-missing skips
# the release's files you did not download, so check that none of yours
# is missing from the output.
sha256sum --check --ignore-missing SHA256SUMS
```

A file that does not match prints `FAILED` and the command exits with status 1: download it again, and do not install it. `gh attestation verify FILE` with the same options also verifies a single file directly.

## From the Debian package

For Debian 12 or later, Ubuntu 24.04 or later, Raspberry Pi OS based on Debian 12 or later:

```sh
apt install ./polywan_2.1.0-1_amd64.deb
```

The package installs:

- `/usr/bin/polywan`, the man page `polywan(8)` and completions for bash, zsh and fish;
- the unit `polywan.service`, neither enabled nor started, and the [generator](local-policies.md#services-and-slices) `/usr/lib/systemd/system-generators/polywan-generator`, a link to the binary, which gives registered services their start-up handshake;
- the group `polywan` (through `systemd-sysusers`), with no members: its members control the daemon (see [API](api.md#who-can-do-what));
- the example configuration `/usr/share/doc/polywan/examples/config.toml`, not an active configuration.

It depends on `nftables` and `netbase`, recommends the system and user message buses and `libpam-systemd` (for local policies on services, the launcher and applications), and suggests `msmtp`, for [email](email.md). Then [configure and start it](#configuring-and-starting).

**Upgrade** by installing the newer package the same way: `apt install ./polywan_2.1.1-1_amd64.deb`; a running daemon is restarted, a stopped one stays stopped (see [upgrades and downgrades](#upgrades-and-downgrades)).

**Remove** with `apt remove polywan`, or `apt purge polywan` to delete the state directory too: see [removing PolyWAN](#removing-polywan).

## From the .rpm package

For Fedora, and for RHEL 10 and its derivatives (AlmaLinux 10, Rocky Linux 10), on x86_64 and aarch64; RHEL 9 and earlier have kernels older than 6.1:

```sh
dnf install ./polywan-2.1.0-1.x86_64.rpm
```

It installs the same files as the Debian package (the zsh completion and the licences at Fedora's usual paths), and depends on `nftables` and `systemd`; it suggests `msmtp`. The package is tested with SELinux enforcing, with Fedora 44's and AlmaLinux 10's default policy, and needs no policy module. Then [configure and start it](#configuring-and-starting).

The `.rpm` is not signed with an OpenPGP key: its checksum and attestation (see [verifying a download](#verifying-a-download)) take that role. dnf does not check the signatures of local package files unless `localpkg_gpgcheck` is turned on, which is not the default. If your system turns it on, dnf refuses the package as unsigned: after verifying it, install it with that one check off for this one command, which leaves the checks of your repositories' packages in place:

```sh
dnf --setopt=localpkg_gpgcheck=0 install ./polywan-2.1.0-1.x86_64.rpm
```

A system whose rpm policy itself requires signed packages refuses it all the same; use the static binary there.

**Upgrade** with `dnf upgrade ./polywan-2.1.1-1.x86_64.rpm`; as with the Debian package, a running daemon is restarted (see [upgrades and downgrades](#upgrades-and-downgrades)).

**Remove** with `dnf remove polywan`, which also runs `polywan cleanup` (see [removing PolyWAN](#removing-polywan)). There is no purge: once the cleanup succeeded, delete `/var/lib/polywan` yourself if you no longer need it.

## From the AUR package

For Arch Linux and its derivatives, on x86_64, aarch64 and armv7. The package `polywan-bin` installs the release's Debian package for your architecture, after checking its checksum, at Arch Linux's paths: the same files as the other packages. Every release carries the package's own files (its `PKGBUILD`, its install script and its `.SRCINFO`) as `polywan-bin-2.1.0.aur.tar.gz`. Download it with `SHA256SUMS`, [verify it](#verifying-a-download), then build and install the package from it:

```sh
# The archive holds the three files without a directory of their own.
mkdir polywan-bin
tar -xzf polywan-bin-2.1.0.aur.tar.gz -C polywan-bin
cd polywan-bin
# Read the PKGBUILD first: it downloads the release's .deb from GitHub and
# checks it against the checksum it carries. Run makepkg as your own user:
# it refuses to run as root.
makepkg -si
```

The same files are meant for the Arch User Repository, which admitted no new accounts while 2.1 was prepared; a release is published there once the AUR admits the account that maintains the package. Where the AUR lists [polywan-bin](https://aur.archlinux.org/packages/polywan-bin), an AUR helper installs and upgrades it (`yay -S polywan-bin`, `paru -S polywan-bin`), and so does `git clone https://aur.archlinux.org/polywan-bin.git` followed by `makepkg -si` in its directory.

It depends on `nftables` and `systemd`, and lists `msmtp` as optional. The `polywan` group and the reload of systemd come from pacman's own hooks. Then [configure and start it](#configuring-and-starting).

**Upgrade** by building the newer release's files the same way, or from the AUR as any AUR package (your helper, or `git pull` and `makepkg -si` again). Following Arch Linux's convention, the upgrade **leaves a running daemon running the earlier version** and says so: run `systemctl restart polywan` to use the new one. Until then, registered services that start run the new handshake, which works with the earlier daemon.

**Remove** with `pacman -R polywan-bin`, which also runs `polywan cleanup` (see [removing PolyWAN](#removing-polywan)). There is no purge: once the cleanup succeeded, delete `/var/lib/polywan` yourself if you no longer need it.

## From the static binary

For other distributions, or to install by hand. The binary is the same file the packages install; the man page and the shell completions come only with the packages. Download the binary, `polywan.service`, `polywan.sysusers.conf` and `SHA256SUMS` of the same release and [verify them](#verifying-a-download). As root, in their directory (here x86_64):

```sh
install -m 0755 polywan-x86_64-unknown-linux-musl /usr/bin/polywan
# The generator: a link to the binary, under the name systemd runs it by.
ln -sf ../../../bin/polywan /usr/lib/systemd/system-generators/polywan-generator
# The unit and the polywan group.
install -m 0644 polywan.service /usr/lib/systemd/system/polywan.service
install -m 0644 polywan.sysusers.conf /usr/lib/sysusers.d/polywan.conf
systemd-sysusers polywan.conf
systemctl daemon-reload
```

These are the paths the packages use: the unit expects the binary at `/usr/bin/polywan`, and your own changes go in drop-ins (see [changing the unit](#changing-the-unit)), which upgrades leave alone. Then [configure and start it](#configuring-and-starting); `polywan generate-config` prints the example configuration the packages install, so step 1 there becomes:

```sh
install -d -m 0755 /etc/polywan
polywan generate-config > /etc/polywan/config.toml
chmod 0600 /etc/polywan/config.toml
```

**Upgrade** with the new release's verified files, installing the binary under a temporary name and moving it into place, which replaces the file without writing into the running program, then its unit and sysusers file, and restarting:

```sh
install -m 0755 polywan-x86_64-unknown-linux-musl /usr/bin/polywan.new
mv /usr/bin/polywan.new /usr/bin/polywan
install -m 0644 polywan.service /usr/lib/systemd/system/polywan.service
install -m 0644 polywan.sysusers.conf /usr/lib/sysusers.d/polywan.conf
ln -sf ../../../bin/polywan /usr/lib/systemd/system-generators/polywan-generator
systemd-sysusers polywan.conf
# Reloading systemd runs the generator again, with the new binary.
systemctl daemon-reload
systemctl try-restart polywan
```

**Remove** in this order, so that the routing is removed while the binary still exists, and the generator's drop-ins disappear with it:

```sh
systemctl disable --now polywan
# With a configuration elsewhere: polywan cleanup --config PATH
polywan cleanup
rm /usr/lib/systemd/system-generators/polywan-generator \
  /usr/lib/systemd/system/polywan.service /usr/lib/sysusers.d/polywan.conf
systemctl daemon-reload
rm /usr/bin/polywan
```

`polywan cleanup` keeps `/var/lib/polywan` while its manifest exists, that is until everything is removed (see [stopping](#stopping)); then delete `/var/lib/polywan`, `/etc/polywan` and the `polywan` group (`groupdel polywan`) if you no longer need them.

## From crates.io

With a Rust toolchain (1.89 or later), `cargo install --locked polywan` builds the latest release for the machine it runs on. `--locked` keeps the dependency versions the release was tested and audited with; without it, Cargo picks the newest compatible versions at install time, which the release never saw. That binary uses the system's C library rather than musl, so account lookups also go through the system's name services. Install it as `/usr/bin/polywan` (`install -m 0755 ~/.cargo/bin/polywan /usr/bin/polywan`), download `polywan.service`, `polywan.sysusers.conf` and `SHA256SUMS` of the same release and [verify them](#verifying-a-download), and continue as for the static binary above, from the generator link on. The release's debug files do not match a binary you built.

## Configuring and starting

1. Write the configuration, starting from the example:

   ```sh
   install -D -m 0600 /usr/share/doc/polywan/examples/config.toml /etc/polywan/config.toml
   ```

   Edit it: the interfaces of your downlinks and uplinks, the uplinks' names, priorities and weights, and NAT (PolyWAN numbers the uplinks itself) (see the [configuration reference](configuration.md) and the [recipes](recipes/)). The file and its directories must belong to root and not be writable by others.
2. If systemd-networkd manages the router's interfaces, disable its management of foreign rules and routes, or PolyWAN refuses to start (see the [systemd-networkd recipe](recipes/systemd-networkd.md)).
3. Check the configuration and the system:

   ```sh
   polywan check-config
   ```

   It reports findings: errors, warnings and information, each explained by its code in [limits and compatibility](limits.md). Resolve the errors before starting, apart from [`kill_switch_unmanaged_family`](limits.md#kill_switch_unmanaged_family) with global addresses, which a start accepts in a degraded state.
4. Optionally, see what PolyWAN would do: `polywan export-nft` prints its nftables table, and `polywan run --dry-run` computes every routing change once, logs it and exits without applying anything (see [the command line](api.md#the-command-line)).
5. Start it, now and at every boot:

   ```sh
   systemctl enable --now polywan
   polywan status
   ```

`systemctl start` returns once PolyWAN has opened its sockets and made its first attempt to install its routing, successful or not. That the service is running, or that a reload succeeded, says nothing about the uplinks' health: `polywan status` does. If the configuration is refused, the service fails with exit status 78 and systemd does not restart it until you start it again; other failures are restarted after 5 seconds. See [troubleshooting](troubleshooting.md#the-daemon-does-not-start).

Membership of `polywan` is needed for the commands that act on the daemon (`drain`, `reload`, `portal-login` and the others listed in [the command line](api.md#the-command-line)); `status` and `events` work for every local user unless you restrict them (see [who can do what](api.md#who-can-do-what)).

## Without systemd

`polywan run` runs the daemon in the foreground, logging to standard error; it creates `/var/lib/polywan` and `/run/polywan` if they are missing. Under another service manager, run it as root, restart it when it exits with a status other than 0 and 78 (it supports systemd's watchdog protocol, `WATCHDOG_USEC`, only through `NOTIFY_SOCKET`), and send SIGTERM to stop it and SIGHUP to reload its configuration (`polywan reload` reloads and waits for the result). After every exit of the daemon, whatever its status, run `polywan remove-offload` as root before starting it again, as the unit's `ExecStopPost=` does: it removes the flowtable of [flow offload](flow-offload.md#stopping-crashes-and-other-service-managers), which would otherwise keep accelerating connections after a crash along routes and filtering that nothing updates any more. It behaves the same as under systemd except for the sandbox, which only the unit provides. `polywan run --dry-run` is not a service mode: it computes one plan, logs it and exits.

## Changing the unit

Change the unit with a drop-in (`systemctl edit polywan`), never by editing the installed file, which upgrades replace. Remember `systemctl daemon-reload` after editing a drop-in by hand. Some settings of the configuration need one:

**A configuration file elsewhere** than `/etc/polywan/config.toml`:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/polywan run --config /etc/router/polywan.toml
```

The package's removal runs `polywan cleanup` only with the default path: with another one, stop the daemon and run `polywan cleanup --config PATH` yourself before removing the package.

**A control socket elsewhere** than `/run/polywan/api.sock` (`api.socket`): `systemctl reload` runs `polywan reload`, which uses the default socket, so the reload command needs the path too, and the socket's directory must be writable for the service. A directory below `/run` is best added to the unit's runtime directories, which systemd creates at every start, owned by root with mode 0755, and keeps writable inside the sandbox:

```ini
[Service]
ExecReload=
ExecReload=/usr/bin/polywan reload --socket /run/polywan-ctl/api.sock
RuntimeDirectory=polywan-ctl
```

`RuntimeDirectory=` adds to the unit's list, so `/run/polywan`, which holds the instance lock, stays. After changing the socket in the configuration and in the drop-in, restart the service rather than reloading it: a reload that changes the control socket closes the connection of the command that asked for it, and its outcome is then unknown.

**A status socket elsewhere** (`api.status_socket`) needs its directory added in the same way, and `polywan status --socket PATH` for its clients. A directory outside `/run` needs `ReadWritePaths=` instead, and must exist before the service starts, owned by root and not writable by group or others.

**A state directory elsewhere** (`state_dir`) needs `ReadWritePaths=` for it, created beforehand with mode 0700 and owned by root; the unit's `StateDirectory=` keeps creating `/var/lib/polywan`, which then stays empty. Moving an existing state directory is described in the [configuration reference](configuration.md#state-directory).

The sandbox protects the system from the daemon and from the hooks and mail program it runs (see [email](email.md) for what a mail program can do inside it). Do not weaken it with `NoNewPrivileges=no` or by removing `ProtectSystem=`: such drop-ins are untested and not supported.

## The watchdog

The unit restarts the daemon when it stops making progress: the daemon tells systemd every 10 seconds or so that the tasks its routing decisions depend on (watching the kernel's routing changes, applying changes, deciding the paths' health, probing the lines) are still working, and when nothing comes for 30 seconds (`WatchdogSec=30s`), systemd ends it with SIGABRT and starts it again 5 seconds later. A stall of email, hooks, `polywan status` clients or metrics scrapes never restarts it. While the daemon is stuck, and until the restarted one has taken over, the routing stays as it was; the restart keeps the connections whose routing is intact, as after a crash, and the next `daemon_started` event reports `watchdog`. A stall that comes back restarts the daemon each time, without limit.

The daemon handles no SIGABRT on purpose: the kernel can then write a core dump of the stuck state, which helps find the cause (see [debugging a crash or a hang](#debugging-a-crash-or-a-hang)).

To change the time, or to turn the watchdog off, use a drop-in; 30 seconds is enough for the largest supported configurations on a Raspberry Pi 4:

```ini
[Service]
# Longer: a slow machine under heavy load. WatchdogSec=0 turns it off.
WatchdogSec=60s
```

## Debugging a crash or a hang

A crash, or a hang that the watchdog ends, can leave a core dump of the daemon, collected by whatever the kernel's `core_pattern` hands it to. Where `systemd-coredump` is installed and set up as that collector (the usual arrangement), and its storage settings keep the dump, `coredumpctl list polywan` lists the dumps and `coredumpctl info PID` shows one. A `core_pattern` that writes dumps to files needs an absolute path in a directory the service can write.

**A core dump is not for public sharing.** It holds the daemon's memory: the configuration and the email waiting to be sent, among the rest. Never attach it to a public issue; share it only with someone you trust, or read it yourself as below and share the backtrace. What you can share publicly is the redacted [diagnostic report](troubleshooting.md#asking-for-help-the-diagnostic-report).

The installed binary carries no debugging symbols, to stay small: each release has them in a separate file per binary, `polywan-TARGET.debug`, made from the same build. With them, a debugger shows a backtrace with functions, source files and lines (not variables). To read a dump, install `gdb`, download the `.debug` file of the release that crashed for your architecture, verify it (see [verifying a download](#verifying-a-download)) and put it where the debugger finds it, under the binary's build ID:

```sh
# The build ID of the installed binary (readelf comes with binutils).
id=$(readelf -n /usr/bin/polywan | sed -n 's/.*Build ID: //p')
dir=/usr/lib/debug/.build-id/$(echo "$id" | cut -c1-2)
install -D -m 0644 polywan-x86_64-unknown-linux-musl.debug "$dir/$(echo "$id" | cut -c3-).debug"
# Pick the dump by its PID in the list, then type "bt" at gdb's prompt.
coredumpctl list polywan
coredumpctl debug PID
```

If PolyWAN was upgraded since the crash, the installed binary no longer matches the dump: download the binary of the release that crashed too, put it in one directory with its `.debug` file, and open the dump with that binary, which finds the debug file next to it:

```sh
coredumpctl dump PID --output=core
gdb ./polywan-x86_64-unknown-linux-musl core
```

A binary built by `cargo install` does not match the release's debug files.

## Upgrades and downgrades

An upgrade of the `.deb` or the `.rpm` restarts the daemon only if it was running; the AUR package leaves it running the earlier version until you restart it; with the static binary you restart it yourself. Every package keeps the unit's enablement and masking and reloads systemd, so that the registered services' handshakes run the new binary. With the default `routing.on_shutdown = "keep"`, the routing stays installed across the restart and the new daemon adopts what is intact: when the state files are of the new release's format and nothing else changed meanwhile, established connections continue and health checks resume after the restart. With the kill switch on, some recent kernels can reset a connection to a line's local network at the instant of the restart (see [connections break](troubleshooting.md#connections-break)). While the earlier daemon still runs after its binary was replaced, the handshake, the launcher and the command line keep working with it, between releases of 2.1 and later; when it exits, the unit's `ExecStopPost=` runs the new binary.

From 2.1 on, within 2.x, the configuration, the command line, the `/v1` API and the metric names stay compatible. Every file in `/var/lib/polywan` starts with a line naming its kind and format. The manifest keeps one format for all of PolyWAN 2.x from 2.1 on, extended only by additions, so that every later 2.x release reads the manifests of earlier ones and keeps the numbers and settings they recorded. The other files (the drain state, the health checkpoint and the rest) are never converted: one of another format is discarded with a line in the log, and a discarded drain state is reported with the uplinks that were drained, which start undrained. What a discarded file recorded is then lost, which can interrupt connections: without the health checkpoint, for example, a line's gateway that PolyWAN was keeping after its provider withdrew it is forgotten (`gateway_lost`). The [release notes](../CHANGELOG.md) say when a release changes a file's format. Downgrades are not supported: a manifest of a later format, of another major version, or one that cannot be read stops the daemon with exit status 78; see [`state_unrecognised`](limits.md#state_unrecognised). A **clean start** removes what an earlier installation left and starts PolyWAN from an empty state directory: with the release that installed the routing, `systemctl stop polywan` and `polywan cleanup`, then the start; when that release is no longer available, [`state_unrecognised`](limits.md#state_unrecognised) gives the steps.

**Coming from 2.0.** PolyWAN 2.1 does not read the state of 2.0: started over 2.0's manifest, it stops with exit status 78 and asks for a clean start. Upgrade in this order instead, which is that clean start: with 2.0 still installed, `systemctl stop polywan`, then `polywan cleanup` (with `--config PATH` for a configuration elsewhere), which removes 2.0's routing and its manifest, and go on only once it succeeded; install 2.1; run `polywan check-config`, since some settings and defaults changed (the [release notes](../CHANGELOG.md) list them), and start 2.1 only once it reports no error. Between the cleanup and the start, the machine routes as its operating system configures it.

## Stopping

`systemctl stop polywan` with the default `routing.on_shutdown = "keep"` leaves the routing as it is, without health checks: a failed uplink stays in use until the daemon is back. With the kill switch on, its filter stays too, unrepaired, so nothing leaves outside the VPN until PolyWAN starts again or `polywan cleanup` removes it ([the kill switch](vpns-and-kill-switch.md#the-kill-switch)). To remove PolyWAN's routing, stop the daemon and run `polywan cleanup`, which removes its rules, routes and nftables table and restores the system settings it changed (where they still have the value it set). With `on_shutdown = "cleanup"`, every stop does the same.

The unit gives the daemon 30 seconds to stop. If a cleanup is interrupted (by that timeout, a crash or a failed kernel operation), the manifest in `/var/lib/polywan` keeps the record of what was installed: run `polywan cleanup` again, as many times as needed; it deletes the manifest only once everything is removed. The order of these steps is in [starting, stopping and cleaning up](how-it-works.md#starting-stopping-and-cleaning-up).

## Removing PolyWAN

Removing a package (`apt remove polywan`, `dnf remove polywan`, `pacman -R polywan-bin`) stops the service and runs `polywan cleanup` with `/etc/polywan/config.toml` before removing the binary, then reloads systemd, so that the generator's drop-ins disappear from the registered services. It skips the cleanup, and says so with instructions, when the daemon could not be stopped, when the configuration file is missing, or in a chroot or an alternative root, where the networking may not be the system's; removal continues anyway. With a configuration elsewhere (see [changing the unit](#changing-the-unit)), stop the daemon and run `polywan cleanup --config PATH` yourself first. If routing was left behind, install PolyWAN again (a package or the static binary) and run `polywan cleanup --config PATH`. After a removal in a chroot or an alternative root, do it on the target system itself: boot it, stop PolyWAN there, restore the configuration this installation used, then run `polywan cleanup --config PATH` there, never inside the chroot, whose networking is not the system's.

The `.rpm` and the AUR package also disable the unit; the Debian package forgets the enablement at purge.

`apt purge polywan` also deletes `/var/lib/polywan`, but only when it holds no manifest, which would mean that PolyWAN's routing may still be installed and that `cleanup` needs it; otherwise it keeps the directory and says why. Purge never deletes `/etc/polywan`, configured paths elsewhere, or the `polywan` group. The `.rpm` and the AUR package have no purge: they leave `/var/lib/polywan`, `/etc/polywan` and the group, for you to delete once the cleanup succeeded.
