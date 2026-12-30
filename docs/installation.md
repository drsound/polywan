# Installation

## Requirements

- Linux 6.1 or later; the daemon refuses to start on older kernels.
- nftables 1.0.6 or later, for the default managed firewall mode.
- The protocol names database `/etc/protocols`, which nftables reads. Distributions install it, except some minimal Debian-based systems where the `netbase` package provides it; the Debian package depends on it.
- x86_64, aarch64 or armv7 (for example, a Raspberry Pi with a 64-bit or 32-bit system).
- Root: PolyWAN runs as root, confined by the sandbox of its systemd unit (see [security](security.md)). It does not run as another user.
- systemd is the supported service manager, though it is not required. Without systemd, PolyWAN runs in the foreground and logs to standard error.
- For local policies on services and slices (`unit`): cgroup v2, the kernel's BPF support and the system message bus (D-Bus). The launcher and applications also require the user's systemd instance and the user's message bus. See [groups](limits.md#groups).
- The router's interfaces, addresses, DHCP, PPP and Router Advertisement clients configured by the operating system (systemd-networkd, NetworkManager, ifupdown, pppd). PolyWAN observes them; it does not configure them. The [recipes](recipes/) show how to configure common setups.

PolyWAN 2.1 is tested on Debian 12 (Linux 6.1, nftables 1.0.6, systemd 252), Debian 13 and Ubuntu 26.04; on the last two, the acceptance suite also runs under the packaged unit. Its packages run in virtual machines with Debian 12 and 13, Ubuntu 24.04 and 26.04, Fedora 44 and AlmaLinux 10 (both with SELinux enforcing) and Arch Linux, where installation, upgrade and removal of each package format are also tested. They also run on a Raspberry Pi 4 with Raspberry Pi OS (based on Debian 13). [How PolyWAN is tested](testing.md) lists the machines and what runs on each.

## Release files

Every release on the [releases page](https://github.com/drsound/polywan/releases) includes:

| File | What |
|---|---|
| `polywan_2.1.2-1_amd64.deb`, `_arm64.deb`, `_armhf.deb` | packages for Debian, Ubuntu and Raspberry Pi OS |
| `polywan-2.1.2-1.x86_64.rpm`, `polywan-2.1.2-1.aarch64.rpm` | packages for Fedora, and for RHEL 10 and its derivatives (AlmaLinux, Rocky Linux) |
| `polywan-bin-2.1.2.aur.tar.gz` | the files of the AUR package `polywan-bin` for Arch Linux (its `PKGBUILD`, its install script and its `.SRCINFO`), to [build the package from](#from-the-aur-package) |
| `polywan-x86_64-unknown-linux-musl`, `polywan-aarch64-unknown-linux-musl`, `polywan-armv7-unknown-linux-musleabihf` | static binaries, for any distribution; the packages contain these same files |
| `polywan-x86_64-unknown-linux-musl.debug` and the same for each binary | its debugging symbols, for reading a core dump (see [debugging a crash or a hang](#debugging-a-crash-or-a-hang)) |
| `polywan.service`, `polywan.sysusers.conf` | the systemd unit and the `sysusers.d` file that creates the `polywan` group, for an installation from the static binary; the packages contain these same files |
| `SHA256SUMS` | the checksums of every file |
| `THIRD-PARTY-LICENSES`, `rust-std-copyright.html` | the licenses of the code linked into the binaries |
| `PROVENANCE.txt` | the source commit and the toolchain of the build |

A release candidate (`2.1.2-rc.1`) uses a dot in its version in file names (`polywan_2.1.2.rc.1-1_amd64.deb`). Release candidates are for testing, not for production, and are not published to the AUR or crates.io.

## Verifying a download

Every release file is signed with a GitHub artifact attestation proving that this repository's release workflow built it from the release tag. In the directory containing the downloaded files, verify the attestation of `SHA256SUMS` once with the [GitHub CLI](https://cli.github.com/), then check the downloaded files against it:

```sh
# SHA256SUMS was built by the release workflow, from the tag v2.1.2.
gh attestation verify SHA256SUMS --repo drsound/polywan \
  --signer-workflow drsound/polywan/.github/workflows/release.yml \
  --source-ref refs/tags/v2.1.2
# Every downloaded file must be listed with "OK". --ignore-missing skips
# the release's files you did not download, so check that none of yours
# is missing from the output.
sha256sum --check --ignore-missing SHA256SUMS
```

If a file does not match, the command prints `FAILED` and exits with status 1; download the file again and do not install it. To verify a single file directly, run `gh attestation verify FILE` with the same options.

## From the Debian package

For Debian 12 or later, Ubuntu 24.04 or later, and Raspberry Pi OS based on Debian 12 or later:

```sh
apt install ./polywan_2.1.2-1_amd64.deb
```

The package installs:

- `/usr/bin/polywan`, the man page `polywan(8)` and completions for bash, zsh and fish;
- the `polywan.service` unit, which is neither enabled nor started, and the [generator](local-policies.md#services-and-slices) `/usr/lib/systemd/system-generators/polywan-generator`, a link to the binary that gives registered services their start-up handshake;
- the `polywan` group, created through `systemd-sysusers` with no members; its members control the daemon (see [API](api.md#who-can-do-what));
- the example configuration `/usr/share/doc/polywan/examples/config.toml`, which is not an active configuration.

The package depends on `nftables` and `netbase`, recommends the system and user message buses and `libpam-systemd` (for local policies on services, the launcher and applications), and suggests `msmtp` for [email](email.md). Next, [configure and start it](#configuring-and-starting).

**Upgrade** by installing the newer package in the same way: `apt install ./polywan_2.1.2-1_amd64.deb`. A running daemon is restarted, while a stopped one stays stopped (see [upgrades and downgrades](#upgrades-and-downgrades)).

**Remove** with `apt remove polywan`, or run `apt purge polywan` to delete the state directory as well (see [removing PolyWAN](#removing-polywan)).

## From the .rpm package

For Fedora, and for RHEL 10 and its derivatives (AlmaLinux 10, Rocky Linux 10), on x86_64 and aarch64 (RHEL 9 and earlier have kernels older than 6.1), install the package with:

```sh
dnf install ./polywan-2.1.2-1.x86_64.rpm
```

It installs the same files as the Debian package, placing the zsh completion and the licences at Fedora's usual paths. It depends on `nftables` and `systemd`, and suggests `msmtp`. The package is tested with SELinux enforcing under the default policy of Fedora 44 and AlmaLinux 10, and needs no policy module. Next, [configure and start it](#configuring-and-starting).

The `.rpm` package is not signed with an OpenPGP key; its checksum and attestation (see [verifying a download](#verifying-a-download)) serve that role. By default, dnf does not check signatures on local package files; it does so only if `localpkg_gpgcheck` is enabled. If your system enables it, dnf refuses the package as unsigned; in that case, after verifying the download, disable that check for this single command, leaving signature checks for repository packages in place:

```sh
dnf --setopt=localpkg_gpgcheck=0 install ./polywan-2.1.2-1.x86_64.rpm
```

A system whose rpm policy itself requires signed packages still refuses the package; use the static binary there.

**Upgrade** with `dnf upgrade ./polywan-2.1.2-1.x86_64.rpm`. As with the Debian package, a running daemon is restarted (see [upgrades and downgrades](#upgrades-and-downgrades)).

**Remove** with `dnf remove polywan`, which also runs `polywan cleanup` (see [removing PolyWAN](#removing-polywan)). There is no purge; once cleanup has succeeded, delete `/var/lib/polywan` yourself if you no longer need it.

## From the AUR package

For Arch Linux and its derivatives, on x86_64, aarch64 and armv7. The `polywan-bin` package checks the checksum of the release's Debian package for your architecture and installs it at Arch Linux paths, providing the same files as the other packages. Every release includes the AUR package files (`PKGBUILD`, the install script and `.SRCINFO`) in `polywan-bin-2.1.2.aur.tar.gz`. Download the archive along with `SHA256SUMS`, [verify it](#verifying-a-download), then build and install the package:

```sh
# The archive holds the three files without a directory of their own.
mkdir polywan-bin
tar -xzf polywan-bin-2.1.2.aur.tar.gz -C polywan-bin
cd polywan-bin
# Read the PKGBUILD first: it downloads the release's .deb from GitHub and
# checks it against the checksum it carries. Run makepkg as your own user:
# it refuses to run as root.
makepkg -si
```

These same files are intended for the Arch User Repository, which was not admitting new accounts while 2.1 was being prepared; a release is published there once the AUR admits the account that maintains the package. When the AUR lists [polywan-bin](https://aur.archlinux.org/packages/polywan-bin), an AUR helper can install and upgrade it (`yay -S polywan-bin`, `paru -S polywan-bin`), or you can run `git clone https://aur.archlinux.org/polywan-bin.git` followed by `makepkg -si` in the cloned directory.

The package depends on `nftables` and `systemd`, and lists `msmtp` as optional. pacman's own hooks create the `polywan` group and reload systemd. Next, [configure and start it](#configuring-and-starting).

**Upgrade** by building the newer release's files in the same way, or from the AUR like any other AUR package (using your helper, or running `git pull` and `makepkg -si` again). Following Arch Linux convention, the upgrade **leaves a running daemon running the earlier version** and says so; run `systemctl restart polywan` to switch to the new version. Until then, registered services that start use the new handshake, which works with the earlier daemon.

**Remove** with `pacman -R polywan-bin`, which also runs `polywan cleanup` (see [removing PolyWAN](#removing-polywan)). There is no purge; once cleanup has succeeded, delete `/var/lib/polywan` yourself if you no longer need it.

## From the static binary

For other distributions, or for a manual installation. The binary is the same file that the packages install; the man page and shell completions are included only in the packages. Download the binary, `polywan.service`, `polywan.sysusers.conf` and `SHA256SUMS` from the same release and [verify them](#verifying-a-download). As root, run the following commands in the directory containing those files (shown here for x86_64):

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

These are the same paths that the packages use. The unit expects the binary at `/usr/bin/polywan`, and local changes belong in drop-ins (see [changing the unit](#changing-the-unit)), which upgrades leave untouched. Next, [configure and start it](#configuring-and-starting). Because `polywan generate-config` prints the example configuration installed by the packages, step 1 in that section becomes:

```sh
install -d -m 0755 /etc/polywan
polywan generate-config > /etc/polywan/config.toml
chmod 0600 /etc/polywan/config.toml
```

**Upgrade** using the verified files from the new release. Install the binary under a temporary name and move it into place, which replaces the file without writing into the running program, then install the updated unit and sysusers file and restart:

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

**Remove** PolyWAN in this order so that routing is removed while the binary still exists and the generator's drop-ins disappear with it:

```sh
systemctl disable --now polywan
# With a configuration elsewhere: polywan cleanup --config PATH
polywan cleanup
rm /usr/lib/systemd/system-generators/polywan-generator \
  /usr/lib/systemd/system/polywan.service /usr/lib/sysusers.d/polywan.conf
systemctl daemon-reload
rm /usr/bin/polywan
```

`polywan cleanup` keeps `/var/lib/polywan` while its manifest exists, meaning until everything has been removed (see [stopping](#stopping)). After that, delete `/var/lib/polywan`, `/etc/polywan` and the `polywan` group (`groupdel polywan`) if you no longer need them.

## From crates.io

With a Rust toolchain (1.89 or later), `cargo install --locked polywan` builds the latest release for the machine it runs on. The `--locked` flag keeps the dependency versions the release was tested and audited with; without it, Cargo picks the newest compatible versions at install time, which the release never saw. That binary uses the system's C library rather than musl, so account lookups also go through the system's name services.

Install the binary as `/usr/bin/polywan` with `install -m 0755 ~/.cargo/bin/polywan /usr/bin/polywan`. Then download `polywan.service`, `polywan.sysusers.conf` and `SHA256SUMS` for the same release, [verify them](#verifying-a-download), and continue as for the static binary above, starting from the generator link. The release's debug files do not match a binary you built.

## Configuring and starting

1. Write the configuration, starting from the example:

   ```sh
   install -D -m 0600 /usr/share/doc/polywan/examples/config.toml /etc/polywan/config.toml
   ```

   Edit the file to set your downlink and uplink interfaces, the uplinks' names, priorities and weights, and NAT; PolyWAN numbers the uplinks itself. See the [configuration reference](configuration.md) and the [recipes](recipes/). The file and its directories must belong to root and must not be writable by others.
2. If systemd-networkd manages the router's interfaces, disable its management of foreign rules and routes, or PolyWAN refuses to start; see the [systemd-networkd recipe](recipes/systemd-networkd.md).
3. Check the configuration and the system:

   ```sh
   polywan check-config
   ```

   This command reports findings as errors, warnings and information, each explained by its code in [limits and compatibility](limits.md). Resolve all errors before starting, except [`kill_switch_unmanaged_family`](limits.md#kill_switch_unmanaged_family) with global addresses, which still lets the daemon start in a degraded state.
4. Optionally, preview what PolyWAN would do: `polywan export-nft` prints its nftables table, and `polywan run --dry-run` computes every routing change once, logs it and exits without applying anything (see [the command line](api.md#the-command-line)).
5. Start the service, now and at every boot:

   ```sh
   systemctl enable --now polywan
   polywan status
   ```

`systemctl start` returns once PolyWAN has opened its sockets and made its first attempt to install its routing, whether that attempt succeeds or not. A running service or a successful reload says nothing about the health of the uplinks; check `polywan status` for that. If the daemon refuses the configuration, the service fails with exit status 78 and systemd does not restart it until you start it again. After any other failure, systemd restarts the service after 5 seconds. See [troubleshooting](troubleshooting.md#the-daemon-does-not-start).

Commands that act on the daemon (`drain`, `reload`, `portal-login` and the others listed in [the command line](api.md#the-command-line)) require membership of the `polywan` group. By contrast, `status` and `events` work for every local user unless you restrict them; see [who can do what](api.md#who-can-do-what).

## Without systemd

`polywan run` runs the daemon in the foreground, logs to standard error, and creates `/var/lib/polywan` and `/run/polywan` if they are missing. Under another service manager, run the daemon as root and restart it when it exits with any status other than 0 or 78. Send SIGTERM to stop it and SIGHUP to reload its configuration, or run `polywan reload`, which reloads and waits for the result. The daemon supports systemd's watchdog protocol (`WATCHDOG_USEC`) only through `NOTIFY_SOCKET`.

Send the log somewhere that always accepts it promptly, because PolyWAN waits for each line to be written. If the log goes to a file and its disk stops responding, health checks and failover stop too until the disk responds again, and not even systemd's watchdog can restart the daemon before then. The same applies to the unit if you redirect its log to a file (`StandardError=append:` or `file:`). The systemd journal, which the packaged unit uses, buffers thousands of lines before PolyWAN has to wait, so a pause of the journal or of its disk does not normally stop it; in tests, one of two minutes had no effect on failover.

After every exit of the daemon, whatever its status, run `polywan remove-offload` as root before starting it again, as the unit's `ExecStopPost=` does. This command removes the flowtable for [flow offload](flow-offload.md#stopping-crashes-and-other-service-managers), which would otherwise keep accelerating connections after a crash along routes and filtering that nothing updates any more.

Aside from the sandbox, which only the unit provides, the daemon behaves the same as under systemd. `polywan run --dry-run` is not a service mode: it computes one plan, logs it and exits.

## Changing the unit

Change the unit with a drop-in (`systemctl edit polywan`), never by editing the installed file, which upgrades replace. Run `systemctl daemon-reload` after editing a drop-in by hand. Some configuration settings require a drop-in:

**A configuration file elsewhere** than `/etc/polywan/config.toml`:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/polywan run --config /etc/router/polywan.toml
```

Package removal runs `polywan cleanup` only with the default path. With another path, stop the daemon and run `polywan cleanup --config PATH` yourself before removing the package.

**A control socket elsewhere** than `/run/polywan/api.sock` (`api.socket`): `systemctl reload` runs `polywan reload`, which uses the default socket, so the reload command needs the socket path too, and the socket's directory must be writable by the service. A directory below `/run` is best added to the unit's runtime directories, which systemd creates at every start, owned by root with mode 0755, and keeps writable inside the sandbox:

```ini
[Service]
ExecReload=
ExecReload=/usr/bin/polywan reload --socket /run/polywan-ctl/api.sock
RuntimeDirectory=polywan-ctl
```

`RuntimeDirectory=` adds to the unit's list, so `/run/polywan` (which holds the instance lock) stays. After changing the socket in both the configuration and the drop-in, restart the service rather than reloading it: a reload that changes the control socket closes the connection of the command that requested it, leaving its outcome unknown.

**A status socket elsewhere** (`api.status_socket`) needs its directory added in the same way, with `polywan status --socket PATH` for its clients. A directory outside `/run` needs `ReadWritePaths=` instead; it must exist before the service starts, owned by root and not writable by group or others.

**A state directory elsewhere** (`state_dir`) needs `ReadWritePaths=` and must be created beforehand with mode 0700, owned by root. The unit's `StateDirectory=` continues to create `/var/lib/polywan`, which then stays empty. The [configuration reference](configuration.md#state-directory) describes how to move an existing state directory.

The sandbox protects the system from the daemon as well as from the hooks and mail program it runs; see [email](email.md) for what a mail program can do inside it. Do not weaken the sandbox with `NoNewPrivileges=no` or by removing `ProtectSystem=`: such drop-ins are untested and not supported.

## The watchdog

The unit restarts the daemon when it stops making progress. Every 10 seconds or so, the daemon notifies systemd that the tasks its routing decisions depend on are still working: watching the kernel's routing changes, applying changes, deciding the paths' health and probing the lines. If no notification arrives for 30 seconds (`WatchdogSec=30s`), systemd ends the daemon with SIGABRT and starts it again 5 seconds later. A stall in email, hooks, `polywan status` clients or metrics scrapes never triggers a restart.

While the daemon is stuck, and until the restarted daemon has taken over, the routing stays as it was. The restart keeps connections whose routing is intact, as after a crash, and the next `daemon_started` event reports `watchdog`. If a stall recurs, systemd restarts the daemon each time, without limit.

The daemon deliberately leaves SIGABRT unhandled so that the kernel can write a core dump of the stuck state to help find the cause; see [debugging a crash or a hang](#debugging-a-crash-or-a-hang).

Use a drop-in to change the timeout or turn the watchdog off; 30 seconds is enough for the largest supported configurations on a Raspberry Pi 4:

```ini
[Service]
# Longer: a slow machine under heavy load. WatchdogSec=0 turns it off.
WatchdogSec=60s
```

## Debugging a crash or a hang

A crash, or a hang ended by the watchdog, can leave a core dump of the daemon, collected by whatever the kernel's `core_pattern` hands it to. Where `systemd-coredump` is installed and set up as that collector (the usual arrangement) and its storage settings keep the dump, `coredumpctl list polywan` lists the dumps and `coredumpctl info PID` shows one. A `core_pattern` that writes dumps to files needs an absolute path in a directory the service can write to.

**A core dump is not for public sharing.** It contains the daemon's memory, including the configuration and any email waiting to be sent. Never attach a core dump to a public issue: share it only with someone you trust, or inspect it yourself as described below and share the backtrace. For public sharing, use the redacted [diagnostic report](troubleshooting.md#asking-for-help-the-diagnostic-report).

The installed binary carries no debugging symbols so that it stays small. Instead, each release provides a separate file per binary, `polywan-TARGET.debug`, made from the same build. With those symbols, a debugger shows a backtrace with functions, source files and line numbers, though not variables. To read a dump, install `gdb`, download the `.debug` file for your architecture from the release that crashed, verify it (see [verifying a download](#verifying-a-download)), and place it under the binary's build ID where the debugger finds it:

```sh
# The build ID of the installed binary (readelf comes with binutils).
id=$(readelf -n /usr/bin/polywan | sed -n 's/.*Build ID: //p')
dir=/usr/lib/debug/.build-id/$(echo "$id" | cut -c1-2)
install -D -m 0644 polywan-x86_64-unknown-linux-musl.debug "$dir/$(echo "$id" | cut -c3-).debug"
# Pick the dump by its PID in the list, then type "bt" at gdb's prompt.
coredumpctl list polywan
coredumpctl debug PID
```

If PolyWAN has been upgraded since the crash, the installed binary no longer matches the dump. In that case, download the binary from the release that crashed as well, place it in the same directory as its `.debug` file, and open the dump with that binary, which lets the debugger find the debug file next to it:

```sh
coredumpctl dump PID --output=core
gdb ./polywan-x86_64-unknown-linux-musl core
```

A binary built by `cargo install` does not match the release's debug files.

## Upgrades and downgrades

Upgrading the `.deb` or `.rpm` package restarts the daemon only if it was running. The AUR package leaves the earlier version running until you restart it, and with the static binary you restart it yourself. Every package keeps the unit's enablement and masking and reloads systemd so that the registered services' handshakes run the new binary.

With the default `routing.on_shutdown = "keep"`, routing stays installed across the restart and the new daemon adopts what is intact. With that setting, when the state files match the new release's format and nothing else has changed in the meantime, established connections continue and health checks resume after the restart. With the kill switch on, some recent kernels can reset a connection to a line's local network at the instant of the restart; see [connections break](troubleshooting.md#connections-break). Between releases of 2.1 and later, while the earlier daemon still runs after its binary has been replaced, the handshake, the launcher and the command line keep working with it; when it exits, the unit's `ExecStopPost=` runs the new binary.

From 2.1 on, within 2.x, the configuration, the command line, the `/v1` API and the metric names stay compatible. Every file in `/var/lib/polywan` begins with a line naming its kind and format. The manifest keeps one format across all of PolyWAN 2.x from 2.1 on, extended only by additions, so every later 2.x release reads the manifests of earlier ones and keeps the numbers and settings they recorded. The other state files (the drain state, the health checkpoint and the rest) are never converted: any file in a different format is discarded with a line in the log, and a discarded drain state is reported with the uplinks that were drained, which start undrained. Whatever a discarded file recorded is lost, which can interrupt connections. Without the health checkpoint, for example, PolyWAN forgets a line's gateway that it was keeping after the provider withdrew it (`gateway_lost`). The [release notes](../CHANGELOG.md) state when a release changes a file's format.

Downgrades are not supported. If the daemon encounters a manifest of a later format, of another major version, or one that cannot be read, it stops with exit status 78; see [`state_unrecognised`](limits.md#state_unrecognised). A **clean start** removes what an earlier installation left and starts PolyWAN from an empty state directory. With the release that installed the routing, run `systemctl stop polywan` and `polywan cleanup`, then start PolyWAN; when that release is no longer available, [`state_unrecognised`](limits.md#state_unrecognised) gives the steps.

**Coming from 2.0.** PolyWAN 2.1 does not read the state of 2.0: if started over 2.0's manifest, it stops with exit status 78 and asks for a clean start. Perform the upgrade as a clean start in the following order. With 2.0 still installed, run `systemctl stop polywan`, followed by `polywan cleanup` (adding `--config PATH` if the configuration is elsewhere) to remove 2.0's routing and manifest, and continue only once that command succeeds. Next, install 2.1 and run `polywan check-config`, because some settings and defaults changed; the [release notes](../CHANGELOG.md) list them. Start 2.1 only once `polywan check-config` reports no error. Between the cleanup and the start, the machine routes as its operating system configures it.

## Stopping

With the default `routing.on_shutdown = "keep"`, `systemctl stop polywan` leaves the routing as it is, without health checks: a failed uplink stays in use until the daemon is running again. If the kill switch is on, its filter stays in place too, unrepaired, so nothing leaves outside the VPN until PolyWAN starts again or `polywan cleanup` removes it ([the kill switch](vpns-and-kill-switch.md#the-kill-switch)).

To remove PolyWAN's routing, stop the daemon and run `polywan cleanup`. It removes PolyWAN's rules, routes and nftables table, and restores the system settings it changed where they still have the value it set. With `on_shutdown = "cleanup"`, every stop does the same.

The unit gives the daemon 30 seconds to stop. If a cleanup is interrupted by that timeout, a crash or a failed kernel operation, the manifest in `/var/lib/polywan` keeps the record of what was installed. Run `polywan cleanup` again, as many times as needed; it deletes the manifest only once everything is removed. The order of these steps is described in [starting, stopping and cleaning up](how-it-works.md#starting-stopping-and-cleaning-up).

## Removing PolyWAN

Removing a package (`apt remove polywan`, `dnf remove polywan`, `pacman -R polywan-bin`) stops the service, runs `polywan cleanup` with `/etc/polywan/config.toml` before removing the binary, and then reloads systemd so that the generator's drop-ins disappear from the registered services. It skips the cleanup, and says so with instructions, when the daemon could not be stopped, when the configuration file is missing, or in a chroot or an alternative root, where the networking may not be the system's; removal continues anyway.

If the configuration is elsewhere (see [changing the unit](#changing-the-unit)), stop the daemon and run `polywan cleanup --config PATH` yourself before removing the package. If routing was left behind, install PolyWAN again, from a package or the static binary, and run `polywan cleanup --config PATH`. After a removal in a chroot or an alternative root, do this on the target system itself: boot it, stop PolyWAN there, restore the configuration that installation used, and run `polywan cleanup --config PATH` there. Never run it inside the chroot, whose networking is not the system's.

The `.rpm` and AUR packages also disable the unit; the Debian package forgets the enablement at purge.

`apt purge polywan` also deletes `/var/lib/polywan`, but only when it holds no manifest. If a manifest is present, PolyWAN's routing may still be installed and `cleanup` needs the manifest; purge then keeps the directory and says why. Purge never deletes `/etc/polywan`, configured paths elsewhere, or the `polywan` group. The `.rpm` and AUR packages have no purge: they leave `/var/lib/polywan`, `/etc/polywan` and the group for you to delete once the cleanup has succeeded.
