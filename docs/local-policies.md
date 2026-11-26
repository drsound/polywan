# Local policies on services, programs and applications

Local policies (`scope = "local"`) route the router's own new connections by who opens them. A `user` policy selects the sockets a user creates. The other kinds select a **group**: the sockets created in the control groups of a systemd service or slice (`unit`), of the programs you start with the launcher (`launcher`), or of a desktop application (`application`). PolyWAN marks each socket when it is created, so a policy decides the connections opened once its group is attached. This page describes the three kinds of group and what they cannot cover; [policies](how-it-works.md#policies) explains how local policies are evaluated beside the forwarded ones, and the [configuration reference](configuration.md#policies) lists the keys.

Groups need cgroup v2 and the kernel's BPF support, and are unavailable on Raspberry Pi OS; [groups](limits.md#groups) lists the requirements. `user` policies need neither.

## Limits of local policies

A local policy classifies a socket when it is created, so:

- Sockets created before their process joined a group, and sockets the kernel creates (a WireGuard transport, for example), are not marked, and existing sockets are never re-marked.
- Accepted sockets inherit the listener's mark.
- A program that sets its own `SO_MARK` overrides its group's value.
- A service that answers on unconnected UDP sockets without `IP_PKTINFO` has no source address at its lookup, so its replies follow its group's policies rather than the uplink the request arrived on.
- A policy classifies the socket's creator, so work done for it by a shared service (systemd-resolved, for example) follows that service's own classification.
- The sockets of a group that left the configuration keep a value that matches no group rule, so they follow later `user` policies or the default stage, and after `polywan forget group` the number's next group.
- The kernel's own sockets also carry uid 0, so a `user` policy for uid 0 classifies their lookups too; `check-config` warns about it. The overlays' transports are never classified by local policies.

A program that sets `SO_MARK` itself can join a group by writing that group's encoded value into the PolyWAN field of the mark (a supported interface for advanced users; `polywan status --details` shows the numbers). Writing any other value into the field is not supported: a selection value, for instance, routes like a forwarded selection and never reaches a local policy. Setting a mark takes `CAP_NET_ADMIN` or `CAP_NET_RAW`: a program that has one can join any group and so use that group's policies, under the kill switch the lines they authorise included (see [security](security.md#what-the-kill-switch-cannot-hold-back)).

## Services and slices

A local policy with `unit = "NAME.service"` **registers** that system service; with `unit = "NAME.slice"` it covers every service and scope that runs in the slice. A policy on a slice or service takes precedence over application and launcher policies for everything inside it, once PolyWAN has attached the slice or service: an application or a launched program in a covered control group follows the slice's policy, `polywan launch` refuses to start a program there (`covered_by_unit`), and the status says which groups are covered (`group_covered_by_unit`). A policy for `user.slice` therefore leaves `application` and `launcher` policies without effect for every user's session, and `check-config` warns about it. PolyWAN attaches a small kernel program to the unit's control group, which gives every socket created there the group's value; the system manager says which control group that is, over the system message bus (D-Bus).

```toml
# Send the connections of backup.service through the line called "fibre".
# With fallback = "block", they are refused while fibre is down, and the
# service does not start without PolyWAN.
[[policy]]
name = "backup-via-fibre"
scope = "local"
unit = "backup.service"
uplink = "fibre"
fallback = "block"
```

**The start-up handshake.** So that a registered service's first connection is already in its group, PolyWAN's systemd generator (`/usr/lib/systemd/system-generators/polywan-generator`, installed by the packages) reads `/etc/polywan/config.toml` at every `systemctl daemon-reload` and at boot, and adds to each registered service a drop-in, `/run/systemd/generator/NAME.service.d/polywan-attach.conf`:

```ini
[Unit]
After=polywan.service

[Service]
ExecStartPre=+/usr/bin/polywan attach --unit backup.service --fail-closed
```

Before the service's main process starts, `polywan attach --unit` asks the daemon to attach the service's control group, so its main process starts inside the group. The daemon recognises the service by the control group of the process that asks, never by the name alone: another service cannot borrow a group by naming it. `--fail-closed` is there when a policy of the group is terminal, and `--socket PATH` when `api.socket` is not the default. The drop-in adds no `Wants=` or `Requires=`: PolyWAN never starts a service. `systemctl cat NAME.service` shows it.

The generator needs only the configuration file itself. If the file has an error that PolyWAN refuses (a wrong value, an unknown key), the generator still writes the handshakes for the services the file names, and keeps `--fail-closed`: a service with a terminal policy still does not start without PolyWAN, also at a boot where PolyWAN cannot start. If the file cannot be parsed at all (a missing quote or bracket, a key written twice), or is not owned by root, no handshake is written at the next `systemctl daemon-reload` or boot, for any service: the status shows the handshakes as missing (`handshake_mismatch`), and services with a terminal policy start without their block until you repair the file and run `systemctl daemon-reload`. Run `polywan check-config` after every edit.

What the handshake does when it cannot attach:

- PolyWAN is starting or restarting: `attach` starts new attempts for up to 30 seconds; an attempt already under way may finish after that, so the handshake can take up to about 45 seconds in all. systemd's default start timeout (90 seconds) leaves room for it; a service with a shorter `TimeoutStartSec=`, or with slow commands before the handshake, may need more.
- PolyWAN is stopped, failed, masked or not installed: `attach` decides at once, without waiting.
- The system manager does not give PolyWAN the service's control group within about 7 seconds (a busy or slow boot): for a service whose group is terminal, `attach` asks again within the same 30 seconds, and the service starts in its group as soon as the manager answers; any other service gets its answer at once and, unless its handshake has `--fail-closed`, starts without its group and is attached in place when the manager answers.
- In both cases, and whenever PolyWAN answers that the service starts without its group (groups unavailable, a conflict, a service added to the file but not reloaded yet), a service whose group is terminal does not start: its journal says `does not start` or `may not start`, with the reason and what to do. Any other service starts without its group, with a warning in its journal (`starts without its group`), and its connections follow the default stage until it is restarted with PolyWAN running.

PolyWAN attaches a registered service that is already running when it is registered, and at every start of the daemon, *in place*: its new sockets are marked, those it already has are not. A slice has no handshake: its control group is attached when the system manager reports it, and everything below it is covered from then on.

**When PolyWAN starts**, it reads every registered service's handshake as systemd loaded it, and asks systemd to reload its units (as `systemctl daemon-reload` does) when one is missing or out of date, so that a service registered by an edit of the file gets its handshake without your help. A reload that registers or deregisters a service, or changes its class (falling through or terminal), asks for it too, and is confirmed only once those services' handshakes match; otherwise `polywan reload` reports a partial application naming them (`handshake_mismatch`). PolyWAN reads the handshakes again after every reload of systemd's units, yours included.

**What the status shows.** `polywan status` lists every registered service with its handshake and its attachment:

| Handshake | Meaning |
|---|---|
| `effective` | systemd runs PolyWAN's handshake with the right arguments |
| `missing` | no handshake: the generator did not run since the service was registered, is not installed, or a drop-in that sorts after `polywan-attach.conf` resets `ExecStartPre=` |
| `shadowed` | a drop-in of your own named `polywan-attach.conf`, in `/etc/systemd/system/NAME.service.d/` for example, hides the generated one |
| `ignored` | the line has the `-` flag, so a refused handshake no longer stops the service |
| `wrong_arguments` | the line runs another binary, names another unit, socket or `--fail-closed`, or lacks the `+` flag |

Any handshake other than `effective` makes the status `degraded` with `handshake_mismatch`, whose detail says what to change. A drop-in named `override.conf` (what `systemctl edit` writes) sorts before `polywan-attach.conf`, so the handshake still runs after its `ExecStartPre=` lines.

| Attachment | Meaning |
|---|---|
| `attached` | attached by its handshake: every socket of its main process is marked |
| `attached_in_place` | attached while running: sockets older than the attachment are not marked, which matters for a terminal policy; restart the service to cover them (`service_attached_in_place`) |
| `coverage_unknown` | attached before a crash of PolyWAN whose record was lost: whether older sockets are marked is not known |
| `unattached` | running without its group, with the reason (`service_unattached`) |
| `kept_from_starting` | its handshake stopped it, until it runs (`service_kept_from_starting`). With `Restart=`, a service kept from starting while PolyWAN is down can use up its start limit (`StartLimitBurst=`): start it again with `systemctl reset-failed NAME.service` and `systemctl start NAME.service` once PolyWAN runs |
| `stopped` | not running |

**Names and aliases.** A group is keyed by the name as the configuration writes it. A name that is an alias (`Alias=` in the unit's `[Install]` section, or a symbolic link) designates the unit systemd resolves it to now: `check-config` says so (`unit_alias`), the status shows the unit, and when an alias is pointed at another unit the group follows it at the next `systemctl daemon-reload`. `systemctl disable` removes an alias declared with `Alias=`: the name then designates no unit, and `check-config` warns about an unknown service. Two names of one service in two policies are refused (`group_conflict`), because a control group can carry only one group's value.

**Services the generator leaves alone.** Some services start before PolyWAN or are needed for its start, so a handshake would wait for PolyWAN while PolyWAN waits for them. The generator writes nothing for `nftables.service`, `systemd-networkd.service`, `NetworkManager.service`, `systemd-resolved.service`, `dbus.service` and `dbus-broker.service`, and `check-config`, startup and `reload` refuse a policy that names one of them, under any of its names, or any service that `polywan.service` is ordered after, directly or through other units (`service_ordering_cycle`). For systemd-resolved, select its user instead: `user = "systemd-resolve"`. A cycle that only the running system shows, or a refused file left on disk, can still reach a boot, where systemd breaks the cycle by dropping one of the jobs and says so in its journal.

**The message bus.** Groups selected by `unit` need the system message bus (the `dbus` or `dbus-broker` package), which every desktop and most servers run. Without it, those groups are unavailable: the status is `degraded` with `groups_unavailable` and the remedy (install and enable D-Bus, then restart PolyWAN), each handshake is answered at once without an attachment, and a terminal slice makes startup exit with status 78. When the bus is late at boot, PolyWAN does not wait for it, except with a terminal slice (up to 30 seconds); the services that start meanwhile are attached in place once the system manager answers. After `systemctl daemon-reexec` or a restart of the bus, PolyWAN subscribes again and attaches what started meanwhile.

**Not covered:**

- commands of the service that run before PolyWAN's handshake (earlier `ExecStartPre=` lines) and sockets that systemd creates for it (socket activation);
- processes of an earlier run that the service's `KillMode=` left in its control group: the sockets they created before the attachment stay unmarked, although the status shows the service as `attached` once its handshake reuses that attachment;
- the user's own services (`systemctl --user`): `unit` selects system services and slices only;
- work the service has done outside its control group: a `crontab` or `at` job, a login over `ssh localhost`, a program a D-Bus activation starts, a lingering user manager of its account. A `unit` policy follows the control group, it does not confine an account: to keep a service account's traffic in a selection, add a `user` policy for the account beside it.

**A slice that holds PolyWAN.** `check-config`, startup and `reload` refuse a `unit` that names a slice containing `polywan.service` (`system.slice`, for example), because PolyWAN's own connections (health checks, DNS, email) would then follow that group's policies. They ask the system manager, which may not answer in time on a busy system or early at boot; whatever they could see, PolyWAN never attaches a control group that holds its own process: such a group stays unattached, its processes follow none of its policies, and the status is `degraded` with `config_invalid`, naming the group, until you correct the configuration. Name a narrower slice, or the services themselves.

## Programs: the launcher

A local policy with `launcher = "NAME"` covers the programs you start with `polywan launch`, from a terminal, a script or a desktop shortcut:

```toml
# Programs started with "polywan launch work -- PROGRAM" use the line
# called "fibre"; with fallback = "balance" they use the others while
# fibre is down.
[[policy]]
name = "work-via-fibre"
scope = "local"
launcher = "work"
uplink = "fibre"
fallback = "balance"
```

```sh
polywan launch work -- firefox --new-instance --profile ~/.work-profile
```

`polywan launch NAME -- PROGRAM [ARGS]` asks your user manager (`systemd --user`) for a scope of its own, `polywan-NAME-XXXXXXXX.scope` (eight random hexadecimal digits; `systemctl --user status` shows it), moves itself into it, and asks PolyWAN to attach that scope to the group. Only then does it replace itself with PROGRAM, so every socket that PROGRAM and its children create is marked from the first. It needs membership of `api.group` (`polywan` by default), which gives every control operation, not only launches (see [who can do what](api.md#who-can-do-what)). Run by root, it uses a scope of the system manager instead.

PolyWAN checks the scope itself, never the name you give: it must be the caller's own scope, below the caller's user manager (for root, a scope of the system manager), and must not hold or nest another group's control group or PolyWAN's own. When it refuses, or the attachment fails, PROGRAM does not run and `polywan launch` exits with status 1, saying why and what to do (the reasons are listed under [launch](api.md#launch)); a failed launch is not tried again later. When groups are unavailable, a group whose policies all fall through runs PROGRAM without its group, with a warning; a terminal one refuses. Once PolyWAN accepts, a PROGRAM that does not exist exits with status 127, and one that cannot be run with 126, as `env` does.

The launcher reaches your user manager through your session's message bus, `$XDG_RUNTIME_DIR/bus`. Desktop sessions have it; a server reached over SSH may not: install the package `dbus-user-session` (Debian and Ubuntu), then log out and in again. `sudo -u USER` and `runuser` keep the caller's `XDG_RUNTIME_DIR`, so when that directory is not the user's own, the launcher uses `/run/user/UID/bus` of the user it runs as.

**Programs that move to a scope of their own.** Chromium and the programs built on it (Electron programs such as Visual Studio Code, Slack or Discord) move their main process into a scope of their own, `app-ID-PID.scope`, soon after they start, `snap run` moves a Snap application (Ubuntu's Firefox, for example) into its `snap.NAME.APP-UUID.scope`, and `flatpak run` a Flatpak application into its `app-flatpak-ID-NUMBER.scope`. PolyWAN follows such a move into the launch's group: while a launcher group exists it watches the slices where user managers put applications, and when a scope of this kind appears it attaches the scope to the group of a launch of the same user if it can prove that the moved process comes from that launch: the process is the launched program itself, or it descends from a process still in the launch scope, and it started after the launch. A followed scope is attached for as long as it lives, also after the launch scope ends. A launch awaits such moves for at least a minute, and for as long as its scope or its launched program lives; a launched program that moves again later is followed again.

Following is eventual: the sockets the program creates between its move and the attachment, usually a few milliseconds, are not marked, and are never re-marked. Under a terminal policy those few connections follow the default stage instead of being refused.

Nothing is guessed. When the chain from the launch is gone, typically because a wrapper script started the program in the background and exited before the program moved, PolyWAN cannot prove where the scope comes from and does not attach it: when the scope appears within a minute of a launch of that user, the status lists the scope under `unmatched_scopes` for 10 minutes (`unmatched_scope`, an information), with the command that attaches it by hand, `polywan attach NAME --pid PID`. It can also be an unrelated application of the same user that started in that minute; applications started later, for example from the desktop's menu while a launched browser stays open, are not reported, nor are the scopes of programs launched before PolyWAN restarted. PolyWAN judges a new scope within a few seconds of its appearance; one it finds only later, for example after its watches overflowed, is not reported. When the proof holds but the attachment fails (another group already has the scope, typically an [application](#applications) policy that names the same program, PolyWAN's bound on attachments is reached, the kernel refuses), the launch is `launch_not_followed` with the reason and the same command, and PolyWAN keeps trying while the scope lives; a `launch_not_followed` event says so once per scope.

PolyWAN records each launch in its runtime directory (`/run/polywan/attachments.json`, readable by root only) before it acknowledges it, so that following continues across a restart of PolyWAN. When the record cannot be written, the launch still runs in its group and is followed while PolyWAN runs: the launcher prints a warning, and the status lists the launch under `launches_not_followable` (`launch_not_followable`) until a later write records it. A launch found at PolyWAN's start without its record is listed the same way: its own scope stays in its group, but its moves are not followed. Programs attached with `polywan attach --pid` and programs that root launches are not followed.

**A program that already runs.** `polywan attach NAME --pid PID` attaches the control group of a running process: a scope or service of your user manager (for root, of any user manager, or a scope of the system manager). Only your own processes can be attached, except by root. The whole control group is attached, so every process in it is marked, not only PID; its new sockets are marked, its existing ones are not, and pooled connections it already holds keep their path. A system service is refused: select it with `unit =` instead. A running Chromium-based browser has two control groups, its launch scope (where its network service runs until it restarts) and its `app-ID-PID.scope`: attach a process of each.

**Logging out.** A launched program lives in your user manager, which systemd stops when you log out of your last session unless lingering is on, so a program started over SSH with `polywan launch work -- PROGRAM &` ends at logout (logind's `UserStopDelaySec=` can delay it), like any `systemd-run --user` program. To keep it running, enable lingering for the user: `loginctl enable-linger USER`. Desktop sessions are not affected in practice.

**Not covered:**

- sockets PROGRAM inherits from the shell or program that started the launcher;
- processes that leave the scope in other ways: a program started from inside it through `uwsm-app` or `systemd-run --scope` runs in a scope of its own whose name gives no process, which PolyWAN cannot tie to the launch (an [application](#applications) policy can select it by its id);
- the sockets a moving program creates before PolyWAN follows it, the moves of a launch whose chain is gone (see above), and a program that an `application` policy also names (see [applications](#applications));
- a program that sets its own `SO_MARK`;
- a single-instance program (a browser, an Electron or GApplication program) that hands the launch to an instance already running outside the group: the launch is attached, but the window belongs to the other instance. Web applications and links opened with `xdg-open` go to the browser that receives them. Attach the running instance (`polywan attach`), or start a separate instance (for Chromium-based browsers, `--user-data-dir` with a profile of its own);
- name lookups made through a shared resolver (systemd-resolved): they follow the resolver's own classification, also under a terminal policy; the program's own DNS, DNS-over-HTTPS and DNS-over-TLS sockets follow its group.

PolyWAN bounds the control groups it attaches, in all and per user, keeping room for services and slices; [groups](limits.md#groups) gives the numbers. A launcher group removed from the configuration by a reload is detached; programs already running keep the marks of the sockets they created. PolyWAN keeps a launch's attachment across its own restarts and removes it when the scope ends. Under the [kill switch](vpns-and-kill-switch.md#the-kill-switch), a policy that sends a launcher group directly through a line is an authorisation that any member of `api.group` can claim for any program.

## Applications

A local policy with `application = "ID"` covers an application however the desktop starts it: from its menu or dock, a key binding, a link opened by another program, or D-Bus activation. Desktops start each application in a control group of its own, named after the application by systemd's scheme, and PolyWAN puts those control groups in the group.

```toml
# Chromium, however the desktop starts it, uses the line called "fibre";
# with fallback = "balance" it uses the others while fibre is down.
# "polywan applications" shows the id to write while the program runs.
[[policy]]
name = "browser-via-fibre"
scope = "local"
application = "org.chromium.Chromium"
uplink = "fibre"
fallback = "balance"
```

**The id.** Run the application, then `polywan applications`: it lists, per user, the id of each application running and how many instances run (see [applications](api.md#applications)). The id is the one the desktop or the program's launcher writes into the name of its control group, which is often, but not always, the name of its desktop file: Arch Linux's Chromium, whose desktop file is `chromium.desktop`, runs as `org.chromium.Chromium`. The names it reads:

| Control group | Id |
|---|---|
| `app-ID-RANDOM.scope`, `app-LAUNCHER-ID-RANDOM.scope` (GNOME writes `app-gnome-…`, Hyprland's bindings `app-Hyprland-…`, Flatpak `app-flatpak-…`, `app-flatpak-io.neovim.nvim-155856213.scope` for example) | `ID` |
| `app-ID@RANDOM.service`, `app-LAUNCHER-ID@RANDOM.service`, `app-ID.service` | `ID` |
| `dbus-:1.9-ID@0.service`, an application D-Bus starts (`org.gnome.Nautilus`, for example) | `ID` |
| `snap.NAME.APP-UUID.scope`, a Snap application (Ubuntu's Firefox) | `snap.NAME.APP` (`snap.firefox.firefox`) |

systemd writes a `-` inside an id as `\x2d` in the control group's name; write the id as `polywan applications` shows it, with the plain `-`. A name that starts like an application's but does not follow the scheme is listed as "not an application id": no policy can name it, so start that program with [the launcher](#programs-the-launcher) instead.

**When it applies.** PolyWAN watches the slices where the user managers of every user put applications, and attaches a matching control group as soon as it appears, usually before the application's process is in it, so its sockets are marked from the first. Attachment is still eventual: a control group that PolyWAN finds already running (at its start, or at a reload that adds the policy) is attached in place, with its older sockets unmarked, and a program that connects at once and exits before PolyWAN has seen its control group may not be marked at all. An `application` policy covers that application for every user of the machine; a program started from a terminal runs in the terminal's control group, not as an application, so it is not covered: start it with `polywan launch`. The status lists each attached control group under its group.

**Ids are labels, not proofs.** The id is a name the user's programs choose: any user can start a program of theirs under any id (`systemd-run --user --scope --unit=app-ID-1.scope PROGRAM`), so an `application` policy selects what the user's session calls that application, not a verified program. PolyWAN checks only that the control group is a scope or service of a user manager, never a system service, another group's control group or PolyWAN's own. So under the [kill switch](vpns-and-kill-switch.md#the-kill-switch), a policy that sends an `application` group directly through a line is an authorisation that every user with a user manager can claim for any of their programs; `unit` and `user` policies cannot be claimed this way.

**Conflicts and bounds.** A control group carries one group's value: between application and launcher groups, the first attachment stays; a slice or service named by `unit` wins over both. An application policy attaches its control group as soon as it appears, before a launch can be followed into it: so a program that moves to a scope of its own (Chromium, an Electron program, a Snap application) stays in its `application` group when you also start it with `polywan launch`, and the launch is reported as not followed (`launch_not_followed`, reason `group_conflict`). To have such a program follow a launcher group, do not also name it in an `application` policy. The other way round holds too: when you add the `application` policy (and reload) while a launched program already follows its launcher group, it stays there, and the status shows the application's `group_conflict` until that program ends. PolyWAN attaches at most 256 application control groups per user (one per running instance); a user's further failures of one kind are reported once (a warning and an event), the status listing each. It looks only at slices systemd could have made (names of unit characters, at most 16 levels below `app.slice` or `app-graphical.slice`), and watches at most 1024 control groups of user managers, 64 per user; when a watch is refused by these bounds or by the kernel (`fs.inotify.max_user_watches`, shared with every program of root), the status shows `scope_watch_limit` with the remedy, and PolyWAN looks for the control groups it cannot watch every 30 seconds, so an application started meanwhile is attached up to 30 seconds late.
