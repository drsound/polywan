# Local policies on services, programs and applications

Local policies (`scope = "local"`) route the router's own new connections by who opens them. A `user` policy selects the sockets a user creates. The other kinds select a **group**: the sockets created in the control groups of a systemd service or slice (`unit`), of programs started with the launcher (`launcher`), or of a desktop application (`application`). PolyWAN marks each socket when it is created, so a policy decides the connections opened once its group is attached. This page describes the three kinds of group and what they cannot cover. [policies](how-it-works.md#policies) explains how local policies are evaluated beside forwarded ones, and the [configuration reference](configuration.md#policies) lists the keys.

Groups require cgroup v2 and the kernel's BPF support, and are unavailable on Raspberry Pi OS; [groups](limits.md#groups) lists the requirements. `user` policies need neither cgroup v2 nor BPF.

From who opens a connection to the line it takes:

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart TD
    user["user<br/>an account's connections"]
    unit["unit<br/>a systemd service or slice"]
    launcher["launcher<br/>programs started<br/>with polywan launch"]
    app["application<br/>a desktop application"]
    unit & launcher & app --> group["Group<br/>their control groups:<br/>every socket created there is marked"]
    user --> policy
    group --> policy["The first local policy<br/>that matches decides"]
    policy --> sel{{"Its selection has a selected line?"}}
    sel -- yes --> line["Through one of<br/>its selected lines"]
    sel -- "no, falling through" --> def["The default stage, like<br/>connections no policy claims"]
    sel -- "no, terminal" --> rej["Refused"]
    classDef pw fill:#dbeafe,stroke:#2563eb,color:#111827
    classDef ok fill:#dcfce7,stroke:#16a34a,color:#111827
    classDef no fill:#fee2e2,stroke:#dc2626,color:#111827
    class policy pw
    class line ok
    class rej no
```

## Limits of local policies

A local policy classifies a socket when it is created:

- Sockets created before their process joined a group, and sockets created by the kernel (a WireGuard transport, for example), are not marked. Existing sockets are never re-marked.
- Accepted sockets inherit the listener's mark.
- A program that sets its own `SO_MARK` overrides its group's value.
- A service that answers on unconnected UDP sockets without `IP_PKTINFO` has no source address at lookup, so its replies follow its group's policies rather than the uplink the request arrived on.
- A policy classifies the socket's creator, so work done on its behalf by a shared service (systemd-resolved, for example) follows that service's own classification.
- Sockets of a group removed from the configuration keep a value that matches no group rule, so they follow later `user` policies or the default stage. After `polywan forget group`, they follow whatever group next takes that number.
- The kernel's own sockets also carry uid 0, so a `user` policy for uid 0 classifies their lookups too; `check-config` warns about this. Overlay transports are never classified by local policies.

A program that sets `SO_MARK` itself can join a group by writing that group's encoded value into the PolyWAN field of the mark. This is a supported interface for advanced users, and `polywan status --details` shows the numbers. Writing any other value into the field is not supported: a selection value, for instance, routes like a forwarded selection and never reaches a local policy. Setting a mark requires `CAP_NET_ADMIN` or `CAP_NET_RAW`. A program with either capability can join any group and use its policies, including the lines they authorise under the kill switch; see [security](security.md#what-the-kill-switch-cannot-hold-back).

## Services and slices

A local policy with `unit = "NAME.service"` **registers** that system service; with `unit = "NAME.slice"` it covers every service and scope that runs in the slice. Once PolyWAN has attached a slice or service, its policy takes precedence over application and launcher policies for everything inside it. An application or launched program in a covered control group follows the slice's policy, `polywan launch` refuses to start a program there (`covered_by_unit`), and the status reports which groups are covered (`group_covered_by_unit`). A policy for `user.slice` therefore leaves `application` and `launcher` policies without effect for every user's session, and `check-config` warns about it.

The system manager reports the unit's control group over the system message bus (D-Bus), and PolyWAN attaches a small kernel program to it. That program gives every socket created there the group's value.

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

**The start-up handshake.** To ensure a registered service's first connection is already in its group, PolyWAN's systemd generator (`/usr/lib/systemd/system-generators/polywan-generator`, installed by the packages) reads `/etc/polywan/config.toml` at boot and on every `systemctl daemon-reload`. For each registered service, it writes a drop-in at `/run/systemd/generator/NAME.service.d/polywan-attach.conf`:

```ini
[Unit]
After=polywan.service

[Service]
ExecStartPre=+/usr/bin/polywan attach --unit backup.service --fail-closed
```

`polywan attach --unit` runs before the service's main process and asks the daemon to attach the service's control group, so the main process starts inside the group. The daemon recognises the service by the control group of the calling process, never by name alone: another service cannot borrow a group by naming it. The drop-in includes `--fail-closed` when a policy of the group is terminal, and `--socket PATH` when `api.socket` is not the default. It adds no `Wants=` or `Requires=`: PolyWAN never starts a service. `systemctl cat NAME.service` shows the drop-in.

The handshake of `backup.service`, step by step:

```mermaid
sequenceDiagram
    participant S as systemd
    participant A as polywan attach
    participant P as PolyWAN
    participant U as backup.service
    Note over S,A: ExecStartPre= of the generated drop-in
    S->>A: runs it before the main process
    A->>P: attach this service
    P->>S: the unit's control group?
    S-->>P: control group
    Note over P: checks that the caller is in it,<br/>attaches the group's program
    alt attached
        P-->>A: attached
        A-->>S: success
        S->>U: starts the main process
        Note over U: its sockets are marked<br/>from the first
    else unattached
        Note over P: groups unavailable, a conflict,<br/>or a group that is not terminal<br/>whose manager is slow to answer
        P-->>A: unattached
        Note over S,U: With --fail-closed (a terminal policy) the service does not start.<br/>Without it, it starts without its group, with a warning.
    else final refusal
        P-->>A: refused
        Note over S,U: The service does not start.
    end
```

The generator needs only the configuration file itself. If the file contains an error that PolyWAN refuses (a wrong value or an unknown key), the generator still writes the handshakes for the services named in the file and keeps `--fail-closed`. A service with a terminal policy therefore still does not start without PolyWAN, even at a boot where PolyWAN cannot start. If the file cannot be parsed at all (a missing quote or bracket, or a key written twice) or is not owned by root, the generator writes no handshake for any service at the next `systemctl daemon-reload` or boot. In that case, the status shows the handshakes as missing (`handshake_mismatch`), and services with a terminal policy start without their block until you repair the file and run `systemctl daemon-reload`. Run `polywan check-config` after every edit.

What the handshake does when it cannot attach:

- PolyWAN is starting or restarting: `attach` starts new attempts for up to 30 seconds; an attempt already under way may finish after that, so the handshake can take up to about 45 seconds in all. systemd's default start timeout (90 seconds) leaves room for it; a service with a shorter `TimeoutStartSec=`, or with slow commands before the handshake, may need more.
- PolyWAN is stopped, failed, masked or not installed: `attach` decides at once, without waiting.
- The system manager does not give PolyWAN the service's control group within about 7 seconds (during a busy or slow boot): for a service whose group is terminal, `attach` asks again within the same 30 seconds, and the service starts in its group as soon as the manager answers. Any other service receives its answer at once and, unless its handshake has `--fail-closed`, starts without its group and is attached in place when the manager answers.
- When PolyWAN stays unreachable in either of the first two cases, and whenever it answers that the service starts without its group (groups unavailable, a conflict, or a service added to the file but not reloaded yet), a service whose group is terminal does not start: its journal says `does not start` or `may not start`, with the reason and what to do. Any other service starts without its group, with a warning in its journal (`starts without its group`), and its connections follow the default stage until it is restarted with PolyWAN running.

PolyWAN attaches a registered service *in place* if it is already running when it is registered or when PolyWAN starts: its new sockets are marked, while those it already has are not. A slice has no handshake: its control group is attached when the system manager reports it, and everything below it is covered from then on.

**When PolyWAN starts**, it reads every registered service's handshake as loaded by systemd. If any handshake is missing or out of date, PolyWAN asks systemd to reload its units (as `systemctl daemon-reload` does), so a service registered by editing the file receives its handshake without your help. A configuration reload that registers or deregisters a service, or changes its class (falling through or terminal), asks systemd to reload its units as well. The reload is confirmed only once those services' handshakes match; otherwise `polywan reload` reports a partial application naming them (`handshake_mismatch`). PolyWAN reads the handshakes again after every reload of systemd's units, yours included.

**What the status shows.** `polywan status` lists every registered service with its handshake and its attachment:

| Handshake | Meaning |
|---|---|
| `effective` | systemd runs PolyWAN's handshake with the right arguments |
| `missing` | no handshake: the generator did not run since the service was registered, is not installed, or a drop-in that sorts after `polywan-attach.conf` resets `ExecStartPre=` |
| `shadowed` | a drop-in of your own named `polywan-attach.conf`, in `/etc/systemd/system/NAME.service.d/` for example, hides the generated one |
| `ignored` | the line has the `-` flag, so a refused handshake no longer stops the service |
| `wrong_arguments` | the line runs another binary, names another unit, socket or `--fail-closed`, or lacks the `+` flag |

Any handshake other than `effective` sets the status to `degraded` with `handshake_mismatch`, and its detail says what to change. A drop-in named `override.conf` (which `systemctl edit` writes) sorts before `polywan-attach.conf`, so the handshake still runs after its `ExecStartPre=` lines.

| Attachment | Meaning |
|---|---|
| `attached` | attached by its handshake: every socket of its main process is marked |
| `attached_in_place` | attached while running: sockets older than the attachment are not marked, which matters for a terminal policy; restart the service to cover them (`service_attached_in_place`) |
| `coverage_unknown` | attached before a crash of PolyWAN whose record was lost: whether older sockets are marked is not known |
| `unattached` | running without its group, with the reason (`service_unattached`) |
| `kept_from_starting` | its handshake stopped it, until it runs (`service_kept_from_starting`). With `Restart=`, a service kept from starting while PolyWAN is down can use up its start limit (`StartLimitBurst=`): start it again with `systemctl reset-failed NAME.service` and `systemctl start NAME.service` once PolyWAN runs |
| `stopped` | not running |

**Names and aliases.** A group is keyed by the name written in the configuration. If that name is an alias (`Alias=` in the unit's `[Install]` section, or a symbolic link), it designates whichever unit systemd currently resolves it to. `check-config` reports the alias (`unit_alias`), the status shows the resolved unit, and when an alias is pointed at another unit, the group follows it at the next `systemctl daemon-reload`. `systemctl disable` removes an alias declared with `Alias=`: the name then designates no unit, and `check-config` warns about an unknown service. Two names for the same service in two policies are refused (`group_conflict`), because a control group can carry only one group's value.

**Services the generator leaves alone.** Some services start before PolyWAN or are needed for it to start, so a handshake would wait for PolyWAN while PolyWAN waits for them. The generator writes nothing for `nftables.service`, `systemd-networkd.service`, `NetworkManager.service`, `systemd-resolved.service`, `dbus.service` and `dbus-broker.service`. In addition, `check-config`, startup and `reload` refuse any policy that names one of them under any of its names, or that names any service `polywan.service` is ordered after, directly or through other units (`service_ordering_cycle`). For systemd-resolved, select its user instead: `user = "systemd-resolve"`. A cycle visible only on the running system, or a refused file left on disk, can still reach a boot, where systemd breaks the cycle by dropping one of the jobs and says so in its journal.

**The message bus.** Groups selected by `unit` need the system message bus (the `dbus` or `dbus-broker` package), which every desktop and most servers run. Without it, those groups are unavailable. The status is `degraded` with `groups_unavailable` and the remedy (install and enable D-Bus, then restart PolyWAN), each handshake is answered at once without an attachment, and a terminal slice causes startup to exit with status 78. When the bus is late at boot, PolyWAN does not wait for it unless there is a terminal slice, in which case it waits up to 30 seconds. Services that start in the meantime are attached in place once the system manager answers. After `systemctl daemon-reexec` or a bus restart, PolyWAN subscribes again and attaches anything that started in the meantime.

**Not covered:**

- commands of the service that run before PolyWAN's handshake (earlier `ExecStartPre=` lines) and sockets that systemd creates for it (socket activation);
- processes from an earlier run that the service's `KillMode=` left in its control group: the sockets they created before the attachment remain unmarked, although the status shows the service as `attached` once its handshake reuses that attachment;
- a user's own services (`systemctl --user`): `unit` selects system services and slices only;
- work carried out for the service outside its control group: a `crontab` or `at` job, a login over `ssh localhost`, a program started by D-Bus activation, or a lingering user manager for its account. A `unit` policy follows the control group rather than confining an account. To keep a service account's traffic in a selection, add a `user` policy for the account beside it.

**A slice that holds PolyWAN.** `check-config`, startup and `reload` refuse a `unit` that names a slice containing `polywan.service` (`system.slice`, for example), because PolyWAN's own connections (health checks, DNS, email) would then follow that group's policies. To check this, they ask the system manager, which may not answer in time on a busy system or early at boot. Regardless of what those checks could see, PolyWAN never attaches a control group that holds its own process. Such a group stays unattached, its processes follow none of its policies, and the status is `degraded` with `config_invalid`, naming the group, until you correct the configuration. Name a narrower slice, or the services themselves.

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

`polywan launch NAME -- PROGRAM [ARGS]` asks your user manager (`systemd --user`) for a scope of its own, `polywan-NAME-XXXXXXXX.scope`, with eight random hexadecimal digits; `systemctl --user status` shows it. The launcher moves itself into that scope and asks PolyWAN to attach it to the group. Only then does it replace itself with PROGRAM, so every socket that PROGRAM and its children create is marked from the first. Running it requires membership of `api.group` (`polywan` by default), which allows every control operation rather than launches alone (see [who can do what](api.md#who-can-do-what)). When run by root, it uses a scope of the system manager instead.

PolyWAN checks the scope itself, never the name you give. It must be the caller's own scope, below the caller's user manager (or, for root, a scope of the system manager), and it must not hold or nest another group's control group or PolyWAN's own. When PolyWAN refuses or the attachment fails, PROGRAM does not run and `polywan launch` exits with status 1, saying why and what to do (the reasons are listed under [launch](api.md#launch)); a failed launch is not tried again later. When groups are unavailable, a group whose policies all fall through runs PROGRAM without its group, with a warning, whereas a terminal group refuses. Once PolyWAN accepts, a PROGRAM that does not exist exits with status 127, and one that cannot be run exits with status 126, as `env` does.

The launcher reaches your user manager through your session's message bus, `$XDG_RUNTIME_DIR/bus`. Desktop sessions have it, while a server reached over SSH may not; on Debian and Ubuntu, install the `dbus-user-session` package, then log out and in again. Because `sudo -u USER` and `runuser` keep the caller's `XDG_RUNTIME_DIR`, when that directory is not the user's own, the launcher uses `/run/user/UID/bus` for the user it runs as.

**Programs that move to a scope of their own.** Soon after starting, Chromium and the programs built on it (Electron programs such as Visual Studio Code, Slack or Discord) move their main process into a scope of their own, `app-ID-PID.scope`. Similarly, `snap run` moves a Snap application (Ubuntu's Firefox, for example) into its `snap.NAME.APP-UUID.scope`, and `flatpak run` moves a Flatpak application into its `app-flatpak-ID-NUMBER.scope`.

PolyWAN follows these moves into the launch's group. While a launcher group exists, PolyWAN watches the slices where user managers put applications. When a scope of this kind appears, PolyWAN attaches it to the group of a launch by the same user if it can prove that the moved process comes from that launch: it is either the launched program itself, or a process that started after the launch and descends from a process still in the launch scope. A followed scope remains attached for as long as it lives, even after the launch scope ends. A launch waits for such moves for at least a minute, and for as long as its scope or its launched program lives; if a launched program moves again later, PolyWAN follows it again.

Following is eventual: sockets that the program creates between its move and the attachment, usually a few milliseconds, are not marked and are never re-marked. Under a terminal policy, those few connections follow the default stage instead of being refused.

Nothing is guessed. When the chain from the launch is gone, typically because a wrapper script started the program in the background and exited before the program moved, PolyWAN cannot prove where the scope comes from and does not attach it. If the scope appears within a minute of a launch by that user, the status lists the scope under `unmatched_scopes` for 10 minutes (`unmatched_scope`, an information), together with the command to attach it by hand, `polywan attach NAME --pid PID`. That entry can also be an unrelated application of the same user that started during that minute. Applications started later, for example from the desktop's menu while a launched browser stays open, are not reported, nor are the scopes of programs launched before PolyWAN restarted. PolyWAN judges a new scope within a few seconds of its appearance; one it finds only later, for example after its watches overflowed, is not reported.

Attachment can also fail even when the proof holds, if another group already has the scope (typically an [application](#applications) policy that names the same program), if PolyWAN's bound on attachments is reached, or if the kernel refuses. In that case, the launch is `launch_not_followed` with the reason and the same command, and PolyWAN keeps trying while the scope lives; a `launch_not_followed` event says so once per scope.

PolyWAN records each launch in its runtime directory (`/run/polywan/attachments.json`, readable by root only) before acknowledging it, so that following continues across a restart of PolyWAN. When the record cannot be written, the launch still runs in its group and is followed while PolyWAN runs; the launcher prints a warning, and the status lists the launch under `launches_not_followable` (`launch_not_followable`) until a later write records it. A launch found at PolyWAN's start without its record is listed the same way: its own scope stays in its group, but its moves are not followed. Programs attached with `polywan attach --pid` and programs launched by root are not followed.

**A program that already runs.** `polywan attach NAME --pid PID` attaches the control group of a running process: a scope or service of your user manager (or, for root, of any user manager or a scope of the system manager). Only your own processes can be attached, except by root. Because the whole control group is attached, every process in it is marked rather than PID alone. New sockets are marked, existing ones are not, and pooled connections already open keep their path. PolyWAN refuses a system service: select it with `unit =` instead. A running Chromium-based browser has two control groups: its launch scope, where its network service runs until it restarts, and its `app-ID-PID.scope`. Attach a process from each.

**Logging out.** A launched program lives in your user manager, which systemd stops when you log out of your last session unless lingering is enabled. As with any `systemd-run --user` program, a program started over SSH with `polywan launch work -- PROGRAM &` therefore ends at logout, though logind's `UserStopDelaySec=` can delay this. To keep it running, enable lingering for the user with `loginctl enable-linger USER`. Desktop sessions are not affected in practice.

**Not covered:**

- sockets PROGRAM inherits from the shell or program that started the launcher;
- processes that leave the scope in other ways: a program started from inside it through `uwsm-app` or `systemd-run --scope` runs in a scope of its own whose name gives no process, so PolyWAN cannot tie it to the launch (an [application](#applications) policy can select it by its id);
- the sockets a moving program creates before PolyWAN follows it, the moves of a launch whose chain is gone (see above), and a program that an `application` policy also names (see [applications](#applications));
- a program that sets its own `SO_MARK`;
- a single-instance program (a browser, an Electron or GApplication program) that hands the launch to an instance already running outside the group: the launch is attached, but the window belongs to the other instance. Web applications and links opened with `xdg-open` go to the browser that receives them. Attach the running instance (`polywan attach`), or start a separate instance (for Chromium-based browsers, use `--user-data-dir` with a profile of its own);
- name lookups made through a shared resolver (systemd-resolved): they follow the resolver's own classification, even under a terminal policy; the program's own DNS, DNS-over-HTTPS and DNS-over-TLS sockets follow its group.

PolyWAN bounds the control groups it attaches, both in total and per user, keeping room for services and slices; [groups](limits.md#groups) gives the numbers. When a reload removes a launcher group from the configuration, PolyWAN detaches it; programs already running keep the marks of the sockets they created. PolyWAN keeps a launch's attachment across its own restarts and removes it when the scope ends. Under the [kill switch](vpns-and-kill-switch.md#the-kill-switch), a policy that sends a launcher group directly through a line is an authorisation that any member of `api.group` can claim for any program.

## Applications

A local policy with `application = "ID"` covers an application however the desktop starts it: from its menu or dock, via a key binding, through a link opened by another program, or by D-Bus activation. Desktops start each application in a control group of its own, named after the application according to systemd's scheme, and PolyWAN places those control groups in the group.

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

**The id.** Run the application and then `polywan applications`: it lists, per user, the id of each running application and how many instances are running (see [applications](api.md#applications)). The id is what the desktop or the program's launcher writes into the name of its control group. It is often, though not always, the name of the desktop file: Arch Linux's Chromium has the desktop file `chromium.desktop`, yet runs as `org.chromium.Chromium`. PolyWAN reads the following control group names:

| Control group | Id |
|---|---|
| `app-ID-RANDOM.scope`, `app-LAUNCHER-ID-RANDOM.scope` (GNOME writes `app-gnome-…`, Hyprland's bindings `app-Hyprland-…`, Flatpak `app-flatpak-…`, `app-flatpak-io.neovim.nvim-155856213.scope` for example) | `ID` |
| `app-ID@RANDOM.service`, `app-LAUNCHER-ID@RANDOM.service`, `app-ID.service` | `ID` |
| `dbus-:1.9-ID@0.service`, an application D-Bus starts (`org.gnome.Nautilus`, for example) | `ID` |
| `snap.NAME.APP-UUID.scope`, a Snap application (Ubuntu's Firefox) | `snap.NAME.APP` (`snap.firefox.firefox`) |

systemd writes a `-` inside an id as `\x2d` in the control group's name; write the id as `polywan applications` shows it, with the plain `-`. A name that starts like an application's but does not follow the scheme is listed as "not an application id": no policy can name it, so start that program with [the launcher](#programs-the-launcher) instead.

**When it applies.** PolyWAN watches the slices where every user's user manager puts applications. It attaches a matching control group as soon as it appears, usually before the application's process is in it, so its sockets are marked from the first. Attachment is still eventual: a control group that PolyWAN finds already running, at its start or at a reload that adds the policy, is attached in place with its older sockets unmarked, and a program that connects at once and exits before PolyWAN has seen its control group may not be marked at all. An `application` policy covers that application for every user on the machine. A program started from a terminal runs in the terminal's control group rather than as an application, so it is not covered; start it with `polywan launch`. The status lists each attached control group under its group.

**Ids are labels, not proofs.** The id is a name chosen by the user's programs: any user can start one of their programs under any id (`systemd-run --user --scope --unit=app-ID-1.scope PROGRAM`). An `application` policy therefore selects what the user's session calls that application, not a verified program. PolyWAN checks only that the control group is a scope or service of a user manager, and never a system service, another group's control group or PolyWAN's own. As a result, under the [kill switch](vpns-and-kill-switch.md#the-kill-switch), a policy that sends an `application` group directly through a line is an authorisation that every user with a user manager can claim for any of their programs; `unit` and `user` policies cannot be claimed this way.

**Conflicts and bounds.** A control group carries one group's value. Between application and launcher groups, the first attachment stays, while a slice or service named by `unit` wins over both. An application policy attaches its control group as soon as it appears, before a launch can be followed into it. Consequently, a program that moves to a scope of its own (Chromium, an Electron program or a Snap application) stays in its `application` group when you also start it with `polywan launch`, and the launch is reported as not followed (`launch_not_followed`, reason `group_conflict`). To have such a program follow a launcher group, do not also name it in an `application` policy. The reverse holds too: when you add the `application` policy and reload while a launched program already follows its launcher group, it stays there, and the status shows the application's `group_conflict` until that program ends.

PolyWAN attaches at most 256 application control groups per user, one per running instance; for a given user, further failures of one kind are reported once (a warning and an event), while the status lists each. It looks only at slices that systemd could have made, using names of unit characters at most 16 levels below `app.slice` or `app-graphical.slice`, and it watches at most 1024 control groups of user managers, and at most 64 per user. When a watch is refused by these bounds or by the kernel (`fs.inotify.max_user_watches`, shared with every program running as root), the status shows `scope_watch_limit` with the remedy. Every 30 seconds, PolyWAN checks for the control groups it cannot watch, so an application started in the meantime is attached up to 30 seconds late.
