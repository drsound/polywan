# API, command line and access

The running daemon is controlled and observed through an HTTP API on two Unix sockets, which the `polywan` command uses, and through an optional Prometheus metrics listener. This page describes who can do what, every command, those that talk to the daemon and those that work without it, every endpoint and field of the API, and the accounts PolyWAN looks up. `man 8 polywan` describes every command and option.

## Who can do what

| Endpoint | Default path | Owner and mode | Gives |
|---|---|---|---|
| Control socket (`api.socket`) | `/run/polywan/api.sock` | root, group `api.group` (default `polywan`), 0660 | every endpoint: status and events, and the commands (drain, undrain, portal-login, reload, forget, reset-udp-flows, notify-test, launch, attach) |
| Status socket (`api.status_socket`) | `/run/polywan/status.sock` | root:root, 0666; with `api.status_group`, root and that group, 0660 | status and events only |
| Metrics (`metrics.listen`) | disabled | a TCP address, for example `127.0.0.1:9750` | `GET /metrics` only |

**Membership of `api.group` is full control of the daemon.** A member can reload the configuration, launch any program in a `launcher` group with that group's policies, run the notification test (which runs the mail program as root and the hooks as `notify.hook_user`), and open a portal-login window (which lets new connections leave a line outside the VPN while the kill switch is on). A member can also drain every uplink with `--force`, taking every line out of the balancing and out of every policy's selection; traffic that follows a main-table route, a usable VPN or a ready line's source rule can still be routed. Grant it only to administrators; the package creates the `polywan` group with no members.

**The status socket is readable by every local user by default.** It discloses current and historical operational information about the network: the uplinks' addresses and gateways, their health and drain state, the reasons for transitions and the messages of up to 1000 recent events. While an overlay is declared or a VPN default is in use, it also lists up to 16 of the router's sockets marked outside PolyWAN's field, with the process, its systemd unit and its PID when known, even when `/proc` is mounted with `hidepid` to hide other users' processes. With the kill switch on, it further discloses the destinations blocked in the last 10 minutes (address, port, protocol and line) for every local user's programs and every device behind the router, and the name of a WireGuard overlay's server, read from its root-only configuration file. It discloses no configuration contents, notification addresses, credentials or output of hooks and sendmail; it does show the SHA-256 digest of the configuration file, which tells whoever can guess the whole file that the guess is right. To restrict it to a group, name an existing group:

```toml
[api]
status_group = "monitoring"
```

To disable it, set `status_socket = ""`; `polywan status` and `polywan events` then need `--socket /run/polywan/api.sock` and membership of `api.group`.

Like every listener, the status socket serves at most 16 connections at once (see [limits](#limits-and-overload)), and a client following the events holds one for up to a minute: any local user can therefore occupy it and keep other status clients waiting. The routing and the control socket are not affected. Where untrusted users log in on the router, restrict the status socket with `status_group`.

The metrics listener has no access control: bind it to a loopback or management address, and filter it in your firewall if needed.

Which socket answers decides what a request may do: authorisation does not depend on headers or methods, and the status socket answers 404 to every control endpoint, as if it did not exist.

### Socket paths

The default paths are in `/run/polywan`, which the packaged unit creates (`RuntimeDirectory=polywan`, root, 0755) and keeps across restarts. A socket elsewhere needs a parent directory owned by root and not writable by group or others (also through symbolic links), traversable by the clients, and, under the packaged unit's `ProtectSystem=strict`, made writable for the service with a drop-in (see [installation](installation.md)). PolyWAN refuses to start, or to reload, when a socket path is occupied by something it cannot identify as its own: a socket left by an earlier run is replaced when PolyWAN's record of the sockets it published (in `/run/polywan`) identifies it; one it cannot identify is refused and must be removed by hand.

Clients need search permission on every directory in a socket's path. Members of `api.group` need it for the control socket; for the status socket, everyone needs it by default, or only members of `api.status_group` when that setting is present. PolyWAN checks this from the directories' mode bits before it serves a socket. When the mode bits show that the clients cannot reach it, startup exits with status 1 and a reload is rejected, with `listener_failed` naming the setting, the directory and the command that fixes it (for example `chmod o+x /srv/run`); when only an access control list could decide (a directory that lets its own group search it but not the others), the log says so and the socket is served. PolyWAN does not read access control lists: one that denies the search the mode bits allow is yours to avoid.

A reload that changes a socket's path, group or mode prepares the new socket before the reload takes effect, with its new access, and puts it in place when the reload commits: if that fails, the reload is rejected with `listener_failed` and the existing socket stays as it was. The open connections of a replaced or disabled socket close when the reload commits. A reload that changes the control socket closes the very connection that asked for it, before the answer: `polywan reload` and `systemctl reload` then report an unknown outcome (see [reload](#reload)). For such changes, restart the daemon instead of reloading it. A reload cannot swap the control and status roles of an existing path.

## The command line

Commands that talk to the daemon never read the configuration, so they work for users who cannot read `/etc/polywan/config.toml`:

| Command | Socket | Needs |
|---|---|---|
| `polywan status [--details \| --json]` | status socket | access to the status socket |
| `polywan events [--follow] [--json]` | status socket | access to the status socket |
| `polywan drain NAME [--force] [--json]`, `polywan undrain NAME [--json]` | control socket | membership of `api.group` |
| `polywan portal-login UPLINK [--for DURATION \| --end] [--json]` | control socket | membership of `api.group` |
| `polywan reload [--if-digest HEX] [--json]` | control socket | membership of `api.group` |
| `polywan notify-test [--json]` | control socket | membership of `api.group` |
| `polywan forget KIND NAME [--json]` | control socket, or offline | membership of `api.group`, or root offline |
| `polywan reset-udp-flows [UPLINK] [--dry-run] [--json]` | control socket | membership of `api.group` |
| `polywan attach --unit UNIT [--socket PATH] [--fail-closed] [--json]` | control socket | root, in UNIT's control group: the start-up handshake that the generator adds to each registered service |
| `polywan launch NAME [--socket PATH] -- PROGRAM [ARGS]` | control socket | membership of `api.group`, and the caller's user manager (root: the system manager) |
| `polywan attach NAME --pid PID [--socket PATH] [--json]` | control socket | membership of `api.group`; PID one of the caller's own processes, unless the caller is root |

`--socket PATH` selects another socket, for example the control socket when the status socket is disabled, or the sockets of a configuration with non-default paths. Commands exit with status 0 on success, 1 on failure and 2 on a usage error, which includes an uplink name that no configuration could hold and a malformed `--if-digest`, refused before anything is sent; output meant for scripts goes to standard output and diagnostics to standard error.

With `--json`, a command normally prints any JSON answer from the daemon on standard output exactly as it arrived, including refusals and failures. That JSON is the command's result document whenever the daemon can report its outcome (such as a rejected reload's `result` and `findings`), and an `error` object otherwise, including refusals such as `busy` (see [POST endpoints](#post-endpoints)). On a refusal or failure, the command also writes the message to standard error and exits with status 1; when no answer arrives, it normally prints nothing on standard output.

Three commands are exceptions. `polywan events --json` prints individual events and notices, one JSON object per line. `polywan reload --json` prints `{"result": "unknown", ...}` when the daemon answers `busy` (since the reload may or may not have been taken) or when the connection closes without an answer. `polywan attach --unit --json` prints at most one object, once its retries finish: the last answer received, or an earlier `manager_unreachable` refusal if subsequent attempts receive only `busy` or no answer (see [registered services](local-policies.md#services-and-slices)). Every JSON object the command line prints is described in [the schema](api/schema.json), those of `interfaces --json` and `applications --json` included. `polywan launch` exits with 127 or 126 when PolyWAN accepted the launch but PROGRAM cannot be run (see [launch](#launch)). `polywan run` additionally exits with status 78 when the configuration refuses startup (see [run](#run)).

The other commands work without the daemon: [run](#run), [check-config](#check-config), [generate-config](#generate-config), [export-nft](#export-nft), [cleanup](#cleanup), [remove-offload](#remove-offload), [interfaces](#interfaces), [applications](#applications) and [bug-report](#bug-report), and `notify-test --offline` and `forget` while the daemon is stopped (see [notify-test](#notify-test) and [forget](#forget)). Those that read the configuration take `--config PATH` (default `/etc/polywan/config.toml`); `interfaces` reads `/etc/polywan/config.toml` to identify the configured roles. The daemon, `cleanup`, `notify-test --offline` and an offline `forget` hold the instance lock `/run/polywan/lock`: while one of them runs, the others are refused.

### status

```text
$ polywan status
status degraded: flowtable inet fw4 ft of another program accelerates eth5, a port of the bridge downlink lan; active ipv4: fibre, fwa5g; active ipv6: fibre
polywan 2.1.0, up 3 h 12 min, router mode, configuration 9c56cc51b374 (generation desired 14, applied 14)
reduced: offload since 2026-10-06T09:40:02.118Z (5 min ago)
  degraded: flowtable inet fw4 ft of another program accelerates eth5, a port of the bridge downlink lan (foreign_flowtable, since 2026-10-06T09:40:02.118Z (5 min ago))
path fibre/ipv4: up (probes recovered) since 2026-10-06T07:02:11.408Z (2 h 43 min ago), ready, active, in use, normal cadence, last round 4 s ago, source 203.0.113.10 via 203.0.113.1, rtt 8.1 ms, jitter 0.4 ms, loss 0%
path fibre/ipv6: up (startup) since 2026-10-06T06:58:40.017Z (2 h 46 min ago), ready, active, in use, normal cadence, last round 4 s ago, source 2001:db8:10::2 via fe80::1, rtt 9.0 ms, jitter 0.3 ms, loss 0%
path fwa5g/ipv4: up (startup) since 2026-10-06T06:58:40.017Z (2 h 46 min ago), ready, active, in use, normal cadence, last round 9 s ago, source 100.64.12.7 via 100.64.12.1, rtt 31.6 ms, jitter 2.2 ms, loss 0%
path fwa5g/ipv6: down (probe failed) since 2026-10-06T09:41:55.230Z (3 min ago), ready, not active, standby, standby cadence, last round 38 s ago, source 2001:db8:20::5 via fe80::1, rtt 35.2 ms, jitter 3.1 ms, loss 58%
uplink fibre: device wan0
uplink fwa5g: device wan1
```

The first line is the summary line, which PolyWAN also gives systemd (`systemctl status polywan` shows it): the overall status, the summaries of the first three degraded findings, and each family's active set. The next line shows the daemon (version, uptime, mode, the start of the running configuration's digest, and the desired and applied generations), followed by reduced features (each with its findings and since when) and any other degraded and warning findings. For each path, the output shows its health and the reason for its last transition; if the path stays not ready, it shows the current cause, such as `interface removed` once an unplugged adapter's device is gone. Each path entry also shows whether it is ready, in the active set and in use and, where they apply, its probing role, cadence and last round age, its source address and gateway, and the statistics of the last rounds. Next come each uplink's device and drain state and, where they apply, the selections, overlays, the VPN default, the kill switch, the portal-login window, groups and notifications. Informational findings come last. Each finding shows its severity, its summary, its code and since when; its code's entry in [limits and compatibility](limits.md#finding-codes) says what it means and what to do, and when any finding is shown the last line links that page for the installed version.

`--details` adds, below each finding, its detail, which starts with the remedy; and, after the findings, the numbers PolyWAN has given out (see [forget](#forget)), flow offload, UDP recovery and the incidents (degraded findings that ended, with how many times and when). `--json` prints the API's answer as it arrived. The command succeeds whenever it retrieved the status, also while the daemon is degraded: for monitoring, check `status.state` in `--json`, or the metrics (see [alerting](#alerting)).

### events

```text
$ polywan events
2026-10-06T06:58:40.016Z #1 daemon_started polywan 2.1.0 started
2026-10-06T09:41:55.230Z #2 path_state_changed uplink fwa5g ipv6: up -> down (probe_failed)
2026-10-06T09:41:55.231Z #3 active_set_changed ipv6 active set: [fibre, fwa5g] -> [fibre]
```

`polywan events` prints the history the daemon keeps (the last 1000 events at most) and exits: it reads up to the newest event the daemon held at its first request (`latest`), in as many requests as that takes, and stops early at an empty answer or a restart of the daemon. `--follow` keeps waiting for new events; across a restart of the daemon it waits for the daemon to come back, and then prints the new daemon's history from the start, after a notice. `--json` prints one JSON object per line: each event as the API returns it, and `{"notice": "reset", "instance": ...}` or `{"notice": "truncated", "instance": ...}` where the history restarted or lost events that were not yet read.

### drain and undrain

`polywan drain NAME` takes an uplink out of use for new connections (see [how it works](how-it-works.md#the-active-set)); `polywan undrain NAME` puts it back. Both commands succeed only once the change is applied to the kernel. If a step fails or application cannot be confirmed within the deadline, the command exits with status 1; PolyWAN continues applying a change it has already accepted. Draining the last candidate of a family of the default strategy (the last usable uplink with a `priority`) is refused unless `--force` is given. Draining the last candidate of a strategy needs no `--force`: the answer names, per family, each strategy the drain leaves without candidates and its `last_resort`, which says what that strategy's policies now do.

### portal-login

`polywan portal-login UPLINK [--for DURATION]` opens a window in which a browser can reach the login page of a captive portal (a hotel, café or airport network) on one line while your other lines keep working. `--for` is from 10 seconds to 30 minutes, 5 minutes by default (`polywan portal-login wifi --for 15m`); the time counts through a suspend. `polywan portal-login UPLINK --end` ends the window. `--json` prints the daemon's answer.

```sh
# Open a 10-minute window on the uplink called "wifi", then open an ordinary
# http:// page in a browser to reach the login page.
polywan portal-login wifi --for 10m

# Close the window as soon as you are logged in.
polywan portal-login wifi --end
```

There is one window at a time. Asking again for the uplink of the open window extends it: its end becomes the time of the request plus the duration, and never moves earlier than the current end. Asking for another line is refused (`window_open`, naming the uplink of the open window). The other refusals come before anything changes: `uplink_drained` (a drained uplink cannot be used), `kill_switch_external` (the kill switch is on in external firewall mode, where PolyWAN does not own the firewall that would have to allow the window), `invalid_duration` (outside 10 seconds to 30 minutes) and `not_found` (no uplink has that name).

During the window, new connections from the router and your LAN that reach the default stage try the portal line first, in each family for which its path is ready. More specific routes and earlier routing rules keep their precedence. Connections of a falling-through policy whose selection is empty reach the default stage too, and so the window. A family whose path is not ready waits, and the window resumes for it when the path is ready again, so that a short loss of carrier, such as Wi-Fi roaming, does not end a login; the answer and the status list the families routed and those waiting, with the reason. While the window is open the line's ready paths are used and probed as the line in use, so the status shows their health as soon as the login succeeds. Without the kill switch, connections opened during the window stay on that line after it ends.

With the kill switch on, direct traffic through that line is allowed for the window (both the answer and the status say so), and only while the window lasts. When the window ends, the connections opened during it lose that permission even when PolyWAN is stopped or stuck, because the firewall's own timer ends the permission. That timer does not count the time the machine spends suspended: after a suspend it can end the permission later than the window's end, never earlier, and PolyWAN removes the permission as soon as it runs again. Once the permission expires, the kill switch resets any TCP connection that depended on it at its next packet, so the program can reconnect through the VPN when one is usable. When PolyWAN sees that the window has ended, it removes from the connection tracking table any non-TCP connections that carry the window's label and are pinned to the portal uplink, including UDP connections such as video calls and QUIC sessions. Their next packet then starts a new connection and is routed again; until PolyWAN removes those entries, including while it is stuck, the kill switch blocks the packets that depended on the window's permission. Flow offload never accelerates the window's connections. A window opened again on the same line lets the earlier window's surviving connections through again. A reload that keeps the line keeps the window; a reload that turns the kill switch on adds the permission for the remaining time, and one that turns it off removes it.

The window ends at the first of:

- its end time (reason `expired`);
- `polywan portal-login UPLINK --end` (reason `ended`);
- a drain of the line (reason `drained`);
- a reload that removes the line, or after which the window would be refused (reason `config`);
- a stop of the daemon (reason `stopped`).

It does not end because the line's probes pass: a portal can let the probe targets through, and a path can show `up` before any probe ran, so a healthy line does not mean that the login succeeded. The window is never opened by PolyWAN itself and is not kept across a restart: a start removes the window a crash left, and until then its routing stays. Each opening, extension and end is an event (`portal_login_started`, `portal_login_ended`), and the metric `polywan_portal_login_active` is 1 while it lasts.

What the window means for other programs:

- Other programs' new connections that no policy claims also go through that line during the window, and may fail there until you have logged in. Keep the window short.
- A program under a terminal local policy gets no exception from its policy: its connections follow the policy, not the window. Open the login page in an unpoliced browser.
- A falling-through policy whose selection is empty reaches the portal line, but with the kill switch on it is not allowed there unless that line is one of the policy's members.
- A line behind a portal that lets the probe targets through is `up` and can be selected while its web traffic is still captive. A TCP target that the portal does not pass, or the connectivity state of NetworkManager that a desktop companion can read (see [living with NetworkManager](how-it-works.md#living-with-networkmanager)), reveals it.

From the API, `POST /v1/uplinks/NAME/portal-login` opens or extends the window (the optional body `{"for": "15m"}` sets the duration) and `POST /v1/uplinks/NAME/portal-login/end` ends it; the second succeeds and says `"ended": false` when no window is open on that line. A program on the router, such as a desktop companion, can offer the login, open the window, start a browser and end the window when NetworkManager's fresh check reports full connectivity for the families concerned; routers and servers use the command. See [behind a hotel or café login page](troubleshooting.md#behind-a-hotel-or-café-login-page).

### reload

`polywan reload` asks the daemon to read and apply its configuration file again, and is what `systemctl reload polywan` runs; sending SIGHUP to the daemon does the same without waiting for the result. It succeeds only when the new configuration was applied. It fails, with exit status 1, when:

- the configuration is invalid: the daemon keeps the running configuration and the command prints the errors;
- a step of the application failed: the command prints the failed steps, and the daemon keeps retrying them;
- the application was not confirmed within 8 seconds: the daemon keeps applying it, and `polywan status` shows when the applied generation reaches the desired one;
- the connection closed before the answer, which happens when the reload changes the control socket itself: the outcome is unknown, and the `config_reloaded` or `reload_failed` event in `polywan events` tells which.

A failed reload never rolls back what was already applied. Structural settings and `state_dir` cannot change on reload.

`polywan reload --if-digest HEX` reloads only if the file the daemon reads still has the SHA-256 digest `HEX`; otherwise the reload is rejected before anything happens, with the finding `digest_mismatch` (see [programs that edit the configuration](configuration.md#programs-that-edit-the-configuration)). `polywan reload --json` prints the daemon's answer as one JSON object: `result` (`"applied"`, `"partial"`, `"rejected"` or `"unknown"`), `digest` (the SHA-256 of the bytes the daemon read, when it read any), `findings` and, once applied, `generation`. The body of `POST /v1/reload` may be `{"if_digest": "HEX"}`.

### forget

PolyWAN numbers what it routes by: uplinks and overlays share the path ids 1 to 62, selections (each strategy a policy names, and each uplink named by a policy's `uplink`) and groups have the numbers 1 to 31 each. A number belongs to its key for good: an uplink's `name`, an overlay's `interface`, a selection's strategy name or `uplink:NAME`, a group's `unit:NAME`, `application:ID` or `launcher:NAME`. When a key leaves the configuration, or no policy names a selection or a group any more, its number stays reserved, and comes back to the key if it returns. `polywan forget KIND NAME` (KIND `uplink`, `overlay`, `selection` or `group`; NAME as `polywan status --details` shows it) releases a reserved number, so that a later key can take it. It is refused (`in_use`) while the key is in use, and answers `not_found` for a key that has no number.

What still carries the number after a forget:

- connections of a removed uplink or overlay keep its id in their conntrack mark. Until they end, PolyWAN rejects their packets rather than routing them elsewhere; after `forget`, they would follow the id's next owner. Let them expire, or delete them first; with the default `fwmark_mask`, for the id 3: `conntrack -D --mark 0x03000000/0xff000000`;
- sockets of a removed group keep its value until they close, and after `forget` would follow the number's next group; `forget group` says when the kernel still shows such sockets, and when it cannot tell.

`forget uplink` also clears the uplink's label bit on every connection before releasing its id. Until that clear has completed, the answer is `incomplete` with the reason, the command exits with status 1, the id stays reserved, and `polywan status` shows `forget_incomplete`; the clear is retried at each full reconciliation and by running the command again, also after a crash or a restart.

The clear sees the connections in the kernel's table. An IPS such as Suricata in NFQUEUE mode can still be holding a connection's first packet when PolyWAN clears the labels, so the connection is not yet in the kernel's table. If the IPS releases the packet after the clear, that connection keeps the old uplink's label bit until it ends; if another uplink receives that id in the meantime, the kill switch treats the connection as authorised through the new uplink. An IPS gives its verdict in microseconds to milliseconds, so this needs an IPS stalled while `forget` runs: if yours is stalled, run `forget uplink` once it answers again.

`polywan status --details` lists every number with its key, whether it is in use or reserved, the counts of used, reserved and free numbers of each kind, and the pending clears. To match a PolyWAN mark in your own nftables or traffic-control rules, shift the field value into the bits selected by `fwmark_mask`: a path uses its id, a group uses `0xa0 + g`, and a forwarded selection uses `0x80 + s` for a falling-through policy or `0xc0 + s` for a terminal policy. With the default mask, path id 3 is `0x03000000/0xff000000`.

While the daemon runs, the command goes through the control socket (`POST /v1/forget` with `{"kind": KIND, "name": NAME}`). `--json` prints the answer:

- `result`: `released` or `incomplete`;
- `kind`, `name`, `number`;
- for an uplink, `cleared`: the connections whose label bit was cleared;
- for a group, `sockets_left`: whether the kernel still shows sockets carrying its number. It is absent when the socket tables could not be read, or could be read only in part (without UDP sockets, on a kernel built without `udp_diag`) and showed none; the command warns when it is true and says when it is unknown;
- when incomplete, `reason`.

When the socket is absent or refuses connections, it works offline: as root, with the configuration (`--config`) and the instance lock. A permission error or a broken answer from a running daemon is reported, never retried offline.

### attach --unit

`polywan attach --unit UNIT` is the start-up handshake of a registered service (see [services and slices](local-policies.md#services-and-slices)): systemd runs it as root, through the `ExecStartPre=+` line that PolyWAN's generator adds to the service, before the service's main process. You do not run it yourself: the daemon recognises the service by the control group of the process that asks, so run by hand outside the service it is refused (`peer_mismatch`).

It exits with status 0 when the service may start and 1 when it may not, and says why in the service's journal:

- `attached`: the service's control group carries its group from now on;
- `unattached`, with the reason, when the service may start without its group: groups unavailable for a group whose policies all fall through (`groups_unavailable`), a service added to the file but not reloaded yet (`not_reloaded`), a conflict with another group (`group_conflict`), or a system manager that did not answer in time (`manager_unreachable`);
- `refused`, with the reason, when it may not start: a terminal group that cannot be attached (`groups_unavailable`, `group_conflict`, `manager_unreachable`), a name no policy writes (`not_registered`), a process that is not in the named unit (`peer_mismatch`), a process that changed before the attachment was confirmed (`target_changed`), or a failed attachment (`attachment_failed`).

With `--fail-closed`, which the generator adds when a policy of the group is terminal, only `attached` lets the service start. When the daemon does not answer, `attach` starts new attempts for up to 30 seconds (one already under way may finish later, about 45 seconds at most). It decides at once when `polywan.service` is masked, not installed, or stopped or failed with no start pending. If no answer is obtained, the registered service starts without its group, with a warning, or does not start when `--fail-closed` is set. `--json` prints the daemon's answer (`POST /v1/attach` with `{"unit": UNIT, "fail_closed": BOOLEAN}`).

### launch

`polywan launch NAME -- PROGRAM [ARGS]` runs PROGRAM in the launcher group NAME (a policy's `launcher = "NAME"`; see [the launcher](local-policies.md#programs-the-launcher)): in a scope of its own that your user manager creates, attached before PROGRAM starts. Options go before `--`; everything after it is PROGRAM and its own arguments, passed unchanged. The launcher writes its warnings and refusals to standard error and nothing to standard output, which belongs to PROGRAM.

The answer (`POST /v1/launch` with `{"launcher": NAME}`, for the caller's own scope) is one of:

- `attached`: PROGRAM runs in its launcher group, and sockets it and its children create in an attached control group carry the group's mark (if a process moves to another scope, sockets it creates before PolyWAN attaches that scope remain unmarked);
- `unattached`, only with `groups_unavailable`, when groups are unavailable and every policy of the group falls through: PROGRAM runs without its group, after a warning;
- `refused`, with the reason: no policy names the group (`unknown_launcher`); groups unavailable for a terminal group (`groups_unavailable`); the launcher is not in a scope of your own user manager, or the scope holds or nests another launcher or application group's control group, or PolyWAN's own (`invalid_scope`); PolyWAN has attached, for a policy with `unit`, a slice or service that contains the scope, and that policy takes precedence there, so the remedy is to run PROGRAM without the launcher (`covered_by_unit`, see [`group_covered_by_unit`](limits.md#group_covered_by_unit)); you have no user manager (`no_user_manager`); the request came without credentials PolyWAN can check, for example from a system that hides other users' processes (`not_permitted`); the process or its scope changed before the attachment was confirmed (`target_changed`); or the attachment failed (`attachment_failed`).

An `attached` answer carries `"record_written": false` when PolyWAN could not write the launch's record (its log says why): PROGRAM runs in its group, and the programs it moves into scopes of their own are followed while PolyWAN runs, but no longer after a restart of PolyWAN; the launcher prints a warning, and the status lists the launch under `launches_not_followable` (reason `unrecorded`) until a later write records it. Without the field, the launch is recorded.

On a refusal PROGRAM does not run and `polywan launch` exits with status 1; a failed launch is not tried again later, so launch again once the cause is fixed. It also exits with status 1 before requesting a scope when it cannot reach your session's message bus (install `dbus-user-session` and log in again) or, when run as root, the system bus. Once it has entered the scope, it exits with status 1 if PolyWAN does not answer or the launcher cannot access the control socket (for example, because you are not a member of `api.group`). While PolyWAN is busy it tries again for up to 10 seconds. After `attached` or `unattached`, a PROGRAM that is not found exits with 127 and one that cannot be run with 126.

### attach --pid

`polywan attach NAME --pid PID` attaches the control group of the running process PID to the launcher group NAME (`POST /v1/attach` with `{"launcher": NAME, "pid": PID}`). PID must be one of your own processes (root: any user's) in a scope or service of your user manager (root: of any user manager, or a scope of the system manager). The whole control group is attached: its other processes are marked too, its new sockets are marked and its existing ones are not. The answers are those of [launch](#launch) (`"record_written": false` included: the attachment stays, but after a restart of PolyWAN the status shows its coverage as unknown), plus `not_permitted` for another user's process and `system_service` for a process of a system service (select it with `unit =`). It exits with status 0 on `attached` and `unattached`, 1 otherwise; `--json` prints the answer. It sends one request: on a refusal, fix the cause and run it again.

### interfaces

`polywan interfaces [--json]` lists the machine's network interfaces, for writing the configuration: each one's name, kind (Ethernet, Wi-Fi, bridge, VLAN, PPP, WireGuard, a tunnel with its kernel kind, or other), whether it is up, its hardware address, its IP addresses and the default routes of the main table through it, then the configuration line that identifies it, where one can. Any user can run it, and the daemon need not run.

The configuration line is `permanent_mac = "…"` when the device has a permanent hardware address that no other device shares, so that the configuration keeps finding it when its name changes; otherwise `interface = "…"`, unless the name has characters the configuration does not accept (rename the device then; the line is absent from `--json`).

`polywan interfaces` suggests no configuration line for a port of another device (a bridge, bond, team, Open vSwitch or any master except a VRF), because its traffic passes through its master. Instead, it names the device to identify: the topmost master (such as the bridge over a bond) and any VLAN devices over that master with an address of broader scope than link-local. For Open vSwitch, it advises identifying the bridge's internal interface that carries the line's addresses, often the bridge's own (`ovs-vsctl iface-to-br NAME` names the bridge, since the kernel does not report which bridge a port belongs to). A configuration that names a port gets the warning [`interface_is_port`](limits.md#interface_is_port).

Next to the hardware address it says `permanent` when the current address is the device's own, `no permanent address` when the device has none (bridges, bonds and most virtual devices: identify them by name), and `differs from its permanent address` when they differ, with `locally administered` when the current address has that bit set, as Wi-Fi adapters that change their address per network do; the permanent address still identifies the device then.

A USB device whose permanent address is locally administered chose it itself, as a phone's USB tethering does, and may choose another when it restarts: it says `chosen by the device`, and the line is never `permanent_mac`. When such a device's name is `enx` followed by its address, as systemd names USB devices on some distributions, the name would change with the address: instead of a line it shows how to give the device a fixed name (a systemd link file matching its USB serial number, or its vendor, and naming it `phone0` or the next free number), then `interface = "phone0"`; a configuration that names such an `enx` interface gets the information [`interface_name_follows_address`](limits.md#interface_name_follows_address). When a link file matching the serial number or the vendor would also rename another USB device, it proposes no name: it says to match the device's USB port instead (`Path=` in the link file), and `--json` lists those devices in `same_usb_match`.

When it can read the configuration, it also says which role the configuration gives each device (`uplink NAME`, `downlink` or `overlay`), found as the daemon finds it.

`--json` prints one object: `interfaces`, each with `name`, `index`, `kind`, `kernel_kind`, `up`, `address`, `permanent_address`, `address_note` (`no_permanent_address`, `differs_from_permanent`, `locally_administered_differs_from_permanent` or `chosen_by_device`), `addresses`, `default_routes` (`family`, `gateway`, `metric`), `role`, `line`, `fixed_name` (`name`, `file`, `contents`: the fixed name to give a device whose name follows the address it chose, absent otherwise), `same_usb_match` (the other USB devices a link file by serial number or vendor would also rename, when that is why no fixed name is proposed), and for a port `port_of` (its immediate master) and `identify_instead` (the devices to identify instead, the top of its masters first; empty for Open vSwitch); and `config`, whether the configuration was read (`state` `read`, or `not_read` with the `reason`).

### applications

`polywan applications [--json]` lists the applications running in the users' sessions, with the id to write as `application = "ID"` in a local policy (see [applications](local-policies.md#applications)): per user, each id, the kind of name it comes from (`systemd`, the scheme desktops and launchers use; `flatpak`; `snap`), how many instances run, and, when PolyWAN's status socket answers, the group that has attached them. Any user can run it, and the daemon need not run. It reads the same control groups the daemon watches and parses their names the same way, so an id it lists is one an `application` policy matches. A unit whose name starts like an application's but does not follow systemd's scheme is listed as "not an application id": no policy can name it, attach its program with the launcher instead. A user with more control groups below their application slices than PolyWAN reads (4096) is said to be listed incompletely. `--json` prints one object: `applications` and `unparsed`, one entry per unit with `uid`, `user`, `id` and `kind` (absent in `unparsed`), `unit`, `cgroup` and `group`; `truncated`, the uids listed incompletely; `unreadable`, the directories that could not be read; `groups_known`, whether the status answered.

### reset-udp-flows

When a line fails and another line can take its traffic, [UDP recovery](flow-offload.md#udp-recovery) (`routing.udp_recovery`) ends the failed line's eligible forwarded UDP flows so that their next packet is routed again. Recovery judges eligibility by the labels that PolyWAN's rules give each connection at its first packet. Flows that started before those rules were installed (before PolyWAN first ran, or while recovery was off) carry no labels, so recovery never ends them: a long-lived one, such as a phone's VoIP registration, a game or a VPN client on your network, can stay on a failed line until it ends. `polywan reset-udp-flows [UPLINK]` ends such flows once, so that their next packet is routed and labelled as a new connection. It never runs by itself.

A flow is reset when all of these hold:

- it is UDP, in the default conntrack zone, and PolyWAN routed it through a configured uplink (UPLINK, or any one; without UPLINK also through a removed uplink whose id is still reserved, see [forget](#forget));
- it carries none of PolyWAN's labels (your own conntrack labels, bits 0 to 62, do not matter);
- it is not a port forward (no destination NAT), no conntrack helper handles it, and it is not a connection a helper expected;
- its source is not an address of the router, and the main table routes that source through a downlink, which includes a network behind a router on your LAN;
- on a line that translates the family (`nat`), its source was translated; for a removed uplink, or a family the uplink no longer has, by the uplink's last `nat` setting.

These tests infer the direction from the connection's addresses; they are not a record of the interface the flow came from, so a flow that does not clearly pass them is left alone.

`--dry-run` lists the flows that would be reset, per uplink, and changes nothing: at most 10 000 per uplink, with the number not listed; the counts are always complete. Otherwise the command prints the counts per uplink: `selected` (flows chosen for reset), `deleted` (flows removed), `ended` (flows that ended meanwhile), `refused` (accelerated flows the kernel refused to delete on Linux 6.1.0 to 6.1.31, 6.2 or 6.3.0 to 6.3.5), `excluded` (the other UDP flows on those lines, left alone) and `failed` (unsuccessful deletions). A reset makes a single pass and does not retry refused flows by itself, so run it again later. The command exits with status 1 when `failed` is non-zero or the reset stopped partway, not for refused flows alone. A reset, not a dry run, is reported by the `udp_flows_reset` event and counted by `polywan_udp_flows_reset_total`.

A reset flow whose policy still gives it the same line stays there, usually with the same external port; one that moves gets the other line's external address, which ends the sessions that depend on it, and an IPv6 flow without NAT keeps the client's source address, which another provider generally does not route.

It is refused with `udp_recovery_off` while recovery is off (and in host mode, where it has nothing to reset), and with `labels_missing` while PolyWAN's table is not installed, or in external firewall mode not loaded as `export-nft` writes it: without the label rules, a reset flow would come back unlabelled. It goes through the control socket (`POST /v1/udp-flows/reset` with `{"uplink": NAME, "dry_run": BOOL}`, both optional). `--json` prints an object with `dry_run`, the total `counts`, `uplinks`, and (for a reset that stopped partway) the reason in `stopped`. Each entry in `uplinks` carries `uplink` and `counts`, plus, for a dry run, `candidates` (`source`, `source_port`, `destination`, `destination_port`) and `not_listed`. A reset may take longer than other commands on a large connection table: the command waits up to 60 s for its outcome, while other commands go on meanwhile; beyond that, the answer is `busy` and the reset completes by itself, its counts then in the `udp_flows_reset` event. Only one reset runs at a time. A reload that turns recovery off, or changes the uplinks, downlinks or `nat` settings the reset judges, stops it between batches; the answer then gives the counts so far and the reason it stopped (`stopped`), the command exits with status 1, and you can run it again. While a reset runs, a `forget uplink` waits for it before clearing the uplink's label bit.

### notify-test

`polywan notify-test` asks the daemon to test every configured notification channel (email and each hook) inside its own sandbox, bypassing coalescing, rate limits and event filters, and prints each channel's outcome with its exit status and standard error. It fails if any channel fails or none is configured. Only one test runs at a time. `polywan notify-test --offline` runs the test locally as root, while the daemon is stopped, without the service's sandbox; it says so, because a test outside the sandbox does not prove that notifications work from the service. Email is described in [email](email.md).

### bug-report

`polywan bug-report` writes a text file to share when asking for help: versions, the status, recent events, the configuration check, the configuration with its secrets removed, the interfaces, rules and routes, PolyWAN's nftables table and its journal, with personal data replaced by placeholders. It needs neither root nor the daemon; run it with `sudo` for the journal, the nftables table and the system checks. Options: `--output PATH` (`-` for standard output; by default `polywan-report-YYYYMMDD-HHMMSS.txt` in the current directory), `--keep-addresses` (keep public IP addresses), `--config PATH` and `--socket PATH` as for `check-config` and `status`. It exits with status 0 when the report was written, whatever sections are missing. What it holds and what it removes is in [asking for help](troubleshooting.md#asking-for-help-the-diagnostic-report).

### run

`polywan run [--config PATH] [--dry-run] [--reset-state]` runs the daemon in the foreground, as root, logging to standard error; the environment variable `POLYWAN_LOG` sets the level (`error`, `warn`, `info` by default, `debug` or `trace`). It is what the packaged unit starts; under another service manager, see [without systemd](installation.md#without-systemd). It creates the state directory and `/run/polywan` if they are missing, and holds the instance lock while it runs. It exits with status 78 when the configuration refuses startup (the unit does not restart it then; see [the daemon does not start](troubleshooting.md#the-daemon-does-not-start)) and 1 on other failures.

`--dry-run` shows what a start would change, and changes nothing: it reads the configuration and the system as a start does, treats every ready path as up, logs each change of rules, routes and system settings it would make (lines starting with `dry run: would`), then exits. It does not write the state directory, open an API or metrics listener or start the notifications, and it does not take the instance lock, so it can run beside a running daemon. It previews routing and system-setting changes only: it skips the live group and listener checks, so a start can still fail where the dry run succeeds. A configuration that fails validation is refused the same way, with status 78. To see the nftables table, use [export-nft](#export-nft).

`--reset-state` discards the drain state (every uplink starts undrained) and the health checkpoint (the start is cold, not warm, see [the state directory](how-it-works.md#the-state-directory)), then starts. Use it when a corrupt drain state stops the start with status 1. Under the packaged unit, add it for one start with a temporary drop-in that repeats the unit's own `ExecStart=` command and adds `--reset-state`, so that the daemon keeps its configuration path and its other arguments:

```sh
systemctl stop polywan
# The command the unit runs now, your own drop-ins included.
systemctl cat polywan | grep '^ExecStart='
mkdir -p /run/systemd/system/polywan.service.d
# That command with --reset-state added; with a configuration elsewhere,
# keep its --config PATH. The empty ExecStart= clears the earlier one.
cat > /run/systemd/system/polywan.service.d/zz-reset-state.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/bin/polywan run --reset-state
EOF
systemctl daemon-reload
systemctl start polywan
# Once it has started, remove the drop-in, so that later starts keep the state.
rm /run/systemd/system/polywan.service.d/zz-reset-state.conf
systemctl daemon-reload
```

The files are discarded at the beginning of that start. `--reset-state` never discards the manifest: one this release does not recognise still refuses the start, with the steps to start clean (see [`state_unrecognised`](limits.md#state_unrecognised)).

### check-config

`polywan check-config [--config PATH] [--offline] [--json]` checks a configuration against the current system without applying its routing configuration: the file's syntax and values, the ownership of the files and programs it names, the accounts, the compatibility with the state directory (and, while PolyWAN runs, with the running daemon's), and the system: kernel, nftables, system settings, systemd-networkd, other programs' rules, routes and flowtables, and for local policies the system manager. Run it as root: the configuration should be readable by root only (mode 0600 is the recommended installation mode), and the system checks need it. With `--config`, it checks a candidate before you install it (see [programs that edit the configuration](configuration.md#programs-that-edit-the-configuration)). `--offline` checks the file alone, without the system, the ownership checks or the state directory, for example on another machine.

It prints the findings grouped by code, each with its summary and below it what to do and why (`sysctl_changes_planned` takes one line: use `--json` for the detail of the planned system-setting changes), then where each code is explained and `PATH: valid` or `PATH: invalid`. It exits with status 1 when a finding is an error (a configuration that a start or a reload would refuse, or `kill_switch_unmanaged_family` with global addresses, which a start accepts with the status `degraded`), 0 otherwise, warnings included. `--json` prints one object: `result` (`accepted` or `rejected`), `digest` (the SHA-256 of the bytes checked, the value `reload --if-digest` takes; absent when the file could not be read) and `findings`, each with its `code`, `severity` (`error`, `warning` or `info`), `object`, `summary`, `detail` and, where they apply, `file`, `line`, `key` and `related`.

### generate-config

`polywan generate-config` prints the commented example configuration, the text the packages install as `/usr/share/doc/polywan/examples/config.toml`. It reads nothing on the machine. After installing the static binary, for a fresh installation, run `install -d -m 0755 /etc/polywan`, then `(umask 077 && polywan generate-config > /etc/polywan/config.toml)` as root, which gives the starting point (see [from the static binary](installation.md#from-the-static-binary)).

### export-nft

`polywan export-nft [--config PATH]` prints the nftables table that PolyWAN installs in managed firewall mode, with a comment on every chain and rule, for the configuration and for the interfaces and overlays it finds on the machine when it runs, with the numbers recorded in the state directory. Run it as root; it needs no daemon and changes nothing. In external firewall mode this is the table you load yourself, again whenever the configuration or an overlay's transport changes: for example `polywan export-nft > /etc/polywan.nft`, then load it with `nft -f /etc/polywan.nft` or `include "/etc/polywan.nft"` in your ruleset file (see [the nftables table](how-it-works.md#the-nftables-table)).

### cleanup

`polywan cleanup [--config PATH]` removes everything PolyWAN installed, as the state directory records it and as the configuration describes it: in managed firewall mode its nftables table, and with it the kill switch's filter (nothing is protected from then on); its routing rules and routes; the kernel programs of the local policies' groups; and it restores each system setting it changed, provided the manifest records its original value and the setting still holds the value PolyWAN gave it. Then it deletes the health checkpoint, so the next start is cold, and the manifest. The drain state stays. It needs root and the daemon stopped: it holds the instance lock, so it is refused while PolyWAN runs. When a step fails it stops and keeps the manifest: fix the cause and run it again, as many times as needed. A manifest this release does not recognise is refused, never removed (see [`state_unrecognised`](limits.md#state_unrecognised)). The packages run it when PolyWAN is removed (see [removing PolyWAN](installation.md#removing-polywan)).

### remove-offload

`polywan remove-offload` removes the flowtable of [flow offload](flow-offload.md#flow-offload) after the daemon has exited, so that no connection stays accelerated along routes and filtering that nothing updates any more. The packaged unit runs it after every exit of the daemon (`ExecStopPost=`); under another service manager, run it as root after every exit of `polywan run`, before starting it again (see [stopping, crashes and other service managers](flow-offload.md#stopping-crashes-and-other-service-managers)). It needs root; while any other process holds the instance lock it does nothing and succeeds, since a running daemon owns the flowtable, so offload objects can remain while the lock is busy. It exits with status 1 when the removal fails, and the objects then remain until a later removal succeeds or the next start removes them.

## The HTTP API

The API is HTTP/1.1 with JSON bodies, on the Unix sockets above. With curl:

```sh
curl --unix-socket /run/polywan/status.sock http://localhost/v1/status
curl --unix-socket /run/polywan/api.sock -X POST -d '{"force": true}' http://localhost/v1/uplinks/fibre/drain
```

The host name in the URL is ignored. The API is versioned: from PolyWAN 2.1 on, everything under `/v1` stays backward compatible within 2.x. New fields may be added to responses, so clients should ignore fields they do not know.

| Method and path | Sockets | Does |
|---|---|---|
| `GET /v1/status` | both | the current status |
| `GET /v1/events` | both | the event history, optionally waiting for new events |
| `POST /v1/uplinks/NAME/drain` | control | drain an uplink |
| `POST /v1/uplinks/NAME/undrain` | control | undrain an uplink |
| `POST /v1/uplinks/NAME/portal-login` | control | open or extend the [portal-login window](#portal-login) on an uplink |
| `POST /v1/uplinks/NAME/portal-login/end` | control | end the portal-login window |
| `POST /v1/forget` | control | release the number of a removed uplink, overlay, selection or group |
| `POST /v1/udp-flows/reset` | control | end, once, the forwarded UDP flows that recovery cannot judge |
| `POST /v1/reload` | control | reload the configuration |
| `POST /v1/notify-test` | control | test the notification channels |
| `POST /v1/attach` | control | a registered service's start-up handshake (see [attach --unit](#attach---unit)), or a running process's control group joining a launcher group (see [attach --pid](#attach---pid)) |
| `POST /v1/launch` | control | a launch's scope joining its launcher group (see [launch](#launch)) |

Refusals and failures have a JSON body: the command's result document when the daemon can report its outcome (a rejected reload answers 409 with `result` and `findings`), otherwise, a refusal such as `busy` on a command endpoint included, an `error` object with its `code` and `message`; see [POST endpoints](#post-endpoints). An unknown path, or a control path on the status socket, answers 404; a known path with another method, 405.

### Limits and overload

The daemon protects its routing from its clients: every limit below is fixed, and a client that exceeds one is refused or cut off, so nothing a client sends can make work pile up without bound:

- Each listener (control socket, status socket, metrics) accepts at most 16 connections at once. Further connections wait in the kernel's listen backlog or are closed at once.
- Each connection carries one request; the daemon closes it after the response.
- A request has 10 seconds for its headers, body, handling and response; `GET /v1/events` may additionally wait up to 60 seconds for an event, `POST /v1/udp-flows/reset` up to 60 seconds for the reset's outcome, and `POST /v1/notify-test` for the test's duration.
- Request headers and trailers are limited to 8 KiB and 64 fields each: beyond, the answer is 431 from the HTTP layer, without a JSON body, and the connection closes. Bodies are limited to 64 KiB: beyond, the answer is 413 with the code `too_large`.
- Commands (drain, undrain, opening or ending a portal-login window, forget and reload) run one at a time; one UDP flow reset can run concurrently. When too many commands are waiting, the daemon returns HTTP 503 with the code `busy`.

Status and event requests are served from snapshots and never wait for the routing; a saturated status socket or metrics listener does not take capacity from the control socket.

### GET /v1/status

```json polywan:StatusDocument
{
  "daemon": {
    "version": "2.1.0",
    "instance": "6f1d0c2b9a8e4f3d2c1b0a9f8e7d6c5b",
    "started": "2026-10-06T06:58:39.871Z",
    "uptime_seconds": 11520,
    "previous_run": { "reason": "clean", "detail": null },
    "config_digest": "9c56cc51b374c3ba189210d5b6d4bf57790d351c96c47c02190ecf1e430635ab",
    "generation": { "desired": 14, "applied": 14 },
    "last_reload": {
      "at": "2026-10-06T08:12:40.215Z",
      "result": "applied",
      "digest": "9c56cc51b374c3ba189210d5b6d4bf57790d351c96c47c02190ecf1e430635ab"
    },
    "mode": "router",
    "firewall": "managed"
  },
  "status": {
    "state": "ok",
    "reasons": [],
    "since": "2026-10-06T06:58:41.002Z",
    "summary": "status ok; active ipv4: fibre"
  },
  "features": {
    "offload": { "state": "full", "codes": [], "since": null },
    "udp_recovery": { "state": "full", "codes": [], "since": null },
    "kill_switch": { "state": "full", "codes": [], "since": null },
    "overlays": { "state": "full", "codes": [], "since": null },
    "groups": { "state": "full", "codes": [], "since": null },
    "notifications": { "state": "full", "codes": [], "since": null },
    "reduced": [],
    "counts": {}
  },
  "findings": {
    "entries": [],
    "omitted": 0,
    "incidents": { "entries": [], "omitted": 0, "appearances": {} }
  },
  "uplinks": [
    {
      "name": "fibre", "id": 1, "interface": "wan0",
      "identity": "permanent_mac", "configured": "52:54:00:12:34:56",
      "device": { "name": "wan0", "permanent_address": "52:54:00:12:34:56" },
      "drained": false, "offload": { "eligible": true }
    }
  ],
  "downlinks": [
    {
      "interface": "br-lan", "identity": "interface", "configured": "br-lan",
      "device": { "name": "br-lan" }, "offload": { "eligible": true }
    },
    {
      "interface": "bond0", "identity": "interface", "configured": "bond0",
      "device": { "name": "bond0" },
      "offload": {
        "eligible": false,
        "reason": "unsupported_device",
        "summary": "not accelerated: offload does not support a device of kind bond",
        "detail": "Offload accelerates plain Ethernet and Wi-Fi devices, bridges whose ports are such devices or TAP devices, 802.1Q VLANs over plain Ethernet, and kernel-mode PPPoE over those; everything else works as it is, on the normal path."
      }
    }
  ],
  "paths": [
    {
      "uplink": "fibre",
      "family": "ipv4",
      "state": "up",
      "reason": "probes_recovered",
      "since": "2026-10-06T07:02:11.408Z",
      "ready": true,
      "readiness_reason": null,
      "active": true,
      "source": "203.0.113.10",
      "gateway": "203.0.113.1",
      "gateway_origin": "discovered",
      "addresses": { "entries": ["203.0.113.10"], "omitted": 0 },
      "statistics": { "samples": 48, "loss": 0.0, "rtt_seconds": 0.0081, "jitter_seconds": 0.0004 },
      "probing": {
        "role": "in_use",
        "cadence": "normal",
        "last_round": "2026-10-06T09:14:02.117Z",
        "last_round_passed": true,
        "rounds": { "normal": 41, "standby": 0, "fast": 1, "immediate": 1 },
        "standby_interval_seconds": 60.0,
        "failed_rounds": 0,
        "passed_rounds": 12,
        "suspected": false
      },
      "violated": [],
      "udp_recovery": null
    }
  ],
  "active_sets": { "ipv4": ["fibre"] },
  "bindings": {
    "kinds": [
      {
        "kind": "uplink",
        "keys": [
          { "key": "fibre", "number": 1, "in_use": true },
          { "key": "dsl", "number": 2, "in_use": false }
        ],
        "used": 1, "reserved": 1, "free": 59
      },
      { "kind": "overlay", "keys": [{ "key": "wg0", "number": 3, "in_use": true }], "used": 1, "reserved": 0, "free": 59 },
      {
        "kind": "selection",
        "keys": [{ "key": "fibre-first", "number": 1, "in_use": true }],
        "used": 1, "reserved": 0, "free": 30
      },
      {
        "kind": "group",
        "keys": [{ "key": "unit:backup.service", "number": 1, "in_use": true }],
        "used": 1, "reserved": 0, "free": 30
      }
    ],
    "pending_clears": []
  },
  "selections": [
    {
      "key": "fibre-first",
      "number": 1,
      "families": {
        "ipv4": { "tier": 1, "members": ["fibre"], "reason": "healthy", "message": "tier 1 has a healthy candidate" }
      }
    }
  ],
  "overlays": [
    {
      "interface": "wg0",
      "type": "wireguard",
      "id": 3,
      "derivation": "derived",
      "selector": "0xca6c/0x00ffffff",
      "table": 51820,
      "families": {
        "ipv4": {
          "coverage": "whole_family",
          "default_route": "present",
          "rejecting": { "entries": [], "omitted": 0 }
        }
      }
    }
  ],
  "vpn_default": {
    "ipv4": { "state": "none", "prefixes": { "entries": [], "omitted": 0 } }
  },
  "kill_switch": {
    "state": "on",
    "stages": { "final": 0, "forward": 12, "output": 3 },
    "blocked": {
      "entries": [
      {
        "address": "192.0.2.7",
        "port": 1194,
        "protocol": "udp",
        "uplink": "fibre",
        "family": "ipv4",
        "stage": "output",
        "packets": 3,
        "first": "2026-10-06T10:01:12Z",
        "last": "2026-10-06T10:01:42Z",
        "report": "undeclared_vpn"
      }
      ],
      "omitted": 0
    },
    "not_recorded": { "forward": 12, "output": 0 },
    "local_networks": [
      {
        "uplink": "fibre",
        "families": {
          "ipv4": {
            "allowed": { "entries": [], "omitted": 0 },
            "excluded": { "entries": [{ "prefix": "203.0.113.0/24", "reason": "public" }], "omitted": 0 }
          },
          "ipv6": {
            "allowed": { "entries": ["fe80::/10"], "omitted": 0 },
            "excluded": { "entries": [], "omitted": 0 }
          }
        }
      }
    ],
    "bootstrap": [{ "overlay": "wg0", "state": "closed" }],
    "portal_login": null,
    "tailscale": null
  },
  "udp_recovery": {
    "state": "active",
    "reason": null,
    "note": "UDP recovery is a best-effort reselection based on each flow's original classification: flows are judged by the policy and lines they were classified with, not by the current configuration.",
    "refused": []
  },
  "offload": {
    "state": "active",
    "reason": null,
    "reasons": { "entries": [], "omitted": 0 },
    "retirements": {
      "by_cause": { "startup": 1, "foreign_routing": 6, "neighbour": 2 },
      "last": { "cause": "foreign_routing", "at": "2026-10-06T09:58:03Z", "succeeded": true },
      "last_success": "2026-10-06T09:58:03Z"
    },
    "evidence": {
      "failed_updates": 0,
      "sampled": "2026-10-06T10:10:21Z",
      "sets": [
        { "interface": "br-lan", "family": "ipv4", "protocol": "tcp", "direction": "original", "elements": 212, "capacity": 16384, "failed_updates": 0 },
        { "interface": "br-lan", "family": "ipv4", "protocol": "tcp", "direction": "reply", "elements": 0, "capacity": 16384, "failed_updates": 0 }
      ]
    },
    "flowtable": {
      "sampled": "2026-10-06T10:10:21Z",
      "accounting": true,
      "connections": 187,
      "packets": 9132554,
      "bytes": 11893410022
    }
  },
  "portal_login": null,
  "notifications": {
    "email": {
      "delayed": 0,
      "last_attempt_failed": false,
      "state_persisted": true
    },
    "outage": null,
    "dropped": { "email": 0, "hooks": 0 }
  },
  "groups": {
    "availability": {
      "state": "available",
      "invocation": "startup",
      "at": "2026-10-06T06:58:41.102Z"
    },
    "groups": [
      {
        "key": "unit:backup.service",
        "number": 1,
        "unit": "backup.service",
        "attached": {
          "entries": [
            {
              "cgroup": "/system.slice/backup.service",
              "unit": "backup.service",
              "in_place": false,
              "coverage_unknown": false,
              "since": "2026-10-06T07:00:02.415Z"
            }
          ],
          "omitted": 0
        },
        "pending": { "entries": [], "omitted": 0 },
        "failed": { "entries": [], "omitted": 0 },
        "covered": { "entries": [], "omitted": 0 }
      }
    ],
    "services": {
      "entries": [
        { "unit": "backup.service", "group": "unit:backup.service", "handshake": "effective", "attachment": "attached" }
      ],
      "omitted": 0
    },
    "launches_not_followed": { "entries": [], "omitted": 0 },
    "launches_not_followable": { "entries": [], "omitted": 0 },
    "unmatched_scopes": { "entries": [], "omitted": 0 }
  }
}
```

| Field | Meaning |
|---|---|
| `daemon` | `version`, PolyWAN's; `instance`, a random identifier of this run of the daemon (32 hexadecimal digits) that changes at every start; `started` (RFC 3339, UTC) and `uptime_seconds`; `previous_run`, how the previous run ended, as `daemon_started` reports it; `config_digest`, the SHA-256 of the running configuration file, to tell whether a reload took effect (an identifier, not a secret); `generation`, the `desired` generation and the last one fully `applied` (they differ while changes are being applied or retried); `last_reload`, `null` before the first reload since the start, then its time (`at`), `result` (`rejected`; `applied` once committed, which becomes `partial` if a step of its application fails) and the `digest` of the file it read; `mode`, `router` (with downlinks) or `host`; `firewall`, `managed` or `external` |
| `status` | `state`, `ok` or `degraded`; `reasons`, the codes of the active degraded findings, each once (empty when `ok`); `since`, since when the state holds; `summary`, the summary line (see [status](#status)) |
| `features` | per feature (`offload`, `udp_recovery`, `kill_switch`, `overlays`, `groups`, `notifications`): `state`, `full`, `reduced` while a degraded or warning finding about it is active (with those findings' `codes` and `since`, the earliest), or `off` when it is not used; `reduced`, the features in that state; `counts`, per code, the number of active findings |
| `findings` | `entries`, the active findings, at most 256 (degraded first, then warnings, then information; the oldest first within each), each with its `code`, the other codes of the same incident (`related`), `severity` (`degraded`, `warning` or `info`), `object` (`kind`, `name`, with `uplink` and `family` where they apply), the `feature` it reduces, `summary` (one line), `detail` (the remedy first, then why) and `since`; `omitted`, how many were left out; `incidents`, the degraded findings that ended, grouped by code and object, the 32 most recently ended (`entries`, each with its `code`, `object`, `summary`, `first` and `last` times and `count` of appearances; `omitted`), and per code the `appearances` since the start. Each code has an entry in [limits and compatibility](limits.md#finding-codes) |
| `active_sets` | for each managed family (`ipv4`, `ipv6`), the names of the uplinks in its active set |
| `uplinks[]` | every configured uplink: `name`, `id` and `drained`. Device identity is given by `identity` (`interface` or `permanent_mac`) and the `configured` value. When a device matches, `device` gives its `name` and (when the kernel reports one) `permanent_address`; otherwise `unmatched` explains why, either `no_device` (with `seen`, whether a matching device has appeared since the daemon started) or `identity_conflict` (with the `conflicting` devices, when several devices match one identity or two configuration blocks claim one device). `interface` is the name PolyWAN uses for the uplink, absent in an identity conflict or while a `permanent_mac` device is unmatched. While the [flow offload](flow-offload.md#interfaces-that-can-be-accelerated) engine runs, `offload` reports whether offload may use the uplink (`eligible`): when ineligible, it includes `reason` (`opt_out`, `absent`, `unsupported_device`, `ppp_unidentified`, `ppp_not_pppoe`, `kernel_pppoe` or `kernel_tagged_vlan`), `summary` and, for some reasons, `detail`; when eligible, `suspended` lists the reasons that concern this interface, each with `code` and `since`. |
| `downlinks[]` | every configured downlink: its identity, `interface` and `offload`, as for uplinks |
| `paths[]` | every configured path, see below |
| `selections` | every selection that has a number (each strategy a policy names, and each uplink named by a policy's `uplink`, as `uplink:NAME`): its `key`, its `number` and, for each managed family, the selected `tier` (counted from 1, absent when none), the selected `members`, the `reason` (`healthy`, `last_resort_ready` or `empty`), with `empty` what its policies then do (`when_empty`, a list: `default`, the default stage, and/or `block`), and a `message` saying why |
| `overlays` | every declared overlay, see below |
| `vpn_default` | for each managed family, the [VPN default](vpns-and-kill-switch.md#the-vpn-default): its `state`, `in_use` with the `interface` and the `prefixes` copied, `none`, or `not_used` with the codes of the `findings` that say why (`vpn_default_not_chosen`, `vpn_default_not_copied`, `vpn_default_blocked`) |
| `kill_switch` | the [kill switch](vpns-and-kill-switch.md#the-kill-switch), see below |
| `portal_login` | the open [portal-login window](#portal-login), or `null`: its `uplink`, its `end`, the families it routes (`routed`) and those waiting (`suspended`, each with its `family` and `reason`) and, with the kill switch on once the permission is installed, `direct_traffic`, a sentence saying that direct traffic through this uplink is allowed for the window |
| `notifications` | [email](email.md) and outages: under `email` (absent without `[notify.email]`), the number of `delayed` messages, since when sending fails (`failing_since`, while it does), whether the last attempt failed (`last_attempt_failed`) and whether the email state was saved (`state_persisted`, see [what survives a restart](email.md#what-survives-a-restart)); `outage`, the [outage](email.md#outages) in progress with its `start` and the paths still `down`, or `null`; `dropped`, per notifier (`email`, `hooks`), the events its full queue had to drop |
| `udp_recovery` | [UDP recovery](flow-offload.md#udp-recovery): `state` `active`, or `inactive` with its `reason` (`off`, or `host_mode` for a configuration without downlinks); `note`, that recovery is a best-effort reselection based on each flow's original classification; `refused`, per failed path (`uplink`, `family`), the `entries` the kernel refused to delete because they were accelerated (Linux 6.1.0 to 6.1.31, 6.2 and 6.3.0 to 6.3.5), retried at the path's next evaluation |
| `offload` | [flow offload](flow-offload.md#flow-offload), see below |
| `groups` | [groups](local-policies.md#services-and-slices), see below |
| `bindings` | the numbers PolyWAN has given out (see [forget](#forget)): for each kind (`uplink`, `overlay`, `selection`, `group`), every key with its `number` and whether the running configuration uses it (`in_use`; otherwise reserved until `polywan forget`), and the counts of `used`, `reserved` and `free` numbers (uplinks and overlays share the path ids); `pending_clears` lists the uplinks whose `forget` waits for their label clear, with the `number` and `since` when it was asked |

The overall status is `degraded` exactly while a finding of severity `degraded` is active, and `status.reasons` lists their codes; what each code means, its consequences and its remedy are in [limits and compatibility](limits.md#finding-codes).

`overlays` fields:

- every declared overlay, in the order of its `[[overlay]]` block: its `interface`, its `type` once the system shows it (`wireguard` or `tailscale`), its path `id`;
- its `derivation`: `derived` with the transport `selector` (`MARK/MASK`) and the `table` PolyWAN routes it through, `interface_absent`, or `not_derived` with the `reason` and the `finding` that says what to change (`overlay_not_derived`);
- while PolyWAN reads an interface that just appeared, and for at most half a second after a refusal, `not_derived` has no `finding` yet: a passing state, so alert on findings, the overall status or `polywan_findings`, never on `derivation`;
- for each managed family, what its table offers, `coverage` (`whole_family`: a default route, or split-default routes covering the family; `partial`; `none`) and `default_route` (`present`, `never_present` since the daemon started, or `withdrawn`), and the prefixes of its reject routes (`rejecting`), whose destinations are rejected;
- `waiting`, while one applies, the first of: `waiting_for_derivation` (kill switch on: its transport is not allowed yet), `waiting_for_endpoint` (a WireGuard overlay none of whose peers has a server address yet: PolyWAN sends it no traffic that would use it as the default route, see [VPN servers and control servers given by name](vpns-and-kill-switch.md#vpn-servers-and-control-servers-given-by-name)), `waiting_for_tunnel` (kill switch on: allowed, no handshake yet). Coverage describes routes, never connectivity.

`kill_switch` fields:

- the [kill switch](vpns-and-kill-switch.md#the-kill-switch): `state` (`on` or `off`; the other fields are present but empty while off);
- the packets each stage rejected or dropped since the table was last replaced (`stages`: `forward`, `output`, `final`; the forward and output stages leave out the TCP resets they reject, [why](vpns-and-kill-switch.md#what-the-kill-switch-tells-you), the final stage counts every packet it drops);
- the destinations it blocked, most recent first, at most 64 (`blocked`: its `entries`, and `omitted`, how many were left out): the `address`, the `port` (when present) and the `protocol`, the `uplink` the packets were to leave through, the `family`, the `stage`, the rejected `packets` (a program's retries count each time), `first` and `last` times, and what reports it (`report`: `undeclared_vpn`, `dns_blocked` for DNS blocked while no overlay carried it, a local-network code `local_network_blocked`, `local_network_dns_blocked` or `local_network_not_covered`, `local_network` for the link's own discovery and broadcast traffic, `kill_switch_unmanaged_family`, `foreign_mark_socket` with the program in `by`, or `overlay_transport`, a declared overlay's own connections before PolyWAN recognised it, named in `by`);
- `not_recorded`, the rejected packets the list does not hold (approximate: a full list keeps the destinations it has, and a destination leaves it 10 minutes after its last packet);
- per uplink, its `local_networks`: per family the networks the local-network exception allows (`allowed`) and the on-link prefixes it leaves out (`excluded`: at most 64 `entries`, each with the `reason`: `public`, `overlay_routes` with the `overlay`, or `default_like`, and `omitted`), and with `overlay_kill_switch_allow_local_network` the packets it `permitted`;
- per overlay with `bootstrap_dns = true`, its DNS bootstrap window (`bootstrap`): `open` `until` its end, or `closed`, with when the `next_allowed` window may open when that is not at once;
- `portal_login` (`uplink`, `until`) while the permission of a [portal-login window](#portal-login) lasts;
- `tailscale`, while a Tailscale overlay's tailscaled has not connected for more than a minute (otherwise `null`): the `overlay`, tailscaled's `state`, its own `health` messages and the packets of its connections the kill switch `rejected`.

`offload` fields:

- [flow offload](flow-offload.md#flow-offload): `state` (`active`, `suspended`, `inactive` with its `reason`, the first that holds of `off`, `external_mode`, `host_mode` and `kernel`, or `removal_failed`);
- every `reasons` it is suspended or warned about, with `code`, `interface` when it concerns one, and `since`;
- the `retirements`, which return every accelerated connection to the normal path: the successful ones per cause (`by_cause`: `config`, `routing`, `foreign_routing`, `ipsec`, `ruleset`, `neighbour`, `link`, `startup`, `resync`), the `last` one's `cause`, time (`at`) and whether it `succeeded`, and the time of the last successful one (`last_success`);
- the `evidence` sets in which offload records that a connection's packets passed in each direction before accelerating it, one per eligible interface the packets arrived on, `family`, `protocol` and `direction`: the updates a full set refused since the start (`failed_updates`, in all and per set: those connections stayed on the normal path), and each set's `elements` and `capacity`;
- the `flowtable`'s connections, from conntrack: how many it holds (`connections`; approximate: it counts conntrack's offload flag, which a connection accelerated again after a route change can, rarely, lack because of a kernel defect, see [a kernel defect and its workaround](flow-offload.md#a-kernel-defect-and-its-workaround)) and, when conntrack accounting is on (`accounting`, `net.netfilter.nf_conntrack_acct`), their `packets` and `bytes` in both directions since each began, the normal path's included, so they can decrease as connections end. Elements and connections are sampled every 30 seconds while offload's flowtable is installed (`sampled`), and within 5 seconds after offload's objects are re-created, never in the second after a retirement;
- the sets' own example rows are abridged above (each interface has eight).

`groups` fields:

- [groups](local-policies.md#services-and-slices): `availability`: whether groups are available (`state` `available`, `unavailable` with the `reason` and whether it is `transient`, or `not_tested`), with the `invocation` (`startup`, `reload` or a retry) and the time of the test that decided it;
- per group (`groups`): its `key` and `number`, for a `unit` group the `unit` its name designates now (the unit an alias resolves to; `null` while the system manager has not resolved it), the control groups `attached` (with their `unit`, whether attached `in_place`, `coverage_unknown` and `since`), `pending` and `failed`, and for an `application` or launcher group those `covered` by a `unit` group (each `cgroup` with `by`, the key of the group whose policy applies there instead; not attached, see [`group_covered_by_unit`](limits.md#group_covered_by_unit));
- per registered service (`services`): its `group`, its `handshake` (`effective`, `missing`, `shadowed`, `ignored` or `wrong_arguments`; absent until PolyWAN has read it, and for a service the system manager does not know) and its `attachment` (`attached`, `attached_in_place`, `coverage_unknown`, `unattached` with the `reason`, `kept_from_starting` or `stopped`);
- `launches_not_followed`: scopes a launched program moved into that PolyWAN traced to the launch but could not attach to its launcher group. Each entry gives the launcher `group`, `uid`, `launch` (the original launch scope's control group), `scope`, the `pid` to attach manually and the `reason` (`group_conflict`, `capacity` or `kernel_error`). For `kernel_error`, the finding's detail and the log report the error. PolyWAN retries the attachment while the scope exists.
- `launches_not_followable`: the launches whose moved programs are not followed (`group`, `launch`, `reason`: `unrecorded`, followed now but not after a restart; `record_missing`, found at a start without its record; `bound`, beyond the number of launches PolyWAN follows);
- `unmatched_scopes`: the scopes that appeared within a minute of a launch of their user and that no launch explains (`uid`, `scope`, `pid` when the name gives one), for 10 minutes (see [following](local-policies.md#programs-the-launcher)).

Path fields:

| Field | Meaning |
|---|---|
| `uplink`, `family` | the uplink's name and `ipv4` or `ipv6` |
| `state` | `up` or `down` |
| `ready` | whether the interface, a source address and a next hop are usable and the routes installed |
| `readiness_reason` | why the path is not ready (`carrier_lost`, `interface_removed`, `identity_conflict`, `address_lost`, `address_conflict`, `gateway_lost`, `route_install_failed`), `null` while ready |
| `active` | whether the path is in its family's active set |
| `reason` | the reason of the last transition, see below |
| `since` | when the path entered its state (RFC 3339, UTC) |
| `source` | the source address used for probes and NAT; absent when there is none |
| `gateway` | the next hop; absent when there is none, and on IPv4 point-to-point links, which need none |
| `gateway_origin` | how the gateway was obtained: `discovered` from a default route, `configured` (a static `gateway`), or `retained` (the line's default route was replaced by a VPN's, see [gateway retention](how-it-works.md#discovery)); absent without a gateway |
| `retained_beside` | while the gateway is retained: the VPN interface whose default route replaced the line's |
| `addresses` | the uplink's addresses of the family that have `from` rules |
| `statistics` | over the samples of the last `quality_window` rounds: `samples`, `loss` (0 to 1), `rtt_seconds` (median), `jitter_seconds` (median absolute difference between consecutive round-trip times of the same target); `loss`, `rtt_seconds` and `jitter_seconds` are `null` when there are too few samples |
| `probing` | its `role` (`in_use` or `standby`, absent while the path is not ready) and `cadence` (`normal`, `fast` or `standby`, absent while it is not probed); the time of the `last_round` and whether it passed (`last_round_passed`); the `rounds` started per cadence (`normal`, `standby`, `fast`, and `immediate`, those started by a trigger); `standby_interval_seconds`; the `failed_rounds` and `passed_rounds` in a row; and whether it is `suspected` (in use and `up`, with failed rounds counting towards `fall`) |
| `violated` | the quality gates the last round violated (`loss`, `rtt`, `jitter`) |
| `udp_recovery` | the last [UDP recovery](flow-offload.md#udp-recovery) evaluation of this path (`at`, `counts`, `without_provenance`: the candidates it counted that have no provenance), or `null` |

Transition reasons:

| Reason | Meaning |
|---|---|
| `startup` | initial state at a cold start |
| `probe_failed` | the round that took the path down reached fewer than `required_reachable` targets (after `fall` failed rounds in a row; the first round at a cold start or after a roaming hold decides alone) |
| `quality_degraded` | the round that took the path down reached enough targets but violated a quality gate |
| `probes_recovered` | `rise` rounds in a row passed |
| `carrier_lost` | the interface lost carrier or went down |
| `carrier_restored` | the carrier came back within 5 s of its loss with the path's addresses and gateway kept (the roaming hold; after a first one, only for a path that had been `up` for a minute without interruption); the next round decides |
| `interface_removed` | the interface disappeared |
| `address_lost` | the path has no usable source address |
| `address_conflict` | the path has an address that another uplink of the same family holds: the line that had it first while ready keeps it (the line declared first when neither did), only the other is not ready |
| `identity_conflict` | several devices match the uplink's identity, or two configuration blocks claim one device (see the uplink's `unmatched`); with the kill switch on those devices stay guarded |
| `gateway_lost` | the path has no usable next hop |
| `route_install_failed` | the kernel refused the path's routes or its interface settings; retried |

### GET /v1/events

Query parameters, all optional:

| Parameter | Meaning |
|---|---|
| `instance` | the `instance` of the previous response |
| `after` | the sequence number of the last event already read; only later events are returned |
| `limit` | at most this many events (1 to 1000, default 1000) |
| `wait` | if no event is newer than `after`, wait up to this many seconds (at most 60) for one |

```json polywan:EventsPage
{
  "instance": "6f1d0c2b9a8e4f3d2c1b0a9f8e7d6c5b",
  "reset": false,
  "truncated": false,
  "latest": 2,
  "events": [
    {
      "seq": 2,
      "instance": "6f1d0c2b9a8e4f3d2c1b0a9f8e7d6c5b",
      "time": "2026-10-06T09:41:55.230Z",
      "type": "path_state_changed",
      "object": { "kind": "path", "name": "fwa5g/ipv6", "uplink": "fwa5g", "family": "ipv6" },
      "old": "up",
      "new": "down",
      "reason": "probe_failed",
      "link": {
        "old": { "ready": true, "carrier": true, "ifindex": 4 },
        "new": { "ready": true, "carrier": true, "ifindex": 4 }
      },
      "message": "uplink fwa5g ipv6: up -> down (probe_failed)"
    }
  ]
}
```

The daemon keeps the last 1000 events, or fewer when they exceed 4 MiB, in memory; they are lost at restart. A response holds at most 1000 events and 4 MiB. To follow the events, repeat the request with the `instance` and the last `seq` received, and `wait=60`:

- `reset` is true when `instance` names another run of the daemon (it restarted) or `after` is beyond the last event: the response then starts from the oldest event kept.
- `truncated` is true when events after `after` were evicted before they could be read, or left out: an event larger than 256 KiB is never kept (the log says so), and a response whose range covers its place says `truncated`.
- `latest` is the sequence number of the newest event, even if the daemon omitted it because it was too large. If `events` is empty and `latest` is greater than `after`, the daemon omitted events and sets `truncated` to `true`: in that case, use `latest` as the next request's `after` value instead of the last `seq` received.

Event fields: `seq` (increasing within a run), `instance`, `time` (RFC 3339, UTC), `type`, `object` (its `kind` and `name`, with `uplink` and `family` where they apply), `message` (human-readable), `code` and `related` for an event about one finding, and the fields of its type:

| Type | Object | Fields | When |
|---|---|---|---|
| `daemon_started` | daemon | `reason`: how the previous run ended: `clean`, `watchdog` (restarted by the [watchdog](installation.md#the-watchdog)), `signal` (`detail`: the signal), `exit` (`detail`: the exit status), `unclean` (no clean stop recorded and no result from the service manager: a power loss or a kernel crash), `unknown` (no usable record of the previous run: missing, unreadable, discarded after an upgrade, ended without a result, or carrying the result of another run). Outside systemd, unless `polywan remove-offload` runs after the exit, only a clean stop is recorded, so a start that fails before recording the new run leaves the previous run's record in place, and the next start reports that earlier run's end. Other fields: `start` (`cold`, `adopted` or `repaired`) and `digest`. | the daemon is ready |
| `daemon_stopping` | daemon | `signal` (`TERM` or `INT`), `on_shutdown` (`keep` or `cleanup`) | a stop begins |
| `config_reloaded` | daemon | `old`, `new` (the digests); `reason`: `applied`, `partial` with the failed steps (`failed_steps`, each with its `code`, `object`, `operation` and `errno`), or `superseded` (a later reload was committed before PolyWAN started applying this one; the later one has its own outcome); `added`, `removed` (each with the `uplinks`, `overlays`, `selections` and `groups` added or removed, by configured name); `handed_back` (the families handed back to the operating system) | a committed configuration was applied in full, a step failed during application, or a later reload replaced it before application began |
| `reload_failed` | daemon | `digest` (the candidate's, when the file was read), `codes` (those of the findings that rejected it) | a reload was rejected; the running configuration is kept, the errors are in the log |
| `path_state_changed` | path | `old`, `new` (`up`, `down`), `reason`; `link` (the path's link state before and after, as `path_link_changed` gives it); `failure` (`operation`, `errno`, `extack`) when the path cannot install its routes | a path's health changed |
| `path_link_changed` | path | `old`, `new` (each `{"ready", "reason", "carrier", "ifindex"}`: whether the path is ready and why not, the device's carrier and its index, `null` without a device); `failure` as above | without a health change, a path's readiness, its device's carrier or the device itself changed; not damped |
| `path_address_changed` | path | `old`, `new` (the source, or `null`), `local_addresses` (`old`, `new`: the local addresses) | a path's source or local addresses changed; the source is the one seen while the path was last ready, kept while it is not |
| `path_gateway_changed` | path | `old`, `new` (addresses or `null`); `reason` `gateway_retained` at the start and the end of a [gateway retention](how-it-works.md#discovery), also when the address stays the same | a path's next hop changed |
| `active_set_changed` | family | `old`, `new` (lists of uplink names) | a family's active set changed |
| `uplink_drained`, `uplink_undrained` | uplink | `force` (`uplink_drained`: whether `--force` was given) | an uplink was drained or undrained |
| `portal_login_started` | uplink | `reason` (`started`, or `extended`), `previous_end` (when extended), `end` | a [portal-login window](#portal-login) opened or was extended |
| `portal_login_ended` | uplink | `reason` (`expired`, `ended`, `drained`, `config`, `stopped`) | the window ended |
| `artifact_repaired` | artifact | `kind` (`route`, `rule`, `nftables`, `sysctl`), `artifact` (which one: a rule by family and priority, a table's routes, the nftables table, a sysctl key) | PolyWAN restored an object that another program removed or altered; one event per object |
| `apply_failed` | the step's object | `kind` (`route`, `rule`, `nftables`, `sysctl`, `systemd` for a failed reload of the system manager), `operation`, `errno`, `extack` (the kernel's message, `null` when it gave none, always for `systemd`), `code` | an operation failed; the finding `apply_failed` has its own lifecycle |
| `status_degraded` | daemon | `new` (the degradation reasons) | the overall status became `degraded` |
| `status_recovered` | daemon | `new` (the degradation reasons, now empty) | the overall status became `ok` again |
| `overlay_changed` | overlay | `old`, `new` (the overlay's state: its `derivation`, `finding`, `reason`, `selector`, `table`, `waiting_for_endpoint` (`true` while none of its WireGuard peers has a server address, whatever `waiting` shows first) and per family its `coverage` and `default_route`), and the findings about it that changed | a declared overlay's derivation, coverage or default route changed, it started or stopped waiting for an endpoint, or a finding about it (`overlay_not_derived`, `overlay_waiting_for_endpoint`) appeared, changed or ended |
| `selection_changed` | selection | `old`, `new` (the selected `tier` and `members`), `reason` (the selection's, as `selections` gives it) | a selection's tier or members changed in a family |
| `vpn_default_changed` | family | `old`, `new` (`in_use`, `none`, `not_used`); `vpn_default` (`old`, `new`: the family's `vpn_default` section, `null` while PolyWAN does not manage the family) | a family's VPN default, or a finding about it, changed; the message names the interface and the prefixes |
| `bootstrap_window_changed` | overlay | `new` (`open` with its `end`, or `closed` with the `reason`: `complete`, `expired`, `config` or `stopped`) | an overlay's DNS bootstrap window opened or closed |
| `kill_switch_blocked` | destination | `address`, `port`, `protocol`, `uplink`, `program` (the program or the VPN, when PolyWAN has evidence) | the kill switch blocked a destination that no other report explains, maybe an undeclared VPN, or DNS while the VPN was not up; reported once, at most 16 destinations in any 10 minutes (the others are counted in the log and listed in the status's `kill_switch.blocked`); the message says what to do |
| `udp_flows_recovered` | path | `counts` (`examined`, `deleted`, `ended`, `refused`, `failed`) | an evaluation of [UDP recovery](flow-offload.md#udp-recovery) ended |
| `udp_flows_reset` | uplink, or daemon without UPLINK | `counts` (`selected`, `deleted`, `ended`, `refused`, `excluded`, `failed`) | a reset ended (not a dry run) |
| `outage_started` | daemon | `start` | no path of any uplink is `up` any more, or none is at startup (an [outage](email.md#outages)) |
| `outage_ended` | daemon | `start`, `end`, `duration_seconds`, `paths` (each `uplink` and `family`: the paths whose passed probes ended it) | a line is `up` again and passed its probes |
| `detection_changed` | the object | `old`, `new` (each `{"state": "active" or "ended", "severity": ...}`; an ended detection keeps its severity; `old` absent at the first appearance), `code`, `related`, `changes` | a detection of other software's rules, routes, marks or sockets appeared or ended (damped, below) |
| `group_attachment_failed` | group | `cgroup`, `unit`, `reason` (`kernel_error` with the `errno`, `group_conflict` or `capacity`) | an attachment a group needs failed, once per control group and cause |
| `launch_not_followed` | launch | `launcher`, `uid`, `scope` | a launched program's new scope cannot be followed |
| `offload_changed` | offload | `old`, `new` (the `state`, `active`, `suspended`, `inactive` or `removal_failed`, with its `reasons`: each `code` and, when it concerns one, its `interface`; or the inactive state's `reason`), `changes` | [flow offload](flow-offload.md#flow-offload) changed state or reasons (damped, below) |

`detection_changed` and `offload_changed` follow conditions that other programs can switch on and off many times a second (a firewall manager reloading its rules, a route coming and going), so they are **damped**: the first change of an object is reported at once; the changes that follow within 10 seconds of the object's last event are collected and reported together when those 10 seconds have passed, as one event whose `old` is the state reported before, `new` the current state and `changes` the number of changes it sums up. An object is offload as a whole, or one finding (its code and the object it concerns). So there is at most one event per object every 10 seconds, the current state is reported within 10 seconds, and a condition that went away and came back within that time is still reported (`old` equal to `new`, `changes` 2 or more). The log, the event history, email and hooks all receive the same damped events; `polywan status` always shows the current state at once. Neither type is in email's default selection.

The JSON Schema of every event and answer is [api/schema.json](api/schema.json).

Hooks receive the same JSON on standard input. A notification test sends hooks a synthetic event of type `notify_test` with `"test": true`, which does not appear in the history.

### POST endpoints

The drain endpoint takes `{"force": true}` to drain the last candidate of a family, portal-login `{"for": DURATION}` (a string such as `"15m"`, from 10 seconds to 30 minutes), reload `{"if_digest": HEX}` (see [reload](#reload)), forget `{"kind": KIND, "name": NAME}`, attach `{"unit": UNIT, "fail_closed": BOOL}` or `{"launcher": NAME, "pid": PID}`, launch `{"launcher": NAME}` and the reset `{"uplink": NAME, "dry_run": BOOL}`, whose keys are optional; the others take no body (400 otherwise). Uplink names are the configured `name`s.

An endpoint whose answer is a result document gives it whenever it can report the outcome: a rejected reload answers 409 with `result` `"rejected"` and its `findings`, and a partial application answers 200 with `result` `"partial"`, so check the document's `result` as well as the HTTP status. Every other refusal or failure has the body `{"error": {"code": CODE, "message": TEXT}}`; scripts should test the code, which is stable, and show the message.

| Answer | Body | When |
|---|---|---|
| 200 | drain, undrain: `{"result": "applied", "uplink": NAME, "drained": BOOL, "generation": N}`, a drain with `"strategies_without_candidates": [{"family", "strategy", "last_resort"}]` when it leaves strategies without candidates; reload: `{"result": "applied", "findings": [], "generation": N}`; forget: `{"result": "released", "kind": KIND, "name": NAME, "number": ID}`, with `cleared` for an uplink and `sockets_left` for a group; the reset: `{"dry_run": BOOL, "counts": {...}, "uplinks": [...]}`, with `stopped` when it stopped partway (see [reset-udp-flows](#reset-udp-flows)) | done and applied in generation `N` |
| 200 | portal-login: `{"result": "applied", "uplink": NAME, "end": TIME, "routed": [families], "suspended": [{"family", "reason"}], "direct_traffic_allowed": BOOL, "generation": N}`, `direct_traffic_allowed` only with the kill switch on; its end: `{"result": "applied", "uplink": NAME, "ended": BOOL, "generation": N}`, `ended` false when no window was open on that uplink | done and applied in generation `N` |
| 200 | drain, undrain, portal-login and portal-login end: `{"result": "partial", ..., "failed_steps": [{"kind", "operation", "errno"}]}`; reload: `{"result": "partial", "findings": [...]}` with `handshake_mismatch` for each service the reload registered or changed whose handshake does not match, and `apply_failed` for every other failed step | recorded, but a step failed while applying; PolyWAN keeps retrying it |
| 400 | `invalid_body`, `invalid_query` | a malformed body or query |
| 400 | `invalid_duration` | a portal-login duration outside 10 seconds to 30 minutes |
| 404 | `not_found` | no configured uplink has that name, forget of a key that has no number, or an unknown path |
| 405 | `method_not_allowed` | an unsupported method on an existing path |
| 409 | `last_candidate`, `in_use` | drain of the last candidate of the default strategy without `force` (the message names the families); forget of a key still in use |
| 409 | `uplink_drained`, `window_open`, `kill_switch_external` | portal-login on a drained uplink; while a window is open on another uplink (the message names it); with the kill switch on in external firewall mode |
| 409 | `udp_recovery_off`, `labels_missing` | a reset while UDP recovery is off, or while PolyWAN's label rules are not installed |
| 409 | `groups_unavailable`, `group_conflict`, `unknown_launcher`, `not_registered`, `peer_mismatch`, `invalid_scope`, `covered_by_unit`, `system_service`, `not_permitted`, `no_user_manager`, `manager_unreachable`, `target_changed`, `attachment_failed` | attach or launch refused, see [attach --unit](#attach---unit), [launch](#launch) and [attach --pid](#attach---pid) |
| 409 | reload: `{"result": "rejected", "findings": [...]}` | the configuration is invalid; the running one is kept |
| 413 | `too_large` | the body exceeds 64 KiB |
| 500 | `internal` | an internal failure, for example the drain state could not be written |
| 503 | `busy` | too many commands waiting, the state directory busy, the daemon stopping ("the daemon is stopping; not taken"), or the command not confirmed as applied within the deadline; the message says whether it was taken, or that this is unknown, and the command can be repeated |

`POST /v1/notify-test` answers 200 with `{"channels": [...]}`, one report per channel: `channel` (`email` or `hook`), `program` (a hook's executable), `outcome` (`succeeded`, `failed`, `timed_out`, `not_started`), `exit_status` and `signal` where available, `error` (a failure around the process, for example an untrusted executable), `stderr` (at most 64 KiB) and `stderr_truncated`. It answers 429 (`test_running`) while another test runs, and 503 (`not_admitted`) when the email notifier cannot admit a test at that moment. A client that disconnects does not cancel the test, and never causes a second one.

## Metrics

With `metrics.listen` set, `GET /metrics` serves, in the Prometheus text format:

| Metric | Labels | Meaning |
|---|---|---|
| `polywan_build_info` | `version` | always 1 |
| `polywan_status_degraded` | | 1 while the status is `degraded` |
| `polywan_findings` | `code`, `severity` | the number of active findings of the code at that severity; a series for every code and each severity it can have while the daemon runs, 0 while none is active, so that an alert never depends on a series appearing |
| `polywan_path_up` | `uplink`, `family` | 1 while the path is `up` |
| `polywan_path_ready` | `uplink`, `family` | 1 while the path is ready |
| `polywan_path_active` | `uplink`, `family` | 1 while the path is in the active set |
| `polywan_path_in_use` | `uplink`, `family` | 1 while the path is in use: a ready path that some selection, or an open portal-login window, would use for new connections if it were `up` (otherwise it is on standby) |
| `polywan_path_cadence` | `uplink`, `family`, `cadence` (`normal`, `fast`, `standby`) | 1 for the path's current probing cadence, 0 for the others; all 0 while the path is not ready |
| `polywan_path_last_round_timestamp_seconds` | `uplink`, `family` | when the path's last round of probes completed, as a Unix time; absent before the first |
| `polywan_uplink_drained` | `uplink` | 1 while the uplink is drained |
| `polywan_selection_member` | `selection`, `uplink`, `family` | 1 while the uplink is a selected member of the selection (`selection` as the status's `selections` writes its key) |
| `polywan_kill_switch_enabled` | | 1 while the kill switch is on |
| `polywan_offload_active` | | 1 while flow offload is active; its state and reasons are in the status |
| `polywan_group_cgroups` | `group` | the control groups attached for the group (its key, such as `unit:nginx.service`) |
| `polywan_portal_login_active` | `uplink` | 1 while the uplink's [portal-login window](#portal-login) is open |
| `polywan_path_rtt_seconds` | `uplink`, `family` | median round-trip time of the window, when available |
| `polywan_path_jitter_seconds` | `uplink`, `family` | jitter of the window, when available |
| `polywan_path_loss_ratio` | `uplink`, `family` | loss ratio of the window, when available |
| `polywan_path_transitions_total` | `uplink`, `family`, `to` | health transitions |
| `polywan_probe_samples_total` | `uplink`, `family`, `target`, `result` (`ok`, `lost`) | probe samples; `target` as the configuration writes it |
| `polywan_probe_attempts_cancelled_total` | `uplink`, `family` | probe attempts counted as cancelled |
| `polywan_probe_rounds_total` | `uplink`, `family`, `cadence` (`normal`, `standby`, `fast`, `immediate`) | rounds started; `immediate` counts the rounds started at once by a change |
| `polywan_artifact_repairs_total` | `kind` (`route`, `rule`, `nftables`, `sysctl`) | repairs of objects removed by other programs |
| `polywan_apply_failures_total` | `kind` (`route`, `rule`, `nftables`, `sysctl`, `systemd`) | failed operations; `systemd`, a failed reload of the system manager |
| `polywan_group_attachment_failures_total` | `group` | failed attachments of the group |
| `polywan_offload_retirements_total` | `cause` (`config`, `routing`, `foreign_routing`, `ipsec`, `ruleset`, `neighbour`, `link`, `startup`, `resync`) | returns of every accelerated connection to the normal path, by the cause that triggered them (see the status's `offload.retirements`) |
| `polywan_offload_evidence_update_failures_total` | | connections a full evidence set could not record, which stayed on the normal path |
| `polywan_kill_switch_rejected_total` | `stage` (`forward`, `output`, `final`) | packets the kill switch rejected or dropped, from the start of the daemon (the forward and output stages leave out the TCP resets they reject, [why](vpns-and-kill-switch.md#what-the-kill-switch-tells-you); the final stage counts every packet it drops); a replacement of its table does not reset it, but the packets counted since the last sample are lost when another program replaces or deletes the table |
| `polywan_kill_switch_local_network_total` | `uplink`, `family` | packets the local-network exception allowed |
| `polywan_events_dropped_total` | `notifier` (`email`, `hooks`) | events a full notifier queue had to drop |
| `polywan_notifications_failed_total` | `channel` (`email`, `hooks`) | failed notification attempts, each retry included, tests excluded |
| `polywan_notifications_delayed` | | the number of [delayed](email.md#retries-until-accepted) email messages |
| `polywan_outage_active` | | 1 during an [outage](email.md#outages) |
| `polywan_overlay_usable` | `overlay`, `family` | 1 while the overlay is usable for some destination of the family |
| `polywan_vpn_default_active` | `family` | 1 while the family's VPN default is in use |
| `polywan_udp_recovery_examined_total` | `uplink`, `family` | conntrack entries UDP recovery's evaluations read |
| `polywan_udp_recovery_entries_total` | `uplink`, `family`, `result` (`deleted`, `ended`, `refused`, `failed`) | flows UDP recovery tried to end |
| `polywan_udp_recovery_reselected_total` | `uplink`, `family` | ended flows whose destination the main table routes through the failed line, so that they return to it |
| `polywan_udp_flows_reset_total` | `result` (`deleted`, `ended`, `refused`, `failed`) | flows resets tried to end; dry runs are not counted |

Counters count from the start of the daemon. Labels take values from bounded sets: configured names, probe targets, families and the words listed above. Whatever has addresses, devices, rules, sockets or texts is in the status only: the findings' objects and texts (`polywan_findings` counts them by code), the incidents, the destinations the kill switch blocked, the flowtable's counters, the evidence sets, the numbers given out and the attachments by control group. After a reload that removes an uplink, an overlay, a selection, a group or a probe target, its series disappear from the next scrape.

### Alerting

An example of Prometheus alerting rules: the overall status, any degraded finding by code, and a line whose link works but whose probes fail.

```yaml
groups:
  - name: polywan
    rules:
      # PolyWAN cannot keep a routing or protection guarantee the
      # configuration asks for: polywan status says which and why.
      - alert: PolyWANDegraded
        expr: polywan_status_degraded == 1
        for: 2m
      # One alert per code; the code's entry in "Limits and compatibility"
      # says what to do. Use severity="warning" for the warnings as well.
      - alert: PolyWANFinding
        expr: polywan_findings{severity="degraded"} > 0
        for: 5m
        annotations:
          summary: "PolyWAN reports {{ $labels.code }}"
      # A line whose device is there and ready, but which fails its probes.
      - alert: PolyWANLineDown
        expr: polywan_path_up == 0 and polywan_path_ready == 1
        for: 5m
        annotations:
          summary: "{{ $labels.uplink }} ({{ $labels.family }}) is down"
      # The daemon is not answering, or the metrics are not served.
      - alert: PolyWANMetricsAbsent
        expr: absent(polywan_build_info)
        for: 5m
```

A path that is not ready (an unplugged adapter, a line without a gateway) is also down; add `polywan_path_ready == 0` for the lines that should always be present. Alert on findings and on the overall status rather than on the status's state words of a section, some of which pass through short states (an overlay's derivation, for example).

## Users and groups

PolyWAN looks up these accounts by name: `api.group` (default `polywan`), `api.status_group` (when set and the status socket is enabled), `notify.hook_user` (default `nobody`, the user hooks run as; checked only while hooks are configured; it must not have UID 0, nor GID 0 as its primary group) and a user named in a policy's `user`. They are looked up at startup and at every reload, outside the routing. An account that does not exist refuses startup with exit status 78, or rejects the reload. The hook user is also looked up again before each event's hooks and each notification test: if the account has meanwhile been given UID 0 or primary group GID 0, no hook runs, the log says why and the status shows the warning `hook_user_invalid` until the account is fixed or `notify.hook_user` names another (then `polywan reload`); if it no longer exists, hooks are skipped with a log line.

Define these accounts **locally**, in `/etc/passwd` and `/etc/group`. The release binaries are statically linked with musl, which does not load NSS modules: accounts of LDAP, SSSD, NIS or systemd-userdb (including `DynamicUser=` users) are not visible to PolyWAN unless the local name service cache daemon (nscd) provides them, and that is not supported. The package creates the `polywan` group with `systemd-sysusers`; to give someone control, add them to it (`usermod -a -G polywan NAME`) and have them log in again.
