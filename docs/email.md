# Email notifications

PolyWAN sends email about what happens to the uplinks through the system's sendmail interface: it runs a mail program, writes the message to it, and considers the message sent when the program exits successfully. It implements no SMTP, TLS or authentication itself. The one supported and tested configuration is **msmtp**, a small SMTP client that hands the message to a mail server you already use (your provider's, your company's, or a mail service's submission server).

## What you get

With the defaults, a message for each of these events: the daemon started, stopping, reloaded or failed to reload; a line went up or down in a family (IPv4 or IPv6); an active set changed; an uplink was drained or undrained; the overall status became degraded or recovered; an outage started or ended (see [Outages](#outages)). Changes within 30 seconds (`notify.coalesce`) are collected into one message, and at most 20 messages an hour are sent (`notify.email.max_per_hour`), plus one notice when that limit suppresses messages. The subject is `PolyWAN notification`, followed by the router's host name in parentheses when it is a plain DNS name; the body lists the changes in plain text.

`notify.email.events` selects other event types (see [events](api.md#get-v1events)); the list replaces the default. Address and gateway changes, repairs and failed operations are left out by default because they can be frequent. `status_degraded` is sent when the status becomes degraded, not when a further reason is added to an already degraded status.

## Setting up msmtp

The configuration below was tested under PolyWAN's packaged unit, in its complete sandbox, with STARTTLS, server certificate verification and password authentication, on:

| System | systemd | msmtp |
|---|---|---|
| Debian 12 | 252.39 | 1.8.23 |
| Debian 13 | 257.13 | 1.8.28 |
| Ubuntu 26.04 | 259.5 | 1.8.32 |

msmtp's AppArmor profile, which Debian and Ubuntu ship disabled, was also tested in enforce mode. Other mail programs and other configurations of msmtp may accept the same arguments and still fail inside the sandbox; they are not supported.

1. Install msmtp (only the `msmtp` package; `msmtp-mta`, which adds a `/usr/sbin/sendmail` link, is not needed):

   ```sh
   apt install msmtp
   ```

2. Write its system configuration, `/etc/msmtprc`, readable by everyone (it holds no secret):

   ```text
   defaults
   auth on
   tls on
   tls_starttls on
   tls_trust_file /etc/ssl/certs/ca-certificates.crt
   syslog LOG_MAIL

   account polywan
   host smtp.example.com
   port 587
   user router@example.com

   account default : polywan
   ```

3. Put the password in `/etc/netrc`, readable by root only, where msmtp looks for it when the configuration has none. Create the file if it does not exist, without emptying one that holds other accounts:

   ```sh
   [ -e /etc/netrc ] || install -m 0600 /dev/null /etc/netrc
   chown root:root /etc/netrc
   chmod 0600 /etc/netrc
   ```

   Then add this line to it with an editor, or change the password of an existing line for the same server and login:

   ```text
   machine smtp.example.com login router@example.com password SECRET
   ```

4. Configure PolyWAN to use msmtp directly:

   ```toml
   [notify.email]
   from = "router@example.com"
   to = ["admin@example.com", "noc@example.com"]
   sendmail = "/usr/bin/msmtp"
   ```

   `from` and every entry of `to` are plain addresses (`name@domain`), without display names. Your mail server may require `from` to be the account's own address.

5. Reload, then test through the daemon:

   ```sh
   systemctl reload polywan
   polywan notify-test
   ```

   `notify-test` asks the running daemon to send a test message with its accepted configuration, inside its sandbox, and prints msmtp's exit status and error output, for example `TLS certificate verification failed` or `authentication failed`. It is the test that counts: a mail program run from your shell is not confined like the service. msmtp also logs every message to the system log (`syslog LOG_MAIL`).

## How sending works

PolyWAN runs `sendmail -i -f FROM RECIPIENT...` (the configured program, without a shell and without `-t`), writes the complete message to its standard input and closes it. The program runs:

- as root, with no supplementary groups, inside the service's sandbox, which among other things makes the file system read-only and hides home directories (see [the unit's sandbox](security.md#the-units-sandbox));
- with only `PATH=/usr/sbin:/usr/bin:/sbin:/bin` in its environment, `/` as working directory, and no open files other than standard input, output and error;
- in its own process group, with 60 seconds to accept the message.

**Success means accepted by the mail program, not delivered.** Exit status 0 means that msmtp handed the message to the server; later delivery, delays and bounces are the mail system's. A failure (the program cannot be started, exits with another status, is killed, or does not finish within 60 seconds) is never a reason to drop a message: see [Retries until accepted](#retries-until-accepted). A failure can happen after the server already accepted the message, for example when the connection breaks before the confirmation: the retry then delivers it **twice**. PolyWAN never promises exactly-once delivery.

**Running it as root is a trust decision.** The mail program runs with root's identity, unlike hooks, which run as `notify.hook_user`. PolyWAN checks that the program and every directory above it belong to root and are not writable by others, before every run, and kills the program's whole process group when it times out. These checks do not contain a malicious program, or descendants that leave the process group: configure only a program you trust as root.

**One at a time.** At most one mail program runs at a time, tests and retries included. At most 8 messages wait for sending; when more arrive, the oldest is discarded and logged. Events that arrive faster than they can be queued are dropped and counted in `polywan_events_dropped_total{notifier="email"}`; failed attempts are counted in `polywan_notifications_failed_total{channel="email"}`.

**Bounded sizes.** A message retains at most 200 changes and 64 KiB of their text, mentioning how many were left out; its body is limited to 128 KiB and the whole message to 512 KiB. The queue of events waiting for a message holds at most 256 events and 1 MiB.

## Retries until accepted

When the mail program fails, PolyWAN keeps the message and every other message waiting then, and combines them into one message with the subject `PolyWAN delayed notifications`: the changes oldest first, with their times, the time of the first failed attempt, and how many changes or messages were left out by the size limits. Messages that arrive later join it. It is retried 1, 5 and 15 minutes after the first failure, then every 15 minutes, until the mail program accepts it; when a line comes back (goes up again after passing its probes), the next retry starts at once, at most once a minute, and so it does at the first passed round after a start. A mail program that always fails, for example because of a wrong configuration, is therefore tried every 15 minutes, which is harmless; the status shows it.

While attempts fail, `polywan status` shows under `notifications.email` the number of delayed messages, since when sending fails and that the last attempt failed, and the warning [`email_failing`](limits.md#email_failing) names the remedy; the mail program's error is in the log (`journalctl -u polywan`), and `polywan notify-test` tries it at once. `polywan_notifications_delayed` counts the delayed messages and `polywan_notifications_failed_total{channel="email"}` every failed attempt.

The delayed message keeps the most recent changes that fit in one message (about 96 KiB of change text), counting the older ones it drops. Each attempt sends what the message holds at that moment; when it is accepted, only what it carried leaves the queue, and what arrived meanwhile is sent at once in a new message.

## Outages

An **outage** is PolyWAN's view that no line works: it starts when the last path that is up goes down, or at startup when no path is up (also when no line is ready), and ends when a line is up again and has passed a round of probes in the current run. The guess that lines are fine at a cold start, the saved health of a warm start and the return of a [roaming hold](how-it-works.md#health-checks) do not end an outage. The status shows the outage in progress under `notifications.outage`, and `polywan_outage_active` is 1 meanwhile. A line that is healthy but cannot carry the mail (drained, a line without `priority` that no policy of the mail's sender uses, or one family down while the other works) is not an outage, and with `routing.all_down_policy = "ready"` traffic can still flow during one.

Email keeps being sent during an outage, since a mail server on the router or on an internal network can still accept it; what fails is delayed as above. When the outage ends, PolyWAN collects the lines that come back for one coalescing window (`notify.coalesce`), then sends one message with the subject `PolyWAN outage summary`: when connectivity was lost and when it returned, by the system clock, how long it lasted, the lines that came back in order with their times, the lines still down, then any earlier outage that ended while the summary waited, then the delayed changes. Nothing else is sent separately, and the summary is never suppressed by `max_per_hour` (it counts once). A summary that fails is retried like any delayed message and keeps its layout. Without `outage_ended` in `notify.email.events`, no summary is composed and delayed messages are sent as above.

The duration is measured on the kernel's boot clock within one boot. Across a reboot it comes from the system clock and is marked uncertain when the clock was clearly wrong: earlier than this release, or showing the end before the start. On a machine without a real-time clock, the duration of an outage that crosses a reboot can be inaccurate if the clock was not yet synchronised when the outage started or ended.

## What survives a restart

The delayed and waiting messages with their retry times and identities, a message being sent, the changes collected for the next message, the outages and the pending summary are saved in `state_dir/email` after each change. They survive a restart, a watchdog restart and a reboot: a retry already due across a reboot is tried at once, one further than 15 minutes away in 15 minutes. A message that was being sent when the daemon stopped is sent again with the same identity, so it can arrive twice. [`--reset-state`](api.md#run), [`polywan cleanup`](api.md#cleanup) and `on_shutdown = "cleanup"` leave the file alone; a package purge removes it with the state directory.

If the file cannot be written (a full or read-only file system), sending continues, the status shows the warning [`email_state_not_persisted`](limits.md#email_state_not_persisted), and PolyWAN keeps trying; what was not written does not survive a crash. A file that cannot be read at startup is ignored with the warning [`email_state_unreadable`](limits.md#email_state_unreadable), shown until the next start.

## Reloads, tests and stopping

- A reload that changes `[notify.email]` applies to the messages not yet sent, which are rebuilt with the new settings when needed and keep their identity; a message being sent finishes with the settings it started with. Removing `[notify.email]` discards the pending and delayed messages and logs how many. A reload resets neither the hourly limit nor the retry times.
- `polywan notify-test` bypasses coalescing, the hourly limit and the event selection, and leaves them untouched; it is not retried. It also runs every hook once.
- When the daemon stops, it spends at most 10 seconds on email: the current batch is closed, a message being sent finishes, then the delayed message is tried once whether or not its retry is due, or else each waiting message once until one fails. Whatever is not accepted, and whatever remains after 10 seconds, stays in `state_dir/email` with its retry times for the next start. The unit lets a mail program that is running when the stop begins finish its message.
- `polywan notify-test --offline` tests as root from your shell, while the daemon is stopped, outside the sandbox. It says so: a success does not prove that the service can send.

## Other mail systems

Local mail servers (Postfix, Exim, OpenSMTPD) offer a `sendmail` command too, but it usually writes to a queue directory, which the sandbox makes read-only, through setgid helpers, which the sandbox's `NoNewPrivileges=yes` stops from gaining their group. Turning those protections off is not a fix: with the unit's system call filter and without `CAP_SYS_ADMIN`, systemd enforces `NoNewPrivileges` anyway, and a drop-in that weakens the sandbox for the mail program weakens it for the whole daemon. Queueing mail through a local server is not one of PolyWAN's tested configurations: msmtp submitting directly to a server is the supported one.
