# PolyWAN documentation

- [Installation](installation.md): requirements, release files and their verification, the Debian, Fedora and Arch packages, the static binary, the systemd unit and its drop-ins, debugging a crash, upgrades, stopping and removal.
- [Configuration reference](configuration.md): every key, its default and what a reload can change.
- [How PolyWAN works](how-it-works.md): the routing model, guarantees, health checks, discovery, policies, NAT, nftables, system settings and the lifecycle.
- [Recipes](recipes/): complete setups with the operating system's side.
- [API, command line and access](api.md): the control and status sockets, the commands, every endpoint and field, metrics, accounts.
- [Email notifications](email.md): the supported msmtp configuration and how sending works.
- [Troubleshooting](troubleshooting.md): by symptom.
- [Limits and compatibility](limits.md): what PolyWAN does not do, or does only under conditions, with the remedies.
- [Security model](security.md): what runs with which privileges, the unit's sandbox and its score, what PolyWAN reads and changes in other software, inputs from outside and their bounds, stops, crashes and hangs.

The specification the code is built and tested against is [SPEC.md](../SPEC.md); the changes of each release are in [CHANGELOG.md](../CHANGELOG.md).
