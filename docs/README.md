# PolyWAN documentation

- [Installation](installation.md): requirements, release files and their verification, the Debian, Fedora and Arch packages, the static binary, the systemd unit and its drop-ins, debugging a crash, upgrades, stopping and removal.
- [Configuration reference](configuration.md): every key, its default and what a reload can change.
- [How PolyWAN works](how-it-works.md): the routing model and what it guarantees, the active set, health checks, discovery, policies, NAT, PolyWAN's nftables table and connection tracking, system settings, the router's own traffic, living with NetworkManager, the lifecycle and the state directory.
- [VPNs and the kill switch](vpns-and-kill-switch.md): the VPN default, declared WireGuard and Tailscale overlays, and the kill switch.
- [Local policies on services, programs and applications](local-policies.md): routing the router's own connections by user, systemd service or slice, launched program or desktop application.
- [Flow offload and UDP recovery](flow-offload.md): accelerated forwarding through the kernel's flowtable, what it changes, and how the forwarded UDP flows of a failed line are moved to another.
- [Recipes](recipes/): complete setups with the operating system's side.
- [API, command line and access](api.md): who can do what through the control and status sockets, every command (also those that work without the daemon), the portal-login window, every endpoint and field of the HTTP API, metrics and alerting, and the accounts PolyWAN looks up.
- [Email notifications](email.md): the supported msmtp configuration and how sending works.
- [Troubleshooting](troubleshooting.md): by symptom.
- [Limits and compatibility](limits.md): what PolyWAN does not do, or does only under conditions, and every finding's code (what `polywan status`, `check-config` and the log report), each with what it means and what to do.
- [How PolyWAN is tested](testing.md): the specification and its checks, the studies behind the features, the test levels with the distributions, kernels and hardware covered, intermittent failures, reviews, fuzzing and CI.
- [Security model](security.md): what runs with which privileges, the unit's sandbox and its score, what PolyWAN reads and changes in other software, inputs from outside and their bounds, stops, crashes and hangs.

The specification the code is built and tested against is [SPEC.md](../SPEC.md); the changes of each release are in [CHANGELOG.md](../CHANGELOG.md).
