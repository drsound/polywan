# Larger setups

The packaged example has two uplinks and one LAN. This page shows a fuller configuration for an office with four uplinks: two fixed lines, a metered 5G backup and a business line reserved for the mail server. It also includes a LAN and a DMZ, policies, email, a hook and metrics. Every part is described in the [configuration reference](../configuration.md).

The diagram below shows the lines and what uses them:

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 340}}}%%
flowchart LR
    lan["lan0<br/>the LAN"] --> router
    dmz["dmz0<br/>the DMZ, with<br/>the mail server"] --> router
    router["<b>Router with<br/>PolyWAN</b>"]
    subgraph tier1["Tier 1 (priority 1)"]
        fibre["fibre<br/>weight 10"]
        cable["cable<br/>weight 5"]
    end
    subgraph tier2["Tier 2 (priority 2)"]
        fwa5g["fwa5g<br/>metered, IPv4 only"]
    end
    business["business<br/>no priority: only policies<br/>and inbound connections"]
    router -- "new connections,<br/>roughly 2 to 1" --> tier1
    router -- "calls: video calls<br/>prefer fibre" --> fibre
    router -. "when both fixed<br/>lines fail" .-> tier2
    router -- "smtp-out: the mail server's<br/>mail, or blocked" --> business
    classDef pw fill:#dbeafe,stroke:#2563eb,color:#111827
    classDef ok fill:#dcfce7,stroke:#16a34a,color:#111827
    classDef wait fill:#fef3c7,stroke:#d97706,color:#111827
    class router pw
    class fibre,cable ok
    class fwa5g wait
```

```toml
# The default, written out: when every line fails its checks at once, keep using the best tier.
[routing]
all_down_policy = "ready"

[[downlink]]
interface = "lan0"

[[downlink]]
interface = "dmz0"

# Two fixed lines share the traffic, roughly 2 to 1.
[[uplink]]
name = "fibre"
description = "Fibre 1 Gbps (provider A)"
interface = "wan0"
priority = 1
weight = 10

[uplink.ipv4]
nat = "masquerade"

[uplink.ipv6]
nat = "masquerade"

[[uplink]]
name = "cable"
description = "Cable 500 Mbps (provider B)"
interface = "wan1"
priority = 1
weight = 5

[uplink.ipv4]
nat = "masquerade"

[uplink.ipv6]
nat = "masquerade"

# A metered 5G line, used only when both fixed lines fail; slower to
# declare down, since short interruptions are normal on it.
[[uplink]]
name = "fwa5g"
description = "5G, metered (provider C)"
interface = "wan2"
priority = 2

[uplink.ipv4]
nat = "masquerade"

[uplink.health]
timeout = "2s"
fall = 3

# A static address for the mail server, reserved to policies and inbound
# traffic: no priority, so ordinary connections never use it.
[[uplink]]
name = "business"
description = "Business line with static addresses (provider D)"
interface = "wan3"

[uplink.ipv4]
source = "203.0.113.25"
gateway = "203.0.113.1"
nat = "snat"

# The defaults, written out for reference.
[health]
interval = "5s"
timeout = "1s"
attempts = 2
required_reachable = 2

# A line that loses more than a fifth of its probes counts as failed.
[health.quality]
max_loss = 0.2

# The mail server in the DMZ sends through the business line, whose address
# has the right reverse DNS; nothing else is acceptable for it.
[[policy]]
name = "smtp-out"
family = "ipv4"
input_interface = "dmz0"
source = "192.168.10.25/32"
protocol = "tcp"
destination_port = 25
uplink = "business"
fallback = "block"

# Video calls prefer the fibre, and fall back to the others when it fails.
[[policy]]
name = "calls"
family = "ipv4"
input_interface = "lan0"
protocol = "udp"
destination_port = "3478-3481"
uplink = "fibre"

# Collect changes for 30 s into one email.
[notify]
coalesce = "30s"

# Email through msmtp (owned by root, as PolyWAN requires).
[notify.email]
from = "router@example.com"
to = ["noc@example.com"]
sendmail = "/usr/bin/msmtp"

# A chat message for changes of the lines and of the status.
[[notify.hook]]
command = ["/usr/local/bin/polywan-to-chat", "--channel", "network"]
events = ["path_state_changed", "active_set_changed", "status_degraded", "status_recovered"]
timeout = "5s"

# Members of the Unix group monitoring can read the status and the events.
[api]
status_group = "monitoring"

# Prometheus metrics, on the loopback only.
[metrics]
listen = "127.0.0.1:9750"
```

Notes:

- The 5G line carries only IPv4 here; IPv6 uses only the two fixed lines. When both fixed lines lose their link, new IPv6 connections are rejected while new IPv4 connections use the 5G line, and hosts with both families fall back to IPv4. When both are only failing their checks, IPv4 uses the healthy 5G line. IPv6 has no healthy uplink left, so it keeps using the fixed lines under `all_down_policy = "ready"`.
- The business line has no `priority`: nothing uses it except its probes, the `smtp-out` policy and inbound connections to its addresses (port forwarding to the DMZ; see [port forwarding](port-forwarding.md)). With `fallback = "block"`, mail waits in the server's queue while the line is down instead of leaving from an address with the wrong reverse DNS.
- `max_loss = 0.2` causes a round to fail when more than a fifth of the probes in the last six rounds were lost, even if enough targets still answer. After `fall` such rounds in a row, the line is taken out of use.
- Members of `monitoring` can read the status and events; members of `polywan` control the daemon (see [who can do what](../api.md#who-can-do-what)).

## What was tested

The configuration is validated by the test suite against the parser; it is not run as a whole. Each part follows the behaviour described in the [configuration reference](../configuration.md) and [how PolyWAN works](../how-it-works.md).
