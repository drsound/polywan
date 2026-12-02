# A laptop with several connections

This configuration is for a laptop or desktop with Ethernet at the desk, Wi-Fi and a phone's tethering. There is no `[[downlink]]`, so PolyWAN runs in **host mode**: it routes only the machine's own connections and never changes IP forwarding ([host mode](../configuration.md#host-mode)). NetworkManager continues to configure the connections as usual; see [living with NetworkManager](../how-it-works.md#living-with-networkmanager) for how PolyWAN follows it.

```toml host-mode
# Ethernet at the desk, preferred while it works.
[[uplink]]
name = "ethernet"
description = "USB-C Ethernet adapter (desk)"
# The adapter's own address: it follows the adapter to any USB port.
permanent_mac = "00:e0:4c:68:01:02"
priority = 1

# An empty table enables the family with the address and gateway the
# network gives. In host mode no line sets nat.
[uplink.ipv4]

[uplink.ipv6]

# Wi-Fi, used for the default traffic when the Ethernet is not healthy.
[[uplink]]
name = "wifi"
permanent_mac = "a4:c3:f0:11:22:33"
priority = 2

[uplink.ipv4]

[uplink.ipv6]

# The phone's USB tethering, metered. A phone may change its address when
# it restarts, and on some systems its interface's name with it: where
# that is so, "polywan interfaces" says it and shows how to give the phone
# a fixed name, here phone0. Without a priority it carries only what a
# strategy or policy sends to it.
[[uplink]]
name = "phone"
description = "Phone, USB tethering (metered)"
interface = "phone0"

[uplink.ipv4]

# Probe the phone rarely while nothing needs it.
[uplink.health]
standby_interval = "5m"

# Calls use the Ethernet and the Wi-Fi together, the phone only when both
# fail.
[[strategy]]
name = "calls"
tiers = [["ethernet", "wifi"], ["phone"]]

# A browser's calls: the application's connections, once PolyWAN has
# found it, a moment after it starts. "polywan applications" lists the
# ids of the applications it sees.
[[policy]]
name = "video-calls"
scope = "local"
application = "org.chromium.Chromium"
strategy = "calls"

# Backups by the user "restic" never use the phone (write your backup
# program's own account: an unknown user is refused).
[[strategy]]
name = "home-lines"
tiers = [["ethernet"], ["wifi"]]
last_resort = "block"

[[policy]]
name = "backups"
scope = "local"
user = "restic"
strategy = "home-lines"
```

Run `polywan interfaces` to find each adapter's address; it lists the machine's interfaces alongside the configuration line that identifies each one. By default, any local user can read the status with `polywan status`; `api.status_group` restricts it. Changes such as `polywan drain wifi` require root or membership of the group named by `api.group`, `polywan` by default ([who can do what](../api.md#who-can-do-what)).

Behind a hotel's or a café's login page, `polywan portal-login wifi` opens a short window to log in while the other lines keep working ([portal-login](../api.md#portal-login)). To keep the laptop's traffic in a VPN, add an overlay and the kill switch as in [a VPN and the kill switch](vpn.md). Since a laptop serves nothing on public networks, drop unsolicited traffic from its lines ([nothing to reach from the lines](vpn.md#nothing-to-reach-from-the-lines)).

## What was tested

The test suite validates the configuration. Host mode, applications and launchers run on the desktop virtual machine targets (GNOME, Fedora Workstation, Omarchy). On a real laptop, identification was tested for a USB Ethernet dock without its cable, and for Wi-Fi while its address was randomised. The identification of a phone's tethering, given the fixed name that `polywan interfaces` shows, was tested across repeated toggles, an unplug and replug, another USB port, and a restart in which the phone chose another address.
