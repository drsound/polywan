# A VPN and the kill switch

A router or a laptop sends its traffic through a WireGuard VPN, started by wg-quick or by NetworkManager, or through a Tailscale exit node. The kill switch keeps that traffic from leaving through the lines when the VPN is down. [VPNs and the kill switch](../vpns-and-kill-switch.md) explains how overlays and the kill switch work, and what they cannot cover.

## WireGuard with wg-quick

PolyWAN reads the VPN's routing from two settings in its configuration file: a firewall mark and a routing table of its own. Add them under `[Interface]` in `/etc/wireguard/wg0.conf`, next to your keys, addresses and peers:

```ini
[Interface]
# ... PrivateKey, Address and the rest as your VPN provider gives them ...
# The tunnel's routes go to a table of their own, which PolyWAN reads.
Table = 51820
# The tunnel's own encrypted packets carry this mark, outside the bits
# PolyWAN uses, so that PolyWAN sends them through the lines.
FwMark = 0xca6c
```

These values work with PolyWAN's defaults when nothing else on the machine uses them. Restart the VPN (`systemctl restart wg-quick@wg0`), declare it as below and run `polywan check-config`. If it reports [`overlay_not_derived`](../limits.md#overlay_not_derived) with other values, write the two lines its detail gives and restart the VPN again.

Declare the VPN and turn the kill switch on:

```toml host-mode
[routing]
# Nothing leaves the lines outside the VPN, apart from the kill switch's
# exceptions, listed in "VPNs and the kill switch" (the VPN's own
# encrypted traffic, health checks and replies among them). Off by default.
overlay_kill_switch = true

# The WireGuard interface of /etc/wireguard/wg0.conf.
[[overlay]]
interface = "wg0"

# On a laptop there is no [[downlink]]: PolyWAN routes only the machine's
# own connections (host mode), and no line sets nat.
[[uplink]]
name = "wifi"
permanent_mac = "a4:c3:f0:11:22:33"
priority = 1

# Keep both families on every line: a family left out is blocked by the
# kill switch while the network offers it (online check-config reports it:
# an error when the line holds global addresses of that family, a warning
# otherwise).
[uplink.ipv4]

[uplink.ipv6]

[[uplink]]
name = "phone"
interface = "usb0"
priority = 2

[uplink.ipv4]

[uplink.ipv6]
```

If the `Endpoint` in `wg0.conf` is a name rather than an IP address, resolving it needs a DNS query, unless the name is in `/etc/hosts`. The kill switch blocks that query on the lines unless another usable VPN or one of the kill switch's exceptions lets it reach the resolver. If nothing does, write the IP address, or set `bootstrap_dns = true` in the `[[overlay]]` table, which lets the router's own DNS queries out for at most 2 minutes while the VPN starts ([servers given by name](../vpns-and-kill-switch.md#vpn-servers-and-control-servers-given-by-name)).

On a dual-stack VPN started while a Tailscale exit node carries the traffic, wg-quick also needs an explicit `MTU` ([`overlay_mtu_missing`](../limits.md#overlay_mtu_missing)).

## WireGuard with NetworkManager

Configure the same two settings in the connection's profile, setting the route table for both families and turning off NetworkManager's own default-route rules:

```sh
nmcli connection modify wg0 wireguard.fwmark 0xca6c \
    ipv4.route-table 51820 ipv6.route-table 51820 \
    wireguard.ip4-auto-default-route no wireguard.ip6-auto-default-route no
nmcli connection up wg0
```

Replace `wg0` with the connection's name or UUID when it differs from the interface name (`nmcli connection show` lists them). As with wg-quick, if `polywan check-config` reports `overlay_not_derived` with other values, its detail gives them in an `nmcli connection modify` command that names the interface; substitute the connection's name or UUID there too. PolyWAN's configuration is the same as above.

NetworkManager installs the tunnel's routes before it resolves a server given by name. PolyWAN sends no default traffic into the VPN until it has a server address, so that the name can be resolved ([servers given by name](../vpns-and-kill-switch.md#vpn-servers-and-control-servers-given-by-name)). With the kill switch on, that resolution needs a way out, just as with wg-quick: if no other usable VPN or exception lets the query reach the resolver, write the server's address or set `bootstrap_dns = true` in the `[[overlay]]` table.

## A Tailscale exit node

Tailscale needs no setting in its own configuration: PolyWAN reads the mark and the table that tailscaled uses. To use Tailscale instead of WireGuard, keep the rest of the configuration above and replace its `[[overlay]]`:

```toml
# The Tailscale interface.
[[overlay]]
interface = "tailscale0"
```

Then choose an exit node approved by your tailnet's administrator, by its Tailscale address or name:

```sh
tailscale up --exit-node=100.101.102.103
```

Once PolyWAN has recognised the Tailscale overlay, tailscaled's marked connections leave the lines as its transport: traffic to its control server and relay servers, and its DNS over HTTPS. Marked connections that tailscaled opens before that, in the first moments after it starts, and unmarked ones routed through a line can be rejected unless another usable VPN carries them or one of the kill switch's exceptions applies. Tailscale retries and normally connects within seconds ([what the kill switch blocks](../vpns-and-kill-switch.md#what-the-kill-switch-blocks-that-you-may-not-expect)).

The tested version of Tailscale reached its official service through its own marked connections, without the system's DNS. If a self-hosted control server's name needs the system's resolver, and those queries cannot reach the resolver through another usable VPN or one of the kill switch's exceptions, give the server's IP address in `--login-server` or set `bootstrap_dns = true` on the overlay.

A chosen exit node carries the default traffic. Without one, Tailscale carries the tailnet's addresses and the subnet routes that tailscaled has accepted, and other traffic routed through a line needs one of the kill switch's exceptions. The status warns when tailscaled has reported a state other than running for more than a minute under the kill switch ([`tailscale_not_connected`](../limits.md#tailscale_not_connected)).

On a router, the exit node must be able to route replies back to the devices' addresses; PolyWAN does not check that return path. If your tailnet has no route back to them, translate the forwarded traffic on `tailscale0` with a table of your own, as the namespace tests do:

```sh
nft -f - <<'EOF'
table inet tsnat {
  chain post {
    type nat hook postrouting priority 100; policy accept;
    oifname "tailscale0" masquerade
  }
}
EOF
```

## Devices on the local network

The kill switch also blocks the printer, the NAS and the modem's page on the network a line is attached to. To reach them, allow the local network:

```toml
[routing]
overlay_kill_switch = true
# Let traffic to the private devices of each line's own network pass
# outside the VPN (DNS on ports 53 and 853 excluded). Off by default.
overlay_kill_switch_allow_local_network = true

[[overlay]]
interface = "wg0"
```

This option applies on every network a line joins, including public Wi-Fi. It covers private destinations on the line's own network and the discovery and broadcast addresses listed in [the local network](../vpns-and-kill-switch.md#the-local-network), which describes what it trusts and what it lets out.

## A program that bypasses the VPN

A local policy can send one program's connections directly through a line, for example a video-call application started with `polywan launch direct -- PROGRAM`:

```toml
[[policy]]
name = "calls-direct"
# The machine's own traffic.
scope = "local"
# Programs started with "polywan launch direct -- PROGRAM".
launcher = "direct"
uplink = "wifi"
# While the Wi-Fi is down, its connections are refused, never sent
# through another line.
fallback = "block"
```

Name lookups made by the system's shared resolver follow the resolver's own routing, normally through the VPN. DNS connections that the program opens itself, such as its own DNS over HTTPS, follow `calls-direct` and leave through the Wi-Fi. Launchers, services and applications are described in [local policies](../local-policies.md).

## Nothing to reach from the lines

The kill switch lets out replies to connections that arrive on a line, so that what you expose on it keeps working. A peer or a forged packet that sends first can use that behaviour to take a flow outside the VPN. When nothing should be reached from the lines, such as on a laptop or a router that exposes no service, drop unsolicited traffic from them in your own firewall, as [connections that arrive on a line](../vpns-and-kill-switch.md#the-kill-switch) shows.

## Checking

`polywan status` shows the overlay and whether it is in use. `polywan status --details` shows the kill switch's state and lists up to 64 destinations it blocked recently, along with the program when PolyWAN can identify it ([what the kill switch tells you](../vpns-and-kill-switch.md#what-the-kill-switch-tells-you)).

## What was tested

The test suite validates the configurations on this page. WireGuard started by wg-quick, and Tailscale with a self-hosted control server and an exit node, run in the namespace scenarios. NetworkManager's WireGuard profiles run on the virtual machine targets.

Tailscale's official service (Tailscale 1.104.7) ran on a Raspberry Pi 4 router with three real lines, the kill switch on and an exit node. Testing covered a cold start, restarts of `tailscaled` and of PolyWAN, and the loss of the line that carried Tailscale's connection to the control server; it connected again through another line within about a second. A probe of the payload every 0.2 s recorded no failure during PolyWAN's restart or during the line's loss, and the captures showed nothing on the lines except Tailscale's own connections and PolyWAN's probes. A study measured the official service before the code was written ([VPN coexistence](../../spikes/s11-vpn-coexistence/README.md)).
