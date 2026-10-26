#!/bin/sh
# Installs the Tailscale and headscale releases the namespace suite runs
# (package 9's scenarios: tailscaled with a self-hosted control server),
# from the projects' release files, checked against their published SHA-256,
# into /usr/local/bin, or the directory given (a root filesystem's). x86_64
# only: the suite's other machines provision their own.
set -eu
bin=${1:-/usr/local/bin}
tailscale=1.104.1
tailscale_sha=108d1d96ecf410d305571e173516f27038f870919a9b89c914a167c6d33a4528
headscale=0.29.4
headscale_sha=212ed0a884c0d3541e094c4bebbe94397df6f4e01bd3d7f059c520cb55e0d757
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir"
curl -fsSL -o tailscale.tgz "https://pkgs.tailscale.com/stable/tailscale_${tailscale}_amd64.tgz"
curl -fsSL -o headscale "https://github.com/juanfont/headscale/releases/download/v${headscale}/headscale_${headscale}_linux_amd64"
printf '%s  tailscale.tgz\n%s  headscale\n' "$tailscale_sha" "$headscale_sha" | sha256sum -c -
tar -xzf tailscale.tgz
sudo=
[ "$(id -u)" -eq 0 ] || sudo=sudo
$sudo install -m 0755 "tailscale_${tailscale}_amd64/tailscale" "tailscale_${tailscale}_amd64/tailscaled" headscale "$bin/"
"$bin/tailscaled" --version | head -1
"$bin/headscale" version
