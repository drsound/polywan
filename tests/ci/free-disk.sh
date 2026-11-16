#!/bin/sh
# Frees the hosted runner's disk of preinstalled toolchains the jobs never
# use (Android, .NET, Haskell, Swift, CodeQL, browsers): the debug build of
# the workspace's test binaries with the restored Rust cache filled the
# 72 GB disk in the crate's packaging check, and the namespace suite ended
# at 91%. Prints the free space before and after. GitHub-hosted runners
# only.
set -u
df -h /
for d in /usr/local/lib/android /usr/share/dotnet /opt/ghc /usr/local/.ghcup \
  /usr/share/swift /opt/hostedtoolcache/CodeQL /usr/local/share/powershell \
  /usr/local/share/chromium /opt/microsoft /opt/google; do
  [ -e "$d" ] && sudo rm -rf "$d"
done
df -h /
