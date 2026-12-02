#!/bin/sh
# Reports, without failing, a change to a component a one-time validation
# recorded (SPEC.md §14.1 item 5): for each record of tests/records of the
# workspace's feature release, the paths of its components-* fields that
# changed since the record's revision. A notice means the validation
# measured another revision of that component: repeat it if the change
# touches what it measured. Needs the record's revision in the history
# (a full clone); without it, says so.
set -eu
cd "$(dirname "$0")/../.."
release=$(sed -n 's/^version = "\([0-9]*\.[0-9]*\)\..*/\1/p' Cargo.toml | head -n 1)
field() { sed -n "/^---$/,/^---$/ s/^$1: *//p" "$2" | head -n 1; }
for r in tests/records/*.md; do
  [ -e "$r" ] || continue
  [ "$(field release "$r")" = "$release" ] || continue
  rev=$(field revision "$r")
  if ! git cat-file -e "$rev^{commit}" 2>/dev/null; then
    echo "::notice::$r: its revision $rev is not in this clone's history: changes to its components not checked"
    continue
  fi
  sed -n '/^---$/,/^---$/ s/^\(components-[a-z-]*\): */\1 /p' "$r" | while read -r group paths; do
    # shellcheck disable=SC2086
    changed=$(git diff --name-only "$rev" HEAD -- $paths | wc -l)
    if [ "$changed" -gt 0 ]; then
      echo "::notice::$r: $changed file(s) of $group changed since $rev (the one-time validation measured that revision; repeat it if the change touches what it measured)"
    fi
  done
done
exit 0
