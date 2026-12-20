#!/bin/sh
set -eu
dest=/usr/bin/h2-lite
sha=bd506e6ecbaeca094fbddecd93558987e1c4124ad1f62824685ee81f60c17b5e
fail() { echo "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "Run as root."
[ ! -L "$dest" ] || fail "Refusing symlink: $dest"
if [ ! -e "$dest" ]; then
    echo "Already absent."
    exit 0
fi
[ -f "$dest" ] && echo "$sha  $dest" | sha256sum -c - || fail "Different binary. Nothing removed."
if pidof h2-lite >/dev/null; then fail "Stop h2-lite before uninstalling."; fi
rm "$dest"
echo "Removed $dest. Configuration preserved."
