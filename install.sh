#!/bin/sh
set -eu
dest=/usr/bin/h2-lite
sha=bd506e6ecbaeca094fbddecd93558987e1c4124ad1f62824685ee81f60c17b5e
fail() { echo "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "Run as root."
[ ! -L "$dest" ] || fail "Refusing symlink: $dest"
[ "$(uname -m)" = armv7l ] || fail "Requires ARMv7 Linux (armv7l)."
[ -e /lib/ld-musl-armhf.so.1 ] || fail "Missing musl armhf loader."
if [ -e "$dest" ]; then
    [ -f "$dest" ] && echo "$sha  $dest" | sha256sum -c - || fail "Different installation at $dest. Nothing changed."
    "$dest" -h >/dev/null 2>&1 || fail "Installed binary failed startup check."
    echo "Already installed."
    exit 0
fi
umask 077
tmp=$(mktemp -d /usr/bin/.h2-lite.XXXXXX)
trap 'rm -f "$tmp/h2-lite"; rmdir "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 90 \
    'https://github.com/shapelq/hysteria2-lite/releases/download/v2.1.0/h2-lite-linux-armv7-musleabihf' -o "$tmp/h2-lite"
echo "$sha  $tmp/h2-lite" | sha256sum -c - || fail "Download checksum mismatch."
chmod 755 "$tmp/h2-lite"
"$tmp/h2-lite" -h >/dev/null || fail "Check CPU and libcrypto.so.1.1 compatibility."
ln "$tmp/h2-lite" "$dest"
echo "Installed $dest. Start manually with h2-lite -c /path/to/config.yaml."
