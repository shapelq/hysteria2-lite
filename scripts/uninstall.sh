#!/bin/sh
set -eu
dest=/usr/bin/h2-lite

# Release workflow replaces these placeholders with verified SHA-256 digests.
sha_armv7=REPLACE_SHA256_ARMV7
sha_aarch64=REPLACE_SHA256_AARCH64
sha_x86_64=REPLACE_SHA256_X86_64
sha_mipsel=REPLACE_SHA256_MIPSEL

fail() { echo "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "Run as root."
[ ! -L "$dest" ] || fail "Refusing symlink: $dest"
if [ ! -e "$dest" ]; then
    echo "Already absent."
    exit 0
fi
[ -f "$dest" ] || fail "Not a regular file: $dest. Nothing removed."

actual=$(sha256sum "$dest" | cut -d' ' -f1)
matched=0
for s in "$sha_armv7" "$sha_aarch64" "$sha_x86_64" "$sha_mipsel"; do
    case "$s" in
        REPLACE_SHA256_*) continue ;;
    esac
    if [ "$actual" = "$s" ]; then
        matched=1
        break
    fi
done
[ "$matched" = 1 ] || fail "Different binary. Nothing removed."
if pidof h2-lite >/dev/null; then fail "Stop h2-lite before uninstalling."; fi
rm "$dest"
echo "Removed $dest. Configuration preserved."
