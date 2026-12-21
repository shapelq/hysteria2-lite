#!/bin/sh
set -eu
dest=/usr/bin/h2-lite
version=v2.2.0
base_url="https://github.com/shapelq/hysteria2-lite/releases/download/$version"

# Release workflow replaces these placeholders with verified SHA-256 digests.
sha_armv7=REPLACE_SHA256_ARMV7
sha_aarch64=REPLACE_SHA256_AARCH64
sha_x86_64=REPLACE_SHA256_X86_64
sha_mipsel=REPLACE_SHA256_MIPSEL

fail() { echo "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "Run as root."
[ ! -L "$dest" ] || fail "Refusing symlink: $dest"

detect_mips_le() {
    # Inspect EI_DATA (byte 5 of ELF header): 1=little-endian (mipsel), 2=big-endian (mips).
    [ -e /bin/sh ] || return 1
    if command -v od >/dev/null 2>&1; then
        e=$(od -An -tu1 -j5 -N1 /bin/sh 2>/dev/null | tr -d ' \t\r\n')
    elif command -v hexdump >/dev/null 2>&1; then
        e=$(hexdump -s 5 -n 1 -e '1/1 "%u"' /bin/sh 2>/dev/null | tr -d ' \t\r\n')
    else
        return 1
    fi
    [ "$e" = "1" ]
}

machine="$(uname -m)"
case "$machine" in
    armv7l|armv7*)
        [ -e /lib/ld-musl-armhf.so.1 ] || fail "Missing musl armhf loader (/lib/ld-musl-armhf.so.1)."
        asset=h2-lite-linux-armv7-musleabihf
        sha="$sha_armv7"
        ;;
    aarch64|arm64)
        asset=h2-lite-linux-aarch64-musl-static
        sha="$sha_aarch64"
        ;;
    x86_64|amd64)
        asset=h2-lite-linux-x86_64-musl-static
        sha="$sha_x86_64"
        ;;
    mipsel)
        asset=h2-lite-linux-mipsel-musl-static
        sha="$sha_mipsel"
        ;;
    mips)
        detect_mips_le || fail "Big-endian MIPS is unsupported; only mipsel (little-endian) is provided."
        asset=h2-lite-linux-mipsel-musl-static
        sha="$sha_mipsel"
        ;;
    *)
        fail "Unsupported architecture: $machine (supported: armv7l, aarch64, x86_64, mipsel)."
        ;;
esac

umask 077
tmp=$(mktemp -d /usr/bin/.h2-lite.XXXXXX)
trap 'rm -f "$tmp/h2-lite" "$tmp/SHA256SUMS.txt"; rmdir "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

# If run directly from the repo before release injection, resolve digest from SHA256SUMS.txt.
case "$sha" in
    REPLACE_SHA256_*)
        curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 30 \
            "$base_url/SHA256SUMS.txt" -o "$tmp/SHA256SUMS.txt"
        sha=$(awk -v f="$asset" '$2 == f || $2 == "*"f { print $1; exit }' "$tmp/SHA256SUMS.txt")
        ;;
esac
[ "${#sha}" = 64 ] || fail "Invalid or missing SHA-256 digest for $asset."

if [ -e "$dest" ]; then
    [ -f "$dest" ] && echo "$sha  $dest" | sha256sum -c - || fail "Different installation at $dest. Nothing changed."
    "$dest" -h >/dev/null 2>&1 || fail "Installed binary failed startup check."
    echo "Already installed."
    exit 0
fi

curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 90 \
    "$base_url/$asset" -o "$tmp/h2-lite"
echo "$sha  $tmp/h2-lite" | sha256sum -c - || fail "Download checksum mismatch."
chmod 755 "$tmp/h2-lite"
"$tmp/h2-lite" -h >/dev/null || fail "Binary failed startup check. Verify CPU and library compatibility."
ln "$tmp/h2-lite" "$dest"
echo "Installed $dest ($asset). Start manually with h2-lite -c /path/to/config.yaml."
