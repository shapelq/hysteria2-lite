#!/bin/sh
# Test in an isolated directory with fake platforms and downloads.
set -eu
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -f "$root"/*; rmdir "$root"' EXIT
printf '#!/bin/sh\nexit 0\n' > "$root/fixture"
hash=$(sha256sum "$root/fixture" | cut -d' ' -f1)
printf '#!/bin/sh\nexit 0\n# tampered\n' > "$root/bad"
printf '%s  h2-lite-linux-armv7-musleabihf\n%s  h2-lite-linux-aarch64-musl-static\n%s  h2-lite-linux-x86_64-musl-static\n%s  h2-lite-linux-mipsel-musl-static\n' \
    "$hash" "$hash" "$hash" "$hash" > "$root/SHA256SUMS.txt"

for name in install uninstall; do
    sed -e "s|/usr/bin|$root|g" \
        -e "s|/lib/ld-musl-armhf.so.1|$root/fixture|" \
        -e "s/^sha_armv7=.*/sha_armv7=$hash/" \
        -e "s/^sha_aarch64=.*/sha_aarch64=$hash/" \
        -e "s/^sha_x86_64=.*/sha_x86_64=$hash/" \
        -e "s/^sha_mipsel=.*/sha_mipsel=$hash/" \
        "scripts/$name.sh" > "$root/$name"
done

run() (
    id() { echo 0; }
    uname() { echo "$arch"; }
    od() { echo "$elf_endian"; }
    hexdump() { echo "$elf_endian"; }
    pidof() { return 1; }
    curl() {
        while [ "$1" != -o ]; do shift; done
        cp "$root/$source" "$2"
    }
    . "$root/$1"
)

elf_endian=1
for arch in armv7l aarch64 x86_64 mipsel mips; do
    source=bad
    if run install; then exit 1; fi
    test ! -e "$root/h2-lite"

    source=fixture
    run install
    run install
    cmp "$root/h2-lite" "$root/fixture"
    run uninstall
    run uninstall
    test ! -e "$root/h2-lite"
done

# Big-endian MIPS must be rejected
arch=mips
elf_endian=2
source=fixture
if run install; then exit 1; fi
test ! -e "$root/h2-lite"

# Tampered installed binary must not be overwritten or removed
arch=x86_64
cp "$root/bad" "$root/h2-lite"
if run install; then exit 1; fi
if run uninstall; then exit 1; fi
cmp "$root/bad" "$root/h2-lite"

echo 'Installer checks passed.'
