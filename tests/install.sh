#!/bin/sh
# Test in an isolated directory with a fake platform and download.
set -eu
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -f "$root"/*; rmdir "$root"' EXIT
printf '#!/bin/sh\nexit 0\n' > "$root/fixture"
hash=$(sha256sum "$root/fixture" | cut -d' ' -f1)
for name in install uninstall; do
    sed -e "s|/usr/bin|$root|g" -e "s|/lib/ld-musl-armhf.so.1|$root/fixture|" \
        -e "s/^sha=.*/sha=$hash/" "$name.sh" > "$root/$name"
done
run() (
    id() { echo 0; }
    uname() { echo armv7l; }
    pidof() { return 1; }
    curl() {
        while [ "$1" != -o ]; do shift; done
        cp "$root/$source" "$2"
    }
    . "$root/$1"
)
source=bad
printf '#!/bin/sh\nexit 0\n# tampered\n' > "$root/bad"
if run install; then exit 1; fi
test ! -e "$root/h2-lite"
source=fixture
run install
run install
cmp "$root/h2-lite" "$root/fixture"
run uninstall
run uninstall
test ! -e "$root/h2-lite"
cp "$root/bad" "$root/h2-lite"
if run install; then exit 1; fi
if run uninstall; then exit 1; fi
cmp "$root/bad" "$root/h2-lite"
echo 'Installer checks passed.'
