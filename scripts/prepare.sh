#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p third_party
cd third_party

fetch() {
    local repo=$1 rev=$2 dst=$3
    if [[ ! -d "$dst/.git" ]]; then
        git init -q "$dst"
        git -C "$dst" fetch --depth=1 "https://github.com/$repo.git" "$rev"
        git -C "$dst" checkout -q --detach "$rev"
    fi
    [[ "$(git -C "$dst" rev-parse HEAD)" == "$rev" ]] || { echo "Unexpected revision: $dst" >&2; exit 1; }
    git -C "$dst" diff --exit-code HEAD --
}
fetch private-octopus/picoquic 36e655397dc12fa4b7e6b00a3f7bf1f3cefd032c picoquic
fetch h2o/picotls 599baf2fed416f9d2acad15eb99b5489c96492ce picotls
fetch openssl/openssl 29708a562a1887a91de0fa6ca668c71871accde9 openssl-1.1.1q-headers

cd openssl-1.1.1q-headers
# Git Bash lacks Pod::Usage. Load it only for configdata's CLI help.
sed -e 's/use Pod::Usage;/require Pod::Usage;/' -e 's/pod2usage(/Pod::Usage::pod2usage(/g' Configure > Configure.headers
perl Configure.headers linux-armv4 no-engine
perl -I. -Mconfigdata util/dofile.pl -oMakefile include/openssl/opensslconf.h.in > include/openssl/opensslconf.h
grep -q OPENSSL_NO_ENGINE include/openssl/opensslconf.h
