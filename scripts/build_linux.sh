#!/usr/bin/env bash
# Multi-architecture Linux cross-compile script for hysteria2-lite using Zig 0.15.2.
# Usage: bash build_linux.sh <armv7|aarch64|x86_64|mipsel>
#
# Linking strategy:
#   - armv7:   dynamic libcrypto.so.1.1 + musl11_time64_compat.c (matches v2.1.0, ~440 KiB,
#              compatible with OpenWrt 21.02/22.03 arm-linux-musleabihf cortex_a7)
#   - aarch64: fully static musl + minimal OpenSSL 3.5.10 libcrypto.a
#   - x86_64:  fully static musl + minimal OpenSSL 3.5.10 libcrypto.a
#   - mipsel:  fully static musl + minimal OpenSSL 3.5.10 libcrypto.a (mips32r2 soft-float)
set -euo pipefail

ARCH="${1:-}"
if [[ -z "$ARCH" ]]; then
    echo "Usage: $0 <armv7|aarch64|x86_64|mipsel>" >&2
    exit 2
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
THIRD_PARTY="$ROOT/third_party"
SHIMS_DIR="$ROOT/build_shims"
OUT_ROOT="$ROOT/out/$ARCH"
OBJ_ROOT="$OUT_ROOT/obj"
LIB_DIR="$OUT_ROOT/lib"
JOBS="$(nproc 2>/dev/null || echo 4)"

PICOQUIC_REV="36e655397dc12fa4b7e6b00a3f7bf1f3cefd032c"
PICOTLS_REV="599baf2fed416f9d2acad15eb99b5489c96492ce"
OPENSSL11_REV="29708a562a1887a91de0fa6ca668c71871accde9"
OPENSSL3_REV="938b2b47eb2a7c2d12fd0f23aa14b560249883ca" # openssl-3.5.10 LTS

case "$ARCH" in
    armv7)
        ZIG_TARGET="arm-linux-musleabihf"
        CPU_FLAGS=("-mcpu=cortex_a7")
        LINK_MODE="dynamic"
        BIN_NAME="h2-lite-linux-armv7-musleabihf"
        ;;
    aarch64)
        ZIG_TARGET="aarch64-linux-musl"
        CPU_FLAGS=()
        LINK_MODE="static"
        OSSL_TARGET="linux-aarch64"
        OSSL_EXTRA=()
        BIN_NAME="h2-lite-linux-aarch64-musl-static"
        ;;
    x86_64)
        ZIG_TARGET="x86_64-linux-musl"
        CPU_FLAGS=("-mcpu=x86_64")
        LINK_MODE="static"
        OSSL_TARGET="linux-x86_64"
        OSSL_EXTRA=()
        BIN_NAME="h2-lite-linux-x86_64-musl-static"
        ;;
    mipsel)
        ZIG_TARGET="mipsel-linux-musleabi"
        CPU_FLAGS=("-mcpu=mips32r2+soft_float")
        LINK_MODE="static"
        OSSL_TARGET="linux-generic32"
        OSSL_EXTRA=("no-asm" "-DBROKEN_CLANG_ATOMICS")
        BIN_NAME="h2-lite-linux-mipsel-musl-static"
        ;;
    *)
        echo "Unsupported arch: $ARCH (expected armv7|aarch64|x86_64|mipsel)" >&2
        exit 2
        ;;
esac

command -v zig >/dev/null 2>&1 || { echo "zig not found in PATH" >&2; exit 1; }
command -v perl >/dev/null 2>&1 || { echo "perl not found in PATH" >&2; exit 1; }
echo "=== Building h2-lite for $ARCH ($ZIG_TARGET ${CPU_FLAGS[*]:-}, $LINK_MODE) with Zig $(zig version) ==="
echo '#include <assert.h>' | zig cc -target "$ZIG_TARGET" "${CPU_FLAGS[@]}" -E -x c - >/dev/null || {
    echo "C headers unavailable for $ZIG_TARGET ${CPU_FLAGS[*]:-}" >&2
    zig targets | grep -i mips >&2 || true
    exit 1
}

mkdir -p "$THIRD_PARTY" "$OBJ_ROOT" "$LIB_DIR"

fetch() {
    local repo="$1" rev="$2" dst="$3"
    if [[ ! -d "$dst/.git" ]]; then
        git init -q "$dst"
        git -C "$dst" fetch --depth=1 "https://github.com/$repo.git" "$rev"
        git -C "$dst" checkout -q --detach "$rev"
    fi
    local actual
    actual="$(git -C "$dst" rev-parse HEAD)"
    if [[ "$actual" != "$rev" ]]; then
        echo "Unexpected revision in $dst: got $actual expected $rev" >&2
        exit 1
    fi
}

PICOTLS_DIR="$THIRD_PARTY/picotls"
PICOQUIC_DIR="$THIRD_PARTY/picoquic"
fetch private-octopus/picoquic "$PICOQUIC_REV" "$PICOQUIC_DIR"
fetch h2o/picotls "$PICOTLS_REV" "$PICOTLS_DIR"

OSSL_INC_FLAGS=()
STATIC_OSSL_LIB=""
STUB_DIR=""

if [[ "$LINK_MODE" == "dynamic" ]]; then
    OSSL11_DIR="$THIRD_PARTY/openssl-1.1.1q-headers"
    fetch openssl/openssl "$OPENSSL11_REV" "$OSSL11_DIR"
    if [[ ! -f "$OSSL11_DIR/include/openssl/opensslconf.h" ]]; then
        (
            cd "$OSSL11_DIR"
            sed -e 's/use Pod::Usage;/require Pod::Usage;/' -e 's/pod2usage(/Pod::Usage::pod2usage(/g' Configure > Configure.headers
            perl Configure.headers linux-armv4 no-engine
            perl -I. -Mconfigdata util/dofile.pl -oMakefile include/openssl/opensslconf.h.in > include/openssl/opensslconf.h
            grep -q OPENSSL_NO_ENGINE include/openssl/opensslconf.h
        )
    fi
    OSSL_INC_FLAGS=("-I$OSSL11_DIR/include")
else
    OSSL3_DIR="$THIRD_PARTY/openssl-3.5.10"
    fetch openssl/openssl "$OPENSSL3_REV" "$OSSL3_DIR"
    OSSL_BUILD="$OUT_ROOT/openssl-build"
    STATIC_OSSL_LIB="$OSSL_BUILD/libcrypto.a"
    OSSL_INC_FLAGS=("-I$OSSL_BUILD/include" "-I$OSSL3_DIR/include")

    if [[ ! -f "$STATIC_OSSL_LIB" || ! -f "$OSSL_BUILD/include/openssl/configuration.h" ]]; then
        echo "--- Building static OpenSSL 3.5.10 libcrypto.a for $ARCH ---"
        WRAP_DIR="$OUT_ROOT/wrappers"
        mkdir -p "$OSSL_BUILD" "$WRAP_DIR"
        ZIG_BIN="$(command -v zig)"

        # Wrapper injects target/CPU flags and drops OpenSSL -m64/-m32 conflicts if any
        cat > "$WRAP_DIR/zig-cc" <<EOF
#!/usr/bin/env bash
exec "$ZIG_BIN" cc -target "$ZIG_TARGET" ${CPU_FLAGS[*]:-} -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables -fno-ident "\$@"
EOF
        cat > "$WRAP_DIR/zig-ar" <<EOF
#!/usr/bin/env bash
exec "$ZIG_BIN" ar "\$@"
EOF
        cat > "$WRAP_DIR/zig-ranlib" <<EOF
#!/usr/bin/env bash
exec "$ZIG_BIN" ranlib "\$@"
EOF
        chmod +x "$WRAP_DIR/zig-cc" "$WRAP_DIR/zig-ar" "$WRAP_DIR/zig-ranlib"

        (
            cd "$OSSL_BUILD"
            CC="$WRAP_DIR/zig-cc" \
            AR="$WRAP_DIR/zig-ar" \
            RANLIB="$WRAP_DIR/zig-ranlib" \
            CFLAGS="-O2" \
            perl "$OSSL3_DIR/Configure" \
                "$OSSL_TARGET" \
                --openssldir=/etc/ssl \
                no-shared no-apps no-docs no-tests \
                no-engine no-async no-dso no-legacy no-comp \
                no-aria no-bf no-blake2 no-camellia no-cast no-cmac no-cms no-ct \
                no-des no-dh no-dsa no-idea no-md4 no-mdc2 no-ocsp \
                no-rc2 no-rc4 no-rmd160 no-seed no-sm2 no-sm3 no-sm4 no-srp \
                no-ts no-whirlpool no-weak-ssl-ciphers \
                no-ssl3 no-tls1 no-tls1_1 no-quic \
                no-ui-console no-autoload-config no-module no-pinshared \
                "${OSSL_EXTRA[@]}"
            make -j"$JOBS" build_generated
            make -j"$JOBS" libcrypto.a
        )
        echo "[OK] Built $STATIC_OSSL_LIB ($(stat -c%s "$STATIC_OSSL_LIB") bytes)"
    else
        echo "[CACHE] Using existing $STATIC_OSSL_LIB ($(stat -c%s "$STATIC_OSSL_LIB") bytes)"
    fi
fi

DEP_CFLAGS=(
    -target "$ZIG_TARGET"
    "${CPU_FLAGS[@]}"
    -O2
    "-ffile-prefix-map=$ROOT=."
    -std=gnu11
    -ffunction-sections
    -fdata-sections
    -fno-asynchronous-unwind-tables
    -fno-ident
    -D_GNU_SOURCE
    -D_FILE_OFFSET_BITS=64
    -DPTLS_WITHOUT_FUSION
    -DOPENSSL_NO_ENGINE
    -DOPENSSL_NO_ASYNC
    -DDISABLE_DEBUG_PRINTF
    -fno-strict-aliasing
    -w
    "-I$PICOQUIC_DIR/picoquic"
    "-I$PICOTLS_DIR/include"
    "${OSSL_INC_FLAGS[@]}"
)

compile_archive() {
    local name="$1"
    shift
    local obj_dir="$OBJ_ROOT/$name"
    mkdir -p "$obj_dir"
    local objs=()
    local cmds=()
    local src base obj
    for src in "$@"; do
        [[ -f "$src" ]] || { echo "Missing source: $src" >&2; exit 1; }
        base="$(basename "${src%.*}")"
        obj="$obj_dir/$base.o"
        objs+=("$obj")
        cmds+=("$src" "$obj")
    done

    # Compile in parallel across CPU cores using a NUL-delimited flags file
    local flag_file="$obj_dir/.cflags"
    printf '%s\0' "${DEP_CFLAGS[@]}" > "$flag_file"
    printf '%s\0' "$@" | xargs -0 -n1 -P"$JOBS" bash -c '
        set -euo pipefail
        flag_file="$1"; obj_dir="$2"; src="$3"
        base="$(basename "${src%.*}")"
        mapfile -d "" flags < "$flag_file"
        exec zig cc "${flags[@]}" -c "$src" -o "$obj_dir/$base.o"
    ' _ "$flag_file" "$obj_dir"
    rm -f "$flag_file"

    local archive="$LIB_DIR/lib$name.a"
    rm -f "$archive"
    zig ar rcs "$archive" "${objs[@]}"
    echo "[OK] $archive ($(stat -c%s "$archive") bytes, ${#objs[@]} objects)"
}

# 1. picotls-core
PICOTLS_CORE_SRC=(
    "$PICOTLS_DIR/lib/hpke.c"
    "$PICOTLS_DIR/lib/picotls.c"
    "$PICOTLS_DIR/lib/pembase64.c"
)
compile_archive picotls-core "${PICOTLS_CORE_SRC[@]}"

# 2. picotls-openssl
compile_archive picotls-openssl "$PICOTLS_DIR/lib/openssl.c"

# 3. picoquic-core (minimal set matching build_deps.ps1)
PICOQUIC_REL=(
    bbr.c bbr1.c bytestream.c cc_common.c config.c cubic.c c4.c dualq_aqm.c
    ech.c error_names.c fastcc.c frames.c frame_names.c intformat.c logger.c
    logwriter.c loss_recovery.c newreno.c pacing.c packet.c packet_names.c
    paths.c performance_log.c picohash.c picoquic_lb.c picoquic_ptls_openssl.c
    picosocks.c picorbtree.c picosplay.c port_blocking.c prague.c qmux.c
    quicctx.c register_all_cc_algorithms.c sacks.c scone.c sender.c siphash.c
    spinbit.c streams.c ticket_store.c timing.c token_store.c tls_api.c
    tp_names.c transport.c unified_log.c util.c
)
PICOQUIC_SRC=()
for f in "${PICOQUIC_REL[@]}"; do
    PICOQUIC_SRC+=("$PICOQUIC_DIR/picoquic/$f")
done
PICOQUIC_SRC+=("$SHIMS_DIR/h2_picoquic_shims.c")
compile_archive picoquic-core "${PICOQUIC_SRC[@]}"

EXTRA_LIBS=()
if [[ "$LINK_MODE" == "dynamic" ]]; then
    # 4. musl 1.1 time64 compat (ARMv7 dynamic only)
    compile_archive musl11-compat "$SHIMS_DIR/musl11_time64_compat.c"
    EXTRA_LIBS+=("$LIB_DIR/libmusl11-compat.a")

    # 5. Link-only stub for libcrypto.so.1.1 (never deployed)
    STUB_DIR="$OUT_ROOT/link-stub"
    mkdir -p "$STUB_DIR"
    STUB_C="$STUB_DIR/libcrypto_link_only.c"
    STUB_SO="$STUB_DIR/libcrypto.so"
    {
        echo '/* LINK-INTERFACE-ONLY STUB FOR libcrypto.so.1.1. NEVER DEPLOY. */'
        while IFS= read -r line; do
            s="$(echo "$line" | tr -d '[:space:]')"
            if [[ -n "$s" && "${s:0:1}" != "#" ]]; then
                echo "void ${s}(void) { __builtin_trap(); }"
            fi
        done < "$SHIMS_DIR/libcrypto_1_1_syms.txt"
    } > "$STUB_C"
    echo "Build-only stub for SONAME libcrypto.so.1.1. Never deploy." > "$STUB_DIR/NEVER_DEPLOY.txt"
    zig cc -target "$ZIG_TARGET" "${CPU_FLAGS[@]}" -shared -fPIC \
        -Wl,-soname,libcrypto.so.1.1 "$STUB_C" -o "$STUB_SO"
    echo "[OK] $STUB_SO ($(stat -c%s "$STUB_SO") bytes)"
fi

# 6. Compile src/*.c
APP_OBJ_DIR="$OBJ_ROOT/app"
mkdir -p "$APP_OBJ_DIR"
APP_CFLAGS=(
    -target "$ZIG_TARGET"
    "${CPU_FLAGS[@]}"
    -O2
    "-ffile-prefix-map=$ROOT=."
    -std=gnu11
    -Wall -Wextra
    -Wno-unused-parameter
    -Werror=implicit-function-declaration
    -ffunction-sections
    -fdata-sections
    -fno-asynchronous-unwind-tables
    -fno-ident
    -D_GNU_SOURCE
    -D_FILE_OFFSET_BITS=64
    -DPTLS_WITHOUT_FUSION
    -DOPENSSL_NO_ENGINE
    -DOPENSSL_NO_ASYNC
    -DDISABLE_DEBUG_PRINTF
    "-I$ROOT/src"
    "-I$PICOQUIC_DIR/picoquic"
    "-I$PICOTLS_DIR/include"
    "${OSSL_INC_FLAGS[@]}"
)
APP_OBJS=()
for src in "$ROOT"/src/*.c; do
    base="$(basename "${src%.c}")"
    obj="$APP_OBJ_DIR/$base.o"
    zig cc "${APP_CFLAGS[@]}" -c "$src" -o "$obj"
    APP_OBJS+=("$obj")
done

# 7. Link final binary
OUT_BIN="$OUT_ROOT/$BIN_NAME"
if [[ "$LINK_MODE" == "dynamic" ]]; then
    zig cc -target "$ZIG_TARGET" "${CPU_FLAGS[@]}" -O2 \
        "-ffile-prefix-map=$ROOT=." \
        -Wl,--gc-sections -Wl,-s \
        "${APP_OBJS[@]}" \
        "$LIB_DIR/libpicoquic-core.a" \
        "$LIB_DIR/libpicotls-openssl.a" \
        "$LIB_DIR/libpicotls-core.a" \
        "${EXTRA_LIBS[@]}" \
        "-L$STUB_DIR" -Wl,--as-needed -lcrypto -lm -lpthread \
        -o "$OUT_BIN"
else
    zig cc -target "$ZIG_TARGET" "${CPU_FLAGS[@]}" -O2 -static \
        "-ffile-prefix-map=$ROOT=." \
        -Wl,--gc-sections -Wl,-s \
        "${APP_OBJS[@]}" \
        "$LIB_DIR/libpicoquic-core.a" \
        "$LIB_DIR/libpicotls-openssl.a" \
        "$LIB_DIR/libpicotls-core.a" \
        "$STATIC_OSSL_LIB" \
        -lm -lpthread \
        -o "$OUT_BIN"
fi

echo "[OK] $OUT_BIN ($(stat -c%s "$OUT_BIN") bytes)"

# 8. ELF ABI verification
if [[ "$LINK_MODE" == "dynamic" ]]; then
    python3 "$ROOT/scripts/check_elf.py" "$OUT_BIN" \
        --expect-arch "$ARCH" --expect-link dynamic \
        --syms "$SHIMS_DIR/libcrypto_1_1_syms.txt"
else
    python3 "$ROOT/scripts/check_elf.py" "$OUT_BIN" \
        --expect-arch "$ARCH" --expect-link static
fi
