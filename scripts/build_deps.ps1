# Self-contained ARMv7 musl cross-compile script for picotls + picoquic using Zig 0.15.2.
# Targets OpenWrt arm-linux-musleabihf (-mcpu=cortex_a7) linking router /usr/lib/libcrypto.so.1.1.
param(
    [switch]$Clean,
    [switch]$SkipSmoke
)

$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Zig = (Get-Command zig -CommandType Application -ErrorAction Stop).Source
if (-not (Test-Path $Zig)) {
    throw "Zig compiler not found at $Zig"
}

$ThirdParty = Join-Path $Root 'third_party'
$PicotlsDir = Join-Path $ThirdParty 'picotls'
$PicoquicDir = Join-Path $ThirdParty 'picoquic'
$OpenSSLInc = Join-Path $ThirdParty 'openssl-1.1.1q-headers\include'
$ShimsDir = Join-Path $Root 'build_shims'

$OutDir = Join-Path $Root 'out'
$ObjRoot = Join-Path $OutDir 'obj'
$LibDir = Join-Path $OutDir 'lib'
$StubDir = Join-Path $OutDir 'link-stub'

if ($Clean -and (Test-Path $ObjRoot)) {
    Remove-Item -Recurse -Force $ObjRoot
}
New-Item -ItemType Directory -Force -Path $ObjRoot, $LibDir, $StubDir | Out-Null

$CommonFlags = @(
    'cc',
    '-target', 'arm-linux-musleabihf',
    '-mcpu=cortex_a7',
    '-O2',
    "-ffile-prefix-map=$Root=.",
    '-std=gnu11',
    '-ffunction-sections',
    '-fdata-sections',
    '-fno-asynchronous-unwind-tables',
    '-fno-ident',
    '-D_GNU_SOURCE',
    '-D_FILE_OFFSET_BITS=64',
    '-DPTLS_WITHOUT_FUSION',
    '-DOPENSSL_NO_ENGINE', '-DOPENSSL_NO_ASYNC',
    '-DDISABLE_DEBUG_PRINTF',
    '-fno-strict-aliasing',
    '-w',
    "-I$(Join-Path $PicoquicDir 'picoquic')",
    "-I$(Join-Path $PicotlsDir 'include')",
    "-I$OpenSSLInc"
)

function Compile-Sources {
    param(
        [string]$Name,
        [string[]]$Sources,
        [string[]]$ExtraFlags = @()
    )
    $ObjDir = Join-Path $ObjRoot $Name
    New-Item -ItemType Directory -Force -Path $ObjDir | Out-Null
    $Objs = @()
    foreach ($Src in $Sources) {
        if (-not (Test-Path $Src)) {
            throw "Source file missing: $Src"
        }
        $Base = [System.IO.Path]::GetFileNameWithoutExtension($Src)
        $Obj = Join-Path $ObjDir "$Base.o"
        $NeedCompile = $Clean -or (-not (Test-Path $Obj)) -or ((Get-Item $Src).LastWriteTimeUtc -gt (Get-Item $Obj).LastWriteTimeUtc)
        if ($NeedCompile) {
            $ArgsList = $CommonFlags + $ExtraFlags + @('-c', $Src, '-o', $Obj)
            & $Zig @ArgsList
            if ($LASTEXITCODE -ne 0) {
                throw "Failed compiling $Src (exit $LASTEXITCODE)"
            }
        }
        $Objs += $Obj
    }
    $Archive = Join-Path $LibDir "lib$Name.a"
    if (Test-Path $Archive) { Remove-Item -Force $Archive }
    & $Zig ar rcs $Archive @Objs
    if ($LASTEXITCODE -ne 0) {
        throw "Failed archiving $Archive (exit $LASTEXITCODE)"
    }
    $Size = (Get-Item $Archive).Length
    Write-Host "[OK] $Archive ($Size bytes, $($Objs.Count) objects)"
    return $Archive
}

# 1. libpicotls-core.a
$PicotlsCoreSrc = @(
    'lib\hpke.c',
    'lib\picotls.c',
    'lib\pembase64.c'
) | ForEach-Object { Join-Path $PicotlsDir $_ }
$LibPicotlsCore = Compile-Sources -Name 'picotls-core' -Sources $PicotlsCoreSrc

# 2. libpicotls-openssl.a
$PicotlsOpenSSLSrc = @(
    Join-Path $PicotlsDir 'lib\openssl.c'
)
$LibPicotlsOpenSSL = Compile-Sources -Name 'picotls-openssl' -Sources $PicotlsOpenSSLSrc

# 3. libpicoquic-core.a (minimal: no tests, no demos, no loglib, no picohttp, no minicrypto, no mbedtls, no af_xdp, no l3tx, no neigh, no sim_link, no sockloop)
$PicoquicRelSrc = @(
    'picoquic\bbr.c',
    'picoquic\bbr1.c',
    'picoquic\bytestream.c',
    'picoquic\cc_common.c',
    'picoquic\config.c',
    'picoquic\cubic.c',
    'picoquic\c4.c',
    'picoquic\dualq_aqm.c',
    'picoquic\ech.c',
    'picoquic\error_names.c',
    'picoquic\fastcc.c',
    'picoquic\frames.c',
    'picoquic\frame_names.c',
    'picoquic\intformat.c',
    'picoquic\logger.c',
    'picoquic\logwriter.c',
    'picoquic\loss_recovery.c',
    'picoquic\newreno.c',
    'picoquic\pacing.c',
    'picoquic\packet.c',
    'picoquic\packet_names.c',
    'picoquic\paths.c',
    'picoquic\performance_log.c',
    'picoquic\picohash.c',
    'picoquic\picoquic_lb.c',
    'picoquic\picoquic_ptls_openssl.c',
    'picoquic\picosocks.c',
    'picoquic\picorbtree.c',
    'picoquic\picosplay.c',
    'picoquic\port_blocking.c',
    'picoquic\prague.c',
    'picoquic\qmux.c',
    'picoquic\quicctx.c',
    'picoquic\register_all_cc_algorithms.c',
    'picoquic\sacks.c',
    'picoquic\scone.c',
    'picoquic\sender.c',
    'picoquic\siphash.c',
    'picoquic\spinbit.c',
    'picoquic\streams.c',
    'picoquic\ticket_store.c',
    'picoquic\timing.c',
    'picoquic\token_store.c',
    'picoquic\tls_api.c',
    'picoquic\tp_names.c',
    'picoquic\transport.c',
    'picoquic\unified_log.c',
    'picoquic\util.c'
)
$PicoquicSrc = ($PicoquicRelSrc | ForEach-Object { Join-Path $PicoquicDir $_ }) + @(
    Join-Path $ShimsDir 'h2_picoquic_shims.c'
)
$LibPicoquicCore = Compile-Sources -Name 'picoquic-core' -Sources $PicoquicSrc

# 4. libmusl11-compat.a (Zig 0.15.2 musl 1.2 time64 -> OpenWrt musl 1.1.24 ABI compat)
$MuslCompatSrc = @(
    Join-Path $ShimsDir 'musl11_time64_compat.c'
)
$LibMuslCompat = Compile-Sources -Name 'musl11-compat' -Sources $MuslCompatSrc

# 5. Generate build-only link stub for /usr/lib/libcrypto.so.1.1 (exact symbol list verified against router).
$StubSymFile = Join-Path $ShimsDir 'libcrypto_1_1_syms.txt'
$StubC = Join-Path $StubDir 'libcrypto_link_only.c'
$StubSo = Join-Path $StubDir 'libcrypto.so'
if (Test-Path $StubSymFile) {
    $Lines = @('/* LINK-INTERFACE-ONLY STUB FOR libcrypto.so.1.1. NEVER DEPLOY. */')
    Get-Content $StubSymFile | ForEach-Object {
        $s = $_.Trim()
        if ($s -and -not $s.StartsWith('#')) {
            $Lines += "void $s(void) { __builtin_trap(); }"
        }
    }
    Set-Content -Path $StubC -Value ($Lines -join "`n") -Encoding ASCII
    Set-Content -Path (Join-Path $StubDir 'NEVER_DEPLOY.txt') -Value "Build-only stub for SONAME libcrypto.so.1.1. Never deploy to router." -Encoding ASCII
    & $Zig cc -target arm-linux-musleabihf -mcpu=cortex_a7 -shared -fPIC '-Wl,-soname,libcrypto.so.1.1' $StubC -o $StubSo
    if ($LASTEXITCODE -ne 0) {
        throw "Failed building libcrypto link stub (exit $LASTEXITCODE)"
    }
    Write-Host "[OK] $StubSo ($((Get-Item $StubSo).Length) bytes, SONAME=libcrypto.so.1.1)"

    if (-not $SkipSmoke) {
        $SmokeC = Join-Path $ShimsDir 'hello_quic_ver.c'
        $SmokeExe = Join-Path $OutDir 'hello_quic_ver'
        if (Test-Path $SmokeC) {
            & $Zig cc -target arm-linux-musleabihf -mcpu=cortex_a7 -O2 -ffunction-sections -fdata-sections `
                -D_GNU_SOURCE -DPTLS_WITHOUT_FUSION -DOPENSSL_NO_ENGINE -DOPENSSL_NO_ASYNC `
                "-I$(Join-Path $PicoquicDir 'picoquic')" "-I$(Join-Path $PicotlsDir 'include')" "-I$OpenSSLInc" `
                $SmokeC '-Wl,--gc-sections' '-Wl,-s' `
                $LibPicoquicCore $LibPicotlsOpenSSL $LibPicotlsCore $LibMuslCompat `
                "-L$StubDir" '-Wl,--as-needed' -lcrypto -lm -lpthread -o $SmokeExe
            if ($LASTEXITCODE -ne 0) {
                throw "Failed linking smoke test (exit $LASTEXITCODE)"
            }
            Write-Host "[OK] $SmokeExe ($((Get-Item $SmokeExe).Length) bytes)"
        }
    }
} else {
    throw "Missing link interface: $StubSymFile"
}
