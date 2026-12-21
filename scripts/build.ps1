# Build script for h2-lite (ARMv7 musl 1.1.24 / OpenWrt arm-linux-musleabihf -mcpu=cortex_a7).
# Links src/*.c with prebuilt out/lib/*.a archives and build-only out/link-stub/libcrypto.so (SONAME libcrypto.so.1.1).
param(
    [switch]$Clean,
    [switch]$RebuildDeps
)

$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Zig = (Get-Command zig -CommandType Application -ErrorAction Stop).Source
$Uv = (Get-Command uv -CommandType Application -ErrorAction Stop).Source
if (-not (Test-Path $Zig)) { throw "Zig compiler not found at $Zig" }

$OutDir = Join-Path $Root 'out'
$LibDir = Join-Path $OutDir 'lib'
$StubDir = Join-Path $OutDir 'link-stub'
$AppObjDir = Join-Path $OutDir 'obj\app'
$OutExe = Join-Path $OutDir 'h2-lite'

$LibPicoquic = Join-Path $LibDir 'libpicoquic-core.a'
$LibPicotlsOssl = Join-Path $LibDir 'libpicotls-openssl.a'
$LibPicotlsCore = Join-Path $LibDir 'libpicotls-core.a'
$LibMuslCompat = Join-Path $LibDir 'libmusl11-compat.a'
$StubSo = Join-Path $StubDir 'libcrypto.so'

if ($RebuildDeps -or -not (Test-Path $LibPicoquic) -or -not (Test-Path $LibPicotlsOssl) -or -not (Test-Path $LibPicotlsCore) -or -not (Test-Path $LibMuslCompat) -or -not (Test-Path $StubSo)) {
    & (Join-Path $Root 'scripts\build_deps.ps1') -Clean:$RebuildDeps
}

if ($Clean -and (Test-Path $AppObjDir)) {
    Remove-Item -Recurse -Force $AppObjDir
}
New-Item -ItemType Directory -Force -Path $AppObjDir | Out-Null

$SrcDir = Join-Path $Root 'src'
$SrcFiles = Get-ChildItem -Path $SrcDir -Filter '*.c' | Sort-Object Name
if ($SrcFiles.Count -eq 0) {
    throw "No .c files found in $SrcDir"
}

$CFlags = @(
    'cc',
    '-target', 'arm-linux-musleabihf',
    '-mcpu=cortex_a7',
    '-O2',
    "-ffile-prefix-map=$Root=.",
    '-std=gnu11',
    '-Wall', '-Wextra',
    '-Wno-unused-parameter',
    '-Werror=implicit-function-declaration',
    '-ffunction-sections',
    '-fdata-sections',
    '-fno-asynchronous-unwind-tables',
    '-fno-ident',
    '-D_GNU_SOURCE',
    '-D_FILE_OFFSET_BITS=64',
    '-DPTLS_WITHOUT_FUSION',
    '-DOPENSSL_NO_ENGINE', '-DOPENSSL_NO_ASYNC',
    '-DDISABLE_DEBUG_PRINTF',
    "-I$SrcDir",
    "-I$(Join-Path $Root 'third_party\picoquic\picoquic')",
    "-I$(Join-Path $Root 'third_party\picotls\include')",
    "-I$(Join-Path $Root 'third_party\openssl-1.1.1q-headers\include')"
)

$Objs = @()
foreach ($Src in $SrcFiles) {
    $Obj = Join-Path $AppObjDir "$($Src.BaseName).o"
    $ArgsList = $CFlags + @('-c', $Src.FullName, '-o', $Obj)
    & $Zig @ArgsList
    if ($LASTEXITCODE -ne 0) {
        throw "Failed compiling $($Src.Name) (exit $LASTEXITCODE)"
    }
    $Objs += $Obj
}

$LinkArgs = @(
    'cc',
    '-target', 'arm-linux-musleabihf',
    '-mcpu=cortex_a7',
    '-O2',
    "-ffile-prefix-map=$Root=.",
    '-Wl,--gc-sections',
    '-Wl,-s'
) + $Objs + @(
    $LibPicoquic,
    $LibPicotlsOssl,
    $LibPicotlsCore,
    $LibMuslCompat,
    "-L$StubDir",
    '-Wl,--as-needed',
    '-lcrypto',
    '-lm',
    '-lpthread',
    '-o', $OutExe
)
& $Zig @LinkArgs
if ($LASTEXITCODE -ne 0) {
    throw "Failed linking $OutExe (exit $LASTEXITCODE)"
}

$ExeSize = (Get-Item $OutExe).Length
Write-Host "[OK] $OutExe ($ExeSize bytes)"

& $Uv run --no-project python (Join-Path $Root 'scripts\check_elf.py') $OutExe (Join-Path $Root 'build_shims/libcrypto_1_1_syms.txt')
if ($LASTEXITCODE -ne 0) { throw "ELF ABI audit failed" }
