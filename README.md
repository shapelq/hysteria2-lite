# hysteria2-lite

[![Protocol tests](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml) [![MIT](https://img.shields.io/badge/license-MIT-167D65)](LICENSE)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Español](README.es.md)

A Hysteria 2 client in C for memory-constrained Linux routers (`armv7`, `aarch64`, `x86_64`, `mipsel`). A single-threaded epoll loop multiplexes connections over picoquic. The client supports SOCKS5 TCP, fixed TCP/UDP forwarding, TCP REDIRECT and UDP TPROXY. The host manages firewall rules, routing, DNS and service supervision.

## [Install or remove v2.2.0](https://github.com/shapelq/hysteria2-lite/releases/tag/v2.2.0)

Automated multi-architecture releases cover:

- **ARMv7 (`armv7l`)** — compact dynamic build matching v2.1.0 (`/lib/ld-musl-armhf.so.1` + `libcrypto.so.1.1`) for OpenWrt 21.02/22.03/Nwrt.
- **ARM64 (`aarch64`)** — self-contained static musl + OpenSSL 3.5.10 binary.
- **x86_64 (`amd64`)** — self-contained static musl + OpenSSL 3.5.10 binary.
- **MIPS32r2 LE soft-float (`mipsel`)** — self-contained static musl + OpenSSL 3.5.10 binary for MT7621 OpenWrt routers (K2P, CR660x, RM2100, Newifi D2, etc.).

Run as root with curl and BusyBox. The installer detects the architecture, verifies the pinned SHA-256 digest and runs `-h` before installing `/usr/bin/h2-lite`. It leaves configuration, services and routing to you. Stop the client before uninstalling. Only a matching release binary is removed.

```sh
# Install
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.2.0/install.sh && sh "$f")

# Uninstall
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.2.0/uninstall.sh && sh "$f")
```

## Local benchmarks

![Local benchmarks](docs/benchmarks.svg)

On a dual-core ARMv7 router with 167 MiB of managed RAM and no swap, process RSS fell from **12.1–15.4 MiB** to **1.91–2.96 MiB**. A 10 MB download went from roughly 2.1–2.6 to 3.83 MB/s. A Google 204 request took 0.537 s, down from 1.764 s.

These December 19, 2026 measurements compare the previous Go client with v2 plus UDP tuning. Memory was sampled on the router and requests came from the same Windows PC. Traffic and test times varied. A later v2.1 snapshot showed 3.07 MiB RSS and 17 MiB available RAM. The rebuilt binary has yet to be benchmarked on hardware.

## Cross-compile on Windows

Install Git for Windows with Bash and Perl, PowerShell 7, Zig 0.15.2 and uv. Add `zig` and `uv` to PATH. Run both commands from the repository root. [prepare.sh](prepare.sh) downloads pinned revisions of picoquic, picotls and OpenSSL, then generates ARM headers.

**Git Bash**

```bash
bash prepare.sh
```

**PowerShell 7**

```powershell
./build.ps1 -RebuildDeps
```

Copy only `out/h2-lite`. **Never deploy the placeholder library in `out/link-stub`.** On Linux with Zig 0.15.2, Perl, Make and Python 3, you can cross-compile any supported target with:

```bash
bash build_linux.sh armv7    # dynamic libcrypto.so.1.1 (Cortex-A7)
bash build_linux.sh aarch64  # static musl + OpenSSL 3.5.10
bash build_linux.sh x86_64   # static musl + OpenSSL 3.5.10
bash build_linux.sh mipsel   # static musl + OpenSSL 3.5.10 (mips32r2 soft-float)
```

Releases are built and published automatically by [release.yml](.github/workflows/release.yml) on `v*` tags. Check firmware support and ABI compatibility. ELF and symbol checks cannot verify device behavior.

## Protocol tests

[GitHub Actions](.github/workflows/tests.yml) runs the [tests](tests/test_proto.c) on Linux for pushes and pull requests. They cover variable-length integers, TCP framing, UDP reassembly, HTTP/3 authentication responses and Huffman decoding. Run offline with Zig on Windows:

```powershell
zig cc -std=gnu11 -Wall -Wextra -Isrc tests/test_proto.c src/h2_proto.c src/h2_http3.c -o test.exe
./test.exe
```

## Configuration

Copy the [example](examples/config.example.yaml) to a private file outside the repo. Replace the server, auth secret, SNI and SHA-256 fingerprint of the DER-encoded leaf certificate obtained through a trusted channel. The [parser](src/h2_config.c) accepts a YAML subset and may ignore unknown keys. On the target device:

```sh
chmod 600 config.yaml
./h2-lite -c ./config.yaml
```

The example binds unauthenticated SOCKS5 TCP to loopback. Keep it private. Transparent forwarding requires kernel and firewall setup with an exemption for the server connection. See `./h2-lite -h`. Redact secrets, addresses, fingerprints and paths before reporting issues.

## AI assistance and license

Gemini and OpenAI Codex assisted with development, performance analysis and documentation. The chart uses local measurements. Original code is [MIT licensed](LICENSE). Dependencies retain their own licenses.
